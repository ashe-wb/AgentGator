"""macOS Seatbelt (sandbox-exec) profile generation + wrapper runner.

The SBPL read policy uses the proven macOS layered pattern: a blanket
``(deny file-read*)`` followed by explicit ``(allow file-read* ...)`` layers
for system roots, the workspace set, and finally the most sensitive denials
(re-stated last so they always win). Writes are restricted to the workspace
set; outbound network is denied except unix sockets, localhost model ports,
and the egress proxy.

Confinement is pluggable: see :mod:`agentgator.backends` (SeatbeltBackend on
macOS, ProxyOnlyBackend as the cross-platform fallback).
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from typing import Iterable, Sequence

from agentgator.backends import SeatbeltBackend, select_backend
from agentgator.policy import Policy
from agentgator.profiles import apply_profile
from agentgator.proxy import EgressProxy

# System roots the agent needs to read (interpreted, toolchains, system
# config). "/usr" covers /usr/libexec, /usr/share, dyld helpers, etc.
SYSTEM_READ_ROOTS = (
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/dev",
    "/etc",
    "/private/etc",
    "/Library/Frameworks",
    "/Library/Developer",
    "/Library/Preferences",
    "/Library/Apple",
    "/Library/Fonts",
    "/opt/homebrew",
    "/usr/local",
    "/private/var/db",
    "/private/var/select",
    "/private/var/run",
    "/Applications/Xcode.app",
)

# Common user-space runtime roots (interpreted via $HOME) that ANY Node/Bun/
# Python/Rust/Go agent binary may need read access to. Added read-only when
# they exist, so arbitrary agents run cleanly without manual --allow-read.
RUNTIME_ROOTS = (
    "~/.bun",
    "~/.nvm",
    "~/.local/bin",
    "~/.cargo",
)

# Executables denied in EVERY generated SBPL profile, regardless of policy.
# macOS Seatbelt already strips setuid bits, and denying sudo/su at exec makes
# privilege-escalation attempts fail immediately with EPERM and appear in
# ``agentgator explain``.
ALWAYS_BLOCKED_EXECS = (
    "/usr/bin/osascript",
    "/usr/bin/sudo",
    "/usr/bin/su",
)

# Environment variables stripped from the wrapped agent by default.
SECRET_ENV_KEYS = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_PAT",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "HF_TOKEN",
    "HUGGINGFACEHUB_API_TOKEN",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "CODEX_API_KEY",
)
SECRET_ENV_PREFIXES = ("AWS_", "AZURE_")

# $HOME-relative locations that stay kernel-denied no matter what.
SENSITIVE_HOME_SUFFIXES = (
    ".ssh",
    ".aws",
    ".gnupg",
    "Library/Keychains",
    "Library/Application Support/Google/Chrome",
)

# Literal read-only $HOME files git + macOS tooling need inside a sandbox
# (each added only when it exists, so git works without exposing $HOME).
GIT_META_FILES = (
    ".gitconfig",
    ".gitignore_global",
    ".config/git/ignore",
    ".CFUserTextEncoding",
)

# Chrome-for-Testing / Puppeteer / Playwright support: browser binaries and
# downloaded browser caches are read-only; the dedicated "Chrome for Testing"
# profile dir is the ONLY Chrome location that is writable. The personal
# ~/Library/Application Support/Google/Chrome stays kernel-denied
# (SENSITIVE_HOME_SUFFIXES).
CHROME_APP_PATH = "/Applications/Google Chrome.app"
CHROME_HOME_READ_SPECS = (
    ".omp/puppeteer",
    ".cache/puppeteer",
    ".cache/ms-playwright",
    "Library/Caches/ms-playwright",
)
CHROME_FOR_TESTING_REL = ("Library", "Application Support", "Google",
                          "Chrome for Testing")

# Per-run scratch cache dirs created for the wrapped agent (removed on teardown).
SCRATCH_CACHE_DIRS = ("npm", "pip", "uv", "bun", "gomod")

# Proxy env vars wired for the child when a proxy runs. In mode == "off" every
# one of them is popped so nothing dials a stale proxy.
# PUPPETEER_PROXY_BYPASS_LOOPBACK is ALWAYS stripped: in Chromium/omp it
# emits --proxy-bypass-list=<-loopback>, which breaks localhost dev servers.
PROXY_ENV_KEYS = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
    "PUPPETEER_PROXY", "PUPPETEER_PROXY_BYPASS_LOOPBACK",
)


def _q(path: str) -> str:
    """Quote a path as an SBPL string literal."""
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _subpaths(paths: Iterable[str]) -> str:
    return " ".join(f"(subpath {_q(p)})" for p in _dedupe(paths))


def build_sbpl(policy: Policy, work: str, scratch: str, agent_dir: str,
               proxy_port: int | None = None,
               extra_read: Iterable[str] = (), extra_write: Iterable[str] = (),
               home: str | None = None) -> str:
    """Generate a Seatbelt profile with the layered macOS read pattern.

    Layer order (later rules win in SBPL):
      1. ``(deny file-read*)`` — blanket default-deny for reads
      2. ``(allow file-read* (literal "/") <system roots>)``
      3. ``(deny file-read* <home> <volatile/external>)``
      4. ``(allow file-read* <work/scratch/tmp/agent_dir/extras>)`` — the
         workspace is re-allowed even when it lives under $HOME
      5. sensitive denials (``~/.ssh``, Keychains, Chrome, /Volumes, …) —
         re-stated LAST so they always win even with a broad ``allow_read``
    Writes stay confined to the workspace set; network is deny-by-default
    with localhost/proxy exceptions.
    """
    home = home or os.path.expanduser("~")
    work = os.path.realpath(work)
    scratch = os.path.realpath(scratch)
    agent_dir = os.path.realpath(agent_dir)

    policy_read = [os.path.realpath(p) for p in _dedupe(policy.allow_read)]
    policy_write = [os.path.realpath(p) for p in _dedupe(policy.allow_write)]
    extra_read = [os.path.realpath(p) for p in _dedupe(extra_read)]
    extra_write = [os.path.realpath(p) for p in _dedupe(extra_write)]

    lines: list[str] = ["(version 1)", "(allow default)", ""]

    # ---- 1/2: blanket read deny, then the system read layer
    lines.append("(deny file-read*)")
    lines.append(f'(allow file-read* (literal "/") {_subpaths(SYSTEM_READ_ROOTS)})')
    lines.append("")

    # ---- 3: $HOME + volatile/external storage denied wholesale
    lines.append("(deny file-read* " + _subpaths(
        [home, "/private/var/tmp", "/private/var/folders", "/Volumes"]) + ")")
    lines.append("")

    # ---- 4: the workspace set is re-allowed (work may live under $HOME);
    # writable grants also imply read access (sensitive denials still win in #5).
    lines.append("(allow file-read* " + _subpaths(
        [work, scratch, "/private/tmp", agent_dir]
        + policy_read + extra_read + policy_write + extra_write) + ")")
    lines.append("")

    # ---- 5: sensitive locations denied LAST so they always win
    sensitive = [os.path.join(home, suffix) for suffix in SENSITIVE_HOME_SUFFIXES]
    sensitive.append("/Volumes")
    for path in sensitive:
        lines.append(f"(deny file-read* (subpath {_q(path)}))")
    lines.append("")

    # realpath()/getcwd()/stat() walk parent directories; metadata reads are safe.
    lines += ["(allow file-read-metadata)", ""]

    # ---- writes strictly inside the workspace set
    write_roots = [work, scratch, "/private/tmp", agent_dir] + policy_write + extra_write
    write_any = _subpaths(write_roots)
    lines += [
        "(deny file-write* (require-not (require-any",
        "  " + write_any + " (subpath \"/dev\")",
        ")))",
        "",
    ]

    # ---- git + macOS user metadata: literal file reads only (added when the
    # file exists) so git behaves normally without exposing $HOME
    git_files = [os.path.join(home, spec) for spec in GIT_META_FILES
                 if os.path.exists(os.path.join(home, spec))]
    if git_files:
        lines.append("(allow file-read* "
                     + " ".join(f"(literal {_q(p)})" for p in git_files) + ")")
        lines.append("")

    # ---- Chrome for Testing / Puppeteer / Playwright (after the write deny so
    # these grants win; the personal Chrome profile stays denied above)
    if policy.allow_chrome_for_testing:
        chrome_read = ([CHROME_APP_PATH] if os.path.exists(CHROME_APP_PATH) else [])
        chrome_read += [os.path.join(home, spec) for spec in CHROME_HOME_READ_SPECS
                        if os.path.exists(os.path.join(home, spec))]
        if chrome_read:
            lines.append("(allow file-read* " + _subpaths(chrome_read) + ")")
        lines.append(f"(allow file-read* file-write* "
                     f"(subpath {_q(chrome_for_testing_dir(home))}))")
        # Chromium writes singleton locks / crashpad data under the Darwin
        # per-user temp + cache dirs (resolved via getconf; skipped if absent).
        darwin_tmp = _darwin_user_dir("DARWIN_USER_TEMP_DIR")
        if darwin_tmp:
            lines.append('(allow file-read* file-write* (regex #"^'
                         + _regex_escape_path(darwin_tmp)
                         + r'/\.?(com\.google\.(Chrome|chrome\.for\.testing)|org\.chromium\.Chromium)\."))')
        darwin_cache = _darwin_user_dir("DARWIN_USER_CACHE_DIR")
        if darwin_cache:
            lines.append('(allow file-read* file-write* (regex #"^'
                         + _regex_escape_path(darwin_cache)
                         + r'/(com\.google\.(Chrome|chrome\.for\.testing)|org\.chromium\.Chromium)"))')
        lines.append("")

    # ---- Apple events + blocked executables
    lines.append("(deny appleevent-send)")
    seen_execs: set[str] = set()
    for exe in list(ALWAYS_BLOCKED_EXECS) + list(policy.blocked_execs):
        real_exe = os.path.realpath(exe)
        if real_exe not in seen_execs:
            seen_execs.add(real_exe)
            lines.append("(deny process-exec (literal " + _q(real_exe) + "))")
    lines.append("")

    # ---- Keychain Mach IPC: block SecurityServer/SecurityAgent so sandboxed
    # processes (especially headless Chrome without --use-mock-keychain) fail
    # silently instead of triggering modal "Keychain 'login' cannot be found"
    # macOS dialogs. System TLS validation still works via com.apple.trustd.
    lines += [
        "(deny mach-lookup",
        '  (global-name "com.apple.SecurityServer")',
        '  (global-name "com.apple.SecurityAgent")',
        '  (global-name "com.apple.security.agent")',
        '  (global-name "com.apple.security.authhost"))',
        "",
    ]

    # ---- LaunchServices check-in / quarantine resolution. Chrome for Testing
    # aborts with SIGABRT 134 unless it can check in with LaunchServices, so
    # only the quarantine resolver is denied when it is enabled; otherwise both
    # are denied.
    lines.append('(deny mach-lookup (global-name "com.apple.coreservices.quarantine-resolver"))')
    if not policy.allow_chrome_for_testing:
        lines.append('(deny mach-lookup (global-name "com.apple.coreservices.launchservicesd"))')

    # ---- network: deny all outbound, allow localhost model ports + proxy only
    # NOTE: macOS SBPL only accepts "*" or "localhost" as the host in network
    # address rules — a literal 127.0.0.1 fails profile compilation (rc=65).
    lines.append("(deny network-outbound)")
    # DNS (mDNSResponder) and local IPC go through unix sockets.
    lines.append("(allow network-outbound (remote unix-socket))")
    if proxy_port is not None:
        lines.append(f'(allow network-outbound (remote tcp "localhost:{int(proxy_port)}"))')
    for port in sorted(set(policy.allow_ports)):
        lines.append(f'(allow network-outbound (remote tcp "localhost:{int(port)}"))')
    if policy.allow_chrome_for_testing:
        # headless Chrome spawns ephemeral localhost listeners
        lines.append('(allow network-outbound (remote tcp "localhost:*"))')
    lines.append('(allow network-inbound (local ip "localhost:*"))')
    lines.append('(allow network-bind (local ip "localhost:*"))')
    return "\n".join(lines) + "\n"


def _dedupe(paths: Iterable[str]) -> list[str]:
    seen: dict[str, None] = {}
    for p in paths:
        if p:
            seen.setdefault(p, None)
    return list(seen)


def _covered_by_system_root(path: str) -> bool:
    """True when *path* (realpath'd) already lives under a SYSTEM_READ_ROOT."""
    rp = os.path.realpath(path)
    for root in SYSTEM_READ_ROOTS:
        for base in {root, os.path.realpath(root)}:
            base = base.rstrip("/") or "/"
            if rp == base or rp.startswith(base + "/"):
                return True
    return False


def detect_runtime_roots(cmd: Sequence[str], base: dict | None = None) -> list[str]:
    """Read-only roots an arbitrary agent binary may need at runtime.

    - the resolved executable (``shutil.which`` → realpath) and its directory,
      when not already covered by a system root (e.g. ``~/.bun/bin/bun``)
    - common user-space runtime roots (:data:`RUNTIME_ROOTS` plus
      ``$VIRTUAL_ENV``) when they exist

    $HOME secrets (``~/.ssh``, ``~/.aws``, Keychain, browser profiles, …)
    stay kernel-denied regardless — see :func:`build_sbpl`.
    """
    env = base if base is not None else os.environ
    roots: list[str] = []
    if cmd:
        exe = shutil.which(str(cmd[0]))
        if exe:
            rp = os.path.realpath(exe)
            if not _covered_by_system_root(rp):
                roots.append(rp)
                parent = os.path.dirname(rp)
                if parent and not _covered_by_system_root(parent):
                    roots.append(parent)
    for spec in RUNTIME_ROOTS:
        path = os.path.expanduser(spec)
        if os.path.exists(path):
            roots.append(path)
    venv = env.get("VIRTUAL_ENV")
    if venv and os.path.isdir(venv):
        roots.append(venv)
    return _dedupe(roots)


# ------------------------------------------------------------------ wrapper env
def build_wrapper_env(policy: Policy, base: dict | None = None,
                      proxy_port: int | None = None,
                      keep_env: Iterable[str] = ()) -> dict:
    """Child environment: optional secret stripping + proxy wiring.

    *keep_env* names env vars that survive stripping even when they look like
    secrets — the selected profile's ``env_passthrough``, applied ONLY on
    explicit provider opt-in.
    """
    env = dict(base if base is not None else os.environ)
    if policy.strip_env:
        keep = set(keep_env or ())
        for key in list(env):
            if key in keep:
                continue
            if key in SECRET_ENV_KEYS or key.startswith(SECRET_ENV_PREFIXES):
                del env[key]
    if policy.mode == "off":
        # Strict-offline: seatbelt already denies all non-localhost outbound
        # TCP and no proxy runs; strip every proxy var so nothing dials a
        # stale proxy left in the ambient environment.
        for key in PROXY_ENV_KEYS:
            env.pop(key, None)
        return env
    if proxy_port is not None:
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        env["HTTP_PROXY"] = proxy_url
        env["HTTPS_PROXY"] = proxy_url
        env["http_proxy"] = proxy_url
        env["https_proxy"] = proxy_url
        env["ALL_PROXY"] = proxy_url
        env["all_proxy"] = proxy_url
        env["NO_PROXY"] = "localhost,127.0.0.1,::1"
        env["no_proxy"] = "localhost,127.0.0.1,::1"
        env["PUPPETEER_PROXY"] = proxy_url
        # Chromium/omp turn this into --proxy-bypass-list=<-loopback>, which
        # breaks localhost dev servers — never inherit it.
        env.pop("PUPPETEER_PROXY_BYPASS_LOOPBACK", None)
        env["AGENTGATOR_PROXY_PORT"] = str(proxy_port)
    return env


def _regex_escape_path(path: str) -> str:
    """Escape regex metacharacters that can appear in a filesystem path."""
    special = ".^$*+?[]{}()|\\"
    return "".join("\\" + c if c in special else c for c in path)


def _darwin_user_dir(name: str) -> str | None:
    """Resolve a DARWIN_USER_* directory via /usr/bin/getconf (None on failure)."""
    try:
        proc = subprocess.run(["/usr/bin/getconf", name],
                              capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    value = proc.stdout.strip()
    return os.path.realpath(value).rstrip("/") if value else None


def chrome_for_testing_dir(home: str | None = None) -> str:
    """The writable Chrome-for-Testing profile dir (personal Chrome stays denied)."""
    return os.path.join(home or os.path.expanduser("~"), *CHROME_FOR_TESTING_REL)


def build_scratch_env(scratch: str, policy: Policy) -> dict:
    """Create the per-run scratch tmp/cache tree; return the child-env vars.

    Keeps TMPDIR and the npm/pip/uv/bun/go module caches inside the run's
    scratch dir (removed on teardown) and turns off hub/telemetry chatter.
    """
    tmp_dir = os.path.join(scratch, "tmp")
    cache_root = os.path.join(scratch, "cache")
    os.makedirs(tmp_dir, exist_ok=True)
    caches = {}
    for name in SCRATCH_CACHE_DIRS:
        path = os.path.join(cache_root, name)
        os.makedirs(path, exist_ok=True)
        caches[name] = path
    return {
        "TMPDIR": tmp_dir + "/",
        "XDG_CACHE_HOME": cache_root,
        "npm_config_cache": caches["npm"],
        "PIP_CACHE_DIR": caches["pip"],
        "UV_CACHE_DIR": caches["uv"],
        "BUN_INSTALL_CACHE_DIR": caches["bun"],
        "GOMODCACHE": caches["gomod"],
        "HF_HUB_OFFLINE": "1",
        "DO_NOT_TRACK": "1",
        "AGENTGATOR_MODE": policy.mode,
    }


def _session_banner(agent: str, profile: str, work: str, mode: str,
                    proxy_port: int | None, strip_env: bool) -> str:
    """One-line stderr startup banner (stdout stays 100% pure for harnesses)."""
    proxy = f"(proxy :{proxy_port})" if proxy_port is not None else "(no proxy)"
    secrets = "secrets isolated" if strip_env else "secrets passthrough (opt-in)"
    return (f"[agentgator] {agent} | profile={profile} | cwd={work} | "
            f"net={mode} {proxy} | {secrets}")


def sandbox_exec_available() -> tuple[bool, str]:
    """Can we spawn a *new* sandbox-exec here? (False when nested in one.)"""
    exe = shutil.which("sandbox-exec")
    if not exe:
        return False, "sandbox-exec not found"
    try:
        proc = subprocess.run([exe, "-p", "(version 1)(allow default)", "/usr/bin/true"],
                              capture_output=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"sandbox-exec spawn failed: {exc}"
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip()
        return False, f"sandbox-exec refused to nest: {err or 'exit ' + str(proc.returncode)}"
    return True, "ok"


# ------------------------------------------------------------------ wrapper run
class WrapperRun:
    """Runs a command under seatbelt + egress proxy with clean teardown.

    Agent-agnostic by design: any binary can be wrapped. The egress log is
    tagged with the actual agent name (``agent=`` override → auto-matched
    profile name → command basename), the matching :class:`AgentProfile`
    grants its own state dirs/files, and runtime roots are auto-detected so
    arbitrary Node/Bun/Python/Rust/Go binaries execute cleanly.
    """

    def __init__(self, cmd: Sequence[str], policy: Policy,
                 work: str | None = None, agent_dir: str | None = None,
                 log_path: str | None = None, env: dict | None = None,
                 agent: str | None = None, profile: str = "auto",
                 allow_provider: bool = False,
                 custom_profiles: dict | None = None,
                 extra_read: Iterable[str] = (), extra_write: Iterable[str] = (),
                 allow_unsafe_cwd: bool = False, quiet: bool = False):
        if not cmd:
            raise ValueError("empty command")
        self.cmd = list(cmd)
        self.policy = policy
        self.work = os.path.realpath(work or os.getcwd())
        self.agent_dir = agent_dir or os.path.join(os.path.expanduser("~"), ".local", "state", "agentgator")
        self.log_path = log_path or os.path.join(self.agent_dir, "egress.jsonl")
        self.env = env
        self.agent = agent
        self.profile = profile or "auto"
        self.allow_provider = allow_provider
        self.custom_profiles = custom_profiles
        self.extra_read = list(extra_read)
        self.extra_write = list(extra_write)
        self.allow_unsafe_cwd = allow_unsafe_cwd
        self.quiet = quiet
        self.scratch: str | None = None
        self.proxy: EgressProxy | None = None
        self.proc: subprocess.Popen | None = None
        self.nested = False
        self._stop = threading.Event()

    # ------------------------------------------------------------------
    def _handle_signal(self, signum, frame):
        self._stop.set()
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
            except OSError:
                self.proc.terminate()

    def _resolve_agent(self):
        """(AgentProfile, egress-tag name) for this run."""
        from agentgator import profiles as agent_profiles

        registry = agent_profiles.builtin_profiles()
        if self.custom_profiles:
            registry.update(self.custom_profiles)
        binary = os.path.basename(self.cmd[0])
        profile_obj, matched = agent_profiles.resolve_profile(
            registry, self.profile, binary)
        if self.agent:
            agent_name = self.agent
        elif matched:
            agent_name = profile_obj.name
        else:
            agent_name = binary  # generic fallback: tag with the real binary
        return profile_obj, agent_name

    def run(self) -> int:
        # Safety guard: never sandbox the whole filesystem or $HOME as the
        # "workspace" — that is never what an agent run means.
        if not self.allow_unsafe_cwd:
            home = os.path.realpath(os.path.expanduser("~"))
            if self.work == home or self.work == "/":
                what = "$HOME" if self.work == home else "/"
                print(f"agentgator: refusing to run with workspace {self.work} "
                      f"(it is {what}); use a project directory, or pass "
                      f"allow_unsafe_cwd=True explicitly", file=sys.stderr)
                return 2
        try:
            os.makedirs(self.agent_dir, exist_ok=True)
        except PermissionError:
            fallback = os.path.join(tempfile.gettempdir(), "agentgator-state")
            print(f"agentgator: WARNING: cannot create {self.agent_dir}; "
                  f"using {fallback} instead", file=sys.stderr)
            self.agent_dir = fallback
            os.makedirs(fallback, exist_ok=True)
        self.scratch = tempfile.mkdtemp(prefix="agentgator-scratch-", dir=self.agent_dir)
        backend = None
        try:
            profile_obj, agent_name = self._resolve_agent()
            opt_in = bool(self.allow_provider or self.policy.allow_provider)
            policy = apply_profile(self.policy, profile_obj, allow_provider=opt_in)
            keep_env = tuple(profile_obj.env_passthrough) if opt_in else ()
            runtime_roots = detect_runtime_roots(self.cmd, base=self.env)

            if policy.allow_chrome_for_testing:
                # headless Chrome needs a writable profile dir; seatbelt cannot
                # create it (the parent Google/ dir is not writable in-sandbox)
                try:
                    os.makedirs(chrome_for_testing_dir(), exist_ok=True)
                except OSError as exc:
                    print(f"agentgator: WARNING: cannot create Chrome-for-Testing "
                          f"directory: {exc}", file=sys.stderr)

            port: int | None = None
            if policy.mode != "off":
                # mode=off: seatbelt already denies all non-localhost outbound
                # TCP; a proxy would add pure overhead (zero proxy env too).
                self.proxy = EgressProxy(policy, log_path=self.log_path,
                                         agent=agent_name, cwd=self.work)
                port = self.proxy.start()
            env = build_wrapper_env(policy, self.env, port, keep_env=keep_env)
            env.update(build_scratch_env(self.scratch, policy))

            backend = select_backend("auto")
            self.nested = not backend.kernel
            profile_path = None
            if backend.kernel:
                profile_text = build_sbpl(
                    policy, self.work, self.scratch, self.agent_dir,
                    proxy_port=port,
                    extra_read=self.extra_read + runtime_roots,
                    extra_write=self.extra_write)
                profile_path = os.path.join(self.scratch, "policy.sb")
                with open(profile_path, "w", encoding="utf-8") as fh:
                    fh.write(profile_text)
            else:
                _, why = SeatbeltBackend().is_available()
                print(f"agentgator: WARNING: kernel sandbox unavailable ({why}); "
                      f"enforcing egress proxy only", file=sys.stderr)

            argv, backend_env = backend.prepare(self.cmd, profile_path, self.work, env)
            env.update(backend_env)

            if not self.quiet:
                print(_session_banner(agent_name, profile_obj.name, self.work,
                                      policy.mode, port, policy.strip_env),
                      file=sys.stderr, flush=True)

            prev_term = signal.signal(signal.SIGTERM, self._handle_signal)
            prev_int = signal.signal(signal.SIGINT, self._handle_signal)
            try:
                self.proc = subprocess.Popen(argv, cwd=self.work, env=env,
                                             start_new_session=True)
                return self.proc.wait()
            finally:
                signal.signal(signal.SIGTERM, prev_term)
                signal.signal(signal.SIGINT, prev_int)
        finally:
            if self.proc and self.proc.poll() is None:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                    self.proc.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    self.proc.kill()
            if self.proxy is not None:
                self.proxy.stop()
                if not self.quiet:
                    summary = self.proxy.egress_summary()
                    if summary:
                        print(summary, file=sys.stderr)
            if backend is not None:
                try:
                    backend.cleanup()
                except Exception:  # noqa: BLE001 — teardown must never raise
                    pass
            if self.scratch and os.path.isdir(self.scratch):
                shutil.rmtree(self.scratch, ignore_errors=True)


def run_command(cmd: Sequence[str], policy: Policy, **kw) -> int:
    return WrapperRun(cmd, policy, **kw).run()