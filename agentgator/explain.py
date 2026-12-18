"""Pre-flight transparency: the exact plan ``agentgator run`` would execute.

Both ``agentgator explain`` and ``agentgator run --dry-run`` render this plan.
Building a plan is strictly read-only: it never spawns the command, never
starts the egress proxy, and never creates state files (no scratch dirs, no
egress log, no config writes).

Secret *values* are never read into a plan — only the *names* of sensitive
env vars that are present in the caller's environment and would be stripped
(or explicitly kept via a profile's provider opt-in).
"""
from __future__ import annotations

import json
import os
import shutil
from typing import Iterable, Sequence

from agentgator.backends import SeatbeltBackend, select_backend
from agentgator.policy import Policy
from agentgator.profiles import GENERIC_NAME, apply_profile, builtin_profiles, resolve_profile
from agentgator.sandbox import (
    ALWAYS_BLOCKED_EXECS,
    CHROME_APP_PATH,
    CHROME_HOME_READ_SPECS,
    GIT_META_FILES,
    SENSITIVE_HOME_SUFFIXES,
    SECRET_ENV_KEYS,
    SECRET_ENV_PREFIXES,
    build_sbpl,
    chrome_for_testing_dir,
    detect_runtime_roots,
)


def _dedupe(paths: Iterable[str]) -> list[str]:
    seen: dict[str, None] = {}
    for p in paths:
        if p and p not in seen:
            seen[p] = None
    return list(seen)


def _rp(path: str) -> str:
    return os.path.realpath(os.path.expanduser(path))


def build_plan(cmd: Sequence[str], policy: Policy,
               work: str | None = None, agent: str | None = None,
               profile: str = "auto", allow_provider: bool = False,
               custom_profiles: dict | None = None,
               extra_read: Iterable[str] = (), extra_write: Iterable[str] = (),
               env: dict | None = None,
               policy_source: str = "built-in default",
               home: str | None = None,
               show_sbpl: bool = False) -> dict:
    """Compute the full transparency plan for wrapping *cmd*. Read-only.

    Mirrors exactly what :class:`agentgator.sandbox.WrapperRun` does at launch
    (profile resolution, provider opt-in, runtime-root detection, backend
    selection, env stripping) — minus every side effect.
    """
    env = dict(os.environ if env is None else env)
    home = home or os.path.expanduser("~")
    work = os.path.realpath(work or os.getcwd())
    cmd = list(cmd)
    if not cmd:
        raise ValueError("empty command")

    # --- agent + profile resolution (identical to WrapperRun._resolve_agent)
    registry = builtin_profiles()
    if custom_profiles:
        registry.update(custom_profiles)
    binary = os.path.basename(cmd[0])
    profile_obj, matched = resolve_profile(registry, profile, binary)
    if agent:
        agent_name = agent
    elif matched:
        agent_name = profile_obj.name
    else:
        agent_name = binary

    opt_in = bool(allow_provider or policy.allow_provider)
    final = apply_profile(policy, profile_obj, home=home, allow_provider=opt_in)
    keep_env = set(profile_obj.env_passthrough) if opt_in else set()

    resolved = shutil.which(cmd[0])
    resolved = os.path.realpath(resolved) if resolved else None
    runtime_roots = detect_runtime_roots(cmd, base=env)

    # --- backend selection (same probe as a real run; spawns nothing of the
    # user's command — at most the seatbelt availability probe)
    backend = select_backend("auto")
    if backend.kernel:
        backend_info: dict = {"name": backend.name, "kernel": True,
                              "detail": "seatbelt (macOS kernel)"}
    else:
        _ok, why = SeatbeltBackend().is_available()
        backend_info = {"name": backend.name, "kernel": False,
                        "detail": ("proxy-only (WARNING: no kernel isolation "
                                   "on this OS/nested sandbox)"),
                        "reason": why}

    # --- filesystem grants
    write_set = _dedupe([work]
                        + [_rp(p) for p in final.allow_write]
                        + [_rp(p) for p in extra_write])
    browser_ro: list[str] = []
    if final.allow_chrome_for_testing:
        # the dedicated Chrome-for-Testing profile dir is the only writable
        # Chrome location; personal Chrome stays kernel-denied.
        write_set = _dedupe(write_set + [chrome_for_testing_dir(home)])
        if os.path.exists(CHROME_APP_PATH):
            browser_ro.append(CHROME_APP_PATH)
        browser_ro += [os.path.join(home, spec) for spec in CHROME_HOME_READ_SPECS
                       if os.path.exists(os.path.join(home, spec))]
    write_lookup = set(write_set)
    read_only = _dedupe(list(runtime_roots)
                        + [_rp(p) for p in extra_read]
                        + browser_ro
                        + [_rp(p) for p in final.allow_read
                           if _rp(p) not in write_lookup])
    git_files = [os.path.join(home, spec) for spec in GIT_META_FILES
                 if os.path.exists(os.path.join(home, spec))]
    denied_secrets = ([_rp(os.path.join(home, spec))
                       for spec in SENSITIVE_HOME_SUFFIXES] + ["/Volumes"])
    blocked_execs = _dedupe([os.path.realpath(e) for e in final.blocked_execs])

    # --- environment stripping (names only — NEVER values)
    stripped_keys: list[str] = []
    kept_keys: list[str] = []
    if final.strip_env:
        for key in sorted(set(env)):
            if not (key in SECRET_ENV_KEYS or key.startswith(SECRET_ENV_PREFIXES)):
                continue
            (kept_keys if key in keep_env else stripped_keys).append(key)

    # --- the exact SBPL profile (placeholder scratch path; the live run
    # binds an ephemeral proxy port and adds its allow rule)
    sbpl_text: str | None = None
    if show_sbpl:
        agent_dir = os.path.join(home, ".local", "state", "agentgator")
        scratch_placeholder = os.path.join(agent_dir, "scratch")
        sbpl_text = build_sbpl(final, work, scratch_placeholder, agent_dir,
                               proxy_port=None,
                               extra_read=list(runtime_roots) + list(extra_read),
                               extra_write=list(extra_write), home=home)

    state_dirs, state_files = profile_obj.resolved_state_paths(home)
    return {
        "command": {
            "argv": cmd,
            "basename": binary,
            "resolved": resolved,
        },
        "agent": {
            "name": agent_name,
            "profile": profile_obj.name,
            "profile_source": profile_obj.source,
            "matched": matched,
            "allow_provider": opt_in,
            "provider_domains": list(profile_obj.provider_domains),
            "state_dirs": state_dirs,
            "state_files": state_files,
        },
        "backend": backend_info,
        "policy_source": policy_source,
        "network": {
            "mode": final.mode,
            "allow_domains": list(final.allow_domains),
            "deny_domains": list(final.deny_domains),
            "allow_ports": sorted(set(final.allow_ports)),
            "max_upload_bytes": final.max_upload_bytes,
        },
        "filesystem": {
            "read_write": write_set,
            "read_only": read_only,
            "read_only_files": git_files,
            "denied_secrets": denied_secrets,
            "blocked_execs": blocked_execs,
            "always_denied_execs": list(ALWAYS_BLOCKED_EXECS),
        },
        "environment": {
            "strip_env": bool(final.strip_env),
            "stripped_keys_present": stripped_keys,
            "kept_passthrough_present": kept_keys,
        },
        "policy": final.to_dict(),
    } | ({"seatbelt_profile": sbpl_text} if sbpl_text is not None else {})


# ------------------------------------------------------------------ rendering
def _fmt_list(items: Sequence[str]) -> str:
    return ", ".join(items) if items else "(none)"


def _add_list(lines: list[str], label: str, items: Sequence[str],
              empty: str = "(none)") -> None:
    """One `label: item` line per item; the first shares the label row."""
    if not items:
        lines.append(f"  {label:<18}{empty}")
        return
    lines.append(f"  {label:<18}{items[0]}")
    for item in items[1:]:
        lines.append(f"  {'':<18}{item}")


def render_plan_human(plan: dict) -> str:
    """The human-readable transparency plan (explain / run --dry-run)."""
    lines: list[str] = []
    lines.append("AgentGator pre-flight plan — nothing is executed, proxied, or written")
    lines.append("")

    backend = plan["backend"]
    lines.append("Backend & enforcement")
    lines.append(f"  {backend['detail']}")
    if not backend["kernel"] and backend.get("reason"):
        lines.append(f"  reason: {backend['reason']}")
    lines.append("")

    command, agent = plan["command"], plan["agent"]
    match_note = ("auto-matched" if agent["matched"]
                  else f"no profile match → {GENERIC_NAME} (zero-trust fallback)")
    lines.append("Command, agent & profile")
    lines.append(f"  command         {' '.join(command['argv'])}")
    lines.append(f"  resolved        {command['resolved'] or '(not found on PATH)'}")
    lines.append(f"  agent           {agent['name']}")
    lines.append(f"  profile         {agent['profile']} ({agent['profile_source']}, {match_note})")
    if agent["allow_provider"]:
        lines.append(f"  provider opt-in   ON → allowed domains: "
                     f"{_fmt_list(agent['provider_domains'])}")
    else:
        lines.append("  provider opt-in   off (provider domains denied, "
                     "provider env vars stripped)")
        if agent["provider_domains"]:
            lines.append(f"                    (--allow-provider would allow: "
                         f"{_fmt_list(agent['provider_domains'])})")
    lines.append("")

    network = plan["network"]
    lines.append("Network policy")
    lines.append(f"  mode              {network['mode']}")
    lines.append(f"  allowed domains   {_fmt_list(network['allow_domains'])}")
    lines.append(f"  denied domains    {_fmt_list(network['deny_domains'])}")
    lines.append(f"  localhost ports   "
                 f"{_fmt_list([str(p) for p in network['allow_ports']])}")
    lines.append(f"  max upload        {network['max_upload_bytes']:,} bytes")
    if network["mode"] != "off":
        lines.append("  egress proxy      127.0.0.1, ephemeral port bound at run time"
                     " (dry-run starts none)")
    lines.append("")

    fs = plan["filesystem"]
    lines.append("Filesystem access")
    _add_list(lines, "read-write:", fs["read_write"])
    _add_list(lines, "read-only:", fs["read_only"])
    _add_list(lines, "read-only files:", fs["read_only_files"],
              empty="(none — no git metadata files in $HOME)")
    _add_list(lines, "denied secrets:", fs["denied_secrets"])
    blocked = list(fs["blocked_execs"])
    always = fs["always_denied_execs"]
    lines.append(f"  blocked execs     {_fmt_list(always + blocked)}")
    lines.append(f"                    ({', '.join(always)} always denied by every profile;"
                 f" the rest come from the policy)")
    lines.append("")

    environment = plan["environment"]
    lines.append("Environment stripping")
    if not environment["strip_env"]:
        lines.append("  strip_env = false — sensitive env vars pass through to the agent")
    elif not environment["stripped_keys_present"] and not environment["kept_passthrough_present"]:
        lines.append("  (no sensitive env vars present in this shell — nothing to strip)")
    else:
        for key in environment["stripped_keys_present"]:
            lines.append(f"  {key} (present — will be stripped)")
        for key in environment["kept_passthrough_present"]:
            lines.append(f"  {key} (present — kept: {agent['profile']} provider opt-in)")
    lines.append("")

    if "seatbelt_profile" in plan:
        lines.append("Seatbelt profile (verbatim)")
        lines.append("  note: the per-run scratch dir is a placeholder; the live run")
        lines.append("  binds the egress proxy to an ephemeral 127.0.0.1 port and")
        lines.append("  adds its localhost allow rule")
        lines.append("")
        lines.append(plan["seatbelt_profile"].rstrip("\n"))
        lines.append("")

    return "\n".join(lines)


def render_plan_json(plan: dict) -> str:
    """Machine-readable plan. Secret VALUES are structurally absent."""
    return json.dumps(plan, indent=2)
