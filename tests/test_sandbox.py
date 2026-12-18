"""Milestone 3 tests: SBPL generation, wrapper env/run, verify self-test."""
import os
import shutil
import tempfile
import unittest

from agentgator.policy import Policy
from agentgator.sandbox import (
    build_sbpl,
    build_wrapper_env,
    run_command,
    sandbox_exec_available,
)
from agentgator.verify import FAIL, PASS, SKIP, run_verify


class TestSbplGeneration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agentgator-test-")
        self.work = os.path.join(self.tmp, "work")
        self.scratch = os.path.join(self.tmp, "scratch")
        self.agent = os.path.join(self.tmp, "agent")
        for d in (self.work, self.scratch, self.agent):
            os.makedirs(d, exist_ok=True)
        self.home = os.path.join(self.tmp, "home")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_explicit_sensitive_denials(self):
        profile = build_sbpl(Policy(), self.work, self.scratch, self.agent, home=self.home)
        self.assertIn(f'(deny file-read* (subpath "{self.home}/.ssh"))', profile)
        self.assertIn(f'(deny file-read* (subpath "{self.home}/.aws"))', profile)
        self.assertIn("Keychains", profile)
        self.assertIn("Google/Chrome", profile)
        self.assertIn('"/Volumes"', profile)
        self.assertIn("(deny appleevent-send)", profile)
        self.assertIn("(deny process-exec (literal \"/usr/bin/osascript\"))", profile)

    def test_layered_read_policy_pattern(self):
        # P0 (pass 3): the proven macOS layered read pattern — a blanket
        # (deny file-read*), then an (allow file-read* (literal "/") …) system
        # layer, then a $HOME deny, then the workspace re-allow. This ordering
        # is what avoids the dyld SIGABRT (rc=-6) the old require-not read
        # pattern produced under real non-nested verification.
        profile = build_sbpl(Policy(), self.work, self.scratch, self.agent, home=self.home)
        lines = profile.splitlines()
        i_deny = lines.index("(deny file-read*)")
        i_sys = next(i for i, l in enumerate(lines)
                     if l.startswith('(allow file-read* (literal "/")'))
        i_home = next(i for i, l in enumerate(lines)
                      if l.startswith(f'(deny file-read* (subpath "{self.home}")'))
        i_work = next(i for i, l in enumerate(lines)
                      if l.startswith(f'(allow file-read* (subpath "{os.path.realpath(self.work)}")'))
        self.assertLess(i_deny, i_sys)
        self.assertLess(i_sys, i_home)
        self.assertLess(i_home, i_work)
        # system roots + workspace are readable; /usr (not just /usr/bin) so
        # /usr/libexec and dyld helpers work.
        self.assertIn('"/System"', profile)
        self.assertIn('"/opt/homebrew"', profile)
        self.assertIn('"/usr"', profile)

    def test_sensitive_denies_come_after_work_allow(self):
        # Sensitive dirs must ALWAYS win even with a broad allow_read that
        # overlaps them: their deny lines are emitted after the workspace allow.
        profile = build_sbpl(Policy(allow_read=[self.home]),
                             self.work, self.scratch, self.agent, home=self.home)
        lines = profile.splitlines()
        i_work = next(i for i, l in enumerate(lines)
                      if l.startswith(f'(allow file-read* (subpath "{os.path.realpath(self.work)}")'))
        i_ssh = next(i for i, l in enumerate(lines)
                     if l.startswith(f'(deny file-read* (subpath "{self.home}/.ssh")'))
        self.assertLess(i_work, i_ssh)

    def test_usr_root_covers_libexec(self):
        from agentgator.sandbox import SYSTEM_READ_ROOTS
        self.assertIn("/usr", SYSTEM_READ_ROOTS)

    def test_allow_read_paths_included(self):
        p = Policy(allow_read=["/workspace/shared-config"])
        profile = build_sbpl(p, self.work, self.scratch, self.agent, home=self.home)
        self.assertIn('"/workspace/shared-config"', profile)

    def test_write_restriction(self):
        p = Policy(allow_write=["/tmp/aw-out"])
        profile = build_sbpl(p, self.work, self.scratch, self.agent, home=self.home)
        self.assertIn("(deny file-write* (require-not (require-any", profile)
        self.assertIn(f'(subpath "{os.path.realpath(self.work)}")', profile)
        self.assertIn('"/private/tmp"', profile)
        self.assertIn('"/private/tmp/aw-out"', profile)
        self.assertIn('"/dev"', profile)

    def test_network_rules(self):
        p = Policy(allow_ports=[11434, 8080])
        profile = build_sbpl(p, self.work, self.scratch, self.agent,
                             proxy_port=54321, home=self.home)
        self.assertIn("(deny network-outbound)", profile)
        # P0-1: macOS SBPL only accepts "*" or "localhost" in network rules.
        self.assertIn('"localhost:54321"', profile)
        self.assertIn('"localhost:11434"', profile)
        self.assertIn('"localhost:8080"', profile)
        # the chrome-test outbound wildcard must not appear unless enabled
        self.assertNotIn('(allow network-outbound (remote tcp "localhost:*"))', profile)

    def test_chrome_wildcard_when_enabled(self):
        p = Policy(allow_chrome_for_testing=True)
        profile = build_sbpl(p, self.work, self.scratch, self.agent, home=self.home)
        self.assertIn('"localhost:*"', profile)

    def test_network_rules_never_use_127_literal(self):
        # P0-1 regression: a literal 127.0.0.1 in any network rule makes
        # sandbox-exec reject the whole profile with rc=65.
        p = Policy(allow_ports=[11434], allow_chrome_for_testing=True)
        profile = build_sbpl(p, self.work, self.scratch, self.agent,
                             proxy_port=54321, home=self.home)
        net_lines = [ln for ln in profile.splitlines() if "network-" in ln]
        self.assertTrue(net_lines)
        for ln in net_lines:
            self.assertNotIn("127.0.0.1", ln)
        self.assertIn('(allow network-outbound (remote tcp "localhost:54321"))', profile)
        self.assertIn('(allow network-outbound (remote tcp "localhost:11434"))', profile)
        self.assertIn('(allow network-outbound (remote tcp "localhost:*"))', profile)
        self.assertIn('(allow network-inbound (local ip "localhost:*"))', profile)
        self.assertIn('(allow network-bind (local ip "localhost:*"))', profile)

    def test_unix_socket_and_metadata_allowed(self):
        # P0-1: DNS (mDNSResponder) and local IPC need unix-socket egress;
        # realpath()/stat() parent walks need metadata reads.
        profile = build_sbpl(Policy(), self.work, self.scratch, self.agent, home=self.home)
        self.assertIn("(allow network-outbound (remote unix-socket))", profile)
        self.assertIn("(allow file-read-metadata)", profile)

    def test_var_roots_in_read_roots(self):
        # P0-1: /private/var/{db,select,run} back dyld/OAH/system config.
        profile = build_sbpl(Policy(), self.work, self.scratch, self.agent, home=self.home)
        for root in ('"/private/var/db"', '"/private/var/select"', '"/private/var/run"'):
            self.assertIn(root, profile)

    def test_blocked_execs(self):
        p = Policy(blocked_execs=["/usr/bin/curl", "/bin/nc"])
        profile = build_sbpl(p, self.work, self.scratch, self.agent, home=self.home)
        self.assertIn('(deny process-exec (literal "/usr/bin/curl"))', profile)
        self.assertIn('(deny process-exec (literal "/bin/nc"))', profile)


class TestWrapperEnv(unittest.TestCase):
    def test_strips_secrets_keeps_basics(self):
        base = {"PATH": "/usr/bin", "HOME": "/tmp", "OPENAI_API_KEY": "sk-x",
                "AWS_SECRET_ACCESS_KEY": "aws", "GITHUB_TOKEN": "ghp_x",
                "AWS_ACCESS_KEY_ID": "AKIA", "MY_APP_VAR": "keep"}
        env = build_wrapper_env(Policy(strip_env=True), base=base, proxy_port=8899)
        for k in ("OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "AWS_ACCESS_KEY_ID"):
            self.assertNotIn(k, env)
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertEqual(env["MY_APP_VAR"], "keep")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:8899")

    def test_no_strip_keeps_secrets(self):
        base = {"OPENAI_API_KEY": "sk-x"}
        env = build_wrapper_env(Policy(strip_env=False), base=base)
        self.assertEqual(env["OPENAI_API_KEY"], "sk-x")


@unittest.skipIf(shutil.which("sandbox-exec") is None, "sandbox-exec missing")
class TestLiveSandbox(unittest.TestCase):
    """Kernel-level probes; skipped when nested inside another sandbox."""

    @classmethod
    def setUpClass(cls):
        cls.available, cls.why = sandbox_exec_available()

    def setUp(self):
        if not self.available:
            self.skipTest(f"nested sandbox ({self.why})")
        self.tmp = tempfile.mkdtemp(prefix="agentgator-live-")
        self.work = os.path.join(self.tmp, "work")
        os.makedirs(self.work)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, profile: str, argv: list[str], **kw):
        import subprocess
        import sys
        return subprocess.run(["sandbox-exec", "-p", profile] + argv,
                              capture_output=True, timeout=30, cwd=self.work, **kw)

    def test_profile_compiles_and_runs(self):
        profile = build_sbpl(Policy(mode="allowlist", allow_domains=["pypi.org"]),
                             self.work, self.tmp, self.tmp)
        proc = self._run(profile, ["/bin/echo", "sandboxed-ok"])
        self.assertEqual(proc.returncode, 0, proc.stderr.decode())
        self.assertIn(b"sandboxed-ok", proc.stdout)

    def test_blocks_ssh_read(self):
        profile = build_sbpl(Policy(), self.work, self.tmp, self.tmp)
        proc = self._run(profile, ["/bin/ls", os.path.expanduser("~/.ssh")])
        self.assertNotEqual(proc.returncode, 0)

    def test_blocks_write_outside(self):
        profile = build_sbpl(Policy(), self.work, self.tmp, self.tmp)
        outside = os.path.join(os.path.dirname(self.tmp), f"agentgator-outside-{os.getpid()}.txt")
        try:
            proc = self._run(profile, ["/usr/bin/touch", outside])
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(os.path.exists(outside))
        finally:
            if os.path.exists(outside):
                os.unlink(outside)

    def test_blocks_osascript(self):
        profile = build_sbpl(Policy(), self.work, self.tmp, self.tmp)
        proc = self._run(profile, ["/usr/bin/osascript", "-e", "return 1"])
        self.assertNotEqual(proc.returncode, 0)

    def test_blocks_outbound_tcp(self):
        import sys
        profile = build_sbpl(Policy(mode="off"), self.work, self.tmp, self.tmp)
        script = ("import socket;s=socket.socket();s.settimeout(3);"
                  "s.connect(('1.1.1.1',80))")
        proc = self._run(profile, [sys.executable, "-c", script])
        self.assertNotEqual(proc.returncode, 0)


class TestWrapperRun(unittest.TestCase):
    def test_run_command_end_to_end(self):
        tmp = tempfile.mkdtemp(prefix="agentgator-run-")
        work = os.path.join(tmp, "work")
        agent_dir = os.path.join(tmp, "agent")
        os.makedirs(work)
        try:
            env = dict(os.environ)
            env["OPENAI_API_KEY"] = "sk-should-not-leak"
            rc = run_command(
                ["/bin/sh", "-c", "echo hi > out.txt; env | grep -c OPENAI_API_KEY || true"],
                Policy(mode="allowlist", allow_domains=["pypi.org"]),
                work=work, agent_dir=agent_dir,
                log_path=os.path.join(agent_dir, "egress.jsonl"), env=env)
            self.assertEqual(rc, 0)
            with open(os.path.join(work, "out.txt"), encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "hi")
            # scratch dirs cleaned up
            leftovers = [d for d in os.listdir(agent_dir) if d.startswith("agentgator-scratch-")]
            self.assertEqual(leftovers, [])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestAgentResolutionAndRuntimeRoots(unittest.TestCase):
    """Auto binary/profile detection + runtime-root grants (pass-3 §2)."""

    def test_resolve_agent_auto_generic_for_unknown_binary(self):
        from agentgator.sandbox import WrapperRun
        wr = WrapperRun(["python3", "-c", "pass"], Policy(), agent_dir="/tmp/x")
        profile, name = wr._resolve_agent()
        self.assertEqual(profile.name, "generic")
        self.assertEqual(name, "python3")  # tagged with the real binary

    def test_resolve_agent_auto_matches_known_binary(self):
        from agentgator.sandbox import WrapperRun
        wr = WrapperRun(["claude"], Policy(), agent_dir="/tmp/x")
        profile, name = wr._resolve_agent()
        self.assertEqual(profile.name, "claude")
        self.assertEqual(name, "claude")

    def test_resolve_agent_explicit_override(self):
        from agentgator.sandbox import WrapperRun
        wr = WrapperRun(["python3"], Policy(), agent_dir="/tmp/x", agent="my-agent")
        _profile, name = wr._resolve_agent()
        self.assertEqual(name, "my-agent")

    def test_resolve_agent_custom_profile_override(self):
        from agentgator import profiles as ap
        from agentgator.sandbox import WrapperRun
        custom = {"myllm": ap.AgentProfile(name="myllm", binaries=["myllm"],
                                           state_dirs=["~/.myllm"])}
        wr = WrapperRun(["myllm"], Policy(), agent_dir="/tmp/x", custom_profiles=custom)
        profile, name = wr._resolve_agent()
        self.assertEqual(profile.name, "myllm")
        self.assertEqual(name, "myllm")

    def test_detect_runtime_roots_virtual_env(self):
        from agentgator.sandbox import detect_runtime_roots
        venv = tempfile.mkdtemp(prefix="aw-venv-")
        try:
            roots = detect_runtime_roots(["python3"], base={"VIRTUAL_ENV": venv})
            self.assertIn(venv, roots)
        finally:
            shutil.rmtree(venv, ignore_errors=True)

    def test_detect_runtime_roots_binary_outside_system(self):
        from agentgator.sandbox import detect_runtime_roots
        tmp = tempfile.mkdtemp(prefix="aw-bin-")
        try:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            fake = os.path.join(bindir, "myagent")
            with open(fake, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n")
            os.chmod(fake, 0o755)
            roots = detect_runtime_roots([fake], base={})
            self.assertIn(os.path.realpath(fake), roots)
            self.assertIn(os.path.realpath(bindir), roots)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_detect_runtime_roots_system_binary_not_granted(self):
        # A binary under a system root contributes no extra read grant of its
        # own (common user-space runtime roots may still be present).
        from agentgator.sandbox import detect_runtime_roots
        roots = detect_runtime_roots(["/bin/ls"], base={})
        self.assertNotIn("/bin/ls", roots)
        self.assertNotIn(os.path.realpath("/bin/ls"), roots)


class TestKernelProbeSandboxErrors(unittest.TestCase):
    """A sandbox-exec compile/apply failure must never PASS an expect_blocked probe."""

    def _probe(self, expect_blocked: bool, rc: int, stderr: bytes):
        import subprocess
        import unittest.mock

        from agentgator import verify
        from agentgator.verify import VerifyReport

        fake = subprocess.CompletedProcess(args=[], returncode=rc, stdout=b"", stderr=stderr)
        report = VerifyReport()
        with unittest.mock.patch.object(verify.subprocess, "run", return_value=fake):
            verify._kernel_probe(report, "test_probe", ["/bin/true"],
                                 expect_blocked=expect_blocked,
                                 profile="(version 1)(allow default)", cwd="/tmp")
        self.assertEqual(len(report.probes), 1)
        return report.probes[0]

    def test_compile_error_rc65_is_fail_even_when_blocked(self):
        probe = self._probe(
            True, 65,
            b"sandbox-exec: host must be * or localhost in network address\n"
            b'<input string>:21:25: (local ip "127.0.0.1:*")')
        self.assertEqual(probe.status, FAIL)
        self.assertIn("sandbox-exec error", probe.detail)

    def test_apply_error_is_fail(self):
        probe = self._probe(True, 71, b"sandbox-exec: sandbox_apply: Operation not permitted")
        self.assertEqual(probe.status, FAIL)

    def test_sandbox_stderr_without_rc65_is_fail(self):
        probe = self._probe(False, 3, b"sandbox-exec: profile compilation failed")
        self.assertEqual(probe.status, FAIL)

    def test_denied_execvp_counts_as_blocked(self):
        # The sandbox worked and denied the exec: a normal (blocked) outcome.
        probe = self._probe(
            True, 1,
            b"sandbox-exec: execvp() of '/usr/bin/osascript' failed: Operation not permitted")
        self.assertEqual(probe.status, PASS)

    def test_plain_block_passes(self):
        probe = self._probe(True, 1, b"ls: /root: Permission denied")
        self.assertEqual(probe.status, PASS)

    def test_success_when_unblocked_expected(self):
        probe = self._probe(False, 0, b"")
        self.assertEqual(probe.status, PASS)

    def test_signal_crash_is_fail_when_block_was_expected(self):
        # P0 (pass 3): a dyld/libc SIGABRT (rc=-6) is a broken sandbox, not a
        # successful block — exactly the kernel_control_read regression that
        # real non-nested verification caught.
        probe = self._probe(True, -6, b"")
        self.assertEqual(probe.status, FAIL)
        self.assertIn("signal crash", probe.detail)

    def test_signal_crash_is_fail_when_success_was_expected(self):
        probe = self._probe(False, -6, b"")
        self.assertEqual(probe.status, FAIL)
        self.assertIn("signal crash", probe.detail)

    def test_other_signal_is_fail_when_block_was_expected(self):
        # SIGKILL (rc=-9) is likewise not a clean deny.
        probe = self._probe(True, -9, b"")
        self.assertEqual(probe.status, FAIL)


class TestVerify(unittest.TestCase):
    def test_run_verify_probes(self):
        report = run_verify(Policy(mode="allowlist", allow_domains=["pypi.org"]))
        names = {p.name for p in report.probes}
        self.assertIn("proxy_blocks_exfil", names)
        self.assertIn("env_key_stripping", names)
        self.assertIn("kernel_read_deny", names)
        for probe in report.probes:
            self.assertIn(probe.status, (PASS, FAIL, SKIP))
        # exfil + env probes must pass regardless of nesting
        by_name = {p.name: p for p in report.probes}
        self.assertEqual(by_name["proxy_blocks_exfil"].status, PASS, by_name["proxy_blocks_exfil"].detail)
        self.assertEqual(by_name["env_key_stripping"].status, PASS)
        # kernel probes: PASS or graceful SKIP (never FAIL when nested)
        available, _ = sandbox_exec_available()
        for name in ("kernel_read_deny", "kernel_write_deny", "kernel_exec_deny",
                     "kernel_sudo_deny", "kernel_network_deny"):
            probe = by_name[name]
            if not available:
                self.assertEqual(probe.status, SKIP, f"{name}: {probe.detail}")
                self.assertIn("nested sandbox", probe.detail)
            else:
                self.assertEqual(probe.status, PASS, f"{name}: {probe.detail}")
        self.assertTrue(report.ok)

    def test_sudo_and_su_always_denied_in_sbpl(self):
        sbpl = build_sbpl(Policy(), "/tmp/work", "/tmp/scratch", "/tmp/state",
                          proxy_port=None, home="/Users/tester")
        self.assertIn('(deny process-exec (literal "/usr/bin/sudo"))', sbpl)
        self.assertIn('(deny process-exec (literal "/usr/bin/su"))', sbpl)
        self.assertIn('(deny process-exec (literal "/usr/bin/osascript"))', sbpl)

    def test_allow_write_implies_read_in_sbpl(self):
        extra = "/var/folders/zz/extra-write-dir"
        sbpl = build_sbpl(Policy(allow_write=[extra]), "/tmp/work", "/tmp/scratch",
                          "/tmp/state", proxy_port=None, home="/Users/tester")
        real_extra = os.path.realpath(extra)
        # Must appear in BOTH the file-read* layer and the file-write* layer.
        read_lines = [ln for ln in sbpl.splitlines() if ln.startswith("(allow file-read* ")]
        self.assertTrue(any(f'(subpath "{real_extra}")' in ln for ln in read_lines), sbpl)
        self.assertIn(f'(subpath "{real_extra}")', sbpl.split("(deny file-write*")[1])

    def test_keychain_mach_services_denied_in_sbpl(self):
        sbpl = build_sbpl(Policy(), "/tmp/work", "/tmp/scratch", "/tmp/state",
                          proxy_port=None, home="/Users/tester")
        self.assertIn('(global-name "com.apple.SecurityServer")', sbpl)
        self.assertIn('(global-name "com.apple.SecurityAgent")', sbpl)

    def test_table_renders(self):
        report = run_verify(Policy(mode="allowlist", allow_domains=["pypi.org"]))
        table = report.table()
        self.assertIn("PROBE", table)
        self.assertIn("STATUS", table)


if __name__ == "__main__":
    unittest.main()