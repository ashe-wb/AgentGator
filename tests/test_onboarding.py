"""Pass-5 tests: explain / run --dry-run transparency, init + doctor
onboarding, packaging metadata, and personal-path hygiene.

Every test runs the real CLI surface (``agentgator.cli.main``) in-process with
stdout/stderr captured; the dry-run tests additionally run against a fake
$HOME to prove no state files are ever created.
"""
import contextlib
import glob
import io
import json
import os
import re
import shutil
import sys
import tempfile
import tomllib
import unittest
import unittest.mock as mock

from agentgator import cli
from agentgator.policy import Policy

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE_SECRET = "sk-FAKE-LEAK-CHECK-987654321"
FAKE_PAT = "ghp_FAKE1234567890abcdefghijklmnop"


def run_cli(argv):
    """Run cli.main(argv) in-process; return (rc, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class _FakeHome(unittest.TestCase):
    """Isolated $HOME (+ optional fake agent binaries on PATH)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agentgator-onboarding-")
        self.home = os.path.join(self.tmp, "home")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.home)
        os.makedirs(self.bin)
        patcher = mock.patch.dict(os.environ, {"HOME": self.home})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def fake_agent(self, name):
        path = os.path.join(self.bin, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(path, 0o755)
        return path

    def with_fake_path(self):
        patcher = mock.patch.dict(os.environ, {"PATH": self.bin})
        patcher.start()
        self.addCleanup(patcher.stop)


class TestExplain(_FakeHome):
    def test_human_output_shows_all_sections(self):
        rc, out, err = run_cli(["explain", "--", sys.executable, "-c", "print(1)"])
        self.assertEqual(rc, 0, err)
        for section in ("Backend & enforcement", "Command, agent & profile",
                        "Network policy", "Filesystem access",
                        "Environment stripping"):
            self.assertIn(section, out)
        self.assertIn("print(1)", out)  # the command is echoed
        backend = "seatbelt" if "seatbelt (macOS kernel)" in out else "proxy-only"
        self.assertIn(backend, out)
        # denied secrets are always listed
        for denied in (".ssh", ".aws", ".gnupg", "Keychains", "/Volumes"):
            self.assertIn(denied, out)

    def test_json_plan_shape(self):
        rc, out, err = run_cli(["explain", "--json", "--", sys.executable, "-c", "print(1)"])
        self.assertEqual(rc, 0, err)
        plan = json.loads(out)
        for key in ("command", "agent", "backend", "network", "filesystem",
                    "environment", "policy"):
            self.assertIn(key, plan)
        self.assertIn(plan["backend"]["name"], ("seatbelt", "proxy-only"))
        self.assertEqual(plan["backend"]["kernel"],
                         plan["backend"]["name"] == "seatbelt")
        self.assertIn("mode", plan["network"])
        self.assertIn("max_upload_bytes", plan["network"])
        self.assertEqual(plan["filesystem"]["always_denied_execs"],
                         ["/usr/bin/osascript", "/usr/bin/sudo", "/usr/bin/su"])
        self.assertIn(os.path.realpath(os.path.join(self.home, ".ssh")),
                      plan["filesystem"]["denied_secrets"])

    def test_show_sbpl_dumps_verbatim_profile(self):
        rc, out, err = run_cli(["explain", "--show-sbpl", "--",
                                sys.executable, "-c", "print(1)"])
        self.assertEqual(rc, 0, err)
        self.assertIn("(version 1)", out)
        self.assertIn("(deny file-read*)", out)
        self.assertIn("(deny network-outbound)", out)

    def test_provider_opt_in_lists_provider_domains(self):
        rc, out, err = run_cli(["explain", "--profile", "claude",
                                "--allow-provider", "--", "claude"])
        self.assertEqual(rc, 0, err)
        self.assertIn("api.anthropic.com", out)
        self.assertIn("provider opt-in   ON", out)

    def test_secret_values_never_appear(self):
        env_patch = mock.patch.dict(os.environ, {
            "OPENAI_API_KEY": FAKE_SECRET,
            "GITHUB_TOKEN": FAKE_PAT,
        })
        env_patch.start()
        self.addCleanup(env_patch.stop)
        # human text
        rc, out, _ = run_cli(["explain", "--", sys.executable, "-c", "print(1)"])
        self.assertEqual(rc, 0)
        self.assertNotIn(FAKE_SECRET, out)
        self.assertNotIn(FAKE_PAT, out)
        self.assertIn("OPENAI_API_KEY (present — will be stripped)", out)
        self.assertIn("GITHUB_TOKEN (present — will be stripped)", out)
        # JSON
        rc, out, _ = run_cli(["explain", "--json", "--",
                              sys.executable, "-c", "print(1)"])
        self.assertEqual(rc, 0)
        self.assertNotIn(FAKE_SECRET, out)
        self.assertNotIn(FAKE_PAT, out)
        plan = json.loads(out)
        self.assertIn("OPENAI_API_KEY", plan["environment"]["stripped_keys_present"])
        # the raw secret value is structurally absent from the plan
        self.assertNotIn(FAKE_SECRET, json.dumps(plan))

    def test_no_command_exits_2(self):
        rc, _out, err = run_cli(["explain"])
        self.assertEqual(rc, 2)
        self.assertIn("no command given", err)

    def test_unknown_profile_exits_2(self):
        rc, _out, err = run_cli(["explain", "--profile", "no-such-agent", "--", "true"])
        self.assertEqual(rc, 2)
        self.assertIn("unknown agent profile", err)


class TestDryRun(_FakeHome):
    def test_exit_zero_no_state_files_and_command_not_run(self):
        sentinel = os.path.join(self.tmp, "should-not-exist")
        log_path = os.path.join(self.tmp, "egress.jsonl")
        rc, out, err = run_cli([
            "run", "--dry-run", "--log", log_path, "--",
            "/bin/sh", "-c", f"echo pwned > {sentinel}",
        ])
        self.assertEqual(rc, 0, err)
        self.assertIn("pre-flight plan", out)
        # the wrapped command NEVER executed...
        self.assertFalse(os.path.exists(sentinel))
        # ...no egress log was created...
        self.assertFalse(os.path.exists(log_path))
        # ...and $HOME gained NOTHING (no .config, no .local state dirs)
        self.assertEqual(os.listdir(self.home), [])

    def test_dry_run_json(self):
        rc, out, err = run_cli(["run", "--dry-run", "--json", "--",
                                sys.executable, "-c", "print(1)"])
        self.assertEqual(rc, 0, err)
        plan = json.loads(out)
        self.assertEqual(plan["command"]["basename"], os.path.basename(sys.executable))
        self.assertNotIn("seatbelt_profile", plan)

    def test_dry_run_show_sbpl(self):
        rc, out, err = run_cli(["run", "--dry-run", "--show-sbpl", "--",
                                sys.executable, "-c", "print(1)"])
        self.assertEqual(rc, 0, err)
        self.assertIn("(version 1)", out)
        self.assertIn("(deny file-read*)", out)

    def test_dry_run_matches_explain_plan(self):
        """run --dry-run prints the exact same plan as explain."""
        argv = ["--preset", "python-dev", "--", sys.executable, "-c", "print(1)"]
        rc1, explain_out, _ = run_cli(["explain"] + argv)
        rc2, dry_out, _ = run_cli(["run", "--dry-run"] + argv)
        self.assertEqual((rc1, rc2), (0, 0))
        self.assertEqual(explain_out, dry_out)

    def test_dry_run_secret_values_never_appear(self):
        env_patch = mock.patch.dict(os.environ, {"OPENAI_API_KEY": FAKE_SECRET})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        rc, out, _ = run_cli(["run", "--dry-run", "--json", "--",
                              sys.executable, "-c", "print(1)"])
        self.assertEqual(rc, 0)
        self.assertNotIn(FAKE_SECRET, out)


class TestInit(_FakeHome):
    def test_writes_valid_toml_with_standard_llm_ports(self):
        out_path = os.path.join(self.tmp, "agentgator.toml")
        rc, _out, err = run_cli(["init", "--out", out_path, "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertTrue(os.path.exists(out_path))
        policy = Policy.from_toml_file(out_path)  # must parse cleanly
        self.assertEqual(policy.mode, "allowlist")
        for port in (11434, 1234, 8080, 8090, 8000):
            self.assertIn(port, policy.allow_ports)

    def test_refuses_overwrite_without_force(self):
        out_path = os.path.join(self.tmp, "agentgator.toml")
        rc, _out, err = run_cli(["init", "--out", out_path, "--yes"])
        self.assertEqual(rc, 0, err)
        first = read_text(out_path)
        rc, _out, err = run_cli(["init", "--out", out_path, "--yes"])
        self.assertNotEqual(rc, 0)
        self.assertIn("--force", err)
        self.assertEqual(read_text(out_path), first)

    def test_force_overwrites(self):
        out_path = os.path.join(self.tmp, "agentgator.toml")
        run_cli(["init", "--out", out_path, "--yes"])
        rc, _out, err = run_cli(["init", "--out", out_path, "--yes", "--force",
                                 "--chrome"])
        self.assertEqual(rc, 0, err)
        policy = Policy.from_toml_file(out_path)
        self.assertTrue(policy.allow_chrome_for_testing)

    def test_prints_aliases_without_touching_shell_rc(self):
        self.fake_agent("claude")
        self.fake_agent("omp")
        self.with_fake_path()
        zshrc = os.path.join(self.home, ".zshrc")
        with open(zshrc, "w", encoding="utf-8") as fh:
            fh.write("# sentinel — must never be modified\n")
        before = read_text(zshrc)
        out_path = os.path.join(self.tmp, "agentgator.toml")
        rc, out, err = run_cli(["init", "--out", out_path, "--yes"])
        self.assertEqual(rc, 0, err)
        # copy-paste aliases for exactly the detected agents
        self.assertIn("alias claude='agentgator run -- claude'", out)
        self.assertIn("alias omp='agentgator run -- omp'", out)
        # the one-line uninstall command
        self.assertIn("rm -rf ~/.config/agentgator ~/.local/state/agentgator", out)
        # the shell rc was NOT touched
        self.assertEqual(read_text(zshrc), before)

    def test_default_out_is_global_config(self):
        rc, _out, err = run_cli(["init", "--yes"])
        self.assertEqual(rc, 0, err)
        default = os.path.join(self.home, ".config", "agentgator", "agentgator.toml")
        self.assertTrue(os.path.exists(default))
        Policy.from_toml_file(default)  # parses cleanly

    def test_print_aliases_writes_nothing(self):
        self.fake_agent("aider")
        self.with_fake_path()
        rc, out, err = run_cli(["init", "--print-aliases"])
        self.assertEqual(rc, 0, err)
        self.assertIn("alias aider='agentgator run -- aider'", out)
        self.assertEqual(os.listdir(self.home), [])  # nothing written anywhere

    def test_detected_live_port_is_appended(self):
        """A live local LLM port beyond the standard set lands in allow_ports."""
        import socket
        import threading
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        if port in (11434, 1234, 8080, 8090, 8000):
            srv.close()
            self.skipTest("ephemeral port collided with a known LLM port")

        def accept_one():
            try:
                srv.accept()
            except OSError:
                pass

        threading.Thread(target=accept_one, daemon=True).start()
        # probe_llm_ports only knows the documented ports; patch one in
        from agentgator import onboarding
        original = dict(onboarding.LOCAL_LLM_PORTS)
        onboarding.LOCAL_LLM_PORTS[port] = "test-server"
        try:
            out_path = os.path.join(self.tmp, "agentgator.toml")
            rc, _out, err = run_cli(["init", "--out", out_path, "--yes"])
            self.assertEqual(rc, 0, err)
            policy = Policy.from_toml_file(out_path)
            self.assertIn(port, policy.allow_ports)
        finally:
            onboarding.LOCAL_LLM_PORTS.clear()
            onboarding.LOCAL_LLM_PORTS.update(original)
            srv.close()


class TestDoctor(_FakeHome):
    def test_clean_exit_zero_and_reports(self):
        rc, out, err = run_cli(["doctor"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Python", out)
        self.assertTrue("seatbelt" in out or "proxy-only" in out)
        self.assertIn("Policy source", out)
        self.assertIn("Agents on PATH", out)
        self.assertIn("Local LLM ports", out)
        self.assertIn("Egress log", out)
        self.assertIn("Next steps:", out)
        # doctor is read-only: nothing was created under $HOME
        self.assertEqual(os.listdir(self.home), [])

    def test_reports_explicit_policy_source(self):
        cfg = os.path.join(self.tmp, "agentgator.toml")
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write('mode = "audit"\n')
        rc, out, err = run_cli(["doctor", "--policy", cfg])
        self.assertEqual(rc, 0, err)
        self.assertIn(f"explicit: {cfg}", out)

    def test_broken_policy_warns_but_exits_zero(self):
        cfg = os.path.join(self.tmp, "broken.toml")
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write("this is not [ valid toml\n")
        rc, out, _err = run_cli(["doctor", "--policy", cfg])
        self.assertEqual(rc, 0)
        self.assertIn("WARNING: policy failed to parse", out)


class TestPackaging(unittest.TestCase):
    def test_pyproject_valid_with_entry_point(self):
        with open(os.path.join(REPO_ROOT, "pyproject.toml"), "rb") as fh:
            data = tomllib.load(fh)
        self.assertEqual(data["build-system"]["build-backend"],
                         "setuptools.build_meta")
        project = data["project"]
        self.assertEqual(project["name"], "agentgator")
        self.assertEqual(project["scripts"]["agentgator"], "agentgator.cli:main")
        self.assertEqual(project["requires-python"], ">=3.11")
        self.assertEqual(project["dependencies"], [])  # zero runtime deps
        self.assertEqual(project["license"], "MIT")

    def test_mit_license_present(self):
        with open(os.path.join(REPO_ROOT, "LICENSE"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("MIT License", text)
        self.assertIn("Permission is hereby granted", text)

    def test_entry_point_importable(self):
        from agentgator.cli import main  # agentgator.cli:main resolves
        self.assertTrue(callable(main))


class TestHygiene(unittest.TestCase):
    PERSONAL_HOME_RE = re.compile(
        r"/(?:Users|home)/(?!tester\b|alice\b|user\b|you\b)[A-Za-z0-9._-]+"
    )

    def test_no_personal_paths_in_repo(self):
        targets = sorted(
            glob.glob(os.path.join(REPO_ROOT, "agentgator", "**", "*.py"), recursive=True)
            + glob.glob(os.path.join(REPO_ROOT, "tests", "**", "*.py"), recursive=True)
        )
        targets = [p for p in targets if "__pycache__" not in p]
        targets.extend(
            os.path.join(REPO_ROOT, name)
            for name in ("README.md", "SECURITY.md", "pyproject.toml")
        )
        offenders = []
        for path in targets:
            with open(path, encoding="utf-8") as fh:
                m = self.PERSONAL_HOME_RE.search(fh.read())
                if m:
                    offenders.append(f"{os.path.relpath(path, REPO_ROOT)} ({m.group(0)})")
        self.assertEqual(offenders, [], f"personal paths found in: {offenders}")

    def test_console_demo_fixtures_use_generic_workspaces(self):
        with open(os.path.join(REPO_ROOT, "agentgator", "console.py"),
                  encoding="utf-8") as fh:
            text = fh.read()
        for generic in ("/workspace/web-app", "/workspace/api-service",
                        "/workspace/ml-lab", "/workspace/cli-tool"):
            self.assertIn(generic, text)

    def test_dist_is_gitignored(self):
        with open(os.path.join(REPO_ROOT, ".gitignore"), encoding="utf-8") as fh:
            lines = [line.strip() for line in fh]
        self.assertIn("dist/", lines)


if __name__ == "__main__":
    unittest.main()
