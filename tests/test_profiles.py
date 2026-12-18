"""Pass-3 tests: declarative agent profile registry, TOML [agents.*], provider opt-in."""
import os
import tempfile
import unittest

from agentgator import profiles as ap
from agentgator.policy import Policy
from agentgator.sandbox import build_wrapper_env


class TestBuiltinProfiles(unittest.TestCase):
    def test_all_expected_agents_present(self):
        reg = ap.builtin_profiles()
        for name in ("claude", "codex", "aider", "opencode", "gemini",
                     "goose", "omp", "pi", "generic"):
            self.assertIn(name, reg)

    def test_generic_is_strict_zero_trust(self):
        g = ap.builtin_profiles()["generic"]
        self.assertEqual(g.state_dirs, [])
        self.assertEqual(g.state_files, [])
        self.assertEqual(g.provider_domains, [])
        self.assertEqual(g.env_passthrough, [])
        self.assertEqual(g.binaries, [])

    def test_builtin_profiles_are_copies(self):
        a = ap.builtin_profiles()
        a["claude"].state_dirs.append("MUTATED")
        b = ap.builtin_profiles()
        self.assertNotIn("MUTATED", b["claude"].state_dirs)


class TestMatchProfile(unittest.TestCase):
    def test_known_binaries_auto_match(self):
        reg = ap.builtin_profiles()
        cases = {
            "claude": "claude", "codex": "codex", "aider": "aider",
            "opencode": "opencode", "gemini": "gemini", "goose": "goose",
            "omp": "omp", "pi": "pi",
        }
        for binary, expected in cases.items():
            self.assertEqual(ap.match_profile(binary, reg).name, expected, binary)

    def test_path_basename_is_used(self):
        reg = ap.builtin_profiles()
        self.assertEqual(ap.match_profile("/usr/local/bin/claude", reg).name, "claude")

    def test_case_insensitive(self):
        reg = ap.builtin_profiles()
        self.assertEqual(ap.match_profile("Claude", reg).name, "claude")

    def test_unknown_binary_falls_back_to_generic(self):
        reg = ap.builtin_profiles()
        for unknown in ("python3", "my-custom-agent", "node", "bash", ""):
            self.assertEqual(ap.match_profile(unknown, reg).name, "generic", unknown)

    def test_resolve_profile_auto(self):
        reg = ap.builtin_profiles()
        profile, matched = ap.resolve_profile(reg, "auto", "claude")
        self.assertEqual(profile.name, "claude")
        self.assertTrue(matched)
        profile, matched = ap.resolve_profile(reg, "auto", "python3")
        self.assertEqual(profile.name, "generic")
        self.assertFalse(matched)

    def test_resolve_profile_explicit_generic(self):
        reg = ap.builtin_profiles()
        profile, matched = ap.resolve_profile(reg, "generic", "claude")
        self.assertEqual(profile.name, "generic")
        self.assertFalse(matched)

    def test_resolve_profile_unknown_raises(self):
        reg = ap.builtin_profiles()
        with self.assertRaises(ValueError):
            ap.resolve_profile(reg, "no-such-agent", "claude")


class TestCustomTomlProfiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aw-profiles-")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, text):
        path = os.path.join(self.tmp, "agentgator.toml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_load_custom_agent(self):
        path = self._write("""
mode = "allowlist"

[agents.myllm]
binaries = ["myllm"]
state_dirs = ["~/.myllm"]
state_files = ["~/.myllm.json"]
provider_domains = ["api.myllm.example"]
env_passthrough = ["MYLLM_API_KEY"]
""")
        custom = ap.load_custom_profiles(path)
        self.assertIn("myllm", custom)
        self.assertEqual(custom["myllm"].binaries, ["myllm"])
        self.assertEqual(custom["myllm"].state_dirs, ["~/.myllm"])
        self.assertEqual(custom["myllm"].provider_domains, ["api.myllm.example"])
        self.assertEqual(custom["myllm"].env_passthrough, ["MYLLM_API_KEY"])
        self.assertEqual(custom["myllm"].source, "custom")

    def test_registry_merges_custom_and_builtin(self):
        path = self._write("""
[agents.myllm]
binaries = ["myllm"]
""")
        reg = ap.load_registry(path)
        self.assertIn("myllm", reg)      # custom added
        self.assertIn("claude", reg)     # builtins intact
        self.assertEqual(reg["myllm"].source, "custom")
        self.assertEqual(reg["claude"].source, "builtin")

    def test_custom_overrides_builtin(self):
        path = self._write("""
[agents.claude]
binaries = ["claude"]
state_dirs = ["~/.claude-custom"]
""")
        reg = ap.load_registry(path)
        # same name replaces the built-in entirely
        self.assertEqual(reg["claude"].state_dirs, ["~/.claude-custom"])
        self.assertEqual(reg["claude"].state_files, [])  # builtin's gone
        self.assertEqual(reg["claude"].source, "custom")

    def test_missing_policy_file_yields_builtins(self):
        reg = ap.load_registry(os.path.join(self.tmp, "nope.toml"))
        self.assertIn("claude", reg)
        self.assertEqual(len(reg), len(ap.builtin_profiles()))

    def test_none_policy_file_yields_builtins(self):
        reg = ap.load_registry(None)
        self.assertEqual(len(reg), len(ap.builtin_profiles()))

    def test_custom_agent_auto_matches(self):
        path = self._write("""
[agents.myllm]
binaries = ["myllm"]
""")
        reg = ap.load_registry(path)
        self.assertEqual(ap.match_profile("myllm", reg).name, "myllm")


class TestApplyProfileAndProviderOptIn(unittest.TestCase):
    def setUp(self):
        self.claude = ap.builtin_profiles()["claude"]

    def test_state_paths_granted_read_write(self):
        p = ap.apply_profile(Policy(), self.claude, home="/fake")
        self.assertIn("/fake/.claude", p.allow_read)
        self.assertIn("/fake/.claude", p.allow_write)
        self.assertIn("/fake/.claude.json", p.allow_read)
        self.assertIn("/fake/.claude.json", p.allow_write)

    def test_provider_domains_denied_by_default(self):
        p = ap.apply_profile(Policy(), self.claude, home="/fake", allow_provider=False)
        self.assertNotIn("api.anthropic.com", p.allow_domains)
        self.assertEqual(p.allow_domains, [])

    def test_provider_domains_added_only_on_optin(self):
        p = ap.apply_profile(Policy(), self.claude, home="/fake", allow_provider=True)
        self.assertIn("api.anthropic.com", p.allow_domains)

    def test_apply_profile_does_not_mutate_input(self):
        base = Policy()
        ap.apply_profile(base, self.claude, home="/fake", allow_provider=True)
        self.assertEqual(base.allow_domains, [])
        self.assertEqual(base.allow_read, [])

    def test_policy_allow_provider_toml_field(self):
        p = Policy.from_toml_text("allow_provider = true\n")
        self.assertTrue(p.allow_provider)
        p2 = Policy.from_toml_text("allow_provider = false\n")
        self.assertFalse(p2.allow_provider)
        p3 = Policy()
        self.assertFalse(p3.allow_provider)  # default deny

    def test_generic_profile_grants_nothing(self):
        g = ap.builtin_profiles()["generic"]
        p = ap.apply_profile(Policy(), g, home="/fake", allow_provider=True)
        # even with opt-in, generic has no provider domains / state
        self.assertEqual(p.allow_domains, [])
        self.assertEqual(p.allow_read, [])
        self.assertEqual(p.allow_write, [])


class TestEnvPassthroughOptIn(unittest.TestCase):
    FAKE_ENV = {
        "PATH": "/usr/bin",
        "ANTHROPIC_API_KEY": "sk-ant-fake",
        "OPENAI_API_KEY": "sk-openai-fake",
        "GITHUB_TOKEN": "ghp_fake",
    }

    def test_secrets_stripped_by_default(self):
        env = build_wrapper_env(Policy(strip_env=True), base=dict(self.FAKE_ENV),
                                keep_env=())
        self.assertNotIn("ANTHROPIC_API_KEY", env)
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertNotIn("GITHUB_TOKEN", env)
        self.assertIn("PATH", env)

    def test_passthrough_kept_only_when_explicit(self):
        env = build_wrapper_env(Policy(strip_env=True), base=dict(self.FAKE_ENV),
                                keep_env=("ANTHROPIC_API_KEY",))
        self.assertIn("ANTHROPIC_API_KEY", env)   # explicit opt-in
        self.assertNotIn("OPENAI_API_KEY", env)   # still stripped
        self.assertNotIn("GITHUB_TOKEN", env)

    def test_profile_env_passthrough_used_on_optin(self):
        # Wiring check: a profile's env_passthrough is what build_wrapper_env keeps.
        claude = ap.builtin_profiles()["claude"]
        self.assertIn("ANTHROPIC_API_KEY", claude.env_passthrough)
        env = build_wrapper_env(Policy(strip_env=True), base=dict(self.FAKE_ENV),
                                keep_env=tuple(claude.env_passthrough))
        self.assertIn("ANTHROPIC_API_KEY", env)


class TestProfilesCLI(unittest.TestCase):
    def test_profiles_command_lists_all(self):
        from agentgator.cli import main
        # capture stdout
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["profiles"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        for name in ("claude", "codex", "aider", "opencode", "gemini",
                     "goose", "omp", "pi", "generic"):
            self.assertIn(name, out)
        self.assertIn("opt-in", out.lower())

    def test_profiles_command_with_custom_policy(self):
        from agentgator.cli import main
        import io
        from contextlib import redirect_stdout
        tmp = tempfile.mkdtemp(prefix="aw-cli-")
        try:
            path = os.path.join(tmp, "agentgator.toml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write('[agents.myllm]\nbinaries = ["myllm"]\n')
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["profiles", "--policy", path])
            self.assertEqual(rc, 0)
            self.assertIn("myllm", buf.getvalue())
        finally:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()