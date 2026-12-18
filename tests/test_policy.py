"""Milestone 1 tests: policy loader, domain matcher, presets, allowlist converters."""
import os
import tempfile
import unittest

from agentgator.policy import (
    DEFAULT_MAX_UPLOAD_BYTES,
    DomainMatcher,
    Policy,
    is_ip_literal,
    normalize_host,
    policy_from_allowlist_text,
    policy_to_allowlist_text,
)
from agentgator.presets import PRESET_NAMES, compose_presets

REAL_ALLOWLIST = os.environ.get("AGENTGATOR_TEST_ALLOWLIST", "")


class TestNormalize(unittest.TestCase):
    def test_lowercase_and_trailing_dot(self):
        self.assertEqual(normalize_host("WWW.Example.COM."), "www.example.com")

    def test_idn_punycode(self):
        self.assertEqual(normalize_host("münchen.de"), "xn--mnchen-3ya.de")
        self.assertEqual(normalize_host("XN--MNCHEN-3YA.de"), "xn--mnchen-3ya.de")

    def test_invalid_and_empty(self):
        for bad in ["", "   ", "ex_ample.com", "-bad.com", "bad-.com", ".", "ex..com", "a" * 64 + ".com"]:
            self.assertIsNone(normalize_host(bad), bad)
        self.assertIsNone(normalize_host(None))
        self.assertIsNone(normalize_host(42))

    def test_ip_literals(self):
        self.assertTrue(is_ip_literal("8.8.8.8"))
        self.assertTrue(is_ip_literal("::1"))
        self.assertTrue(is_ip_literal("2001:db8::1"))
        self.assertFalse(is_ip_literal("example.com"))
        self.assertFalse(is_ip_literal("8.8.8.8.8"))

    def test_ipv6_literals(self):
        # P0-3: IPv6 literals normalize to canonical compressed form.
        self.assertEqual(normalize_host("::1"), "::1")
        self.assertEqual(normalize_host("[::1]"), "::1")
        self.assertEqual(normalize_host("2001:DB8::1"), "2001:db8::1")
        self.assertEqual(normalize_host("[2001:db8::1]"), "2001:db8::1")
        self.assertEqual(normalize_host("::ffff:127.0.0.1"), "::ffff:127.0.0.1")
        self.assertEqual(normalize_host("127.0.0.1."), "127.0.0.1")

    def test_ipv6_invalid_rejected(self):
        for bad in ["[", "[]", "[::1", ":::", "x::y"]:
            self.assertIsNone(normalize_host(bad), bad)


class TestDomainMatcher(unittest.TestCase):
    def test_exact_match_only(self):
        m = DomainMatcher()
        m.add_allow("example.com")
        self.assertTrue(m.is_allowed("example.com"))
        self.assertTrue(m.is_allowed("EXAMPLE.com"))
        self.assertFalse(m.is_allowed("sub.example.com"))
        self.assertFalse(m.is_allowed("notexample.com"))
        self.assertFalse(m.is_allowed("example.com.evil.net"))

    def test_apex_and_subdomain_wildcard(self):
        m = DomainMatcher()
        m.add_allow(".example.com")
        self.assertTrue(m.is_allowed("example.com"))
        self.assertTrue(m.is_allowed("a.example.com"))
        self.assertTrue(m.is_allowed("deep.sub.example.com"))
        self.assertFalse(m.is_allowed("notexample.com"))
        self.assertFalse(m.is_allowed("example.comx"))

    def test_deny_overrides_allow(self):
        m = DomainMatcher()
        m.add_allow(".github.com")
        m.add_deny("secret.github.com")
        self.assertTrue(m.is_allowed("api.github.com"))
        self.assertFalse(m.decide("secret.github.com"))
        self.assertTrue(m.is_denied("secret.github.com"))

    def test_invalid_entries_rejected(self):
        m = DomainMatcher()
        self.assertFalse(m.add_allow("ex_ample.com"))
        self.assertFalse(m.add_allow(""))
        self.assertFalse(m.add_deny("   "))
        self.assertEqual(m.allow, set())
        self.assertFalse(m.is_allowed(None))
        self.assertFalse(m.is_allowed("ex_ample.com"))

    def test_ip_literal_needs_exact_entry(self):
        m = DomainMatcher()
        m.add_allow("8.8.8.8")
        self.assertTrue(m.is_allowed("8.8.8.8"))
        self.assertFalse(m.is_allowed("9.9.9.9"))
        m2 = DomainMatcher()
        m2.add_allow(".8.8.8.8")  # weird but must not become a wildcard
        self.assertFalse(m2.is_allowed("1.8.8.8"))


class TestPolicy(unittest.TestCase):
    def test_defaults(self):
        p = Policy()
        self.assertEqual(p.mode, "allowlist")
        self.assertEqual(p.max_upload_bytes, DEFAULT_MAX_UPLOAD_BYTES)
        self.assertTrue(p.strip_env)
        self.assertFalse(p.allow_chrome_for_testing)

    def test_allow_provider_field(self):
        # Pass 3: allow_provider is an explicit opt-in, default False (deny).
        self.assertFalse(Policy().allow_provider)
        p2 = Policy(allow_provider=True)
        self.assertTrue(p2.allow_provider)
        # survives to_dict / clone round-trip
        self.assertTrue(p2.to_dict()["allow_provider"])
        self.assertTrue(p2.clone().allow_provider)
        # loads from TOML
        self.assertTrue(Policy.from_toml_text("allow_provider = true\n").allow_provider)

    def test_invalid_mode(self):
        with self.assertRaises(ValueError):
            Policy(mode="banana")

    def test_toml_loader_full(self):
        text = """
mode = "audit"
presets = ["python-dev"]
allow_domains = ["example.com", ".internal.corp"]
deny_domains = ["evil.com"]
allow_ports = [5173, 8080]
allow_read = ["/workspace/data"]
allow_write = ["/tmp/aw"]
blocked_execs = ["/usr/bin/osascript"]
strip_env = true
max_upload_bytes = 1000
allow_chrome_for_testing = true
"""
        p = Policy.from_toml_text(text)
        self.assertEqual(p.mode, "audit")
        self.assertEqual(p.max_upload_bytes, 1000)
        self.assertTrue(p.allow_chrome_for_testing)
        self.assertIn("/workspace/data", p.allow_read)
        self.assertIn("/usr/bin/osascript", p.blocked_execs)
        # preset composition underneath explicit settings
        self.assertIn("pypi.org", p.allow_domains)
        self.assertIn("example.com", p.allow_domains)
        self.assertIn(5173, p.allow_ports)

    def test_toml_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as fh:
            fh.write('mode = "off"\nallow_domains = ["a.com"]\n')
            path = fh.name
        try:
            p = Policy.from_toml_file(path)
            self.assertEqual(p.mode, "off")
            self.assertEqual(p.allow_domains, ["a.com"])
        finally:
            os.unlink(path)

    def test_toml_bad_mode(self):
        with self.assertRaises(ValueError):
            Policy.from_toml_text('mode = "nope"\n')

    def test_deny_precedence_through_policy(self):
        p = Policy(
            allow_domains=[".github.com", "api.github.com"],
            deny_domains=["gist.github.com"],
        )
        self.assertTrue(p.is_host_allowed("x.github.com"))
        self.assertFalse(p.is_host_allowed("raw.githubusercontent.com"))  # different apex, not a subdomain
        self.assertFalse(p.is_host_allowed("gist.github.com"))

    def test_host_allowlist_with_ip(self):
        p = Policy(allow_domains=["8.8.8.8", ".example.com"])
        self.assertTrue(p.is_host_allowed("8.8.8.8"))
        self.assertFalse(p.is_host_allowed("8.8.8.9"))
        self.assertTrue(p.is_host_allowed("x.example.com"))


class TestPresets(unittest.TestCase):
    def test_all_presets_compose(self):
        p = compose_presets(list(PRESET_NAMES))
        self.assertIn("pypi.org", p.allow_domains)
        self.assertIn("registry.npmjs.org", p.allow_domains)
        self.assertIn("crates.io", p.allow_domains)
        self.assertIn("proxy.golang.org", p.allow_domains)
        self.assertIn("github.com", p.allow_domains)
        self.assertTrue(p.allow_chrome_for_testing)
        self.assertIn(11434, p.allow_ports)

    def test_strict_offline_blocks_everything(self):
        p = compose_presets(["strict-offline"])
        self.assertFalse(p.is_host_allowed("pypi.org"))
        self.assertFalse(p.is_host_allowed("github.com"))

    def test_unknown_preset(self):
        with self.assertRaises(ValueError):
            compose_presets(["nope-dev"])

    def test_composition_deterministic_and_union(self):
        a = compose_presets(["python-dev", "github"])
        b = compose_presets(["github", "python-dev"])
        self.assertEqual(sorted(a.allow_domains), sorted(b.allow_domains))
        self.assertEqual(len(a.allow_domains), len(set(a.allow_domains)))

    def test_explicit_scalars_win_over_presets(self):
        # P1-7: presets are a fallback only; explicit values are never clobbered.
        p = Policy.from_dict({"presets": ["python-dev"], "max_upload_bytes": 20_000_000})
        self.assertEqual(p.max_upload_bytes, 20_000_000)
        p2 = Policy.from_dict({"presets": ["browser-qa"], "allow_chrome_for_testing": False})
        self.assertFalse(p2.allow_chrome_for_testing)
        p3 = Policy.from_dict({"presets": ["browser-qa"], "strip_env": False})
        self.assertFalse(p3.strip_env)
        p4 = Policy.from_dict({"presets": ["strict-offline"], "mode": "audit"})
        self.assertEqual(p4.mode, "audit")

    def test_preset_scalars_apply_when_not_explicit(self):
        p = Policy.from_dict({"presets": ["browser-qa"]})
        self.assertTrue(p.allow_chrome_for_testing)
        self.assertEqual(p.max_upload_bytes, DEFAULT_MAX_UPLOAD_BYTES)
        # lists still union with the preset's lists
        p2 = Policy.from_dict({"presets": ["python-dev"], "allow_domains": ["example.com"]})
        self.assertIn("pypi.org", p2.allow_domains)
        self.assertIn("example.com", p2.allow_domains)


class TestAllowlistConverters(unittest.TestCase):
    def test_roundtrip(self):
        policy = Policy(
            allow_domains=["pypi.org", ".github.com", "files.pythonhosted.org"],
            deny_domains=["evil.com"],
        )
        text = policy_to_allowlist_text(policy)
        back = policy_from_allowlist_text(text)
        self.assertEqual(sorted(back.allow_domains), sorted(policy.allow_domains))
        self.assertEqual(sorted(back.deny_domains), sorted(policy.deny_domains))

    def test_header_uses_agentgator_naming(self):
        # Pass 3 §4: user-facing copy uses "AgentGator allowlist format",
        # never the legacy "agent-safe" naming.
        text = policy_to_allowlist_text(Policy())
        self.assertIn("AgentGator allowlist format", text)
        self.assertNotIn("agent-safe", text.lower())
        self.assertNotIn("legacy", text.lower())

    def test_real_allowlist_parsing(self):
        if not (REAL_ALLOWLIST and os.path.exists(REAL_ALLOWLIST)):
            self.skipTest("real allowlist not present")
        with open(REAL_ALLOWLIST, encoding="utf-8") as fh:
            text = fh.read()
        p = policy_from_allowlist_text(text)
        self.assertIn("pypi.org", p.allow_domains)
        self.assertIn("github.com", p.allow_domains)
        self.assertIn("registry.npmjs.org", p.allow_domains)
        self.assertTrue(p.is_host_allowed("pypi.org"))
        self.assertTrue(p.is_host_allowed("github.com"))
        self.assertFalse(p.is_host_allowed("evil.com"))
        # comments are not domains
        self.assertFalse(any(line.startswith("#") for line in p.allow_domains))
        # re-export and re-parse is stable
        again = policy_from_allowlist_text(policy_to_allowlist_text(p))
        self.assertEqual(sorted(again.allow_domains), sorted(p.allow_domains))

    def test_comments_and_blank_lines_ignored(self):
        text = "# comment\n\n  \npypi.org\n# another\n"
        p = policy_from_allowlist_text(text)
        self.assertEqual(p.allow_domains, ["pypi.org"])

    def test_deny_section(self):
        text = "good.com\n# deny: bad.com\n"
        p = policy_from_allowlist_text(text)
        self.assertEqual(p.allow_domains, ["good.com"])
        self.assertEqual(p.deny_domains, ["bad.com"])
        self.assertFalse(p.is_host_allowed("bad.com"))


if __name__ == "__main__":
    unittest.main()