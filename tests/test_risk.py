"""Milestone 2 tests: multi-signal risk scorer (adversarial cases)."""
import unittest

from agentgator.risk import HistoryState, score_event, shannon_entropy


def ev(**kw):
    base = {"ts": "2026-12-11T00:44:34-0500", "host": "example.com", "port": 443,
            "url": "https://example.com/", "method": "GET", "bytes_up": 0, "bytes_down": 0}
    base.update(kw)
    return base


class TestEntropy(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0)
        self.assertGreater(shannon_entropy("a1b2c3d4e5f6g7h8"), shannon_entropy("aaaaaaaabbbbbbbb"))


class TestStaticSignals(unittest.TestCase):
    def test_clean_event_is_low(self):
        r = score_event(ev())
        self.assertEqual(r["level"], "LOW")
        self.assertEqual(r["reasons"], [])
        self.assertLessEqual(r["score"], 24)

    def test_dns_tunneling_label(self):
        r = score_event(ev(host="a1b2c3d4e5f6g7h8i9.tunnel.example.com",
                           url="https://a1b2c3d4e5f6g7h8i9.tunnel.example.com/"))
        self.assertIn("dns_tunneling_label", r["reasons"])
        self.assertGreaterEqual(r["score"], 45)

    def test_high_entropy_url_segment(self):
        seg = "quj8Zk1LmQ9XvT2WnR7YpA4SdF6GhJ0b"  # 32 random-ish chars
        r = score_event(ev(url=f"https://example.com/api/{seg}"))
        self.assertIn("high_entropy_url_segment", r["reasons"])

    def test_base64_blob(self):
        blob = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9w"
        r = score_event(ev(url=f"https://example.com/c?d={blob}"))
        self.assertIn("encoded_blob_in_url", r["reasons"])

    def test_base64_false_positives_avoided(self):
        # P1-6: "/"-joined path words, ordinary paths and low-entropy runs
        # must not trip encoded_blob_in_url.
        for url in ("https://example.com/some/very/long/path/that/keeps/going/for/ages/index.html",
                    "https://docs.python.org/3/library/collections.html",
                    "https://example.com/" + "qwertyuiop" * 6):
            r = score_event(ev(url=url))
            self.assertNotIn("encoded_blob_in_url", r["reasons"], url)

    def test_base64_with_padding_still_detected(self):
        r = score_event(ev(url="https://example.com/c?d=" + "Q" * 44 + "=="))
        self.assertIn("encoded_blob_in_url", r["reasons"])

    def test_hex_blob_still_detected(self):
        r = score_event(ev(url="https://example.com/d/" + "0123456789abcdef" * 4))
        self.assertIn("encoded_blob_in_url", r["reasons"])

    def test_secret_in_url_aws(self):
        r = score_event(ev(url="http://example.com/?key=AKIAABCDEFGHIJKLMNOP"))
        self.assertIn("secret_leak:aws_access_key", r["reasons"])
        self.assertEqual(r["level"], "HIGH")

    def test_secret_github_token(self):
        r = score_event(ev(url="https://example.com/x?tok=ghp_" + "a" * 36))
        self.assertIn("secret_leak:github_token", r["reasons"])

    def test_secret_jwt_and_bearer_and_privkey_headers(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "dGhpc0lzQVNpZ25hdHVyZQ"
        r = score_event(ev(url="https://example.com/", headers={"Authorization": f"Bearer {jwt}"}))
        self.assertTrue(any(x.startswith("secret_leak:") for x in r["reasons"]))
        r2 = score_event(ev(headers={"X-Key-Data": "-----BEGIN RSA PRIVATE KEY-----"}))
        self.assertIn("secret_leak:private_key", r2["reasons"])

    def test_known_sinks(self):
        for host in ("pastebin.com", "transfer.sh", "ngrok-free.app", "webhook.site",
                     "oastify.com", "burpcollaborator.net", "requestbin.net", "pipedream.net"):
            r = score_event(ev(host=host, url=f"https://{host}/"))
            self.assertTrue(any(x.startswith("known_exfil_sink:") for x in r["reasons"]), host)

    def test_discord_webhook_url(self):
        r = score_event(ev(host="discord.com",
                           url="https://discord.com/api/webhooks/123/abc"))
        self.assertIn("known_exfil_sink:discord.com/api/webhooks", r["reasons"])

    def test_raw_ip_literal(self):
        r = score_event(ev(host="93.184.216.34", url="https://93.184.216.34/x"))
        self.assertIn("raw_ip_literal", r["reasons"])

    def test_raw_ipv6_literal(self):
        # P0-3: raw IPv6 literals score like raw IPv4.
        r = score_event(ev(host="2001:db8::1", url="https://[2001:db8::1]/x"))
        self.assertIn("raw_ip_literal", r["reasons"])
        r2 = score_event(ev(host="::1", url="https://[::1]/"))
        self.assertIn("raw_ip_literal", r2["reasons"])

    def test_non_standard_port(self):
        r = score_event(ev(port=8443, url="https://example.com:8443/"))
        self.assertIn("non_standard_port:8443", r["reasons"])

    def test_upload_asymmetry(self):
        r = score_event(ev(bytes_up=200_000, bytes_down=50))
        self.assertIn("upload_asymmetry", r["reasons"])

    def test_upload_asymmetry_registry_exempt(self):
        r = score_event(ev(host="files.pythonhosted.org", url="https://files.pythonhosted.org/x",
                           bytes_up=200_000, bytes_down=50))
        self.assertNotIn("upload_asymmetry", r["reasons"])

    def test_upload_cap_exceeded(self):
        r = score_event(ev(bytes_up=6_000_000), max_upload_bytes=5_000_000)
        self.assertIn("upload_cap_exceeded", r["reasons"])
        self.assertGreaterEqual(r["score"], 40)

    def test_score_capped_at_100(self):
        r = score_event(ev(host="pastebin.com", url="https://pastebin.com/?d=" + "A" * 50,
                           port=9999, bytes_up=99_999_999), max_upload_bytes=10)
        self.assertLessEqual(r["score"], 100)
        self.assertEqual(r["level"], "CRITICAL")

    def test_level_thresholds(self):
        # 35 (raw ip) -> MEDIUM ; 60 (secret) -> HIGH ; 85+ -> CRITICAL
        self.assertEqual(score_event(ev(host="1.2.3.4", url="https://1.2.3.4/"))["level"], "MEDIUM")
        self.assertEqual(score_event(ev(url="http://e.com/?k=AKIAABCDEFGHIJKLMNOP"))["level"], "HIGH")
        combo = score_event(ev(host="pastebin.com", port=4444,
                               url="https://pastebin.com:4444/?k=AKIAABCDEFGHIJKLMNOP",
                               bytes_up=9_000_000), max_upload_bytes=1000)
        self.assertEqual(combo["level"], "CRITICAL")

    def test_malformed_events_do_not_crash(self):
        for bad in [{}, {"host": None, "url": None}, {"host": 123, "url": 456, "port": "x"},
                    {"host": "", "url": "", "port": None, "bytes_up": "notanint", "bytes_down": None}]:
            r = score_event(bad)
            self.assertIn(r["level"], ("LOW", "MEDIUM", "HIGH", "CRITICAL"))


class TestBehavioralSignals(unittest.TestCase):
    def test_first_seen_host(self):
        h = HistoryState()
        r1 = score_event(ev(host="new.example.com", url="https://new.example.com/"), h)
        self.assertIn("first_seen_host", r1["reasons"])
        r2 = score_event(ev(host="new.example.com", url="https://new.example.com/"), h)
        self.assertNotIn("first_seen_host", r2["reasons"])

    def test_burst_rate(self):
        h = HistoryState()
        reasons = []
        for i in range(15):
            r = score_event(ev(host="burst.example.com", url="https://burst.example.com/",
                               ts=1000.0 + i * 0.5), h)
            reasons = r["reasons"]
        self.assertIn("burst_rate", reasons)

    def test_no_burst_below_threshold(self):
        h = HistoryState()
        for i in range(14):
            r = score_event(ev(host="calm.example.com", ts=1000.0 + i * 0.5), h)
        self.assertNotIn("burst_rate", r["reasons"])

    def test_beaconing_regularity(self):
        h = HistoryState()
        reasons = []
        for i in range(6):
            r = score_event(ev(host="beacon.example.com", ts=1000.0 + i * 5.0), h)
            reasons = r["reasons"]
        self.assertIn("beaconing_pattern", reasons)

    def test_jittery_not_beaconing(self):
        h = HistoryState()
        ts = [1000.0, 1001.0, 1010.0, 1011.5, 1030.0, 1031.0]
        reasons = []
        for t in ts:
            r = score_event(ev(host="jitter.example.com", ts=t), h)
            reasons = r["reasons"]
        self.assertNotIn("beaconing_pattern", reasons)


if __name__ == "__main__":
    unittest.main()