"""Milestone 5 tests: console build, payload, dashboard server endpoints, CLI."""
import json
import os
import re
import shutil
import tempfile
import unittest
import urllib.error
import urllib.request

from agentgator.console import DashboardServer, build_console, build_payload, render_html

EXTERNAL_URL_RE = re.compile(
    r'<(?:script[^>]+src|link[^>]+href)\s*=\s*["\'](?:https?:)?//', re.IGNORECASE)


def _extract_payload(html: str) -> dict:
    m = re.search(r'<script id="ag-data" type="application/json">(.*?)</script>', html, re.S)
    assert m, "payload script tag not found"
    return json.loads(m.group(1).replace("<\\/", "</"))


class TestBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="agentgator-console-test-")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _demo_log(self):
        from agentgator.console import _write_demo_log
        return _write_demo_log(self.tmp)

    def _sample_allowlist(self):
        path = os.path.join(self.tmp, "allowlist.txt")
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("# sample allowlist\npypi.org\n.github.com\n")
        return path

    def test_demo_payload_covers_all_tiers(self):
        from agentgator.analyzer import analyze_logs
        analysis = analyze_logs(self._demo_log())
        levels = {e["risk_level"] for e in analysis["_events"]}
        self.assertTrue({"LOW", "MEDIUM", "HIGH", "CRITICAL"} <= levels,
                        f"demo missing tiers: {levels}")
        actions = {e["action"] for e in analysis["_events"]}
        self.assertEqual(actions, {"ALLOW", "DENY"})

    def test_demo_has_multiple_agents(self):
        # Pass 3 §4: the demo showcases distinct agents for the multi-agent
        # console filter.
        from agentgator.console import demo_events
        agents = {e["agent"] for e in demo_events()}
        self.assertTrue({"omp", "claude", "codex", "aider"} <= agents,
                        f"demo agents: {agents}")
        self.assertGreaterEqual(len(agents), 3)

    def test_demo_policy_seed_has_zero_flips(self):
        # P2-9: the demo dataset must be consistent with the demo baseline
        # policy — replaying it must produce zero what-if flips.
        from agentgator.analyzer import load_events, normalize_event, simulate_policy
        from agentgator.console import demo_policy
        policy = demo_policy()
        events = [normalize_event(e) for e in load_events(self._demo_log())[0]]
        sim = simulate_policy(events, policy, policy)
        self.assertEqual(sim["allow_to_deny"]["count"], 0)
        self.assertEqual(sim["deny_to_allow"]["count"], 0)
        self.assertEqual(sim["allowlist_diff"], "No allowlist changes")

    def test_build_console_under_3mb_no_external_refs(self):
        out = os.path.join(self.tmp, "index.html")
        build_console(self._demo_log(), self._sample_allowlist(), out)
        size = os.path.getsize(out)
        self.assertLess(size, 3_000_000, f"index.html too large: {size}")
        with open(out, encoding="utf-8") as fh:
            html = fh.read()
        self.assertIsNone(EXTERNAL_URL_RE.search(html), "external script/link URL found")
        self.assertIn('id="ag-data"', html)
        self.assertIn("AgentGator", html)
        data = _extract_payload(html)
        self.assertGreater(data["kpis"]["total_requests"], 0)
        self.assertTrue(data["sessions"])
        self.assertTrue(data["verify"])  # verify embedded at build time

    def test_build_demo_html(self):
        out = os.path.join(self.tmp, "demo.html")
        build_console(None, None, out, demo=True)
        with open(out, encoding="utf-8") as fh:
            html = fh.read()
        self.assertIsNone(EXTERNAL_URL_RE.search(html))
        data = _extract_payload(html)
        levels = {e["risk_level"] for e in data["events"]}
        self.assertTrue({"HIGH", "CRITICAL"} <= levels)
        # P2-9: demo builds seed a realistic baseline policy (zero what-if flips)
        self.assertEqual(data["policy"]["presets"], ["python-dev", "github", "local-llm"])

    def test_build_html_has_agent_filter_ui(self):
        # Pass 3 §4: the console exposes agent-filter controls on both the
        # Overview threat feed and the Session Explorer.
        out = os.path.join(self.tmp, "filter-ui.html")
        build_console(None, None, out, demo=True, with_verify=False)
        with open(out, encoding="utf-8") as fh:
            html = fh.read()
        self.assertIn('id="agent-filter"', html)
        self.assertIn('id="session-agent-filter"', html)
        self.assertIn("AW-FILTER-CORE:START", html)

    def test_render_html_escapes_script_close(self):
        payload = build_payload(self._demo_log(), None, with_verify=False)
        payload["events"].append({"host": "</script><b>x</b>", "risk_level": "LOW"})
        html = render_html(payload)
        self.assertNotIn("</script><b>", html)
        self.assertIn("<\\/script>", html)

    def test_cli_build(self):
        from agentgator.cli import main
        out = os.path.join(self.tmp, "cli-index.html")
        rc = main(["build", "--log", self._demo_log(), "--allowlist", self._sample_allowlist(),
                   "--out", out, "--no-verify"])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.getsize(out) > 1000)



NODE = shutil.which("node")


@unittest.skipIf(NODE is None, "node not available")
class TestWhatIfJsSimulator(unittest.TestCase):
    """Regression tests for the embedded what-if JS decision core (P0-2/P0-3).

    The JS `decide`/`normHost` core is extracted verbatim from the shipped
    TEMPLATE and executed with node, so these exercise the actual shipped
    logic rather than a copy.
    """

    def _run_decide(self, cases: list) -> list:
        import subprocess

        from agentgator.console import TEMPLATE
        m = re.search(r"/\* AG-SIM-CORE:START.*?\*/(.*?)/\* AG-SIM-CORE:END \*/",
                      TEMPLATE, re.S)
        self.assertIsNotNone(m, "AG-SIM-CORE markers not found in TEMPLATE")
        script = m.group(1) + "\n" + (
            "const cases = " + json.dumps(cases) + ";\n"
            "console.log(JSON.stringify(cases.map(([h, p]) => decide(h, p))));"
        )
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_off_mode_denies_external(self):
        # P0-2 regression: mode "off" must DENY external hosts in the JS core too.
        pol = {"mode": "off", "allow": [], "deny": []}
        results = self._run_decide([(h, pol) for h in
                                    ("pypi.org", "example.com", "github.com", "1.2.3.4")])
        self.assertEqual(results, ["DENY"] * 4)

    def test_off_mode_allows_localhost(self):
        pol = {"mode": "off", "allow": [], "deny": []}
        results = self._run_decide([(h, pol) for h in ("localhost", "127.0.0.1", "::1")])
        self.assertEqual(results, ["ALLOW"] * 3)

    def test_ipv6_normalization(self):
        # P0-3: bracketed and bare IPv6 literals normalize identically.
        results = self._run_decide([
            ("[::1]", {"mode": "allowlist", "allow": ["::1"], "deny": []}),
            ("::1", {"mode": "allowlist", "allow": ["::1"], "deny": []}),
            ("2001:DB8::1", {"mode": "allowlist", "allow": ["2001:db8::1"], "deny": []}),
        ])
        self.assertEqual(results, ["ALLOW", "ALLOW", "ALLOW"])

    def test_allowlist_deny_precedence_and_audit(self):
        cases = [
            ("pypi.org", {"mode": "allowlist", "allow": ["pypi.org"], "deny": []}),
            ("evil.com", {"mode": "allowlist", "allow": ["pypi.org"], "deny": []}),
            ("secret.github.com", {"mode": "allowlist", "allow": [".github.com"],
                                   "deny": ["secret.github.com"]}),
            ("api.github.com", {"mode": "allowlist", "allow": [".github.com"],
                                "deny": ["secret.github.com"]}),
            ("anything.example", {"mode": "audit", "allow": [], "deny": []}),
            (None, {"mode": "allowlist", "allow": ["pypi.org"], "deny": []}),
        ]
        results = self._run_decide(cases)
        self.assertEqual(results, ["ALLOW", "DENY", "DENY", "ALLOW", "ALLOW", "DENY"])


@unittest.skipIf(NODE is None, "node not available")
class TestAgentFilterJsCore(unittest.TestCase):
    """Pass-3 §4: the multi-agent console filter core, extracted verbatim
    from the shipped TEMPLATE and executed with node (not a copy)."""

    EVENTS = [
        {"agent": "claude", "host": "a"}, {"agent": "omp", "host": "b"},
        {"agent": "claude", "host": "c"}, {"agent": None, "host": "d"},
    ]

    def _run_filter(self, events, agent):
        import subprocess

        from agentgator.console import TEMPLATE
        m = re.search(r"/\* AW-FILTER-CORE:START.*?\*/(.*?)/\* AW-FILTER-CORE:END \*/",
                      TEMPLATE, re.S)
        self.assertIsNotNone(m, "AW-FILTER-CORE markers not found in TEMPLATE")
        script = m.group(1) + "\n" + (
            "const events = " + json.dumps(events) + ";\n"
            "console.log(JSON.stringify({agents: uniqueAgents(events), "
            "filtered: filterByAgent(events, " + json.dumps(agent) + ").length}));"
        )
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_unique_agents_sorted_and_normalized(self):
        res = self._run_filter(self.EVENTS, "ALL")
        # None agent normalizes to "?"; sorted ASCII puts "?" first.
        self.assertEqual(res["agents"], ["?", "claude", "omp"])

    def test_filter_by_single_agent(self):
        self.assertEqual(self._run_filter(self.EVENTS, "claude")["filtered"], 2)

    def test_filter_all_returns_everything(self):
        self.assertEqual(self._run_filter(self.EVENTS, "ALL")["filtered"], 4)

    def test_filter_unknown_agent_is_empty(self):
        self.assertEqual(self._run_filter(self.EVENTS, "nonexistent")["filtered"], 0)

    def test_missing_agent_matches_question_mark(self):
        self.assertEqual(self._run_filter(self.EVENTS, "?")["filtered"], 1)


class TestDashboardServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = DashboardServer(demo=True, port=0)
        cls.port = cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def _get(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=10) as r:
            return r.status, r.read()

    def test_serves_html(self):
        status, body = self._get("/")
        self.assertEqual(status, 200)
        html = body.decode("utf-8")
        self.assertIn("AgentGator", html)
        self.assertIsNone(EXTERNAL_URL_RE.search(html))

    def test_api_summary(self):
        status, body = self._get("/api/summary")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertIn("kpis", data)
        self.assertGreater(data["kpis"]["total_requests"], 0)
        self.assertIn("events", data)
        self.assertNotIn("reports", data)  # summary trims heavy fields

    def test_api_simulate_flips(self):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/simulate",
            data=json.dumps({"mode": "allowlist", "allow_domains": [],
                             "deny_domains": []}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read())
        # demo has ALLOW events; empty allowlist -> they flip to DENY
        self.assertGreater(data["allow_to_deny"]["count"], 0)
        self.assertIn("allowlist_diff", data)

    def test_api_simulate_invalid_body(self):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/simulate",
            data=b"not json", headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=10)
            self.fail("expected 400")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 400)

    def test_404(self):
        try:
            self._get("/nope")
            self.fail("expected 404")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 404)

    def test_read_only_disk(self):
        from agentgator.analyzer import load_events
        before = len(load_events(self.server.log_path)[0])
        self._get("/api/summary")
        self._get("/")
        after = len(load_events(self.server.log_path)[0])
        self.assertEqual(before, after)

    def test_api_simulate_same_policy_no_changes(self):
        # P2-8/P2-9: replaying the active policy against itself yields no flips
        # and the explicit "No allowlist changes" diff.
        p = self.server.policy
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/simulate",
            data=json.dumps({"mode": p.mode, "allow_domains": p.allow_domains,
                             "deny_domains": p.deny_domains}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read())
        self.assertEqual(data["allow_to_deny"]["count"], 0)
        self.assertEqual(data["deny_to_allow"]["count"], 0)
        self.assertEqual(data["allowlist_diff"], "No allowlist changes")

    def test_live_reload_on_log_append(self):
        tmp = tempfile.mkdtemp(prefix="agentgator-reload-test-")
        log = os.path.join(tmp, "egress.jsonl")
        toml = os.path.join(tmp, "agentgator.toml")
        with open(toml, "w", encoding="utf-8") as fh:
            fh.write('mode = "allowlist"\nallow_domains = ["pypi.org"]\n')
        ev1 = {"ts": "2026-12-12T10:00:00Z", "agent": "omp", "cwd": "/tmp",
               "method": "CONNECT", "host": "pypi.org", "port": 443,
               "action": "ALLOW", "reason": "allowlist", "mode": "allowlist"}
        with open(log, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(ev1) + "\n")
        with DashboardServer(log_path=log, policy_path=toml, port=0) as srv:
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/api/summary", timeout=10) as r:
                d1 = json.loads(r.read())
            self.assertEqual(d1["kpis"]["total_requests"], 1)
            self.assertIn("pypi.org", d1["policy"]["allow_domains"])
            # Append a second event and verify next request reloads automatically.
            ev2 = dict(ev1, ts="2026-12-12T10:01:00Z", host="evil.example",
                       action="DENY", reason="not_in_allowlist")
            with open(log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(ev2) + "\n")
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/api/summary", timeout=10) as r:
                d2 = json.loads(r.read())
            self.assertEqual(d2["kpis"]["total_requests"], 2)


if __name__ == "__main__":
    unittest.main()