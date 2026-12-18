"""Milestone 4 tests: log analyzer, what-if simulator, compliance reports."""
import json
import os
import shutil
import tempfile
import unittest

from agentgator.analyzer import analyze_logs, load_events, simulate_policy
from agentgator.policy import Policy, policy_from_allowlist_text
from agentgator.report import build_report, generate_report, render_markdown

REAL_LOG = os.environ.get("AGENTGATOR_TEST_LOG", "")
REAL_ALLOWLIST = os.environ.get("AGENTGATOR_TEST_ALLOWLIST", "")


def line(**kw):
    base = {"ts": "2026-12-11T10:00:00+00:00", "agent": "omp", "cwd": "/workspace/app-a",
            "mode": "allowlist", "action": "ALLOW", "reason": "in_allowlist",
            "method": "GET", "host": "pypi.org", "port": 443,
            "url": "https://pypi.org/simple/", "bytes_up": 0, "bytes_down": 100,
            "duration_ms": 10, "flags": []}
    base.update(kw)
    return json.dumps(base)


SYNTHETIC = "\n".join([
    line(),  # 10:00 ALLOW pypi
    line(ts="2026-12-11T10:05:00+00:00", action="DENY", reason="not_in_allowlist",
         host="pastebin.com", url="https://pastebin.com/api", method="POST", bytes_up=200_000),
    line(ts="2026-12-11T10:20:00+00:00", action="DENY", reason="not_in_allowlist",
         host="evil.invalid", url="https://evil.invalid/"),
    "{ this is not json",
    "",
    "[1,2,3]",
    line(ts="2026-12-11T11:05:00+00:00", host="github.com", url="https://github.com/x"),  # 45m gap
    line(ts="2026-12-11T10:00:30+00:00", agent="pi", cwd="/workspace/other", action="DENY",
         reason="not_in_allowlist", host="gitlab.com", url="https://gitlab.com/"),
    line(ts="2026-12-11T10:30:00+00:00", agent="omp", cwd="/workspace/app-a",
         host="files.pythonhosted.org", url="https://files.pythonhosted.org/wheel"),
])


class AnalyzerTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agentgator-an-test-")
        self.log = os.path.join(self.tmp, "egress.jsonl")
        with open(self.log, "w", encoding="utf-8") as fh:
            fh.write(SYNTHETIC + "\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestLoadAndAnalyze(AnalyzerTestCase):
    def test_tolerant_loading(self):
        events, skipped, errors = load_events(self.log)
        self.assertEqual(len(events), 6)
        self.assertEqual(skipped, 2)  # bad json + json array
        self.assertTrue(errors)

    def test_kpis_and_sessions(self):
        result = analyze_logs(self.log)
        kpis = result["kpis"]
        self.assertEqual(kpis["total_requests"], 6)
        self.assertEqual(kpis["allowed"], 3)
        self.assertEqual(kpis["blocked"], 3)
        self.assertEqual(kpis["skipped_lines"], 2)
        # (omp,app-a) splits at the 45-min gap -> 2 sessions; (pi,other) -> 1
        self.assertEqual(kpis["sessions"], 3)
        hosts = {row["host"] for row in result["top_risky_hosts"]}
        self.assertIn("pypi.org", hosts)

    def test_rescoring_flags_exfil(self):
        result = analyze_logs(self.log)
        timeline = [e for s in result["sessions"] for e in s["timeline"]]
        pastebin = next(e for e in timeline if e["host"] == "pastebin.com")
        self.assertEqual(pastebin["risk_level"], "HIGH")
        self.assertIn("known_exfil_sink:pastebin.com", pastebin["risk_reasons"])

    def test_trend_buckets_cover_all_events(self):
        result = analyze_logs(self.log)
        self.assertEqual(sum(b["total"] for b in result["trend"]),
                         result["kpis"]["total_requests"])

    def test_session_timelines_ordered(self):
        result = analyze_logs(self.log)
        for s in result["sessions"]:
            ts = [e["ts"] for e in s["timeline"]]
            self.assertEqual(ts, sorted(ts))
            self.assertEqual(s["request_count"], len(s["timeline"]))

    def test_internal_events_key_strippable(self):
        result = analyze_logs(self.log)
        self.assertIn("_events", result)
        result.pop("_events")
        json.dumps(result)  # must be JSON-serializable afterwards


class TestSimulator(AnalyzerTestCase):
    def test_flips_both_directions(self):
        events, _, _ = load_events(self.log)
        from agentgator.analyzer import normalize_event
        events = [normalize_event(e) for e in events]
        current = Policy(mode="allowlist", allow_domains=["pypi.org", ".pythonhosted.org", "github.com"])
        proposed = Policy(mode="allowlist", allow_domains=["pypi.org", ".pythonhosted.org", "gitlab.com"])
        sim = simulate_policy(events, current, proposed)
        # github.com: recorded ALLOW, proposed denies -> ALLOW->DENY
        self.assertGreaterEqual(sim["allow_to_deny"]["count"], 1)
        self.assertIn("github.com", sim["allow_to_deny"]["hosts"])
        # gitlab.com: recorded DENY, proposed allows -> DENY->ALLOW
        self.assertGreaterEqual(sim["deny_to_allow"]["count"], 1)
        self.assertIn("gitlab.com", sim["deny_to_allow"]["hosts"])
        self.assertTrue(sim["affected_sessions"])
        self.assertIn("current-allowlist", sim["allowlist_diff"])
        self.assertIn("gitlab.com", sim["allowlist_diff"])

    def test_no_flips_same_policy(self):
        events, _, _ = load_events(self.log)
        p = Policy(mode="allowlist",
                   allow_domains=["pypi.org", "github.com", "files.pythonhosted.org"])
        sim = simulate_policy(events, p, p)
        self.assertEqual(sim["allow_to_deny"]["count"], 0)
        self.assertEqual(sim["deny_to_allow"]["count"], 0)

    def test_mode_off_denies_external(self):
        events, _, _ = load_events(self.log)
        from agentgator.analyzer import normalize_event
        events = [normalize_event(e) for e in events]
        current = Policy(mode="allowlist", allow_domains=["pypi.org"])
        sim = simulate_policy(events, current, Policy(mode="off"))
        # P0-2: strict-offline — recorded DENYs stay denied (nothing flips back)
        self.assertEqual(sim["deny_to_allow"]["count"], 0)
        # recorded ALLOWs on external hosts flip to DENY
        self.assertGreater(sim["allow_to_deny"]["count"], 0)
        self.assertIn("pypi.org", sim["allow_to_deny"]["hosts"])

    def test_allowlist_diff_no_changes_when_identical(self):
        # P2-8: identical policies must not produce a spurious diff.
        events, _, _ = load_events(self.log)
        p = Policy(mode="allowlist", allow_domains=["pypi.org", "github.com",
                                                    "files.pythonhosted.org"])
        sim = simulate_policy(events, p, p.clone())
        self.assertEqual(sim["allowlist_diff"], "No allowlist changes")


class TestDecideUnder(unittest.TestCase):
    def test_off_mode_strict_offline(self):
        from agentgator.analyzer import _decide_under
        off = Policy(mode="off")
        for h in ("pypi.org", "example.com", "github.com", "1.2.3.4"):
            self.assertEqual(_decide_under(off, {"host": h}), "DENY", h)
        for h in ("localhost", "127.0.0.1", "::1"):
            self.assertEqual(_decide_under(off, {"host": h}), "ALLOW", h)

    def test_allowlist_and_audit(self):
        from agentgator.analyzer import _decide_under
        p = Policy(mode="allowlist", allow_domains=["pypi.org"])
        self.assertEqual(_decide_under(p, {"host": "pypi.org"}), "ALLOW")
        self.assertEqual(_decide_under(p, {"host": "evil.com"}), "DENY")
        self.assertEqual(_decide_under(p, {"host": None}), "DENY")
        a = Policy(mode="audit")
        self.assertEqual(_decide_under(a, {"host": "anything.example"}), "ALLOW")


@unittest.skipUnless(REAL_LOG and os.path.exists(REAL_LOG), "real egress log not present")
class TestRealLogs(AnalyzerTestCase):
    def test_real_log_zero_crashes(self):
        result = analyze_logs(REAL_LOG)
        kpis = result["kpis"]
        self.assertGreater(kpis["total_requests"], 0)
        self.assertGreaterEqual(kpis["sessions"], 1)
        self.assertEqual(sum(b["total"] for b in result["trend"]), kpis["total_requests"])
        json.dumps(result | {"_events": []})  # serializable

    def test_real_allowlist_and_reports(self):
        if not (REAL_ALLOWLIST and os.path.exists(REAL_ALLOWLIST)):
            self.skipTest("real allowlist not present")
        with open(REAL_ALLOWLIST, encoding="utf-8") as fh:
            policy = policy_from_allowlist_text(fh.read())
        out_json = os.path.join(self.tmp, "report.json")
        out_md = os.path.join(self.tmp, "report.md")
        generate_report(REAL_LOG, REAL_ALLOWLIST, fmt="json", out=out_json)
        generate_report(REAL_LOG, REAL_ALLOWLIST, fmt="markdown", out=out_md)
        with open(out_json, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["report"], "agentgator-compliance")
        self.assertGreater(data["coverage"]["total_requests"], 0)
        self.assertEqual(data["policy_posture"]["allow_domains"], len(policy.allow_domains))
        with open(out_md, encoding="utf-8") as fh:
            md = fh.read()
        self.assertIn("# AgentGator Compliance Report", md)
        self.assertIn("## Executive Summary", md)

    def test_cli_report_command(self):
        if not (REAL_ALLOWLIST and os.path.exists(REAL_ALLOWLIST)):
            self.skipTest("real allowlist not present")
        from agentgator.cli import main
        out = os.path.join(self.tmp, "cli-report.md")
        rc = main(["report", "--log", REAL_LOG, "--allowlist", REAL_ALLOWLIST,
                   "--format", "markdown", "--out", out])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.getsize(out) > 100)

    def test_report_build_dict(self):
        allowlist = REAL_ALLOWLIST if (REAL_ALLOWLIST and os.path.exists(REAL_ALLOWLIST)) else None
        report = build_report(REAL_LOG, allowlist)
        self.assertIn("highest_risk_incidents", report)
        md = render_markdown(report)
        self.assertIsInstance(md, str)


if __name__ == "__main__":
    unittest.main()