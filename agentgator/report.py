"""Compliance / executive security report generation (JSON + Markdown)."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from agentgator.analyzer import analyze_logs
from agentgator.policy import Policy, policy_from_allowlist_text


def _human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n} B"


def build_report(log_path: str, allowlist_path: str | None = None,
                 policy: Policy | None = None, log_label: str = "") -> dict:
    """Build the machine-readable compliance report dict."""
    if policy is None:
        if allowlist_path:
            with open(allowlist_path, encoding="utf-8") as fh:
                policy = policy_from_allowlist_text(fh.read())
        else:
            policy = Policy()
    analysis = analyze_logs(log_path, policy)
    analysis.pop("_events", None)
    kpis = analysis["kpis"]
    total = kpis["total_requests"] or 1
    incidents = [
        s for s in analysis["sessions"]
        for e in s["timeline"]
        if e.get("risk_level") in ("HIGH", "CRITICAL")
    ]
    incidents.sort(key=lambda e: -(e.get("risk_score") or 0))
    return {
        "report": "agentgator-compliance",
        "version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "log": log_label or log_path,
        "policy_posture": {
            "mode": policy.mode,
            "allow_domains": len(policy.allow_domains),
            "deny_domains": len(policy.deny_domains),
            "allow_ports": policy.allow_ports,
            "max_upload_bytes": policy.max_upload_bytes,
            "strip_env": policy.strip_env,
            "presets": policy.presets,
        },
        "coverage": {
            "total_requests": kpis["total_requests"],
            "allowed": kpis["allowed"],
            "blocked": kpis["blocked"],
            "allow_ratio": round(kpis["allowed"] / total, 4),
            "block_ratio": round(kpis["blocked"] / total, 4),
            "unique_hosts": kpis["unique_hosts"],
            "sessions": kpis["sessions"],
            "span": [kpis["span_start"], kpis["span_end"]],
            "skipped_log_lines": kpis["skipped_lines"],
        },
        "risk": {
            "high_critical": kpis["high_critical"],
            "bytes_uploaded": kpis["bytes_up"],
            "bytes_downloaded": kpis["bytes_down"],
            "top_risky_hosts": analysis["top_risky_hosts"],
            "top_blocked_hosts": analysis["top_blocked_hosts"],
        },
        "highest_risk_incidents": incidents[:10],
        "trend": analysis["trend"],
    }


def render_markdown(report: dict) -> str:
    cov = report["coverage"]
    risk = report["risk"]
    posture = report["policy_posture"]
    lines = [
        "# AgentGator Compliance Report",
        "",
        f"*Generated:* {report['generated_at']}  ",
        f"*Log:* `{report['log']}`",
        "",
        "## Executive Summary",
        "",
        f"- **{cov['total_requests']:,}** egress requests analyzed across "
        f"**{cov['sessions']}** session(s); **{cov['unique_hosts']}** unique hosts.",
        f"- **{cov['blocked']:,} blocked** ({cov['block_ratio']:.1%}), "
        f"**{cov['allowed']:,} allowed** ({cov['allow_ratio']:.1%}).",
        f"- **{risk['high_critical']}** HIGH/CRITICAL risk incidents.",
        f"- Uploads: {_human_bytes(risk['bytes_uploaded'])} up / "
        f"{_human_bytes(risk['bytes_downloaded'])} down.",
        "",
        "## Policy Posture",
        "",
        f"- Mode: `{posture['mode']}`",
        f"- Allowlist entries: {posture['allow_domains']} · Denylist entries: {posture['deny_domains']}",
        f"- Max upload: {_human_bytes(posture['max_upload_bytes'])} · "
        f"Env secret stripping: {'on' if posture['strip_env'] else 'off'}",
        f"- Presets: {', '.join(posture['presets']) or '(none)'}",
        "",
        "## Top Blocked Hosts",
        "",
        "| Host | Blocked |",
        "|---|---:|",
    ]
    for row in risk["top_blocked_hosts"][:10]:
        lines.append(f"| `{row['host']}` | {row['blocked']} |")
    lines += ["", "## Highest-Risk Incidents", "",
              "| Time | Host | Action | Score | Level | Reasons |",
              "|---|---|---|---:|---|---|"]
    for inc in report["highest_risk_incidents"]:
        reasons = ", ".join(inc.get("risk_reasons") or []) or "-"
        lines.append(f"| {inc.get('ts','')} | `{inc.get('host')}` | {inc.get('action')} "
                     f"| {inc.get('risk_score')} | {inc.get('risk_level')} | {reasons} |")
    if not report["highest_risk_incidents"]:
        lines.append("| - | - | - | - | - | no HIGH/CRITICAL incidents |")
    lines += ["", "## Coverage Notes", "",
              f"- Time span: {cov['span'][0]} → {cov['span'][1]}",
              f"- Malformed log lines skipped: {cov['skipped_log_lines']}",
              "",
              "---",
              "*Generated by AgentGator — read-only analysis; source logs were not modified.*",
              ""]
    return "\n".join(lines)


def generate_report(log_path: str, allowlist_path: str | None = None,
                    policy: Policy | None = None, fmt: str = "json",
                    out: str | None = None, log_label: str = "") -> str:
    """Generate the report; write to `out` (default: stdout) and return the text."""
    if fmt not in ("json", "markdown"):
        raise ValueError(f"format must be json|markdown, got {fmt!r}")
    report = build_report(log_path, allowlist_path, policy, log_label)
    text = json.dumps(report, indent=2, ensure_ascii=False) if fmt == "json" \
        else render_markdown(report)
    if out:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(text + ("\n" if not text.endswith("\n") else ""))
    else:
        print(text)
    return text