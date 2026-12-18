"""Session & risk analysis of egress JSONL logs, plus the policy what-if simulator."""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from agentgator.policy import Policy
from agentgator.risk import HistoryState, parse_ts, score_event

SESSION_GAP_MINUTES = 30


def load_events(jsonl_path: str) -> tuple[list[dict], int, list[str]]:
    """Parse an egress JSONL log tolerantly.

    Returns (events, skipped_line_count, first_error_samples).
    """
    events: list[dict] = []
    skipped = 0
    errors: list[str] = []
    with open(jsonl_path, encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                skipped += 1
                if len(errors) < 5:
                    errors.append(f"line {lineno}: {exc}")
                continue
            if not isinstance(obj, dict):
                skipped += 1
                if len(errors) < 5:
                    errors.append(f"line {lineno}: not a JSON object")
                continue
            obj.setdefault("ts", "")
            obj["_lineno"] = lineno
            events.append(obj)
    return events, skipped, errors


def normalize_event(event: dict) -> dict:
    """Return a copy with normalized timestamp fields (epoch + ISO UTC)."""
    ev = dict(event)
    ts_raw = event.get("ts")
    epoch = parse_ts(ts_raw) if ts_raw else parse_ts(None)
    ev["_ts_epoch"] = epoch
    try:
        iso = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        iso = ""
    ev["_ts_iso"] = iso
    for key in ("bytes_up", "bytes_down", "duration_ms", "port"):
        try:
            ev[key] = int(ev.get(key) or 0)
        except (TypeError, ValueError):
            ev[key] = 0
    if not isinstance(ev.get("flags"), list):
        ev["flags"] = []
    return ev


def group_sessions(events: list[dict], gap_minutes: int = SESSION_GAP_MINUTES) -> list[dict]:
    """Group events into sessions by (agent, cwd) with a 30-minute inactivity gap."""
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for ev in events:
        key = (str(ev.get("agent") or "?"), str(ev.get("cwd") or "?"))
        groups[key].append(ev)

    sessions: list[dict] = []
    gap = timedelta(minutes=gap_minutes)
    for (agent, cwd), evs in sorted(groups.items()):
        evs.sort(key=lambda e: e.get("_ts_epoch", 0.0))
        current: list[dict] = []
        for ev in evs:
            if current:
                prev = datetime.fromtimestamp(current[-1]["_ts_epoch"], tz=timezone.utc)
                cur = datetime.fromtimestamp(ev["_ts_epoch"], tz=timezone.utc)
                if cur - prev > gap:
                    sessions.append(_make_session(agent, cwd, current))
                    current = []
            current.append(ev)
        if current:
            sessions.append(_make_session(agent, cwd, current))
    sessions.sort(key=lambda s: s["start_epoch"])
    for i, s in enumerate(sessions, 1):
        s["session_id"] = f"sess-{i:03d}"
    return sessions


def _make_session(agent: str, cwd: str, evs: list[dict]) -> dict:
    modes = sorted({str(e.get("mode") or "?") for e in evs})
    return {
        "agent": agent,
        "cwd": cwd,
        "start_epoch": evs[0]["_ts_epoch"],
        "end_epoch": evs[-1]["_ts_epoch"],
        "start": evs[0].get("_ts_iso", ""),
        "end": evs[-1].get("_ts_iso", ""),
        "modes": modes,
        "events": evs,
    }


def rescore_sessions(sessions: list[dict], policy: Policy | None = None) -> None:
    """Re-score every event in each session with fresh behavioral state."""
    max_upload = policy.max_upload_bytes if policy else None
    for session in sessions:
        history = HistoryState()
        for ev in session["events"]:
            risk = score_event(ev, history, max_upload)
            ev["risk_score"] = risk["score"]
            ev["risk_level"] = risk["level"]
            ev["risk_reasons"] = risk["reasons"]


def _trend(evs: list[dict], buckets: int = 12) -> list[dict]:
    epochs = [e["_ts_epoch"] for e in evs if e.get("_ts_epoch")]
    if not epochs:
        return []
    lo, hi = min(epochs), max(epochs)
    width = max((hi - lo) / buckets, 1.0)
    out = []
    for i in range(buckets):
        start = lo + i * width
        end = start + width if i < buckets - 1 else hi + 1
        window = [e for e in evs if start <= e["_ts_epoch"] < end]
        out.append({
            "start": datetime.fromtimestamp(start, tz=timezone.utc).isoformat(timespec="seconds"),
            "allowed": sum(1 for e in window if e.get("action") == "ALLOW"),
            "blocked": sum(1 for e in window if e.get("action") == "DENY"),
            "flagged": sum(1 for e in window if e.get("risk_level") in ("HIGH", "CRITICAL")),
            "total": len(window),
        })
    return out


def analyze_logs(jsonl_path: str, policy: Policy | None = None) -> dict:
    """Full analysis: normalization, re-scoring, sessions, KPIs, trends, top hosts."""
    raw, skipped, errors = load_events(jsonl_path)
    events = [normalize_event(e) for e in raw]
    sessions = group_sessions(events)
    rescore_sessions(sessions, policy)

    blocked = [e for e in events if e.get("action") == "DENY"]
    allowed = [e for e in events if e.get("action") == "ALLOW"]
    flagged = [e for e in events if e.get("risk_level") in ("HIGH", "CRITICAL")]

    host_risk: dict[str, dict] = defaultdict(lambda: {"count": 0, "max_score": 0, "blocked": 0})
    host_blocked: dict[str, int] = defaultdict(int)
    for e in events:
        host = str(e.get("host") or "?")
        rec = host_risk[host]
        rec["count"] += 1
        rec["max_score"] = max(rec["max_score"], int(e.get("risk_score") or 0))
        if e.get("action") == "DENY":
            rec["blocked"] += 1
            host_blocked[host] += 1

    top_risky = sorted(host_risk.items(), key=lambda kv: (-kv[1]["max_score"], -kv[1]["count"]))[:10]
    top_blocked = sorted(host_blocked.items(), key=lambda kv: -kv[1])[:10]

    epochs = [e["_ts_epoch"] for e in events if e.get("_ts_epoch")]
    kpis = {
        "total_requests": len(events),
        "allowed": len(allowed),
        "blocked": len(blocked),
        "high_critical": len(flagged),
        "bytes_up": sum(int(e.get("bytes_up") or 0) for e in events),
        "bytes_down": sum(int(e.get("bytes_down") or 0) for e in events),
        "unique_hosts": len(host_risk),
        "sessions": len(sessions),
        "skipped_lines": skipped,
        "span_start": datetime.fromtimestamp(min(epochs), tz=timezone.utc).isoformat(timespec="seconds") if epochs else None,
        "span_end": datetime.fromtimestamp(max(epochs), tz=timezone.utc).isoformat(timespec="seconds") if epochs else None,
    }

    return {
        "kpis": kpis,
        "errors": errors,
        "trend": _trend(events),
        "top_risky_hosts": [{"host": h, **stats} for h, stats in top_risky],
        "top_blocked_hosts": [{"host": h, "blocked": c} for h, c in top_blocked],
        "sessions": [
            {k: v for k, v in s.items() if k != "events"} | {
                "request_count": len(s["events"]),
                "timeline": [
                    {
                        "ts": e.get("_ts_iso", ""),
                        "method": e.get("method", ""),
                        "host": e.get("host"),
                        "port": e.get("port"),
                        "action": e.get("action"),
                        "reason": e.get("reason"),
                        "risk_score": e.get("risk_score"),
                        "risk_level": e.get("risk_level"),
                        "risk_reasons": e.get("risk_reasons", []),
                        "bytes_up": e.get("bytes_up"),
                        "bytes_down": e.get("bytes_down"),
                    }
                    for e in s["events"]
                ],
            }
            for s in sessions
        ],
        "_events": events,  # internal: used by the simulator; strip before export
    }


# ------------------------------------------------------------------ simulator
def _decide_under(policy: Policy, event: dict) -> str:
    """Would `policy` ALLOW or DENY this event's host? (deny > allow, mode-aware)

    mode == "off" is strict-offline: only loopback hosts are allowed.
    """
    from agentgator.policy import normalize_host
    from agentgator.proxy import LOCALHOST_HOSTS

    host = event.get("host")
    norm = normalize_host(host)
    if policy.mode == "off":
        return "ALLOW" if norm in LOCALHOST_HOSTS else "DENY"
    matcher = policy.matcher()
    if norm is None:
        return "DENY"
    if matcher.is_denied(norm):
        return "DENY"
    if policy.mode == "audit":
        return "ALLOW"
    return "ALLOW" if matcher.is_allowed(norm) else "DENY"


def _allowlist_domain_lines(policy: Policy) -> list[str]:
    """Normalized active allow/deny domain lines (comment headers excluded)."""
    lines = [str(d).strip().lower() for d in policy.allow_domains if str(d).strip()]
    lines += ["# deny: " + str(d).strip().lower() for d in policy.deny_domains if str(d).strip()]
    return lines


def simulate_policy(events: list[dict], current_policy: Policy,
                    proposed_policy: Policy) -> dict:
    """Replay historical events under both policies; report exact flips."""
    import difflib

    allow_to_deny: list[dict] = []
    deny_to_allow: list[dict] = []
    sessions_affected: set[tuple[str, str]] = set()

    for ev in events:
        current_action = ev.get("action")
        if current_action not in ("ALLOW", "DENY"):
            current_action = _decide_under(current_policy, ev)
        proposed_action = _decide_under(proposed_policy, ev)
        if current_action == proposed_action:
            continue
        brief = {
            "ts": ev.get("ts") or ev.get("_ts_iso", ""),
            "host": ev.get("host"),
            "port": ev.get("port"),
            "method": ev.get("method", ""),
            "recorded_action": ev.get("action"),
            "from": current_action,
            "to": proposed_action,
        }
        if current_action == "ALLOW":
            allow_to_deny.append(brief)
        else:
            deny_to_allow.append(brief)
        sessions_affected.add((str(ev.get("agent") or "?"), str(ev.get("cwd") or "?")))

    hosts_a2d = sorted({str(b["host"]) for b in allow_to_deny if b["host"]})
    hosts_d2a = sorted({str(b["host"]) for b in deny_to_allow if b["host"]})
    # Diff the normalized active domain lines only — the comment headers of the
    # current/proposed renderings differ and would produce a spurious diff.
    cur_lines = _allowlist_domain_lines(current_policy)
    prop_lines = _allowlist_domain_lines(proposed_policy)
    if sorted(cur_lines) == sorted(prop_lines):
        diff = "No allowlist changes"
    else:
        diff = "\n".join(difflib.unified_diff(
            cur_lines, prop_lines,
            fromfile="current-allowlist", tofile="proposed-allowlist", lineterm=""))

    return {
        "total_events": len(events),
        "allow_to_deny": {"count": len(allow_to_deny), "events": allow_to_deny, "hosts": hosts_a2d},
        "deny_to_allow": {"count": len(deny_to_allow), "events": deny_to_allow, "hosts": hosts_d2a},
        "affected_sessions": sorted(({"agent": a, "cwd": c} for a, c in sessions_affected),
                                    key=lambda d: (d["agent"], d["cwd"])),
        "allowlist_diff": diff,
    }