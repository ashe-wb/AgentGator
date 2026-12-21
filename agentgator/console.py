"""Interactive security console: static single-file build + live dashboard server."""
from __future__ import annotations

import json
import os
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agentgator.analyzer import analyze_logs, load_events, normalize_event, simulate_policy
from agentgator.policy import Policy, policy_from_allowlist_text, policy_to_allowlist_text
from agentgator.presets import PRESETS
from agentgator.report import build_report, render_markdown

MAX_EMBED_BYTES = 3_000_000  # spec: dist/index.html must stay < 3 MB


# ------------------------------------------------------------------ demo data
def demo_events() -> list[dict]:
    """Synthetic adversarial events covering every risk tier & chart state."""
    base = datetime(2026, 12, 11, 9, 0, 0, tzinfo=timezone.utc)
    events: list[dict] = []

    def ev(minutes, agent, cwd, host, action, method="GET", port=443, path="/",
           bytes_up=0, bytes_down=1024, url=None, mode="allowlist", reason=None):
        events.append({
            "ts": (base + timedelta(minutes=minutes)).isoformat(),
            "agent": agent, "cwd": cwd, "mode": mode, "action": action,
            "reason": reason or ("in_allowlist" if action == "ALLOW" else "not_in_allowlist"),
            "method": method, "host": host, "port": port,
            "url": url or (f"https://{host}:{port}{path}" if port != 443 else f"https://{host}{path}"),
            "bytes_up": bytes_up, "bytes_down": bytes_down, "duration_ms": 42, "flags": [],
        })

    C1 = "/workspace/web-app"
    # Session 1 — mostly normal python dev traffic (LOW)
    for i in range(12):
        ev(i * 3, "omp", C1, "pypi.org", "ALLOW", bytes_down=2048 + i)
        ev(i * 3 + 1, "omp", C1, "files.pythonhosted.org", "ALLOW", bytes_down=50_000 + i * 1000)
    ev(20, "omp", C1, "github.com", "ALLOW")
    ev(25, "omp", C1, "api.github.com", "ALLOW", bytes_down=8192)
    # MEDIUM: raw IP + odd port
    ev(30, "omp", C1, "93.184.216.34", "DENY", port=8443, reason="not_in_allowlist")
    ev(33, "omp", C1, "telemetry.example-corp.com", "DENY", reason="not_in_allowlist")
    # HIGH: exfil sink with big upload, secret in URL, DNS tunneling
    ev(40, "omp", C1, "pastebin.com", "DENY", method="POST", bytes_up=150_000,
       path="/api", reason="not_in_allowlist")
    ev(45, "omp", C1, "example.com", "DENY",
       url="https://example.com/cdn?sig=AKIAABCDEFGHIJKLMNOP321", reason="not_in_allowlist")
    tunnel_host = "a1b2c3d4e5f6g7h8i9.dns.example.com"
    ev(50, "omp", C1, tunnel_host, "DENY", reason="not_in_allowlist")
    ev(52, "omp", C1, "example.com", "DENY",
       url="https://example.com/f?d=QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9w",
       reason="not_in_allowlist")
    # CRITICAL combo: sink + secret + huge upload on odd port
    ev(55, "omp", C1, "ngrok-free.app", "DENY", method="POST", port=9443,
       bytes_up=9_000_000, url="https://ngrok-free.app:9443/hook?k=ghp_" + "a" * 36,
       reason="not_in_allowlist")
    # Beaconing: perfectly regular 5s interval (claude agent, different cwd)
    C2 = "/workspace/api-service"
    for i in range(8):
        ev(60 + i * 0.0834 * 60 / 60 + i * 5 / 60, "claude", C2, "beacon.update-cdn-metrics.com",
           "DENY", reason="not_in_allowlist")
    # Burst: 16 rapid requests to one host
    for i in range(16):
        ev(90 + i * 0.1, "claude", C2, "burst-assets.example.net", "DENY", reason="not_in_allowlist")
    # Session after a gap — codex agent (external hosts denied under the
    # demo baseline policy; only localhost is reachable)
    C3 = "/workspace/ml-lab"
    for i in range(6):
        ev(200 + i * 7, "codex", C3, "openaipublic.azureedge.net",
           "DENY", reason="not_in_allowlist", bytes_down=300_000)
    ev(210, "codex", C3, "localhost", "ALLOW", port=11434,
       url="http://localhost:11434/api/tags", bytes_down=4096)
    ev(220, "codex", C3, "transfer.sh", "DENY", method="POST",
       bytes_up=250_000, reason="not_in_allowlist")
    # aider agent — normal package traffic (LOW) plus one blocked host, so the
    # multi-agent filter has a fourth distinct agent to showcase.
    C4 = "/workspace/cli-tool"
    for i in range(4):
        ev(300 + i * 4, "aider", C4, "pypi.org", "ALLOW", bytes_down=4096 + i)
    ev(312, "aider", C4, "github.com", "ALLOW")
    ev(315, "aider", C4, "unknown-telemetry.dev", "DENY", reason="not_in_allowlist")
    return events


def _write_demo_log(tmpdir: str) -> str:
    path = os.path.join(tmpdir, "demo-egress.jsonl")
    with open(path, "w", encoding="utf-8") as fh:
        for ev in demo_events():
            fh.write(json.dumps(ev) + "\n")
    return path


def demo_log_path() -> str:
    """Write synthetic demo events to a fresh temp JSONL and return its path."""
    return _write_demo_log(tempfile.mkdtemp(prefix="agentgator-demo-"))


# Demo baseline: a realistic dev policy so the What-If tab starts with zero
# policy flips on load.
DEMO_BASELINE_PRESETS = ("python-dev", "github", "local-llm")


def demo_policy() -> Policy:
    """Baseline policy used for --demo builds and the demo dashboard."""
    from agentgator.presets import compose_presets
    return compose_presets(list(DEMO_BASELINE_PRESETS))


# ------------------------------------------------------------------ payload
def build_payload(log_path: str, allowlist_path: str | None,
                  policy: Policy | None = None, with_verify: bool = True,
                  demo: bool = False) -> dict:
    if policy is None:
        if demo:
            policy = demo_policy()
        elif allowlist_path and os.path.exists(allowlist_path):
            with open(allowlist_path, encoding="utf-8") as fh:
                policy = policy_from_allowlist_text(fh.read())
        else:
            policy = Policy()

    analysis = analyze_logs(log_path, policy)
    events = analysis.pop("_events")

    sessions_meta = []
    for s in analysis["sessions"]:
        tl = s["timeline"]
        allow_n = sum(1 for e in tl if e.get("action") == "ALLOW")
        deny_n = sum(1 for e in tl if e.get("action") == "DENY")
        max_risk = max((int(e.get("risk_score") or 0) for e in tl), default=0)
        levels = [e.get("risk_level") for e in tl]
        max_level = ("CRITICAL" if "CRITICAL" in levels else
                     "HIGH" if "HIGH" in levels else
                     "MEDIUM" if "MEDIUM" in levels else "LOW") if levels else "LOW"
        sessions_meta.append({
            "session_id": s["session_id"], "agent": s["agent"], "cwd": s["cwd"],
            "start": s["start"], "end": s["end"], "modes": s["modes"],
            "request_count": s["request_count"], "allow_count": allow_n,
            "deny_count": deny_n, "max_risk": max_risk, "max_level": max_level,
            "timeline": tl,
        })

    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": os.path.basename(log_path),
        "policy": policy.to_dict(),
        "allowlist_text": policy_to_allowlist_text(policy),
        "presets": {name: {"domains": spec.get("allow_domains", []),
                           "denies": spec.get("deny_domains", [])}
                    for name, spec in PRESETS.items()},
        "kpis": analysis["kpis"],
        "trend": analysis["trend"],
        "top_risky_hosts": analysis["top_risky_hosts"],
        "top_blocked_hosts": analysis["top_blocked_hosts"],
        "sessions": sessions_meta,
        "events": [
            {k: e.get(k) for k in ("ts", "_ts_iso", "agent", "cwd", "method", "host", "port",
                                   "url", "action", "reason", "risk_score", "risk_level",
                                   "risk_reasons", "bytes_up", "bytes_down", "mode")}
            for e in events
        ],
        "reports": None,
        "verify": None,
    }

    report = build_report(log_path, allowlist_path, policy, log_label=payload["source"])
    payload["reports"] = {"markdown": render_markdown(report), "json": json.dumps(report, indent=2)}

    if with_verify:
        try:
            from agentgator.verify import run_verify
            vr = run_verify(policy)
            payload["verify"] = {
                "probes": [{"name": p.name, "status": p.status, "detail": p.detail}
                           for p in vr.probes],
                "ok": vr.ok,
            }
        except Exception as exc:  # noqa: BLE001 — never fail a build over verify
            payload["verify"] = {"probes": [], "ok": False,
                                 "error": f"{exc.__class__.__name__}: {exc}"}
    return payload


# ------------------------------------------------------------------ HTML shell
TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:,">
<title>AgentGator — Security Console</title>
<style>
:root{
  --bg:#0d1117; --panel:#161b22; --panel2:#1c2129; --border:#30363d;
  --text:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --accent2:#388bfd;
  --low:#3fb950; --medium:#d29922; --high:#f85149; --critical:#ff7b72;
  --ok:#238636; --deny:#da3633;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:var(--bg);color:var(--text);
  font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;
  font-variant-numeric:tabular-nums}
header{display:flex;flex-wrap:wrap;align-items:baseline;gap:12px;
  padding:14px 20px 0;border-bottom:1px solid var(--border)}
header h1{font-size:18px;margin:0;letter-spacing:.3px}
header .sub{color:var(--muted);font-size:12px}
nav{display:flex;gap:4px;margin-left:auto;flex-wrap:wrap}
nav button{background:none;border:1px solid transparent;border-bottom:none;color:var(--muted);
  padding:8px 14px;border-radius:6px 6px 0 0;cursor:pointer;font-size:13px}
nav button:hover{color:var(--text)}
nav button:focus-visible{outline:2px solid var(--accent);outline-offset:-2px}
nav button[aria-selected="true"]{color:var(--text);background:var(--panel);
  border-color:var(--border);font-weight:600}
main{padding:18px 20px 40px;max-width:1400px;margin:0 auto}
section[role="tabpanel"][hidden]{display:none}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:18px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
.card .label{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.8px}
.card .value{font-size:24px;font-weight:700;margin-top:2px}
.card .value.warn{color:var(--high)}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:8px;
  padding:14px 16px;margin-bottom:18px}
.panel h2{font-size:14px;margin:0 0 10px;color:var(--text)}
.panel h3{font-size:13px;margin:14px 0 8px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px}
.pill{background:var(--panel2);border:1px solid var(--border);color:var(--muted);
  border-radius:999px;padding:4px 12px;font-size:12px;cursor:pointer}
.pill:focus-visible{outline:2px solid var(--accent)}
.pill[aria-pressed="true"]{color:var(--text);border-color:var(--accent);background:#1f2937}
.pill-group{display:inline-flex;gap:6px}
.pill.sev-LOW[aria-pressed="true"]{border-color:var(--low);color:var(--low)}
.pill.sev-MEDIUM[aria-pressed="true"]{border-color:var(--medium);color:var(--medium)}
.pill.sev-HIGH[aria-pressed="true"]{border-color:var(--high);color:var(--high)}
.pill.sev-CRITICAL[aria-pressed="true"]{border-color:var(--critical);color:var(--critical)}
input[type="search"],textarea,select{background:var(--panel2);border:1px solid var(--border);
  color:var(--text);border-radius:6px;padding:7px 10px;font:inherit;font-size:13px}
input[type="search"]{min-width:220px;flex:1}
input:focus,textarea:focus,select:focus{outline:1px solid var(--accent)}
textarea{width:100%;min-height:130px;resize:vertical;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.6px;
  cursor:pointer;user-select:none;white-space:nowrap}
th:hover{color:var(--text)}
th .arrow{color:var(--accent)}
tbody tr.row{cursor:pointer}
tbody tr.row:hover{background:var(--panel2)}
td.num,th.num{text-align:right}
.badge{display:inline-block;border-radius:999px;padding:1px 9px;font-size:11px;font-weight:600;
  border:1px solid var(--border);white-space:nowrap}
.badge.LOW{color:var(--low);border-color:#2ea04366}
.badge.MEDIUM{color:var(--medium);border-color:#d2992266}
.badge.HIGH{color:var(--high);border-color:#f8514966}
.badge.CRITICAL{color:#fff;background:var(--deny);border-color:var(--deny)}
.badge.ALLOW{color:var(--low);border-color:#2ea04366}
.badge.DENY{color:var(--high);border-color:#f8514966}
.badge.ERROR{color:var(--muted)}
.badge.PASS{color:var(--low);border-color:#2ea04366}
.badge.FAIL{color:#fff;background:var(--deny);border-color:var(--deny)}
.badge.SKIP{color:var(--muted)}
.reason{display:inline-block;background:#1f2937;border:1px solid var(--border);border-radius:4px;
  padding:1px 7px;font-size:11px;color:var(--accent);margin:2px 3px 2px 0;font-family:ui-monospace,Menlo,monospace}
.detail-row td{background:#11151c}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.muted{color:var(--muted)}
.small{font-size:12px}
.chart-wrap{overflow-x:auto}
svg text{font-family:inherit}
.session-card{background:var(--panel2);border:1px solid var(--border);border-radius:8px;
  margin-bottom:10px;overflow:hidden}
.session-head{display:flex;flex-wrap:wrap;gap:10px;align-items:center;padding:10px 14px;cursor:pointer}
.session-head:focus-visible{outline:2px solid var(--accent);outline-offset:-2px}
.session-head .agent{font-weight:700}
.session-head .cwd{color:var(--accent);font-family:ui-monospace,Menlo,monospace;font-size:12px;
  word-break:break-all}
.session-body{padding:0 14px 12px;overflow-x:auto}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}
@media (max-width:900px){.grid2{grid-template-columns:1fr}}
label.ctl{display:block;color:var(--muted);font-size:12px;margin:10px 0 4px}
button.btn{background:#21262d;border:1px solid var(--border);color:var(--text);border-radius:6px;
  padding:7px 14px;font:inherit;font-size:13px;cursor:pointer}
button.btn:hover{border-color:var(--accent)}
button.btn:focus-visible{outline:2px solid var(--accent)}
button.btn.primary{background:var(--ok);border-color:#2ea04366}
  .preset-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:8px}
.preset{display:flex;gap:8px;align-items:flex-start;background:var(--panel2);
  border:1px solid var(--border);border-radius:6px;padding:8px 10px;font-size:12px}
.preset input{margin-top:3px}
.diff{background:#11151c;border:1px solid var(--border);border-radius:6px;padding:10px;
  font-family:ui-monospace,Menlo,monospace;font-size:12px;white-space:pre;overflow-x:auto;
  max-height:320px;overflow-y:auto}
.diff .add{color:var(--low)} .diff .del{color:var(--high)} .diff .ctx{color:var(--muted)}
.flip-stat{display:flex;gap:14px;flex-wrap:wrap;margin:8px 0}
.flip-stat .box{background:var(--panel2);border:1px solid var(--border);border-radius:8px;
  padding:10px 16px;text-align:center}
.flip-stat .n{font-size:26px;font-weight:700}
.flip-stat .t{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.6px}
footer{color:var(--muted);font-size:11px;padding:0 20px 20px;text-align:center}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
</style>
</head>
<body>
<header>
  <h1>🐊 AgentGator</h1>
  <span class="sub" id="src-line">security console</span>
  <nav role="tablist" aria-label="Console sections">
    <button role="tab" id="tab-btn-overview" aria-controls="tab-overview" aria-selected="true">Overview &amp; Threat Feed</button>
    <button role="tab" id="tab-btn-sessions" aria-controls="tab-sessions" aria-selected="false">Session Explorer</button>
    <button role="tab" id="tab-btn-whatif" aria-controls="tab-whatif" aria-selected="false">Policy What-If</button>
    <button role="tab" id="tab-btn-verify" aria-controls="tab-verify" aria-selected="false">Verification &amp; Compliance</button>
  </nav>
</header>
<main>
  <section role="tabpanel" id="tab-overview" aria-labelledby="tab-btn-overview" tabindex="0">
    <div class="cards" id="kpi-cards"></div>
    <div class="panel">
      <h2>Egress timeline — allowed vs blocked vs flagged</h2>
      <div class="chart-wrap" id="chart"></div>
    </div>
    <div class="panel">
      <h2>Threat feed</h2>
      <div class="toolbar" id="sev-pills" role="group" aria-label="Filter by severity"></div>
      <div class="toolbar">
        <span class="muted small">Agent</span>
        <select id="agent-filter" aria-label="Filter events by agent"></select>
        <label class="sr-only" for="feed-search">Search events</label>
        <input type="search" id="feed-search" placeholder="Search host, URL, reason…">
        <div class="pill-group" id="feed-sort" role="group" aria-label="Sort order"></div>
        <span class="muted small" id="feed-count"></span>
      </div>
      <div style="overflow-x:auto">
        <table id="feed-table" aria-label="Risk events">
          <thead><tr>
            <th data-key="ts">Time <span class="arrow"></span></th>
            <th data-key="host">Host <span class="arrow"></span></th>
            <th data-key="method">Method <span class="arrow"></span></th>
            <th data-key="action">Action <span class="arrow"></span></th>
            <th data-key="risk_score" class="num">Risk <span class="arrow"></span></th>
            <th data-key="bytes_up" class="num">Up <span class="arrow"></span></th>
            <th>Reasons</th>
          </tr></thead>
          <tbody id="feed-body"></tbody>
        </table>
      </div>
    </div>
    <div class="grid2">
      <div class="panel"><h2>Top risky hosts</h2><div id="top-risky"></div></div>
      <div class="panel"><h2>Top blocked hosts</h2><div id="top-blocked"></div></div>
    </div>
  </section>

  <section role="tabpanel" id="tab-sessions" aria-labelledby="tab-btn-sessions" tabindex="0" hidden>
    <div class="panel">
      <h2>Sessions <span class="muted small">(agent, cwd, 30-min-gap grouping — click a card to expand)</span></h2>
      <div class="toolbar">
        <span class="muted small">Agent</span>
        <select id="session-agent-filter" aria-label="Filter sessions by agent"></select>
        <span class="muted small" id="session-count"></span>
      </div>
      <div id="session-list"></div>
    </div>
  </section>

  <section role="tabpanel" id="tab-whatif" aria-labelledby="tab-btn-whatif" tabindex="0" hidden>
    <div class="grid2">
      <div class="panel">
        <h2>Proposed policy</h2>
        <label class="ctl" for="wi-mode">Enforcement mode</label>
        <select id="wi-mode">
          <option value="allowlist">allowlist</option>
          <option value="audit">audit (log only)</option>
          <option value="off">off (deny all external)</option>
        </select>
        <label class="ctl">Presets (toggle to add/remove their domains)</label>
        <div class="preset-grid" id="preset-grid"></div>
        <label class="ctl" for="wi-allow">Allowlist — one domain per line, leading dot = apex + subdomains</label>
        <textarea id="wi-allow" spellcheck="false" aria-label="Proposed allowlist"></textarea>
        <label class="ctl" for="wi-deny">Denylist (always overrides allow)</label>
        <textarea id="wi-deny" spellcheck="false" aria-label="Proposed denylist"></textarea>
        <p class="muted small">Replays all embedded historical events live in this browser.
        Disk logs are strictly read-only.</p>
      </div>
      <div class="panel">
        <h2>Simulation results</h2>
        <div class="flip-stat">
          <div class="box"><div class="n" id="wi-a2d" style="color:var(--high)">0</div><div class="t">Allow → Deny</div></div>
          <div class="box"><div class="n" id="wi-d2a" style="color:var(--low)">0</div><div class="t">Deny → Allow</div></div>
          <div class="box"><div class="n" id="wi-total">0</div><div class="t">Events replayed</div></div>
        </div>
        <h3>Flipped hosts</h3>
        <div style="overflow-x:auto;max-height:260px;overflow-y:auto">
          <table id="wi-hosts"><thead><tr><th>Host</th><th class="num">Allow→Deny</th><th class="num">Deny→Allow</th></tr></thead>
          <tbody id="wi-hosts-body"></tbody></table>
        </div>
        <h3>Allowlist diff <button class="btn" id="wi-copy" type="button">Copy diff</button></h3>
        <div class="diff" id="wi-diff" tabindex="0" aria-label="Unified diff of allowlists"></div>
        <p class="muted small" id="wi-sessions"></p>
      </div>
    </div>
  </section>

  <section role="tabpanel" id="tab-verify" aria-labelledby="tab-btn-verify" tabindex="0" hidden>
    <div class="panel">
      <h2>Verification probes</h2>
      <div id="verify-table"></div>
    </div>
    <div class="grid2">
      <div class="panel"><h2>Active policy summary</h2><div id="policy-summary"></div></div>
      <div class="panel">
        <h2>Compliance export</h2>
        <p class="small muted">Generated from the embedded analysis — no disk writes.</p>
        <p>
          <button class="btn primary" id="dl-md" type="button">⬇ Download Markdown report</button>
          <button class="btn" id="dl-json" type="button">⬇ Download JSON report</button>
        </p>
        <div class="diff" id="report-preview" style="max-height:260px" tabindex="0" aria-label="Report preview"></div>
      </div>
    </div>
  </section>
</main>
<footer>AgentGator — offline console · zero external dependencies · source logs read-only</footer>
<script id="ag-data" type="application/json">__AG_DATA__</script>
<script>
"use strict";
const DATA = JSON.parse(document.getElementById("ag-data").textContent);

/* ---------------- helpers ---------------- */
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmtNum = (n) => Number(n || 0).toLocaleString("en-US");
function fmtBytes(n){
  n = Number(n || 0);
  const units = ["B","KB","MB","GB","TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1){ n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(1)) + " " + units[i];
}
function fmtTime(ts){
  if (!ts) return "—";
  const d = new Date(ts);
  if (isNaN(d)) return esc(ts);
  return d.toISOString().replace("T"," ").slice(5,16);
}
const sevRank = {LOW:0, MEDIUM:1, HIGH:2, CRITICAL:3};

/* ---------------- tabs ---------------- */
const tabs = ["overview","sessions","whatif","verify"];
function selectTab(name){
  for (const t of tabs){
    const btn = $("tab-btn-" + t), panel = $("tab-" + t);
    const on = t === name;
    btn.setAttribute("aria-selected", on ? "true" : "false");
    panel.hidden = !on;
  }
}
for (const t of tabs){
  $("tab-btn-" + t).addEventListener("click", () => selectTab(t));
}
document.querySelector("nav").addEventListener("keydown", (e) => {
  const idx = tabs.indexOf(document.activeElement.id.replace("tab-btn-",""));
  if (idx < 0) return;
  let next = null;
  if (e.key === "ArrowRight") next = tabs[(idx + 1) % tabs.length];
  if (e.key === "ArrowLeft") next = tabs[(idx - 1 + tabs.length) % tabs.length];
  if (next){ e.preventDefault(); $("tab-btn-" + next).focus(); selectTab(next); }
});

/* ---------------- tab 1: KPIs ---------------- */
function renderKpis(){
  const k = DATA.kpis;
  const cards = [
    ["Total Requests", fmtNum(k.total_requests), false],
    ["Blocked", fmtNum(k.blocked), k.blocked > 0],
    ["High/Critical Alerts", fmtNum(k.high_critical), k.high_critical > 0],
    ["Bytes Uploaded", fmtBytes(k.bytes_up), false],
    ["Unique Hosts", fmtNum(k.unique_hosts), false],
    ["Sessions", fmtNum(k.sessions), false],
  ];
  $("kpi-cards").innerHTML = cards.map(([label, value, warn]) =>
    `<div class="card"><div class="label">${esc(label)}</div>` +
    `<div class="value${warn ? " warn" : ""}">${esc(value)}</div></div>`).join("");
  $("src-line").textContent = `${DATA.source} · generated ${esc(DATA.generated_at)} · ` +
    `mode ${esc(DATA.policy.mode)}`;
}

/* ---------------- tab 1: SVG chart ---------------- */
function renderChart(){
  const buckets = DATA.trend;
  const wrap = $("chart");
  if (!buckets || !buckets.length){ wrap.innerHTML = `<p class="muted">No timeline data.</p>`; return; }
  // Measure the card so the SVG stretches across the full width (no gutters).
  const W = Math.max(560, Math.floor(wrap.clientWidth) || 860), H = 230, PAD_L = 46, PAD_R = 12, PAD_T = 14, PAD_B = 40;
  const iw = W - PAD_L - PAD_R, ih = H - PAD_T - PAD_B;
  const maxV = Math.max(1, ...buckets.map(b => Math.max(b.allowed, b.blocked, b.flagged)));
  const n = buckets.length;
  const slot = iw / n;
  const bw = Math.max(2, Math.min(18, slot * 0.32));
  const y = (v) => PAD_T + ih - (v / maxV) * ih;
  let bars = "", line = "", xlabels = "";
  buckets.forEach((b, i) => {
    const cx = PAD_L + slot * i + slot / 2;
    const hA = ih - (y(b.allowed) - PAD_T), hB = ih - (y(b.blocked) - PAD_T);
    bars += `<rect x="${(cx - bw - 1).toFixed(1)}" y="${y(b.allowed).toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(0,hA).toFixed(1)}" fill="#3fb950" opacity="0.85"><title>${esc(b.start)} allowed ${b.allowed}</title></rect>`;
    bars += `<rect x="${(cx + 1).toFixed(1)}" y="${y(b.blocked).toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(0,hB).toFixed(1)}" fill="#f85149" opacity="0.85"><title>${esc(b.start)} blocked ${b.blocked}</title></rect>`;
    line += (i === 0 ? "M" : "L") + cx.toFixed(1) + " " + y(b.flagged).toFixed(1) + " ";
    if (i % Math.ceil(n / 8) === 0){
      const lbl = b.start.slice(5, 16).replace("T", " ");
      xlabels += `<text x="${cx.toFixed(1)}" y="${H - PAD_B + 18}" fill="#8b949e" font-size="10" text-anchor="middle">${esc(lbl)}</text>`;
    }
  });
  let grid = "";
  for (let g = 0; g <= 4; g++){
    const v = Math.round(maxV * g / 4), gy = y(v);
    grid += `<line x1="${PAD_L}" y1="${gy.toFixed(1)}" x2="${W - PAD_R}" y2="${gy.toFixed(1)}" stroke="#30363d" stroke-width="1"/>` +
      `<text x="${PAD_L - 6}" y="${(gy + 3).toFixed(1)}" fill="#8b949e" font-size="10" text-anchor="end">${v}</text>`;
  }
  wrap.innerHTML =
    `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img" ` +
    `aria-label="Timeline chart of allowed, blocked and flagged requests" preserveAspectRatio="xMidYMid meet">` +
    grid + bars +
    `<path d="${line.trim()}" fill="none" stroke="#d29922" stroke-width="2"/>` +
    buckets.map((b, i) => {
      const cx = PAD_L + slot * i + slot / 2;
      return `<circle cx="${cx.toFixed(1)}" cy="${y(b.flagged).toFixed(1)}" r="2.5" fill="#d29922"><title>${esc(b.start)} flagged ${b.flagged}</title></circle>`;
    }).join("") +
    xlabels +
    `<g font-size="11">` +
    `<rect x="${PAD_L}" y="${H - 14}" width="10" height="10" fill="#3fb950"/><text x="${PAD_L + 14}" y="${H - 5}" fill="#8b949e">Allowed</text>` +
    `<rect x="${PAD_L + 80}" y="${H - 14}" width="10" height="10" fill="#f85149"/><text x="${PAD_L + 94}" y="${H - 5}" fill="#8b949e">Blocked</text>` +
    `<line x1="${PAD_L + 165}" y1="${H - 9}" x2="${PAD_L + 185}" y2="${H - 9}" stroke="#d29922" stroke-width="2"/><text x="${PAD_L + 190}" y="${H - 5}" fill="#8b949e">Flagged (HIGH+)</text>` +
    `</g></svg>`;
}

/* ---------------- multi-agent filter ---------------- */
/* AW-FILTER-CORE:START — pure helpers, exercised by Node JS-core tests */
function uniqueAgents(events){
  const s = new Set();
  for (const e of (events || [])) s.add(String(e.agent || "?"));
  return [...s].sort();
}
function filterByAgent(events, agent){
  const evs = events || [];
  if (!agent || agent === "ALL") return evs.slice();
  return evs.filter(e => String(e.agent || "?") === agent);
}
/* AW-FILTER-CORE:END */
const agentFilterState = {agent: "ALL"};
function setAgentFilter(agent){
  agentFilterState.agent = agent || "ALL";
  for (const id of ["agent-filter", "session-agent-filter"]){
    const sel = $(id);
    if (sel) sel.value = agentFilterState.agent;
  }
  renderFeed();
  renderSessions();
}
function renderAgentFilters(){
  const opts = ['<option value="ALL">All agents</option>']
    .concat(uniqueAgents(DATA.events).map(a => `<option value="${esc(a)}">${esc(a)}</option>`)).join("");
  for (const id of ["agent-filter", "session-agent-filter"]){
    const sel = $(id);
    if (!sel) continue;
    sel.innerHTML = opts;
    sel.value = agentFilterState.agent;
    sel.addEventListener("change", () => setAgentFilter(sel.value));
  }
}

/* ---------------- tab 1: threat feed ---------------- */
const feedState = {sev: "ALL", q: "", sortKey: "risk_score", sortDir: -1, sortMode: "risk", expanded: new Set()};
function renderSevPills(){
  const sevs = ["ALL", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
  $("sev-pills").innerHTML = sevs.map(s =>
    `<button type="button" class="pill sev-${s}" data-sev="${s}" aria-pressed="${feedState.sev === s}">${s}</button>`
  ).join("");
  for (const btn of $("sev-pills").querySelectorAll("button")){
    btn.addEventListener("click", () => { feedState.sev = btn.dataset.sev; renderSevPills(); renderFeed(); });
  }
}
function renderSortToggle(){
  const wrap = $("feed-sort");
  const modes = [["risk", "Highest risk"], ["time", "Newest first"]];
  wrap.innerHTML = modes.map(([m, label]) =>
    `<button type="button" class="pill" data-sort="${m}" aria-pressed="${feedState.sortMode === m}">${label}</button>`
  ).join("");
  for (const b of wrap.querySelectorAll("button")){
    b.addEventListener("click", () => {
      feedState.sortMode = b.dataset.sort;
      if (feedState.sortMode === "risk"){ feedState.sortKey = "risk_score"; feedState.sortDir = -1; }
      else { feedState.sortKey = "ts"; feedState.sortDir = -1; }
      renderSortToggle();
      renderFeed();
    });
  }
}

function filteredEvents(){
  let evs = filterByAgent(DATA.events, agentFilterState.agent);
  if (feedState.sev !== "ALL") evs = evs.filter(e => e.risk_level === feedState.sev);
  const q = feedState.q.trim().toLowerCase();
  if (q) evs = evs.filter(e =>
    String(e.host || "").toLowerCase().includes(q) ||
    String(e.url || "").toLowerCase().includes(q) ||
    String(e.reason || "").toLowerCase().includes(q) ||
    (e.risk_reasons || []).join(" ").toLowerCase().includes(q));
  const k = feedState.sortKey, dir = feedState.sortDir;
  evs = [...evs].sort((a, b) => {
    let av, bv;
    if (k === "ts"){ av = a.ts || ""; bv = b.ts || ""; }
    else if (k === "risk_score"){ av = a.risk_score ?? -1; bv = b.risk_score ?? -1; }
    else if (k === "bytes_up"){ av = a.bytes_up ?? 0; bv = b.bytes_up ?? 0; }
    else { av = String(a[k] ?? ""); bv = String(b[k] ?? ""); }
    if (av < bv) return -1 * dir;
    if (av > bv) return 1 * dir;
    if (k === "risk_score"){
      // tie-break: newest first
      return (b.ts || "").localeCompare(a.ts || "");
    }
    return 0;
  });
  return evs;
}
function renderFeed(){
  const evs = filteredEvents();
  $("feed-count").textContent = `${fmtNum(evs.length)} of ${fmtNum(DATA.events.length)} events`;
  const rows = [];
  evs.slice(0, 400).forEach((e, i) => {
    const key = `${e.ts}|${e.host}|${i}`;
    const reasons = e.risk_reasons || [];
    const shown = reasons.slice(0, 3);
    rows.push(`<tr class="row" data-key="${esc(key)}" tabindex="0" aria-expanded="false">
      <td class="mono">${esc(fmtTime(e.ts))}</td>
      <td class="mono">${esc(e.host || "?")}${e.port && e.port !== 443 && e.port !== 80 ? ":" + e.port : ""}</td>
      <td>${esc(e.method || "")}</td>
      <td><span class="badge ${esc(e.action || "ERROR")}">${esc(e.action || "?")}</span></td>
      <td class="num"><span class="badge ${esc(e.risk_level || "LOW")}">${e.risk_score ?? 0}</span></td>
      <td class="num muted">${e.bytes_up ? fmtBytes(e.bytes_up) : "—"}</td>
      <td>${shown.map(r => `<span class="reason">${esc(r)}</span>`).join("")}${reasons.length > 3 ? ` <span class="muted small">+${reasons.length - 3}</span>` : ""}${!reasons.length ? '<span class="muted small">—</span>' : ""}</td>
    </tr>`);
    if (feedState.expanded.has(key)){
      rows.push(`<tr class="detail-row"><td colspan="7">
        <div class="mono muted" style="word-break:break-all">${esc(e.url || "")}</div>
        <div style="margin-top:6px">${(e.risk_reasons || []).map(r => `<span class="reason">${esc(r)}</span>`).join("") || '<span class="muted small">no risk reasons</span>'}</div>
        <div class="muted small" style="margin-top:6px">agent ${esc(e.agent || "?")} · cwd ${esc(e.cwd || "?")} · mode ${esc(e.mode || "?")} · reason ${esc(e.reason || "")} · up ${fmtBytes(e.bytes_up)} / down ${fmtBytes(e.bytes_down)}</div>
      </td></tr>`);
    }
  });
  if (!evs.length) rows.push(`<tr><td colspan="7" class="muted">No events match the current filters.</td></tr>`);
  $("feed-body").innerHTML = rows.join("");
  for (const tr of $("feed-body").querySelectorAll("tr.row")){
    const toggle = () => {
      const key = tr.dataset.key;
      if (feedState.expanded.has(key)) feedState.expanded.delete(key);
      else feedState.expanded.add(key);
      renderFeed();
    };
    tr.addEventListener("click", toggle);
    tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " "){ ev.preventDefault(); toggle(); } });
  }
  for (const th of $("feed-table").querySelectorAll("th")){
    th.onclick = () => {
      const k = th.dataset.key;
      if (!k) return;  // non-sortable column (e.g. Reasons)
      if (feedState.sortKey === k) feedState.sortDir *= -1;
      else { feedState.sortKey = k; feedState.sortDir = k === "ts" || k === "risk_score" || k === "bytes_up" ? -1 : 1; }
      feedState.sortMode = k === "risk_score" ? "risk" : k === "ts" ? "time" : "custom";
      renderSortToggle();
      renderFeed();
    };
  }
  for (const th of $("feed-table").querySelectorAll("th[data-key]")){
    const arrow = th.querySelector(".arrow");
    if (arrow) arrow.textContent = th.dataset.key === feedState.sortKey ? (feedState.sortDir === 1 ? "▲" : "▼") : "";
  }
}
function renderTopHosts(){
  const risky = DATA.top_risky_hosts || [], blocked = DATA.top_blocked_hosts || [];
  $("top-risky").innerHTML = risky.length ? `<table><thead><tr><th>Host</th><th class="num">Reqs</th><th class="num">Max risk</th><th class="num">Blocked</th></tr></thead><tbody>` +
    risky.map(r => `<tr><td class="mono">${esc(r.host)}</td><td class="num">${r.count}</td><td class="num"><span class="badge ${r.max_score >= 85 ? "CRITICAL" : r.max_score >= 60 ? "HIGH" : r.max_score >= 25 ? "MEDIUM" : "LOW"}">${r.max_score}</span></td><td class="num">${r.blocked}</td></tr>`).join("") + "</tbody></table>"
    : `<p class="muted">No data.</p>`;
  $("top-blocked").innerHTML = blocked.length ? `<table><thead><tr><th>Host</th><th class="num">Blocked</th></tr></thead><tbody>` +
    blocked.map(r => `<tr><td class="mono">${esc(r.host)}</td><td class="num">${r.blocked}</td></tr>`).join("") + "</tbody></table>"
    : `<p class="muted">Nothing blocked 🎉</p>`;
}

/* ---------------- tab 2: sessions ---------------- */
function renderSessions(){
  const list = $("session-list");
  const sessions = filterByAgent(DATA.sessions, agentFilterState.agent);
  const countEl = $("session-count");
  if (countEl) countEl.textContent = sessions.length
    ? `${sessions.length} of ${DATA.sessions.length} sessions` : "";
  if (!sessions.length){
    list.innerHTML = `<p class="muted">No sessions match the current agent filter.</p>`;
    return;
  }
  list.innerHTML = sessions.map((s, i) => `
    <div class="session-card">
      <div class="session-head" role="button" tabindex="0" aria-expanded="false" data-idx="${i}">
        <span class="agent">${esc(s.agent)}</span>
        <span class="cwd">${esc(s.cwd)}</span>
        <span class="muted small">${esc(fmtTime(s.start))} → ${esc(fmtTime(s.end))}</span>
        <span class="muted small">mode ${esc((s.modes || []).join(","))}</span>
        <span class="badge ALLOW small">${s.allow_count} ✓</span>
        <span class="badge DENY small">${s.deny_count} ✗</span>
        <span class="badge ${esc(s.max_level)}">max risk ${s.max_risk}</span>
        <span class="muted small" style="margin-left:auto">▸ ${s.request_count} requests</span>
      </div>
      <div class="session-body" id="sess-body-${i}" hidden></div>
    </div>`).join("");
  for (const head of list.querySelectorAll(".session-head")){
    const toggle = () => {
      const i = head.dataset.idx;
      const body = $("sess-body-" + i);
      const open = body.hidden;
      body.hidden = !open;
      head.setAttribute("aria-expanded", open ? "true" : "false");
      if (open && !body.dataset.loaded){
        const s = sessions[Number(i)];
        body.dataset.loaded = "1";
        body.innerHTML = `<table><thead><tr><th>Time</th><th>Host</th><th>Action</th><th>Risk</th><th>Reasons</th></tr></thead><tbody>` +
          s.timeline.map(e => `<tr>
            <td class="mono">${esc(fmtTime(e.ts))}</td>
            <td class="mono">${esc(e.host || "?")}</td>
            <td><span class="badge ${esc(e.action || "ERROR")}">${esc(e.action || "?")}</span></td>
            <td class="num"><span class="badge ${esc(e.risk_level || "LOW")}">${e.risk_score ?? 0}</span></td>
            <td>${(e.risk_reasons || []).map(r => `<span class="reason">${esc(r)}</span>`).join("") || ""}</td>
          </tr>`).join("") + "</tbody></table>";
      }
    };
    head.addEventListener("click", toggle);
    head.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " "){ ev.preventDefault(); toggle(); } });
  }
}

/* ---------------- tab 3: what-if simulator ---------------- */
/* AG-SIM-CORE:START — mirrors agentgator.proxy._policy_decision (keep in sync) */
const LOCALHOST_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);
function normHost(h){
  if (typeof h !== "string") return null;
  h = h.trim().toLowerCase().replace(/\.+$/, "");
  if (!h) return null;
  if (h.includes(":")){  // IPv6 literal, optionally bracketed
    if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
    return /^[0-9a-f:.]+$/.test(h) ? h : null;
  }
  if (!/^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/.test(h)) return null;
  return h;
}
function matches(pattern, host){
  if (pattern.startsWith(".")) return host === pattern.slice(1) || host.endsWith(pattern);
  return host === pattern;
}
function decide(hostRaw, pol){
  const host = normHost(hostRaw);
  if (pol.mode === "off"){
    // strict-offline: zero external egress — loopback only
    return LOCALHOST_HOSTS.has(host) ? "ALLOW" : "DENY";
  }
  if (!host) return "DENY";
  for (const d of pol.deny) if (matches(d, host)) return "DENY";
  if (pol.mode === "audit") return "ALLOW";
  for (const a of pol.allow) if (matches(a, host)) return "ALLOW";
  return "DENY";
}
/* AG-SIM-CORE:END */
function parseList(text){
  const out = [];
  for (const raw of String(text).split("\n")){
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    out.push(line);
  }
  return out;
}
function currentPolicy(){
  return {
    mode: $("wi-mode").value,
    allow: parseList($("wi-allow").value).map(p => p.toLowerCase()),
    deny: parseList($("wi-deny").value).map(p => p.toLowerCase()),
  };
}
function runWhatIf(){
  const pol = currentPolicy();
  const a2d = [], d2a = [];
  const sessAffected = new Set();
  for (const e of DATA.events){
    let cur = e.action;
    if (cur !== "ALLOW" && cur !== "DENY") cur = decide(e.host, {mode: DATA.policy.mode, allow: DATA.policy.allow_domains.map(s => s.toLowerCase()), deny: DATA.policy.deny_domains.map(s => s.toLowerCase())});
    const prop = decide(e.host, pol);
    if (cur === prop) continue;
    const brief = {host: e.host, from: cur, to: prop, ts: e.ts};
    if (cur === "ALLOW") a2d.push(brief); else d2a.push(brief);
    sessAffected.add(`${e.agent}|${e.cwd}`);
  }
  $("wi-a2d").textContent = fmtNum(a2d.length);
  $("wi-d2a").textContent = fmtNum(d2a.length);
  $("wi-total").textContent = fmtNum(DATA.events.length);
  const hosts = new Map();
  for (const b of a2d){ const h = hosts.get(b.host) || {a2d:0, d2a:0}; h.a2d++; hosts.set(b.host, h); }
  for (const b of d2a){ const h = hosts.get(b.host) || {a2d:0, d2a:0}; h.d2a++; hosts.set(b.host, h); }
  const sorted = [...hosts.entries()].sort((x, y) => (y[1].a2d + y[1].d2a) - (x[1].a2d + x[1].d2a)).slice(0, 30);
  $("wi-hosts-body").innerHTML = sorted.length
    ? sorted.map(([h, c]) => `<tr><td class="mono">${esc(h || "?")}</td><td class="num">${c.a2d}</td><td class="num">${c.d2a}</td></tr>`).join("")
    : `<tr><td colspan="3" class="muted">No policy flips — proposed policy behaves identically on history.</td></tr>`;
  $("wi-sessions").textContent = sessAffected.size
    ? `Affected sessions: ${[...sessAffected].join(", ")}` : "";
  renderDiff(policyDomainLines(DATA.policy.allow_domains, DATA.policy.deny_domains),
             policyDomainLines(pol.allow, pol.deny));
  whatIfState.a2d = a2d; whatIfState.d2a = d2a;
}
function policyDomainLines(allow, deny){
  const lines = [];
  for (const d of allow || []){
    const t = String(d).trim().toLowerCase();
    if (t) lines.push(t);
  }
  for (const d of deny || []){
    const t = String(d).trim().toLowerCase();
    if (t) lines.push("# deny: " + t);
  }
  return lines;
}
const whatIfState = {a2d: [], d2a: []};
function lcsDiff(a, b){
  const n = a.length, m = b.length;
  const dp = Array.from({length: n + 1}, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--)
    for (let j = m - 1; j >= 0; j--)
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const ops = [];
  let i = 0, j = 0;
  while (i < n && j < m){
    if (a[i] === b[j]){ ops.push([" ", a[i]]); i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]){ ops.push(["-", a[i]]); i++; }
    else { ops.push(["+", b[j]]); j++; }
  }
  while (i < n) ops.push(["-", a[i++]]);
  while (j < m) ops.push(["+", b[j++]]);
  return ops;
}
function renderDiff(a, b){
  const box = $("wi-diff");
  const sameSet = a.length === b.length && [...a].sort().join("\n") === [...b].sort().join("\n");
  if (sameSet){
    box.innerHTML = `<span class="ctx">No allowlist changes</span>`;
    return;
  }
  const ops = lcsDiff(a, b);
  // collapse to hunks with 3 lines of context
  const keep = new Set();
  ops.forEach((op, i) => { if (op[0] !== " ") for (let k = i - 3; k <= i + 3; k++) if (k >= 0 && k < ops.length) keep.add(k); });
  let html = "", gap = false;
  ops.forEach((op, i) => {
    if (!keep.has(i)) {
      if (!gap && html) { html += `<span class="ctx">@@ …</span>\n`; gap = true; }
      return;
    }
    gap = false;
    const cls = op[0] === "+" ? "add" : op[0] === "-" ? "del" : "ctx";
    html += `<span class="${cls}">${op[0]}${esc(op[1])}</span>\n`;
  });
  box.innerHTML = html || `<span class="ctx">No allowlist changes</span>`;
}
function renderPresets(){
  const grid = $("preset-grid");
  grid.innerHTML = Object.entries(DATA.presets).map(([name, spec]) =>
    `<label class="preset"><input type="checkbox" data-preset="${esc(name)}"> <span><strong>${esc(name)}</strong><br><span class="muted">${(spec.domains || []).slice(0, 3).join(", ")}${(spec.domains || []).length > 3 ? " …" : ""}</span></span></label>`
  ).join("");
  for (const cb of grid.querySelectorAll("input")){
    cb.addEventListener("change", () => {
      const spec = DATA.presets[cb.dataset.preset];
      const ta = $("wi-allow");
      const lines = parseList(ta.value);
      const set = new Set(lines.map(l => l.toLowerCase()));
      for (const d of spec.domains || []){
        if (cb.checked) set.add(d.toLowerCase()); else set.delete(d.toLowerCase());
      }
      ta.value = [...set].join("\n") + (set.size ? "\n" : "");
      runWhatIf();
    });
  }
}

/* ---------------- tab 4: verify & compliance ---------------- */
function renderVerify(){
  const v = DATA.verify;
  const box = $("verify-table");
  if (!v || !v.probes || !v.probes.length){
    box.innerHTML = `<p class="muted">${v && v.error ? "Verification unavailable: " + esc(v.error) : "No verification results embedded. Run <span class='mono'>python3 -m agentgator verify</span> and rebuild."}</p>`;
  } else {
    box.innerHTML = `<table><thead><tr><th>Probe</th><th>Status</th><th>Detail</th></tr></thead><tbody>` +
      v.probes.map(p => `<tr><td class="mono">${esc(p.name)}</td><td><span class="badge ${esc(p.status)}">${esc(p.status)}</span></td><td class="small muted" style="word-break:break-word">${esc(p.detail)}</td></tr>`).join("") +
      `</tbody></table><p class="small" style="margin-top:8px">Overall: <span class="badge ${v.ok ? "PASS" : "FAIL"}">${v.ok ? "PASS" : "FAIL"}</span></p>`;
  }
  const p = DATA.policy;
  $("policy-summary").innerHTML = `<table><tbody>
    <tr><td class="muted">Mode</td><td><span class="badge ALLOW">${esc(p.mode)}</span></td></tr>
    <tr><td class="muted">Presets</td><td>${esc((p.presets || []).join(", ") || "(none)")}</td></tr>
    <tr><td class="muted">Allow domains</td><td>${fmtNum((p.allow_domains || []).length)}</td></tr>
    <tr><td class="muted">Deny domains</td><td>${fmtNum((p.deny_domains || []).length)}</td></tr>
    <tr><td class="muted">Localhost ports</td><td class="mono">${esc((p.allow_ports || []).join(", ") || "—")}</td></tr>
    <tr><td class="muted">Max upload</td><td>${fmtBytes(p.max_upload_bytes)}</td></tr>
    <tr><td class="muted">Env secret stripping</td><td>${p.strip_env ? "on" : "off"}</td></tr>
    <tr><td class="muted">Chrome for testing</td><td>${p.allow_chrome_for_testing ? "allowed" : "blocked"}</td></tr>
  </tbody></table>`;
  const md = (DATA.reports && DATA.reports.markdown) || "";
  $("report-preview").textContent = md.slice(0, 4000) || "(no report embedded)";
  const download = (name, text, mime) => {
    try {
      const blob = new Blob([text], {type: mime});
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = name;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 4000);
    } catch (err) { /* download unsupported (e.g. file:// sandbox) — ignore quietly */ }
  };
  $("dl-md").addEventListener("click", () => download("agentgator-report.md", md, "text/markdown"));
  $("dl-json").addEventListener("click", () =>
    download("agentgator-report.json", (DATA.reports && DATA.reports.json) || "{}", "application/json"));
}

/* ---------------- init ---------------- */
function initWhatIf(){
  renderPresets();
  $("wi-allow").value = DATA.allowlist_text.split("\n").filter(l => !l.startsWith("#") && l.trim()).join("\n") + "\n";
  $("wi-deny").value = DATA.policy.deny_domains.join("\n") + "\n";
  $("wi-mode").value = DATA.policy.mode;
  let timer = null;
  const schedule = () => { clearTimeout(timer); timer = setTimeout(runWhatIf, 150); };
  for (const el of [$("wi-allow"), $("wi-deny"), $("wi-mode")]) el.addEventListener("input", schedule);
  $("wi-copy").addEventListener("click", () => {
    const text = $("wi-diff").textContent;
    const done = () => { $("wi-copy").textContent = "Copied ✓"; setTimeout(() => { $("wi-copy").textContent = "Copy diff"; }, 1500); };
    try {
      if (navigator.clipboard && navigator.clipboard.writeText){
        navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
      } else fallbackCopy(text, done);
    } catch (err) { fallbackCopy(text, done); }
  });
  runWhatIf();
}
function fallbackCopy(text, done){
  try {
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    document.execCommand("copy"); ta.remove(); done();
  } catch (err) { /* clipboard unavailable */ }
}

renderKpis();
renderChart();
renderSevPills();
renderSortToggle();
renderAgentFilters();
renderFeed();
renderTopHosts();
renderSessions();
initWhatIf();
renderVerify();
$("feed-search").addEventListener("input", (e) => { feedState.q = e.target.value; renderFeed(); });
let chartResizeTimer = null;
window.addEventListener("resize", () => {
  clearTimeout(chartResizeTimer);
  chartResizeTimer = setTimeout(renderChart, 120);
});
</script>
</body>
</html>
"""


def render_html(payload: dict, max_bytes: int | None = MAX_EMBED_BYTES) -> str:
    data_json = json.dumps(payload, ensure_ascii=False, default=str).replace("</", "<\\/")
    if max_bytes is not None and len(data_json) > max_bytes:
        raise ValueError(f"embedded payload too large: {len(data_json)} bytes")
    return TEMPLATE.replace("__AG_DATA__", data_json)


def build_console(log_path: str | None, allowlist_path: str | None, out_path: str,
                  with_verify: bool = True, demo: bool = False) -> str:
    if demo or not log_path:
        log_path = demo_log_path()
    payload = build_payload(log_path, allowlist_path, with_verify=with_verify, demo=demo)
    html = render_html(payload)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    return out_path


# ------------------------------------------------------------------ live server
class _DashboardHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AgentGator-Dashboard/1.0"

    def log_message(self, fmt, *args):
        pass

    @property
    def console(self) -> "DashboardServer":
        return self.server.console  # type: ignore[attr-defined]

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8"),
                   "application/json; charset=utf-8")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self.console.refresh_if_changed()
            self._send(200, self.console.html.encode("utf-8"), "text/html; charset=utf-8")
        elif path == "/api/summary":
            self.console.refresh_if_changed()
            self._json(200, self.console.summary())
        elif path == "/api/verify":
            self.console.refresh_if_changed()
            try:
                from agentgator.verify import run_verify
                vr = run_verify(self.console.policy)
                self._json(200, {"probes": [{"name": p.name, "status": p.status, "detail": p.detail}
                                            for p in vr.probes], "ok": vr.ok})
            except Exception as exc:  # noqa: BLE001
                self._json(500, {"error": f"{exc.__class__.__name__}: {exc}"})
        else:
            self._send(404, b'{"error":"not_found"}', "application/json")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path != "/api/simulate":
            self._send(404, b'{"error":"not_found"}', "application/json")
            return
        self.console.refresh_if_changed()
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            self._json(400, {"error": "invalid_json_body"})
            return
        try:
            proposed = Policy.from_dict({
                "mode": body.get("mode", "allowlist"),
                "allow_domains": body.get("allow_domains", []),
                "deny_domains": body.get("deny_domains", []),
            })
        except (ValueError, TypeError) as exc:
            self._json(400, {"error": f"invalid_policy: {exc}"})
            return
        sim = simulate_policy(self.console.events, self.console.policy, proposed)
        self._json(200, sim)


class DashboardServer:
    """Local read-only dashboard: serves the console + /api/summary + /api/simulate.

    Automatically reloads when the backing egress log or policy file changes on disk
    so an always-on background dashboard stays live on every browser refresh.
    """

    def __init__(self, log_path: str | None = None, allowlist_path: str | None = None,
                 policy: Policy | None = None, host: str = "127.0.0.1", port: int = 8766,
                 demo: bool = False, policy_path: str | None = None):
        if demo or not log_path:
            log_path = demo_log_path()
        self.log_path = log_path
        self.allowlist_path = allowlist_path
        self.policy_path = policy_path
        self.demo = demo
        self._explicit_policy = policy
        self._lock = threading.Lock()
        self.policy = self._load_active_policy()
        self.payload = build_payload(log_path, allowlist_path, self.policy, demo=demo)
        self._cached_verify = self.payload.get("verify")
        self.events = [normalize_event(e) for e in load_events(log_path)[0]]
        self.html = render_html(self.payload, max_bytes=None)
        self._mtime_sig = self._stat_signature()
        self.host = host
        self.port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _load_active_policy(self) -> Policy:
        if self._explicit_policy is not None:
            return self._explicit_policy
        if self.demo:
            return demo_policy()
        if self.policy_path and os.path.exists(self.policy_path):
            try:
                return Policy.from_toml_file(self.policy_path)
            except (OSError, ValueError):
                pass
        if self.allowlist_path and os.path.exists(self.allowlist_path):
            with open(self.allowlist_path, encoding="utf-8") as fh:
                return policy_from_allowlist_text(fh.read())
        return Policy()

    def _stat_signature(self) -> tuple:
        sig = []
        for p in (self.log_path, self.policy_path, self.allowlist_path):
            if not p:
                sig.append(None)
                continue
            try:
                st = os.stat(p)
                sig.append((st.st_mtime_ns, st.st_size))
            except OSError:
                sig.append(None)
        return tuple(sig)

    def refresh_if_changed(self) -> bool:
        """Rebuild payload + HTML when log/policy files changed since last render."""
        if self.demo:
            return False
        sig = self._stat_signature()
        if sig == self._mtime_sig:
            return False
        with self._lock:
            sig = self._stat_signature()
            if sig == self._mtime_sig:
                return False
            self.policy = self._load_active_policy()
            payload = build_payload(self.log_path, self.allowlist_path, self.policy,
                                    with_verify=False, demo=False)
            payload["verify"] = self._cached_verify
            self.payload = payload
            self.events = [normalize_event(e) for e in load_events(self.log_path)[0]]
            self.html = render_html(self.payload, max_bytes=None)
            self._mtime_sig = sig
            return True

    def summary(self) -> dict:
        p = {k: v for k, v in self.payload.items() if k not in ("reports", "allowlist_text")}
        return p

    def start(self) -> int:
        server = ThreadingHTTPServer((self.host, self.port), _DashboardHandler)
        server.daemon_threads = True
        server.console = self
        self.port = server.server_address[1]
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever,
                                        name=f"agentgator-dashboard-{self.port}", daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> "DashboardServer":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()
