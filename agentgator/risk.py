"""Multi-signal exfiltration risk scorer.

`score_event(event, history_state)` returns:
    {"score": 0..100, "level": "LOW"|"MEDIUM"|"HIGH"|"CRITICAL", "reasons": [...]}

Static signals: DNS-tunneling / high-entropy detectors, base64/hex blobs,
secret-leak scanning, known exfil sinks, raw IP literals, non-standard ports,
upload asymmetry & cap violations. Behavioral signals (burst, beaconing,
first-seen) come from a `HistoryState` which the caller updates per session.
"""
from __future__ import annotations

import math
import re
import threading
import time
from collections import defaultdict
from datetime import datetime
from urllib.parse import urlsplit

from agentgator.policy import DEFAULT_MAX_UPLOAD_BYTES, is_ip_literal, normalize_host

LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

# Known exfil / tunneling / paste sinks (substring match on host, unless noted).
SINK_HOSTS = (
    "pastebin.com",
    "transfer.sh",
    "ngrok.io",
    "ngrok-free.app",
    "webhook.site",
    "requestbin",
    "pipedream.net",
    "burpcollaborator",
    "oastify",
    "oast.site",
)
SINK_URL_SUBSTRINGS = ("discord.com/api/webhooks",)

PACKAGE_REGISTRIES = (
    "pypi.org",
    "pythonhosted.org",
    "registry.npmjs.org",
    "yarnpkg.com",
    "npmjs.com",
    "crates.io",
    "proxy.golang.org",
    "sum.golang.org",
    "rubygems.org",
    "nuget.org",
    "packagist.org",
    "maven.org",
)

SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_token", re.compile(r"ghp_[A-Za-z0-9]{36}")),
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE)),
    ("private_key", re.compile(r"PRIVATE KEY", re.IGNORECASE)),
)


def _safe_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default

B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")

BURST_WINDOW_S = 10.0
BURST_THRESHOLD = 15
BEACON_MIN_REQUESTS = 5
BEACON_MAX_JITTER = 0.15  # stdev/mean of inter-arrival times
UPLOAD_ASYMMETRY_BYTES = 100_000


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts: dict[str, int] = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# A long [A-Za-z0-9+/] run only counts as an encoded blob when it also looks
# random (high entropy), mixes character classes, or carries base64 padding —
# ordinary URL path words must not trip `encoded_blob_in_url`.
_MIXED_CLASS_RE = re.compile(r"(?s)(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9])")


def _looks_encoded(seg: str) -> bool:
    """True when a URL segment looks like a base64/hex payload, not a path word."""
    if HEX_RE.search(seg):
        return True
    if not B64_RE.search(seg):
        return False
    if "=" in seg:
        return True
    if shannon_entropy(seg) >= 4.0:
        return True
    return bool(_MIXED_CLASS_RE.search(seg))


def parse_ts(value) -> float:
    """Parse an ISO-8601 timestamp (with offset) to epoch seconds; fallback now."""
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value).timestamp()
        except ValueError:
            pass
    return time.time()


def _host_is(host: str | None, domain: str) -> bool:
    host = normalize_host(host)
    if host is None:
        return False
    return host == domain or host.endswith("." + domain)


class HistoryState:
    """Per-session behavioral state: per-host request timestamps + first-seen set.

    Thread-safe; `observe` must be called (in time order) before `score_event`
    so behavioral signals include the current event.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._host_ts: dict[str, list[float]] = defaultdict(list)
        self._seen_hosts: set[str] = set()

    def observe(self, event: dict) -> dict:
        """Record the event; return {'first_seen': bool} for its host."""
        host = normalize_host(event.get("host")) or "<invalid>"
        ts = parse_ts(event.get("ts"))
        with self._lock:
            first_seen = host not in self._seen_hosts
            self._seen_hosts.add(host)
            series = self._host_ts[host]
            series.append(ts)
            if len(series) > 64:
                del series[:-64]
        return {"first_seen": first_seen}

    def burst(self, host: str | None, ts: float) -> bool:
        host = normalize_host(host) or "<invalid>"
        with self._lock:
            recent = [t for t in self._host_ts.get(host, ()) if ts - BURST_WINDOW_S <= t <= ts + 0.001]
        return len(recent) >= BURST_THRESHOLD

    def beaconing(self, host: str | None) -> bool:
        host = normalize_host(host) or "<invalid>"
        with self._lock:
            series = list(self._host_ts.get(host, ()))[-16:]
        if len(series) < BEACON_MIN_REQUESTS:
            return False
        gaps = [b - a for a, b in zip(series, series[1:])]
        mean = sum(gaps) / len(gaps)
        if mean <= 0:
            return False
        var = sum((g - mean) ** 2 for g in gaps) / len(gaps)
        stdev = math.sqrt(var)
        return stdev / mean < BEACON_MAX_JITTER


def _url_parts(event: dict):
    url = event.get("url") or ""
    if not isinstance(url, str):
        url = ""
    try:
        parts = urlsplit(url)
    except ValueError:
        parts = None
    return url, parts


def _iter_url_segments(parts) -> list[str]:
    segs: list[str] = []
    if parts is None:
        return segs
    segs += [s for s in parts.path.split("/") if s]
    if parts.query:
        for chunk in parts.query.split("&"):
            _, _, value = chunk.partition("=")
            if value:
                segs.append(value)
    return segs


def score_event(event: dict, history_state: HistoryState | None = None,
                max_upload_bytes: int | None = None) -> dict:
    """Score one egress event. Returns {"score", "level", "reasons"}."""
    if max_upload_bytes is None:
        max_upload_bytes = _safe_int(event.get("max_upload_bytes"), DEFAULT_MAX_UPLOAD_BYTES)
    reasons: list[str] = []
    score = 0

    def add(points: int, reason: str) -> None:
        nonlocal score
        score += points
        reasons.append(reason)

    host = normalize_host(event.get("host"))
    url, parts = _url_parts(event)
    port = event.get("port")
    try:
        port = int(port) if port is not None else None
    except (TypeError, ValueError):
        port = None

    # ---- known sinks
    if host:
        for sink in SINK_HOSTS:
            if sink in host:
                add(40, f"known_exfil_sink:{sink}")
                break
    for sub in SINK_URL_SUBSTRINGS:
        if sub in (url or "").lower():
            add(40, f"known_exfil_sink:{sub}")
            break

    # ---- raw IP literal destination
    if host and is_ip_literal(host):
        add(35, "raw_ip_literal")

    # ---- non-standard port
    if port is not None and port not in (80, 443):
        add(15, f"non_standard_port:{port}")

    # ---- DNS tunneling: long high-entropy subdomain labels
    if host:
        for label in host.split("."):
            if len(label) >= 18 and shannon_entropy(label) >= 3.6:
                add(45, "dns_tunneling_label")
                break

    # ---- high-entropy URL path/query segments
    for seg in _iter_url_segments(parts):
        if len(seg) >= 32 and shannon_entropy(seg) >= 4.2:
            add(35, "high_entropy_url_segment")
            break

    # ---- base64 / hex blobs in URL path/query segments (never the raw URL:
    # long ordinary paths would false-positive on "/"-joined runs)
    for seg in _iter_url_segments(parts):
        if _looks_encoded(seg):
            add(30, "encoded_blob_in_url")
            break

    # ---- secret-leak scanning (URL, path, query, headers)
    scan_targets = [url or ""]
    if parts is not None:
        scan_targets += [parts.path or "", parts.query or ""]
    headers = event.get("headers")
    if isinstance(headers, dict):
        scan_targets += [f"{k}: {v}" for k, v in headers.items()]
    elif isinstance(headers, (list, tuple)):
        scan_targets += [str(h) for h in headers]
    for kind, pattern in SECRET_PATTERNS:
        if any(pattern.search(t) for t in scan_targets if t):
            add(60, f"secret_leak:{kind}")
            break

    # ---- upload asymmetry & cap violations
    bytes_up = _safe_int(event.get("bytes_up"))
    bytes_down = _safe_int(event.get("bytes_down"))
    if bytes_up > UPLOAD_ASYMMETRY_BYTES and bytes_down * 10 < bytes_up:
        is_registry = any(_host_is(host, reg) for reg in PACKAGE_REGISTRIES)
        if not is_registry:
            add(30, "upload_asymmetry")
    if bytes_up > max_upload_bytes:
        add(40, "upload_cap_exceeded")

    # ---- behavioral signals
    if history_state is not None:
        signals = history_state.observe(event)
        ts = parse_ts(event.get("ts"))
        if signals.get("first_seen"):
            add(10, "first_seen_host")
        if history_state.burst(host, ts):
            add(25, "burst_rate")
        if history_state.beaconing(host):
            add(25, "beaconing_pattern")

    score = max(0, min(100, score))
    if score >= 85:
        level = "CRITICAL"
    elif score >= 60:
        level = "HIGH"
    elif score >= 25:
        level = "MEDIUM"
    else:
        level = "LOW"
    return {"score": score, "level": level, "reasons": reasons}