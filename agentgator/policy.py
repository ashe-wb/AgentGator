"""Declarative TOML policy model, domain matching, and allowlist.txt converters."""
from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass, field
from typing import Iterable

MODES = ("off", "allowlist", "audit")
DEFAULT_MAX_UPLOAD_BYTES = 5_000_000

# Hostname syntax (RFC 1123 labels); used to reject garbage hostnames.
_LABEL_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def normalize_host(host: str | None) -> str | None:
    """Lowercase, strip trailing dot, IDN->punycode. Return None if invalid/empty.

    IP literals (IPv4 and IPv6, with optional [brackets]) are returned in
    canonical compressed form; everything else must be a valid DNS name.
    """
    if not isinstance(host, str):
        return None
    host = host.strip().lower().rstrip(".")
    if not host:
        return None
    # Bracketed IPv6 literals: [::1] -> ::1
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
        if not host:
            return None
    # IP literals first: canonical compressed form (IPv4 and IPv6 alike)
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        encoded = host.encode("idna")  # nameprep + punycode; raises UnicodeError on bad input
    except UnicodeError:
        return None
    host = encoded.decode("ascii").rstrip(".")
    if not host:
        return None
    # Reject underscores and other DNS syntax violations.
    if not _LABEL_RE.match(host):
        return None
    return host


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


@dataclass
class DomainMatcher:
    """Exact + apex/subdomain matching with deny-overrides-allow precedence.

    - Plain entry ``example.com`` matches only the exact host.
    - Dotted entry ``.example.com`` matches ``example.com`` and every subdomain.
    - IP literals only match when explicitly present as an exact entry.
    """

    allow: set[str] = field(default_factory=set)
    deny: set[str] = field(default_factory=set)

    def add_allow(self, pattern: str) -> bool:
        norm = self._normalize(pattern)
        if norm is None:
            return False
        self.allow.add(norm)
        return True

    def add_deny(self, pattern: str) -> bool:
        norm = self._normalize(pattern)
        if norm is None:
            return False
        self.deny.add(norm)
        return True

    @staticmethod
    def _normalize(pattern: str) -> str | None:
        pattern = pattern.strip().lower()
        wildcard = pattern.startswith(".")
        if wildcard:
            pattern = pattern[1:]
        norm = normalize_host(pattern)
        if norm is None:
            return None
        return "." + norm if wildcard else norm

    @staticmethod
    def _matches(entry: str, host: str) -> bool:
        if entry.startswith("."):
            suffix = entry  # ".example.com"
            return host == suffix[1:] or host.endswith(suffix)
        return host == entry

    def is_denied(self, host: str | None) -> bool:
        host = normalize_host(host)
        if host is None:
            return False
        return any(self._matches(e, host) for e in self.deny)

    def is_allowed(self, host: str | None) -> bool:
        host = normalize_host(host)
        if host is None:
            return False
        # IP literals never match by domain rules; only an exact explicit entry matches.
        return any(self._matches(e, host) for e in self.allow)

    def decide(self, host: str | None) -> bool:
        """Deny always overrides allow. True means the host may be reached."""
        if self.is_denied(host):
            return False
        return self.is_allowed(host)


@dataclass
class Policy:
    mode: str = "allowlist"
    allow_domains: list[str] = field(default_factory=list)
    deny_domains: list[str] = field(default_factory=list)
    allow_ports: list[int] = field(default_factory=list)
    allow_read: list[str] = field(default_factory=list)
    allow_write: list[str] = field(default_factory=list)
    blocked_execs: list[str] = field(default_factory=list)
    strip_env: bool = True
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES
    allow_chrome_for_testing: bool = False
    # Explicit opt-in to the selected agent profile's cloud LLM provider
    # domains + env passthrough. NEVER enabled by default.
    allow_provider: bool = False
    presets: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"invalid mode {self.mode!r}; expected one of {MODES}")
        if self.max_upload_bytes < 0:
            raise ValueError("max_upload_bytes must be >= 0")
        self.allow_ports = [int(p) for p in self.allow_ports]
        for p in self.allow_ports:
            if not 0 <= p <= 65535:
                raise ValueError(f"invalid port {p}")

    # ------------------------------------------------------------------ match
    def matcher(self) -> DomainMatcher:
        m = DomainMatcher()
        for d in self.allow_domains:
            m.add_allow(d)
        for d in self.deny_domains:
            m.add_deny(d)
        return m

    def is_host_allowed(self, host: str | None) -> bool:
        return self.matcher().decide(host)

    # ------------------------------------------------------------------- toml
    @classmethod
    def from_toml_text(cls, text: str) -> "Policy":
        data = tomllib.loads(text)
        return cls.from_dict(data)

    @classmethod
    def from_toml_file(cls, path: str) -> "Policy":
        with open(path, "rb") as fh:
            return cls.from_toml_text(fh.read().decode("utf-8"))

    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        known = {f for f in cls.__dataclass_fields__ if f != "presets"}
        kwargs = {k: v for k, v in data.items() if k in known}
        policy = cls(**kwargs)
        policy.presets = list(data.get("presets", []) or [])
        # Presets compose underneath explicit settings (explicit lists win).
        if policy.presets:
            from agentgator.presets import compose_presets

            base = compose_presets(policy.presets)
            policy.allow_domains = _merge_lists(base.allow_domains, policy.allow_domains)
            policy.deny_domains = _merge_lists(base.deny_domains, policy.deny_domains)
            policy.allow_ports = sorted(set(base.allow_ports) | set(policy.allow_ports))
            policy.allow_read = _merge_lists(base.allow_read, policy.allow_read)
            policy.allow_write = _merge_lists(base.allow_write, policy.allow_write)
            policy.blocked_execs = _merge_lists(base.blocked_execs, policy.blocked_execs)
            # Scalar values: presets are a fallback ONLY — a value explicitly
            # provided in `data` always wins and is never clobbered.
            if "mode" not in data:
                policy.mode = base.mode
            if "strip_env" not in data:
                policy.strip_env = base.strip_env
            if "allow_chrome_for_testing" not in data:
                policy.allow_chrome_for_testing = base.allow_chrome_for_testing
            if "max_upload_bytes" not in data:
                policy.max_upload_bytes = base.max_upload_bytes
        return policy

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "presets": list(self.presets),
            "allow_domains": list(self.allow_domains),
            "deny_domains": list(self.deny_domains),
            "allow_ports": list(self.allow_ports),
            "allow_read": list(self.allow_read),
            "allow_write": list(self.allow_write),
            "blocked_execs": list(self.blocked_execs),
            "strip_env": self.strip_env,
            "max_upload_bytes": self.max_upload_bytes,
            "allow_chrome_for_testing": self.allow_chrome_for_testing,
            "allow_provider": self.allow_provider,
        }

    def clone(self) -> "Policy":
        return Policy.from_dict(self.to_dict())


def _merge_lists(a: Iterable[str], b: Iterable[str]) -> list[str]:
    """Union preserving order, deduplicated."""
    seen: dict[str, None] = {}
    for item in list(a) + list(b):
        seen.setdefault(item, None)
    return list(seen)


# ------------------------------------------------------------- allowlist.txt
_ALLOWLIST_HEADER = (
    "# AgentGator allowlist format.\n"
    "# One hostname per line. A leading dot (e.g. .github.com) matches the\n"
    "# domain and all subdomains. Lines starting with # are comments.\n"
)


def policy_to_allowlist_text(policy: Policy) -> str:
    """Export policy as allowlist.txt content (deny entries in a commented section)."""
    lines = [_ALLOWLIST_HEADER]
    seen: set[str] = set()
    for entry in policy.allow_domains:
        entry = entry.strip()
        if not entry or entry in seen:
            continue
        seen.add(entry)
        lines.append(entry + "\n")
    if policy.deny_domains:
        lines.append("\n# Explicit denials (deny overrides allow)\n")
        for entry in policy.deny_domains:
            entry = entry.strip()
            if entry and entry not in seen:
                seen.add(entry)
                lines.append("# deny: " + entry + "\n")
    return "".join(lines)


def policy_from_allowlist_text(text: str, mode: str = "allowlist") -> Policy:
    """Parse an AgentGator allowlist.txt. Comments/blank lines ignored; leading dots kept.

    ``# deny: host`` lines populate deny_domains.
    """
    allow: list[str] = []
    deny: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            if line.lower().startswith("# deny:"):
                entry = line.split(":", 1)[1].strip()
                if normalize_host(entry.lstrip(".")) is not None:
                    deny.append(entry)
            continue
        if normalize_host(line.lstrip(".")) is not None:
            allow.append(line)
    return Policy(mode=mode, allow_domains=allow, deny_domains=deny)