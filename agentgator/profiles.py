"""Declarative agent profile registry.

Pure-data ``AgentProfile`` definitions that let AgentGator wrap ANY coding
agent or CLI cleanly:

- :func:`match_profile` maps a binary basename to its profile (auto-detect).
- Built-in profiles cover ``claude``, ``codex``, ``aider``, ``opencode``,
  ``gemini``, ``goose``, ``omp``, ``pi`` plus a strict zero-trust
  ``generic`` fallback for any unknown command.
- User-defined ``[agents.<name>]`` sections in ``agentgator.toml`` add or
  override profiles without touching Python code.

Provider domains and env passthrough are NEVER active by default — they are
only applied when the user explicitly opts in (``--allow-provider`` on the
CLI or ``allow_provider = true`` in the policy TOML).
"""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from typing import Iterable

GENERIC_NAME = "generic"


@dataclass
class AgentProfile:
    """One agent's identity + the minimum paths/env it needs. Pure data."""

    name: str
    binaries: list[str] = field(default_factory=list)
    # $HOME-relative dirs granted r/w ONLY for this agent's own state/config,
    # e.g. "~/.claude", "~/.config/opencode".
    state_dirs: list[str] = field(default_factory=list)
    # $HOME-relative literal files granted r/w, e.g. "~/.claude.json".
    state_files: list[str] = field(default_factory=list)
    # Cloud LLM API domains — opt-in ONLY (--allow-provider / allow_provider).
    provider_domains: list[str] = field(default_factory=list)
    # Env var names kept ONLY when the provider opt-in is explicit, e.g.
    # ANTHROPIC_API_KEY for claude. Stripped by default.
    env_passthrough: list[str] = field(default_factory=list)
    source: str = "builtin"  # "builtin" | "custom"

    # ------------------------------------------------------------------ toml
    @classmethod
    def from_dict(cls, name: str, data: dict | None = None,
                  source: str = "custom") -> "AgentProfile":
        data = data or {}
        return cls(
            name=name,
            binaries=[str(b) for b in (data.get("binaries") or [])],
            state_dirs=[str(s) for s in (data.get("state_dirs") or [])],
            state_files=[str(s) for s in (data.get("state_files") or [])],
            provider_domains=[str(d) for d in (data.get("provider_domains") or [])],
            env_passthrough=[str(v) for v in (data.get("env_passthrough") or [])],
            source=source,
        )

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "binaries": list(self.binaries),
            "state_dirs": list(self.state_dirs),
            "state_files": list(self.state_files),
            "provider_domains": list(self.provider_domains),
            "env_passthrough": list(self.env_passthrough),
            "source": self.source,
        }

    # ---------------------------------------------------------------- paths
    def resolved_state_paths(self, home: str | None = None) -> tuple[list[str], list[str]]:
        """Expand ``~`` against *home*; return (state_dirs, state_files)."""
        home = home or os.path.expanduser("~")

        def _expand(p: str) -> str:
            # Expand "~" against the *given* home (not the process HOME) so
            # callers/tests can scope state paths deterministically.
            if p == "~":
                return home
            if p.startswith("~/"):
                return os.path.join(home, p[2:])
            if p.startswith("$HOME/"):
                return os.path.join(home, p[len("$HOME/"):])
            return p if os.path.isabs(p) else os.path.join(home, p)

        dirs = [_expand(p) for p in self.state_dirs if p]
        files = [_expand(p) for p in self.state_files if p]
        return dirs, files


# ------------------------------------------------------------------ built-ins
# Data-only: no logic, no agent-specific code paths anywhere else.
BUILTIN_PROFILES: dict[str, AgentProfile] = {
    "claude": AgentProfile(
        name="claude",
        binaries=["claude"],
        state_dirs=["~/.claude"],
        state_files=["~/.claude.json"],
        provider_domains=["api.anthropic.com", "statsig.anthropic.com"],
        env_passthrough=["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"],
    ),
    "codex": AgentProfile(
        name="codex",
        binaries=["codex"],
        state_dirs=["~/.codex"],
        provider_domains=["api.openai.com", "chatgpt.com", "auth.openai.com"],
        env_passthrough=["OPENAI_API_KEY", "CODEX_API_KEY"],
    ),
    "aider": AgentProfile(
        name="aider",
        binaries=["aider"],
        state_dirs=["~/.aider"],
        # aider is model-agnostic (OpenAI/Anthropic/local via user config):
        # no fixed provider domains, no env passthrough — zero trust.
    ),
    "opencode": AgentProfile(
        name="opencode",
        binaries=["opencode"],
        state_dirs=["~/.config/opencode", "~/.local/share/opencode"],
        provider_domains=["api.anthropic.com", "api.openai.com",
                          "generativelanguage.googleapis.com", "openrouter.ai"],
        env_passthrough=["ANTHROPIC_API_KEY", "OPENAI_API_KEY",
                         "GOOGLE_API_KEY", "GEMINI_API_KEY"],
    ),
    "gemini": AgentProfile(
        name="gemini",
        binaries=["gemini"],
        state_dirs=["~/.gemini"],
        provider_domains=["generativelanguage.googleapis.com"],
        env_passthrough=["GEMINI_API_KEY", "GOOGLE_API_KEY"],
    ),
    "goose": AgentProfile(
        name="goose",
        binaries=["goose"],
        state_dirs=["~/.config/goose"],
        # goose is model-agnostic: zero trust on providers/env.
    ),
    "omp": AgentProfile(
        name="omp",
        binaries=["omp"],
        state_dirs=["~/.omp"],
    ),
    "pi": AgentProfile(
        name="pi",
        binaries=["pi"],
        state_dirs=["~/.pi/agent"],
    ),
    # Strict zero-trust fallback for ANY unknown CLI/script: zero $HOME
    # dirs/files, zero provider domains — pure workspace + scratch isolation.
    GENERIC_NAME: AgentProfile(name=GENERIC_NAME),
}

PROFILE_NAMES = tuple(BUILTIN_PROFILES)


def builtin_profiles() -> dict[str, AgentProfile]:
    """Fresh copies of the built-in registry (callers may mutate)."""
    return {name: AgentProfile.from_dict(p.name, p.to_dict(), source="builtin")
            for name, p in BUILTIN_PROFILES.items()}


# ------------------------------------------------------------------ registry
def parse_agents_section(data: dict) -> dict[str, AgentProfile]:
    """Extract ``[agents.<name>]`` tables from a parsed agentgator.toml dict.

    A custom section fully REPLACES a built-in profile of the same name.
    Unknown keys are ignored; ``binaries`` etc. default to empty.
    """
    out: dict[str, AgentProfile] = {}
    agents = data.get("agents")
    if not isinstance(agents, dict):
        return out
    for name, spec in agents.items():
        if not isinstance(name, str) or not name:
            continue
        out[name] = AgentProfile.from_dict(name, spec if isinstance(spec, dict) else {},
                                           source="custom")
    return out


def load_registry(policy_path: str | None = None) -> dict[str, AgentProfile]:
    """Built-in profiles + custom ``[agents.<name>]`` from *policy_path*.

    Custom entries override built-ins of the same name. A missing file (or no
    ``--policy`` at all) simply yields the built-ins.
    """
    registry = builtin_profiles()
    if policy_path and os.path.exists(policy_path):
        with open(policy_path, "rb") as fh:
            data = tomllib.load(fh)
        for name, profile in parse_agents_section(data).items():
            registry[name] = profile
    return registry


def load_custom_profiles(policy_path: str | None) -> dict[str, AgentProfile]:
    """Just the custom ``[agents.<name>]`` entries from *policy_path* ({} if none)."""
    if not policy_path or not os.path.exists(policy_path):
        return {}
    with open(policy_path, "rb") as fh:
        return parse_agents_section(tomllib.load(fh))


def match_profile(binary: str, registry: dict[str, AgentProfile] | None = None) -> AgentProfile:
    """Match an executable basename against profile ``binaries`` lists.

    Unknown binaries fall back to the strict zero-trust ``generic`` profile.
    """
    registry = registry if registry is not None else builtin_profiles()
    base = os.path.basename(binary or "").lower()
    if base:
        for profile in registry.values():
            if any(b.lower() == base for b in profile.binaries):
                return profile
    return registry[GENERIC_NAME]


def resolve_profile(registry: dict[str, AgentProfile], profile_arg: str | None,
                    binary: str) -> tuple[AgentProfile, bool]:
    """Resolve ``--profile <name|auto|generic>`` against the registry.

    Returns (profile, matched) where *matched* is False when the profile came
    from the ``generic`` fallback (auto-detect found no known binary).
    """
    arg = (profile_arg or "auto").strip() or "auto"
    if arg == "auto":
        profile = match_profile(binary, registry)
        return profile, profile.name != GENERIC_NAME
    if arg not in registry:
        known = ", ".join(sorted(registry))
        raise ValueError(f"unknown agent profile {arg!r}; known profiles: {known}")
    profile = registry[arg]
    return profile, arg != GENERIC_NAME


def apply_profile(policy, profile: AgentProfile, home: str | None = None,
                  allow_provider: bool = False):
    """Return a policy extended with this profile's grants.

    - ``state_dirs`` / ``state_files`` → read+write (the agent's own state).
    - ``provider_domains`` → added ONLY when *allow_provider* is explicit.

    The input policy is never mutated.
    """
    new = policy.clone()
    dirs, files = profile.resolved_state_paths(home)
    for path in dirs + files:
        if path and path not in new.allow_read:
            new.allow_read.append(path)
        if path and path not in new.allow_write:
            new.allow_write.append(path)
    if allow_provider:
        for domain in profile.provider_domains:
            if domain and domain not in new.allow_domains:
                new.allow_domains.append(domain)
    return new


def describe_profiles(registry: dict[str, AgentProfile] | None = None) -> list[dict]:
    """Flat per-profile dicts for the ``agentgator profiles`` CLI listing."""
    registry = registry if registry is not None else builtin_profiles()
    out = []
    for name in sorted(registry):
        p = registry[name]
        out.append({
            "name": name,
            "source": p.source,
            "binaries": list(p.binaries),
            "state_dirs": list(p.state_dirs),
            "state_files": list(p.state_files),
            "provider_domains": list(p.provider_domains),
            "env_passthrough": list(p.env_passthrough),
            "fallback": name == GENERIC_NAME,
        })
    return out