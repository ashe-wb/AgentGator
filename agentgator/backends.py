"""Pluggable sandbox backend interface.

A :class:`SandboxBackend` turns "run this command confined" into a concrete
argv (+ env tweaks). Two backends ship built in:

- :class:`SeatbeltBackend` — macOS ``sandbox-exec`` kernel confinement.
- :class:`ProxyOnlyBackend` — cross-platform fallback for when kernel
  sandboxing is unavailable or nested; only the egress proxy enforces policy
  (the caller prints a clear stderr warning).

Linux ``bwrap``/Landlock backends can plug in via :func:`register_backend`
without changing ``WrapperRun`` or ``cli.py``:

    register_backend(MyBwrapBackend())
    backend = select_backend("auto")   # picks the first available
"""
from __future__ import annotations

import abc
from typing import Sequence


class SandboxBackend(abc.ABC):
    """Interface every sandbox backend implements."""

    #: unique registry key, e.g. "seatbelt", "proxy-only"
    name: str = ""
    #: True when this backend provides actual kernel/OS confinement
    kernel: bool = False

    @abc.abstractmethod
    def is_available(self) -> tuple[bool, str]:
        """(usable, human-readable reason). Never raises."""

    @abc.abstractmethod
    def prepare(self, cmd: Sequence[str], profile_path: str | None,
                work: str, env: dict) -> tuple[list[str], dict]:
        """Return (argv, extra_env) used to spawn *cmd* under this backend.

        *profile_path* is the generated sandbox profile file (SeatbeltBackend
        only; other backends may ignore it). *extra_env* is merged into the
        child environment on top of the wrapper env.
        """

    def cleanup(self) -> None:
        """Release backend resources after the run (default: nothing)."""


class SeatbeltBackend(SandboxBackend):
    """macOS kernel sandbox via ``sandbox-exec -f <profile>``."""

    name = "seatbelt"
    kernel = True

    def is_available(self) -> tuple[bool, str]:
        # Lazy import: sandbox.py imports this module (no cycle at import time).
        from agentgator.sandbox import sandbox_exec_available
        return sandbox_exec_available()

    def prepare(self, cmd: Sequence[str], profile_path: str | None,
                work: str, env: dict) -> tuple[list[str], dict]:
        if not profile_path:
            raise ValueError("seatbelt backend requires a generated profile path")
        # macOS sandbox-exec has no "--" separator: program + args follow the
        # profile options directly; a literal "--" is treated as the program.
        return ["sandbox-exec", "-f", profile_path] + list(cmd), {}

    def cleanup(self) -> None:
        # The profile file lives in the per-run scratch dir, which WrapperRun
        # removes; nothing else to release.
        pass


class ProxyOnlyBackend(SandboxBackend):
    """Cross-platform fallback: egress proxy enforcement only, no kernel."""

    name = "proxy-only"
    kernel = False

    def is_available(self) -> tuple[bool, str]:
        return True, "egress proxy enforcement only (no kernel sandbox)"

    def prepare(self, cmd: Sequence[str], profile_path: str | None,
                work: str, env: dict) -> tuple[list[str], dict]:
        return list(cmd), {}


seatbelt = SeatbeltBackend()
_PROXY_ONLY = ProxyOnlyBackend()

_REGISTRY: dict[str, SandboxBackend] = {
    seatbelt.name: seatbelt,
    _PROXY_ONLY.name: _PROXY_ONLY,
}

#: order used by select_backend("auto"): kernel backends first (registration
#: order, built-ins first), then the always-available proxy-only fallback.
_AUTO_ORDER: list[str] = [seatbelt.name, _PROXY_ONLY.name]


def register_backend(backend: SandboxBackend) -> None:
    """Add (or replace) a backend in the registry; enables pluggable kernels."""
    if not backend.name:
        raise ValueError("backend must define a non-empty name")
    _REGISTRY[backend.name] = backend
    if backend.name not in _AUTO_ORDER:
        # kernel backends are tried before the proxy-only fallback
        idx = len(_AUTO_ORDER) - 1 if backend.kernel else len(_AUTO_ORDER)
        _AUTO_ORDER.insert(idx, backend.name)


def unregister_backend(name: str) -> None:
    _REGISTRY.pop(name, None)
    if name in _AUTO_ORDER:
        _AUTO_ORDER.remove(name)


def available_backends() -> list[str]:
    return list(_REGISTRY)


def select_backend(name: str = "auto") -> SandboxBackend:
    """Pick a backend: explicit *name*, or the first available in auto order.

    Raises ValueError for an unknown explicit name. ``"auto"`` never fails —
    the proxy-only fallback is always available.
    """
    if name and name != "auto":
        backend = _REGISTRY.get(name)
        if backend is None:
            raise ValueError(f"unknown sandbox backend {name!r}; known: "
                             + ", ".join(sorted(_REGISTRY)))
        return backend
    for key in _AUTO_ORDER:
        backend = _REGISTRY.get(key)
        if backend is None:
            continue
        try:
            usable, _reason = backend.is_available()
        except Exception:  # noqa: BLE001 — a broken probe must not kill the run
            usable = False
        if usable:
            return backend
    return _PROXY_ONLY