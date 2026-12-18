"""Composable built-in presets for AgentGator policies."""
from __future__ import annotations

from agentgator.policy import Policy

# Each preset is a partial Policy spec merged by compose_presets().
# Merge rules: lists union, booleans OR, mode/scalars: strictest wins
# (mode priority off < audit < allowlist is NOT applied — last preset wins on
# conflict, lists always union, max_upload_bytes takes the minimum).
PRESETS: dict[str, dict] = {
    "strict-offline": {
        "mode": "allowlist",
        "allow_domains": [],
        "deny_domains": [],
        "allow_ports": [],
    },
    "python-dev": {
        "mode": "allowlist",
        "allow_domains": [
            "pypi.org",
            ".pypi.org",
            "files.pythonhosted.org",
            "pythonhosted.org",
            ".pythonhosted.org",
            "bootstrap.pypa.io",
            "docs.python.org",
            "packaging.python.org",
            "pip.pypa.io",
        ],
    },
    "node-dev": {
        "mode": "allowlist",
        "allow_domains": [
            "registry.npmjs.org",
            "registry.yarnpkg.com",
            "npmjs.com",
            "nodejs.org",
            "unpkg.com",
            "cdn.jsdelivr.net",
            "esm.sh",
            "cdn.skypack.dev",
            "deno.land",
        ],
    },
    "rust-dev": {
        "mode": "allowlist",
        "allow_domains": [
            "crates.io",
            ".crates.io",
            "static.crates.io",
            "index.crates.io",
            "rust-lang.org",
            ".rust-lang.org",
            "static.rust-lang.org",
            "sh.rustup.rs",
            "static.rustup.rs",
        ],
    },
    "go-dev": {
        "mode": "allowlist",
        "allow_domains": [
            "proxy.golang.org",
            "sum.golang.org",
            "go.dev",
            ".go.dev",
            "dl.google.com",
            "storage.googleapis.com",
        ],
    },
    "github": {
        "mode": "allowlist",
        "allow_domains": [
            "github.com",
            ".github.com",
            "api.github.com",
            "raw.githubusercontent.com",
            "objects.githubusercontent.com",
            "codeload.github.com",
            "release-assets.githubusercontent.com",
            "github.githubassets.com",
            "gist.githubusercontent.com",
            "ghcr.io",
            "pkg.github.com",
        ],
    },
    "browser-qa": {
        "mode": "allowlist",
        "allow_domains": [
            "fonts.googleapis.com",
            "fonts.gstatic.com",
            "cdn.jsdelivr.net",
            "unpkg.com",
            "cdnjs.cloudflare.com",
            "esm.sh",
            "cdn.skypack.dev",
        ],
        "allow_chrome_for_testing": True,
    },
    "local-llm": {
        "mode": "allowlist",
        "allow_domains": ["localhost"],
        "allow_ports": [11434, 8080, 5000, 1234, 7860, 3000],
    },
}

PRESET_NAMES = tuple(PRESETS)


def compose_presets(names) -> Policy:
    """Compose presets into a single Policy (order-insensitive for lists)."""
    allow: list[str] = []
    deny: list[str] = []
    read: list[str] = []
    write: list[str] = []
    blocked: list[str] = []
    ports: list[int] = []
    mode = "allowlist"
    strip_env = True
    chrome = False
    max_upload = None
    used: list[str] = []
    for name in names:
        if name not in PRESETS:
            raise ValueError(f"unknown preset {name!r}; known: {', '.join(PRESET_NAMES)}")
        spec = PRESETS[name]
        used.append(name)
        mode = spec.get("mode", mode)
        allow += spec.get("allow_domains", [])
        deny += spec.get("deny_domains", [])
        read += spec.get("allow_read", [])
        write += spec.get("allow_write", [])
        blocked += spec.get("blocked_execs", [])
        ports += spec.get("allow_ports", [])
        strip_env = strip_env and spec.get("strip_env", True)
        chrome = chrome or spec.get("allow_chrome_for_testing", False)
        mub = spec.get("max_upload_bytes")
        if mub is not None:
            max_upload = mub if max_upload is None else min(max_upload, mub)
    kwargs = dict(
        mode=mode,
        allow_domains=allow,
        deny_domains=deny,
        allow_ports=ports,
        allow_read=read,
        allow_write=write,
        blocked_execs=blocked,
        strip_env=strip_env,
        allow_chrome_for_testing=chrome,
        presets=used,
    )
    if max_upload is not None:
        kwargs["max_upload_bytes"] = max_upload
    return Policy(**kwargs)