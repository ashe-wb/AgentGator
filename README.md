# 🐊 AgentGator

**Drop-in egress firewall, kernel sandbox, and offline audit console for AI coding agents and CLIs.**

Wrap `claude`, `codex`, `aider`, `opencode`, `gemini`, `goose`, `omp`, `pi` — or any command — with zero third-party dependencies (Python 3.11+ stdlib only).

## How it works

```mermaid
flowchart LR
    subgraph SB["Kernel Sandbox (macOS Seatbelt)"]
        A["AI Agent / CLI<br/>(API keys stripped)"]
        FS["Filesystem & Exec<br/>✓ Workspace + agent state<br/>✗ ~/.ssh, ~/.aws, Keychain, sudo"]
        A --- FS
    end

    A -->|"Local LLM ports"| LLM["Local LLM<br/>(Ollama, llama.cpp, vLLM)"]
    A -->|"HTTP/HTTPS<br/>(direct egress denied)"| P["Egress Proxy (127.0.0.1)<br/>Allowlist · Upload cap · Risk engine"]

    P -->|"Allow"| NET["Allowed Domains"]
    P -->|"Deny (403)"| BLK["Blocked"]
    P -->|"JSONL"| LOG["egress.jsonl"]
    LOG --> UI["Audit Console & Reports<br/>(dashboard · build · what-if)"]
```

- **Kernel sandbox (macOS Seatbelt):** blocks reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, Keychain, browser profiles, and `/Volumes`; confines writes to your workspace + agent state; blocks `sudo`, `su`, `osascript`. *(Linux degrades loudly to proxy-only.)*
- **Deny-by-default egress proxy:** enforces domain allowlists and upload caps on `127.0.0.1` — no TLS MITM, no certificates installed.
- **Secret isolation:** strips API keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_*`, `GITHUB_TOKEN`, etc.) unless you pass `--allow-provider`.
- **Risk scoring & offline console:** flags secret leaks, exfil sinks, upload spikes, and beaconing; inspect via `agentgator dashboard` or a single-file HTML export with a policy what-if simulator.

## Quickstart

```bash
# 1. Install (pipx, uv, or pip)
pipx install git+https://github.com/ashe-wb/AgentGator.git
# or from a local clone: pipx install .

# 2. Generate ~/.config/agentgator/agentgator.toml + copy-paste shell aliases
#    (detects installed agents & local LLM ports; never edits ~/.zshrc for you)
agentgator init

# 3. Preview what will be allowed/blocked (executes nothing)
agentgator explain -- claude

# 4. Run behind the wall
agentgator run -- claude
agentgator run --preset python-dev --preset github -- aider
agentgator run --profile claude --allow-provider -- claude   # opt in to cloud API + key
agentgator run -- ./my-script.sh                             # strict zero-trust fallback
```

Paste the aliases printed by `agentgator init` into your shell rc (e.g. `alias claude='agentgator run -- claude'`) to wrap agents automatically.

## Commands

| Command | Purpose |
|---|---|
| `agentgator init` | Detect agents + local LLM ports, write starter config, print shell aliases |
| `agentgator run [opts] -- <cmd>` | Run a command inside the sandbox + egress proxy (`--dry-run` previews without running) |
| `agentgator explain -- <cmd>` | Show exact backend, network rules, filesystem grants, and stripped env vars (`--show-sbpl`, `--json`) |
| `agentgator doctor` | Read-only check of OS/backend, active policy, agents, local LLM ports, and egress log |
| `agentgator verify` | Self-test sandbox blocks, env stripping, secret detection, and proxy enforcement |
| `agentgator profiles` | List built-in and custom agent profiles |
| `agentgator dashboard` | Open the live audit & policy what-if console on `127.0.0.1` (`--demo` for synthetic data) |
| `agentgator build` | Export the console as a self-contained single-file `dist/index.html` |
| `agentgator report` | Generate a JSON or Markdown compliance report from an egress log |

Run `agentgator <command> --help` for full flags.

## Presets

Combine presets with repeated `--preset` or in `agentgator.toml`:

`strict-offline` · `python-dev` · `node-dev` · `rust-dev` · `go-dev` · `github` · `browser-qa` · `local-llm`

## Configuration

`agentgator run` automatically loads `~/.config/agentgator/agentgator.toml` when neither `--policy` nor `--preset` is passed:

```toml
mode = "allowlist"
presets = ["python-dev", "github"]
allow_ports = [11434, 1234, 8080, 8090, 8000]
allow_domains = ["example.com", ".internal.example"]
# allow_chrome_for_testing = true   # headless Chrome / Puppeteer / Playwright

# Optional custom agent profile (or override a built-in)
[agents.my-agent]
binaries = ["my-agent"]
state_dirs = ["~/.my-agent"]
provider_domains = ["api.my-agent.example"]  # active only with --allow-provider
env_passthrough = ["MY_AGENT_API_KEY"]       # active only with --allow-provider
```

## Security & Uninstall

See [SECURITY.md](SECURITY.md) for the threat model, explicit limitations, and every path AgentGator touches on disk.

```bash
pipx uninstall agentgator
rm -rf ~/.config/agentgator ~/.local/state/agentgator
```

## Development

```bash
python3 -m unittest discover -s tests -v
python3 -m agentgator verify
```

MIT License — see [LICENSE](LICENSE).
