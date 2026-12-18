# AgentGator — honest security notes

Plain-English threat model: how AgentGator works, what it protects against,
what it explicitly does **not** do, and every byte it touches on disk.

## How AgentGator works

Every sandboxed run (`agentgator run -- <cmd>`) gets three layers:

1. **macOS kernel sandbox (Seatbelt).** A per-run `sandbox-exec` profile
   (generated fresh, scoped to your `--work` directory): reads of `$HOME`
   secrets are kernel-denied, writes are confined to the workspace set, and
   outbound network is denied except localhost model ports and the egress
   proxy. When the kernel sandbox is unavailable (Linux, or nested inside
   another sandbox), AgentGator degrades loudly to **proxy-only** enforcement.
2. **Localhost egress proxy.** An HTTP/HTTPS proxy on `127.0.0.1` (ephemeral
   port, started per run) makes every connection decision against your policy
   allowlist and appends one JSON line per decision to your egress log.
3. **Multi-signal risk engine.** Every connection is scored 0–100 from
   entropy/tunneling signals, secret patterns, known exfil sinks, upload
   asymmetry, and behavior (bursts, beaconing, first-seen hosts). Scores drive
   the audit console and compliance reports.

Design guarantees: **zero cloud calls**, **zero third-party dependencies**
(Python standard library only), **zero TLS MITM certificates** (nothing is
installed into your keychain or browser), and a fully self-contained
single-file HTML console with no telemetry.

## What AgentGator protects against

- **Secret file reads** — `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/Library/Keychains`,
  your personal Chrome profile, and `/Volumes` stay kernel-denied *no matter
  what*: those denials are re-stated last in the generated profile, so even a
  broad `allow_read` cannot override them.
- **Writes outside the workspace** — writes are confined to `--work`, the
  run's scratch dir, and the matched agent profile's own state dirs/files.
- **Dangerous executables & privilege escalation** — `osascript`, `sudo`, and
  `su` are denied at `process-exec` in every generated profile (on top of
  Seatbelt stripping `setuid` bits) and Apple events (`appleevent-send`) are
  denied outright; `ssh` and `security` are neutered because the key material
  they need (`~/.ssh`, `~/Library/Keychains`) is kernel-denied. `blocked_execs`
  in the policy adds more.
- **Exfiltration to non-allowlisted domains** — deny-by-default at the socket
  layer; every denied attempt is logged with reason, not silently dropped.
- **API key leakage via env vars** — `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`,
  `AWS_*`, `GITHUB_TOKEN`, `GH_TOKEN`, `HF_TOKEN`, and friends are stripped
  from the wrapped agent's environment by default; a profile's provider env
  vars survive only on explicit `--allow-provider` opt-in.
- **Upload bursts & network tunneling** — large uploads outside package
  registries score HIGH and `max_upload_bytes` is a hard enforced cap (413);
  DNS-tunneling (high-entropy labels/paths), beaconing (low-jitter regular
  intervals), and first-seen hosts are scored and surfaced.

## Explicit limitations / non-goals

- **Workspace files remain writable by the agent.** That is the point of a
  coding agent — AgentGator confines, it does not make your workspace
  read-only. Review what the agent writes inside `--work`.
- **HTTPS `CONNECT` tunnels are not decrypted.** No MITM, no certificates:
  the proxy logs **host, port, byte counts, and timing only** — never the URL
  path or body of tunneled HTTPS traffic. Plain-HTTP requests are already
  plaintext and are logged with their full URL (host, path, query); request
  headers feed secret scanning but are never persisted to disk.
- **Linux is proxy-only today.** Without a kernel backend there is no
  filesystem or exec enforcement — only the egress proxy. A `bwrap`/Landlock
  backend is the planned path; until it ships, Linux runs print a loud stderr
  warning.
- **Nested sandboxes degrade too** (AgentGator inside another sandbox):
  Seatbelt cannot nest, so you get proxy-only + warning.
- **Scores inform, the allowlist enforces.** In `allowlist` mode the proxy
  blocks on policy, not on risk score; the only score-driven hard block is the
  `max_upload_bytes` cap. Risk tiers drive the console feed and compliance
  findings.

## Everything AgentGator ever touches on disk

| Path | When | What |
|---|---|---|
| `~/.config/agentgator/agentgator.toml` | only `agentgator init` (or you) | the policy config; auto-loaded by `run` |
| `~/.local/state/agentgator/egress.jsonl` | first sandboxed run | append-only audit log (JSONL) |
| `~/.local/state/agentgator/agentgator-scratch-*/` | during a run | per-run temp `TMPDIR` + npm/pip/uv/bun/go caches + the SBPL profile; removed on exit |
| `~/Library/Application Support/Google/Chrome for Testing/` | only with `allow_chrome_for_testing` | the dedicated browser profile dir (personal Chrome stays denied) |
| `dist/index.html`, `dist/demo.html` | only `agentgator build` | the static console you explicitly asked for |

Reads: your egress log and an optional `allowlist.txt`, strictly read-only.
If `~/.local/state` is not writable, run state falls back to
`$TMPDIR/agentgator-state` (with a stderr warning). Nothing is installed
system-wide; no launchd items, no browser extensions, no keychain entries.

## Uninstall

```bash
pipx uninstall agentgator     # or: uv tool uninstall agentgator / pip uninstall agentgator
rm -rf ~/.config/agentgator ~/.local/state/agentgator
```

That removes the CLI, the config, and every byte of egress history AgentGator
ever wrote. (`agentgator init` prints this exact `rm` line for you.)

## Verify for yourself

```bash
agentgator verify             # live threat self-test: matcher, env stripping, seatbelt probes
agentgator explain -- <cmd>   # the exact plan for any run, before you run it
agentgator doctor             # read-only health check of this machine's setup
```
