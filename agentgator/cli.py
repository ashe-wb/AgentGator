"""AgentGator command-line interface."""
from __future__ import annotations

import argparse
import os
import sys

from agentgator import __version__
from agentgator.policy import Policy

# Auto-discovered when neither --policy nor --preset is given.
DEFAULT_POLICY_RELPATH = os.path.join(".config", "agentgator", "agentgator.toml")


def default_policy_path() -> str:
    """~/.config/agentgator/agentgator.toml (auto-loaded by `agentgator run`)."""
    return os.path.join(os.path.expanduser("~"), DEFAULT_POLICY_RELPATH)


def _load_policy_with_source(args) -> tuple[Policy, str]:
    """Load the policy and describe where it came from.

    An unreadable or unparseable AUTO-DISCOVERED global config warns on
    stderr and falls back to the built-in default (a blank Policy: deny-by-
    default network). An explicit ``--policy`` that fails is a hard error.
    """
    if getattr(args, "policy", None):
        policy = Policy.from_toml_file(args.policy)
        source = f"explicit: {args.policy}"
    elif getattr(args, "preset", None):
        from agentgator.presets import compose_presets
        policy = compose_presets(args.preset)
        source = "presets: " + ", ".join(args.preset)
    elif not getattr(args, "no_default_policy", False):
        # Auto-discover the global default config; blank Policy() when absent.
        path = default_policy_path()
        if os.path.exists(path):
            try:
                policy = Policy.from_toml_file(path)
                source = f"global: {path}"
            except (OSError, ValueError) as exc:
                print(f"agentgator: WARNING: cannot load the global config {path} "
                      f"({exc}); using the built-in default policy", file=sys.stderr)
                policy = Policy()
                source = f"global: {path} (unreadable — built-in default used)"
        else:
            policy = Policy()
            source = "built-in default"
    else:
        policy = Policy()
        source = "built-in default"
    net = getattr(args, "net", None)
    if net:
        policy.mode = net
    return policy, source


def _load_policy(args) -> Policy:
    policy, _source = _load_policy_with_source(args)
    return policy


def _prepare_run(args):
    """(policy, custom_profiles, policy_source) shared by run/dry-run/explain."""
    policy, source = _load_policy_with_source(args)
    # CLI additions stack on top of the loaded policy.
    policy.allow_read.extend(args.allow_read)
    policy.allow_write.extend(args.allow_write)
    policy.allow_ports.extend(args.allow_port)
    from agentgator.profiles import load_custom_profiles
    custom_profiles = load_custom_profiles(getattr(args, "policy", None))
    return policy, custom_profiles or None, source


def cmd_run(args) -> int:
    from agentgator.sandbox import run_command

    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("agentgator run: no command given (use: agentgator run -- <cmd...>)", file=sys.stderr)
        return 2
    try:
        policy, custom_profiles, policy_source = _prepare_run(args)
    except (OSError, ValueError) as exc:
        print(f"agentgator run: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "dry_run", False):
        # Transparency-only: the exact plan `agentgator explain` prints. The
        # command is NOT spawned, no proxy starts, no state files created.
        import json

        from agentgator.explain import build_plan, render_plan_human
        try:
            plan = build_plan(
                cmd, policy,
                work=args.work,
                agent=args.agent,
                profile=args.profile,
                allow_provider=args.allow_provider,
                custom_profiles=custom_profiles,
                extra_read=args.allow_read,
                extra_write=args.allow_write,
                policy_source=policy_source,
                show_sbpl=getattr(args, "show_sbpl", False),
            )
        except ValueError as exc:
            print(f"agentgator run: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(plan, indent=2) if getattr(args, "json", False)
              else render_plan_human(plan))
        return 0
    try:
        return run_command(
            cmd, policy,
            work=args.work,
            log_path=args.log,
            agent=args.agent,
            profile=args.profile,
            allow_provider=args.allow_provider,
            custom_profiles=custom_profiles,
            quiet=getattr(args, "quiet", False),
        )
    except ValueError as exc:
        print(f"agentgator run: {exc}", file=sys.stderr)
        return 2


def cmd_explain(args) -> int:
    import json

    from agentgator.explain import build_plan, render_plan_human

    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("agentgator explain: no command given (use: agentgator explain -- <cmd...>)",
              file=sys.stderr)
        return 2
    try:
        policy, custom_profiles, policy_source = _prepare_run(args)
    except (OSError, ValueError) as exc:
        print(f"agentgator explain: {exc}", file=sys.stderr)
        return 2
    try:
        plan = build_plan(
            cmd, policy,
            work=getattr(args, "work", None),
            agent=args.agent,
            profile=args.profile,
            allow_provider=args.allow_provider,
            custom_profiles=custom_profiles,
            extra_read=args.allow_read,
            extra_write=args.allow_write,
            policy_source=policy_source,
            show_sbpl=args.show_sbpl,
        )
    except ValueError as exc:
        print(f"agentgator explain: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(plan, indent=2) if args.json else render_plan_human(plan))
    return 0


def cmd_init(args) -> int:
    from agentgator.onboarding import cmd_init as init_impl

    return init_impl(args)


def cmd_doctor(args) -> int:
    from agentgator.onboarding import cmd_doctor as doctor_impl

    return doctor_impl(args)


def cmd_profiles(args) -> int:
    from agentgator.profiles import describe_profiles, load_registry

    registry = load_registry(getattr(args, "policy", None))
    rows = describe_profiles(registry)
    headers = ("PROFILE", "SOURCE", "BINARIES (auto-match)", "STATE (r/w)",
               "PROVIDER DOMAINS (opt-in)", "ENV PASSTHROUGH (opt-in)")
    table = []
    for r in rows:
        binaries = ", ".join(r["binaries"]) if r["binaries"] else "(fallback: any unknown command)"
        state = ", ".join(r["state_dirs"] + r["state_files"]) or "—"
        domains = ", ".join(r["provider_domains"]) or "—"
        envs = ", ".join(r["env_passthrough"]) or "—"
        table.append((r["name"], r["source"], binaries, state, domains, envs))
    widths = [max(len(h), *(len(row[i]) for row in table)) for i, h in enumerate(headers)]
    def _fmt(cells):
        return "  ".join(c.ljust(widths[i]) for i, c in enumerate(cells)).rstrip()
    print(_fmt(headers))
    print(_fmt(["-" * w for w in widths]))
    for row in table:
        print(_fmt(row))
    print("\nProvider domains and env passthrough are NEVER active unless you pass "
          "--allow-provider\nor set allow_provider = true in agentgator.toml. "
          "Custom [agents.<name>] sections in\nagentgator.toml add or override "
          "built-in profiles (same name replaces the built-in).")
    return 0


def cmd_verify(args) -> int:
    from agentgator.verify import main as verify_main

    return verify_main(["--policy", args.policy] if args.policy else
                       sum((["--preset", p] for p in args.preset), []))


def cmd_report(args) -> int:
    from agentgator.report import generate_report

    policy = None
    if args.policy or args.preset:
        policy = _load_policy(args)
    generate_report(args.log, args.allowlist, policy=policy, fmt=args.format, out=args.out)
    return 0


def cmd_build(args) -> int:
    import os

    from agentgator.console import build_console

    out = args.out or ("dist/demo.html" if args.demo else "dist/index.html")
    if not args.demo and not args.log:
        print("agentgator build: --log is required (or use --demo)", file=sys.stderr)
        return 2
    path = build_console(args.log, args.allowlist, out,
                         with_verify=not args.no_verify, demo=args.demo)
    print(f"agentgator: wrote {path} ({os.path.getsize(path):,} bytes)")
    return 0


def cmd_dashboard(args) -> int:
    import time

    from agentgator.console import DashboardServer
    from agentgator.onboarding import default_egress_log_path

    log_path = args.log
    if not args.demo and not log_path:
        default_log = default_egress_log_path()
        if os.path.exists(default_log):
            log_path = default_log
        else:
            print(f"agentgator dashboard: no egress log found at {default_log} "
                  "(pass --log PATH or use --demo)", file=sys.stderr)
            return 2
    policy_path = getattr(args, "policy", None)
    if not args.demo and not policy_path and not args.allowlist:
        default_pol = default_policy_path()
        if os.path.exists(default_pol):
            policy_path = default_pol
    server = DashboardServer(log_path, args.allowlist, host="127.0.0.1",
                             port=args.port, demo=args.demo, policy_path=policy_path)
    port = server.start()
    print(f"agentgator dashboard: http://127.0.0.1:{port}  (Ctrl-C to stop)", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nagentgator dashboard: shutting down")
    finally:
        server.stop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentgator",
        description="Drop-in egress firewall, sandbox & audit console for any coding agent or CLI.")
    parser.add_argument("--version", action="version", version=f"agentgator {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser(
        "run", help="run any command/agent under seatbelt + egress proxy")
    p_run.add_argument("--preset", action="append", default=[], help="built-in preset (repeatable)")
    p_run.add_argument("--policy", help="path to agentgator.toml "
                                       "(default: auto-load ~/.config/agentgator/agentgator.toml "
                                       "when it exists, unless --no-default-policy)")
    p_run.add_argument("--net", choices=("off", "allowlist", "audit"), help="override policy mode")
    p_run.add_argument("--work", help="workspace directory (default: cwd)")
    p_run.add_argument("--agent", help="agent name for egress tagging "
                                       "(default: --profile match or command basename)")
    p_run.add_argument("--profile", default="auto",
                       help="agent profile: name, 'auto' (match binary), or 'generic' "
                            "(default: auto)")
    p_run.add_argument("--allow-provider", action="store_true",
                       help="explicitly opt in to the profile's cloud LLM API domains "
                            "and env passthrough (default: denied/stripped)")
    p_run.add_argument("--allow-read", action="append", default=[], metavar="DIR",
                       help="extra read-only root (repeatable)")
    p_run.add_argument("--allow-write", action="append", default=[], metavar="DIR",
                       help="extra writable root (repeatable)")
    p_run.add_argument("--allow-port", action="append", default=[], type=int, metavar="PORT",
                       help="extra localhost port (repeatable)")
    p_run.add_argument("--log", help="egress.jsonl path "
                                     "(default ~/.local/state/agentgator/egress.jsonl)")
    p_run.add_argument("--no-default-policy", action="store_true",
                       help="ignore ~/.config/agentgator/agentgator.toml (start from a blank Policy)")
    p_run.add_argument("--quiet", action="store_true",
                       help="suppress the stderr session banner and egress summary")
    p_run.add_argument("--dry-run", action="store_true",
                       help="print the exact transparency plan (as `explain`) and "
                            "exit 0 — the command is NOT run, no proxy starts, "
                            "no state files are created")
    p_run.add_argument("--show-sbpl", action="store_true",
                       help="with --dry-run: dump the generated Seatbelt SBPL "
                            "profile verbatim")
    p_run.add_argument("--json", action="store_true",
                       help="with --dry-run: emit the plan as machine-readable "
                            "JSON (secret values are never included)")
    p_run.add_argument("cmd", nargs=argparse.REMAINDER, help="-- command to run")
    p_run.set_defaults(func=cmd_run)

    p_profiles = sub.add_parser(
        "profiles", help="list built-in + custom agent profiles and what they touch")
    p_profiles.add_argument("--policy", help="path to agentgator.toml (for [agents.<name>] entries)")
    p_profiles.set_defaults(func=cmd_profiles)

    p_verify = sub.add_parser("verify", help="threat self-test (policy, env, seatbelt probes)")
    p_verify.add_argument("--preset", action="append", default=[])
    p_verify.add_argument("--policy", help="path to agentgator.toml")
    p_verify.set_defaults(func=cmd_verify)

    p_report = sub.add_parser("report", help="executive compliance report from an egress log")
    p_report.add_argument("--log", required=True, help="egress.jsonl path")
    p_report.add_argument("--allowlist", help="AgentGator allowlist.txt for policy posture")
    p_report.add_argument("--preset", action="append", default=[])
    p_report.add_argument("--policy", help="path to agentgator.toml")
    p_report.add_argument("--net", choices=("off", "allowlist", "audit"))
    p_report.add_argument("--format", choices=("json", "markdown"), default="json")
    p_report.add_argument("--out", help="output file (default: stdout)")
    p_report.set_defaults(func=cmd_report)

    p_build = sub.add_parser("build", help="build the static security console (dist/index.html)")
    p_build.add_argument("--log", help="egress.jsonl path")
    p_build.add_argument("--allowlist", help="AgentGator allowlist.txt")
    p_build.add_argument("--out", help="output HTML path (default dist/index.html)")
    p_build.add_argument("--demo", action="store_true", help="build dist/demo.html with synthetic events")
    p_build.add_argument("--no-verify", action="store_true", help="skip embedding verify probe results")
    p_build.set_defaults(func=cmd_build)

    p_dash = sub.add_parser("dashboard", help="serve the console live on 127.0.0.1")
    p_dash.add_argument("--log", help="egress.jsonl path (default: ~/.local/state/agentgator/egress.jsonl)")
    p_dash.add_argument("--policy", help="path to agentgator.toml (default: ~/.config/agentgator/agentgator.toml)")
    p_dash.add_argument("--allowlist", help="AgentGator allowlist.txt")
    p_dash.add_argument("--port", type=int, default=8766)
    p_dash.add_argument("--demo", action="store_true", help="serve synthetic demo events")
    p_dash.set_defaults(func=cmd_dashboard)

    p_explain = sub.add_parser(
        "explain", help="print the exact plan `run` would execute (nothing runs)")
    p_explain.add_argument("--preset", action="append", default=[],
                           help="built-in preset (repeatable)")
    p_explain.add_argument("--policy", help="path to agentgator.toml")
    p_explain.add_argument("--net", choices=("off", "allowlist", "audit"),
                           help="override policy mode")
    p_explain.add_argument("--agent", help="agent name for egress tagging")
    p_explain.add_argument("--profile", default="auto",
                           help="agent profile: name, 'auto', or 'generic'")
    p_explain.add_argument("--allow-provider", action="store_true",
                           help="show the plan with the profile's provider opt-in ON")
    p_explain.add_argument("--allow-read", action="append", default=[], metavar="DIR",
                           help="extra read-only root (repeatable)")
    p_explain.add_argument("--allow-write", action="append", default=[], metavar="DIR",
                           help="extra writable root (repeatable)")
    p_explain.add_argument("--allow-port", action="append", default=[], type=int,
                           metavar="PORT", help="extra localhost port (repeatable)")
    p_explain.add_argument("--show-sbpl", action="store_true",
                           help="dump the generated Seatbelt SBPL profile verbatim")
    p_explain.add_argument("--json", action="store_true",
                           help="emit the plan as machine-readable JSON "
                                "(secret values are never included)")
    p_explain.add_argument("cmd", nargs=argparse.REMAINDER, help="-- command to explain")
    p_explain.set_defaults(func=cmd_explain)

    p_init = sub.add_parser(
        "init", help="detect agents + local LLM servers, write a starter config, "
                     "print copy-paste shell aliases (never touches your shell rc)")
    p_init.add_argument("--out", help="config path "
                                      "(default ~/.config/agentgator/agentgator.toml)")
    p_init.add_argument("--force", action="store_true",
                        help="overwrite an existing config (refused by default)")
    p_init.add_argument("--yes", action="store_true",
                        help="skip the write confirmation prompt")
    p_init.add_argument("--chrome", action="store_true",
                        help="enable allow_chrome_for_testing in the generated config")
    p_init.add_argument("--print-aliases", action="store_true",
                        help="print copy-paste shell aliases and exit (writes nothing)")
    p_init.set_defaults(func=cmd_init)

    p_doctor = sub.add_parser(
        "doctor", help="read-only health check: backend, policy source, agents, "
                       "local LLM ports, egress log")
    p_doctor.add_argument("--policy", help="path to agentgator.toml "
                                           "(default: auto-discover the global config)")
    p_doctor.set_defaults(func=cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())