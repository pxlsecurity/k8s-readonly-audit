"""Command line: audit (collect and analyse), analyze (an existing snapshot)."""

import argparse
import json
import os
import sys

from . import __version__
from .checks import SEVERITIES, run_checks
from .collect import collect
from .kubectl import Kubectl, Refused, preflight
from .report import summary_counts, to_html, to_json, to_markdown


def say(text=""):
    print(text, file=sys.stderr, flush=True)


def write_reports(snapshot, args):
    findings = run_checks(snapshot, include_system=args.include_system)
    os.makedirs(args.out, exist_ok=True)
    for name, text in (("report.md", to_markdown(snapshot, findings)), ("report.json", to_json(snapshot, findings)),
                       ("report.html", to_html(snapshot, findings))):
        with open(os.path.join(args.out, name), "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    counts = summary_counts(findings)
    say("findings: " + ", ".join(f"{counts[s]} {s}" for s in SEVERITIES))
    for f in findings:
        if f["severity"] in ("critical", "high"):
            say(f"  [{f['severity']}] {f['id']} {f['title']} ({len(f['items'])})")
    say(f"reports: {os.path.join(args.out, 'report.html')} (open in a browser), report.md and report.json next to it")
    if args.fail_on:
        worst = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f["severity"]) <= worst for f in findings):
            return 1
    return 0


def cmd_audit(args):
    os.makedirs(args.out, exist_ok=True)
    binary = args.kubectl + (f" --kubeconfig {args.kubeconfig}" if args.kubeconfig else "")
    kube = Kubectl(args.context, binary=binary, pause=args.pause, timeout=args.timeout,
                   log_path=os.path.join(args.out, "commands.log"))
    say(f"k8s-readonly-audit {__version__}: context '{args.context}', read-only, "
        f"{args.pause:g}s pause between commands")
    try:
        preflight(kube, allow_exec_credentials=args.allow_exec_credentials)
        if args.allow_exec_credentials:
            say("warning: --allow-exec-credentials: credential commands in the kubeconfig will run on this machine")
        snapshot = collect(kube, namespaces=args.namespace, logs=args.logs, log_tail=args.log_tail,
                           log_bytes=args.log_bytes, log_max=args.log_max, say=say)
    except RuntimeError as exc:
        say(f"error: {exc}")
        return 2
    with open(os.path.join(args.out, "snapshot.json"), "w", encoding="utf-8") as handle:
        json.dump(snapshot, handle, indent=1)
    say(f"{kube.calls} kubectl command(s) run; every one is listed in {os.path.join(args.out, 'commands.log')}")
    return write_reports(snapshot, args)


def cmd_analyze(args):
    try:
        with open(args.snapshot, "r", encoding="utf-8") as handle:
            snapshot = json.load(handle)
    except (OSError, ValueError) as exc:
        say(f"error: cannot read the snapshot: {exc}")
        return 2
    if snapshot.get("tool") != "k8s-readonly-audit":
        say("error: this file is not a snapshot written by k8s-readonly-audit")
        return 2
    return write_reports(snapshot, args)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="k8s-readonly-audit", description="A Kubernetes security review that only "
                                     "reads, and never stores secret values. Use only on clusters you are authorised "
                                     "to review.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("-o", "--out", default="k8s-audit-out", help="output folder (default: k8s-audit-out)")
    shared.add_argument("--include-system", action="store_true", help="also report on kube-system and system accounts "
                        "(a namespace named with -n is always reported on)")
    shared.add_argument("--fail-on", choices=SEVERITIES[:4], help="exit with 1 when a finding of this severity or "
                        "higher exists (for pipelines)")

    p = sub.add_parser("audit", parents=[shared], help="read the cluster and write the report")
    p.add_argument("--context", required=True, help="kubectl context to review. Always explicit, so the review can "
                   "never run against whichever cluster happens to be current (see: kubectl config get-contexts)")
    p.add_argument("-n", "--namespace", action="append", help="limit the review to this namespace (repeatable)")
    p.add_argument("--logs", action="store_true", help="also check the latest lines of container logs for credentials")
    p.add_argument("--log-tail", type=int, default=200, help="lines per container (default 200)")
    p.add_argument("--log-bytes", type=int, default=262144, help="byte limit per container (default 256 KB)")
    p.add_argument("--log-max", type=int, default=200, help="largest number of containers to read (default 200)")
    p.add_argument("--pause", type=float, default=0.3, help="seconds between kubectl commands (default 0.3)")
    p.add_argument("--timeout", type=int, default=60, help="seconds per command (default 60)")
    p.add_argument("--kubectl", default="kubectl", help="kubectl command to use (default: kubectl)")
    p.add_argument("--kubeconfig", help="kubeconfig file, when not the default one")
    p.add_argument("--allow-exec-credentials", action="store_true",
                   help="allow a kubeconfig whose user runs a command (exec) or auth-provider plugin to get "
                   "credentials. Those commands run on this machine as you: use only with your own kubeconfig, never "
                   "with one you received")
    p.set_defaults(func=cmd_audit)

    p = sub.add_parser("analyze", parents=[shared], help="write the report again from a saved snapshot (no cluster access)")
    p.add_argument("snapshot", help="snapshot.json from an earlier audit")
    p.set_defaults(func=cmd_analyze)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Refused as exc:
        say(f"refused: {exc}")
        return 2
    except KeyboardInterrupt:
        say("stopped")
        return 130
