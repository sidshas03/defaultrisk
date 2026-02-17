"""Command-line interface for defaultrisk."""

from __future__ import annotations

import argparse
import sys

from defaultrisk import __version__
from defaultrisk.plan_loader import load_plan
from defaultrisk.report import render_console, render_json, render_sarif, write_output
from defaultrisk.rules import has_high_severity, run_rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="defaultrisk",
        description="Detect risky cloud defaults in Terraform plans.",
    )
    parser.add_argument("--version", action="version", version=f"defaultrisk {__version__}")

    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan a Terraform plan JSON for risky defaults.")
    scan.add_argument("plan", help="Path to terraform show -json output.")
    scan.add_argument(
        "--format",
        choices=["console", "json", "sarif"],
        default="console",
        help="Output format (default: console).",
    )
    scan.add_argument("--out", default=None, help="Write output to this file instead of stdout.")
    scan.add_argument(
        "--severity-threshold",
        choices=["critical", "high", "medium", "low", "info"],
        default="high",
        help="Exit with code 1 if any finding meets this severity (default: high).",
    )
    scan.add_argument(
        "--no-colour",
        action="store_true",
        default=False,
        help="Disable coloured output in console mode.",
    )

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        sys.exit(0)

    if args.command == "scan":
        _cmd_scan(args)


def _cmd_scan(args: argparse.Namespace) -> None:
    resources = load_plan(args.plan)
    if not resources:
        print("No resources found in the plan.", file=sys.stderr)
        sys.exit(0)

    findings = run_rules(resources)

    if args.format == "json":
        output = render_json(findings)
    elif args.format == "sarif":
        output = render_sarif(findings)
    else:
        output = render_console(findings, use_colour=not args.no_colour)

    write_output(output, args.out)

    if has_high_severity(findings, args.severity_threshold):
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
