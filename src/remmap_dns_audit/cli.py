"""Command-line interface for remmap-dns-audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .engine import audit_paths, save_baseline
from .mcp_server import serve_stdio
from .report import compute_exit_code, render_report
from .rules import RULES_LIST


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-dns-audit",
        description="Zero-dependency offline DNS security auditor for BIND zones, named.conf, Terraform DNS, and JSON snapshots.",
    )
    parser.add_argument("--version", action="version", version=f"remmap-dns-audit {__version__}")
    parser.add_argument("--mcp", action="store_true", help="Start offline read-only stdio MCP server.")

    sub = parser.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="Audit DNS zone files, named.conf, Terraform DNS, or JSON snapshots.")
    p_audit.add_argument("paths", nargs="*", help="DNS file(s) or directory path(s) to audit offline.")
    p_audit.add_argument(
        "--input-format",
        choices=["auto", "zone", "bind_conf", "terraform", "json"],
        default="auto",
        help="Force input format or auto-detect (default: auto).",
    )
    p_audit.add_argument(
        "--live-doh",
        default="",
        help="Opt-in SSRF-safe live DNS-over-HTTPS audit of a public FQDN via Cloudflare DoH (disabled by default).",
    )
    p_audit.add_argument(
        "--format",
        choices=["text", "json", "markdown", "sarif", "asff"],
        default="text",
        help="Output format (default: text).",
    )
    p_audit.add_argument("--aws-account-id", default="000000000000", help="AWS account ID for --format asff.")
    p_audit.add_argument("--aws-region", default="us-east-1", help="AWS region for --format asff.")
    p_audit.add_argument("--output", "-o", default="", help="Write report to file instead of stdout.")
    p_audit.add_argument(
        "--fail-on",
        choices=["error", "warning", "info", "none", "never"],
        default="error",
        help="Minimum severity that causes a non-zero exit code (default: error).",
    )
    p_audit.add_argument("--baseline", default="", help="Baseline JSON file of known finding fingerprints to suppress.")
    p_audit.add_argument("--write-baseline", default="", help="Write current finding fingerprints to a baseline JSON file.")
    p_audit.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        help="Rule ID to ignore (can be specified multiple times).",
    )

    sub.add_parser("list-rules", help="List all 24 DNS security rules.")
    sub.add_parser("mcp-server", help="Start offline read-only stdio MCP server (JSON-RPC 2.0).")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.mcp or args.command == "mcp-server":
        return serve_stdio()

    if args.command == "list-rules":
        for r in RULES_LIST:
            print(f"{r.id} [{r.severity.upper():7s}] ({r.category:8s}) {r.title} ({r.cwe})")
        return 0

    if args.command == "audit":
        if not args.paths and not args.live_doh:
            print("error: provide at least one file/directory path or --live-doh <domain>", file=sys.stderr)
            return 2
        try:
            res = audit_paths(
                args.paths,
                fmt=args.input_format,
                baseline_path=args.baseline or None,
                ignore_rules=set(args.ignore_rule or []),
                live_doh_domain=args.live_doh or None,
            )
        except (FileNotFoundError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if args.write_baseline:
            save_baseline(args.write_baseline, res["findings"])

        rendered = render_report(res, args.format, aws_account_id=args.aws_account_id, aws_region=args.aws_region)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)

        return compute_exit_code(res["findings"], args.fail_on)

    parser.print_help()
    return 0
