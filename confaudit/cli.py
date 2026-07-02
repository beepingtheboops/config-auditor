"""Command-line interface for config-auditor.

    confaudit scan <path> [--type ...] [--format text|json|markdown|sarif]
                          [--fail-on critical|high|medium|low|info] [--out FILE]
    confaudit rules [--source ...]
"""

from __future__ import annotations

import argparse
import sys

from confaudit.engine import audit_path
from confaudit.models import Severity
from confaudit.registry import all_rules
from confaudit.report import RENDERERS, summary_counts

_SOURCES = ["terraform_hcl", "terraform_plan", "ansible", "cisco", "kubernetes", "dockerfile"]


def _cmd_scan(args: argparse.Namespace) -> int:
    findings = audit_path(args.path, force_type=args.type)
    output = RENDERERS[args.format](findings)
    if args.out:
        from pathlib import Path

        Path(args.out).write_text(output, encoding="utf-8")
        print(f"Wrote {args.format} report to {args.out} ({len(findings)} finding(s))")
    else:
        sys.stdout.write(output)

    threshold = Severity.parse(args.fail_on)
    counts = summary_counts(findings)
    triggered = sum(counts[s] for s in Severity if s >= threshold)
    return 1 if triggered else 0


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = sorted(all_rules(), key=lambda r: (r.source, r.id))
    if args.source:
        rules = [r for r in rules if r.source == args.source]
    for r in rules:
        print(f"{r.id:10} [{str(r.severity):8}] {r.category:13} {r.source:14} {r.title}")
    print(f"\n{len(rules)} rule(s).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="confaudit",
        description="Policy-as-code compliance auditor for IaC and device configs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="audit a file or directory")
    p_scan.add_argument("path", help="file or directory to scan")
    p_scan.add_argument(
        "--type", choices=_SOURCES, help="force a source type (default: auto-detect)"
    )
    p_scan.add_argument("--format", choices=list(RENDERERS), default="text")
    p_scan.add_argument(
        "--fail-on",
        default="high",
        choices=["critical", "high", "medium", "low", "info"],
        help="exit non-zero if any finding at or above this severity (default: high)",
    )
    p_scan.add_argument("--out", help="write report to a file instead of stdout")
    p_scan.set_defaults(func=_cmd_scan)

    p_rules = sub.add_parser("rules", help="list the built-in rule catalog")
    p_rules.add_argument("--source", choices=_SOURCES, help="filter by source")
    p_rules.set_defaults(func=_cmd_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
