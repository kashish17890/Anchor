#!/usr/bin/env python3
"""Anchor - Automated Linux hardening scanner and remediation tool.

Usage:
    Anchor scan                       Run all checks, print text report
    Anchor scan --format json         Output machine-readable JSON
    Anchor scan --format json         Output machine-readable JSON
    Anchor scan --format html -o report.html   Write an HTML report
    Anchor scan --category "SSH Configuration"  Run only one category
    Anchor scan --apply               Run checks, THEN fix everything fixable
    Anchor scan --apply --dry-run     Show what WOULD be fixed, change nothing
"""

import argparse
import os
import sys

from anchor.core import run_scan, apply_fixes
from anchor import report as report_mod
from anchor.models import Status


def main():
    parser = argparse.ArgumentParser(
        prog="anchor",
        description="Anchor - automated Linux hardening scanner and remediation tool")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Run a hardening scan")
    scan_p.add_argument("--format", choices=["text", "json", "html"], default="text")
    scan_p.add_argument("-o", "--output", help="Write report to this file instead of stdout")
    scan_p.add_argument("--category", help="Only run checks in this category")
    scan_p.add_argument("--apply", action="store_true",
                         help="Attempt to auto-remediate every fixable FAIL/WARN result")
    scan_p.add_argument("--dry-run", action="store_true",
                         help="With --apply, show what would change without modifying the system")

    list_p = sub.add_parser("list-checks", help="List every available check and exit")

    args = parser.parse_args()

    if args.command == "list-checks":
        from anchor.core import all_checks
        for check in all_checks():
            print(f"{check.check_id:8s} [{check.category}] {check.title}")
        return 0

    categories = [args.category] if args.category else None
    report = run_scan(categories=categories)

    if args.apply:
        if os.geteuid() != 0 and not args.dry_run:
            print("WARNING: not running as root - most remediations will fail. "
                  "Re-run with sudo, or use --dry-run to preview.", file=sys.stderr)
        if args.dry_run:
            fixable = [r for r in report.results if r.status.value in ("FAIL", "WARN") and r.fixable]
            print(f"DRY RUN - {len(fixable)} check(s) would be remediated:")
            for r in fixable:
                print(f"  {r.check_id}: {r.remediation}")
        else:
            report = apply_fixes(report)

    if args.format == "json":
        output = report_mod.to_json(report)
    elif args.format == "html":
        output = report_mod.to_html(report)
    else:
        output = report_mod.to_text(report)

    if args.output:
        with open(args.output, "w") as f:
            f.write(output)
        print(f"Report written to {args.output}")
    else:
        print(output)

    fail_count = sum(1 for r in report.results if r.status == Status.FAIL)
    return 1 if fail_count else 0


if __name__ == "__main__":
    sys.exit(main())
