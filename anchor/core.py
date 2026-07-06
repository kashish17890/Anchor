"""Anchor scan runner: discovers and executes all check modules."""

import socket
from anchor.models import ScanReport, Status
from anchor.checks import ssh, firewall, password_policy, file_permissions, users, kernel, updates, logging_audit

CHECK_MODULES = [ssh, firewall, password_policy, file_permissions, users, kernel, updates, logging_audit]


def all_checks():
    checks = []
    for module in CHECK_MODULES:
        checks.extend(module.get_checks())
    return checks


def run_scan(categories: list[str] | None = None) -> ScanReport:
    """Run all checks (optionally filtered to specific categories) and return a ScanReport."""
    report = ScanReport(hostname=socket.gethostname())
    for check in all_checks():
        if categories and check.category not in categories:
            continue
        try:
            result = check.run()
        except Exception as e:
            from anchor.models import CheckResult, Severity
            result = CheckResult(check.check_id, check.category, check.title,
                                  Status.ERROR, Severity.LOW, evidence=f"Check crashed: {e}")
        report.add(result)
    return report


def apply_fixes(report: ScanReport, check_ids: list[str] | None = None) -> ScanReport:
    """Attempt remediation for every FAIL/WARN result marked fixable.

    Mutates report.results in place, setting fix_applied=True on success.
    Only ever called when the CLI is invoked with --apply.
    """
    checks_by_id = {c.check_id: c for c in all_checks()}
    for result in report.results:
        if result.status not in (Status.FAIL, Status.WARN):
            continue
        if not result.fixable:
            continue
        if check_ids and result.check_id not in check_ids:
            continue
        check = checks_by_id.get(result.check_id)
        if check is None:
            continue
        try:
            success = check.remediate()
            result.fix_applied = success
        except (PermissionError, NotImplementedError):
            result.fix_applied = False
    return report
