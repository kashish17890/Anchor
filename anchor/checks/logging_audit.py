from anchor.models import CheckResult, Status, Severity
from anchor.checks.base import BaseCheck
from anchor.utils import binary_exists, run


class AuditdInstalledCheck(BaseCheck):
    check_id = "LOG-01"
    category = "Logging & Auditing"
    title = "auditd is installed for kernel-level audit logging"

    def run(self) -> CheckResult:
        if binary_exists("auditctl"):
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.MEDIUM,
                                evidence="auditd tooling found")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.MEDIUM,
                            evidence="auditd not installed",
                            remediation="apt install auditd audispd-plugins")


class RsyslogRunningCheck(BaseCheck):
    check_id = "LOG-02"
    category = "Logging & Auditing"
    title = "A system logging daemon (rsyslog/journald) is present"

    def run(self) -> CheckResult:
        if binary_exists("rsyslogd") or binary_exists("journalctl"):
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.MEDIUM,
                                evidence="rsyslog or systemd-journald available")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.HIGH,
                            evidence="No system logging daemon found",
                            remediation="apt install rsyslog")


def get_checks():
    return [AuditdInstalledCheck(), RsyslogRunningCheck()]
