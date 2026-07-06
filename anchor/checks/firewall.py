from anchor.models import CheckResult, Status, Severity
from anchor.checks.base import BaseCheck
from anchor.utils import run, binary_exists


class UFWInstalledCheck(BaseCheck):
    check_id = "FW-01"
    category = "Firewall"
    title = "A host-based firewall (ufw) is installed"

    def run(self) -> CheckResult:
        if binary_exists("ufw"):
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.MEDIUM,
                                evidence="ufw binary found")
        if binary_exists("firewalld") or binary_exists("iptables"):
            return CheckResult(self.check_id, self.category, self.title,
                                Status.WARN, Severity.MEDIUM,
                                evidence="ufw not found, but an alternative firewall tool is present",
                                remediation="Install ufw or confirm the alternative firewall is actively managing rules.")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.HIGH,
                            evidence="No firewall tool (ufw/firewalld/iptables) found",
                            remediation="Install ufw: apt install ufw",
                            fixable=False)


class UFWActiveCheck(BaseCheck):
    check_id = "FW-02"
    category = "Firewall"
    title = "Firewall is active and enabled"

    def run(self) -> CheckResult:
        if not binary_exists("ufw"):
            return CheckResult(self.check_id, self.category, self.title,
                                Status.SKIPPED, Severity.HIGH,
                                evidence="ufw not installed - see FW-01")
        rc, out, err = run(["ufw", "status"])
        if rc == -1:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, Severity.HIGH, evidence=err)
        if rc != 0:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, Severity.HIGH,
                                evidence=f"'ufw status' requires elevated privileges: {err.strip()}",
                                remediation="Re-run Anchor with sufficient privileges (sudo) to check ufw state.")
        if "Status: active" in out:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.HIGH,
                                evidence="ufw status: active")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.CRITICAL,
                            evidence="ufw status: inactive",
                            remediation="Enable the firewall: ufw enable",
                            fixable=True)

    def remediate(self) -> bool:
        rc, out, err = run(["ufw", "--force", "enable"])
        return rc == 0


class DefaultDenyIncomingCheck(BaseCheck):
    check_id = "FW-03"
    category = "Firewall"
    title = "Default policy denies incoming traffic"

    def run(self) -> CheckResult:
        if not binary_exists("ufw"):
            return CheckResult(self.check_id, self.category, self.title,
                                Status.SKIPPED, Severity.HIGH,
                                evidence="ufw not installed - see FW-01")
        rc, out, err = run(["ufw", "status", "verbose"])
        if rc != 0:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, Severity.HIGH,
                                evidence=f"Could not read ufw policy: {err.strip()}")
        if "deny (incoming)" in out.lower():
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.HIGH,
                                evidence="Default incoming policy: deny")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.HIGH,
                            evidence="Default incoming policy is not 'deny'",
                            remediation="Set default deny: ufw default deny incoming",
                            fixable=True)

    def remediate(self) -> bool:
        rc, out, err = run(["ufw", "default", "deny", "incoming"])
        return rc == 0


def get_checks():
    return [UFWInstalledCheck(), UFWActiveCheck(), DefaultDenyIncomingCheck()]
