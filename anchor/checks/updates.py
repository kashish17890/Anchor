from anchor.models import CheckResult, Status, Severity
from anchor.checks.base import BaseCheck
from anchor.utils import binary_exists, read_file
import os


class UnattendedUpgradesCheck(BaseCheck):
    check_id = "UPD-01"
    category = "Patch Management"
    title = "Automatic security updates are enabled"

    def run(self) -> CheckResult:
        if not binary_exists("apt"):
            return CheckResult(self.check_id, self.category, self.title,
                                Status.SKIPPED, Severity.MEDIUM,
                                evidence="Not a Debian/Ubuntu system (apt not found)")
        config_path = "/etc/apt/apt.conf.d/20auto-upgrades"
        exists = os.path.exists(config_path)
        content = read_file(config_path) or ""
        if exists and '"1"' in content:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.MEDIUM,
                                evidence=f"{config_path} enables automatic upgrades")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.MEDIUM,
                            evidence=f"{config_path} missing or does not enable auto-upgrades",
                            remediation="apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades",
                            fixable=True)

    def remediate(self) -> bool:
        try:
            with open("/etc/apt/apt.conf.d/20auto-upgrades", "w") as f:
                f.write(
                    'APT::Periodic::Update-Package-Lists "1";\n'
                    'APT::Periodic::Unattended-Upgrade "1";\n'
                )
            return True
        except PermissionError:
            return False


def get_checks():
    return [UnattendedUpgradesCheck()]
