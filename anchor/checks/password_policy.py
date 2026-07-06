import re
from anchor.models import CheckResult, Status, Severity
from anchor.checks.base import BaseCheck
from anchor.utils import read_file

LOGIN_DEFS = "/etc/login.defs"
COMMON_PASSWORD = "/etc/pam.d/common-password"


class PasswordMaxDaysCheck(BaseCheck):
    check_id = "PW-01"
    category = "Password Policy"
    title = "Password maximum age is set to 90 days or fewer"

    def run(self) -> CheckResult:
        config = read_file(LOGIN_DEFS)
        if config is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, Severity.MEDIUM,
                                evidence=f"Could not read {LOGIN_DEFS}")
        match = re.search(r"^\s*PASS_MAX_DAYS\s+(\d+)", config, re.MULTILINE)
        days = int(match.group(1)) if match else 99999  # distro default when unset
        if days <= 90:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.MEDIUM,
                                evidence=f"PASS_MAX_DAYS {days}")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.MEDIUM,
                            evidence=f"PASS_MAX_DAYS {days}",
                            remediation="Set 'PASS_MAX_DAYS 90' in /etc/login.defs.",
                            fixable=True)

    def remediate(self) -> bool:
        config = read_file(LOGIN_DEFS) or ""
        if re.search(r"^\s*PASS_MAX_DAYS\s+\d+", config, re.MULTILINE):
            new_config = re.sub(r"^\s*PASS_MAX_DAYS\s+\d+", "PASS_MAX_DAYS   90",
                                 config, count=1, flags=re.MULTILINE)
        else:
            new_config = config.rstrip("\n") + "\nPASS_MAX_DAYS   90\n"
        with open(LOGIN_DEFS, "w") as f:
            f.write(new_config)
        return True


class PasswordMinLenCheck(BaseCheck):
    check_id = "PW-02"
    category = "Password Policy"
    title = "Minimum password length is enforced (>= 8 characters)"

    def run(self) -> CheckResult:
        config = read_file(COMMON_PASSWORD)
        if config is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.WARN, Severity.MEDIUM,
                                evidence=f"Could not read {COMMON_PASSWORD} (pam_pwquality may not be installed)",
                                remediation="Install libpam-pwquality and configure minlen>=8.")
        match = re.search(r"minlen=(\d+)", config)
        minlen = int(match.group(1)) if match else 0
        if minlen >= 8:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.MEDIUM,
                                evidence=f"pam_pwquality minlen={minlen}")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.MEDIUM,
                            evidence=f"minlen={minlen if match else 'not set'}",
                            remediation="Add 'minlen=8' to the pam_pwquality line in /etc/pam.d/common-password.")


class AccountLockoutCheck(BaseCheck):
    check_id = "PW-03"
    category = "Password Policy"
    title = "Accounts lock after repeated failed login attempts"

    def run(self) -> CheckResult:
        config = read_file(COMMON_PASSWORD)
        auth_config = read_file("/etc/pam.d/common-auth")
        combined = (config or "") + (auth_config or "")
        if "pam_tally2" in combined or "pam_faillock" in combined:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.MEDIUM,
                                evidence="pam_faillock/pam_tally2 configured")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.MEDIUM,
                            evidence="No account lockout module (pam_faillock/pam_tally2) detected",
                            remediation="Configure pam_faillock in /etc/pam.d/common-auth to lock accounts after repeated failures.")


def get_checks():
    return [PasswordMaxDaysCheck(), PasswordMinLenCheck(), AccountLockoutCheck()]
