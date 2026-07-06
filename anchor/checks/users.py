from anchor.models import CheckResult, Status, Severity
from anchor.checks.base import BaseCheck
from anchor.utils import read_file


class NoUIDZeroDuplicatesCheck(BaseCheck):
    check_id = "USR-01"
    category = "User Accounts"
    title = "Only one account (root) has UID 0"

    def run(self) -> CheckResult:
        passwd = read_file("/etc/passwd")
        if passwd is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, Severity.CRITICAL,
                                evidence="Could not read /etc/passwd")
        uid0_users = [line.split(":")[0] for line in passwd.splitlines()
                      if line.count(":") >= 2 and line.split(":")[2] == "0"]
        if len(uid0_users) == 1 and uid0_users[0] == "root":
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.CRITICAL,
                                evidence="Only 'root' has UID 0")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.CRITICAL,
                            evidence=f"UID 0 accounts found: {', '.join(uid0_users)}",
                            remediation="Investigate and remove UID 0 from any non-root account immediately.")


class NoEmptyPasswordAccountsCheck(BaseCheck):
    check_id = "USR-02"
    category = "User Accounts"
    title = "No accounts have an empty password field in /etc/shadow"

    def run(self) -> CheckResult:
        shadow = read_file("/etc/shadow")
        if shadow is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.WARN, Severity.CRITICAL,
                                evidence="Could not read /etc/shadow (requires root) - unable to verify")
        empty_pw_users = [line.split(":")[0] for line in shadow.splitlines()
                          if line.count(":") >= 1 and line.split(":")[1] == ""]
        if not empty_pw_users:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.CRITICAL,
                                evidence="No accounts with empty password fields")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.CRITICAL,
                            evidence=f"Accounts with empty passwords: {', '.join(empty_pw_users)}",
                            remediation="Lock or set a password on these accounts: passwd -l <user>")


class NoLoginShellForSystemAccountsCheck(BaseCheck):
    check_id = "USR-03"
    category = "User Accounts"
    title = "System accounts do not have an interactive login shell"

    VALID_SHELLS = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "")

    def run(self) -> CheckResult:
        passwd = read_file("/etc/passwd")
        if passwd is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, Severity.MEDIUM,
                                evidence="Could not read /etc/passwd")
        offenders = []
        for line in passwd.splitlines():
            parts = line.split(":")
            if len(parts) < 7:
                continue
            name, uid, shell = parts[0], parts[2], parts[6]
            try:
                uid = int(uid)
            except ValueError:
                continue
            if 0 < uid < 1000 and shell not in self.VALID_SHELLS:
                offenders.append(f"{name}({shell})")
        if not offenders:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.MEDIUM,
                                evidence="All system accounts use a non-interactive shell")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.MEDIUM,
                            evidence=f"System accounts with a login shell: {', '.join(offenders)}",
                            remediation="Set shell to /usr/sbin/nologin for non-human system accounts: usermod -s /usr/sbin/nologin <user>")


def get_checks():
    return [NoUIDZeroDuplicatesCheck(), NoEmptyPasswordAccountsCheck(), NoLoginShellForSystemAccountsCheck()]
