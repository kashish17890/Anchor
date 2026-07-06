import re
from anchor.models import CheckResult, Status, Severity
from anchor.checks.base import BaseCheck
from anchor.utils import read_file

SSHD_CONFIG = "/etc/ssh/sshd_config"


def _get_directive(config_text: str, directive: str) -> str | None:
    """Return the value of an sshd_config directive, respecting the
    convention that the FIRST uncommented occurrence wins."""
    pattern = re.compile(rf"^\s*{directive}\s+(\S+)", re.IGNORECASE | re.MULTILINE)
    match = pattern.search(config_text)
    return match.group(1) if match else None


class SSHRootLoginCheck(BaseCheck):
    check_id = "SSH-01"
    category = "SSH Configuration"
    title = "Root login over SSH is disabled"

    def run(self) -> CheckResult:
        config = read_file(SSHD_CONFIG)
        if config is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, Severity.HIGH,
                                evidence=f"Could not read {SSHD_CONFIG}",
                                remediation="Ensure OpenSSH server is installed and readable.")
        value = _get_directive(config, "PermitRootLogin")
        if value is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.WARN, Severity.HIGH,
                                evidence="PermitRootLogin not explicitly set (default varies by distro)",
                                remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config.",
                                fixable=True)
        if value.lower() in ("no", "prohibit-password", "without-password"):
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.HIGH,
                                evidence=f"PermitRootLogin {value}")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.CRITICAL,
                            evidence=f"PermitRootLogin {value}",
                            remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config.",
                            fixable=True)

    def remediate(self) -> bool:
        config = read_file(SSHD_CONFIG) or ""
        if re.search(r"^\s*PermitRootLogin\s+", config, re.IGNORECASE | re.MULTILINE):
            new_config = re.sub(r"^\s*PermitRootLogin\s+\S+", "PermitRootLogin no",
                                 config, count=1, flags=re.IGNORECASE | re.MULTILINE)
        else:
            new_config = config.rstrip("\n") + "\nPermitRootLogin no\n"
        with open(SSHD_CONFIG, "w") as f:
            f.write(new_config)
        return True


class SSHPasswordAuthCheck(BaseCheck):
    check_id = "SSH-02"
    category = "SSH Configuration"
    title = "Password authentication over SSH is disabled (key-only access)"

    def run(self) -> CheckResult:
        config = read_file(SSHD_CONFIG)
        if config is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, Severity.MEDIUM,
                                evidence=f"Could not read {SSHD_CONFIG}")
        value = _get_directive(config, "PasswordAuthentication")
        if value and value.lower() == "no":
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.MEDIUM,
                                evidence="PasswordAuthentication no")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.MEDIUM,
                            evidence=f"PasswordAuthentication {value or 'yes (default)'}",
                            remediation="Set 'PasswordAuthentication no' and use SSH keys instead.",
                            fixable=True)

    def remediate(self) -> bool:
        config = read_file(SSHD_CONFIG) or ""
        if re.search(r"^\s*PasswordAuthentication\s+", config, re.IGNORECASE | re.MULTILINE):
            new_config = re.sub(r"^\s*PasswordAuthentication\s+\S+", "PasswordAuthentication no",
                                 config, count=1, flags=re.IGNORECASE | re.MULTILINE)
        else:
            new_config = config.rstrip("\n") + "\nPasswordAuthentication no\n"
        with open(SSHD_CONFIG, "w") as f:
            f.write(new_config)
        return True


class SSHProtocolVersionCheck(BaseCheck):
    check_id = "SSH-03"
    category = "SSH Configuration"
    title = "Legacy SSH protocol 1 is not enabled"

    def run(self) -> CheckResult:
        config = read_file(SSHD_CONFIG)
        if config is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, Severity.LOW,
                                evidence=f"Could not read {SSHD_CONFIG}")
        value = _get_directive(config, "Protocol")
        if value and "1" in value:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.FAIL, Severity.CRITICAL,
                                evidence=f"Protocol {value}",
                                remediation="Remove 'Protocol 1' - modern OpenSSH defaults to protocol 2 only.")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.PASS, Severity.LOW,
                            evidence="No legacy Protocol 1 directive present (SSH-2 only)")


class SSHEmptyPasswordsCheck(BaseCheck):
    check_id = "SSH-04"
    category = "SSH Configuration"
    title = "Empty passwords are not permitted over SSH"

    def run(self) -> CheckResult:
        config = read_file(SSHD_CONFIG)
        if config is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, Severity.HIGH,
                                evidence=f"Could not read {SSHD_CONFIG}")
        value = _get_directive(config, "PermitEmptyPasswords")
        if value and value.lower() == "yes":
            return CheckResult(self.check_id, self.category, self.title,
                                Status.FAIL, Severity.CRITICAL,
                                evidence="PermitEmptyPasswords yes",
                                remediation="Set 'PermitEmptyPasswords no' in sshd_config.",
                                fixable=True)
        return CheckResult(self.check_id, self.category, self.title,
                            Status.PASS, Severity.HIGH,
                            evidence=f"PermitEmptyPasswords {value or 'no (default)'}")

    def remediate(self) -> bool:
        config = read_file(SSHD_CONFIG) or ""
        new_config = re.sub(r"^\s*PermitEmptyPasswords\s+\S+", "PermitEmptyPasswords no",
                             config, count=1, flags=re.IGNORECASE | re.MULTILINE)
        with open(SSHD_CONFIG, "w") as f:
            f.write(new_config)
        return True


class SSHMaxAuthTriesCheck(BaseCheck):
    check_id = "SSH-05"
    category = "SSH Configuration"
    title = "SSH login attempts are rate-limited (MaxAuthTries <= 4)"

    def run(self) -> CheckResult:
        config = read_file(SSHD_CONFIG)
        if config is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, Severity.LOW,
                                evidence=f"Could not read {SSHD_CONFIG}")
        value = _get_directive(config, "MaxAuthTries")
        try:
            n = int(value) if value else 6  
        except ValueError:
            n = 6
        if n <= 4:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, Severity.LOW,
                                evidence=f"MaxAuthTries {n}")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, Severity.LOW,
                            evidence=f"MaxAuthTries {n}",
                            remediation="Set 'MaxAuthTries 4' to limit brute-force attempts.",
                            fixable=True)

    def remediate(self) -> bool:
        config = read_file(SSHD_CONFIG) or ""
        if re.search(r"^\s*MaxAuthTries\s+", config, re.IGNORECASE | re.MULTILINE):
            new_config = re.sub(r"^\s*MaxAuthTries\s+\S+", "MaxAuthTries 4",
                                 config, count=1, flags=re.IGNORECASE | re.MULTILINE)
        else:
            new_config = config.rstrip("\n") + "\nMaxAuthTries 4\n"
        with open(SSHD_CONFIG, "w") as f:
            f.write(new_config)
        return True


def get_checks():
    return [SSHRootLoginCheck(), SSHPasswordAuthCheck(), SSHProtocolVersionCheck(),
            SSHEmptyPasswordsCheck(), SSHMaxAuthTriesCheck()]
