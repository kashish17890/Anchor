from anchor.models import CheckResult, Status, Severity
from anchor.checks.base import BaseCheck
from anchor.utils import read_file

SYSCTL_CHECKS = [
    ("KRN-01", "net.ipv4.conf.all.accept_source_route", "0", Severity.HIGH,
     "IPv4 source-routed packets are rejected"),
    ("KRN-02", "net.ipv4.conf.all.accept_redirects", "0", Severity.MEDIUM,
     "ICMP redirects are not accepted (protects against MITM route injection)"),
    ("KRN-03", "net.ipv4.tcp_syncookies", "1", Severity.MEDIUM,
     "TCP SYN cookies are enabled (mitigates SYN flood attacks)"),
    ("KRN-04", "net.ipv4.conf.all.log_martians", "1", Severity.LOW,
     "Martian (spoofed/unroutable) packets are logged"),
    ("KRN-05", "net.ipv4.ip_forward", "0", Severity.MEDIUM,
     "IP forwarding is disabled (not acting as a router)"),
]


def _read_proc_sysctl(key: str) -> str | None:
    path = "/proc/sys/" + key.replace(".", "/")
    val = read_file(path)
    return val.strip() if val is not None else None


class SysctlCheck(BaseCheck):
    category = "Kernel / Network Hardening"

    def __init__(self, check_id, key, expected, severity, title):
        self.check_id = check_id
        self.key = key
        self.expected = expected
        self.severity = severity
        self.title = title

    def run(self) -> CheckResult:
        value = _read_proc_sysctl(self.key)
        if value is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, self.severity,
                                evidence=f"Could not read /proc/sys entry for {self.key}")
        if value == self.expected:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.PASS, self.severity,
                                evidence=f"{self.key} = {value}")
        return CheckResult(self.check_id, self.category, self.title,
                            Status.FAIL, self.severity,
                            evidence=f"{self.key} = {value} (expected {self.expected})",
                            remediation=f"Add '{self.key} = {self.expected}' to /etc/sysctl.conf and run sysctl -p",
                            fixable=True)

    def remediate(self) -> bool:
        import subprocess
        try:
            with open("/etc/sysctl.conf", "a") as f:
                f.write(f"\n{self.key} = {self.expected}\n")
            subprocess.run(["sysctl", "-w", f"{self.key}={self.expected}"],
                           capture_output=True, timeout=5)
            return True
        except Exception:
            return False


def get_checks():
    return [SysctlCheck(*c) for c in SYSCTL_CHECKS]
