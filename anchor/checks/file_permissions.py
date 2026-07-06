from anchor.models import CheckResult, Status, Severity
from anchor.checks.base import BaseCheck
from anchor.utils import file_permissions_octal
import os


class SensitiveFile:
    def __init__(self, check_id, path, max_perm_octal, severity, title):
        self.check_id = check_id
        self.path = path
        self.max_perm_octal = max_perm_octal  
        self.severity = severity
        self.title = title


SENSITIVE_FILES = [
    SensitiveFile("FP-01", "/etc/passwd", "644", Severity.MEDIUM,
                  "/etc/passwd has safe permissions (world-readable, not writable)"),
    SensitiveFile("FP-02", "/etc/shadow", "640", Severity.CRITICAL,
                  "/etc/shadow is not world-readable"),
    SensitiveFile("FP-03", "/etc/ssh/sshd_config", "644", Severity.MEDIUM,
                  "sshd_config is not world-writable"),
    SensitiveFile("FP-04", "/etc/gshadow", "640", Severity.HIGH,
                  "/etc/gshadow is not world-readable"),
]


class FilePermissionCheck(BaseCheck):
    category = "File Permissions"

    def __init__(self, spec: SensitiveFile):
        self.spec = spec
        self.check_id = spec.check_id
        self.title = spec.title

    def run(self) -> CheckResult:
        if not os.path.exists(self.spec.path):
            return CheckResult(self.check_id, self.category, self.title,
                                Status.SKIPPED, self.spec.severity,
                                evidence=f"{self.spec.path} does not exist on this system")
        actual = file_permissions_octal(self.spec.path)
        if actual is None:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.ERROR, self.spec.severity,
                                evidence=f"Could not stat {self.spec.path} (permission denied)")
        world_write = int(actual[-1]) & 0o2
        max_world_write = int(self.spec.max_perm_octal[-1]) & 0o2
        others_perm_too_loose = int(actual[-1]) > int(self.spec.max_perm_octal[-1])

        if others_perm_too_loose or world_write:
            return CheckResult(self.check_id, self.category, self.title,
                                Status.FAIL, self.spec.severity,
                                evidence=f"{self.spec.path} permissions: {actual} (expected <= {self.spec.max_perm_octal})",
                                remediation=f"chmod {self.spec.max_perm_octal} {self.spec.path}",
                                fixable=True)
        return CheckResult(self.check_id, self.category, self.title,
                            Status.PASS, self.spec.severity,
                            evidence=f"{self.spec.path} permissions: {actual}")

    def remediate(self) -> bool:
        try:
            os.chmod(self.spec.path, int(self.spec.max_perm_octal, 8))
            return True
        except PermissionError:
            return False


def get_checks():
    return [FilePermissionCheck(spec) for spec in SENSITIVE_FILES]
