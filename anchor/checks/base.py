from abc import ABC, abstractmethod
from anchor.models import CheckResult


class BaseCheck(ABC):
    check_id: str = "GEN-00"
    category: str = "General"
    title: str = "Unnamed check"

    @abstractmethod
    def run(self) -> CheckResult:
        ...

    def remediate(self) -> bool:
        raise NotImplementedError(f"{self.check_id} has no auto-remediation")
