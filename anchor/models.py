

from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime, timezone


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    ERROR = "ERROR"      
    SKIPPED = "SKIPPED"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class CheckResult:
    check_id: str               
    category: str               
    title: str                  
    status: Status
    severity: Severity
    evidence: str = ""           
    remediation: str = ""         
    fixable: bool = False         
    fix_applied: bool = False

    def to_dict(self):
        return {
            "check_id": self.check_id,
            "category": self.category,
            "title": self.title,
            "status": self.status.value,
            "severity": self.severity.value,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "fixable": self.fixable,
            "fix_applied": self.fix_applied,
        }


@dataclass
class ScanReport:
    
    hostname: str
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    results: list = field(default_factory=list)

    def add(self, result: CheckResult):
        self.results.append(result)

    def summary(self):
        counts = {s.value: 0 for s in Status}
        for r in self.results:
            counts[r.status.value] += 1
        total = len(self.results)
        scored = total - counts[Status.SKIPPED.value] - counts[Status.ERROR.value]
        score = round(100 * counts[Status.PASS.value] / scored, 1) if scored else 0.0
        return {
            "total_checks": total,
            "counts": counts,
            "hardening_score": score,
        }

    def to_dict(self):
        return {
            "hostname": self.hostname,
            "started_at": self.started_at.isoformat(),
            "summary": self.summary(),
            "results": [r.to_dict() for r in self.results],
        }
