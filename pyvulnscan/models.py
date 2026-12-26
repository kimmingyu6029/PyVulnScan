from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


@dataclass
class Finding:
    type: str
    severity: str
    url: str
    evidence: str
    remediation: str
    method: str = "GET"
    parameter: str | None = None
    parameter_index: int | None = None
    payload: str | None = None
    confidence: str = "configuration"


@dataclass
class ScanReport:
    target: str
    scans: list[str]
    scan_timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    requests_sent: int = 0
    injection_points: int = 0
    status: str = "complete"

    @property
    def score(self) -> int:
        """0-100 heuristic score; deductions per finding severity."""
        deductions = {"High": 15, "Medium": 8, "Low": 4, "Info": 0}
        return max(0, 100 - sum(deductions.get(f.severity, 0) for f in self.findings))

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def to_dict(self) -> dict:
        result = asdict(self)
        result["schema_version"] = "1.0"
        result["score"] = self.score
        result["summary"] = {
            level: sum(f.severity == level for f in self.findings)
            for level in ("High", "Medium", "Low", "Info")
        }
        result["limitations"] = [
            "XSS results identify unescaped HTML reflection; browser execution is not verified.",
            "SQLi results identify new database error signatures relative to a baseline; exploitation is not verified.",
            "Single-page discovery only. No JavaScript execution, authentication workflow, stored/blind XSS or blind SQLi checks.",
            "TLS, cookie and exposure checks cover the target origin and initial response only; the score is a heuristic summary, not a security rating.",
        ]
        return result
