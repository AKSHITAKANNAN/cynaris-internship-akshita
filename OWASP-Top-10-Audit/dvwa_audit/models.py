"""Domain data models for findings, tool results, and audit summaries."""

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Standardized finding severity levels."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


@dataclass(frozen=True)
class Finding:
    """Normalized security finding mapped to an OWASP Top 10 category."""

    finding_id: str
    title: str
    owasp_category: str
    severity: Severity
    source: str
    description: str
    evidence: str
    remediation: str
    evidence_file: str = ""


@dataclass
class ToolResult:
    """Result captured from executing an external security tool."""

    tool: str
    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    evidence_file: str
    timed_out: bool = False
    error: str | None = None

    @property
    def succeeded(self) -> bool:
        return self.error is None and not self.timed_out and self.returncode == 0


@dataclass(frozen=True)
class OwaspCoverageItem:
    """Coverage status for an individual OWASP Top 10 (2021) category."""

    category: str
    status: str  # Tested | Partially Tested | Not Tested
    notes: str


@dataclass
class AuditReportData:
    """Complete data payload passed to Markdown and HTML report renderers."""

    run_id: str
    timestamp_utc: str
    target_url: str
    dvwa_reachable: bool
    server_banner: str
    tool_results: list[ToolResult] = field(default_factory=list)
    discovered_paths: list[dict[str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    coverage: list[OwaspCoverageItem] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def severity_counts(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts
