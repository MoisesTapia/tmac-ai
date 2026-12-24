from typing import Any, List, Optional
from pydantic import BaseModel, Field
from datetime import datetime, timezone


class ScanIssue(BaseModel):
    """A non-fatal problem encountered during a scan (parse error, invalid rule, etc.)."""

    kind: str  # e.g. "parse", "rule"
    file_path: Optional[str] = None
    message: str


class Finding(BaseModel):
    rule_id: str
    rule_name: str
    severity: str
    stride: str
    resource_type: str
    resource_name: str
    file_path: str
    line_number: int
    matched_attribute: str
    description: str
    mitigation: str
    references: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    # v2.2.0: populated for cross-resource (graph) findings
    related_resource_type: Optional[str] = None
    related_resource_name: Optional[str] = None

class ScanMetadata(BaseModel):
    tool_name: str = "TMAC"
    version: str = "2.1.0"
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))
    scanned_directory: str
    execution_time_seconds: float = 0.0

class ScanStatistics(BaseModel):
    total_resources: int = 0
    total_findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    @classmethod
    def from_findings(cls, findings: List, total_resources: int = 0) -> "ScanStatistics":
        """Build statistics from a list of Finding objects."""
        return cls(
            total_resources=total_resources,
            total_findings=len(findings),
            critical=sum(1 for f in findings if f.severity.lower() == "critical"),
            high=sum(1 for f in findings if f.severity.lower() == "high"),
            medium=sum(1 for f in findings if f.severity.lower() == "medium"),
            low=sum(1 for f in findings if f.severity.lower() == "low"),
            info=sum(1 for f in findings if f.severity.lower() == "info"),
        )

class ScanResult(BaseModel):
    metadata: ScanMetadata
    statistics: ScanStatistics
    findings: List[Finding]
    files_scanned: int = 0
    rules_loaded: int = 0
    files_failed: int = 0  # count of .tf files that could not be parsed
    issues: List[ScanIssue] = Field(default_factory=list)  # non-fatal scan problems
