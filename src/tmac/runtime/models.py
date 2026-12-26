"""Data models for the AWS Runtime Scan module."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from tmac.models.finding import Finding, ScanMetadata, ScanStatistics


class DriftKind(str, Enum):
    """Type of drift between IaC and live AWS state."""

    DRIFT = "DRIFT"      # Attribute changed in AWS vs what IaC declares
    GHOST = "GHOST"      # Resource exists in AWS but not in IaC
    ORPHAN = "ORPHAN"    # Resource declared in IaC but not found in AWS


class AttributeDiff(BaseModel):
    """A single attribute that differs between IaC and AWS real state."""

    attribute: str
    iac_value: Any = None
    aws_value: Any = None


class DriftFinding(BaseModel):
    """A drift item — a security-relevant discrepancy between IaC and AWS."""

    kind: DriftKind
    resource_type: str
    resource_id: str           # AWS resource ID (e.g. sg-0abc123)
    resource_name: str         # name/label for display
    iac_resource_name: str = ""   # Terraform resource name if matched
    source_file: str = ""
    line_number: int = 0
    attribute_diffs: List[AttributeDiff] = Field(default_factory=list)
    # Security findings triggered on this drifted/ghost resource
    security_findings: List[Finding] = Field(default_factory=list)
    message: str = ""


class DriftReport(BaseModel):
    """Full report comparing IaC declarations vs AWS live state."""

    metadata: ScanMetadata
    drift_findings: List[DriftFinding] = Field(default_factory=list)
    drift_count: int = 0
    ghost_count: int = 0
    orphan_count: int = 0
    total_iac_resources: int = 0
    total_aws_resources: int = 0
    # Security findings found in the drifted/ghost resources
    security_findings: List[Finding] = Field(default_factory=list)

    @classmethod
    def from_findings(
        cls,
        drift_findings: List[DriftFinding],
        metadata: ScanMetadata,
        total_iac: int = 0,
        total_aws: int = 0,
    ) -> "DriftReport":
        security = [f for d in drift_findings for f in d.security_findings]
        return cls(
            metadata=metadata,
            drift_findings=drift_findings,
            drift_count=sum(1 for d in drift_findings if d.kind == DriftKind.DRIFT),
            ghost_count=sum(1 for d in drift_findings if d.kind == DriftKind.GHOST),
            orphan_count=sum(1 for d in drift_findings if d.kind == DriftKind.ORPHAN),
            total_iac_resources=total_iac,
            total_aws_resources=total_aws,
            security_findings=security,
        )


class RuntimeScanResult(BaseModel):
    """Results of scanning live AWS infrastructure."""

    metadata: ScanMetadata
    statistics: ScanStatistics
    findings: List[Finding]
    profile: str = "default"
    region: str = "us-east-1"
    services_scanned: List[str] = Field(default_factory=list)
    resources_fetched: int = 0


class AwsCredentials(BaseModel):
    """AWS credentials/session configuration for the runtime fetcher."""

    profile: Optional[str] = None
    region: str = "us-east-1"
    role_arn: Optional[str] = None
    external_id: Optional[str] = None
    # Additional regions for multi-region scans
    extra_regions: List[str] = Field(default_factory=list)
