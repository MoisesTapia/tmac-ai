"""DriftDetector — compares IaC-declared resources against live AWS state.

Drift categories:
- DRIFT:  A resource exists in both IaC and AWS but a security-relevant
          attribute differs between the two (someone changed AWS manually).
- GHOST:  A resource exists in AWS but is not declared in any .tf file
          (created via console, another tool, or another team).
- ORPHAN: A resource is declared in IaC but was not found in AWS
          (destroyed without `terraform destroy` or never applied).
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from tmac.engine.matcher import Matcher, build_edge_index
from tmac.engine.severity import filter_by_min_severity
from tmac.graph.builder import GraphBuilder, _extractor_for_format
from tmac.models.finding import ScanMetadata, ScanStatistics
from tmac.models.resource import ResourceModel
from tmac.parsers.terraform import TerraformParser
from tmac.runtime.fetcher import RuntimeFetcher
from tmac.runtime.models import (
    AttributeDiff,
    DriftFinding,
    DriftKind,
    DriftReport,
)
from tmac.scanner import ScanError, discover_files

logger = logging.getLogger(__name__)

# Attributes that are security-relevant and worth reporting as drift.
# Format: resource_type → [attribute_path, ...]
SECURITY_ATTRIBUTES: Dict[str, List[str]] = {
    "aws_security_group": ["ingress", "egress"],
    "aws_instance": [
        "associate_public_ip_address",
        "metadata_options",
        "vpc_security_group_ids",
    ],
    "aws_s3_bucket": ["acl", "logging", "versioning"],
    "aws_s3_bucket_public_access_block": [
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
    ],
    "aws_db_instance": [
        "storage_encrypted",
        "publicly_accessible",
        "multi_az",
        "deletion_protection",
        "iam_database_authentication_enabled",
        "backup_retention_period",
    ],
    "aws_iam_role": ["inline_policy"],
    "aws_lambda_function": ["role", "url_auth_type", "tracing_config"],
    "aws_kms_key": ["enable_key_rotation", "is_enabled", "policy_allows_all_principals"],
    "aws_cloudtrail": [
        "enable_log_file_validation",
        "include_global_service_events",
        "is_multi_region_trail",
        "cloud_watch_logs_group_arn",
        "kms_key_id",
        "is_logging",
    ],
    "aws_subnet": ["map_public_ip_on_launch"],
}


def _resource_key(r: ResourceModel) -> Tuple[str, str]:
    """(resource_type, normalized_name) for matching IaC ↔ AWS resources."""
    return (r.resource_type, r.name.lower().strip())


def _normalize_attr(val: object) -> object:
    """Normalize attribute values for consistent drift comparison.

    AWS APIs and Terraform can represent the same value in different types:
    - Terraform: `encrypted = true` → Python `True` (bool)
    - AWS API:   some services return `"true"` (string) or `1` (int)

    This normalizer converts common type variations to a canonical form
    so drift comparison doesn't produce false DRIFT findings.
    """
    if isinstance(val, str):
        lower = val.lower()
        if lower in ("true", "yes", "1"):
            return True
        if lower in ("false", "no", "0"):
            return False
    return val


def _attr_differs(iac_val: object, aws_val: object) -> bool:
    """Return True when two attribute values are meaningfully different."""
    # Normalize None / empty-equivalent values
    if iac_val in (None, "", [], {}) and aws_val in (None, "", [], {}):
        return False
    # Normalize bool/string type confusion between Terraform and AWS APIs
    return _normalize_attr(iac_val) != _normalize_attr(aws_val)


class DriftDetector:
    """Compares IaC-declared Terraform resources against live AWS state.

    Args:
        fetcher:        A configured RuntimeFetcher.
        min_severity:   Minimum severity for security findings on drifted/ghost resources.
    """

    def __init__(
        self,
        fetcher: RuntimeFetcher,
        min_severity: str = "all",
    ) -> None:
        self._fetcher = fetcher
        self._min_severity = min_severity

    def detect(
        self,
        iac_directory: str,
        rules_dir: Optional[str] = None,
    ) -> DriftReport:
        """Run drift detection.

        Args:
            iac_directory: Path to the Terraform workspace root.
            rules_dir:     Optional extra rules directory.

        Returns:
            DriftReport with DRIFT, GHOST, and ORPHAN findings.
        """
        start = time.time()

        # 1. Parse IaC files
        iac_resources = self._parse_iac(iac_directory)
        logger.info("Parsed %d IaC resources from %s", len(iac_resources), iac_directory)

        # 2. Fetch live AWS resources
        aws_resources = self._fetcher.fetch()
        logger.info("Fetched %d live AWS resources", len(aws_resources))

        # 3. Build lookup indexes — detect and warn on name collisions
        iac_index: Dict[Tuple[str, str], ResourceModel] = {}
        for r in iac_resources:
            k = _resource_key(r)
            if k in iac_index:
                logger.warning(
                    "S3 audit fix: duplicate IaC resource key (%s, %s) — '%s' overwrites '%s'. "
                    "Two resources of the same type with case-equivalent names will be treated as one.",
                    k[0], k[1], r.name, iac_index[k].name,
                )
            iac_index[k] = r

        aws_index: Dict[Tuple[str, str], ResourceModel] = {}
        for r in aws_resources:
            k = _resource_key(r)
            if k in aws_index:
                logger.debug(
                    "Duplicate AWS resource key (%s, %s) — '%s' overwrites '%s'.",
                    k[0], k[1], r.name, aws_index[k].name,
                )
            aws_index[k] = r

        # B5 audit fix: pre-load rules once, not on every _scan_resources() call
        from tmac.engine.rule_loader import RuleLoader
        pre_loaded_rules = RuleLoader().load_rules(rules_dir)

        drift_findings: List[DriftFinding] = []

        # 4. Find DRIFT and GHOST items
        for key, aws_res in aws_index.items():
            iac_res = iac_index.get(key)
            if iac_res is None:
                # GHOST — only report types we care about
                if aws_res.resource_type in SECURITY_ATTRIBUTES:
                    ghost = DriftFinding(
                        kind=DriftKind.GHOST,
                        resource_type=aws_res.resource_type,
                        resource_id=aws_res.attributes.get("_aws_id", aws_res.name),
                        resource_name=aws_res.name,
                        message=(
                            f"{aws_res.resource_type}.{aws_res.name} exists in AWS "
                            f"but is not declared in IaC ({iac_directory})."
                        ),
                    )
                    ghost.security_findings = self._scan_resources(
                        [aws_res], pre_loaded_rules
                    )
                    drift_findings.append(ghost)
            else:
                # DRIFT — compare security-relevant attributes
                diffs = self._compare(iac_res, aws_res)
                if diffs:
                    drift = DriftFinding(
                        kind=DriftKind.DRIFT,
                        resource_type=aws_res.resource_type,
                        resource_id=aws_res.attributes.get("_aws_id", aws_res.name),
                        resource_name=aws_res.name,
                        iac_resource_name=iac_res.name,
                        source_file=iac_res.source_file,
                        line_number=iac_res.line_number,
                        attribute_diffs=diffs,
                        message=(
                            f"{aws_res.resource_type}.{aws_res.name} has "
                            f"{len(diffs)} security attribute(s) that differ "
                            "between IaC and live AWS."
                        ),
                    )
                    # Run security rules against the drifted AWS state
                    drift.security_findings = self._scan_resources(
                        [aws_res], pre_loaded_rules
                    )
                    drift_findings.append(drift)

        # 5. Find ORPHAN items — also scan for security findings (B4 audit fix)
        for key, iac_res in iac_index.items():
            if key not in aws_index and iac_res.resource_type in SECURITY_ATTRIBUTES:
                orphan = DriftFinding(
                    kind=DriftKind.ORPHAN,
                    resource_type=iac_res.resource_type,
                    resource_id=iac_res.name,
                    resource_name=iac_res.name,
                    iac_resource_name=iac_res.name,
                    source_file=iac_res.source_file,
                    line_number=iac_res.line_number,
                    message=(
                        f"{iac_res.resource_type}.{iac_res.name} is declared in IaC "
                        "but was not found in AWS. It may have been destroyed "
                        "without 'terraform destroy'."
                    ),
                )
                # B4 audit fix: also scan IaC-declared orphans for security issues
                orphan.security_findings = self._scan_resources(
                    [iac_res], pre_loaded_rules
                )
                drift_findings.append(orphan)

        elapsed = time.time() - start
        metadata = ScanMetadata(
            scanned_directory=iac_directory,
            execution_time_seconds=elapsed,
        )
        return DriftReport.from_findings(
            drift_findings,
            metadata=metadata,
            total_iac=len(iac_resources),
            total_aws=len(aws_resources),
        )

    def _parse_iac(self, directory: str) -> List[ResourceModel]:
        """Parse all Terraform files in a directory."""
        from pathlib import Path
        parser = TerraformParser()
        scan_path = Path(directory)
        if not scan_path.exists():
            raise ScanError(f"IaC directory not found: {directory}")
        files = discover_files(scan_path, parser, [])
        resources: List[ResourceModel] = []
        for f in files:
            try:
                resources.extend(parser.parse(str(f)))
            except Exception as e:
                logger.warning("Could not parse %s: %s", f, e)
        return resources

    def _scan_resources(
        self,
        resources: List[ResourceModel],
        pre_loaded_rules: list,
    ) -> list:
        """Run the STRIDE rule engine against a list of resources.

        B5 audit fix: accepts pre-loaded rules to avoid O(n) disk reads
        when called once per drifted/ghost/orphan resource.
        """
        graph = GraphBuilder().build(
            resources,
            edge_extractor=_extractor_for_format("terraform", resources),
        )
        edge_index = build_edge_index(graph.edges)
        resource_index = {f"{r.resource_type}.{r.name}": r for r in resources}
        findings = Matcher().match(
            resources, pre_loaded_rules,
            edge_index=edge_index,
            resource_index=resource_index,
        )
        return filter_by_min_severity(findings, self._min_severity)

    def _compare(
        self,
        iac: ResourceModel,
        aws: ResourceModel,
    ) -> List[AttributeDiff]:
        """Compare security-relevant attributes between IaC and live state."""
        relevant = SECURITY_ATTRIBUTES.get(iac.resource_type, [])
        diffs: List[AttributeDiff] = []
        for attr in relevant:
            iac_val = iac.attributes.get(attr)
            aws_val = aws.attributes.get(attr)
            if _attr_differs(iac_val, aws_val):
                diffs.append(AttributeDiff(
                    attribute=attr,
                    iac_value=iac_val,
                    aws_value=aws_val,
                ))
        return diffs
