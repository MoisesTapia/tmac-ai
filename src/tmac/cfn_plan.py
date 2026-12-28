"""CFN Plan — analyze the STRIDE risk delta from a CloudFormation change set.

A CloudFormation change set describes what a stack update will Add, Modify, or
Remove.  This module evaluates the resources being added/modified against the
CFN STRIDE rule catalog so security teams can review threats BEFORE the change
set is executed — equivalent to `tmac plan` for Terraform.

Workflow:
    # 1. Generate a change set (without executing it)
    aws cloudformation create-change-set \\
        --stack-name my-stack \\
        --change-set-name my-review \\
        --template-body file://template.yaml \\
        --capabilities CAPABILITY_IAM

    # 2. Export the change set + template
    aws cloudformation describe-change-set \\
        --stack-name my-stack \\
        --change-set-name my-review > change-set.json
    # (the template is the file you already have — template.yaml)

    # 3. Analyze with TMAC
    tmac cfn-plan --template template.yaml --change-set change-set.json
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional

from tmac.engine.matcher import Matcher
from tmac.engine.rule_loader import RuleLoader
from tmac.models.finding import Finding, ScanIssue, ScanMetadata, ScanResult, ScanStatistics
from tmac.models.resource import ResourceModel
from tmac.parsers.cloudformation import CloudFormationParser

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Change set models
# ---------------------------------------------------------------------------

class ChangeAction(str, Enum):
    ADD = "Add"
    MODIFY = "Modify"
    REMOVE = "Remove"
    IMPORT = "Import"
    DYNAMIC = "Dynamic"


@dataclass
class ResourceChange:
    """One resource change entry from the CloudFormation change set."""

    logical_id: str
    resource_type: str
    action: ChangeAction
    replacement: bool  # True if the resource will be replaced (delete + recreate)


@dataclass
class CFNPlanResult:
    """Result of analyzing a CloudFormation change set."""

    findings_introduced: int        # Threats in resources being Added or Modified
    findings_resolved: int          # Threats in resources being Removed (resolved by deletion)
    total_changes: int              # Total resources in the change set
    changes_analyzed: int           # Resources for which we found template definitions
    findings: list[Finding]         # All findings for Added/Modified resources
    issues: list[ScanIssue]
    rules_loaded: int
    metadata: ScanMetadata


class CFNPlanError(Exception):
    """Raised when the change set cannot be analyzed."""


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class CFNPlanScanner:
    """Analyzes a CloudFormation change set for STRIDE risk delta.

    Reads the change set JSON (from `aws cloudformation describe-change-set`)
    and the CloudFormation template, then scans only the resources that the
    change set will ADD or MODIFY.

    Args:
        rules_dir: Optional extra rules directory (same as tmac cfn --rules-dir).
    """

    def __init__(self, rules_dir: Optional[str] = None) -> None:
        self._rules_dir = rules_dir

    def run(
        self,
        change_set_file: str,
        template_file: str,
        verbose: bool = False,
    ) -> CFNPlanResult:
        """Analyze the change set and return a CFNPlanResult.

        Args:
            change_set_file: Path to the describe-change-set JSON output.
            template_file:   Path to the CloudFormation template (YAML or JSON).
            verbose:         Enable debug logging.
        """
        if verbose:
            logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")

        import time
        start = time.time()
        issues: list[ScanIssue] = []

        # --- Step 1: Load the change set ---
        import os as _os
        # Size guard
        MAX_CHANGE_SET_BYTES = 50 * 1024 * 1024  # 50 MB
        try:
            cs_size = _os.path.getsize(change_set_file)
            if cs_size > MAX_CHANGE_SET_BYTES:
                raise CFNPlanError(
                    f"Change set file '{change_set_file}' is too large ({cs_size:,} bytes). "
                    f"Maximum allowed: {MAX_CHANGE_SET_BYTES:,} bytes."
                )
        except OSError as e:
            raise CFNPlanError(f"Cannot access change set file '{change_set_file}': {e}") from e
        try:
            with open(change_set_file, encoding="utf-8") as f:
                change_set = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            raise CFNPlanError(f"Cannot read change set file '{change_set_file}': {e}") from e

        if not isinstance(change_set, dict):
            raise CFNPlanError(
                f"Change set file '{change_set_file}' is not a JSON object. "
                "Expected the output of `aws cloudformation describe-change-set --output json`."
            )

        changes = self._parse_changes(change_set)
        logger.debug("Change set has %d resource changes", len(changes))

        if not changes:
            logger.info("Change set has no resource changes — no threats to analyze")
            return self._empty_result(0, start, issues)

        # --- Step 2: Parse the template to get resource definitions ---
        parser = CloudFormationParser()
        try:
            all_resources = parser.parse_strict(template_file)
        except Exception as e:
            raise CFNPlanError(f"Cannot parse template '{template_file}': {e}") from e

        logger.debug("Template has %d resources", len(all_resources))

        # Build lookup: LogicalId → ResourceModel
        resource_map: dict[str, ResourceModel] = {r.name: r for r in all_resources}

        # --- Step 3: Filter to Added/Modified resources only ---
        added_modified = [c for c in changes if c.action in (
            ChangeAction.ADD, ChangeAction.MODIFY, ChangeAction.IMPORT, ChangeAction.DYNAMIC
        )]
        removed = [c for c in changes if c.action == ChangeAction.REMOVE]

        resources_to_scan: list[ResourceModel] = []
        for change in added_modified:
            resource = resource_map.get(change.logical_id)
            if resource is None:
                logger.debug("LogicalId '%s' not found in template — skipping", change.logical_id)
                issues.append(ScanIssue(
                    kind="missing_resource",
                    file_path=template_file,
                    message=f"LogicalId '{change.logical_id}' in change set not found in template",
                ))
                continue
            resources_to_scan.append(resource)

        logger.debug("Scanning %d resources being added/modified", len(resources_to_scan))

        # --- Step 4: Run CFN rules against added/modified resources ---
        loader = RuleLoader()
        rules = loader.load_rules(self._rules_dir)
        # Only use single-resource CFN rules — cross-resource rules require
        # the full infrastructure graph which is not available from a change set.
        cfn_rules = [r for r in rules if r.id.startswith("TMAC-CFN-") and r.related_check is None]

        from tmac.suppression_loader import load_suppressions, find_suppression as _find_sup
        template_dir = os.path.dirname(os.path.abspath(template_file))
        suppressions = load_suppressions(template_dir)

        matcher = Matcher()
        raw_findings = matcher.match(resources_to_scan, cfn_rules)

        # Apply .tmac-suppressions.yaml
        findings = []
        for finding in raw_findings:
            sup = _find_sup(suppressions, finding.rule_id, finding.resource_name, finding.resource_type) if suppressions else None
            if sup:
                logger.debug("cfn-plan: suppressed finding %s for %s", finding.rule_id, finding.resource_name)
            else:
                findings.append(finding)

        # --- Step 5: Count resolved threats (removed resources had how many threats?) ---
        resources_removed: list[ResourceModel] = []
        for change in removed:
            resource = resource_map.get(change.logical_id)
            if resource:
                resources_removed.append(resource)

        resolved_findings = matcher.match(resources_removed, cfn_rules) if resources_removed else []
        findings_resolved = len(resolved_findings)

        return CFNPlanResult(
            findings_introduced=len(findings),
            findings_resolved=findings_resolved,
            total_changes=len(changes),
            changes_analyzed=len(resources_to_scan),
            findings=findings,
            issues=issues,
            rules_loaded=len(cfn_rules),
            metadata=ScanMetadata(
                # Use template_file as the scanned_directory for report context
                scanned_directory=template_file,
                execution_time_seconds=time.time() - start,
            ),
        )

    def _parse_changes(self, change_set: dict[str, Any]) -> list[ResourceChange]:
        """Extract ResourceChange objects from the describe-change-set output."""
        raw_changes = change_set.get("Changes", [])
        result: list[ResourceChange] = []
        for entry in raw_changes:
            if entry.get("Type") != "Resource":
                continue
            rc = entry.get("ResourceChange", {})
            logical_id = rc.get("LogicalResourceId", "")
            resource_type = rc.get("ResourceType", "")
            action_str = rc.get("Action", "")
            replacement = rc.get("Replacement", "False").lower() in ("true", "conditional")

            try:
                action = ChangeAction(action_str)
            except ValueError:
                action = ChangeAction.DYNAMIC

            if logical_id and resource_type:
                result.append(ResourceChange(
                    logical_id=logical_id,
                    resource_type=resource_type,
                    action=action,
                    replacement=replacement,
                ))
        return result

    def _empty_result(
        self, rules_loaded: int, start: float, issues: list[ScanIssue]
    ) -> CFNPlanResult:
        import time
        return CFNPlanResult(
            findings_introduced=0,
            findings_resolved=0,
            total_changes=0,
            changes_analyzed=0,
            findings=[],
            issues=issues,
            rules_loaded=rules_loaded,
            metadata=ScanMetadata(
                scanned_directory="",
                execution_time_seconds=time.time() - start,
            ),
        )
