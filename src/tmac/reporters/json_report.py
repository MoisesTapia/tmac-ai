import json
import os
from urllib.parse import quote
from tmac.reporters.base import BaseReporter
from tmac.models.finding import ScanResult
from tmac.delta.models import DeltaFinding

SARIF_SEVERITY_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "none",
}


def _sarif_uri(file_path: str) -> str:
    """Convert an absolute filesystem path to a relative URI for SARIF.

    SARIF requires URIs relative to the repository root (not absolute OS paths).
    GitHub Code Scanning rejects absolute paths. Use CWD as the base.
    """
    try:
        rel = os.path.relpath(file_path)
        # Replace backslashes on Windows and ensure forward slashes
        rel = rel.replace("\\", "/")
    except ValueError:
        # On Windows, relpath can fail across drives — fall back to basename
        rel = os.path.basename(file_path)
    # A URI, not a path: "#", "?", "%" and spaces would change its meaning.
    return quote(rel, safe="/!$&'()*+,;=@")


class JSONReporter(BaseReporter):
    """Generates a SARIF 2.1.0 compliant JSON report of scan results."""

    def generate(self, result: ScanResult, diagram: str | None = None) -> str:
        # Build unique rules from findings
        seen_rule_ids: set = set()
        rules = []
        for finding in result.findings:
            if finding.rule_id not in seen_rule_ids:
                seen_rule_ids.add(finding.rule_id)
                rule_entry = {
                    "id": finding.rule_id,
                    "name": finding.rule_name,
                    "shortDescription": {"text": finding.description},
                }
                if finding.references:
                    rule_entry["helpUri"] = finding.references[0]
                rules.append(rule_entry)

        # Build results array
        results = []
        for finding in result.findings:
            level = SARIF_SEVERITY_MAP.get(finding.severity.lower(), "warning")
            result_entry: dict = {
                "ruleId": finding.rule_id,
                "level": level,
                "message": {"text": finding.description},
                "locations": [{
                    "physicalLocation": {
                        # Use relative URI (SARIF requirement — absolute paths rejected
                        # by GitHub Code Scanning and other consumers)
                        "artifactLocation": {"uri": _sarif_uri(finding.file_path)},
                        # SARIF startLine must be ≥ 1; 0 is an invalid value
                        "region": {"startLine": max(1, finding.line_number)},
                    }
                }],
            }
            # Cross-resource findings: surface the related resource in SARIF
            if finding.related_resource_name:
                result_entry["relatedLocations"] = [{
                    "id": 1,
                    "message": {
                        "text": (
                            f"Referenced resource: {finding.related_resource_type}"
                            f".{finding.related_resource_name} "
                            f"(via attribute '{finding.matched_attribute}')"
                        )
                    },
                }]
                result_entry["properties"] = {
                    "relatedResourceType": finding.related_resource_type,
                    "relatedResourceName": finding.related_resource_name,
                    "viaAttribute": finding.matched_attribute,
                }
            if isinstance(finding, DeltaFinding):
                props = result_entry.setdefault("properties", {})
                props.update({
                    "changeAction": finding.change_action.value,
                    "valueBefore": finding.value_before,
                    "valueAfter": finding.value_after,
                })
            results.append(result_entry)

        sarif = {
            "version": "2.1.0",
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": result.metadata.tool_name,
                        "version": result.metadata.version,
                        "informationUri": "https://github.com/MoisesTapia/tmac-ai",
                        "rules": rules,
                    }
                },
                "results": results,
            }],
        }

        if result.issues:
            sarif["runs"][0]["invocations"] = [{
                "executionSuccessful": False,
                "toolExecutionNotifications": [
                    {"level": "error", "message": {"text": issue.message.splitlines()[0]}}
                    for issue in result.issues
                ],
            }]

        return json.dumps(sarif, indent=2)
