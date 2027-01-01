"""TMAC MCP Server.

Exposes the TMAC threat-modeling engine as Model Context Protocol (MCP) tools
so any MCP-compatible agent (Claude Desktop, Kiro, Cursor, Continue, etc.)
can invoke TMAC capabilities conversationally.

Exposed tools:
  tmac_scan          — Scan an IaC directory for STRIDE threats
  tmac_get_findings  — Filter/query findings from a scan result
  tmac_explain       — Explain one finding in detail with mitigation
  tmac_list_rules    — List available STRIDE rules (filterable)
  tmac_diagram       — Generate an architecture diagram
  tmac_plan          — Analyze the risk delta of a Terraform plan file
  tmac_summary       — High-level summary of a scan (for quick overviews)
  tmac_runtime_scan  — Scan live AWS infrastructure via boto3 (requires [aws] extra)
  tmac_drift_check   — Compare IaC declarations against live AWS state

Usage:
    # Run as a stdio MCP server (the standard way)
    python -m tmac.mcp

    # Or via uvx (no install required)
    uvx tmac-stride[mcp]

Add to Claude Desktop / Kiro mcp.json:
    {
      "mcpServers": {
        "tmac": {
          "command": "python",
          "args": ["-m", "tmac.mcp"]
        }
      }
    }
"""

from __future__ import annotations

import json
import os
from typing import Any

from tmac.engine.severity import SEVERITY_LEVELS
from tmac.scanner import CREDENTIAL_DIRS

try:
    from mcp.server.fastmcp import FastMCP
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "TMAC MCP server requires 'mcp<2'. Install it with: pip install 'tmac-stride[mcp]'"
    ) from exc

# ---------------------------------------------------------------------------
# Server definition
# ---------------------------------------------------------------------------

mcp = FastMCP(
    "TMAC — Threat Modeling as Code",
    instructions=(
        "TMAC is a STRIDE-based static security analysis engine for Infrastructure as Code. "
        "Use tmac_scan to analyze a directory, tmac_get_findings to filter results, "
        "tmac_explain to understand a specific finding, tmac_list_rules to explore the "
        "rule catalog, tmac_diagram to visualize resource dependencies, tmac_plan to "
        "analyze the risk delta of a Terraform plan, tmac_runtime_scan to scan live AWS "
        "infrastructure, and tmac_drift_check to compare IaC code against real AWS state. "
        "All IaC analysis tools are offline — no data is sent to external APIs. "
        "Runtime tools require boto3 (pip install tmac-stride[aws])."
    ),
)

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

_FORMAT_CHOICES = ["terraform", "cfn", "k8s", "bicep", "compose"]


def _safe_path(path: str) -> str:
    """Expand user and resolve the path. Raises ValueError for unsafe system paths.

    Prevents MCP clients (or prompt-injected agents) from directing the scanner
    at credential directories or OS system paths.
    """
    resolved = os.path.realpath(os.path.expanduser(path))
    blocked_paths = (
        "/etc", "/proc", "/sys", "/dev", "/run", "/boot", "/var/run",
        "~/.config/gcloud", "~/.docker",
    )
    # Compare case-insensitively (macOS and Windows file systems are) and against
    # the resolved form of each entry (macOS: /etc -> /private/etc).
    target = resolved.casefold()
    blocked = any(
        target == root or target.startswith(root + os.sep)
        for entry in blocked_paths
        for root in {os.path.realpath(os.path.expanduser(entry)).casefold()}
    )
    if blocked or CREDENTIAL_DIRS.intersection(target.split(os.sep)):
        raise ValueError(
            f"Scanning system or credential directory is not permitted: {path!r}. "
            "Point the scanner at your IaC workspace directory."
        )
    return resolved


def _get_parser(iac_format: str) -> "BaseParser":
    """Return the right BaseParser for the given format name."""
    from tmac.parsers.base import BaseParser  # noqa: F401 — imported for type hint only
    fmt = iac_format.lower().strip()
    if fmt in ("terraform", "tf", "tofu"):
        from tmac.parsers.terraform import TerraformParser
        return TerraformParser()
    if fmt in ("cfn", "cloudformation"):
        from tmac.parsers.cloudformation import CloudFormationParser
        return CloudFormationParser()
    if fmt in ("k8s", "kubernetes"):
        from tmac.parsers.kubernetes import KubernetesParser
        return KubernetesParser()
    if fmt in ("bicep", "arm", "azure"):
        from tmac.parsers.bicep import BicepParser
        return BicepParser()
    if fmt in ("compose", "docker-compose", "dockercompose"):
        from tmac.parsers.compose import DockerComposeParser
        return DockerComposeParser()
    raise ValueError(
        f"Unknown IaC format: '{iac_format}'. "
        f"Supported: {', '.join(_FORMAT_CHOICES)}"
    )


def _issue_messages(issues) -> list[str]:
    """First line of each scan issue (later lines quote file content)."""
    return [issue.message.splitlines()[0] for issue in issues[:20]]


def _severity_error(name: str, value: str, extra: tuple = ()) -> str | None:
    valid = sorted(set(SEVERITY_LEVELS) | set(extra))
    if value.lower() in valid:
        return None
    return json.dumps({"error": f"Invalid {name} value: '{value}'. Valid values: {', '.join(valid)}"})


def _status(findings, fail_on: str, incomplete: bool) -> str:
    """'blocked' | 'warning' | 'incomplete' | 'approved'."""
    max_sev = max((SEVERITY_LEVELS.get(f.severity.lower(), 0) for f in findings), default=-1)
    if max_sev >= SEVERITY_LEVELS["critical"]:
        return "blocked"
    if max_sev >= SEVERITY_LEVELS[fail_on.lower()]:
        return "warning"
    return "incomplete" if incomplete else "approved"


def _finding_to_dict(f) -> dict[str, Any]:
    """Serialize a Finding to a plain dict for MCP responses."""
    return {
        "rule_id": f.rule_id,
        "rule_name": f.rule_name,
        "severity": f.severity,
        "stride": f.stride,
        "resource_type": f.resource_type,
        "resource_name": f.resource_name,
        "file": f.file_path,
        "line": f.line_number,
        "description": f.description,
        "mitigation": f.mitigation,
    }


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

@mcp.tool()
def tmac_scan(
    directory: str,
    iac_format: str = "terraform",
    fail_on: str = "critical",
    exclude: str = "",
) -> str:
    """Scan an IaC directory for STRIDE security threats.

    Args:
        directory:  Absolute or relative path to the directory containing IaC files.
        iac_format: IaC format to scan. One of: terraform (default), cfn, k8s, bicep, compose.
        fail_on:    Severity threshold for the status field: critical, high, medium, low.
        exclude:    Comma-separated glob patterns to exclude (e.g. 'test/**,*.bak').

    Returns:
        JSON string with:
          - status: 'blocked' | 'warning' | 'incomplete' | 'approved'. 'incomplete'
            means files could not be analyzed (see 'issues') or none were found:
            do not treat it as a pass.
          - total_findings: int
          - by_severity: {critical: n, high: n, medium: n, low: n, info: n}
          - top_findings: list of the 10 most severe findings
          - files_scanned: int
          - rules_loaded: int
          - scan_id: unique identifier for use with tmac_get_findings / tmac_explain
    """
    from tmac.scanner import Scanner, ScanError

    error = _severity_error("fail_on", fail_on)
    if error:
        return error

    exclude_patterns = [p.strip() for p in exclude.split(",") if p.strip()]
    try:
        directory = _safe_path(directory)
    except ValueError as e:
        return json.dumps({"error": str(e)})

    try:
        parser = _get_parser(iac_format)
    except ValueError as e:
        return json.dumps({"error": str(e)})

    try:
        result = Scanner(parser=parser).run_scan(
            directory=directory,
            exclude_patterns=exclude_patterns,
        )
    except ScanError as e:
        return json.dumps({"error": f"Scan failed: {e}"})

    status = _status(result.findings, fail_on, bool(result.issues) or result.files_scanned == 0)

    # Sort findings by severity descending
    sev_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    sorted_findings = sorted(
        result.findings,
        key=lambda f: sev_order.get(f.severity.lower(), 0),
        reverse=True,
    )

    return json.dumps({
        "status": status,
        "total_findings": len(result.findings),
        "by_severity": {
            "critical": result.statistics.critical,
            "high": result.statistics.high,
            "medium": result.statistics.medium,
            "low": result.statistics.low,
            "info": result.statistics.info,
        },
        "top_findings": [_finding_to_dict(f) for f in sorted_findings[:10]],
        "files_scanned": result.files_scanned,
        "files_failed": result.files_failed,
        "issues": _issue_messages(result.issues),
        "suppressed": len(result.suppressed_findings),
        "rules_loaded": result.rules_loaded,
        "iac_format": iac_format,
        "directory": os.path.abspath(directory),
    }, indent=2)


@mcp.tool()
def tmac_get_findings(
    directory: str,
    iac_format: str = "terraform",
    severity: str = "all",
    rule_id: str = "",
    resource_type: str = "",
    stride: str = "",
    limit: int = 50,
) -> str:
    """Get findings from a TMAC scan with optional filters.

    Use this after tmac_scan to drill into specific findings. You can filter
    by severity level, rule ID, resource type, or STRIDE category.

    Args:
        directory:     Path to the IaC directory (same as used in tmac_scan).
        iac_format:    IaC format: terraform, cfn, k8s, bicep, compose.
        severity:      Filter by severity: critical, high, medium, low, info, all.
        rule_id:       Filter to a specific rule (e.g. 'TMAC-AWS-S3-001').
        resource_type: Filter by resource type prefix (e.g. 'aws_s3', 'k8s_pod').
        stride:        Filter by STRIDE category (e.g. 'Information Disclosure').
        limit:         Maximum number of findings to return (default: 50).

    Returns:
        JSON array of findings matching the filters.
    """
    from tmac.scanner import Scanner, ScanError

    error = _severity_error("severity", severity, extra=("all",))
    if error:
        return error
    if limit < 1:
        return json.dumps({"error": "limit must be at least 1"})

    try:
        directory = _safe_path(directory)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    try:
        parser = _get_parser(iac_format)
    except ValueError as e:
        return json.dumps({"error": str(e)})

    try:
        result = Scanner(parser=parser).run_scan(directory=directory)
    except ScanError as e:
        return json.dumps({"error": f"Scan failed: {e}"})

    findings = list(result.findings)

    # Apply filters
    if severity.lower() != "all":
        findings = [f for f in findings if f.severity.lower() == severity.lower()]
    if rule_id:
        findings = [f for f in findings if f.rule_id == rule_id]
    if resource_type:
        findings = [f for f in findings if resource_type.lower() in f.resource_type.lower()]
    if stride:
        findings = [f for f in findings if stride.lower() in f.stride.lower()]

    # Sort by severity then resource
    sev_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    findings.sort(key=lambda f: sev_order.get(f.severity.lower(), 0), reverse=True)
    total_matching = len(findings)
    findings = findings[:limit]

    return json.dumps({
        "count": len(findings),
        "total_matching": total_matching,
        "issues": _issue_messages(result.issues),
        "files_scanned": result.files_scanned,
        "findings": [_finding_to_dict(f) for f in findings],
    }, indent=2)


@mcp.tool()
def tmac_explain(rule_id: str) -> str:
    """Explain a TMAC rule in detail — description, STRIDE category, and mitigation.

    Use this to understand why a specific finding matters and how to fix it.

    Args:
        rule_id: The rule identifier (e.g. 'TMAC-AWS-S3-001', 'TMAC-K8S-POD-001').

    Returns:
        JSON object with the full rule definition including description and mitigation.
    """
    from tmac.engine.rule_loader import RuleLoader

    rule_id = rule_id.strip()
    if not rule_id:
        return json.dumps({"error": "rule_id is required"})
    rules = RuleLoader().load_rules()
    rule = next((r for r in rules if r.id.upper() == rule_id.upper()), None)

    if rule is None:
        # Try partial match
        matches = [r for r in rules if rule_id.upper() in r.id.upper()]
        if matches:
            return json.dumps({
                "note": f"Exact rule '{rule_id}' not found. Similar rules:",
                "matches": [{"id": r.id, "name": r.name} for r in matches[:5]],
            }, indent=2)
        return json.dumps({"error": f"Rule '{rule_id}' not found in the catalog."})

    return json.dumps({
        "id": rule.id,
        "name": rule.name,
        "resource_type": rule.resource_type,
        "severity": rule.severity,
        "stride": rule.stride,
        "description": rule.description,
        "mitigation": rule.mitigation,
        "references": rule.references,
        "tags": rule.tags,
        "check": rule.check.model_dump(exclude_none=True),
        "related_check": rule.related_check.model_dump(exclude_none=True) if rule.related_check else None,
    }, indent=2)


@mcp.tool()
def tmac_list_rules(
    service: str = "",
    severity: str = "",
    stride: str = "",
    iac_format: str = "",
    limit: int = 100,
) -> str:
    """List available TMAC STRIDE rules, optionally filtered.

    Args:
        service:    Filter by service/resource type prefix (e.g. 's3', 'iam', 'k8s_pod').
        severity:   Filter by severity: critical, high, medium, low, info.
        stride:     Filter by STRIDE category (e.g. 'Spoofing', 'Elevation of Privilege').
        iac_format: Filter by IaC format prefix: terraform (TMAC-AWS-*), cfn (TMAC-CFN-*),
                    k8s (TMAC-K8S-*), bicep (TMAC-AZ-*), compose (TMAC-DC-*).
        limit:      Maximum rules to return (default: 100).

    Returns:
        JSON object with rule count and list of matching rules.
    """
    from tmac.engine.rule_loader import RuleLoader

    _FORMAT_PREFIX = {
        "terraform": "TMAC-AWS-",
        "cfn": "TMAC-CFN-",
        "k8s": "TMAC-K8S-",
        "bicep": "TMAC-AZ-",
        "compose": "TMAC-DC-",
    }

    prefix = ""
    if iac_format:
        try:
            prefix = _FORMAT_PREFIX[_get_parser(iac_format).iac_format]
        except ValueError as e:
            return json.dumps({"error": str(e)})
    if severity:
        error = _severity_error("severity", severity)
        if error:
            return error
    if limit < 1:
        return json.dumps({"error": "limit must be at least 1"})

    rules = RuleLoader().load_rules()

    # Apply filters
    if prefix:
        rules = [r for r in rules if r.id.startswith(prefix)]
    if service:
        rules = [r for r in rules if service.lower() in r.resource_type.lower() or service.lower() in r.id.lower()]
    if severity:
        rules = [r for r in rules if r.severity.lower() == severity.lower()]
    if stride:
        rules = [r for r in rules if stride.lower() in r.stride.lower()]

    total_matching = len(rules)
    rules = rules[:limit]

    return json.dumps({
        "total": total_matching,
        "shown": len(rules),
        "rules": [
            {
                "id": r.id,
                "name": r.name,
                "resource_type": r.resource_type,
                "severity": r.severity,
                "stride": r.stride,
            }
            for r in rules
        ],
    }, indent=2)


@mcp.tool()
def tmac_summary(directory: str, iac_format: str = "terraform") -> str:
    """Get a high-level security posture summary for an IaC directory.

    Use this for a quick overview before diving into specific findings.
    Returns a human-readable narrative alongside the structured data.

    Args:
        directory:  Path to the IaC directory.
        iac_format: IaC format: terraform (default), cfn, k8s, bicep, compose.

    Returns:
        JSON object with narrative summary, risk level, and key metrics.
    """
    from tmac.scanner import Scanner, ScanError

    try:
        directory = _safe_path(directory)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    try:
        parser = _get_parser(iac_format)
    except ValueError as e:
        return json.dumps({"error": str(e)})

    try:
        result = Scanner(parser=parser).run_scan(directory=directory)
    except ScanError as e:
        return json.dumps({"error": f"Scan failed: {e}"})

    stats = result.statistics
    critical = stats.critical
    high = stats.high
    total = stats.total_findings

    # Determine overall risk level
    if critical > 0:
        risk_level = "CRITICAL"
        risk_emoji = "🔴"
    elif high > 0:
        risk_level = "HIGH"
        risk_emoji = "🟠"
    elif stats.medium > 0:
        risk_level = "MEDIUM"
        risk_emoji = "🟡"
    elif stats.low > 0:
        risk_level = "LOW"
        risk_emoji = "🟢"
    elif result.issues or result.files_scanned == 0:
        risk_level = "UNKNOWN"
        risk_emoji = "⚠️"
    else:
        risk_level = "CLEAN"
        risk_emoji = "✅"

    # Find most common STRIDE category
    stride_counts: dict[str, int] = {}
    for f in result.findings:
        stride_counts[f.stride] = stride_counts.get(f.stride, 0) + 1
    top_stride = max(stride_counts, key=stride_counts.get) if stride_counts else None

    # Find most affected resource type
    resource_counts: dict[str, int] = {}
    for f in result.findings:
        resource_counts[f.resource_type] = resource_counts.get(f.resource_type, 0) + 1
    top_resource = max(resource_counts, key=resource_counts.get) if resource_counts else None

    # Build narrative
    if result.files_scanned == 0:
        narrative = f"⚠️ No {iac_format} files to analyze were found. Check the directory and iac_format."
    elif total == 0 and result.issues:
        narrative = "⚠️ No findings, but the analysis is incomplete."
    elif total == 0:
        narrative = (
            f"✅ No STRIDE threats detected in {result.files_scanned} scanned files. "
            "The infrastructure follows security best practices."
        )
    else:
        narrative = (
            f"{risk_emoji} {total} STRIDE threat{'s' if total != 1 else ''} found across "
            f"{result.files_scanned} files. "
        )
        if critical > 0:
            narrative += f"{critical} Critical finding{'s' if critical != 1 else ''} require immediate attention. "
        if high > 0:
            narrative += f"{high} High severity finding{'s' if high != 1 else ''} should be addressed before deployment. "
        if top_stride:
            narrative += f"The most common threat category is {top_stride}. "
        if top_resource:
            narrative += f"The most affected resource type is {top_resource}."

    if result.issues:
        narrative += f" {len(result.issues)} file(s) could not be analyzed (see issues)."

    return json.dumps({
        "risk_level": risk_level,
        "issues": _issue_messages(result.issues),
        "narrative": narrative,
        "metrics": {
            "total_findings": total,
            "critical": critical,
            "high": high,
            "medium": stats.medium,
            "low": stats.low,
            "info": stats.info,
            "files_scanned": result.files_scanned,
            "rules_loaded": result.rules_loaded,
        },
        "top_stride_category": top_stride,
        "most_affected_resource": top_resource,
        "directory": os.path.abspath(directory),
        "iac_format": iac_format,
    }, indent=2)


@mcp.tool()
def tmac_diagram(
    directory: str,
    iac_format: str = "terraform",
    diagram_format: str = "mermaid",
    simplify: bool = True,
) -> str:
    """Generate an architecture diagram from the IaC dependency graph.

    Args:
        directory:      Path to the IaC directory.
        iac_format:     IaC format: terraform, cfn, k8s, bicep, compose.
        diagram_format: Output format: mermaid (default), dot, drawio.
        simplify:       Hide IAM/plumbing resources for a cleaner diagram.

    Returns:
        JSON with the diagram source (Mermaid/DOT/drawio XML) and graph stats.
    """
    from tmac.graph.service import DiagramService, DiagramError
    from tmac.graph.diagrams import render_graph

    try:
        directory = _safe_path(directory)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    try:
        parser = _get_parser(iac_format)
    except ValueError as e:
        return json.dumps({"error": str(e)})

    if diagram_format not in ("mermaid", "dot", "drawio"):
        return json.dumps({"error": f"Unsupported diagram_format '{diagram_format}'. Use: mermaid, dot, drawio."})

    try:
        service = DiagramService(parser=parser, iac_format=parser.iac_format)
        graph = service.build_graph(directory=directory, simplify=simplify)
        diagram_src = render_graph(graph, diagram_format)
    except DiagramError as e:
        return json.dumps({"error": str(e)})

    return json.dumps({
        "diagram": diagram_src,
        "format": diagram_format,
        "nodes": len(graph.nodes),
        "edges": len(graph.edges),
        "resources": [
            {"id": n.id, "type": n.resource_type, "name": n.name}
            for n in sorted(graph.nodes, key=lambda n: n.id)
        ],
    }, indent=2)


@mcp.tool()
def tmac_plan(plan_file: str, fail_on: str = "critical") -> str:
    """Analyze the STRIDE risk delta introduced by a Terraform plan.

    Use this to understand what new threats a Terraform plan introduces
    before running terraform apply.

    Args:
        plan_file: Path to the tfplan.json (from `terraform show -json`).
        fail_on:   Severity threshold: critical, high, medium, low.

    Returns:
        JSON with introduced/resolved findings and overall risk delta.
    """
    from tmac.delta.scanner import DeltaScanner, DeltaScanError

    plan_file = os.path.expanduser(plan_file)
    # Path validation: plan files must be actual files, not directories or system paths
    try:
        plan_file = _safe_path(plan_file)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if not os.path.exists(plan_file):
        return json.dumps({"error": f"Plan file not found: {plan_file}"})

    try:
        result = DeltaScanner().run(plan_file=plan_file)
    except DeltaScanError as e:
        return json.dumps({"error": f"Plan analysis failed: {e}"})

    sev_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    introduced_sorted = sorted(
        result.findings,
        key=lambda f: sev_order.get(f.severity.lower(), 0),
        reverse=True,
    )

    return json.dumps({
        "risk_delta": f"+{result.findings_introduced} introduced, -{result.findings_resolved} resolved",
        "findings_introduced": result.findings_introduced,
        "findings_resolved": result.findings_resolved,
        "net_change": result.findings_introduced - result.findings_resolved,
        "introduced": [_finding_to_dict(f) for f in introduced_sorted[:20]],
        "plan_file": os.path.abspath(plan_file),
    }, indent=2)


@mcp.tool()
def tmac_runtime_scan(
    profile: str = "",
    region: str = "us-east-1",
    services: str = "ec2,s3,rds,iam,lambda,kms,cloudtrail",
    role_arn: str = "",
    fail_on: str = "high",
) -> str:
    """Scan live AWS infrastructure for STRIDE threats (requires boto3).

    Connects to AWS via boto3 and applies the STRIDE rule catalog
    against real resources. Detects threats in resources created outside Terraform
    (console, CLI, other tools) that IaC scanning can never see.

    Install boto3 first:  pip install 'tmac-stride[aws]'

    Args:
        profile:  AWS profile name from ~/.aws/credentials. Empty = env/instance profile.
        region:   AWS region to scan (default: us-east-1).
        services: Comma-separated services to scan: ec2,s3,rds,iam,lambda,kms,cloudtrail.
        role_arn: IAM role ARN to assume for cross-account scanning.
        fail_on:  Severity threshold for the status field.

    Returns:
        JSON with status, finding counts, top findings, and resources scanned.
        Status 'incomplete' means some services could not be read (see fetch_errors).
    """
    try:
        from tmac.runtime.fetcher import RuntimeFetcher
    except ImportError as e:
        return json.dumps({
            "error": str(e),
            "hint": "Install with: pip install 'tmac-stride[aws]'",
        })

    error = _severity_error("fail_on", fail_on)
    if error:
        return error
    svc_list = [s.strip() for s in services.split(",") if s.strip()]
    if not svc_list:
        return json.dumps({"error": "services must name at least one AWS service"})

    try:
        fetcher = RuntimeFetcher(
            profile=profile or None,
            region=region,
            role_arn=role_arn or None,
            services=svc_list,
        )
        all_resources = fetcher.fetch()
    except Exception as e:
        return json.dumps({"error": f"AWS fetch failed: {e}"})

    from tmac.engine.matcher import Matcher, build_edge_index
    from tmac.engine.rule_loader import RuleLoader
    from tmac.graph.builder import GraphBuilder, _extractor_for_format

    rules = RuleLoader().load_rules()
    graph = GraphBuilder().build(
        all_resources,
        edge_extractor=_extractor_for_format("terraform", all_resources),
    )
    edge_index = build_edge_index(graph.edges)
    resource_index = {f"{r.resource_type}.{r.name}": r for r in all_resources}
    findings = Matcher().match(
        all_resources, rules,
        edge_index=edge_index,
        resource_index=resource_index,
    )

    # Sort findings by severity for the top-10 list
    _sev_sort = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    findings_sorted = sorted(
        findings,
        key=lambda f: _sev_sort.get(f.severity.lower(), 0),
        reverse=True,
    )

    status = _status(findings, fail_on, bool(fetcher.errors))

    critical = sum(1 for f in findings if f.severity.lower() == "critical")
    high = sum(1 for f in findings if f.severity.lower() == "high")
    medium = sum(1 for f in findings if f.severity.lower() == "medium")
    low = sum(1 for f in findings if f.severity.lower() == "low")

    return json.dumps({
        "status": status,
        "total_findings": len(findings),
        "by_severity": {"critical": critical, "high": high, "medium": medium, "low": low},
        "top_findings": [_finding_to_dict(f) for f in findings_sorted[:10]],
        "resources_fetched": len(all_resources),
        "services_scanned": [s for s in svc_list if s not in fetcher.errors],
        "fetch_errors": fetcher.errors,
        "region": region,
        "profile": profile or "(env/instance-profile)",
    }, indent=2)


@mcp.tool()
def tmac_drift_check(
    iac_dir: str,
    profile: str = "",
    region: str = "us-east-1",
    services: str = "ec2,s3,rds,iam,lambda,kms,cloudtrail",
    role_arn: str = "",
) -> str:
    """Compare IaC declarations against live AWS state (drift detection).

    Finds three types of discrepancies:
    - DRIFT:  Resource exists in both IaC and AWS but security attributes differ
              (e.g. someone opened port 22 manually in the console).
    - GHOST:  Resource exists in AWS but is not declared in Terraform code.
    - ORPHAN: Resource declared in Terraform but not found in AWS.

    Install boto3 first:  pip install 'tmac-stride[aws]'

    Args:
        iac_dir:  Path to the Terraform workspace directory containing .tf files.
        profile:  AWS profile name. Empty = env/instance profile.
        region:   AWS region to compare against.
        services: Comma-separated AWS services to compare.
        role_arn: IAM role ARN to assume for cross-account comparison.

    Returns:
        JSON summary with drift counts and security findings on drifted/ghost resources.
    """
    try:
        from tmac.runtime.fetcher import RuntimeFetcher
        from tmac.runtime.drift import DriftDetector
    except ImportError as e:
        return json.dumps({
            "error": str(e),
            "hint": "Install with: pip install 'tmac-stride[aws]'",
        })

    iac_dir = os.path.expanduser(iac_dir)
    svc_list = [s.strip() for s in services.split(",") if s.strip()]

    try:
        iac_dir = _safe_path(iac_dir)
    except ValueError as e:
        return json.dumps({"error": str(e)})

    try:
        fetcher = RuntimeFetcher(
            profile=profile or None,
            region=region,
            role_arn=role_arn or None,
            services=svc_list,
        )
        detector = DriftDetector(fetcher=fetcher)
        report = detector.detect(iac_dir)
    except Exception as e:
        return json.dumps({"error": f"Drift check failed: {e}"})

    total = report.drift_count + report.ghost_count + report.orphan_count
    critical = sum(1 for f in report.security_findings if f.severity.lower() == "critical")
    high = sum(1 for f in report.security_findings if f.severity.lower() == "high")

    drift_summary = []
    for d in report.drift_findings[:20]:
        entry: dict = {
            "kind": d.kind.value,
            "resource_type": d.resource_type,
            "resource_name": d.resource_name,
            "message": d.message,
        }
        if d.attribute_diffs:
            entry["diffs"] = [
                {"attribute": diff.attribute, "iac": diff.iac_value, "aws": diff.aws_value}
                for diff in d.attribute_diffs
            ]
        if d.security_findings:
            entry["security_findings"] = [_finding_to_dict(f) for f in d.security_findings]
        drift_summary.append(entry)

    return json.dumps({
        # Resources of a service that failed to load would show up as ORPHAN.
        "fetch_errors": fetcher.errors,
        "total_drift_items": total,
        "drift_count": report.drift_count,
        "ghost_count": report.ghost_count,
        "orphan_count": report.orphan_count,
        "security_findings_on_drift": len(report.security_findings),
        "critical_on_drift": critical,
        "high_on_drift": high,
        "iac_resources": report.total_iac_resources,
        "aws_resources": report.total_aws_resources,
        "drift_items": drift_summary,
        "region": region,
        "iac_dir": os.path.abspath(iac_dir),
    }, indent=2)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """Run the TMAC MCP server over stdio."""
    mcp.run()


if __name__ == "__main__":
    main()
