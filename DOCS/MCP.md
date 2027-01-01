# TMAC MCP Server — v2.6.1 El Tajín

The TMAC MCP (Model Context Protocol) server exposes the TMAC threat-modeling engine as
structured tools that any MCP-compatible agent can invoke conversationally.

Compatible clients: **Claude Desktop**, **Kiro**, **Cursor**, **Continue**, any MCP client.

## Quick Start

```bash
# Install with MCP support
pip install "tmac-stride[mcp]"

# Test the server locally
python -m tmac.mcp
```

## Configuration

### Claude Desktop

Add to `~/.claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "tmac": {
      "command": "python",
      "args": ["-m", "tmac.mcp"],
      "env": {}
    }
  }
}
```

### Kiro

Add to `.kiro/settings/mcp.json` in your workspace:

```json
{
  "mcpServers": {
    "tmac": {
      "command": "python",
      "args": ["-m", "tmac.mcp"],
      "disabled": false
    }
  }
}
```

### uvx (no install required)

```json
{
  "mcpServers": {
    "tmac": {
      "command": "uvx",
      "args": ["tmac-stride[mcp]", "-m", "tmac.mcp"]
    }
  }
}
```

---

## Available Tools

| Tool | Description |
| :--- | :--- |
| `tmac_scan` | Scan an IaC directory for STRIDE threats |
| `tmac_summary` | High-level security posture summary |
| `tmac_get_findings` | Filter/query findings from a scan |
| `tmac_explain` | Explain one rule — description, STRIDE, mitigation |
| `tmac_list_rules` | Browse the rule catalog with filters |
| `tmac_diagram` | Generate an architecture diagram |
| `tmac_plan` | Analyze risk delta of a Terraform plan |

---

## Example conversations

### Quick security review

```
You: Do a threat model of ./infra
Claude: [calls tmac_summary("./infra")]
        → "🟠 HIGH risk: 12 findings across 8 files. 2 High severity findings
           should be addressed before deployment. The most common threat category
           is Information Disclosure. The most affected resource type is aws_s3_bucket."
```

### Drilling into critical findings

```
You: What critical threats are in my K8s manifests?
Claude: [calls tmac_get_findings("./k8s", iac_format="k8s", severity="critical")]
        → Returns 3 critical findings: privileged containers, docker socket mount,
           and cluster-admin binding
You: Explain the privileged container finding
Claude: [calls tmac_explain("TMAC-K8S-POD-001")]
        → "STRIDE: Elevation of Privilege | Severity: Critical
           privileged: true hands the container every capability and every host
           device, enabling container escape. Remove privileged: true and use
           specific Linux capabilities instead."
```

### Visualizing the architecture

```
You: Show me the dependency graph of my Compose stack
Claude: [calls tmac_diagram(".", iac_format="compose", diagram_format="mermaid")]
        → Returns Mermaid graph showing web → db dependency:
          graph TD
            docker_service_web["docker_service\nweb"]
            docker_service_db["docker_service\ndb"]
            docker_service_web -->|depends_on| docker_service_db
```

### Plan risk analysis

```
You: What new threats does this Terraform plan introduce?
Claude: [calls tmac_plan("./plan.json")]
        → "+3 introduced, -1 resolved. Net change: +2.
           Critical: aws_s3_bucket.uploads changes ACL from private to public-read
           → Information Disclosure (TMAC-AWS-S3-001)"
```

---

## All tools reference

### tmac_scan

```
tmac_scan(directory, iac_format="terraform", fail_on="critical", exclude="")
```

Scans an IaC directory. Returns status (blocked/warning/incomplete/approved), finding counts by severity, and the top 10 most severe findings. `incomplete` means some files could not be analyzed (listed in `issues`) or none were found; do not treat it as a pass.

### tmac_summary

```
tmac_summary(directory, iac_format="terraform")
```

Returns a one-paragraph narrative summary + structured metrics. Best for quick overviews.

### tmac_get_findings

```
tmac_get_findings(directory, iac_format="terraform", severity="all",
                  rule_id="", resource_type="", stride="", limit=50)
```

Returns filtered findings. Use `severity="critical"` to focus on the highest priority items, or `rule_id="TMAC-AWS-S3-001"` to find all instances of a specific misconfiguration.

### tmac_explain

```
tmac_explain(rule_id)
```

Returns the full rule definition: description, STRIDE category, severity, mitigation steps, references, and the exact check condition.

### tmac_list_rules

```
tmac_list_rules(service="", severity="", stride="", iac_format="", limit=100)
```

Browse the 1,325+ rule catalog. Filter by IaC format (`k8s`, `cfn`, `terraform`, `bicep`, `compose`), severity, service, or STRIDE category.

### tmac_diagram

```
tmac_diagram(directory, iac_format="terraform", diagram_format="mermaid", simplify=True)
```

Returns a diagram (Mermaid, DOT, or draw.io XML) + resource list + edge count. Paste Mermaid output directly into GitHub issues, Notion, or Obsidian.

### tmac_plan

```
tmac_plan(plan_file, fail_on="critical")
```

Analyzes a `terraform show -json` output. Returns introduced/resolved findings and net risk delta.
