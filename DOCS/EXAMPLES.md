# Usage Examples — TMAC v2.5.0

Practical examples for every IaC format and integration pattern. For the full option reference see [COMMANDS.md](COMMANDS.md); for CI/CD pipeline templates see [CICD.md](CICD.md).

## Table of Contents

**By format**
- [Terraform](#terraform)
- [CloudFormation](#cloudformation)
- [Kubernetes](#kubernetes)
- [Azure Bicep / ARM](#azure-bicep--arm)
- [Docker Compose](#docker-compose)
- [Multi-format (all at once)](#multi-format-all-at-once)

**By use case**
- [CI/CD — PR delta scan + comment](#cicd--pr-delta-scan--comment)
- [Architecture diagrams](#architecture-diagrams)
- [MCP Server — conversational threat modeling](#mcp-server--conversational-threat-modeling)
- [AWS Runtime Scan](#aws-runtime-scan)
- [Suppressing false positives](#suppressing-false-positives)
- [Custom rules](#custom-rules)
- [Docker](#docker)
- [Pre-commit hooks](#pre-commit-hooks)
- [SARIF → GitHub Code Scanning](#sarif--github-code-scanning)

---

## Terraform

### Scan a directory

```bash
# HTML report (default)
tmac scan --dir ./infra

# Markdown report
tmac scan --dir ./infra --report md --output infra-threats.md

# JSON/SARIF 2.1.0
tmac scan --dir ./infra --report json --output results.sarif

# With embedded Mermaid dependency diagram
tmac scan --dir ./infra --report html --diagram
```

### Analyze a Terraform plan (risk delta)

Detect threats only in the resources that will **change** — no noise from existing technical debt.

```bash
terraform plan -out=plan.bin
terraform show -json plan.bin > plan.json
tmac plan --plan-file plan.json --fail-on critical
```

The report shows **RiskDelta** = threats introduced − threats resolved, with `NEW`, `MODIFIED`, and `REMOVED` labels.

### OpenTofu

```bash
tofu plan -out=plan.bin
tofu show -json plan.bin > plan.json
tmac plan --plan-file plan.json
```

TMAC picks up `.tofu` files alongside `.tf` automatically.

---

## CloudFormation

### Scan templates

```bash
# Scan a directory of CloudFormation YAML/JSON templates
tmac cfn --dir ./stacks --fail-on high

# HTML report with embedded diagram
tmac cfn --dir ./stacks --report html --diagram

# SARIF output for GitHub Code Scanning
tmac cfn --dir ./stacks --report json --output cfn.sarif
```

The parser detects CloudFormation files by content (`AWSTemplateFormatVersion` or `Type: AWS::*`), so `.yaml` files that are Kubernetes or CI configs are automatically excluded.

### Suppress false positives in a CFN template

```yaml
# template.yaml — YAML format
Resources:
  # tmac:ignore[TMAC-CFN-S3-001]
  PublicAssets:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead   # intentionally public CDN bucket
```

For JSON templates, use the `Metadata` block:

```json
{
  "Resources": {
    "PublicAssets": {
      "Type": "AWS::S3::Bucket",
      "Metadata": {
        "tmac": { "ignore": ["TMAC-CFN-S3-001"] }
      },
      "Properties": { "AccessControl": "PublicRead" }
    }
  }
}
```

### Analyze a CloudFormation change set (risk delta)

Equivalent to `tmac plan` for CloudFormation — scan only the resources being Added or Modified.

```bash
# 1. Create the change set WITHOUT executing it
aws cloudformation create-change-set \
    --stack-name my-stack \
    --change-set-name security-review \
    --template-body file://template.yaml \
    --capabilities CAPABILITY_IAM

# 2. Export the change set description
aws cloudformation describe-change-set \
    --stack-name my-stack \
    --change-set-name security-review \
    --output json > change-set.json

# 3. Analyze with TMAC
tmac cfn-plan \
    --template template.yaml \
    --change-set change-set.json \
    --fail-on high

# Output: "CFN plan: 3 threats introduced, 1 resolved (net: +2)"
```

After review:
```bash
# Execute only if you're satisfied with the risk
aws cloudformation execute-change-set \
    --stack-name my-stack \
    --change-set-name security-review
```

---

## Kubernetes

### Scan manifests

```bash
# Scan all YAML manifests in a directory
tmac k8s --dir ./k8s --fail-on high

# RBAC and Pod Security focus
tmac k8s --dir ./k8s --severity medium --report html

# With embedded dependency diagram (shows serviceAccountName edges, etc.)
tmac k8s --dir ./k8s --report html --diagram
```

The parser detects Kubernetes files by requiring both `apiVersion:` and `kind:` — rejects CloudFormation, CI configs, and plain YAML.

### Suppress false positives via annotations

```yaml
# deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: node-exporter
  annotations:
    # Intentionally privileged — Prometheus node exporter requires host access
    tmac/ignore: "TMAC-K8S-POD-001 TMAC-K8S-POD-010 TMAC-K8S-POD-013"
spec:
  template:
    spec:
      hostNetwork: true
      hostPID: true
      containers:
        - name: node-exporter
          securityContext:
            privileged: true
```

For global suppression of a resource:
```yaml
  annotations:
    tmac/ignore: "*"
```

### Common K8s hardening patterns

```yaml
# Deployment pod template — passes all Pod Security rules
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: myapp:1.2.3@sha256:abc123...
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          resources:
            limits:
              cpu: "500m"
              memory: "128Mi"
```

### Namespace with Pod Security Admission

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/warn: restricted
```

---

## Azure Bicep / ARM

### Scan Bicep files

```bash
# Scan .bicep files and ARM JSON templates
tmac bicep --dir ./azure --fail-on high

# HTML report with diagram
tmac bicep --dir ./azure --report html --diagram --output azure-report.html
```

### Scan ARM templates

```bash
# ARM JSON files are auto-detected by $schema
tmac bicep --dir ./arm-templates --fail-on high
```

### Suppress false positives in Bicep

```bicep
// main.bicep
// tmac:ignore[TMAC-AZ-STG-003]
resource publicCdn 'Microsoft.Storage/storageAccounts@2021-02-01' = {
  name: 'publiccdnassets'
  // allowBlobPublicAccess: true — intentionally public CDN
  properties: {
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: true  // approved exception: CDN
  }
}
```

### Hardened Storage Account (passes all STG rules)

```bicep
resource secureStorage 'Microsoft.Storage/storageAccounts@2021-02-01' = {
  name: storageAccountName
  location: resourceGroup().location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    networkAcls: {
      defaultAction: 'Deny'
    }
  }
}
```

---

## Docker Compose

### Scan Compose files

```bash
# Scan docker-compose.yml / compose.yaml in the current directory
tmac compose --dir . --fail-on critical

# HTML report with diagram (shows depends_on edges)
tmac compose --dir . --report html --diagram

# Check only Critical and High
tmac compose --dir . --severity high --report md
```

### Suppress false positives in Compose

```yaml
# docker-compose.yml
services:
  # tmac:ignore[TMAC-DC-VOL-001]
  traefik:
    image: traefik:v3.0
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock  # approved: socket proxy
    # Document the exception here
```

### Hardened service (passes all Compose rules)

```yaml
services:
  api:
    image: myapp:1.2.3@sha256:abc123def456...  # pinned digest
    read_only: true
    user: "1000:1000"
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:8080:8080"  # localhost only — not 0.0.0.0
    mem_limit: 512m
    pids_limit: 100
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8080/health"]
      interval: 30s
      timeout: 5s
      retries: 3
    restart: "on-failure:3"
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
```

---

## Multi-format (all at once)

### Local scan

```bash
# Scan every IaC format in the repo
for dir in ./infra ./k8s ./stacks ./azure .; do
  echo "=== $dir ===" && tmac scan --dir "$dir" 2>/dev/null || \
  tmac cfn   --dir "$dir" 2>/dev/null || \
  tmac k8s   --dir "$dir" 2>/dev/null || \
  tmac bicep --dir "$dir" 2>/dev/null || \
  tmac compose --dir "$dir" 2>/dev/null
done
```

Or let the CI command auto-detect everything:

```bash
tmac ci --format all --dir . --no-delta-only --no-comment --fail-on high
```

---

## CI/CD — PR delta scan + comment

### GitHub Actions — unified PR comment (all formats)

```yaml
# .github/workflows/tmac.yml
- uses: MoisesTapia/tmac-ai@v2.5.0
  with:
    format: all         # auto-detect Terraform, K8s, CFN, Bicep, Compose
    fail-on: high
    comment: "true"     # one unified PR comment
    sarif-upload: "true" # → Security → Code Scanning tab
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

### CLI — multi-format delta scan

```bash
# Analyze all changed IaC files in a PR
tmac ci \
  --format all \
  --dir . \
  --base-ref origin/main \
  --head-ref HEAD \
  --fail-on high \
  --comment
```

### Format-specific CI

```bash
# Only Kubernetes changes
tmac ci --format k8s --dir ./k8s --base-ref main --head-ref HEAD

# Only CloudFormation
tmac ci --format cfn --dir ./stacks --base-ref main --head-ref HEAD
```

---

## Architecture diagrams

### Terraform

```bash
# Mermaid (paste into GitHub issues, Notion, Obsidian)
tmac diagram --dir ./infra

# PNG with microservice grouping
tmac diagram --dir ./infra --simplify --group --format png --output arch.png

# draw.io XML for editing
tmac diagram --dir ./infra --format drawio --output arch.drawio
```

### Kubernetes

```bash
# Shows edges: serviceAccountName, roleRef, volume references, Ingress → Service
tmac diagram --iac-format k8s --dir ./k8s --format mermaid

# Dot format for GraphViz processing
tmac diagram --iac-format k8s --dir ./k8s --format dot | dot -Tsvg -o k8s-arch.svg
```

### CloudFormation

```bash
# Shows edges: Ref, Fn::GetAtt between resources
tmac diagram --iac-format cfn --dir ./stacks --format mermaid --simplify
```

### Azure Bicep

```bash
# Shows edges: dependsOn, subnetId references
tmac diagram --iac-format bicep --dir ./azure --format drawio
```

### Docker Compose

```bash
# Shows edges: depends_on, volumes_from, network_mode: service:*
tmac diagram --iac-format compose --dir . --format mermaid
# Example output:
# graph TD
#   docker_service_web["docker_service\nweb"]
#   docker_service_db["docker_service\ndb"]
#   docker_service_web -->|depends_on| docker_service_db
```

### Diagram embedded in a scan report

```bash
# Embeds the Mermaid diagram directly in the HTML/MD report
tmac scan   --dir ./infra    --report html --diagram
tmac k8s    --dir ./k8s      --report html --diagram
tmac cfn    --dir ./stacks   --report md   --diagram
tmac bicep  --dir ./azure    --report html --diagram
tmac compose --dir .         --report html --diagram
```

---

## MCP Server — conversational threat modeling

Install the MCP server:

```bash
pip install "tmac-stride[mcp]"
```

Add to your MCP client config (`~/.claude/claude_desktop_config.json` or `.kiro/settings/mcp.json`):

```json
{
  "mcpServers": {
    "tmac": {
      "command": "python",
      "args": ["-m", "tmac.mcp"]
    }
  }
}
```

Then use natural language in Claude / Kiro / Cursor:

**Quick security overview:**
```
You: What's the security posture of ./infra?
Claude: [calls tmac_summary("./infra")]
        → 🟠 HIGH risk: 12 findings across 8 files. 2 High findings should be
           addressed before deployment. Most common threat: Information Disclosure.
           Most affected resource: aws_s3_bucket.
```

**Drill into specifics:**
```
You: Show me all Critical K8s findings
Claude: [calls tmac_get_findings("./k8s", iac_format="k8s", severity="critical")]
        → 3 findings: privileged container, docker socket mount, cluster-admin binding
```

**Explain a rule:**
```
You: Explain TMAC-DC-VOL-001
Claude: [calls tmac_explain("TMAC-DC-VOL-001")]
        → "Docker socket mount (/var/run/docker.sock) gives the container full
           control over the Docker daemon — equivalent to root on the host.
           Remove it; use a socket proxy if Docker API access is needed."
```

**Visualize the architecture:**
```
You: Show my Compose stack as a dependency diagram
Claude: [calls tmac_diagram(".", iac_format="compose")]
        → Returns Mermaid graph showing service dependencies
```

**CloudFormation change set:**
```
You: Does this stack update introduce any new threats?
Claude: [calls tmac_plan("./change-set.json")] (via CFNPlanScanner)
        → "+2 introduced, -1 resolved. Net: +1.
           Critical: InsecureBucket changes ACL to PublicRead"
```

**Browse the rule catalog:**
```
You: What AKS rules do you have?
Claude: [calls tmac_list_rules(service="aks", iac_format="bicep")]
        → 10 rules: RBAC disabled, local accounts, AAD integration,
           private cluster, network policy, Defender for Containers...
```

---

## Suppressing false positives

### Terraform

```hcl
# Global suppress (all rules, documented exception)
# tmac:ignore
resource "aws_s3_bucket" "public_cdn" {
  bucket = "public-static-assets"
  acl    = "public-read"   # intentionally public CDN — audited 2026-01-15
}

# Single rule suppress
# tmac:ignore[TMAC-AWS-S3-001]
resource "aws_s3_bucket" "cdn_assets" {
  bucket = "cdn-assets"
  acl    = "public-read"
}
```

### CloudFormation (YAML)

```yaml
# tmac:ignore[TMAC-CFN-S3-001]
PublicAssets:
  Type: AWS::S3::Bucket
  Properties:
    AccessControl: PublicRead
```

### Kubernetes (annotation)

```yaml
metadata:
  annotations:
    tmac/ignore: "TMAC-K8S-POD-001"       # one rule
    # tmac/ignore: "*"                     # all rules
```

### Azure Bicep

```bicep
// tmac:ignore[TMAC-AZ-STG-003]
resource publicCdn 'Microsoft.Storage/storageAccounts@2021-02-01' = { ... }
```

### Docker Compose

```yaml
services:
  # tmac:ignore[TMAC-DC-VOL-001]
  traefik:
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
```

---

## Custom rules

Write YAML rules and pass them with `--rules-dir`. Works for all 5 formats.

```yaml
# my-rules/terraform.yaml
version: "1.0"
rules:
  - id: CUSTOM-AWS-S3-ENV-TAG
    name: "S3 bucket missing Environment tag"
    resource_type: "aws_s3_bucket"
    check:
      attribute: "tags.Environment"
      condition: "not_exists"
      values: []
    severity: "Medium"
    stride: "Repudiation"
    description: "All buckets must carry an Environment tag."
    mitigation: 'Add tags { Environment = "prod" }'

# my-rules/k8s.yaml
  - id: CUSTOM-K8S-NS-TEAM
    name: "Namespace missing team label"
    resource_type: "k8s_namespace"
    check:
      attribute: "_labels.team"
      condition: "not_exists"
      values: []
    severity: "Low"
    stride: "Repudiation"
    description: "All namespaces must have a team owner label."
    mitigation: "Add label team: <team-name> to the namespace metadata."
```

```bash
tmac scan   --dir ./infra --rules-dir ./my-rules
tmac k8s    --dir ./k8s   --rules-dir ./my-rules
tmac cfn    --dir ./stacks --rules-dir ./my-rules
```

---

## Docker

```bash
# Terraform scan
docker run --rm \
  -v $(pwd)/infra:/scan:ro \
  -v $(pwd)/reports:/out \
  moisetapia/tmac-stride:latest scan \
    --dir /scan --report html --output /out/report.html

# Kubernetes scan
docker run --rm \
  -v $(pwd)/k8s:/scan:ro \
  moisetapia/tmac-stride:latest k8s --dir /scan --fail-on high

# Docker Compose scan
docker run --rm \
  -v $(pwd):/scan:ro \
  moisetapia/tmac-stride:latest compose --dir /scan --fail-on critical

# CloudFormation change set
docker run --rm \
  -v $(pwd)/stacks:/stacks:ro \
  moisetapia/tmac-stride:latest cfn-plan \
    --template /stacks/template.yaml \
    --change-set /stacks/change-set.json
```

---

## Pre-commit hooks

Add security gates for all IaC formats — each hook runs only when matching files are staged.

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/MoisesTapia/tmac-ai
    rev: v2.5.0
    hooks:
      - id: tmac           # Terraform: *.tf, *.tofu
        args: [--fail-on, high]
      - id: tmac-cfn       # CloudFormation: *.yaml, *.json
        args: [--fail-on, high]
      - id: tmac-k8s       # Kubernetes: *.yaml
        args: [--fail-on, critical]
      - id: tmac-bicep     # Azure Bicep: *.bicep
        args: [--fail-on, high]
      - id: tmac-compose   # Docker Compose: docker-compose.yml
        args: [--fail-on, critical]
```

```bash
pip install pre-commit
pre-commit install
```

---

## SARIF → GitHub Code Scanning

Generate SARIF for every format and upload to the Security → Code Scanning tab:

```bash
# Generate SARIF per format
tmac scan    --dir ./infra   --report json --output terraform.sarif
tmac k8s     --dir ./k8s     --report json --output k8s.sarif
tmac cfn     --dir ./stacks  --report json --output cfn.sarif
tmac bicep   --dir ./azure   --report json --output bicep.sarif
tmac compose --dir .          --report json --output compose.sarif
```

In GitHub Actions (requires `security-events: write`):

```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: terraform.sarif
    category: tmac-terraform

- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: k8s.sarif
    category: tmac-kubernetes
```

Or use the official action which does this automatically:

```yaml
- uses: MoisesTapia/tmac-ai@v2.5.0
  with:
    format: all
    report-format: json   # enables SARIF upload
    sarif-upload: "true"
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

---

## Included example architectures

The [`examples/`](../examples/) directory contains ready-to-use Terraform architectures:

| Example | Description |
| :--- | :--- |
| `examples/ecommerce/` | Serverless: API Gateway → Lambda → DynamoDB, EventBridge, SQS |
| `examples/enterprise/` | Multi-AZ enterprise: VPC, ALB+WAF, Aurora, Cognito, Route53 |
| `examples/demo/` | Simple demo with pre-generated report and diagram |

```bash
# Scan and generate a diagram for the enterprise example
tmac scan --dir examples/enterprise --report html --diagram --output enterprise-report.html

# View all findings by severity
tmac scan --dir examples/enterprise --severity critical --no-color
```

---

## AWS Runtime Scan

> **Install first:** `pip install 'tmac-stride[aws]'`

Scan live AWS infrastructure for STRIDE threats — no IaC files needed. Applies the same 1,435+ STRIDE rules used for Terraform/CloudFormation scanning against your real AWS resources.

### Basic runtime scan

```bash
# Scan your default profile, us-east-1
tmac aws-scan

# Scan a specific profile and region
tmac aws-scan --profile prod --region us-east-1

# Only scan EC2 and RDS, fail on Critical
tmac aws-scan --profile prod --services ec2,rds --fail-on critical

# Cross-account via IAM role assumption
tmac aws-scan \
  --role-arn arn:aws:iam::123456789012:role/TmacScanner \
  --region eu-west-1 \
  --report html \
  --output prod-runtime-report.html
```

### Runtime scan in CI/CD (post-deploy verification)

```yaml
# .github/workflows/post-deploy.yml
name: Post-deploy STRIDE verification
on:
  workflow_dispatch:
  schedule:
    - cron: '0 6 * * *'   # Daily at 06:00 UTC

jobs:
  runtime-scan:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: actions/checkout@v4

      - name: Configure AWS credentials (OIDC)
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/TmacScanner
          aws-region: us-east-1

      - name: Install TMAC with AWS support
        run: pip install 'tmac-stride[aws]'

      - name: Scan live AWS infrastructure
        run: |
          tmac aws-scan \
            --region us-east-1 \
            --services ec2,s3,rds,iam \
            --report json \
            --output runtime.sarif \
            --fail-on high

      - name: Upload SARIF to Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: runtime.sarif
          category: tmac-aws-runtime
```

### Drift detection

Detect resources changed manually in AWS that differ from your Terraform code:

```bash
# Compare ./infra directory against live AWS
tmac aws-drift --dir ./infra --profile prod

# HTML report with full details
tmac aws-drift --dir ./infra --profile prod --report html --output drift.html

# Only show High+ security findings on drifted/ghost resources
tmac aws-drift --dir ./infra --profile prod --severity high
```

**Sample drift output (Markdown):**

```
🔀 DRIFT  aws_security_group.web (sg-0abc12345)
  ingress.cidr_blocks:
    IaC says:  ["10.0.0.0/8"]
    AWS says:  ["10.0.0.0/8", "0.0.0.0/0"]  ← port 22 opened manually!
  Security findings:
    🔴 TMAC-AWS-SG-SSH-001 — Security group allows unrestricted SSH

👻 GHOST  aws_s3_bucket (arn:aws:s3:::data-backup-2024)
  Not in Terraform. Last modified: 2024-11-15. Public read: YES
  Security findings:
    🔴 TMAC-AWS-S3-001 — Public read access on S3 bucket
    🟠 TMAC-AWS-S3-002 — Bucket encryption not enabled
```

### Multi-account Organization scan

```bash
# Scan entire organization (all accounts)
tmac aws-org --profile management --role TmacScanner

# Limit to 2 regions, specific services
tmac aws-org \
  --profile management \
  --role TmacScanner \
  --regions us-east-1,eu-west-1 \
  --services ec2,s3,rds,iam \
  --output org-report.html

# Test with first 5 accounts
tmac aws-org --profile management --max-accounts 5 --services s3,iam
```

### Runtime scan via MCP (Claude / Kiro)

The MCP server exposes `tmac_runtime_scan` and `tmac_drift_check` tools:

```
User:  "Scan my prod AWS account for security issues"
Agent: tmac_runtime_scan(profile="prod", region="us-east-1")
       → 3 Critical: open SSH SG, public S3 bucket, unencrypted RDS
       "Found 3 Critical threats in your production account..."

User:  "Has anyone changed security groups manually since last Terraform apply?"
Agent: tmac_drift_check(profile="prod", region="us-east-1", iac_dir="./infra")
       → DRIFT on sg-0abc123: port 22 opened to 0.0.0.0/0
       "Yes — sg-0abc123 has an SSH rule that's not in your Terraform code..."
```

### Minimum IAM policy (read-only)

Create a dedicated `TmacScanner` role in each account with only read permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "TmacRuntimeScan",
    "Effect": "Allow",
    "Action": [
      "ec2:Describe*",
      "s3:GetBucket*", "s3:ListAllMyBuckets", "s3:GetPublicAccessBlock",
      "rds:Describe*",
      "iam:Get*", "iam:List*",
      "lambda:Get*", "lambda:List*",
      "kms:Describe*", "kms:List*", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus",
      "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus"
    ],
    "Resource": "*"
  }]
}
```

TMAC never writes to or modifies any AWS resource.
