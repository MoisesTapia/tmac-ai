# Command Reference — TMAC v2.5.0

TMAC exposes fifteen subcommands through the `tmac` CLI:

```bash
tmac [--version] [--help] <command> [options]
```

| Command | IaC format | Purpose |
| :--- | :--- | :--- |
| [`tmac scan`](#tmac-scan) | Terraform / OpenTofu | Static analysis of `.tf` and `.tofu` files. |
| [`tmac cfn`](#tmac-cfn) | CloudFormation | Static analysis of AWS CloudFormation YAML/JSON templates. |
| [`tmac k8s`](#tmac-k8s) | Kubernetes | Static analysis of Kubernetes YAML manifests. |
| [`tmac bicep`](#tmac-bicep) | Azure Bicep/ARM | Static analysis of `.bicep` and ARM `.json` files. |
| [`tmac compose`](#tmac-compose) | Docker Compose | Static analysis of `docker-compose.yml` and `compose.yaml` files. |
| [`tmac helm`](#tmac-helm) | Helm Charts | Render and scan Helm chart templates (uses K8s rules). |
| [`tmac plan`](#tmac-plan) | Terraform | Risk delta analysis over a `tfplan.json` or `tofu show -json` output. |
| [`tmac cfn-plan`](#tmac-cfn-plan) | CloudFormation | Risk delta analysis over a CFN change set JSON. |
| [`tmac ci`](#tmac-ci) | **All formats** | Native CI/CD agent: delta scan of changed IaC files and unified PR/MR comment. |
| [`tmac diagram`](#tmac-diagram) | All formats | Architecture diagram from the dependency graph. |
| [`tmac aws-scan`](#tmac-aws-scan) | **Live AWS** | Scan real AWS infrastructure via boto3 (no IaC files needed). |
| [`tmac aws-drift`](#tmac-aws-drift) | **Live AWS** | Detect drift between IaC declarations and live AWS state. |
| [`tmac aws-org`](#tmac-aws-org) | **Live AWS** | Scan all accounts in an AWS Organization. |
| [`tmac version-check`](#tmac-version-check) | — | Check PyPI for a newer version of tmac-stride (cached 24h). |
| [`tmac update-rules`](#tmac-update-rules) | — | Download latest threat rules from GitHub Pages without upgrading the package. |

All scan commands (`scan`, `cfn`, `k8s`, `bicep`, `compose`, `helm`) accept `--remote-rules`
to fetch newer rules from GitHub Pages when available.

See [DOCS/EXAMPLES.md](EXAMPLES.md) for step-by-step usage examples.

---

## Common options

All scan commands (`scan`, `cfn`, `k8s`, `bicep`, `compose`) share the same set of options:

| Option | Short | Description | Default |
| :--- | :--- | :--- | :--- |
| `--dir` | `-d` | Directory to scan. | `.` |
| `--report` | `-r` | Report format: `html`, `json`, `md`. | `html` |
| `--output` | `-o` | Report file path. | `tmac-<format>-report.[fmt]` |
| `--rules-dir` | | Directory of additional YAML rules. | (built-in only) |
| `--config` | | Path to `.tmac.yaml` configuration file. | `.tmac.yaml` |
| `--fail-on` | | Minimum severity for a non-zero exit: `critical`, `high`, `medium`, `low`, `info`. | `critical` |
| `--severity` | | Minimum severity to include in the report. | `all` |
| `--exclude` | `-e` | Glob pattern to exclude (repeatable). | — |
| `--no-color` | | Disable ANSI colors. | `False` |
| `--verbose` | `-v` | Enable debug logging. | `False` |
| `--quiet` | `-q` | Suppress terminal output. | `False` |

### Exit codes (all scan commands)

| Code | Condition |
| :--- | :--- |
| `0` | No findings above the `--fail-on` threshold. |
| `1` | **Critical** findings detected. |
| `2` | **High** findings detected (no Critical). |
| `3` | Execution error (bad config, unreadable files, invalid rules). |

---

## tmac scan

Scans a directory of `.tf` / `.tofu` files against the STRIDE rule catalog (**1,072 rules**, **269 AWS resource types**).

```bash
tmac scan --dir ./infra --fail-on high --report html
```

The `--diagram` flag embeds a simplified Mermaid dependency graph in HTML/Markdown reports:

```bash
tmac scan --dir ./infra --diagram --report html
```

---

## tmac cfn

Scans AWS CloudFormation templates (YAML, JSON, `.template`) against **107+ STRIDE rules** covering S3, IAM, EC2, RDS, Lambda, ECS, EKS, SQS, SNS, Cognito, OpenSearch, ECR, CodeBuild, and more.

```bash
tmac cfn --dir ./stacks --fail-on high --report html
```

The parser detects CloudFormation templates by content (`AWSTemplateFormatVersion` or `Type: AWS::*`), so only CFN files are scanned even in directories containing other YAML files.

---

## tmac k8s

Scans Kubernetes YAML manifests against **85 STRIDE rules** covering Pod Security (OWASP K8s Top 10 K01), RBAC (K03), Admission control (K04), Namespace security, Service exposure (K07), and Cloud lateral movement (K08).

```bash
tmac k8s --dir ./manifests --fail-on high
```

The parser requires both `apiVersion:` and `kind:` to identify K8s files, rejecting CloudFormation, CI configs, and plain YAML.

---

## tmac bicep

Scans Azure Bicep (`.bicep`) and ARM templates (`.json`) against **88 STRIDE rules** covering Storage, NSG, AKS, Key Vault, SQL, App Service, ACR, Redis, App Gateway, API Management, Service Bus, Event Hub, Cognitive Services, PostgreSQL, MySQL, and more.

```bash
tmac bicep --dir ./azure --fail-on high
```

---

## tmac compose

Scans Docker Compose files (`docker-compose.yml`, `compose.yaml`) against **37 STRIDE rules** grounded in the OWASP Docker Security Cheat Sheet and CIS Docker Benchmark v1.7.

```bash
tmac compose --dir . --fail-on critical
```

Checks include privileged containers, host namespace sharing, Docker socket mounts, hardcoded secrets, port exposure, image pinning, resource limits, and security profiles.

---

## tmac plan

Analyzes the risk delta introduced by a Terraform or OpenTofu plan. Only resources the plan will **create**, **modify**, or **destroy** are evaluated — `tmac plan` answers *"what new threat does this PR introduce?"*

```bash
# Terraform
terraform plan -out=plan.bin
terraform show -json plan.bin > plan.json
tmac plan --plan-file plan.json --fail-on critical

# OpenTofu
tofu plan -out=plan.bin
tofu show -json plan.bin > plan.json
tmac plan --plan-file plan.json
```

### Options

| Option | Short | Description | Default |
| :--- | :--- | :--- | :--- |
| `--plan-file` | `-p` | Path to `tfplan.json` / `tofu show -json` output. | *(required)* |
| `--report` | `-r` | Report format: `html`, `json`, `md`. | `html` |
| `--output` | `-o` | Report file path. | `tmac-delta-report.[fmt]` |
| `--rules-dir` | | Additional YAML rules directory. | (built-in) |
| `--fail-on` | | Severity threshold for non-zero exit. | `critical` |
| `--quiet` | `-q` | Suppress terminal output. | `False` |
| `--no-color` | | Disable ANSI colors. | `False` |
| `--verbose` | `-v` | Enable debug logging. | `False` |

---

## tmac ci

The native CI/CD agent. It detects which IaC files changed in the PR diff, routes each file to the right parser, runs a delta scan, posts a **unified threat comment** on the PR/MR, and uploads the report as an artifact.

```bash
tmac ci \
  --format all \
  --dir . \
  --base-ref main \
  --head-ref HEAD \
  --fail-on high \
  --comment
```

### How `--format all` works

A PR that changes `main.tf`, `deployment.yaml`, and `docker-compose.yml` triggers one `tmac ci --format all` run that:

1. Calls `git diff` to find all changed files
2. Routes `.tf`/`.tofu` → `TerraformParser`, `.yaml` K8s/CFN → `KubernetesParser`/`CloudFormationParser`, `.bicep` → `BicepParser`, `docker-compose.yml` → `DockerComposeParser`
3. Merges all findings into one `ScanResult`
4. Posts **one PR comment** grouping findings by severity:

```
## 🛡️ TMAC Threat Model Analysis
Status: 🔴 BLOCKED

🔴 Critical — 1 finding       ← docker-compose.yml: privileged container
🟠 High — 2 findings           ← main.tf: S3 public + deployment.yaml: no seccomp
```

### Options

| Option | Short | Description | Default |
| :--- | :--- | :--- | :--- |
| `--dir` | `-d` | Root directory to scan. | `.` |
| `--format` | | IaC format: `terraform`, `cfn`, `k8s`, `bicep`, `compose`, `all`. | `terraform` |
| `--plan-file` | `-p` | Use `DeltaScanner` with a plan file (Terraform only). | (none) |
| `--base-ref` | | Base git ref for the diff. | *(required in delta mode)* |
| `--head-ref` | | Head git ref for the diff. | *(required in delta mode)* |
| `--delta-only/--no-delta-only` | | Restrict scan to changed files only. | `true` |
| `--comment/--no-comment` | | Publish PR/MR comment. | `true` |
| `--fail-on` | | Severity threshold. | `high` |
| `--report` | `-r` | Report format: `html`, `json`, `md`. | `md` |
| `--output` | `-o` | Report file path. | `tmac-report.[fmt]` |
| `--platform` | | `github` or `gitlab` (auto-detected). | (auto) |
| `--exclude` | `-e` | Glob patterns to exclude (repeatable). | — |
| `--quiet` | `-q` | Suppress terminal output. | `False` |
| `--no-color` | | Disable ANSI colors. | `False` |
| `--verbose` | `-v` | Enable debug logging. | `False` |

---

## tmac diagram

Generates an architecture diagram from the IaC dependency graph. Supports all 5 IaC formats.

```bash
# Terraform (default)
tmac diagram --dir ./infra --format mermaid

# Kubernetes
tmac diagram --iac-format k8s --dir ./manifests --format dot

# CloudFormation
tmac diagram --iac-format cfn --dir ./stacks --format drawio

# Azure Bicep/ARM
tmac diagram --iac-format bicep --dir ./azure --format png --simplify

# Docker Compose
tmac diagram --iac-format compose --dir . --format mermaid --group
```

### How dependencies are detected per format

| Format | Edge detection |
| :--- | :--- |
| Terraform | HCL interpolation regex: `${resource_type.name.*}` |
| CloudFormation | `{"Ref": "LogicalId"}` and `{"Fn::GetAtt": ["LogicalId", "Attr"]}` |
| Kubernetes | Semantic fields: `serviceAccountName`, `volumes.configMap/secret`, `roleRef`, `backend.service.name` |
| Azure Bicep | `dependsOn` arrays + ARM resource attribute scanning |
| Docker Compose | `depends_on`, `volumes_from`, `network_mode: service:*` |

### Options

| Option | Short | Description | Default |
| :--- | :--- | :--- | :--- |
| `--dir` | `-d` | IaC directory to analyze. | `.` |
| `--iac-format` | | Format: `terraform`, `cfn`, `k8s`, `bicep`, `compose`. | `terraform` |
| `--format` | `-f` | Output: `mermaid`, `dot`, `drawio`, `png`, `svg`, `pdf`. | `mermaid` |
| `--output` | `-o` | Output file path. | `tmac-diagram.[ext]` |
| `--simplify` | `-s` | Hide IAM/plumbing resource types. | `False` |
| `--group` | `-g` | Group resources into subgraphs by name token. | `False` |
| `--exclude-type` | | Resource type to hide (repeatable). | — |
| `--exclude` | `-e` | Glob file patterns to exclude (repeatable). | — |
| `--metadata` | | Also generate a resource configuration document. | `False` |
| `--metadata-format` | | Metadata format: `md`, `json`. | `md` |
| `--quiet` | `-q` | Suppress terminal output. | `False` |
| `--verbose` | `-v` | Enable debug logging. | `False` |

PNG/SVG/PDF output requires [Graphviz](https://graphviz.org/) (`brew install graphviz` / `apt install graphviz`).

---

## tmac aws-scan

> **Requires:** `pip install 'tmac-stride[aws]'` (boto3 optional dependency)

Connects to live AWS infrastructure via the AWS API and applies the full 1,435+ STRIDE rule catalog against real resources — no IaC files needed. Detects resources created via the console, other tools, or by other teams that IaC scanning would never see.

```bash
tmac aws-scan --profile prod --region us-east-1
tmac aws-scan --profile dev --services ec2,rds --fail-on critical --report html
tmac aws-scan --role-arn arn:aws:iam::123456789012:role/TmacScanner --region eu-west-1
```

### Options

| Option | Short | Description | Default |
| :--- | :--- | :--- | :--- |
| `--profile` | `-p` | AWS profile from `~/.aws/credentials`. | (env / instance profile) |
| `--region` | `-r` | AWS region to scan. | `us-east-1` |
| `--role-arn` | | IAM role ARN to assume (cross-account). | — |
| `--external-id` | | External ID for role assumption. | — |
| `--services` | `-s` | Comma-separated services: `ec2,s3,rds,iam,lambda,kms,cloudtrail`. | all 7 |
| `--report` | | Output format: `html`, `md`, `json` (SARIF). | `html` |
| `--output` | `-o` | Output file path. | `tmac-aws-report.[fmt]` |
| `--fail-on` | | Severity threshold for exit 1. | `high` |
| `--severity` | | Minimum severity to include. | `all` |
| `--quiet` | `-q` | Suppress terminal output. | `False` |
| `--verbose` | `-v` | Enable debug logging. | `False` |

### Services scanned

| Service | Resources fetched |
| :--- | :--- |
| `ec2` | EC2 instances, Security groups, Subnets |
| `s3` | Buckets (ACL, encryption, logging, public access block) |
| `rds` | RDS DB instances |
| `iam` | IAM roles (inline + managed policies), IAM users |
| `lambda` | Lambda functions (VPC config, URL auth, tracing) |
| `kms` | Customer-managed KMS keys (rotation status, policy) |
| `cloudtrail` | CloudTrail trails (logging, validation, encryption) |

### IAM permissions required (read-only)

```json
{
  "Effect": "Allow",
  "Action": [
    "ec2:Describe*",
    "s3:GetBucket*", "s3:ListAllMyBuckets", "s3:GetPublicAccessBlock",
    "rds:Describe*",
    "iam:Get*", "iam:List*",
    "lambda:Get*", "lambda:List*",
    "kms:Describe*", "kms:List*", "kms:GetKey*",
    "cloudtrail:Describe*", "cloudtrail:Get*"
  ],
  "Resource": "*"
}
```

---

## tmac aws-drift

> **Requires:** `pip install 'tmac-stride[aws]'`

Compares IaC-declared Terraform resources against the live AWS state and reports security-relevant discrepancies. Identifies three drift types:

| Type | Meaning |
| :--- | :--- |
| 🔀 **DRIFT** | Attribute changed in AWS but not in Terraform code (e.g. port 22 opened manually). |
| 👻 **GHOST** | Resource exists in AWS but is not declared in any `.tf` file. |
| 🗑️ **ORPHAN** | Resource declared in IaC but was not found in AWS. |

```bash
tmac aws-drift --dir ./infra --profile prod
tmac aws-drift --dir ./infra --profile prod --report html --output drift.html
tmac aws-drift --dir ./infra --role-arn arn:aws:iam::123:role/TmacScanner --severity high
```

### Options

| Option | Short | Description | Default |
| :--- | :--- | :--- | :--- |
| `--dir` | `-d` | Terraform workspace directory. | `.` |
| `--profile` | `-p` | AWS profile. | (env / instance profile) |
| `--region` | `-r` | AWS region. | `us-east-1` |
| `--role-arn` | | IAM role ARN to assume. | — |
| `--services` | `-s` | Services to compare. | all 7 |
| `--report` | | Report format: `html`, `md`, `json`. | `md` |
| `--output` | `-o` | Output file path. | `tmac-drift-report.[fmt]` |
| `--severity` | | Min severity for security findings on drifted/ghost resources. | `high` |
| `--quiet` | `-q` | Suppress terminal output. | `False` |

### How drift matching works

Resources are matched by **normalized name**: the Terraform `aws_security_group.web` is matched to the AWS security group named `web` (via the `Name` tag). Ghost resources are those with no matching IaC declaration.

---

## tmac aws-org

> **Requires:** `pip install 'tmac-stride[aws]'`

Scans all active accounts in an AWS Organization. Discovers accounts via `organizations:ListAccounts`, assumes the specified role in each account, runs `aws-scan` per account and region, and produces a consolidated report.

```bash
tmac aws-org --profile management --role TmacScanner
tmac aws-org --profile management --regions us-east-1,eu-west-1 --max-accounts 10
tmac aws-org --profile management --services s3,iam --output org-report.html
```

### Options

| Option | Description | Default |
| :--- | :--- | :--- |
| `--profile` | Management account AWS profile. | (env) |
| `--role` | Role name to assume in each member account. | `OrganizationAccountAccessRole` |
| `--regions` | Comma-separated regions to scan. | `us-east-1` |
| `--services` | Comma-separated services. | `ec2,s3,rds,iam` |
| `--output` | Output HTML report path. | `tmac-org-report.html` |
| `--fail-on` | Severity threshold for exit 1. | `critical` |
| `--max-accounts` | Limit accounts scanned (0 = all). | `0` (all) |
| `--quiet` | Suppress terminal output. | `False` |

### Required permissions on the management account

```
organizations:ListAccounts
sts:AssumeRole  (to assume TmacScanner in each member account)
```

---

## tmac version-check

Check whether a newer version of `tmac-stride` is available on PyPI.
Results are cached for 24 hours in `~/.tmac/update_check.json`.
TMAC also runs this check automatically on every invocation (disable with `TMAC_NO_UPDATE_CHECK=1`).

```bash
# Check for a new version
tmac version-check

# Bypass cache — always query PyPI now
tmac version-check --force
```

### Exit codes
| Code | Meaning |
| :--- | :--- |
| `0` | Already on the latest version. |
| `1` | A newer version is available. |

### Options
| Option | Description | Default |
| :--- | :--- | :--- |
| `--force` | Bypass the 24-hour cache and always query PyPI. | `False` |

---

## tmac update-rules

Download the latest TMAC threat rules from GitHub Pages without upgrading the Python package.
Rules are cached in `~/.tmac/rules_cache/` for 24 hours and used automatically when
`--remote-rules` is passed to any scan command.

```bash
# Download if a newer rules version is available
tmac update-rules

# Force re-download even if cache is fresh
tmac update-rules --force

# Show cache status (versions, file sizes)
tmac update-rules --status

# Clear the local rules cache
tmac update-rules --clear
```

After downloading, use the remote rules in a scan:

```bash
tmac scan --dir ./infra --remote-rules
tmac cfn  --dir ./stacks --remote-rules
```

### Options
| Option | Description | Default |
| :--- | :--- | :--- |
| `--force` | Force re-download even if cache is fresh. | `False` |
| `--clear` | Delete the local rules cache without downloading. | `False` |
| `--status` | Show cache status without downloading. | `False` |

### Environment variables
| Variable | Description |
| :--- | :--- |
| `TMAC_NO_REMOTE_RULES=1` | Disable remote rules entirely (offline / air-gapped). |
| `TMAC_REMOTE_RULES_URL` | Override the remote rules base URL (enterprise / testing). |
