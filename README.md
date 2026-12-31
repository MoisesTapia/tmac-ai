<div align="center">

<img src="images/tmac-second-logo.png" alt="TMAC — Threat Modeling as Code · AI Powered" width="320">

# TMAC — Threat Modeling as Code

**Static STRIDE security analysis for every major IaC format, powered by a pluggable rule engine.**

![Version](https://img.shields.io/badge/version-2.6.0%20%22El%20Tajín%22-blue)
![Python](https://img.shields.io/badge/python-3.10%2B-green)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)
![Rules](https://img.shields.io/badge/rules-1486%2B-orange)
![Formats](https://img.shields.io/badge/formats-5%20IaC-yellow)

</div>

TMAC automates threat modeling across your entire infrastructure stack. It scans Terraform, CloudFormation, Kubernetes, Azure Bicep, and Docker Compose files, analyzes the risk delta of a Terraform plan, renders architecture diagrams, and runs as a native CI/CD agent that comments on every PR — all offline, with no data sent to external APIs.

It also ships as a **VSCode extension** that surfaces findings inline as squiggly underlines, hover tooltips, and a sidebar threat panel without leaving your editor.

## Table of Contents

- [Key Features](#key-features)
- [Supported IaC Formats](#supported-iac-formats)
- [Installation](#installation)
- [VSCode Extension](#vscode-extension)
- [Quick Start](#quick-start)
- [CI/CD Integration](#cicd-integration)
- [Documentation](#documentation)
- [Examples](#examples)
- [Rule Catalog](#rule-catalog)
- [Contributing](#contributing)
- [License](#license)

## Key Features

- **Multi-format scan** — single engine covers Terraform, CloudFormation, Kubernetes, Azure Bicep, and Docker Compose via a pluggable parser architecture.
- **1,486+ STRIDE rules** — Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege across 5 IaC formats and 3 cloud providers (AWS, Azure, Docker).
- **Risk delta analysis (`tmac plan`)** — detects threats only in the resources a Terraform plan will create, modify, or destroy. Answers: *"what new risk does this PR introduce?"*
- **Universal CI/CD agent (`tmac ci --format all`)** — detects which IaC files changed in a PR, routes each to the right parser, posts a **single unified threat comment** on the PR/MR, and uploads the report as an artifact. Works for mixed repos (Terraform + K8s + Compose in the same PR).
- **Architecture diagrams (`tmac diagram`)** — builds the dependency graph between resources and exports it to Mermaid, Graphviz (DOT), draw.io (XML), or image (PNG/SVG/PDF).
- **VSCode extension** — inline diagnostics, hover tooltips, sidebar threat panel, and status bar badge — no context switching required.
- **YAML rule engine** — declarative, strongly-typed threat rules validated with Pydantic. Add custom rules without touching Python.
- **Multiple report formats** — HTML, Markdown, and JSON/SARIF 2.1.0 (compatible with GitHub Code Scanning).
- **Structured exit codes** — breaks the pipeline on critical threats.
- **Offline by design** — no telemetry, no external API calls.

## Supported IaC Formats

| Command | Format | File types | Rules |
| :--- | :--- | :--- | :--- |
| `tmac scan` | Terraform + OpenTofu | `*.tf`, `*.tofu` | 1,072 |
| `tmac cfn` | AWS CloudFormation | `*.yaml`, `*.json`, `*.template` | 145 |
| `tmac k8s` | Kubernetes | `*.yaml`, `*.yml` | 85 |
| `tmac bicep` | Azure Bicep / ARM | `*.bicep`, `*.json` | 88 |
| `tmac compose` | Docker Compose | `docker-compose.yml`, `compose.yml` | 60 |
| `tmac helm` | **Helm Charts** | `Chart.yaml` (renders templates) | 85 (K8s rules) |
| `tmac aws-scan` | **Live AWS** | boto3 (no IaC files needed) | 1,486+ |
| `tmac aws-drift` | **IaC ↔ AWS** | Detects drift, ghosts, orphans | — |
| `tmac ci --format all` | **All formats** | Auto-detected from PR diff | **1,486+** |


## Installation

```bash
# From PyPI (recommended)
pip install tmac-stride==2.6.0

# From source
git clone https://github.com/MoisesTapia/tmac-ai.git && cd tmac-ai
pip install -e .

# Docker
docker run --rm -v $(pwd)/infra:/scan moisetapia/tmac-stride:latest scan --dir /scan
```

> Full installation options (Poetry, Docker, pre-commit) in [DOCS/INSTALLATION.md](DOCS/INSTALLATION.md).

## VSCode Extension

The TMAC VSCode Plugin brings threat analysis directly into your editor. It shells out to your locally installed `tmac` CLI and surfaces SARIF findings without leaving VSCode.

### Install

**Option 1 — From VSIX (local build):**

```bash
# 1. Clone the repo and install the CLI first
pip install tmac-stride==2.6.0

# 2. Package the extension
cd tmac-ai
npm install
npm run build
npx vsce package

# 3. Install in VSCode
code --install-extension tmac-vscode-plugin-0.3.4.vsix
```

**Option 2 — Visual Studio Marketplace:**

Search for **"TMAC — Threat Modeling as Code"** in the Extensions panel (`Cmd+Shift+X`)
or install directly:
```
ext install moisetapia.tmac-vscode-plugin
```

### Extension Commands

| Command | ID | Description |
| :--- | :--- | :--- |
| TMAC: Scan Workspace | `tmac.scanWorkspace` | Run `tmac scan` against the open workspace folder. |
| TMAC: Clear Diagnostics | `tmac.clearDiagnostics` | Remove all TMAC findings from the Problems panel. |
| TMAC: Show Output Channel | `tmac.showOutput` | Open the raw TMAC CLI output log. |
| TMAC: Open Settings | `tmac.openSettings` | Jump directly to the TMAC settings in VSCode preferences. |

Access all commands via `Cmd+Shift+P` → type `TMAC`.

### Extension Settings

| Setting | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `tmac.executablePath` | string | `""` | Absolute path to the `tmac` binary. Leave empty to use system PATH. |
| `tmac.scanOnSave` | boolean | `true` | Auto-scan on `.tf` file save. |
| `tmac.scanDelay` | number | `1000` | Debounce delay (ms) between save and scan. |
| `tmac.excludePatterns` | string[] | `[]` | Glob patterns to exclude from scanning. |
| `tmac.failOn` | string | `"critical"` | Minimum severity passed to `--fail-on`. |
| `tmac.enableQuickFixes` | boolean | `false` | Enable inline quick-fix suggestions. |

### What you get

- **Inline diagnostics** — squiggly underlines on every threatened resource.
- **Hover tooltips** — severity badge, STRIDE category, rule ID, message, and mitigation on hover.
- **Sidebar panel** — "TMAC Threats" tree view grouped by file with finding counts.
- **Status bar badge** — live threat count at the bottom of the screen, always visible.
- **Output channel** — full CLI output for debugging scan failures.

> See [DOCS/VSCODE.md](DOCS/VSCODE.md) for full extension documentation.

## Quick Start

## Quick Start

```bash
# Terraform
tmac scan --dir ./infra

# CloudFormation templates
tmac cfn --dir ./stacks --fail-on high

# Kubernetes manifests
tmac k8s --dir ./k8s --fail-on high

# Azure Bicep / ARM
tmac bicep --dir ./azure --fail-on high

# Docker Compose
tmac compose --dir . --fail-on critical

# Analyze the risk delta of a Terraform plan
terraform plan -out=plan.bin && terraform show -json plan.bin > plan.json
tmac plan --plan-file plan.json --fail-on critical

# Architecture diagram (Terraform)
tmac diagram --dir ./infra --simplify --group --format png --output arch.png
```

> See [DOCS/EXAMPLES.md](DOCS/EXAMPLES.md) for basic, intermediate, and advanced usage.

## CI/CD Integration

### tmac ci — Universal CI/CD Agent

`tmac ci` is the core CI/CD command. It detects which IaC files changed in the current PR, routes each file to the right parser, runs a delta scan, posts a **unified threat comment** on the PR/MR, and uploads the full report as an artifact.

```bash
# Scan ALL IaC formats in one command (recommended for mixed repos)
tmac ci \
  --format all \
  --dir . \
  --base-ref main \
  --head-ref HEAD \
  --fail-on high \
  --comment

# Scan a specific format only
tmac ci --format k8s   --dir ./k8s      --base-ref main --head-ref HEAD
tmac ci --format cfn   --dir ./stacks   --base-ref main --head-ref HEAD
tmac ci --format bicep --dir ./azure    --base-ref main --head-ref HEAD
```

**How `--format all` works:**

A PR that changes `.tf` files, Kubernetes manifests, and a `docker-compose.yml` triggers one `tmac ci --format all` run that:

1. Detects changed files per format via `git diff`
2. Routes each group to its parser (Terraform, K8s, Compose, …)
3. Merges all findings into a single STRIDE report
4. Posts **one PR comment** with findings from all formats grouped by severity

```
## 🛡️ TMAC Threat Model Analysis
Status: 🔴 BLOCKED — 3 critical findings

### Findings
🔴 Critical — 1 finding       ← from docker-compose.yml (privileged container)
🟠 High — 2 findings           ← from main.tf (S3 public) + deployment.yaml (no seccomp)
```

### GitHub Actions

Add to `.github/workflows/tmac.yml`:

```yaml
name: TMAC Threat Model
on:
  pull_request:
    branches: [main]

permissions:
  pull-requests: write
  contents: read

jobs:
  tmac:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: MoisesTapia/tmac-ai@v2.6.0
        with:
          format: all          # scan every IaC format in the diff
          fail-on: high
          comment: true
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

The action auto-installs `tmac-stride` from PyPI on every run.

> Full CI/CD documentation in [DOCS/CICD.md](DOCS/CICD.md).

## Documentation

Full documentation lives in the [`DOCS/`](DOCS/README.md) directory.

| Document | Description |
| :--- | :--- |
| [Installation](DOCS/INSTALLATION.md) | Requirements, pip, Poetry, Docker, and pre-commit. |
| [VSCode Extension](DOCS/VSCODE.md) | Installing, configuring, and using the TMAC VSCode plugin. |
| [Command reference](DOCS/COMMANDS.md) | Complete guide to `scan`, `cfn`, `k8s`, `bicep`, `compose`, `plan`, `ci`, `diagram`. |
| [Examples](DOCS/EXAMPLES.md) | Basic, intermediate, and advanced usage — console and CI/CD. |
| [CI/CD integration](DOCS/CICD.md) | GitHub Actions, GitLab CI, Docker, and pre-commit pipelines. |
| [Rule catalog](DOCS/RULES.md) | The 1,448+ rules by format, service, and severity. |
| [Writing rules](DOCS/WRITING_RULES.md) | Rule format, condition operators, and custom rules. |
| [Architecture](DOCS/ARCHITECTURE.md) | Project layout, pluggable parsers, and the risk-delta model. |
| [AWS STRIDE mapping](DOCS/aws_stride_mapping.md) | How AWS services map to STRIDE categories. |
| [Roadmap](ROADMAP.md) | Vision and future versions. |

## Examples

The [`examples/`](examples/) directory contains ready-to-use Terraform architectures:

| Example | Description |
| :--- | :--- |
| `examples/ecommerce/` | Serverless microservices: API Gateway → Lambda → DynamoDB, EventBridge, SQS. |
| `examples/enterprise/` | Multi-AZ, multi-region enterprise architecture: VPC, ALB+WAF, Aurora, Cognito, Route53 failover. |

```bash
tmac scan --dir examples/enterprise --report html --output report.html --diagram
```

## Rule Catalog

TMAC includes **1,448+ STRIDE rules** across 5 IaC formats and 3 cloud providers.

| Format | Rules | Cloud | Key services covered |
| :--- | :--- | :--- | :--- |
| Terraform | 1,072 | AWS | 269 resource types across 178 services |
| CloudFormation | 190+ | AWS | S3, IAM, EC2, RDS, Lambda, ECS, EKS, SQS, SNS, ... |
| Kubernetes | 85 | Any | Pod Security, RBAC, Network, Namespaces, Admission |
| Azure Bicep/ARM | 88 | Azure | Storage, NSG, AKS, Key Vault, SQL, App Service, ... |
| Docker Compose | 60 | Docker | Privilege, Namespaces, Volumes, Secrets, Images |

| Severity | Rules |
| :--- | :--- |
| 🔴 Critical | 95+ |
| 🟠 High | 310+ |
| 🟡 Medium | 420+ |
| 🟢 Low | 230+ |
| 🔵 Info | 270+ |
| **Total** | **1,448+** |

See the [complete rule catalog](DOCS/RULES.md) for the full breakdown by service.

## Contributing

Contributions are welcome. See the [contribution guide](CONTRIBUTING.md) for how to add rules and run the tests, and [Writing rules](DOCS/WRITING_RULES.md) for the rule format.

## License

Apache 2.0 — see [LICENSE](LICENSE) for details.
