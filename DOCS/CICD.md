# CI/CD Integration — TMAC v2.4.0

TMAC returns [structured exit codes](COMMANDS.md#exit-codes) based on finding severity, making it straightforward to block a pipeline when a change introduces new threats.

| Command | When to use |
| :--- | :--- |
| `tmac ci --format all` | **Recommended for PRs** — detects all changed IaC files, posts a unified PR comment. |
| `tmac scan / cfn / k8s / bicep / compose` | Full-directory audit on pushes to `main` or during local development. |
| `tmac plan` | Block new Terraform risk before `apply` (requires `tfplan.json`). |

---

## GitHub Actions — Official Action (all formats)

The recommended setup. The action auto-installs `tmac-stride` from PyPI, runs `tmac ci --format all` on the PR diff, and posts a single unified threat comment covering every changed IaC file.

```yaml
# .github/workflows/tmac.yml
name: TMAC Threat Model Review

on:
  pull_request:
    branches: [main]

permissions:
  pull-requests: write
  contents: read

jobs:
  threat-model:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0          # required for delta mode

      - uses: MoisesTapia/tmac-ai@v2.4.0
        with:
          format: all             # scan every IaC format in the diff (default)
          fail-on: high
          comment: "true"
          report-format: md
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

### Action inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `format` | `all` | IaC format: `terraform`, `cfn`, `k8s`, `bicep`, `compose`, `all`. |
| `dir` | `.` | Root directory to scan. |
| `fail-on` | `high` | Severity threshold: `critical`, `high`, `medium`, `low`. |
| `delta-only` | `true` | Scan only files changed in the PR diff. |
| `comment` | `true` | Publish a PR comment with the findings summary. |
| `report-format` | `md` | Report format: `md`, `html`, `json` (SARIF). |
| `output` | workspace default | Report output path. |
| `version` | (latest) | Pin `tmac-stride` version: `2.4.0`. |
| `python-version` | `3.11` | Python version for installing tmac-stride. |

The report is always uploaded as a workflow artifact regardless of the exit code.

### PR comment format

When `format: all` and `comment: true`, TMAC posts one comment covering all formats:

```
## 🛡️ TMAC Threat Model Analysis

**Status:** 🔴 BLOCKED — 3 critical findings

**Summary:** 3 threats introduced, 0 resolved

| Severity | Count |
| --- | --- |
| 🔴 Critical | 1 |
| 🟠 High | 2 |

<details>
<summary>🔴 Critical — 1 finding</summary>

| Resource | Rule | File | STRIDE | Mitigation |
| --- | --- | --- | --- | --- |
| `docker_service.app` | `TMAC-DC-VOL-001` | docker-compose.yml:12 | Elevation of Privilege | Remove Docker socket mount |

</details>
<details>
<summary>🟠 High — 2 findings</summary>
...
</details>

📎 Full report: tmac-report.md
```

---

## GitHub Actions — Per-format workflows

For repositories with a single IaC format, use the specific format:

```yaml
# Kubernetes only
- uses: MoisesTapia/tmac-ai@v2.4.0
  with:
    format: k8s
    dir: ./k8s
    fail-on: high

# CloudFormation only
- uses: MoisesTapia/tmac-ai@v2.4.0
  with:
    format: cfn
    dir: ./stacks
    fail-on: high

# Azure Bicep only
- uses: MoisesTapia/tmac-ai@v2.4.0
  with:
    format: bicep
    dir: ./azure

# Docker Compose only
- uses: MoisesTapia/tmac-ai@v2.4.0
  with:
    format: compose
    dir: .
    fail-on: critical
```

---

## GitHub Actions — Full scan on push to main

Scan the complete infrastructure state and upload SARIF to GitHub Code Scanning:

```yaml
name: TMAC Full Scan

on:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1

      - name: Install TMAC
        run: pip install tmac-stride

      - name: Scan Terraform
        run: tmac scan --dir ./infra --report json --output tmac.sarif --fail-on high

      - name: Scan Kubernetes
        run: tmac k8s --dir ./k8s --report json --output k8s.sarif --fail-on high

      - name: Upload to Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: tmac.sarif
        if: always()
```

---

## GitLab CI — All formats

```yaml
# .gitlab-ci.yml
include:
  - project: MoisesTapia/tmac-ai
    file: /ci/gitlab/tmac.gitlab-ci.yml

variables:
  TMAC_DIR: ./infra
  TMAC_FAIL_ON: high
  TMAC_DELTA_ONLY: "true"
  TMAC_COMMENT_MR: "true"
```

Or inline for multi-format repos:

```yaml
tmac-threat-model:
  image: python:3.11-slim
  stage: security
  before_script:
    - pip install --quiet tmac-stride
  script:
    - tmac scan   --dir ./infra    --fail-on high --report json --output infra.sarif
    - tmac k8s    --dir ./k8s      --fail-on high --report json --output k8s.sarif
    - tmac cfn    --dir ./stacks   --fail-on high --report json --output cfn.sarif
    - tmac bicep  --dir ./azure    --fail-on high --report json --output bicep.sarif
    - tmac compose --dir .          --fail-on critical
  artifacts:
    when: always
    paths:
      - "*.sarif"
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

---

## Docker

```bash
# Terraform scan
docker run --rm \
  -v $(pwd)/infra:/scan:ro \
  -v $(pwd)/output:/out \
  moisetapia/tmac-stride:latest scan --dir /scan --output /out/report.html

# Kubernetes scan
docker run --rm \
  -v $(pwd)/k8s:/scan:ro \
  moisetapia/tmac-stride:latest k8s --dir /scan --fail-on high

# Docker Compose scan
docker run --rm \
  -v $(pwd):/scan:ro \
  moisetapia/tmac-stride:latest compose --dir /scan --fail-on critical
```

---

## Pre-commit hooks

Add security gates before every commit — each hook is automatically skipped when no matching staged files are present.

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/MoisesTapia/tmac-ai
    rev: v2.4.0
    hooks:
      - id: tmac           # Terraform: *.tf, *.tofu
      - id: tmac-cfn       # CloudFormation: *.yaml, *.json
      - id: tmac-k8s       # Kubernetes: *.yaml (auto-detects via apiVersion/kind)
      - id: tmac-bicep     # Azure: *.bicep
      - id: tmac-compose   # Docker Compose: docker-compose.yml, compose.yaml
```

Add only the hooks relevant to your stack. Each hook accepts `args: [--fail-on, high]` to match your CI policy:

```yaml
      - id: tmac
        args: [--fail-on, high]
      - id: tmac-k8s
        args: [--fail-on, critical]
```
