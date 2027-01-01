# CI/CD Integration — TMAC v2.6.1

TMAC returns [structured exit codes](COMMANDS.md#exit-codes) based on finding severity, making it straightforward to block a pipeline when a change introduces new threats.

| Command | When to use |
| :--- | :--- |
| `tmac ci --format all` | **Recommended for PRs** — detects all changed IaC files, posts a unified PR comment. |
| `tmac scan / cfn / k8s / bicep / compose` | Full-directory audit on pushes to `main` or during local development. |
| `tmac plan` | Block new Terraform risk before `apply` (requires `tfplan.json`). |

**Ready-to-use pipeline templates** — copy or include directly:

| Platform | Template |
| :--- | :--- |
| GitHub Actions | `.github/workflows/tmac.yml` (see below) |
| GitLab CI | [`ci/gitlab/tmac.gitlab-ci.yml`](../ci/gitlab/tmac.gitlab-ci.yml) |
| AWS CodeBuild | [`ci/aws/buildspec.yml`](../ci/aws/buildspec.yml) |
| Azure DevOps | [`ci/azure/azure-pipelines.yml`](../ci/azure/azure-pipelines.yml) |
| Jenkins | [`ci/jenkins/Jenkinsfile`](../ci/jenkins/Jenkinsfile) |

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

      - uses: MoisesTapia/tmac-ai@v2.6.1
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
| `version` | (latest) | Pin `tmac-stride` version: `2.6.1`. |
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
- uses: MoisesTapia/tmac-ai@v2.6.1
  with:
    format: k8s
    dir: ./k8s
    fail-on: high

# CloudFormation only
- uses: MoisesTapia/tmac-ai@v2.6.1
  with:
    format: cfn
    dir: ./stacks
    fail-on: high

# Azure Bicep only
- uses: MoisesTapia/tmac-ai@v2.6.1
  with:
    format: bicep
    dir: ./azure

# Docker Compose only
- uses: MoisesTapia/tmac-ai@v2.6.1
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
        run: pip install tmac-stride==2.6.1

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

## GitLab CI

**Include the official template** (zero configuration required):

```yaml
# .gitlab-ci.yml
include:
  - project: MoisesTapia/tmac-ai
    file: /ci/gitlab/tmac.gitlab-ci.yml
    ref: v2.6.1

variables:
  TMAC_DIR: ./infra
  TMAC_FAIL_ON: high
  TMAC_DELTA_ONLY: "true"
  TMAC_COMMENT: "true"
```

**Template location:** [`ci/gitlab/tmac.gitlab-ci.yml`](../ci/gitlab/tmac.gitlab-ci.yml)

The template supports all TMAC variables via GitLab CI/CD variables and auto-detects merge request pipelines to enable PR commenting. The `CI_JOB_TOKEN` is picked up automatically — no additional secrets configuration required.

**Inline multi-format scan:**

```yaml
tmac-threat-model:
  image: python:3.11-slim
  stage: security
  before_script:
    - pip install --quiet tmac-stride==2.6.1
  script:
    - tmac scan   --dir ./infra    --fail-on high    --report json --output infra.sarif
    - tmac k8s    --dir ./k8s      --fail-on high    --report json --output k8s.sarif
    - tmac cfn    --dir ./stacks   --fail-on high    --report json --output cfn.sarif
    - tmac bicep  --dir ./azure    --fail-on high    --report json --output bicep.sarif
    - tmac compose --dir .          --fail-on critical
  artifacts:
    when: always
    paths:
      - "*.sarif"
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

---

## AWS CodeBuild

**Template location:** [`ci/aws/buildspec.yml`](../ci/aws/buildspec.yml)

Copy `ci/aws/buildspec.yml` to your repository root or reference it via `buildspecOverride` in a CloudFormation / CDK CodeBuild project resource.

```yaml
# Key sections of ci/aws/buildspec.yml

version: 0.2

env:
  variables:
    TMAC_VERSION: "2.6.1"
    TMAC_DIR: "."
    TMAC_FAIL_ON: "high"
    TMAC_FORMAT: "all"
    TMAC_DELTA_ONLY: "true"
    TMAC_COMMENT: "true"

phases:
  install:
    runtime-versions:
      python: 3.11
    commands:
      - pip install --quiet "tmac-stride==${TMAC_VERSION}"

  build:
    commands:
      - tmac ci --dir "${TMAC_DIR}" --format "${TMAC_FORMAT}"
                --fail-on "${TMAC_FAIL_ON}" --output tmac-report.md --report md
                --base-ref "${BASE_REF}" --head-ref "${HEAD_REF}"

artifacts:
  files:
    - tmac-report.md
```

**Setup steps:**

1. Add `ci/aws/buildspec.yml` to your repository root (or use `buildspecOverride`).
2. Create a CodeBuild project connected to your GitHub/CodeCommit repository.
3. Add a webhook trigger for `PULL_REQUEST_CREATED`, `PULL_REQUEST_UPDATED`, `PULL_REQUEST_REOPENED`.
4. Store `GITHUB_TOKEN` in AWS Secrets Manager or SSM Parameter Store; reference it in the `env.parameter-store` block.
5. Grant the CodeBuild service role `ssm:GetParameter` permission if using Parameter Store.

---

## Azure DevOps

**Template location:** [`ci/azure/azure-pipelines.yml`](../ci/azure/azure-pipelines.yml)

```yaml
# azure-pipelines.yml — minimal configuration
trigger:
  branches:
    include: [main]

pr:
  branches:
    include: ['*']

parameters:
  - name: tmacVersion
    type: string
    default: "2.6.1"
  - name: format
    type: string
    default: "all"
  - name: failOn
    type: string
    default: "high"

pool:
  vmImage: ubuntu-latest

steps:
  - task: UsePythonVersion@0
    inputs:
      versionSpec: "3.11"

  - script: |
      pip install --quiet "tmac-stride==${{ parameters.tmacVersion }}"
      tmac ci --dir . --format ${{ parameters.format }} \
              --fail-on ${{ parameters.failOn }} \
              --output $(Build.ArtifactStagingDirectory)/tmac-report.md \
              --report md --no-delta-only
    displayName: "TMAC Threat Model Analysis"
    env:
      SYSTEM_ACCESSTOKEN: $(System.AccessToken)
      TMAC_NO_UPDATE_CHECK: "1"

  - task: PublishBuildArtifacts@1
    inputs:
      PathtoPublish: "$(Build.ArtifactStagingDirectory)/tmac-report.md"
      ArtifactName: "tmac-report"
    condition: always()
```

**Setup steps:**

1. Copy `ci/azure/azure-pipelines.yml` to your repository root.
2. In Azure DevOps, go to **Pipelines → New Pipeline** and select your repository.
3. Enable **"Allow scripts to access the OAuth token"** in the pipeline settings.
4. Add `GITHUB_TOKEN` as a pipeline secret variable (required only for GitHub source PR commenting).

---

## Jenkins

**Template location:** [`ci/jenkins/Jenkinsfile`](../ci/jenkins/Jenkinsfile)

```groovy
// Jenkinsfile — minimal declarative pipeline
pipeline {
    agent any

    environment {
        TMAC_VERSION = '2.6.1'
        TMAC_DIR     = '.'
        TMAC_FAIL_ON = 'high'
        TMAC_FORMAT  = 'all'
        GITHUB_TOKEN = credentials('github-token')  // Jenkins secret ID
    }

    stages {
        stage('Install TMAC') {
            steps {
                sh 'pip install --quiet "tmac-stride==${TMAC_VERSION}"'
            }
        }

        stage('TMAC Analysis') {
            steps {
                sh '''
                    tmac ci \
                      --dir      "${TMAC_DIR}" \
                      --format   "${TMAC_FORMAT}" \
                      --fail-on  "${TMAC_FAIL_ON}" \
                      --output   tmac-report.md \
                      --report   md --no-delta-only
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'tmac-report.md', allowEmptyArchive: true
        }
    }
}
```

**Setup steps:**

1. Place `ci/jenkins/Jenkinsfile` at the repository root (or point a Multibranch Pipeline to it).
2. Add a **Secret Text** credential with ID `github-token` containing a GitHub PAT.
3. Install the **Pipeline** and **Pipeline: GitHub** plugins.
4. Create a **Multibranch Pipeline** or **Pipeline** job and point it at your repository.

**Docker agent alternative** (no Python on node required):

```groovy
agent {
    docker {
        image 'python:3.11-slim'
        args  '--user root'
    }
}
```

---

## Docker

```bash
# Terraform scan
docker run --rm \
  -v $(pwd)/infra:/scan:ro \
  -v $(pwd)/output:/out \
  moisetapia/tmac-stride:2.6.1 scan --dir /scan --output /out/report.html

# Kubernetes scan
docker run --rm \
  -v $(pwd)/k8s:/scan:ro \
  moisetapia/tmac-stride:2.6.1 k8s --dir /scan --fail-on high

# Docker Compose scan
docker run --rm \
  -v $(pwd):/scan:ro \
  moisetapia/tmac-stride:2.6.1 compose --dir /scan --fail-on critical
```

---

## Pre-commit hooks

Add security gates before every commit — each hook is automatically skipped when no matching staged files are present.

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/MoisesTapia/tmac-ai
    rev: v2.6.1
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

---

## Protecting suppressions and configuration

A pull request can hide its own findings by editing `.tmac.yaml`, `.tmac-suppressions.yaml`
or a custom `rules_dir`. `tmac ci` adds a **Review required** notice to the PR comment and
a warning to the log when it does, without changing the exit code.

To require approval, add a `CODEOWNERS` file and enable the branch protection rule
**Require review from Code Owners** (GitLab: Code Owner approval on a protected branch):

```
.tmac.yaml                  @your-org/security
.tmac-suppressions.yaml     @your-org/security
```

Inline `tmac:ignore` comments also suppress findings; review them in the IaC diff.

---

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No findings at or above the configured threshold — pipeline passes. |
| `1` | Findings found at or above threshold — pipeline should fail. |
| `3` | Execution error (bad config, missing files, network failure). |

All CI templates propagate the TMAC exit code faithfully so your pipeline fails correctly on findings.
