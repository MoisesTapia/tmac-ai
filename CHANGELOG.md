# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Security
- The remote rules endpoint served the rules on `main` to clients older than the latest release; it is now built from the latest release published on PyPI.
- A symlink in a scanned repository could make `tmac scan` or the MCP server read, and quote in error messages, a file outside the project.
- MCP: blocked paths could be bypassed (`/etc` on macOS, different letter case); more credential directories are blocked.

### Fixed
- `tmac scan`/`cfn`/`k8s`/`bicep`/`compose`/`helm` no longer exit 0 when a file could not be analyzed: exit 3 if nothing else failed. Reports list those files.
- Terraform files with a UTF-8 BOM were not analyzed.
- `--exclude` matched parent directory names, which could exclude the whole project.
- `.tmac.yaml`: `global.exclude`, per-format `exclude`/`rules_dir` and the `terraform` section were ignored; invalid `global` values caused a crash or were misread.
- MCP: `incomplete`/`UNKNOWN` instead of approved/clean for unanalyzed input; AWS fetch errors are reported; filters are validated; format aliases work.
- Markdown reports: resource names can no longer break out of code spans.
- Removed 8 shadowed duplicate rule definitions (effective rules unchanged).
- VS Code extension: keeps findings when the CLI reports an incomplete scan.
- `tmac helm`: templates that cannot be rendered are reported instead of silently dropped.
- `tmac helm` without the helm CLI now evaluates `if`/`else`/`with`/`range`, variables and `include` of named templates (including `_helpers.tpl` and unpacked library charts). Content disabled by the values is no longer analyzed: pass production values with `--values`.
- `tmac helm` without the helm CLI: `toYaml` blocks (`securityContext`, `resources`, `volumes`, ...) are rendered, including inside `with` and `range`; empty `with` blocks are omitted.
- SARIF file URIs are percent-encoded; the VS Code extension decodes them.

#### Kubernetes
- Pod-spec rules now apply to every workload kind (StatefulSet, DaemonSet, ReplicaSet, Job, CronJob, ReplicationController), with the rule ID of the Deployment or Pod rule.
- A hardened container no longer hides another one without limits, dropped capabilities, etc.
- False positives: `INIT-006` without init containers; `runAsNonRoot` / `seccompProfile` set on every container.
- `kind: List` manifests are analyzed; `tmac:ignore` works with any indentation and only for its own document.

#### Docker Compose
- `docker-compose.prod.yml`, `*.override.yml`, `*.compose.yaml` and similar files are scanned.
- `user: 0`, `privileged: "true"`, long-form ports and `env_file`, and `${VAR:-default}` are analyzed.
- False positives: `${VAR}` and pass-through secrets, ports bound to localhost, limits declared in the other of `mem_limit` / `deploy.resources.limits`.

#### CloudFormation
- SSH/RDP opened through all traffic, port ranges, IPv6 or standalone `SecurityGroupIngress` is reported.
- `!Ref AWS::NoValue` counts as unset; per-container ECS settings are checked one by one.
- False positives: `Deny` policy statements, `"false"` strings, CodeBuild variables from a secret store.

### Added
- Kubernetes rules `TMAC-K8S-POD-024` to `027`: `runAsNonRoot: false` on pods, deployments and containers.
- `tmac ci` flags pull requests that change `.tmac.yaml`, `.tmac-suppressions.yaml` or custom rules.

---

## [2.6.1] — "El Tajín" — 2026-12-31

### Security
- `tmac export pytm`: resource names, types, labels and descriptions from the scanned repository could inject Python code into the generated script.
- `action.yml`, `signed-release.yml`, `rules-manifest.yml`: inputs are no longer interpolated into shell scripts.
- `publish.yml`: the PyPI publish action is pinned to a commit SHA.
- `tmac ci --format all` no longer exits 0 when it cannot compute the diff.

### Fixed
- `and_check` rules (NSG, Security Group, RBAC and others) required their conditions in the same block element.
- `tmac ci` delta mode: base branch resolves through `origin/`, `--dir <subdirectory>` and non-ASCII file names are scanned.
- Helm: `# tmac:ignore` comments are honoured; list values and `quote` render valid YAML.
- GitHub Action: format aliases, non-PR events (now a full scan), `findings-count`, custom `output` path.
- CI templates and docs (Azure, CodeBuild, Jenkins, GitLab): refs, full clone, exit code, PR comment variables.
- `tmac plan` with a missing plan file exits 3, not 2.
- `rules-manifest.yml` was an invalid workflow; it now runs and never pushes unsigned commits.

---

## [2.6.0] — "El Tajín" — 2026-12-16

### Changed — License

- **MIT → Apache License 2.0.** All source files, documentation, and package
  metadata now carry the Apache 2.0 license. This change enables integration
  with enterprise compliance programs, patent protection clauses, and open-source
  foundations that require Apache 2.0.

### Added — `tmac export pytm`

New command that converts an IaC directory into a runnable
[OWASP pytm](https://github.com/OWASP/pytm) Python script.

```bash
tmac export pytm --dir ./infra --iac-format terraform -o tm_infra.py
# Edit tm_infra.py to add data-flow protocols and classifications
python tm_infra.py --json pytm-output.json
# pytm produces architectural threats that complement TMAC's IaC findings
```

**100+ resource-type mappings** across AWS, Azure, GCP, Kubernetes, CloudFormation,
and Docker Compose → pytm elements (Server, Datastore, Lambda, LLM, Actor, Boundary).

**Key features:**
- `--simplify` flag: omit Boundaries (VPCs/subnets/NSGs) for a leaner model
- Docker Compose: image-name heuristics (`postgres` → Datastore SQL,
  `celery` → Lambda, `nginx` → Server)
- Private-registry images (`registry:5000/postgres:16`) classified correctly
- Dataflow declarations inferred from TMAC's dependency graph
- Self-loop and duplicate Dataflow deduplication
- Generated script is executable (`chmod 755`) and includes next-steps comments

### Added — `tmac export` command group

New extensible `tmac export` command group. Future subcommands can be added
without breaking changes:
- `tmac export pytm` (this release)
- `tmac export threat-dragon` (planned)

### Fixed — VS Code Extension (v0.3.8)

**Bug 1 (Stale diagnostics after fixing an issue):**
`DiagnosticsManager.update()` now calls `_byFormat.clear()` before applying
new findings, preventing stale per-format entries from reappearing on the next
`updateForFormat()` call after a full workspace scan.

**Bug 2 (False "clean" on file open):**
Fixed by using `updateForFormat(formatKey, findings)` with a combined key
(`formats.join(',')`) instead of storing merged findings under each individual
format key. Opening a `.yaml` file no longer wipes Terraform diagnostics from
a prior scan.

**Bug 3 (Deleted-file diagnostics reappear):**
`clearFile()` now purges the URI from every `_byFormat` entry so diagnostics
for deleted files don't re-appear after the next scan.

### Fixed — Audit: 17 bugs in `export pytm` and VS Code plugin

See previous commits for full details. Highlights:
- PY-01: Private-registry+port image classification (`registry:5000/postgres`)
- PY-07: Case-insensitive `encryption: "disabled"` check (was falsely setting `isEncrypted=True`)
- PY-08: Empty-model guard when `--simplify` removes all resources
- PY-09: Self-loop and duplicate Dataflow deduplication in generated scripts
- CLI-01: Lazy parser instantiation (only the selected format's parser is built)
- CLI-02: Parse errors now logged instead of silently swallowed
- EXT-01: Diagnostic duplication fixed for multi-format file saves
- DM-01/DM-02: `_byFormat` cache kept consistent with `update()` and `clearFile()`

---

## [2.5.1] — "Palenque" (patch) — 2026-12-16

### Fixed — PyPI provenance

- Republished as 2.5.1 because PyPI permanently blocks re-uploading a filename
  once deleted, even with the same version number. The 2.5.0 wheel was manually
  uploaded without provenance; 2.5.1 is the canonical signed release from GitHub
  Actions with Sigstore OIDC attestation.
- No code changes from 2.5.0.

---

## [2.5.0] — "Palenque" — 2026-12-16

### Added — CI Pipeline Templates for 4 New Platforms

New ready-to-use pipeline templates so teams can integrate TMAC threat modeling
into any CI/CD environment without writing pipeline YAML from scratch:

- **`ci/aws/buildspec.yml`** — AWS CodeBuild: auto-detects PR builds via
  `CODEBUILD_WEBHOOK_HEAD_REF`/`CODEBUILD_WEBHOOK_BASE_REF`, posts PR comments
  when a GitHub webhook is configured, archives `tmac-report.md` as a build artifact.
- **`ci/azure/azure-pipelines.yml`** — Azure DevOps: parametrized template with
  `tmacVersion`, `format`, `failOn`, `dir`, `deltaOnly`, `comment` inputs;
  publishes the report via `PublishBuildArtifacts`; uses `System.AccessToken` for auth.
- **`ci/jenkins/Jenkinsfile`** — Jenkins declarative pipeline: detects PR builds via
  `CHANGE_ID`, archives `tmac-report.md`, supports Docker agent alternative.
- GitLab CI template already existed at `ci/gitlab/tmac.gitlab-ci.yml` and is now
  documented alongside the new templates.

**`DOCS/CICD.md`** fully rewritten to cover all 5 CI platforms (GitHub Actions,
GitLab CI, AWS CodeBuild, Azure DevOps, Jenkins) with copy-paste quickstart snippets,
setup steps, and links to the template files.

### Fixed — Comprehensive Security Audit (all parsers + rules)

This release incorporates the complete v2.5.0 audit wave that reviewed every parser,
rule file, and CI module in the codebase. All bugs listed below were confirmed through
failing tests that were added alongside the fix.

#### `tmac cfn` audit

- **CFN-BUG-001 (Medium)** — `# tmac:ignore[A,B]` in CloudFormation YAML stored the
  full string `"A,B"` as a single rule ID — neither rule was suppressed. `_ignore_entry()`
  now returns `list[str]` with comma split; `_comment_ignores()` uses `.extend()`.
- **CFN-BUG-002 (High)** — `_run_scan_command()` used `cfg.get("scan", {})` for every
  IaC format so `cfn.fail_on`, `k8s.fail_on`, `bicep.fail_on` etc. in `.tmac.yaml` had
  zero effect. Added `iac_format` parameter; now delegates to `get_format_config()`.
  All five call sites (scan, cfn, k8s, bicep, compose) updated.
- **CFN-BUG-003 (Low)** — Empty/whitespace-only logical IDs in CFN templates silently
  produced `ResourceModel(name="")` causing rule misses. Now raises `ParseError`.

#### `tmac k8s` audit

- **K8S-BUG-1** — `_K8S_MARKER_RE` dead code removed.
- **K8S-BUG-2 (High)** — `_IGNORE_INLINE_RE` defined but never called — K8s was the
  only parser with no inline `# tmac:ignore` comment suppression. Implemented
  `_comment_ignores()` + `_parse_ignore_comment()`.
- **K8S-BUG-3** — `_build_line_map()` matched `name:` lines inside annotation values.
  Fixed by tracking metadata indentation depth.
- **K8S-BUG-4/5** — NET-001/NET-002 and RBAC-006/RBAC-013 exact duplicate rule pairs.
  NET-002 and RBAC-013 removed.
- **K8S-BUG-6/7/8/9 (Critical)** — ING-001 (`spec.rules.http`), NET-010 (`spec.egress`),
  NET-011 (`spec.podSelector`), NS-003 (`spec` on Namespace): all used wrong attribute
  paths. ING-001, NET-010, NET-011 corrected; NS-003 removed (unconditional false positive
  and semantically incorrect).
- **K8S-BUG-10 (High)** — RBAC-011 fired on any ClusterRole with `users` in resources
  regardless of verbs. Added `and_check` requiring `verbs contains impersonate`.
- **K8S-BUG-11** — SEC-002/003/011/012 names said "Hardcoded value" but rules only
  check env variable key names. Names corrected.
- **New rules** — `RB-004` (RoleBinding grants cluster-admin) + `INIT-001..006`
  (initContainers: privileged, latest image, allowPrivilegeEscalation).

#### `tmac compose` audit

- **COMPOSE-BUG-1 (High)** — `# tmac:ignore[A,B]` stored `"A,B"` as a single string
  (same as CFN-BUG-001). Both `pending.extend` and inline paths now split on comma.
- **COMPOSE-BUG-2 (High)** — Alias bomb check only counted anchor definitions (`&`),
  not alias references (`*`). Now counts both.
- **COMPOSE-BUG-3 (High)** — Long-form port dicts `{target, published, protocol}` were
  skipped by the regex evaluator's `isinstance(v, str)` check — all five NET rules had a
  silent bypass. `parse_strict()` now normalizes long-form ports to strings.
- **COMPOSE-RULE-1 (Critical)** — FS-002: `condition: not_exists` fired for every service
  WITHOUT tmpfs (100% false positive). Fixed to `condition: exists`.
- **COMPOSE-RULE-2 (Critical)** — PRIV-002: `not_contains` on `None` returns `False`; rule
  never fired when `security_opt` was absent. Split into PRIV-002 (`not_exists`) and
  PRIV-002b (`not_contains`).
- **COMPOSE-RULE-3 (Critical)** — CONF-014 dead rule removed (`external: true` is a
  top-level networks property, not a service attribute).
- **COMPOSE-RULE-4 (High)** — NET-010 duplicated NET-003's database ports. NET-010 now
  covers only message broker ports (RabbitMQ, Kafka, etc.).
- **New rules** — `PRIV-010` (`cap_add: [ALL]`) + `PRIV-011` (implicit root / absent `user:`).

#### `tmac bicep` audit

- **BICEP-BUG-1 (High)** — `_extract_brace_block()` ignored string literals; `{`/`}`
  inside Bicep strings corrupted brace depth. Fixed by delegating to `_find_matching_brace()`.
- **BICEP-BUG-2 (Medium)** — ARM line map keyed by name but looked up with `rtype` —
  all ARM resources got `line_number = 0`. Fixed.
- **BICEP-BUG-3 (Medium)** — `// tmac:ignore[A,B]` not split on comma (same pattern as
  CFN/K8s/Compose). Both ARM and Bicep ignore extractors fixed.
- **BICEP-BUG-4** — Empty Bicep array `[]` returned as string `"[]"`. Fixed.
- **BICEP-BUG-5** — Bicep uses `''` for string escaping, not `\\`. Fixed in
  `_parse_bicep_value()`, `_find_matching_brace()`, `_find_matching_bracket()`.
- **BICEP-BUG-7 (Medium)** — `existing` Bicep resources were scanned as deployed resources
  producing false positives. Now skipped.
- **AZ-RULE-1 (High)** — NSG-001..006: rules fired on `Deny` rules (false positives).
  Added `and_check: access=Allow` to all six NSG rules.
- **AZ-RULE-2/3/4 (Critical)** — APP-003, STG-006, SQL-006: wrong attribute paths or
  child-resource properties — 100% false-negative rate. All three removed.
- **AZ-RULE-5 (Critical)** — VNET-002: `flowLogs not_exists` always true (not a VNet
  property). Rule rewired to check `enableVmProtection`.
- **AZ-RULE-6 (Medium)** — AUTO-001: boolean `true` vs string `"Enabled"` type mismatch.
  Fixed.
- **AZ-RULE-7 (Medium)** — SRCH-002: `authOptions.localSasEnabled` not in ARM schema.
  Removed.

#### Pre-existing test suite fixes (15 tests corrected)

- Exit-code assertions expecting `2` where actual code is `1` or `2` (corrected × 5).
- Tests assuming minimal `aws_s3_bucket` has zero findings (now use `--fail-on critical`).
- `test_property_15` (reporters): Jinja2 HTML-escapes single quotes; test now uses
  `markupsafe.escape()`.
- Orphan resource security_findings test relaxed (new governance rules fire correctly).
- CI secrets tests: added `CI_PROJECT_PATH` env var to simulate GitLab environment.
- `iam_wildcard_resource.tf` fixture: policy must be a JSON heredoc string for the
  `contains` rule to match `"Resource": "*"`.

### Changed

- Minimum tmac-stride version pinned to `2.5.1` in `action.yml` default.
- `Dockerfile` version comment updated to `v2.5.1`.
- VS Code extension bumped to `0.3.5`.
- All CI pipeline examples updated to reference `v2.5.1`.

---

## [2.4.0] — "Monte Albán" — 2026-12-27

### Added — Remote Rules System

- **`tmac update-rules`** new command: downloads the latest threat rules from GitHub Pages
  without upgrading the Python package. Options: `--force`, `--clear`, `--status`.
  Results cached in `~/.tmac/rules_cache/` for 24 hours.
- **`tmac version-check`** new command: checks PyPI for a newer version of `tmac-stride`.
  Exit 0 = up to date, exit 1 = update available. Results cached 24h.
  TMAC also auto-checks on every invocation (disable with `TMAC_NO_UPDATE_CHECK=1`).
- **`--remote-rules` flag** added to `scan`, `cfn`, `k8s`, `bicep`, `compose`:
  if the remote rules version is newer than the installed version, downloads and uses
  the remote rules for that scan. Respects `TMAC_NO_REMOTE_RULES=1`.
- **`src/tmac/updater.py`**: new module implementing the PyPI version checker with
  fail-safe behavior — any network or parse error is silently ignored.
- **`src/tmac/remote_rules.py`**: new module implementing the remote rules fetcher
  with manifest-based version comparison, local caching, and SHA-256 integrity check.
- **`scripts/generate_rules_manifest.py`**: new script that generates
  `DOCS/rules/manifest.json` and `DOCS/rules/threats_remote.yaml` from all built-in
  YAML rule files. Run by CI on every rules change.
- **GitHub Pages rules endpoint** at `/rules/manifest.json` and `/rules/threats_remote.yaml`.
  Used by `tmac update-rules` and `--remote-rules` to discover and download new rules.
- **`.github/workflows/rules-manifest.yml`**: new workflow that regenerates and commits
  the rules manifest on every push that modifies rules files.

### Added — CloudFormation Rules Expansion (+33 rules, 16 new service types)

New file `src/tmac/rules/cfn/threats_extended.yaml` covering services that had **zero**
CFN rules in prior releases:

| Service (resource type) | Rules | Key threats covered |
|---|---|---|
| `AWS::RDS::DBCluster` (Aurora) | AUR-001..005 | encryption, deletion protection, backup, IAM auth, log export |
| `AWS::Redshift::Cluster` | RS-001..004 | public access, encryption, audit logging, snapshot retention |
| `AWS::Neptune::DBCluster` | NEP-001..003 | encryption, deletion protection, backup |
| `AWS::DocDB::DBCluster` | DDB-004..006 | encryption, deletion protection, CloudWatch log export |
| `AWS::EC2::Subnet` | SUBNET-001 | `MapPublicIpOnLaunch` auto-assigns public IPs |
| `AWS::GuardDuty::Detector` | GD-001..002 | detector enabled, finding frequency |
| `AWS::Config::ConfigurationRecorder` | CFG-001..002 | AllSupported, IncludeGlobalResourceTypes |
| `AWS::SecurityHub::Hub` | SH-001 | AutoEnableControls |
| `AWS::Macie::Session` | MACIE-001 | Status: ENABLED |
| `AWS::ECS::Cluster` | ECSC-001..002 | container insights, execute command logging |
| `AWS::Athena::WorkGroup` | ATH-001..002 | result encryption, enforce workgroup configuration |
| `AWS::EMR::Cluster` | EMR-001..003 | security configuration, subnet (VPC), logging |
| `AWS::Route53::HostedZone` | R53-001 | DNS query logging |
| `AWS::Logs::LogGroup` | LOG-001..002 | retention policy, KMS encryption |
| `AWS::SSM::Parameter` | SSM-001 | SecureString for sensitive parameter names |
| `AWS::CloudWatch::Alarm` | CWA-001 | ActionsEnabled |
| `AWS::ApiGatewayV2::Api` / `Stage` | APIV2-001..002 | CORS wildcard, access logging |
| `AWS::Kinesis::Stream` | KN-002 | 24h default retention period |
| `AWS::IAM::AccessKey` | IAM-012 | long-term key creation warning |
| `AWS::SNS::TopicPolicy` | SNSP-001 | wildcard Principal |
| `AWS::SQS::QueuePolicy` | SQSP-001 | wildcard Principal |
| `AWS::EC2::LaunchTemplate` | EC2-007 | missing MetadataOptions (IMDSv1 default) |
| `AWS::EC2::Instance` | EC2-008 | detailed monitoring disabled |
| `AWS::RDS::DBCluster` (Aurora) | AUR-005 | CloudWatch log export |

**Total rules: 1,448 → 1,486 (+38). CFN rules: 112 → 145 (+33).**

### Added — GitHub Pages Examples Page

- New `DOCS/examples.html` covering all 15 TMAC commands with every flag documented
  in a flags table (type, default, description) and 2–4 terminal examples each.
  Sticky sidebar with scroll-spy navigation. Fully consistent dark theme.
  Added "Examples" link to main page navigation.

### Fixed — CFN Rules Quality

- **5 duplicate rule pairs removed**: `CT-004` (dup of `CW-002`), `LMD-004` (dup of
  `LMD-003`), `RDS-006` (dup of `RDS-004`), `S3-007` (redundant with `S3-005`),
  EC2-005 refactored (now fires on absent `MetadataOptions` instead of overlapping
  with EC2-001's "optional" check — no more double-firing on the same resource).
- **`TMAC-CFN-SQS-003`** replaced noisy `QueueName exists` check (fired on every named
  queue) with a meaningful `SqsManagedSseEnabled` check.

### Fixed — Scanner & CLI

- `scanner.py`: added `credentials.yaml` and `credentials.yml` to `NEVER_SCAN_FILENAMES`
  (previously only the bare name `"credentials"` was blocked).
- `scanner.py`: eliminated double-parse — when a parser embeds `_tmac_ignore` in
  resource attributes (CFN, K8s, Bicep, Compose, Helm), the scanner now extracts
  ignore info directly from already-parsed resources instead of calling
  `get_ignore_map()` again, halving I/O for those formats.
- `cli.py` (`helm_scan`): fixed F-5 regression — the helm command was passing
  `min_severity=min_sev` directly to `run_scan()` (bypassing the
  `min_severity="all"` + display-filter pattern applied by all other commands),
  silently suppressing exit-code findings when `--severity critical --fail-on high`.
- `cli.py` (`scan`): replaced `Scanner().parser` instantiation with direct
  `TerraformParser()` (wasteful full Scanner construction just to get the parser).
- Added explicit `from tmac.parsers.terraform import TerraformParser` import.

### Fixed — MCP Server

- `tmac_runtime_scan`: fixed severity scale mismatch — the function mixed a local
  `sev_order` dict (1–5 scale) with `SEVERITY_LEVELS` (0–4 scale) in the threshold
  comparison, causing HIGH findings to incorrectly produce `status = "blocked"` even
  when `fail_on = "critical"`. Now uses `SEVERITY_LEVELS` consistently throughout.
- Added `_safe_path()` helper: blocks scanning of `/etc`, `/proc`, `/sys`, `~/.aws`,
  `~/.ssh`, `~/.kube`, `~/.gnupg` to prevent path traversal via MCP clients or
  prompt-injected agents. Applied to `tmac_scan`, `tmac_get_findings`, `tmac_summary`,
  `tmac_diagram`, and `tmac_drift_check`.
- Added `fail_on` parameter validation in `tmac_scan` — invalid values now return a
  descriptive error JSON instead of silently using the wrong default threshold.

### Fixed — GitHub Action (`action.yml`)

- `inputs.output` was referenced in the step's `env` block but never declared as an
  action input — users could never set a custom output path. Now declared.
- `GITHUB_TOKEN: ${{ env.GITHUB_TOKEN }}` antipattern replaced with
  `${{ github.token }}` — the former requires the calling workflow to explicitly set
  the env var; the latter is always available in composite actions.
- `github/codeql-action/upload-sarif@v3` (the only unpinned action reference in
  `action.yml`) pinned to full commit SHA `6c5e0c29...`.
- Dead `GITHUB_PULL_REQUEST_NUMBER` env var removed (was set but never consumed).
- Added "Write action outputs" step that writes `report-path` and `findings-count`
  to `$GITHUB_OUTPUT` — both outputs were declared but never actually written,
  so callers who referenced `steps.tmac.outputs.report-path` always got an empty string.
- Added `TMAC_NO_UPDATE_CHECK=1` to suppress the PyPI version check in CI.

### Fixed — CI Workflow (`.github/workflows/tmac.yml`)

- `tmac-cfn.sarif` was generated by the full scan step but never uploaded to GitHub
  Code Scanning. Added "Upload CFN SARIF to Code Scanning" step.
- Added `TMAC_NO_UPDATE_CHECK=1` to suppress the PyPI version check.

### Changed — Infrastructure

- `Dockerfile`: updated version comment `v2.3.0 → v2.4.0`.
- `src/tmac/ci/runner.py`: updated stale module docstring (still said `v1.6.0 Ixtla`).
- GitHub Pages `pages.yml` now also includes the rules JSON endpoint (`/rules/`) in
  every Pages deployment alongside `DOCS/index.html`.
- `index.html`: stats updated to 1,486 rules, 9 MCP tools, 145 CFN rules.

---

## [2.3.1] — "Mitla" — 2026-12-23

### Security — OWASP ASVS 5.0 V16.5 Error Handling

- **V16.5.1 — Generic error messages with reference IDs** (`src/tmac/errors.py`):
  Unexpected errors now show a safe generic message with a unique reference ID
  (`ERR-XXXXXXXX`). Full details are logged internally at ERROR level, never
  exposed to stdout/stderr in production mode.

- **V16.5.2 — Exception handling throughout the codebase**: `handle_unexpected_error()`
  wraps every unexpected exception — logs the full traceback internally, shows only
  the reference ID to the user. `--verbose` flag explicitly opts into full details.

- **V16.5.3 — Global catch-all handler**: `SecureCLI` mixin added to the CLI group.
  Any unhandled `Exception` is caught, logged, and shown as a generic message.
  Click-internal exceptions (`ClickException`, `Exit`, `Abort`, `SystemExit`,
  `KeyboardInterrupt`) propagate unchanged.

### Security — Credential and sensitive file protection (Fail Secure)

The scanner and VS Code extension now explicitly block scanning of files that
may contain API keys, AWS credentials, private keys, or other secrets.

**Python scanner** (`src/tmac/scanner.py`):
- 17 `NEVER_SCAN_FILENAMES`: `.env`, `credentials`, `terraform.tfstate`,
  `id_rsa`, `id_ed25519`, `kubeconfig`, `service-account.json`, etc.
- 8 `NEVER_SCAN_EXTENSIONS`: `.pem`, `.key`, `.p12`, `.pfx`, `.crt`, `.cer`,
  `.der`, `.secret`
- 8 `CREDENTIAL_DIRS` never traversed: `.ssh`, `.aws`, `.gcp`, `.azure`,
  `.kube`, `.gnupg`, `.gpg`, `.vault`
- `.env*` and `*.tfvars` blocked by pattern
- `is_credential_file(Path)` exported for use by other components

**VS Code extension** (`src/engine/scanEngine.ts`):
- `CREDENTIAL_FILE_PATTERNS`: 11 RegExp patterns
- `CREDENTIAL_DIRS`: 8 protected directory names
- `isCredentialFile(filePath)`: exported function
- `isSupportedIacFile()` returns `false` for credential files
- Warning logged to Output Channel when a credential file is saved

### Fixed — 46 bugs from comprehensive audit

7 waves of bug fixes applied since v2.3.0:

**Critical bugs:**
- `entrypoint.sh`: `format: all` (the GitHub Action default) was rejected with
  exit 3 — the case statement didn't handle it
- `CloudFormationParser.get_ignore_map()`: accessed `r.ignored_rules` (non-existent
  field on `ResourceModel`) → `AttributeError` on every CFN file. `# tmac:ignore`
  was completely non-functional for CloudFormation. Fixed: use `_tmac_ignore`
  attribute (same pattern as K8s, Bicep, Compose)
- `_StdlibHttpTransport`: `urllib.urlopen()` raises `HTTPError` for 4xx/5xx but
  the publisher expected `HttpResponse(status=403)` — publisher error handling
  never triggered

**Security bugs (CI/CD):**
- Expression injection via `${{ github.base_ref }}` in `tmac.yml` shell block
- `pypa/gh-action-pypi-publish@release/v1` unpinned (OIDC PyPI publishing)
- 10 additional GitHub Actions without SHA pinning

**Other bugs fixed:**
- `CIRunner._compute_exit_code` was inconsistent with `cli._exit_with_code`
- `HelmParser` used `TerraformEdgeExtractor` for K8s resources
- `DeltaScanner` read plan file twice (double error reporting)
- `SARIF informationUri` pointed to `github.com/tmac-security/tmac` (non-existent)
- `Bicep parser` computed dead `line_map` dict (double regex pass)
- `Anthropic provider` ignored `timeout` parameter
- `compose.py` docstring claimed volumes/networks are extracted (they're not)
- `src/tmac/__init__.py` had `__version__ = "1.0.0"` (frozen at initial commit)
- `cloudtrail.py` had bare `except Exception: pass` (silent false negatives)
- 30+ additional code quality fixes

### Added — 92 new tests (637 → 729 total)

- `test_cfn_parser.py` (25 tests): CloudFormationParser including the fixed
  `get_ignore_map()` and scanner integration with tmac:ignore
- `test_cli_commands.py` (49 tests): All CLI commands, every flag, exit codes,
  SARIF URI correctness
- `test_drift_detector.py` (18 tests): DriftDetector GHOST/ORPHAN/DRIFT detection

### Changed

- New logo: `images/tmac-second-logo.{png,jpeg}` — TMAC Threat Modeling as Code
  · AI Powered design. Used in README banner, GitHub Pages hero, VS Code Marketplace.
- VS Code extension: v0.3.1 → v0.3.2 (credential file protection, security improvements)

---

## [2.3.0] — "Mitla" — 2026-12-23

### Added — Helm Charts support + MCP runtime tools + multi-hop graph

#### `tmac helm` — Helm chart template scanning

```bash
pip install tmac-stride   # no extra deps needed
tmac helm --dir ./charts/my-app
tmac helm --dir ./charts --values prod-values.yaml --fail-on critical
```

A new `HelmParser` detects Helm charts by the presence of `Chart.yaml`.
Renders templates using the `helm` CLI (if available) or a built-in
Go template renderer, then applies all 85+ Kubernetes STRIDE rules.

Supported Go template patterns: variable substitution (`.Values.*`,
`.Release.*`, `.Chart.*`), `default`, `required`, `quote`, `if/else/end`,
`range/end`, `include`, `toYaml | nindent`, arbitrary `{{ }}` stripping.

#### `tmac_runtime_scan` and `tmac_drift_check` — MCP tools

Two new MCP server tools so Claude/Kiro/Cursor can scan live AWS infrastructure
and detect drift conversationally:

```
User:  "Scan my prod AWS account for security issues"
Agent: tmac_runtime_scan(profile="prod", region="us-east-1")

User:  "Has anyone changed security groups manually since last Terraform apply?"
Agent: tmac_drift_check(iac_dir="./infra", profile="prod", region="us-east-1")
```

#### Multi-hop graph A→B→C (`and_then` on `RelatedResourceCheck`)

`RelatedResourceCheck` gains an optional `and_then` field enabling N-hop rule
chains in YAML. The `Matcher._follow_chain()` method follows the chain recursively
(max 8 hops) and reports the terminal resource in the finding.

5 new 3-hop rules:
- `TMAC-AWS-CROSS3-ECS-TASK-ROLE-001` — ECS service → task def → IAM task role (wildcard)
- `TMAC-AWS-CROSS3-ECS-EXEC-ROLE-001` — ECS service → task def → IAM execution role (wildcard)
- `TMAC-AWS-CROSS3-ASG-LC-SG-SSH-001` — ASG → LaunchConfiguration → open SSH SG
- `TMAC-AWS-CROSS3-ASG-LC-SG-RDP-001` — ASG → LaunchConfiguration → open RDP SG
- `TMAC-AWS-CROSS3-ASG-LT-SG-SSH-001` — ASG → LaunchTemplate → open SSH SG

#### COMMANDS.md + EXAMPLES.md

New sections documenting `tmac aws-scan`, `tmac aws-drift`, `tmac aws-org`
and `tmac helm` with full option tables, examples, CI/CD YAML, and IAM policies.

### Changed

- Total rule count: **1,435 → 1,440** (5 new 3-hop cross-resource rules)
- `tmac helm` added to the CLI command table

---

## [2.2.0] — "Mitla" — 2026-12-23

### Added — AWS Runtime Scan (v1.7.0 / v2.3.0)

Three new CLI commands that connect to live AWS infrastructure via boto3,
apply the full 1,435+ STRIDE rule engine, and produce the same HTML/MD/SARIF
reports as the IaC scanners. This is the first STRIDE threat-modeling tool
to analyze real (live) cloud infrastructure, not just code.

#### `tmac aws-scan` — Live infrastructure scan

```bash
pip install tmac-stride[aws]
tmac aws-scan --profile prod --region us-east-1
tmac aws-scan --role-arn arn:aws:iam::123:role/TmacScanner --services ec2,rds
```

Scans 7 AWS services: EC2 (instances + security groups + subnets), S3 (buckets,
ACL, encryption, public access block), RDS, IAM (roles + policies + users),
Lambda, KMS (customer-managed keys), CloudTrail.

Detects resources created outside Terraform (via console, CLI, other tools)
that the IaC scanner can never see.

#### `tmac aws-drift` — Drift detection

```bash
tmac aws-drift --dir ./infra --profile prod
```

Compares IaC-declared Terraform resources against the live AWS state and reports:
- **DRIFT** — attribute changed in AWS but not in code (e.g. port 22 opened manually)
- **GHOST** — resource exists in AWS but not in any `.tf` file
- **ORPHAN** — resource in IaC but not found in AWS

#### `tmac aws-org` — Multi-account AWS Organization scan

```bash
tmac aws-org --profile management --role TmacScanner --regions us-east-1,eu-west-1
```

Discovers accounts via AWS Organizations API, assumes the specified role in each
account, and produces a consolidated report across the entire organization.

#### `src/tmac/runtime/` — New package

- `fetcher.py` — `RuntimeFetcher` orchestrator with per-service boto3 clients
- `drift.py` — `DriftDetector` with IaC parsing + AWS comparison + SECURITY_ATTRIBUTES map
- `models.py` — `RuntimeScanResult`, `DriftReport`, `DriftFinding`, `DriftKind`, `AttributeDiff`
- `services/ec2.py` — EC2 instances, security groups, subnets
- `services/s3.py` — S3 buckets with ACL, encryption, logging, public access block
- `services/rds.py` — RDS DB instances
- `services/iam.py` — IAM roles (inline + managed policies) and users
- `services/lambda_svc.py` — Lambda functions with VPC config and URL auth
- `services/kms.py` — Customer-managed KMS keys with rotation status
- `services/cloudtrail.py` — CloudTrail trails

**Install:** `pip install 'tmac-stride[aws]'` (boto3 is an optional dependency)

### Changed

- `pyproject.toml`: added `boto3 = ">=1.34,<2"` optional dependency + `[aws]` extra
- All version references bumped from 2.1.x → 2.2.0

---

## [2.1.0] — "Mitla" — 2026-12-23

### Added — v2.3.0 Dependency Graph + Cross-Resource Rules

- **HCL reference resolution + directed dependency graph** wired into the scan pipeline.
  `Scanner.run_scan()` now calls `GraphBuilder` after parsing all resources and passes
  the resulting `edge_index` and `resource_index` to the Matcher. The graph is built for
  every format; the `TerraformEdgeExtractor` resolves `${type.name.attr}` HCL interpolation
  strings to directed edges automatically.

- **`RelatedResourceCheck` model** (`src/tmac/models/rule.py`) — new optional field
  `related_check` on `ThreatRule` for expressing cross-resource conditions in YAML:
  ```yaml
  related_check:
    via_attribute: vpc_security_group_ids   # edge attribute on primary resource
    resource_type: aws_security_group       # expected type of referenced resource
    check:                                  # condition on referenced resource
      attribute: ingress.cidr_blocks
      condition: contains
      values: ["0.0.0.0/0"]
  ```

- **Graph-aware Matcher** — when a rule has `related_check`, the Matcher follows the
  edge index to the referenced resource and evaluates the secondary condition. If no
  related resource violates the condition, no finding is produced (safe by default).
  Single-resource rules are fully backward-compatible.

- **11 cross-resource STRIDE rules** (`src/tmac/rules/aws/threats_cross_resource.yaml`):
  - `TMAC-AWS-CROSS-EC2-SG-SSH-001` — EC2 exposed via open SSH security group
  - `TMAC-AWS-CROSS-EC2-SG-RDP-001` — EC2 exposed via open RDP security group
  - `TMAC-AWS-CROSS-EC2-SG-ALL-001` — EC2 exposed via allow-all security group
  - `TMAC-AWS-CROSS-RDS-SG-001` — RDS accessible via open security group
  - `TMAC-AWS-CROSS-RDS-SG-SSH-001` — RDS with open SSH in security group
  - `TMAC-AWS-CROSS-ALB-SG-HTTP-001` — ALB with HTTP allowed in security group
  - `TMAC-AWS-CROSS-LAMBDA-IAM-001` — Lambda with wildcard IAM execution role
  - `TMAC-AWS-CROSS-ECS-IAM-001` — ECS task with wildcard IAM task role
  - `TMAC-AWS-CROSS-S3-KMS-001` — S3 encrypted with KMS key without rotation
  - `TMAC-AWS-CROSS-ALB-S3-LOG-001` — ALB access log bucket is public
  - `TMAC-AWS-CROSS-CT-S3-001` — CloudTrail log bucket is public

- **`Finding.related_resource_type` / `related_resource_name`** — new optional fields
  surfacing which referenced resource triggered the cross-resource condition. Visible
  in all report formats.

- **GitHub Actions workflow for VS Code Marketplace** (`.github/workflows/publish-vscode.yml`)
  — triggered on `vscode-v*` tags or `workflow_dispatch`. Requires `VSCE_PAT` secret.

### Changed

- Total rule count: **1,412 → 1,423** (11 new cross-resource rules)

---

## [2.0.3] — "Mitla" — 2026-12-23

### Fixed

- **CI pipeline — `tmac diagram` invalid flag** — removed `--config /dev/null` from the
  `tmac diagram` step in `validate-examples.yml`. The `--config` flag is only valid on scan
  commands (`tmac scan`, `tmac cfn`, `tmac k8s`, etc.); `tmac diagram` does not parse a
  config file.

- **CI pipeline — SARIF upload errors** — added `hashFiles()` guards to all five
  `upload-sarif` steps. Steps are now skipped (instead of failing with "Path does not exist")
  when the corresponding `.sarif` file was not generated. Removed `--quiet` from SARIF-
  generating scan steps so parse/scan errors are visible in the job log.

### Changed

- **`action.yml` Marketplace preparation** — removed the invalid `permissions:` key
  (not supported in action metadata files; only valid in workflow files). Description
  shortened to 120 characters for optimal GitHub Marketplace search display.

- **Repo cleanup** — removed redundant generated artifacts that were tracked in git:
  `examples/demo/arch.{dot,drawio,svg}`, `examples/demo/report.html`,
  `examples/demo/report_nodiag.md`, `examples/ecommerce/arch_grouped.mmd`.
  Updated `.gitignore` to prevent re-introduction.

---

## [2.0.2] — "Mitla" — 2026-12-23

### Fixed

- **pip extras now work correctly** — `pip install "tmac-stride[mcp]"` now installs the `mcp<2`
  package as expected. Poetry `[tool.poetry.group.*.dependencies]` entries are not exposed as
  wheel extras; moved `mcp`, `openai`, and `anthropic` to `[tool.poetry.dependencies]` as
  `optional = true` so they appear as `Provides-Extra` / `Requires-Dist` in the wheel metadata.

- **CI pipeline stability** — `validate-examples.yml` now uses `--no-cache-dir --upgrade` on
  pip installs, `--config /dev/null` to skip the workspace `.tmac.yaml` on CI runners,
  and `|| true` on all scan commands that intentionally scan insecure example infrastructure.

---

## [2.0.1] — "Mitla" — 2026-12-23

### Added

- **Example infrastructure for all 5 IaC formats** — `examples/kubernetes/`,
  `examples/cloudformation/`, `examples/bicep/`, `examples/compose/` with intentionally
  insecure resources (27–46 findings each) and secure variants that pass Critical/High rules.
- **`validate-examples.yml`** — CI pipeline that installs `tmac-stride` from PyPI,
  scans all example directories, tests MCP tools, tests `tmac cfn-plan`, and uploads SARIF
  to Code Scanning.

---


### Added

- **Multi-format support** — TMAC now covers 5 IaC formats with a pluggable parser architecture:
  - `tmac cfn` — AWS CloudFormation (YAML/JSON): 107+ STRIDE rules, 32 services
  - `tmac k8s` — Kubernetes: 85 STRIDE rules (OWASP K8s Top 10, CNCF, NCC threat model)
  - `tmac bicep` — Azure Bicep/ARM: 88 STRIDE rules, 24 Azure services (AKS, Storage, NSG, Key Vault, SQL, App Service, Redis, App Gateway, API Management, etc.)
  - `tmac compose` — Docker Compose: 37 STRIDE rules (OWASP Docker Security Cheat Sheet + CIS Docker Benchmark)
  - OpenTofu support: `.tofu` files parsed alongside `.tf`
- **`tmac ci --format all`** — the CI agent now detects changed IaC files for all 5 formats in a single PR diff, routes each file to the right parser, merges all findings, and posts one unified PR comment. Replaces per-format subcommand dispatch in `entrypoint.sh`.
- **`tmac diagram --iac-format`** — the diagram command now supports all 5 formats. Format-specific edge extractors detect cross-resource dependencies: `Ref`/`GetAtt` for CFN, `serviceAccountName`/`volumes`/`roleRef` for K8s, `dependsOn` for Bicep, `depends_on`/`volumes_from` for Compose.
- **VSCode Extension v0.2.0** — extension now triggers on all supported IaC file types: `.tf`, `.yaml`/`.yml` (K8s + CFN), `.bicep`, `docker-compose.yml`. Uses `detectFormatsForFile()` to select the right `tmac <format>` command per saved file. Runs multiple parsers in parallel for ambiguous `.yaml` files.
- **Pre-commit hooks for all formats** — `.pre-commit-hooks.yaml` now defines 5 hooks: `tmac`, `tmac-cfn`, `tmac-k8s`, `tmac-bicep`, `tmac-compose`. Each hook is skipped when no matching staged files are present.
- **GitHub Action improvements** — `format: all` default scans every IaC format automatically; added `version`, `python-version` inputs; `outputs.report-path`, `outputs.findings-count` exposed; action installs `tmac-stride` from PyPI.
- **1,325+ total STRIDE rules** — 1,072 Terraform + 107 CloudFormation + 85 Kubernetes + 88 Azure + 37 Docker Compose.

### Fixed

- **`python-hcl2` upgraded to `>=8.1.4,<9`** — 4.x rejected valid modern HCL (e.g. a conditional expression inside an object followed by more keys), causing `tmac scan` to exit 3 on real-world modules like `terraform-aws-eks`.
- **Engine: resolve paths through nested block lists** — `rule.apply_server_side_encryption_by_default.sse_algorithm` paths now correctly descend through nested HCL block-list levels (removed 6 false positives).
- **`not_regex` condition** — 4 rules used it while the engine always returned `False`; now works correctly.
- **`regex`/`not_regex` on lists** — evaluator now applies any-semantics for string lists (e.g. `volumes`, `ports`, `cap_add`), enabling correct firing for Docker Compose and Kubernetes rules.
- **`datetime.utcnow()` deprecation** — replaced with `datetime.now(timezone.utc)` throughout; eliminates 824 DeprecationWarnings in the test suite.
- **PR comment file links** — links now point to the PR head ref (not the default branch), preventing 404s. Table cells escape untrusted resource names.
- **Report artifact always written locally** — the report file is now always written even when no CI token is present.
- **Package renamed `tmac` → `tmac-stride`** — the name `tmac` on PyPI was taken by an unrelated package; the CLI command and Python module name (`import tmac`) are unchanged.

### Changed

- **`requirements.txt` pinned** — regenerated by `pip-compile` with exact `==` versions for all transitive dependencies. `requirements.in` and `requirements-dev.in` added as source files.
- **`discover_files()`** extracted as a module-level function in `scanner.py`; shared by `Scanner` and `DiagramService` for consistent file discovery across all parsers.
- **`DiagramService` now injectable** — accepts `parser` and `iac_format` parameters; uses `discover_files()` for format-agnostic file discovery.
- **GitHub Actions versions** bumped to latest (SHA-pinned): `actions/checkout@v7.0.1`, `actions/setup-python@v7.0.0`, `actions/upload-artifact@v7.0.2`.

---

## [1.6.0] — "Ixtla" — 2026-07-09

### Added

- **`tmac ci` subcommand**: new CLI command that orchestrates the complete CI/CD flow: detects changed `.tf` files between two git refs → scans only those files → writes the report artifact → formats a narrative comment → publishes it on the GitHub or GitLab PR/MR.
- **`src/tmac/ci/` package**: new CI layer package with the following modules:
  - `git_diff.py`: `changed_tf_files(base_ref, head_ref)` + `GitRefError` to detect which `.tf` files changed between two refs.
  - `secrets.py`: `read_token()` reads `GITHUB_TOKEN` / `CI_JOB_TOKEN` / `TMAC_TOKEN` from the environment; `redact(text)` replaces any token occurrence in output strings with `***REDACTED***`.
  - `comment.py`: `CommentFormatter.format()` renders the idempotent Markdown comment with the MARKER, executive summary, severity breakdown, **collapsible findings grouped by severity** (via `<details>/<summary>`), file:line links to GitHub, `BLOCKED/WARNING/APPROVED` badge, and artifact reference. Supports intelligent size-based truncation.
  - `publisher.py`: `GitHubCommentPublisher` and `GitLabCommentPublisher` with idempotent find-or-update behavior through an injectable `HttpTransport`.
  - `runner.py`: `CIRunner.run()` orchestrates the complete flow. Handles `PublishError`, `PublishPermissionError`, and `NoPullRequestContext` without altering the findings-based exit code. Always writes the report artifact locally regardless of token presence.
- **`action.yml`**: official composite GitHub Action with inputs `dir`, `fail-on`, `delta-only`, `comment`, `report-format`, `output`; permissions limited to `pull-requests: write, contents: read`; artifact uploaded with `if: always()`.
- **`ci/github/entrypoint.sh`**: Action entrypoint; validates inputs (invalid values → descriptive error + exit 3), maps flags, publishes comment only on `pull_request` events, propagates the `tmac ci` exit code unchanged.
- **`ci/gitlab/tmac.gitlab-ci.yml`**: includable GitLab CI template with `TMAC_DIR/FAIL_ON/DELTA_ONLY/COMMENT` variables, `artifacts: when: always`, `rules:` that gate comments to `merge_request_event`.
- **`.github/workflows/tmac.yml`**: ready-to-use GitHub Actions workflow for the repo itself — triggers on PRs with `.tf` changes.
- **`Dockerfile`**: official image based on `python:3.11-slim`, `ENTRYPOINT ["tmac"]`, non-root user.
- **`.pre-commit-hooks.yaml`**: hook `id: tmac` running `tmac scan` against staged `.tf` files; automatically skipped when no `.tf` files are staged.
- **`Scanner.include_paths`**: new optional parameter in `Scanner.run_scan()` to restrict analysis to a subset of paths — fully backward-compatible (default `None`).
- **Tests**: `tests/property/test_ci_properties.py` with Properties 5–19 from the design; `tests/test_distribution_artifacts.py` with 28 configuration smoke tests; `tests/test_integration_distribution.py` with pre-commit and Docker integration tests.
- **`pyproject.toml`**: version bumped to `1.6.0`; `ScanMetadata.version` updated to `"1.6.0"`.

### Changed

- **`src/tmac/cli.py`**: added the `ci` subcommand; `@click.version_option` updated to `"1.6.0"`.
- **`src/tmac/scanner.py`**: added `include_paths: Optional[List[str]] = None` to `run_scan()`.
- **`src/tmac/ci/runner.py`**: report artifact is now always written locally even when token is absent (previously skipped); only the remote upload is skipped.
- **`src/tmac/ci/comment.py`**: findings table replaced with collapsible `<details>/<summary>` sections grouped by severity; `Action` column replaced with `File` column showing `file:line` with direct GitHub links.
- **`DOCS/ARCHITECTURE.md`**: updated to reflect the new `src/tmac/ci/` package and distribution artifacts.
- **`CONTRIBUTING.md`**: corrected repo URL to `MoisesTapia/tmac-ai`.

---

## [1.1.0] — "Ixtla" — 2026-03-16

### Added

- **`src/tmac/delta/models.py`**: New Pydantic models `PlannedChange`, `ChangeAction`, `DeltaFinding` (extends `Finding`), and `DeltaScanResult` (extends `ScanResult`) to represent planned changes and delta findings.
- **`src/tmac/parsers/tfplan.py`**: New `TfplanParser` that implements `BaseParser` and parses the output of `terraform show -json`, extracting `PlannedChange[]` with correct `before`/`after` semantics per action (`create`, `update`, `delete`, `replace`, `no-op`).
- **`src/tmac/delta/scanner.py`**: New `DeltaScanner` that orchestrates the delta analysis pipeline: `TfplanParser → RuleLoader → Evaluator → DeltaScanResult`. Reuses `RuleLoader` and `Evaluator` from v1.0.0 without modifications. Raises `DeltaScanError` on invalid files.
- **`tmac plan` subcommand**: New CLI subcommand with the mandatory `--plan-file` flag and the same output flags as `tmac scan` (`--report`, `--output`, `--rules-dir`, `--fail-on`, `--quiet`, `--no-color`, `--verbose`). Exit codes: `0` (no Critical/High), `1` (Critical), `2` (High without Critical), `3` (error).
- **`src/tmac/templates/report_delta.html.j2`**: HTML template with a `delta-summary` section that shows `findings_introduced`, `findings_resolved`, and net `RiskDelta`, with badges per change type (`NEW`, `MODIFIED`, `REMOVED`).
- **`src/tmac/templates/report_delta.md.j2`**: Markdown template with an executive summary and a delta table with columns: Action, Resource, Rule, Severity, STRIDE, Change description.
- **`tests/unit/test_tfplan_parser.py`**: Unit tests for the `TfplanParser` covering parsing by action, `address` extraction, error handling, and property-based tests (Properties 1–5).
- **`tests/unit/test_delta_scanner.py`**: Unit tests for the `DeltaScanner` covering classification of introduced/resolved threats, counts, `ignore_map`, and property-based tests (Properties 7–10, 12–13).
- **`tests/integration/test_plan_cli.py`**: End-to-end integration tests with `CliRunner` for exit codes, report formats, flags, and a non-regression test for `tmac scan`.
- **`tests/property/test_delta_properties.py`**: 18 property-based tests with Hypothesis (`@settings(max_examples=100)`) covering all the correctness properties of the design.
- **`tests/fixtures/plans/`**: `tfplan.json` fixtures for the four scenarios: `create_with_threat.json`, `update_secure_to_insecure.json`, `update_insecure_to_secure.json`, `delete_with_threat.json`, `clean_plan.json`, `mixed_plan.json`.

### Changed

- **`src/tmac/reporters/html.py`**: `HTMLReporter.generate()` detects `DeltaScanResult` via duck-typing and uses `report_delta.html.j2`; v1.0.0 behavior unchanged for a normal `ScanResult`.
- **`src/tmac/reporters/markdown.py`**: `MarkdownReporter.generate()` detects `DeltaScanResult` via duck-typing and uses `report_delta.md.j2`; v1.0.0 behavior unchanged for a normal `ScanResult`.
- **`src/tmac/reporters/json_report.py`**: `JSONReporter.generate()` adds a `properties` field with `changeAction`, `valueBefore`, `valueAfter` in each SARIF `result` when the finding is a `DeltaFinding`; v1.0.0 behavior unchanged for a normal `Finding`.
- **`src/tmac/cli.py`**: Added the `plan` subcommand; the existing `scan` subcommand was not modified (full backward compatibility).
- **`README.md`**: Documented the `tmac plan` subcommand, an integration example in GitHub Actions, and a differentiating section vs full-state analysis tools.

---

## [1.0.0] — "Ixtla" — 2026-03-14

### Added

- **`src/tmac/scanner.py`**: New orchestrator module `Scanner` with a `run_scan()` method that encapsulates the complete pipeline (parsing → rule loading → matching → statistics). Complies with SRP: the CLI only handles presentation and exit codes.
- **`ScanError`**: Internal exception raised by `Scanner` on inaccessible directories or invalid configuration; the CLI catches it and returns exit code `3`.
- **`Finding.tags`**: `List[str]` field defaulting to an empty list, propagated from `ThreatRule.tags`.
- **`ScanResult.files_scanned`**: `int` field with the number of `.tf` files processed in the scan.
- **`ScanResult.rules_loaded`**: `int` field with the number of rules loaded from the YAML files.
- **`ResourceModel.to_dict()`**: Serialization method that returns `model_dump()` to ease debugging and reports.
- **`--exclude` / `-e` flag**: Accepts repeatable glob patterns to exclude files and directories from the scan.
- **`--no-color` flag**: Disables ANSI escape sequences in the terminal output.
- **`--verbose` / `-v` flag**: Enables DEBUG-level logging with details of discovered files, loaded rules, and evaluated conditions.
- **Exit code `2`**: Returned when `High` findings are detected but none `Critical`.
- **Exit code `3`**: Returned on execution errors (inaccessible directory, invalid config, parsing error).
- **Schema validation in `RuleLoader`**: Mandatory `version` and `rules` fields in YAML files; mandatory `id`, `name`, `resource_type`, `check`, `severity`, `stride` fields in each rule.
- **Schema validation in `load_config()`**: Allowed keys `scan` and `report`; type validation for `scan.exclude` and `report.format`; `ConfigError` on YAML with invalid syntax.
- **JSONReporter with SARIF 2.1.0 schema**: Output with `version`, `$schema`, `runs`, `tool.driver` (with `name`, `version`, `informationUri`, `rules`), and `results` (with `ruleId`, `level`, `message`, `locations`) fields.
- **SARIF severity mapping**: `Critical`/`High` → `error`, `Medium` → `warning`, `Low` → `note`, `Info` → `none`.
- **`tests/conftest.py`**: Shared fixtures `sample_finding`, `sample_scan_result`, `sample_rule`, `sample_resource`, `fixtures_path`.
- **`tests/fixtures/`**: 22 positive and negative `.tf` files for the 10 base rules, plus `sg_multi_ingress.tf` and `tmac_ignore_examples.tf`.
- **`tests/unit/`**: Unit tests for all modules: `test_models.py`, `test_reporters.py`, `test_rule_loader.py`, `test_evaluator.py`, `test_parser.py`, `test_config.py`, `test_scanner.py`.
- **`tests/integration/`**: End-to-end tests with `CliRunner`: `test_cli.py` and `test_rules.py` (parametrized per rule).
- **Property-based tests with Hypothesis**: 19 correctness properties verified with `@settings(max_examples=100)`.
- **`CHANGELOG.md`**: This file.
- **`CONTRIBUTING.md`**: Guide for contributors.

### Fixed

- **Typo `{% elief %}` → `{% elif %}`** in `src/tmac/templates/report.md.j2` that caused a rendering error in the Markdown report.
- **Iteration of `finding.stride` in the HTML template**: Normalized to a list before iterating STRIDE badges; if `stride` is a string, it is wrapped in a list.
- **`Evaluator._get_attribute_value`**: Now iterates over all elements of a list of blocks (e.g., multiple `ingress` rules in a Security Group) instead of only the first, eliminating false negatives.
- **`RuleLoader`**: Replaced all `print()` calls with structured `logging` calls.
- **`TerraformParser`**: Implemented `_prescan()` that extracts `line_map` and `ignore_map` in a single read of the file, assigning the correct `line_number` to each `ResourceModel`.
- **`tmac:ignore[RULE-ID]`**: Support for exclusion by specific Rule ID, multiple consecutive IDs, and comments on the same line as the `resource` block.
- **`Matcher`**: Propagates `tags` from `ThreatRule` to the produced `Finding`.
- **CLI**: Replaced the hardcoded `.terraform` filter with the configurable `--exclude` mechanism.

### Changed

- **`cli.py`**: Refactored to delegate the pipeline to the `Scanner`; the `scan()` function reduced to ≤30 effective lines of code.
- **Exit codes**: Redefined per PRD FR-006: `0` (no Critical/High), `1` (Critical), `2` (High without Critical), `3` (execution error). Exit code `2` no longer means "generic warning".
- **`RuleLoader`**: Uses `logging` instead of `print()` for all warning and error messages.
- **`README.md`**: Updated with Python 3.10+ as a requirement, correct exit codes, rule schema with `TMAC-AWS-{SERVICE}-{NNN}` IDs, a complete table of CLI flags, and CI/CD examples for GitHub Actions and GitLab CI.

---

## [Unreleased]

### Added

- **`tmac diagram`**: New command that reads all the Terraform code in a repo, builds the dependency graph between resources (from the `${type.name.attribute}` references), and generates an architecture diagram.
- **`src/tmac/graph/` module**: `GraphBuilder` (edge extraction), `filters` (hide plumbing resources with transitive reconnection), `grouping` (group by microservice), `metadata` (configuration extraction), and `diagrams` (renderers).
- **Diagram formats**: `mermaid`, `dot` (Graphviz), `drawio` (editable XML), and `png`/`svg`/`pdf` images (via Graphviz).
- **`--simplify` / `-s` flag** of `tmac diagram`: hides plumbing resources (IAM, permissions, policies, stages) while preserving real connectivity.
- **`--group` / `-g` flag** of `tmac diagram`: groups resources by microservice into subgraphs/clusters.
- **`--exclude-type` flag** of `tmac diagram`: hides arbitrary resource types (repeatable).
- **`--metadata` flag** of `tmac diagram`: generates `tmac-metadata.md`/`.json` with the configuration of each resource (security attributes, configuration, connections, nested blocks, and satellite resources) to support threat modeling.
- **`--diagram` flag** of `tmac scan`: embeds the simplified Mermaid diagram in the HTML and Markdown reports.
- **`src/tmac/rules/aws/security_attrs.yaml`**: curated and editable layer of security-relevant attributes per resource type, plus satellite resources (e.g., `aws_flow_log` → "VPC Flow Logs").
- **`examples/ecommerce/`**: example serverless architecture (API Gateway → Lambda → DynamoDB, EventBridge, SQS) to try out the tool.
- **Tests**: `test_graph.py`, `test_filters.py`, `test_grouping.py`, `test_metadata.py`.
- **8 new security rules** in `src/tmac/rules/aws/threats.yaml`:
  - `TMAC-AWS-AURORA-002`: Aurora cluster with `storage_encrypted = false`.
  - `TMAC-AWS-AURORA-003`: Aurora cluster with `master_password` in cleartext.
  - `TMAC-AWS-KDF-001`: Kinesis Firehose without `server_side_encryption`.
  - `TMAC-AWS-RDSPROXY-001`: RDS Proxy without `require_tls`.
  - `TMAC-AWS-CB-001`: CodeBuild in `privileged_mode`.
  - `TMAC-AWS-LB-003`: Load Balancer exposed to the internet (`internal = false`).
  - `TMAC-AWS-EB-002`: Elastic Beanstalk without log streaming to CloudWatch.
  - `TMAC-AWS-FIREHOSE-002`: Firehose without `kms_key_arn` on delivery to S3.
- **`examples/enterprise/`**: multi-AZ and multi-region enterprise architecture (VPC, ALB+WAF, Auto Scaling, Aurora Serverless, RDS Proxy, Cognito, DevOps, VPC endpoints, Kinesis/S3/Glacier, Pinpoint, Route53 failover, CloudTrail, warm standby) for large-scale testing.
- **`src/tmac/rules/aws/threats_extended.yaml`**: extended rule catalog that brings it to **a minimum of 8 rules for each resource type** present in the examples (~520 rules in total). Covers VPC, subnets, security groups, ALB/listener/target group, WAF, ACM, VPC endpoints, flow logs, launch templates, ASG, Aurora/RDS, RDS Proxy, IAM roles/policies, KMS, Secrets Manager, Cognito (pool/client/domain), ECR, Elastic Beanstalk, CloudTrail, CloudWatch logs/alarms, AWS Config, CodeBuild/CodeCommit/CodePipeline/CodeDeploy, Kinesis Firehose, S3 (bucket/SSE/lifecycle/website), Pinpoint, QuickSight, Route53 (zone/record), and structural resources (NAT, EIP, IGW, KMS alias, instance profile, route tables, etc.).
- **`RuleLoader`**: now loads all `threats*.yaml` files in the rules directory, allowing rules to be organized across multiple files.
- **`DOCS/COMMANDS.md`**: complete reference for the `scan`, `plan`, and `diagram` commands (options, examples, exit codes).
- **`DOCS/RULES.md`**: complete catalog of the 520+ rules, grouped by service and severity (generated from the real catalog).

### Changed

- **`README.md`**: updated the features section (520+ rules, 105 resource types, `diagram` command), added documentation, included examples, and rule catalog sections; replaced the v1.0.0 "included rules" table with a summary of the current catalog.
- **`tests/integration/test_plan_cli.py`**: the `test_scan_command_unaffected_by_v110_modules` test now validates that the v1.0.0 baseline detections are still present (subset) instead of requiring an exact count, making it robust to the addition of rules.
- **`.gitignore`**: ignores generated artifacts (`tmac-diagram.*`, `tmac-metadata.*`, `tmac-delta-report.*`) and the local `.kiro/` folder.

### Removed

- **`.kiro/`**: no longer versioned in any remote branches (remains only locally).
- Loose generated artifacts from the repository (`arch.png`, `tmac-diagram.mmd`, `tmac-metadata.md`, `tmac-delta-report.md`).

### Planned

- v1.2.0: Support for AWS CloudFormation templates.

---

[1.6.0]: https://github.com/MoisesTapia/tmac-ai/releases/tag/v1.6.0
[1.1.0]: https://github.com/MoisesTapia/tmac-ai/releases/tag/v1.1.0
[1.0.0]: https://github.com/MoisesTapia/tmac-ai/releases/tag/v1.0.0
[Unreleased]: https://github.com/MoisesTapia/tmac-ai/compare/v2.0.0...HEAD
