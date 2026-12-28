# Architecture — TMAC v2.5.1 "Monte Albán"

## Project layout

```
src/tmac/
├── cli.py              # CLI (Click) — scan, cfn, k8s, bicep, compose,
│                       #               plan, cfn-plan, ci, diagram subcommands
├── scanner.py          # Scan pipeline orchestrator — format-agnostic since v1.5.0
│                       # Scanner(parser=...) accepts any BaseParser
│                       # discover_files() shared with DiagramService
├── cfn_plan.py         # CFNPlanScanner — CloudFormation change set risk delta (v2.4.0)
├── config.py           # .tmac.yaml loading and validation
│
├── models/             # Pydantic models
│   ├── finding.py      # Finding, ScanResult, ScanStatistics, ScanMetadata, ScanIssue
│   └── resource.py     # ResourceModel, IgnoreMap, is_unresolved_reference()
│
├── parsers/            # Pluggable parser layer (v1.5.0+)
│   ├── base.py         # BaseParser ABC — file_patterns, can_parse(), parse(), parse_strict()
│   ├── terraform.py    # TerraformParser: *.tf, *.tofu — hcl2 8.x + SerializationOptions
│   ├── tfplan.py       # TfplanParser: terraform show -json output
│   ├── cloudformation.py  # CloudFormationParser: *.yaml, *.json, *.template
│   ├── kubernetes.py   # KubernetesParser: *.yaml, *.yml — multi-doc, pod spec hoisting
│   ├── bicep.py        # BicepParser: *.bicep + ARM JSON — custom tokenizer
│   └── compose.py      # DockerComposeParser: docker-compose.yml, compose.yaml
│
├── delta/              # Terraform plan risk delta
│   ├── models.py       # PlannedChange, ChangeAction, DeltaFinding, DeltaScanResult
│   └── scanner.py      # DeltaScanner: tfplan.json → risk delta
│
├── engine/
│   ├── rule_loader.py  # RuleLoader — loads all formats (aws/, cfn/, k8s/, azure/, compose/)
│   ├── evaluator.py    # Evaluator — _collect() for nested blocks, not_regex, EdgeExtractors
│   ├── matcher.py      # Matcher — ignore_map, any-semantics for lists
│   ├── severity.py     # SEVERITY_LEVELS, filter_by_min_severity()
│   └── rule_loader.py  # Discovers rules across all 5 format directories
│
├── rules/              # YAML rule catalogs (1,412+ rules)
│   ├── aws/            # Terraform: threats.yaml + threats_extended.yaml + security_attrs.yaml
│   ├── cfn/            # CloudFormation: threats.yaml (107 rules, 32 services)
│   ├── k8s/            # Kubernetes: threats.yaml (85 rules, OWASP K8s Top 10)
│   ├── azure/          # Azure Bicep/ARM: threats.yaml (88 rules, 24 services)
│   └── compose/        # Docker Compose: threats.yaml (60 rules, CIS Docker Benchmark)
│
├── graph/              # Architecture diagram subsystem
│   ├── builder.py      # GraphBuilder + EdgeExtractor protocol + 5 format implementations
│   │                   # TerraformEdgeExtractor, CloudFormationEdgeExtractor,
│   │                   # KubernetesEdgeExtractor, BicepEdgeExtractor, ComposeEdgeExtractor
│   ├── service.py      # DiagramService(parser, iac_format) — format-agnostic since v2.4.0
│   ├── diagrams.py     # MermaidRenderer, DotRenderer, DrawioRenderer + render_image()
│   ├── filters.py      # filter_graph(), DEFAULT_NOISE_TYPES
│   ├── grouping.py     # group_by_name() heuristic
│   └── metadata.py     # MetadataExtractor, ResourceMetadata
│
├── reporters/          # Output formatters
│   ├── __init__.py     # get_reporter() factory
│   ├── base.py         # BaseReporter ABC
│   ├── html.py         # HTMLReporter — Jinja2, embeds Mermaid diagrams
│   ├── json_report.py  # JSONReporter — SARIF 2.1.0
│   └── markdown.py     # MarkdownReporter
│
├── templates/          # Jinja2 templates
│   ├── report.html.j2, report.md.j2         # Scan reports
│   └── report_delta.html.j2, report_delta.md.j2  # Delta reports
│
├── ci/                 # CI/CD layer
│   ├── git_diff.py     # FORMAT_PATTERNS, changed_tf_files(), changed_iac_files_by_format()
│   ├── secrets.py      # read_token(), redact()
│   ├── comment.py      # CommentFormatter — collapsible Markdown PR comment
│   ├── publisher.py    # GitHubCommentPublisher, GitLabCommentPublisher
│   └── runner.py       # CIRunner(iac_format) — multi-format orchestration
│
└── mcp/                # MCP Server (v2.4.0)
    ├── __init__.py
    ├── __main__.py     # python -m tmac.mcp entry point
    └── server.py       # 7 MCP tools: tmac_scan, tmac_summary, tmac_get_findings,
                        #   tmac_explain, tmac_list_rules, tmac_diagram, tmac_plan

scripts/
└── generate_rules_doc.py   # Generates DOCS/RULES.md from YAML rule files

ci/
├── github/entrypoint.sh    # GitHub Action — dispatches tmac ci --format
└── gitlab/tmac.gitlab-ci.yml

action.yml              # GitHub Marketplace action (format: all default)
Dockerfile
.pre-commit-hooks.yaml  # 5 hooks: tmac, tmac-cfn, tmac-k8s, tmac-bicep, tmac-compose
```

---

## Architecture overview

```
Entry points
  action.yml + entrypoint.sh  ─┐
  tmac.gitlab-ci.yml          ─┤─→  tmac ci --format all  ─→  CIRunner(iac_format)
  .pre-commit-hooks.yaml      ─┘                                      │
  python -m tmac.mcp          ─────────────────────────────→  MCP Server (FastMCP)
                                                                       │
                               tmac scan|cfn|k8s|bicep|compose         │
                               tmac plan (Terraform delta)             │
                               tmac cfn-plan (CFN change set delta)    │
                                        │                              │
                               Scanner(parser=P)              All use the same:
                               CFNPlanScanner                   ├─ RuleLoader (all 5 dirs)
                               DeltaScanner                     ├─ Matcher + Evaluator
                                        │                        ├─ Reporters (HTML/MD/SARIF)
                               Parsers (pluggable)               └─ DiagramService(parser, fmt)
                               ├─ TerraformParser
                               ├─ CloudFormationParser
                               ├─ KubernetesParser
                               ├─ BicepParser
                               └─ DockerComposeParser
```

---

## Pluggable Parser Architecture (v1.5.0+)

The key architectural change that enables multi-format support. `Scanner` accepts any `BaseParser` instance:

```python
class BaseParser(ABC):
    file_patterns: tuple = ("*",)          # glob patterns for file discovery
    def can_parse(self, file_path) -> bool  # content-based detection
    def parse(self, file_path)             # returns [] on error
    def parse_strict(self, file_path)      # raises ParseError on error
    def get_ignore_map(self, file_path)    # per-resource suppression map

class Scanner:
    def __init__(self, parser: BaseParser | None = None):
        self._parser = parser or TerraformParser()  # default = Terraform
```

`discover_files()` is a module-level function (not a method) so both `Scanner` and `DiagramService` share the same file discovery logic — consistent behavior across all formats.

---

## Multi-format CI Pipeline (v1.6.0+)

`tmac ci --format all` auto-detects all changed IaC files in the PR diff:

```
FORMAT_PATTERNS = {
    "terraform": ("*.tf", "*.tofu"),
    "cfn":       ("*.yaml", "*.yml", "*.json", "*.template"),
    "k8s":       ("*.yaml", "*.yml"),
    "bicep":     ("*.bicep", "*.json", "*.jsonc"),
    "compose":   ("docker-compose.yml", "compose.yaml", ...),
}

CIRunner._run_all_formats():
  for fmt in ["terraform", "cfn", "k8s", "bicep", "compose"]:
    changed = changed_tf_files(base, head, pattern=FORMAT_PATTERNS[fmt])
    result  = Scanner(parser=_parser_for_format(fmt)).run_scan(include_paths=changed)
    all_findings.extend(result.findings)
  → merge into one ScanResult → one PR comment
```

---

## EdgeExtractor protocol (v2.4.0)

The `tmac diagram` command now supports all 5 formats. Format-specific edge detection:

```python
class EdgeExtractor(ABC):
    def extract_edges(self, resource, valid_ids) -> Set[Tuple[ref_id, attr_name]]

class TerraformEdgeExtractor:   # HCL interpolation regex: ${type.name.*}
class CloudFormationEdgeExtractor:  # {"Ref": "LogicalId"}, {"Fn::GetAtt": [...]}
class KubernetesEdgeExtractor:  # serviceAccountName, volumes.configMap, roleRef, ...
class BicepEdgeExtractor:       # dependsOn arrays, ARM resource attribute scanning
class ComposeEdgeExtractor:     # depends_on (list/dict), volumes_from, network_mode
```

`GraphBuilder.build(resources, edge_extractor=None)` accepts an optional extractor —
default is `TerraformEdgeExtractor` for backward compatibility.

---

## CloudFormation Change Set Risk Delta (v2.4.0)

`tmac cfn-plan` is the CloudFormation equivalent of `tmac plan`:

```
CFNPlanScanner.run(change_set_file, template_file):
  1. Parse change set JSON (describe-change-set output)
  2. Extract Added/Modified/Removed ResourceChange entries
  3. Parse template with CloudFormationParser → all ResourceModels
  4. Filter: only Added/Modified resources → scan with CFN rules
  5. Also scan Removed resources → count as resolved
  → CFNPlanResult(introduced=N, resolved=M, net=N-M)
```

---

## MCP Server (v2.4.0)

Exposes the TMAC engine as 7 Model Context Protocol tools via FastMCP:

```python
@mcp.tool()
def tmac_scan(directory, iac_format, fail_on, exclude) → JSON
def tmac_summary(directory, iac_format)                → JSON
def tmac_get_findings(directory, iac_format, severity, rule_id, ...) → JSON
def tmac_explain(rule_id)                              → JSON
def tmac_list_rules(service, severity, stride, iac_format, limit) → JSON
def tmac_diagram(directory, iac_format, diagram_format, simplify) → JSON
def tmac_plan(plan_file, fail_on)                      → JSON
```

Compatible with Claude Desktop, Kiro, Cursor, and any MCP client. Runs as stdio server: `python -m tmac.mcp`.

---

## IaC Format — Scan modes comparison

| Command | Formats | Delta | PR comment | Diagram | Rules |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `tmac scan` | Terraform | ❌ full | via `tmac ci` | ✅ `--diagram` | 1,072 |
| `tmac cfn` | CloudFormation | ❌ full | via `tmac ci` | ✅ `--diagram` | 107 |
| `tmac k8s` | Kubernetes | ❌ full | via `tmac ci` | ✅ `--diagram` | 85 |
| `tmac bicep` | Azure Bicep/ARM | ❌ full | via `tmac ci` | ✅ `--diagram` | 88 |
| `tmac compose` | Docker Compose | ❌ full | via `tmac ci` | ✅ `--diagram` | 60 |
| `tmac plan` | Terraform | ✅ tfplan.json | via `tmac ci` | ❌ | 1,072 |
| `tmac cfn-plan` | CloudFormation | ✅ change set | ❌ manual | ❌ | 107 |
| `tmac ci --format all` | All 5 | ✅ git diff | ✅ auto | ❌ | 1,412 |

---

## Evaluator engine

The rule evaluator supports 10 condition operators:

| Condition | Behavior |
| :--- | :--- |
| `equals` | attribute ∈ expected values |
| `not_equals` | attribute ∉ expected values |
| `in` | attribute ∈ expected values (alias) |
| `not_in` | attribute ∉ expected values |
| `contains` | list/string contains expected value |
| `not_contains` | whole-collection check: list doesn't contain value |
| `regex` | regex matches attribute; **any-semantics for string lists** |
| `not_regex` | regex doesn't match; **any-semantics for string lists** |
| `exists` | attribute is not None |
| `not_exists` | attribute is None |

The `_collect()` helper enables `regex` and `not_regex` to traverse **arbitrarily nested HCL block lists** (e.g. `rule.apply_server_side_encryption_by_default.sse_algorithm`). For string lists (`volumes`, `ports`, `cap_add`), both regex operators apply **any-semantics** — the rule fires if any element in the list matches.

---

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No findings at or above the configured threshold |
| `1` | Critical findings |
| `2` | High findings (no Critical) |
| `3` | Execution error (bad config, unreadable files, invalid rules) |

Consistent across all scan commands, `plan`, `cfn-plan`, `ci`, and the Docker container.

---

## STRIDE framework

All 1,412 rules are tagged with one of the six STRIDE categories:

| Category | What it detects |
| :--- | :--- |
| **Spoofing** | Missing authentication, anonymous access, weak identity |
| **Tampering** | Missing integrity controls, public write access, unencrypted transit |
| **Repudiation** | Disabled logging, missing audit trails, no deletion protection |
| **Information Disclosure** | Public buckets, plaintext secrets, unencrypted storage |
| **Denial of Service** | No resource limits, missing backups, single points of failure |
| **Elevation of Privilege** | Privileged containers, wildcard IAM, excessive RBAC permissions |

See [aws_stride_mapping.md](aws_stride_mapping.md) for the AWS-specific mapping.
