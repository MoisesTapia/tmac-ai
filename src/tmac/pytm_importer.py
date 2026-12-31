"""pytm_importer — parses OWASP pytm output files into TMAC Finding objects.

pytm (https://github.com/OWASP/pytm) is a Python-based threat-modeling
framework that generates threat findings by running rules against a model
described in Python code.  Its outputs are complementary to TMAC's IaC-based
scan results: pytm covers architectural / design-level threats while TMAC
covers infrastructure misconfigurations.

Supported pytm output formats
──────────────────────────────
  Format A — pytm --json output.json
    JSON object produced by running: ./tm.py --json output.json
    Shape: { "findings": [{SID, description, target, severity, mitigations, ...}] }
    Some older pytm versions use "threats" as the key instead of "findings".

  Format B — pytm threats database (threats.json)
    The raw threats database that pytm ships with; also the format users use to
    supply custom threats via TM.threatsFile.
    Shape: [ {SID, description, severity, mitigations, target, condition, ...} ]

  Format C — pytm Markdown report
    HTML or Markdown produced by: ./tm.py --report docs/basic_template.md | pandoc
    Two sub-patterns are recognised:
      Simple:   * <description> on element "<target>"
      Advanced: **Threat**: <SID> - <description> … **Severity**: … **Mitigations**: …

Usage
─────
    from tmac.pytm_importer import parse_pytm_file, PytmParseResult
    result: PytmParseResult = parse_pytm_file("/path/to/output.json")
    if result.ok:
        for finding in result.findings:
            print(finding.rule_id, finding.severity, finding.description)
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Lightweight finding model for pytm imports
# (uses the same field names as tmac.models.finding.Finding so it can be
#  passed directly to reporters)
# ---------------------------------------------------------------------------

@dataclass
class PytmFinding:
    """A single threat finding imported from a pytm output file."""

    rule_id: str
    rule_name: str
    severity: str          # "critical" | "high" | "medium" | "low" | "info"
    stride: str            # inferred from description text
    resource_type: str     # always "pytm_element"
    resource_name: str     # pytm element/target name
    file_path: str         # path to the pytm output file
    line_number: int       # always 0 (pytm doesn't emit source locations)
    matched_attribute: str # SID or empty string
    description: str
    mitigation: str
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    # Unused fields kept for reporter compatibility
    related_resource_type: str | None = None
    related_resource_name: str | None = None


@dataclass
class PytmParseResult:
    """Result returned by parse_pytm_file()."""

    ok: bool
    findings: list[PytmFinding]
    source_format: str          # "json_output" | "threats_db" | "markdown" | "unknown"
    total: int
    error: str = ""


# ---------------------------------------------------------------------------
# Severity mapping
# ---------------------------------------------------------------------------

_SEVERITY_MAP: dict[str, str] = {
    "very high": "critical",
    "critical":  "critical",
    "high":      "high",
    "medium":    "medium",
    "moderate":  "medium",
    "low":       "low",
    "very low":  "info",
    "info":      "info",
    "informational": "info",
}


def _map_severity(raw: str | None) -> str:
    if not raw:
        return "medium"
    return _SEVERITY_MAP.get(raw.strip().lower(), "medium")


# ---------------------------------------------------------------------------
# STRIDE inference from description keywords
# ---------------------------------------------------------------------------

_STRIDE_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"spoof|impersonat|credential|authenticat", re.I), "Spoofing"),
    (re.compile(r"tamper|inject|manipulat|overfl|buffer", re.I),   "Tampering"),
    (re.compile(r"repudiat|log|audit|trail", re.I),                 "Repudiation"),
    (re.compile(r"disclos|leak|sniff|intercept|exposure|side.?chan", re.I),
                                                                     "Information Disclosure"),
    (re.compile(r"denial|flood|exhaust|dos|overload|ping|xml.*expan", re.I),
                                                                     "Denial of Service"),
    (re.compile(r"escalat|privilege|bypass|access.?control|rootkit", re.I),
                                                                     "Elevation of Privilege"),
]


def _infer_stride(text: str) -> str:
    for pattern, stride in _STRIDE_HINTS:
        if pattern.search(text):
            return stride
    return "Unknown"


# ---------------------------------------------------------------------------
# ID counter (reset per parse call for deterministic IDs)
# ---------------------------------------------------------------------------

_id_counter = 0


def _next_id(sid: str | None) -> str:
    global _id_counter
    if sid:
        return f"PYTM-{sid}"
    _id_counter += 1
    return f"PYTM-{_id_counter:03d}"


# ---------------------------------------------------------------------------
# Format A — pytm --json output
# ---------------------------------------------------------------------------

def _parse_json_output(data: dict[str, Any], source_path: str) -> PytmParseResult:
    # pytm --json output: findings are under "findings" key
    # Each finding has: threat_id, description, severity, target, mitigations, details, etc.
    raw: list[dict] = data.get("findings") or data.get("threats") or []
    if not isinstance(raw, list):
        return PytmParseResult(
            ok=False, findings=[], source_format="json_output", total=0,
            error="pytm JSON has no 'findings' or 'threats' array",
        )
    findings = [_convert_entry(e, source_path) for e in raw if isinstance(e, dict)]
    return PytmParseResult(ok=True, findings=findings, source_format="json_output", total=len(findings))


# ---------------------------------------------------------------------------
# Format B — pytm threats database (array)
# ---------------------------------------------------------------------------

def _parse_threats_db(data: list[Any], source_path: str) -> PytmParseResult:
    findings = [
        _convert_entry(e, source_path)
        for e in data
        if isinstance(e, dict) and (e.get("SID") or e.get("description"))
    ]
    return PytmParseResult(ok=True, findings=findings, source_format="threats_db", total=len(findings))


# ---------------------------------------------------------------------------
# Shared converter
# ---------------------------------------------------------------------------

def _convert_entry(entry: dict[str, Any], source_path: str) -> PytmFinding:
    # pytm --json uses 'threat_id'; threats database uses 'SID'
    sid = entry.get("threat_id") or entry.get("SID", "")
    desc = entry.get("description", "No description")
    details = entry.get("details", "")
    target_raw = entry.get("target", "")
    if isinstance(target_raw, list):
        target = ", ".join(str(t) for t in target_raw)
    else:
        target = str(target_raw) if target_raw else "Unknown element"

    # pytm --json uses 'severity' directly (High, Very High, etc.)
    # and also has 'likelihood' field
    sev_raw = entry.get("severity") or entry.get("Likelihood Of Attack") or entry.get("likelihood")
    severity = _map_severity(sev_raw)

    mitigation = entry.get("mitigations", entry.get("mitigation", ""))
    refs_raw = entry.get("references", "")
    if isinstance(refs_raw, str):
        refs = [r.strip() for r in refs_raw.split(",") if r.strip()]
    elif isinstance(refs_raw, list):
        refs = [str(r) for r in refs_raw]
    else:
        refs = []

    combined_text = f"{desc} {details}"
    return PytmFinding(
        rule_id=_next_id(sid),
        rule_name=desc[:80],
        severity=severity,
        stride=_infer_stride(combined_text),
        resource_type="pytm_element",
        resource_name=target or "Unknown",
        file_path=source_path,
        line_number=0,
        matched_attribute=sid,
        description=f"{desc}{(': ' + details) if details else ''}",
        mitigation=mitigation,
        references=refs,
        tags=["pytm", f"pytm-{sid}"] if sid else ["pytm"],
    )


# ---------------------------------------------------------------------------
# Format C — Markdown report (heuristic)
# ---------------------------------------------------------------------------

_SIMPLE_PAT = re.compile(
    r"^\*\s+(.+?)\s+on element\s+[\"']([^\"']+)[\"']",
    re.MULTILINE,
)
_ADV_THREAT_PAT = re.compile(
    r"\*\*Threat\*\*:\s*([A-Z0-9]+)\s*[-–]\s*(.+?)(?=\n\*\*|\n##|\n---|\Z)",
    re.DOTALL,
)
_ADV_SEV_PAT = re.compile(r"\*\*Severity\*\*:\s*(.+)", re.IGNORECASE)
_ADV_MIT_PAT = re.compile(
    r"\*\*Mitigation[s]?\*\*:\s*([\s\S]+?)(?=\n\*\*|\Z)", re.IGNORECASE
)


def _parse_markdown(text: str, source_path: str) -> PytmParseResult:
    findings: list[PytmFinding] = []

    # Simple pattern: * description on element "target"
    for m in _SIMPLE_PAT.finditer(text):
        desc, target = m.group(1).strip(), m.group(2).strip()
        findings.append(PytmFinding(
            rule_id=_next_id(None),
            rule_name=desc[:80],
            severity="medium",
            stride=_infer_stride(desc),
            resource_type="pytm_element",
            resource_name=target,
            file_path=source_path,
            line_number=0,
            matched_attribute="",
            description=desc,
            mitigation="",
            tags=["pytm"],
        ))

    # Advanced pattern: **Threat**: SID - description blocks
    for m in _ADV_THREAT_PAT.finditer(text):
        block = m.group(0)
        sid = m.group(1)
        desc = m.group(2).split("\n")[0].strip()
        sev_m = _ADV_SEV_PAT.search(block)
        mit_m = _ADV_MIT_PAT.search(block)
        findings.append(PytmFinding(
            rule_id=_next_id(sid),
            rule_name=desc[:80],
            severity=_map_severity(sev_m.group(1) if sev_m else None),
            stride=_infer_stride(desc),
            resource_type="pytm_element",
            resource_name="Unknown",
            file_path=source_path,
            line_number=0,
            matched_attribute=sid,
            description=desc,
            mitigation=mit_m.group(1).strip() if mit_m else "",
            tags=["pytm", f"pytm-{sid}"],
        ))

    if not findings:
        return PytmParseResult(
            ok=False, findings=[], source_format="markdown", total=0,
            error=(
                "No pytm threat blocks found. Expected:\n"
                "  • '* description on element \"target\"' (simple template)\n"
                "  • '**Threat**: SID - description' blocks (advanced template)"
            ),
        )
    return PytmParseResult(ok=True, findings=findings, source_format="markdown", total=len(findings))


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def parse_pytm_file(file_path: str) -> PytmParseResult:
    """Parse a pytm output file and return a PytmParseResult.

    Auto-detects the format from the file content:
      • JSON object  → Format A (pytm --json output)
      • JSON array   → Format B (pytm threats database)
      • Plain text   → Format C (pytm Markdown report)

    Args:
        file_path: Absolute or relative path to the pytm output file.

    Returns:
        PytmParseResult with ok=True and findings list, or ok=False and error.
    """
    global _id_counter
    _id_counter = 0  # reset for deterministic IDs per call

    path = Path(file_path)
    if not path.exists():
        return PytmParseResult(ok=False, findings=[], source_format="unknown", total=0,
                               error=f"File not found: {file_path}")

    try:
        content = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return PytmParseResult(ok=False, findings=[], source_format="unknown", total=0,
                               error=f"Cannot read file: {exc}")

    trimmed = content.strip()

    # JSON formats
    if trimmed.startswith("{") or trimmed.startswith("["):
        try:
            data = json.loads(trimmed)
        except json.JSONDecodeError as exc:
            return PytmParseResult(ok=False, findings=[], source_format="unknown", total=0,
                                   error=f"JSON parse error: {exc}")

        if isinstance(data, list):
            return _parse_threats_db(data, file_path)
        if isinstance(data, dict):
            return _parse_json_output(data, file_path)
        return PytmParseResult(ok=False, findings=[], source_format="unknown", total=0,
                               error="JSON root must be an object or array")

    # Markdown format
    if "**Threat**:" in trimmed or " on element " in trimmed:
        return _parse_markdown(trimmed, file_path)

    return PytmParseResult(
        ok=False, findings=[], source_format="unknown", total=0,
        error=(
            "Unrecognized pytm output format. Supported formats:\n"
            "  • pytm --json output.json  (JSON object)\n"
            "  • pytm threats database    (JSON array)\n"
            "  • pytm --report template.md (Markdown)"
        ),
    )
