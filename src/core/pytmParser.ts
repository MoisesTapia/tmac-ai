/**
 * pytmParser — imports OWASP pytm threat model outputs into TMAC's Finding format.
 *
 * pytm (https://github.com/OWASP/pytm) generates threat models in Python and can
 * output reports in several formats. This parser handles:
 *
 *  Format A — pytm --json output.json
 *    A JSON file with a "findings" array (pytm 1.x+). Each entry has:
 *    { SID, description, target, severity, mitigations, details, references, ... }
 *
 *  Format B — pytm threats database (threats.json)
 *    A JSON array of threat rules:
 *    [{ SID, description, severity, mitigations, ... }, ...]
 *
 *  Format C — pytm Markdown report (--report template.md | pandoc ...)
 *    Parsed with a heuristic that extracts threat blocks from the generated
 *    Markdown. Recognized by the presence of "## Findings" or "**Threat**:".
 *
 * All formats are normalized to TMAC's Finding[] type for display in VS Code
 * diagnostics and the TMAC sidebar.
 *
 * References:
 *  - https://pypi.org/project/pytm/
 *  - https://github.com/OWASP/pytm
 */

import { Finding, FindingSeverity } from './models';

// ---------------------------------------------------------------------------
// pytm internal shapes
// ---------------------------------------------------------------------------

/** A single finding from pytm --json output or the threats database. */
interface PytmFinding {
  SID?: string;
  description?: string;
  details?: string;
  severity?: string;
  mitigations?: string;
  references?: string;
  target?: string | string[];
  example?: string;
  'Likelihood Of Attack'?: string;
}

/** pytm --json output root (Format A) */
interface PytmJsonOutput {
  findings?: PytmFinding[];
  /** Some pytm versions embed findings under "threats" */
  threats?: PytmFinding[];
  /** pytm 1.4+ may include summary metadata */
  summary?: { finding_count?: number };
}

// ---------------------------------------------------------------------------
// Parse result type
// ---------------------------------------------------------------------------

export type PytmParseResult =
  | { ok: true; findings: Finding[]; source: 'json_output' | 'threats_db' | 'markdown'; count: number }
  | { ok: false; error: string };

// ---------------------------------------------------------------------------
// Severity mapping
// ---------------------------------------------------------------------------

const SEVERITY_MAP: Record<string, FindingSeverity> = {
  'very high': 'critical',
  'critical':  'critical',
  'high':      'high',
  'medium':    'medium',
  'moderate':  'medium',
  'low':       'low',
  'very low':  'info',
  'info':      'info',
  'informational': 'info',
};

function mapSeverity(raw: string | undefined): FindingSeverity {
  if (!raw) return 'medium';
  return SEVERITY_MAP[raw.trim().toLowerCase()] ?? 'medium';
}

// ---------------------------------------------------------------------------
// STRIDE mapping (heuristic from pytm categories / CAPEC ids)
// ---------------------------------------------------------------------------

const STRIDE_HINTS: Array<{ pattern: RegExp; stride: string }> = [
  { pattern: /spoof|impersonat|credential|authenticat/i, stride: 'Spoofing' },
  { pattern: /tamper|inject|manipulat|overfl/i,          stride: 'Tampering' },
  { pattern: /repudiat|log|audit/i,                       stride: 'Repudiation' },
  { pattern: /disclos|leak|sniff|intercept|exposure/i,   stride: 'Information Disclosure' },
  { pattern: /denial|flood|exhaust|dos|overload/i,        stride: 'Denial of Service' },
  { pattern: /escalat|privilege|bypass|access control/i, stride: 'Elevation of Privilege' },
];

function inferStride(text: string): string {
  for (const { pattern, stride } of STRIDE_HINTS) {
    if (pattern.test(text)) return stride;
  }
  return 'Unknown';
}

// ---------------------------------------------------------------------------
// Converter: PytmFinding → Finding
// ---------------------------------------------------------------------------

let _idCounter = 0;

function pytmFindingToFinding(pf: PytmFinding, workspaceRoot: string): Finding {
  const ruleId   = pf.SID ? `PYTM-${pf.SID}` : `PYTM-${String(++_idCounter).padStart(3, '0')}`;
  const desc     = pf.description ?? 'Threat from pytm model';
  const details  = pf.details ?? '';
  const target   = Array.isArray(pf.target) ? pf.target.join(', ') : (pf.target ?? 'Unknown element');
  const message  = `[${target}] ${desc}${details ? ` — ${details}` : ''}`;
  const mitigation = pf.mitigations ?? '';
  const severity   = mapSeverity(pf.severity);
  const stride     = inferStride(desc + ' ' + details);

  return {
    ruleId,
    message,
    severity,
    strideCategory: stride,
    mitigation,
    location: {
      fileUri: workspaceRoot,
      startLine: 1,
      startColumn: 1,
      locationUnknown: true,  // pytm JSON reports have no file/line info
    },
  };
}

// ---------------------------------------------------------------------------
// Format A — pytm --json output
// ---------------------------------------------------------------------------

function parseJsonOutput(data: unknown, workspaceRoot: string): PytmParseResult {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return { ok: false, error: 'Not a pytm JSON output object (expected {findings: [...]} or {threats: [...]})' };
  }

  const root = data as PytmJsonOutput;
  const raw: PytmFinding[] = root.findings ?? root.threats ?? [];

  if (!Array.isArray(raw)) {
    return { ok: false, error: 'pytm JSON has no "findings" or "threats" array' };
  }

  if (raw.length === 0) {
    return { ok: true, findings: [], source: 'json_output', count: 0 };
  }

  const findings = raw.map((pf) => pytmFindingToFinding(pf, workspaceRoot));
  return { ok: true, findings, source: 'json_output', count: findings.length };
}

// ---------------------------------------------------------------------------
// Format B — pytm threats database (array of threat rules)
// ---------------------------------------------------------------------------

function parseThreatsDb(data: unknown, workspaceRoot: string): PytmParseResult {
  if (!Array.isArray(data)) {
    return { ok: false, error: 'Not a pytm threats database (expected a JSON array)' };
  }

  const findings = (data as PytmFinding[])
    .filter((item) => item && typeof item === 'object' && (item.SID || item.description))
    .map((pf) => pytmFindingToFinding(pf, workspaceRoot));

  return { ok: true, findings, source: 'threats_db', count: findings.length };
}

// ---------------------------------------------------------------------------
// Format C — Markdown report (heuristic extraction)
// ---------------------------------------------------------------------------

/**
 * Extracts threat findings from a pytm-generated Markdown report.
 *
 * Recognizes blocks produced by pytm's default template:
 *   * <description> on element "<target>"
 *
 * And the advanced template:
 *   **Threat**: <SID> - <description>
 *   **Severity**: <severity>
 *   **Mitigations**: <mitigations>
 */
function parseMarkdownReport(text: string, workspaceRoot: string): PytmParseResult {
  const findings: Finding[] = [];

  // Pattern 1: simple list item "* description on element "target""
  const simplePat = /^\*\s+(.+?)\s+on element\s+"([^"]+)"/gm;
  let m: RegExpExecArray | null;
  while ((m = simplePat.exec(text)) !== null) {
    findings.push({
      ruleId: `PYTM-${String(++_idCounter).padStart(3, '0')}`,
      message: `[${m[2]}] ${m[1]}`,
      severity: 'medium',
      strideCategory: inferStride(m[1]),
      mitigation: '',
      location: { fileUri: workspaceRoot, startLine: 1, startColumn: 1, locationUnknown: true },
    });
  }

  // Pattern 2: advanced template blocks
  //   **Threat**: SID - description
  //   **Severity**: level
  //   **Mitigations**: text
  const advancedPat = /\*\*Threat\*\*:\s*([A-Z0-9]+)\s*-\s*(.+?)(?=\n\*\*|\n##|\n---|\z)/gs;
  while ((m = advancedPat.exec(text)) !== null) {
    const block = m[0];
    const sid   = m[1];
    const desc  = m[2].split('\n')[0].trim();

    const sevMatch = /\*\*Severity\*\*:\s*(.+)/i.exec(block);
    const mitMatch = /\*\*Mitigation[s]?\*\*:\s*([\s\S]+?)(?=\n\*\*|\z)/i.exec(block);

    findings.push({
      ruleId: `PYTM-${sid}`,
      message: desc,
      severity: mapSeverity(sevMatch?.[1]),
      strideCategory: inferStride(desc),
      mitigation: mitMatch?.[1]?.trim() ?? '',
      location: { fileUri: workspaceRoot, startLine: 1, startColumn: 1, locationUnknown: true },
    });
  }

  if (findings.length === 0) {
    return { ok: false, error: 'No pytm threat blocks found in Markdown report. Expected "* description on element..." or "**Threat**: ..." patterns.' };
  }

  return { ok: true, findings, source: 'markdown', count: findings.length };
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

/**
 * Parse the contents of a pytm output file and return normalized Findings.
 *
 * Auto-detects the format:
 *  - JSON object with "findings"/"threats" key → Format A
 *  - JSON array of threat objects              → Format B
 *  - Text containing Markdown threat blocks    → Format C
 *
 * @param content       Raw file content (string).
 * @param workspaceRoot Absolute path used as the fallback file URI for findings
 *                      that have no file/line information (pytm doesn't generate
 *                      source locations).
 */
export function parsePytmOutput(content: string, workspaceRoot: string): PytmParseResult {
  _idCounter = 0;  // reset for deterministic IDs per parse call

  const trimmed = content.trim();

  // Try JSON first
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (e) {
      return { ok: false, error: `JSON parse error: ${e instanceof Error ? e.message : String(e)}` };
    }

    if (Array.isArray(parsed)) {
      // Format B: threats database array
      return parseThreatsDb(parsed, workspaceRoot);
    } else {
      // Format A: pytm --json output object
      return parseJsonOutput(parsed, workspaceRoot);
    }
  }

  // Format C: Markdown report
  if (trimmed.includes('**Threat**:') || trimmed.includes(' on element "')) {
    return parseMarkdownReport(trimmed, workspaceRoot);
  }

  return {
    ok: false,
    error:
      'Unrecognized pytm output format. Supported formats:\n' +
      '  • pytm --json output.json  (JSON object)\n' +
      '  • pytm threats database    (JSON array)\n' +
      '  • pytm --report template.md (Markdown with **Threat**: blocks)',
  };
}
