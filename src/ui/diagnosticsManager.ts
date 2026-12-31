/**
 * DiagnosticsManager — adapter between TMAC Finding[] and vscode.DiagnosticCollection.
 *
 * Bug fixes applied in this version:
 *
 * Bug 1 — Stale diagnostics after fix:
 *   The old update() only called collection.set() for files that APPEAR in the
 *   new findings. If a file previously had 3 issues and now has 0 (the user fixed
 *   them), collection.set() was never called for that file, so old squiggles stayed.
 *   Fix: update() now calls collection.clear() first, then atomically sets each file.
 *
 * Bug 2 — False "clean" state on file open:
 *   Opening a .yaml file triggered a k8s/cfn scan. That scan returned 0 findings →
 *   update([]) cleared the ENTIRE collection including Terraform findings from a prior
 *   scan. Opening any YAML made the workspace look "clean" for all formats.
 *   Fix: Added updateForFormat() that caches findings per format and always merges
 *   ALL formats before calling the underlying collection.set(). One format's scan
 *   can never wipe another format's findings.
 */

import * as vscode from 'vscode';
import { Finding } from '../core/models';
import { findingSeverityToVscodeSeverity } from '../core/severityMapper';

// ---------------------------------------------------------------------------
// Interface
// ---------------------------------------------------------------------------

export interface DiagnosticsManager {
  /**
   * Replace ALL diagnostics with the given Findings (globally, across all formats).
   * Calls collection.clear() first so no stale squiggles remain (Bug 1 fix).
   */
  update(findings: Finding[]): void;

  /**
   * Update findings for one specific IaC format, keeping other formats' findings
   * intact (Bug 2 fix). After updating the cache, re-renders the full merged view.
   * @param format  IaC format identifier, e.g. 'terraform', 'k8s', 'cfn'.
   * @param findings  Findings from the most recent scan of this format.
   */
  updateForFormat(format: string, findings: Finding[]): void;

  /** Remove all diagnostics associated with the given file URI. */
  clearFile(uri: vscode.Uri): void;

  /** Remove all diagnostics across every file AND all format caches. */
  clearAll(): void;

  /** Dispose the underlying DiagnosticCollection. */
  dispose(): void;
}

// ---------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------

export class DiagnosticsManagerImpl implements DiagnosticsManager {
  private readonly collection: vscode.DiagnosticCollection;

  /**
   * Per-format findings cache (Bug 2 fix).
   * Key: format string ('terraform', 'k8s', 'cfn', 'bicep', 'compose').
   * Value: latest findings for that format.
   */
  private readonly _byFormat = new Map<string, Finding[]>();

  constructor(collection: vscode.DiagnosticCollection) {
    this.collection = collection;
  }

  // -------------------------------------------------------------------------
  // Public API
  // -------------------------------------------------------------------------

  /**
   * Replace ALL diagnostics globally (Bug 1 fix: clear first).
   * DM-01 fix: also resets _byFormat so stale cached entries don't reappear
   * on the next updateForFormat() call.
   */
  update(findings: Finding[]): void {
    // Clear the per-format cache to avoid stale re-additions (DM-01 fix).
    this._byFormat.clear();
    // Always clear collection first so fixed issues disappear (Bug 1 fix).
    this.collection.clear();
    this._applyFindings(findings);
  }

  /**
   * Update the findings for one IaC format and re-render the merged view.
   * Bug 2 fix: other formats' findings are preserved in the cache.
   */
  updateForFormat(format: string, findings: Finding[]): void {
    this._byFormat.set(format, findings);
    // Merge all format caches and re-render (clear first to avoid stale).
    const allFindings = [...this._byFormat.values()].flat();
    this.collection.clear();
    this._applyFindings(allFindings);
  }

  /** Remove all diagnostics for a single file.
   * DM-02 fix: also purges the URI from every _byFormat entry so the
   * deleted-file findings don't reappear on the next updateForFormat() call.
   */
  clearFile(uri: vscode.Uri): void {
    this.collection.delete(uri);
    // DM-02 fix: remove this URI's findings from every format cache.
    const uriPath = uri.fsPath;
    for (const [fmt, findings] of this._byFormat) {
      const filtered = findings.filter((f) => f.location.fileUri !== uriPath);
      if (filtered.length !== findings.length) {
        this._byFormat.set(fmt, filtered);
      }
    }
  }

  /** Remove all diagnostics and reset the per-format cache. */
  clearAll(): void {
    this._byFormat.clear();
    this.collection.clear();
  }

  /** Dispose the underlying DiagnosticCollection, releasing VSCode resources. */
  dispose(): void {
    this.collection.dispose();
  }

  // -------------------------------------------------------------------------
  // Private helpers
  // -------------------------------------------------------------------------

  /**
   * Group findings by file URI and call collection.set() atomically per file.
   * Does NOT clear first — callers are responsible for clearing before this.
   */
  private _applyFindings(findings: Finding[]): void {
    const byFile = new Map<string, Finding[]>();
    for (const finding of findings) {
      const key = finding.location.fileUri;
      const bucket = byFile.get(key);
      if (bucket) {
        bucket.push(finding);
      } else {
        byFile.set(key, [finding]);
      }
    }

    for (const [fileUriStr, filefindings] of byFile) {
      const uri = vscode.Uri.file(fileUriStr);
      const diagnostics = filefindings.map((f) => this._toDiagnostic(f));
      this.collection.set(uri, diagnostics);
    }
  }

  /**
   * Convert a single Finding to a vscode.Diagnostic.
   *
   * Zero-index conversion:
   *   range.start.line      = finding.location.startLine - 1
   *   range.start.character = finding.location.startColumn - 1
   *   range.end             = same line, end of line (MAX_SAFE_INTEGER)
   */
  private _toDiagnostic(finding: Finding): vscode.Diagnostic {
    const startLine = Math.max(0, finding.location.startLine - 1);
    const startCharacter = Math.max(0, finding.location.startColumn - 1);
    const range = new vscode.Range(
      new vscode.Position(startLine, startCharacter),
      new vscode.Position(startLine, Number.MAX_SAFE_INTEGER),
    );

    const severity = findingSeverityToVscodeSeverity(finding.severity);
    const diagnostic = new vscode.Diagnostic(range, finding.message, severity);
    diagnostic.source = 'tmac';
    diagnostic.code = finding.ruleId;

    return diagnostic;
  }
}

// ---------------------------------------------------------------------------
// Factory helper
// ---------------------------------------------------------------------------

/**
 * Create a DiagnosticsManager backed by a freshly-created DiagnosticCollection
 * named "tmac".  Pass the returned manager's `dispose()` to
 * `context.subscriptions` so VSCode cleans it up on deactivation.
 */
export function createDiagnosticsManager(): DiagnosticsManager {
  const collection = vscode.languages.createDiagnosticCollection('tmac');
  return new DiagnosticsManagerImpl(collection);
}
