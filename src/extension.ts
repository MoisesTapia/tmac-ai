/**
 * extension.ts — TMAC VSCode Plugin entry point.
 *
 * Wires all components together and registers all event listeners and commands
 * with VSCode's extension API. Every disposable is pushed to
 * `context.subscriptions` so VSCode cleans up on deactivation.
 *
 * Activation flow:
 *  1. Create OutputChannel
 *  2. Instantiate DiagnosticsManager, StatusBarManager, SidebarProvider,
 *     HoverProvider, ScanEngine
 *  3. Resolve tmac binary — set ScanState and update StatusBarManager
 *  4. Register event listeners (onDidSaveTextDocument, onDidOpenTextDocument,
 *     onDidDeleteFiles)
 *  5. Register all commands via CommandRegistryImpl
 *  6. Push all disposables to context.subscriptions
 *
 * Requirements: 1.1–1.5, 2.1–2.3, 2.9–2.10, 4.4
 */

import * as vscode from 'vscode';
import { ScanState, Finding } from './core/models';
import { resolveTmacPath, TmacConfig } from './engine/tmacResolver';
import { ScanEngine, ScanEngineResult, isSupportedIacFile, detectFormatsForFile } from './engine/scanEngine';
import { createDiagnosticsManager } from './ui/diagnosticsManager';
import { StatusBarManagerImpl } from './ui/statusBarManager';
import { createSidebarProvider } from './ui/sidebarProvider';
import { createHoverProvider } from './ui/hoverProvider';
import { CommandRegistryImpl } from './ui/commandRegistry';

// ---------------------------------------------------------------------------
// Module-level state (lifecycle: activate → deactivate)
// ---------------------------------------------------------------------------

/** The current scan state, shared between event listeners and commands. */
let _scanState: ScanState = 'idle';

/** Per-workspace debounce timers keyed by workspace folder URI string. */
const _saveDebounceTimers = new Map<string, NodeJS.Timeout>();

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Read the current TMAC configuration from VSCode workspace settings.
 * Always reads fresh values so changes take effect on the next scan.
 */
function getConfig(): TmacConfig {
  const cfg = vscode.workspace.getConfiguration('tmac');
  return {
    executablePath: cfg.get<string>('executablePath', ''),
    scanOnSave: cfg.get<boolean>('scanOnSave', true),
    scanDelay: cfg.get<number>('scanDelay', 1000),
    excludePatterns: cfg.get<string[]>('excludePatterns', []),
    failOn: cfg.get<string>('failOn', 'critical'),
    enableQuickFixes: cfg.get<boolean>('enableQuickFixes', false),
  };
}

// ---------------------------------------------------------------------------
// Exported extension lifecycle functions
// ---------------------------------------------------------------------------

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  // -------------------------------------------------------------------------
  // 1. Output channel
  // -------------------------------------------------------------------------
  const outputChannel = vscode.window.createOutputChannel('TMAC');
  context.subscriptions.push(outputChannel);

  outputChannel.appendLine('[TMAC] Extension activating…');

  // -------------------------------------------------------------------------
  // 2. UI managers
  // -------------------------------------------------------------------------
  const diagnosticsManager = createDiagnosticsManager();
  context.subscriptions.push({ dispose: () => diagnosticsManager.dispose() });

  const statusBarManager = new StatusBarManagerImpl();
  context.subscriptions.push({ dispose: () => statusBarManager.dispose() });

  const { provider: sidebarProvider, disposable: sidebarDisposable } =
    createSidebarProvider();
  context.subscriptions.push(sidebarDisposable);

  const { provider: hoverProvider, disposable: hoverDisposable } =
    createHoverProvider();
  context.subscriptions.push(hoverDisposable);

  // -------------------------------------------------------------------------
  // 3. Scan engine
  // -------------------------------------------------------------------------
  const scanEngine = new ScanEngine(outputChannel, getConfig());

  // -------------------------------------------------------------------------
  // 4. Resolve tmac binary — Requirements 1.1–1.5
  // -------------------------------------------------------------------------
  const resolveResult = await resolveTmacPath(getConfig());

  if (resolveResult.ok) {
    // Requirements 1.1, 1.3: found — store version, set state idle
    statusBarManager.setVersion(resolveResult.version);
    _scanState = 'idle';
    statusBarManager.update('idle');
    outputChannel.appendLine(
      `[TMAC] Found tmac at "${resolveResult.path}" (version ${resolveResult.version})`,
    );
  } else {
    // Requirements 1.2, 1.5: not found or bad configured path
    _scanState = 'unavailable';
    statusBarManager.update('unavailable');
    sidebarProvider.refresh([], 'unavailable');

    if (resolveResult.reason === 'bad_path') {
      // Requirement 1.5: configured path doesn't exist
      const configuredPath = resolveResult.configuredPath ?? '<unknown>';
      outputChannel.appendLine(
        `[TMAC] Configured executable not found: "${configuredPath}"`,
      );
      const action = await vscode.window.showErrorMessage(
        `TMAC: Configured executable not found at "${configuredPath}". ` +
          'Check the tmac.executablePath setting.',
        'Open Settings',
      );
      if (action === 'Open Settings') {
        await vscode.commands.executeCommand(
          'workbench.action.openSettings',
          'tmac.executablePath',
        );
      }
    } else {
      // Requirement 1.2: tmac not on PATH
      outputChannel.appendLine('[TMAC] tmac CLI not found on PATH.');
      const action = await vscode.window.showWarningMessage(
        'TMAC: CLI not found. Install it with: pip install tmac-stride',
        'View Installation Docs',
      );
      if (action === 'View Installation Docs') {
        await vscode.commands.executeCommand(
          'vscode.open',
          vscode.Uri.parse('https://pypi.org/project/tmac-stride/'),
        );
      }
    }
  }

  // -------------------------------------------------------------------------
  // 5. onScanComplete callback (used by CommandRegistry and event listeners)
  // -------------------------------------------------------------------------

  /** Last successful findings, kept for stale display during 'scanning' state. */
  let _lastFindings: Finding[] = [];

  /**
   * Handle a completed scan.
   * @param result    The engine result.
   * @param formats   Which IaC formats this scan covered (used for per-format cache).
   *                  Defaults to 'all' (full replacement) when not provided.
   */
  function onScanComplete(result: ScanEngineResult, formats?: string[]): void {
    if (result.ok) {
      _lastFindings = result.result.findings;

      if (formats && formats.length > 0) {
        // EXT-01 fix: the scan engine merges findings from ALL scanned formats
        // into one result. Storing that merged set under EACH format key would
        // double (or N-tuple) the diagnostics. Instead, store once under a
        // combined key representing this exact set of formats.
        //
        // Example: formats=['k8s','cfn'], 8 merged findings →
        //   _byFormat.set('k8s,cfn', [8 findings])
        //   merge = [8 findings]  ✓  (not 16)
        const formatKey = formats.join(',');
        diagnosticsManager.updateForFormat(formatKey, result.result.findings);
      } else {
        // Full workspace scan (tmac.scanWorkspace command) — replace everything.
        // EXT-02: update() now clears _byFormat first (DM-01 fix applied),
        // so stale per-format entries no longer pollute the next updateForFormat call.
        diagnosticsManager.update(result.result.findings);
      }

      hoverProvider.updateFindings(result.result.findings);
      sidebarProvider.refresh(result.result.findings, 'idle');
      statusBarManager.update('idle', result.result.findings);
      _scanState = 'idle';
      outputChannel.appendLine(
        `[TMAC] Scan complete. ${result.result.findings.length} finding(s).`,
      );
    } else {
      _scanState = 'error';
      statusBarManager.update('error');
      sidebarProvider.refresh(_lastFindings, 'error');

      const errMsg =
        result.error.kind === 'execution_error'
          ? `tmac exited with code ${result.error.exitCode}: ${result.error.stderr}`
          : result.error.kind === 'parse_error'
            ? `SARIF parse error: ${result.error.parseError.message}`
            : result.error.kind === 'tmac_unavailable'
              ? 'TMAC CLI is not available. Install it with: pip install tmac-stride'
              : 'No supported IaC files found in workspace (*.tf, *.yaml, *.bicep, docker-compose.yml).';

      outputChannel.appendLine(`[TMAC] Scan error: ${errMsg}`);
      vscode.window.showErrorMessage(`TMAC: Scan failed — ${errMsg}`);
    }
  }

  // -------------------------------------------------------------------------
  // 6. Helper: trigger a scan for the workspace folder that owns a file URI
  // -------------------------------------------------------------------------

  async function triggerScanForFile(fileUri: vscode.Uri): Promise<void> {
    const folder = vscode.workspace.getWorkspaceFolder(fileUri);
    if (!folder) {
      return;
    }

    if (_scanState === 'scanning') {
      outputChannel.appendLine('[TMAC] Scan already in progress — skipping.');
      return;
    }
    if (_scanState === 'unavailable') {
      return;
    }

    _scanState = 'scanning';
    statusBarManager.update('scanning');
    sidebarProvider.refresh(_lastFindings, 'scanning');

    // Detect which IaC format(s) this file belongs to
    const formats = detectFormatsForFile(fileUri.fsPath);
    outputChannel.appendLine(`[TMAC] Triggered by ${vscode.workspace.asRelativePath(fileUri)} → formats: ${formats.join(', ')}`);

    try {
      const result = await scanEngine.scan(folder, formats.length > 0 ? formats : ['terraform']);
      onScanComplete(result, formats.length > 0 ? formats : ['terraform']);
    } catch (err) {
      _scanState = 'error';
      // Fail Secure (ASVS V16.5): log full error to output channel but show
      // only a generic message to the user — never leak internal paths or secrets.
      const message = err instanceof Error ? err.message : String(err);
      outputChannel.appendLine(`[TMAC] Unexpected error during scan: ${message}`);
      statusBarManager.update('error');
      sidebarProvider.refresh(_lastFindings, 'error');
      vscode.window.showErrorMessage(
        'TMAC: An unexpected scan error occurred. See the TMAC Output channel for details.'
      );
    }
  }

  // -------------------------------------------------------------------------
  // 7. onDidSaveTextDocument — Requirements 2.2, 2.9, 2.10
  // -------------------------------------------------------------------------

  const onSaveDisposable = vscode.workspace.onDidSaveTextDocument(
    (document: vscode.TextDocument) => {
      // Credential file protection — NEVER scan sensitive files (ASVS V16.5)
      if (!isSupportedIacFile(document.fileName)) {
        // If the file looks like a credential file, warn the user to keep
        // secrets out of their IaC workspace.
        if (document.fileName.match(/\.(env|pem|key|pfx|p12|crt|cer)$/i) ||
            document.fileName.match(/(credentials|service[-_]?account|id_rsa|id_ed25519)/i)) {
          outputChannel.appendLine(
            `[TMAC] ⚠️  Skipping potential credential file: ` +
            `${vscode.workspace.asRelativePath(document.fileName)} ` +
            `— TMAC never reads credential/secret files.`
          );
        }
        return;
      }

      const config = getConfig();
      if (!config.scanOnSave) {
        return;
      }

      const folder = vscode.workspace.getWorkspaceFolder(document.uri);
      if (!folder) {
        return;
      }

      const key = folder.uri.toString();
      const existing = _saveDebounceTimers.get(key);
      if (existing !== undefined) {
        clearTimeout(existing);
      }

      const timer = setTimeout(() => {
        _saveDebounceTimers.delete(key);
        void triggerScanForFile(document.uri);
      }, config.scanDelay);

      _saveDebounceTimers.set(key, timer);
    },
  );
  context.subscriptions.push(onSaveDisposable);

  // -------------------------------------------------------------------------
  // 8. onDidOpenTextDocument — Requirement 2.1
  // -------------------------------------------------------------------------

  const onOpenDisposable = vscode.workspace.onDidOpenTextDocument(
    (document: vscode.TextDocument) => {
      if (!isSupportedIacFile(document.fileName)) {
        return;
      }
      void triggerScanForFile(document.uri);
    },
  );
  context.subscriptions.push(onOpenDisposable);

  // -------------------------------------------------------------------------
  // 9. onDidDeleteFiles — Requirement 4.4
  // -------------------------------------------------------------------------

  const onDeleteDisposable = vscode.workspace.onDidDeleteFiles(
    (event: vscode.FileDeleteEvent) => {
      for (const fileUri of event.files) {
        if (isSupportedIacFile(fileUri.fsPath)) {
          diagnosticsManager.clearFile(fileUri);
        }
      }
    },
  );
  context.subscriptions.push(onDeleteDisposable);

  // -------------------------------------------------------------------------
  // 10. Command registry — Requirements 8.1–8.6
  // -------------------------------------------------------------------------

  const commandRegistry = new CommandRegistryImpl({
    scanEngine,
    diagnosticsManager,
    statusBarManager,
    sidebarProvider,
    outputChannel,
    getScanState: () => _scanState,
    setScanState: (state: ScanState) => {
      _scanState = state;
      statusBarManager.update(state);
      sidebarProvider.refresh(_lastFindings, state);
    },
    onScanComplete,
  });

  commandRegistry.registerAll(context);

  // -------------------------------------------------------------------------
  // 11. Clear debounce timers on deactivation
  // -------------------------------------------------------------------------

  context.subscriptions.push({
    dispose() {
      for (const timer of _saveDebounceTimers.values()) {
        clearTimeout(timer);
      }
      _saveDebounceTimers.clear();
    },
  });

  outputChannel.appendLine('[TMAC] Extension activated.');
}

export function deactivate(): void {
  // VSCode automatically disposes everything in context.subscriptions.
  // Additional cleanup (if needed) can go here.
  for (const timer of _saveDebounceTimers.values()) {
    clearTimeout(timer);
  }
  _saveDebounceTimers.clear();
}
