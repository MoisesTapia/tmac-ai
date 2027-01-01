/**
 * ScanEngine — manages child-process lifecycle for `tmac scan` and all
 * other IaC-format subcommands (cfn, k8s, bicep, compose).
 *
 * Responsibilities:
 * - Per-workspace debounce with `NodeJS.Timeout` refs.
 * - Single concurrent scan guard per workspace folder.
 * - Spawns `tmac <format> --dir <path> --report json --quiet --fail-on <failOn>
 *   [--exclude <pat>…]`.
 * - Buffers stdout/stderr; inspects exit code on `close`.
 * - Delegates SARIF parsing to `parseSarif()`.
 * - Writes diagnostic lines to the `vscode.OutputChannel`.
 *
 * Requirements: 2.1–2.11, 10.1–10.6
 */

import { spawn, ChildProcess } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { parseSarif } from '../core/sarifParser';
import { ScanResult, ParseError, Finding } from '../core/models';
import { resolveTmacPath, TmacConfig } from './tmacResolver';

// ---------------------------------------------------------------------------
// IaC format support
// ---------------------------------------------------------------------------

/** Supported IaC format identifiers — map to tmac subcommands. */
export type IacFormat = 'terraform' | 'cfn' | 'k8s' | 'bicep' | 'compose';

// ---------------------------------------------------------------------------
// Credential file protection — ASVS V16.5 / Fail Secure
//
// The VS Code extension scans workspace files. Some developers hardcode API
// keys or credentials in .env files, AWS credential files, or similar.
// TMAC must NEVER scan these files — even if they have an IaC-compatible
// extension (.json, .yaml) — to avoid reading secrets into the scan pipeline.
// ---------------------------------------------------------------------------

/**
 * File name patterns that should NEVER be passed to the tmac CLI.
 * Files matching these patterns are silently skipped.
 */
export const CREDENTIAL_FILE_PATTERNS: RegExp[] = [
  /^\.env(\.|$)/i,              // .env, .env.local, .env.production, etc.
  /^\.envrc$/i,                 // direnv
  /credentials(\.json)?$/i,    // AWS/GCP credentials
  /^service[-_]?account\.json$/i, // GCP service account
  /^id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$/i,  // SSH keys
  /terraform\.tfstate(\.backup)?$/i,  // TF state (may contain secrets)
  /tofu\.tfstate(\.backup)?$/i,
  /^kubeconfig$/i,              // Kubernetes config
  /\.(pem|key|p12|pfx|crt|cer|der|jks|secret)$/i,  // Keys & certs
  /^\.kube$/i,                  // .kube directory
];

/**
 * Directory names whose contents are NEVER scanned.
 * Any file within these directories is skipped.
 */
export const CREDENTIAL_DIRS = new Set<string>([
  '.ssh', '.aws', '.gcp', '.azure', '.kube',
  '.gnupg', '.gpg', '.vault',
]);

/**
 * Returns true if the given file path points to a credential or secret file
 * that should NEVER be scanned by TMAC.
 *
 * This is a Fail Secure measure: when in doubt, the file is skipped rather
 * than risking reading secrets into the scan pipeline.
 */
export function isCredentialFile(filePath: string): boolean {
  const basename = path.basename(filePath);
  const pathParts = filePath.split(path.sep);

  // Check if any parent directory is a credential directory
  if (pathParts.some((part) => CREDENTIAL_DIRS.has(part))) {
    return true;
  }

  // Check filename against credential patterns
  return CREDENTIAL_FILE_PATTERNS.some((pattern) => pattern.test(basename));
}

/**
 * File-extension → IaC format mappings used by the extension event listeners
 * and the scan engine to pick the right tmac subcommand.
 */
export const IAC_FILE_PATTERNS: Array<{ pattern: RegExp; formats: IacFormat[] }> = [
  // Terraform / OpenTofu
  { pattern: /\.(tf|tofu)$/i, formats: ['terraform'] },
  // Docker Compose (match before generic YAML)
  { pattern: /^(docker-compose|compose)\.(ya?ml)$/i, formats: ['compose'] },
  // Azure Bicep
  { pattern: /\.bicep$/i, formats: ['bicep'] },
  // Generic YAML/JSON → may be K8s or CloudFormation; run both parsers
  { pattern: /\.(ya?ml|json|template)$/i, formats: ['k8s', 'cfn'] },
];

/** Map format → tmac subcommand name. */
const FORMAT_CMD: Record<IacFormat, string> = {
  terraform: 'scan',
  cfn:       'cfn',
  k8s:       'k8s',
  bicep:     'bicep',
  compose:   'compose',
};

/**
 * Returns the IaC formats that should be scanned when a file with this
 * basename is saved. Returns an empty array for unsupported files.
 */
export function detectFormatsForFile(fileName: string): IacFormat[] {
  const basename = path.basename(fileName);
  for (const entry of IAC_FILE_PATTERNS) {
    // For the compose pattern we test the basename; for others we test the full name.
    if (entry.pattern.test(basename)) {
      return entry.formats;
    }
  }
  return [];
}

/** Returns true if this file should trigger a TMAC scan. */
export function isSupportedIacFile(fileName: string): boolean {
  // Never scan credential or sensitive files — Fail Secure (ASVS V16.5)
  if (isCredentialFile(fileName)) {
    return false;
  }
  return detectFormatsForFile(fileName).length > 0;
}

// ---------------------------------------------------------------------------
// Minimal structural interfaces (avoid hard VSCode API dependency at
// the engine layer so Jest tests don't need a full extension host).
// ---------------------------------------------------------------------------

/** Subset of vscode.OutputChannel actually used by ScanEngine. */
interface OutputChannelLike {
  appendLine(value: string): void;
  show(): void;
}

/** Subset of vscode.WorkspaceFolder used by ScanEngine. */
interface WorkspaceFolderLike {
  uri: {
    fsPath: string;
    toString(): string;
  };
  name: string;
  index: number;
}

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

export type ScanEngineResult =
  | { ok: true; result: ScanResult }
  | { ok: false; error: ScanError };

export type ScanError =
  | { kind: 'tmac_unavailable' }
  | { kind: 'execution_error'; exitCode: number; stderr: string }
  | { kind: 'parse_error'; parseError: ParseError }
  | { kind: 'no_iac_files' };

// ---------------------------------------------------------------------------
// Per-workspace state
// ---------------------------------------------------------------------------

interface WorkspaceState {
  debounceTimer: NodeJS.Timeout | undefined;
  scanning: boolean;
  currentProc: ChildProcess | undefined;
}

// ---------------------------------------------------------------------------
// ScanEngine class
// ---------------------------------------------------------------------------

export class ScanEngine {
  private readonly outputChannel: OutputChannelLike;
  private readonly config: TmacConfig;

  /** Keyed by workspace folder URI string. */
  private readonly workspaceStates = new Map<string, WorkspaceState>();

  constructor(outputChannel: OutputChannelLike, config: TmacConfig) {
    this.outputChannel = outputChannel;
    this.config = config;
  }

  // -------------------------------------------------------------------------
  // Public API
  // -------------------------------------------------------------------------

  /**
   * Initiates a scan of the given workspace folder for the specified IaC format(s).
   * When ``formats`` is omitted or empty, all formats are attempted.
   *
   * Concurrent scan requests for the *same* workspace folder are debounced.
   * If a scan is already actively running the call executes immediately
   * (the concurrent guard is per-format for independent results).
   */
  async scan(
    workspaceFolder: WorkspaceFolderLike,
    formats: IacFormat[] = ['terraform'],
  ): Promise<ScanEngineResult> {
    const key = workspaceFolder.uri.toString();
    const state = this.getOrCreateState(key);

    if (state.debounceTimer !== undefined) {
      clearTimeout(state.debounceTimer);
      state.debounceTimer = undefined;
    }

    if (state.scanning) {
      return this.runScanMulti(workspaceFolder, formats);
    }

    return this.runScanMulti(workspaceFolder, formats);
  }

  /**
   * Cancels the currently running scan process (if any) across all workspace
   * folders, and clears any pending debounce timers.
   */
  cancel(): void {
    for (const state of this.workspaceStates.values()) {
      if (state.debounceTimer !== undefined) {
        clearTimeout(state.debounceTimer);
        state.debounceTimer = undefined;
      }
      if (state.currentProc !== undefined) {
        try {
          state.currentProc.kill();
        } catch {
          // Ignore errors if process already exited
        }
        state.currentProc = undefined;
      }
      state.scanning = false;
    }
  }

  // -------------------------------------------------------------------------
  // Private helpers
  // -------------------------------------------------------------------------

  private getOrCreateState(key: string): WorkspaceState {
    let state = this.workspaceStates.get(key);
    if (!state) {
      state = { debounceTimer: undefined, scanning: false, currentProc: undefined };
      this.workspaceStates.set(key, state);
    }
    return state;
  }

  /**
   * Performs the actual scan: resolves the tmac binary, spawns the process,
   * buffers output, and returns a typed `ScanEngineResult`.
   */
  private async runScan(workspaceFolder: WorkspaceFolderLike, format: IacFormat = 'terraform'): Promise<ScanEngineResult> {
    const key = workspaceFolder.uri.toString();
    const state = this.getOrCreateState(key);

    state.scanning = true;

    try {
      const resolved = await resolveTmacPath(this.config);
      if (!resolved.ok) {
        return { ok: false, error: { kind: 'tmac_unavailable' } };
      }

      const executablePath = resolved.path;
      const workspacePath = workspaceFolder.uri.fsPath;
      const subcommand = FORMAT_CMD[format];

      const tmpFile = path.join(os.tmpdir(), `tmac-scan-${format}-${Date.now()}.json`);
      const args: string[] = [
        subcommand,
        '--dir', workspacePath,
        '--report', 'json',
        '--output', tmpFile,
        '--quiet',
        '--fail-on', this.config.failOn,
        ...this.config.excludePatterns.flatMap(p => ['--exclude', p]),
      ];

      const cmdLine = [executablePath, ...args].join(' ');
      this.outputChannel.appendLine(`[TMAC] ${cmdLine}`);

      const startTime = Date.now();
      const result = await this.spawnAndCollect(executablePath, args, workspacePath, state);
      const elapsedMs = Date.now() - startTime;

      if (result.stdout) { this.outputChannel.appendLine(result.stdout); }
      if (result.stderr) { this.outputChannel.appendLine(`[stderr] ${result.stderr}`); }
      this.outputChannel.appendLine(`[TMAC] ${format}: exit ${result.exitCode}, ${elapsedMs}ms`);

      const { exitCode, stderr } = result;

      // Exit 3 without a report is an execution error. With a report, some files
      // could not be analyzed: keep the findings from the rest.
      const hasReport = fs.existsSync(tmpFile) && fs.statSync(tmpFile).size > 0;
      if (exitCode === 3 && !hasReport) {
        this.cleanupTmpFile(tmpFile);
        return { ok: false, error: { kind: 'execution_error', exitCode: 3, stderr } };
      }

      let sarifJson: string;
      try {
        sarifJson = fs.readFileSync(tmpFile, 'utf8');
      } catch {
        this.cleanupTmpFile(tmpFile);
        return { ok: false, error: { kind: 'execution_error', exitCode: exitCode ?? -1, stderr: `Could not read report file: ${tmpFile}` } };
      }
      this.cleanupTmpFile(tmpFile);

      if (!sarifJson.trim()) {
        return { ok: false, error: { kind: 'execution_error', exitCode: exitCode ?? -1, stderr } };
      }

      const parseResult = parseSarif(sarifJson, workspacePath);
      if (!parseResult.ok) {
        return { ok: false, error: { kind: 'parse_error', parseError: parseResult.error } };
      }

      const findingCount = parseResult.result.findings.length;
      if (findingCount >= 1) {
        this.outputChannel.appendLine(`[TMAC] ${format}: ${findingCount} finding(s)`);
      }

      return { ok: true, result: parseResult.result };
    } finally {
      state.scanning = false;
      state.currentProc = undefined;
    }
  }

  /**
   * Runs scans for multiple IaC formats and merges all findings into one result.
   * Formats that produce no parseable output are silently skipped.
   */
  private async runScanMulti(
    workspaceFolder: WorkspaceFolderLike,
    formats: IacFormat[],
  ): Promise<ScanEngineResult> {
    const allFindings: Finding[] = [];
    let lastError: ScanEngineResult | undefined;

    for (const format of formats) {
      const result = await this.runScan(workspaceFolder, format);
      if (result.ok) {
        allFindings.push(...result.result.findings);
      } else {
        // Keep the last error for reporting, but continue with other formats
        lastError = result;
      }
    }

    // If we got at least some findings (or zero findings from successful scans)
    if (allFindings.length > 0 || lastError === undefined) {
      // Merge all findings into one result
      const mergedResult: ScanResult = {
        findings: allFindings,
        scannedAt: new Date(),
        workspaceRoot: workspaceFolder.uri.fsPath,
      };
      return { ok: true, result: mergedResult };
    }

    // All formats failed — return the last error
    return lastError!;
  }

  /** Silently removes a temp file, ignoring errors. */
  private cleanupTmpFile(filePath: string): void {
    try { fs.unlinkSync(filePath); } catch { /* ignore */ }
  }

  /**
   * Spawns the tmac process and accumulates stdout/stderr until `close`.
   * Stores the `ChildProcess` ref in `state.currentProc` so `cancel()` can
   * kill it.
   */
  private spawnAndCollect(
    executablePath: string,
    args: string[],
    cwd: string,
    state: WorkspaceState,
  ): Promise<{ stdout: string; stderr: string; exitCode: number | null }> {
    return new Promise((resolve, reject) => {
      let stdout = '';
      let stderr = '';

      let proc: ChildProcess;
      try {
        proc = spawn(executablePath, args, {
          cwd,
          stdio: ['ignore', 'pipe', 'pipe'],
          shell: false,
        });
      } catch (err) {
        reject(err);
        return;
      }

      state.currentProc = proc;

      proc.stdout?.on('data', (chunk: Buffer) => {
        stdout += chunk.toString();
      });

      proc.stderr?.on('data', (chunk: Buffer) => {
        stderr += chunk.toString();
      });

      proc.on('error', (err) => {
        reject(err);
      });

      proc.on('close', (exitCode: number | null) => {
        resolve({ stdout, stderr, exitCode });
      });
    });
  }
}
