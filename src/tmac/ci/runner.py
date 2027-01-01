"""CI orchestrator for TMAC v2.6.1.

This module houses the `CIContext` dataclass, the `ci_context_from_env()`
detection helper, and the `CIRunner` orchestration class.

Feature: tmac-v1-6-pr-agent
Validates: Requirements 1.5, 1.6, 3.6, 3.7, 3.8, 4.1, 4.3, 6.6
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys

# CIContext is defined (and already imported by publisher + tests) in publisher.py.
# Re-export it here so the design's "place CIContext in runner.py" is honoured while
# maintaining backward compatibility for existing imports.
from tmac.ci.publisher import CIContext, CommentPublisher
from tmac.ci.publisher import HttpResponse, HttpTransport
from tmac.engine.severity import SEVERITY_LEVELS
from tmac.models.finding import Finding, ScanResult
from tmac.reporters.base import BaseReporter

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# HTTP Transport — module-level (not inner class) so it can be tested and
# reused without recreating it on every CIRunner._build_publisher() call.
# ---------------------------------------------------------------------------

_HTTP_TIMEOUT_SECONDS = 15  # never hang the CI pipeline waiting for GitHub/GitLab API

class _StdlibHttpTransport(HttpTransport):
    """Minimal stdlib urllib-based HttpTransport with a fixed timeout.

    Previously defined as an inner class inside _build_publisher(), which
    recreated it on every call. Now at module level for testability and reuse.

    The timeout (V1 audit fix) prevents the CI job from hanging indefinitely
    when the GitHub/GitLab API is slow or unreachable.
    """

    def request(
        self, method: str, url: str, headers: dict, body: bytes | None
    ) -> HttpResponse:
        import urllib.error as _err
        import urllib.request as _req

        req = _req.Request(url, data=body, headers=headers or {}, method=method)
        try:
            with _req.urlopen(req, timeout=_HTTP_TIMEOUT_SECONDS) as resp:
                # CI-BUG-01 fix: capture response headers so find_existing()
                # can follow the GitHub/GitLab Link header for pagination.
                raw_headers: dict[str, str] = {}
                if hasattr(resp, "headers") and resp.headers:
                    for key in resp.headers.keys():
                        raw_headers[key] = resp.headers[key]
                return HttpResponse(
                    status=resp.status,
                    body=resp.read().decode("utf-8", errors="replace"),
                    headers=raw_headers,
                )
        except _err.HTTPError as exc:
            # urllib raises HTTPError for 4xx/5xx — convert to HttpResponse
            # so the publisher can inspect the status code and raise the
            # appropriate PublishPermissionError / PublishError.
            body_bytes = exc.read() if exc.fp else b""
            return HttpResponse(
                status=exc.code,
                body=body_bytes.decode("utf-8", errors="replace"),
            )
        except _err.URLError as exc:
            # Network-level errors (timeout, DNS failure) — convert to a
            # 503-like response so the publisher can handle it gracefully.
            raise ConnectionError(
                f"HTTP transport error ({method} {url}): {exc.reason}"
            ) from exc

# ---------------------------------------------------------------------------
# CI environment variable constants
# ---------------------------------------------------------------------------

# GitHub Actions standard env vars
_GH_REPO = "GITHUB_REPOSITORY"  # "owner/repo"
_GH_EVENT_NAME = "GITHUB_EVENT_NAME"  # "pull_request", "push", ...
_GH_HEAD_REF = "GITHUB_HEAD_REF"  # branch name of the PR head
_GH_BASE_REF = "GITHUB_BASE_REF"  # branch name of the PR base
_GH_REF = "GITHUB_REF"  # full ref: "refs/pull/{n}/merge" or "refs/heads/..."
_GH_API_URL = "GITHUB_API_URL"  # "https://api.github.com"
_GH_SERVER_URL = "GITHUB_SERVER_URL"  # "https://github.com"
_GH_EVENT_PATH = "GITHUB_EVENT_PATH"  # path to the event payload JSON file

# GitLab CI standard env vars
_GL_PROJECT_PATH = "CI_PROJECT_PATH"  # "namespace/project"
_GL_MR_IID = "CI_MERGE_REQUEST_IID"  # MR internal ID
_GL_MR_SOURCE_BRANCH = "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"
_GL_MR_TARGET_BRANCH = "CI_MERGE_REQUEST_TARGET_BRANCH_NAME"
_GL_SERVER_URL = "CI_SERVER_URL"  # "https://gitlab.com"
_GL_API_V4_URL = "CI_API_V4_URL"  # "https://gitlab.com/api/v4"

# Regex to extract PR number from "refs/pull/{number}/merge"
_GH_PR_REF_RE = re.compile(r"^refs/pull/(\d+)/merge$")


# ---------------------------------------------------------------------------
# Public helper: ci_context_from_env
# ---------------------------------------------------------------------------


def ci_context_from_env(
    *,
    platform: str | None = None,
    repo: str | None = None,
    pr_number: str | None = None,
    base_ref: str | None = None,
    head_ref: str | None = None,
    api_base: str | None = None,
    artifact_path: str = "tmac-report.md",
) -> CIContext:
    """Build a `CIContext` from explicit arguments, falling back to CI env vars.

    Auto-detection priority:
    1. Explicit keyword arguments (caller-supplied values always win).
    2. GitHub Actions env vars (detected when ``GITHUB_REPOSITORY`` is set).
    3. GitLab CI env vars (detected when ``CI_PROJECT_PATH`` is set).

    ``pr_number`` is ``None`` when no PR/MR context can be determined; this
    signals to the publisher and runner to skip comment publishing
    (R3.8, R5.9, R6.9).

    Args:
        platform: ``"github"`` or ``"gitlab"``.  Auto-detected when ``None``.
        repo: ``"owner/repo"`` (GitHub) or project path/id (GitLab).  Auto-detected.
        pr_number: PR/MR number as a string, or ``None`` for no PR context.
        base_ref: Base branch/ref of the PR.  Auto-detected.
        head_ref: Head branch/ref of the PR.  Auto-detected.
        api_base: Platform API root URL.  Auto-detected.
        artifact_path: Path / URL of the Report_Artifact.  Defaults to ``tmac-report.md``.

    Returns:
        A fully populated ``CIContext``.  Fields that cannot be determined from
        the environment remain ``None``.
    """
    # Detect the running platform if not provided
    detected_platform = platform or _detect_platform()

    if detected_platform == "github":
        return _build_github_context(
            platform=detected_platform,
            repo=repo,
            pr_number=pr_number,
            base_ref=base_ref,
            head_ref=head_ref,
            api_base=api_base,
            artifact_path=artifact_path,
        )
    elif detected_platform == "gitlab":
        return _build_gitlab_context(
            platform=detected_platform,
            repo=repo,
            pr_number=pr_number,
            base_ref=base_ref,
            head_ref=head_ref,
            api_base=api_base,
            artifact_path=artifact_path,
        )
    else:
        # Unknown / local environment — return a minimal context with Nones
        logger.debug(
            "ci_context_from_env: no known CI platform detected; "
            "returning minimal context with pr_number=None"
        )
        return CIContext(
            platform=detected_platform or "unknown",
            repo=repo or "",
            pr_number=pr_number,  # None → no PR context (R3.8)
            base_ref=base_ref,
            head_ref=head_ref,
            api_base=api_base or "",
            artifact_path=artifact_path,
        )


# ---------------------------------------------------------------------------
# Internal: platform detection
# ---------------------------------------------------------------------------


def _detect_platform() -> str | None:
    """Detect the running CI platform from env vars.

    Returns ``"github"``, ``"gitlab"``, or ``None`` when not in a known CI env.
    """
    if os.environ.get(_GH_REPO):
        return "github"
    if os.environ.get(_GL_PROJECT_PATH):
        return "gitlab"
    return None


# ---------------------------------------------------------------------------
# Internal: GitHub context builder
# ---------------------------------------------------------------------------


def _build_github_context(
    *,
    platform: str,
    repo: str | None,
    pr_number: str | None,
    base_ref: str | None,
    head_ref: str | None,
    api_base: str | None,
    artifact_path: str,
) -> CIContext:
    """Populate a CIContext for GitHub Actions from env vars."""
    resolved_repo = repo or os.environ.get(_GH_REPO) or ""
    resolved_api_base = api_base or os.environ.get(_GH_API_URL) or "https://api.github.com"
    resolved_base_ref = base_ref or os.environ.get(_GH_BASE_REF) or None
    resolved_head_ref = head_ref or os.environ.get(_GH_HEAD_REF) or None

    # Determine PR number — validate to prevent URL injection
    resolved_pr_number = _safe_pr_number(pr_number)
    if resolved_pr_number is None:
        resolved_pr_number = _safe_pr_number(_extract_github_pr_number())

    return CIContext(
        platform=platform,
        repo=resolved_repo,
        pr_number=resolved_pr_number,
        base_ref=resolved_base_ref,
        head_ref=resolved_head_ref,
        api_base=resolved_api_base,
        artifact_path=artifact_path,
    )


def _extract_github_pr_number() -> str | None:
    """Extract the PR number from GitHub env vars.

    Tries three sources in order:
    1. ``GITHUB_REF`` — format ``refs/pull/{number}/merge`` (pull_request events).
    2. ``GITHUB_EVENT_PATH`` — parses the event JSON for ``pull_request.number``.
    3. Returns ``None`` when neither source yields a PR number (push events, etc.).
    """
    # Source 1: GITHUB_REF
    gh_ref = os.environ.get(_GH_REF, "")
    match = _GH_PR_REF_RE.match(gh_ref)
    if match:
        return match.group(1)

    # Source 2: GITHUB_EVENT_PATH (event payload JSON)
    event_path = os.environ.get(_GH_EVENT_PATH, "")
    if event_path:
        try:
            # Size guard: GitHub event payloads are normally < 1MB.
            # An abnormally large file (e.g. in a self-hosted runner or spoofed
            # environment) could cause DoS via json.load().
            MAX_EVENT_BYTES = 5 * 1024 * 1024  # 5 MB
            if os.path.exists(event_path) and os.path.getsize(event_path) > MAX_EVENT_BYTES:
                logger.warning(
                    "GITHUB_EVENT_PATH '%s' is unusually large (>5MB) — skipping PR number extraction",
                    event_path,
                )
            else:
                with open(event_path, "r", encoding="utf-8") as fh:
                    event = json.load(fh)
                pr_number = event.get("pull_request", {}).get("number") or event.get("number")
                if pr_number is not None:
                    return str(pr_number)
        except (OSError, json.JSONDecodeError, KeyError) as exc:
            logger.debug("Could not parse GITHUB_EVENT_PATH %s: %s", event_path, exc)

    # Check if we are on a pull_request event at all
    event_name = os.environ.get(_GH_EVENT_NAME, "")
    if event_name and event_name != "pull_request":
        # Push or other non-PR event: no PR context (R5.9)
        logger.debug(
            "GitHub event '%s' is not a pull_request; pr_number=None (no PR context).",
            event_name,
        )

    return None  # No PR context


# ---------------------------------------------------------------------------
# Internal: GitLab context builder
# ---------------------------------------------------------------------------


def _safe_pr_number(pr_number: str | None) -> str | None:
    """Validate and return a safe PR/MR number, or None if unsafe.

    PR numbers are integers. Any non-numeric value (including path traversal
    attempts like '1/../admin') is rejected to prevent URL injection.
    """
    if pr_number is None:
        return None
    cleaned = str(pr_number).strip()
    if not cleaned.isdigit():
        logger.warning(
            "Suspicious pr_number value '%s' — not a pure integer. Rejecting to prevent URL injection.",
            cleaned[:20],
        )
        return None
    return cleaned


def _build_gitlab_context(
    *,
    platform: str,
    repo: str | None,
    pr_number: str | None,
    base_ref: str | None,
    head_ref: str | None,
    api_base: str | None,
    artifact_path: str,
) -> CIContext:
    """Populate a CIContext for GitLab CI from env vars."""
    resolved_repo = repo or os.environ.get(_GL_PROJECT_PATH) or ""
    resolved_api_base = api_base or os.environ.get(_GL_API_V4_URL) or "https://gitlab.com/api/v4"

    # MR IID → pr_number (None when not in an MR pipeline, R6.9) — validate int
    resolved_pr_number = _safe_pr_number(pr_number or os.environ.get(_GL_MR_IID))

    resolved_base_ref = base_ref or os.environ.get(_GL_MR_TARGET_BRANCH) or None
    resolved_head_ref = head_ref or os.environ.get(_GL_MR_SOURCE_BRANCH) or None

    if resolved_pr_number is None:
        logger.debug("GitLab: CI_MERGE_REQUEST_IID not set; pr_number=None (no MR context, R6.9).")

    return CIContext(
        platform=platform,
        repo=resolved_repo,
        pr_number=resolved_pr_number,
        base_ref=resolved_base_ref,
        head_ref=resolved_head_ref,
        api_base=resolved_api_base,
        artifact_path=artifact_path,
    )


# ---------------------------------------------------------------------------
# CIRunner — main orchestration class (task 8.2)
# ---------------------------------------------------------------------------


def _diff_head(head_ref: str) -> str:
    """Return the ref to diff against for the given PR head.

    In a pull/merge request pipeline the source branch is normally not a local
    ref (and for forks ``origin/<name>`` may be an unrelated branch). The
    checked-out ``HEAD`` is what gets scanned, so diff up to it.
    """
    pr_branches = (os.environ.get(_GH_HEAD_REF), os.environ.get(_GL_MR_SOURCE_BRANCH))
    return "HEAD" if head_ref in pr_branches else head_ref


def _policy_changes(directory: str, base_ref: str | None, head_ref: str | None) -> list[str]:
    """Changed files that control which findings are reported (config, suppressions, rules)."""
    if not base_ref or not head_ref:
        return []
    from tmac.ci.git_diff import GitRefError, changed_policy_files
    from tmac.config import ConfigError, load_config

    try:
        cfg = load_config()
    except ConfigError:
        cfg = {}
    sections = [v for v in cfg.values() if isinstance(v, dict)]
    names = {".tmac.yaml", ".tmac-suppressions.yaml"}
    override = os.environ.get("TMAC_SUPPRESSIONS_FILE", "").strip()
    if override:
        names.add(os.path.basename(override))
    rule_dirs = [os.path.normpath(s["rules_dir"]) for s in sections if s.get("rules_dir")]
    try:
        return changed_policy_files(
            base_ref, _diff_head(head_ref), directory,
            names=tuple(names), directories=tuple(d for d in rule_dirs if d != "."),
        )
    except (GitRefError, subprocess.CalledProcessError, OSError) as exc:
        logger.debug("Could not check for policy file changes: %s", exc)
        return []


def _parser_for_format(iac_format: str) -> "BaseParser":
    """Return the appropriate BaseParser instance for the given IaC format name."""
    from tmac.parsers.terraform import TerraformParser
    from tmac.parsers.cloudformation import CloudFormationParser
    from tmac.parsers.kubernetes import KubernetesParser
    from tmac.parsers.bicep import BicepParser
    from tmac.parsers.compose import DockerComposeParser
    from tmac.parsers.base import BaseParser

    _map = {
        "terraform": TerraformParser,
        "cfn":       CloudFormationParser,
        "k8s":       KubernetesParser,
        "bicep":     BicepParser,
        "compose":   DockerComposeParser,
    }
    cls = _map.get(iac_format, TerraformParser)
    return cls()


class CIRunner:
    """Orchestrates the full CI analysis pipeline.

    Orchestration flow:
    1. Compute the Changed_File_Set via ``changed_tf_files`` (or skip to
       ``DeltaScanner`` when a plan file is given, R1.5).
    2. Scan restricted to the changed paths via ``Scanner(include_paths=...)``,
       or ``DeltaScanner.run(plan_file)`` for plan-file mode.
    3. Write the Report_Artifact via the appropriate reporter.
    4. Format the PR/MR comment via ``CommentFormatter.format(result, ctx)``.
    5. Publish via ``CommentPublisher.publish(ci_ctx, body)`` when a token is
       present and comment publishing is enabled.
    6. Return the findings-based exit code using the same logic as
       ``_exit_with_code`` in ``cli.py`` (replicated inline to avoid circular
       imports — cli imports runner transitively through the ci subcommand).

    Validates: Requirements 1.5, 1.6, 3.6, 3.7, 3.8, 4.1, 4.3, 6.6
    """

    # -----------------------------------------------------------------
    # Exit-code logic (same rules as cli._exit_with_code; severity levels come
    # from tmac.engine.severity, which does not import the CLI)
    # -----------------------------------------------------------------
    _SEVERITY_LEVELS = SEVERITY_LEVELS

    def _compute_exit_code(self, findings: list[Finding], threshold: str) -> int:
        """Return the findings-based exit code (does NOT call sys.exit).

        Consistent with cli._exit_with_code:
          0 = no findings at or above threshold
          1 = findings found at or above threshold
          3 = execution error (returned directly at call sites)
        """
        threshold_val = self._SEVERITY_LEVELS.get(
            threshold.lower(), self._SEVERITY_LEVELS["critical"]
        )
        max_sev = max(
            (self._SEVERITY_LEVELS.get(f.severity.lower(), -1) for f in findings),
            default=-1,
        )
        if max_sev < threshold_val:
            return 0
        return 1

    # -----------------------------------------------------------------
    # Public API
    # -----------------------------------------------------------------

    def run(
        self,
        *,
        directory: str,
        plan_file: str | None,
        fail_on: str,
        report_fmt: str,
        output: str | None,
        delta_only: bool,
        comment: bool,
        exclude: list[str],
        ctx: CIContext,
        lenient: bool = False,
        iac_format: str = "terraform",
        suggest_fixes: bool = False,
        quiet: bool = False,    # CI-BUG-07 fix
        verbose: bool = False,  # CI-BUG-08 fix
    ) -> int:
        """Run the CI pipeline and return the findings-based exit code.

        Args:
            directory:    The IaC root to scan.
            plan_file:    When provided, use ``DeltaScanner`` (Terraform only).
            fail_on:      Severity threshold for the exit code.
            report_fmt:   ``"html"``, ``"md"``, or ``"json"``.
            output:       Explicit output path for the Report_Artifact.
            delta_only:   Restrict scanning to files changed in the PR diff.
            comment:      Whether to publish a PR/MR comment.
            exclude:      Glob patterns to exclude from scanning.
            ctx:          The populated ``CIContext``.
            lenient:      When *False*, an incomplete scan exits 3.
            iac_format:   IaC format: "terraform", "cfn", "k8s", "bicep",
                          "compose", or "all".
            suggest_fixes: When True, call the AI remediation engine and embed
                          suggested fixes in the PR comment.
        """
        from tmac.ci import secrets as _secrets
        from tmac.ci.comment import CommentContext, CommentFormatter
        from tmac.ci.git_diff import GitRefError, changed_iac_files_by_format, changed_tf_files
        from tmac.ci.publisher import (
            NoPullRequestContext,
            PublishError,
            PublishPermissionError,
        )
        from tmac.delta.models import DeltaScanResult
        from tmac.delta.scanner import DeltaScanError, DeltaScanner
        from tmac.scanner import ScanError, Scanner

        token = _secrets.read_token()

        # ------------------------------------------------------------------
        # Step 1: Determine scan mode and produce result
        # ------------------------------------------------------------------
        result: ScanResult
        include_paths: list[str] | None = None

        # A change can silence its own findings: make that visible to reviewers.
        policy_changes = _policy_changes(directory, ctx.base_ref, ctx.head_ref)
        if policy_changes:
            print(
                "Warning: this change modifies files that control which findings TMAC "
                f"reports; review them: {', '.join(policy_changes)}",
                file=sys.stderr,
            )

        if plan_file:
            # Plan-file mode → DeltaScanner (Terraform only, R1.5)
            logger.debug("CIRunner: plan_file mode → DeltaScanner('%s')", plan_file)
            try:
                result = DeltaScanner().run(plan_file=plan_file)
            except DeltaScanError as exc:
                msg = _secrets.redact(str(exc), token)
                logger.error("CIRunner: DeltaScanner error: %s", msg)
                print(msg, file=sys.stderr)
                return 3
        elif iac_format == "all":
            # Multi-format mode: scan every changed IaC file with its parser
            result = self._run_all_formats(
                directory=directory,
                base_ref=ctx.base_ref if delta_only else None,
                head_ref=ctx.head_ref if delta_only else None,
                exclude=exclude,
                token=token,
                delta_only=delta_only,
                verbose=verbose,  # CI-BUG-08 fix
            )
            if result is None:
                return 3
            if (delta_only and not policy_changes and not result.findings and not result.issues
                    and result.files_scanned == 0):
                # No changed IaC files at all
                logger.debug("CIRunner: no changed IaC files found → exit 0")
                return 0
        else:
            # Single-format mode
            if delta_only:
                base_ref = ctx.base_ref
                head_ref = ctx.head_ref

                if not base_ref or not head_ref:
                    missing = "base_ref" if not base_ref else "head_ref"
                    msg = _secrets.redact(
                        f"Missing required ref: {missing} is not set. "
                        "Provide --base-ref and --head-ref.",
                        token,
                    )
                    print(msg, file=sys.stderr)
                    return 3

                try:
                    # Use format-aware file detection
                    from tmac.ci.git_diff import FORMAT_PATTERNS
                    patterns = FORMAT_PATTERNS.get(iac_format, ("*.tf", "*.tofu"))
                    changed = changed_tf_files(
                        base_ref=base_ref,
                        head_ref=_diff_head(head_ref),
                        repo_dir=directory,
                        pattern=patterns,
                    )
                except (GitRefError, subprocess.CalledProcessError, OSError) as exc:
                    msg = _secrets.redact(f"Could not compute changed files: {exc}", token)
                    print(msg, file=sys.stderr)
                    return 3

                if not changed and not policy_changes:
                    logger.debug("CIRunner: no changed %s files → exit 0", iac_format)
                    return 0

                import os as _os
                include_paths = [
                    str(_os.path.join(_os.path.abspath(directory), p)) for p in changed
                ]
            else:
                include_paths = None

            # Instantiate the correct parser for this format
            parser = _parser_for_format(iac_format)

            try:
                result = Scanner(parser=parser).run_scan(
                    directory=directory,
                    exclude_patterns=exclude,
                    include_paths=include_paths,
                )
            except ScanError as exc:
                msg = _secrets.redact(str(exc), token)
                print(msg, file=sys.stderr)
                return 3

        # ------------------------------------------------------------------
        # Step 2: Determine output path
        # ------------------------------------------------------------------
        fmt = report_fmt or "md"
        out_file = output or f"tmac-report.{fmt}"

        # ------------------------------------------------------------------
        # Step 3: Write the Report_Artifact locally (always).
        # When token is missing, skip the upload and warn, but still write
        # the file so the report is available locally (R4.3).
        # ------------------------------------------------------------------
        reporter = self._build_reporter(fmt)
        try:
            report_content = reporter.generate(result)
        except Exception as exc:
            # CI-BUG-04 fix: serialization errors in reporter must not crash the pipeline.
            msg = _secrets.redact(f"Could not generate report: {exc}", token)
            print(f"Warning: {msg}", file=sys.stderr)
            report_content = "<!-- TMAC: report generation failed -->\n"
        try:
            with open(out_file, "w", encoding="utf-8") as fh:
                fh.write(report_content)
            logger.debug("CIRunner: report written to '%s'", out_file)
        except OSError as exc:
            msg = _secrets.redact(f"Could not write report to '{out_file}': {exc}", token)
            print(msg, file=sys.stderr)
            # Don't abort — proceed with findings-based exit

        if not token:
            # Token missing: skip artifact upload and comment publishing (R4.3)
            print(
                "Warning: No CI token found (GITHUB_TOKEN / CI_JOB_TOKEN / TMAC_TOKEN). "
                "Skipping artifact upload and comment publishing.",
                file=sys.stderr,
            )

        # ------------------------------------------------------------------
        # Step 4: Format the comment
        # ------------------------------------------------------------------
        formatter = CommentFormatter()
        max_length = 65536 if ctx.platform == "github" else 1_000_000

        introduced = 0
        resolved = 0
        if isinstance(result, DeltaScanResult):
            introduced = result.findings_introduced
            resolved = result.findings_resolved
        else:
            # For full scans (non-delta), 'introduced' shows total active findings
            # so the comment header is meaningful ("12 findings" not "0 introduced").
            introduced = len(result.findings)
            resolved = 0

        comment_ctx = CommentContext(
            fail_on=fail_on,
            artifact_ref=out_file,
            max_length=max_length,
            introduced=introduced,
            resolved=resolved,
            repo_url=(
                f"https://github.com/{ctx.repo}" if ctx.platform == "github" and ctx.repo else ""
            ),
            # Link to the PR head (files may not exist / differ on the default branch).
            ref=(ctx.head_ref if ctx.head_ref != "HEAD" else "") or os.environ.get("GITHUB_SHA", "") or "HEAD",
            source_root=directory,
            policy_changes=tuple(policy_changes),
        )
        # --- AI remediation (v1.9.0) ---
        ai_suggestions: list = []
        if suggest_fixes and result.findings:
            try:
                from tmac.remediation.engine import RemediationConfig, RemediationEngine
                from tmac.config import load_config as _load_cfg
                _cfg = _load_cfg()
                _rem_cfg = _cfg.get("remediation", {})
                rem_config = RemediationConfig(
                    provider=_rem_cfg.get("provider", "anthropic"),
                    model=_rem_cfg.get("model", "claude-3-haiku-20240307"),
                    base_url=_rem_cfg.get("base_url", ""),
                    max_suggestions=_rem_cfg.get("max_suggestions", 5),
                    min_severity=_rem_cfg.get("min_severity", "high"),
                )
                engine = RemediationEngine(rem_config)
                ai_suggestions = engine.suggest(result.findings, iac_format=iac_format)
                logger.debug("CIRunner: generated %d AI fix suggestions", len(ai_suggestions))
            except Exception as exc:
                logger.warning("CIRunner: AI remediation failed — %s", exc)
                # Never block the pipeline because of AI failures

        try:
            body = formatter.format(result, comment_ctx, suggestions=ai_suggestions)
        except Exception as exc:
            # CI-BUG-05 fix: formatter crash must not propagate.
            msg = _secrets.redact(f"Could not format comment: {exc}", token)
            logger.warning("CIRunner: %s", msg)
            body = f"<!-- tmac:pr-comment:v1 -->\n⚠️ TMAC comment formatting failed: {msg}\n"
        if result.issues:
            body += (
                f"\n\n> ⚠️ **Incomplete scan:** {len(result.issues)} file(s)/rule(s) could not be "
                "processed, so this result may be missing findings. See the job log.\n"
            )
        body = _secrets.redact(body, token)

        # ------------------------------------------------------------------
        # Step 5: Publish (only when token present, comment enabled, R3.6, R4.3)
        # ------------------------------------------------------------------
        if comment and token:
            publisher = self._build_publisher(ctx, token)
            if publisher is not None:
                try:
                    publisher.publish(ctx, body)
                    logger.debug("CIRunner: comment published successfully.")
                except NoPullRequestContext as exc:
                    msg = _secrets.redact(str(exc), token)
                    logger.debug("CIRunner: no PR context — skipping publish: %s", msg)
                except PublishPermissionError as exc:
                    msg = _secrets.redact(str(exc), token)
                    print(
                        f"Warning: Comment publish failed (permission error): {msg}",
                        file=sys.stderr,
                    )
                    # Artifact retained; do not change exit code (R3.7, R6.6)
                except (PublishError, ConnectionError, OSError) as exc:
                    # CI-BUG-02 fix: ConnectionError from _StdlibHttpTransport was
                    # not caught here, causing unhandled crash on DNS/network failure.
                    msg = _secrets.redact(str(exc), token)
                    print(
                        f"Warning: Comment publish failed: {msg}",
                        file=sys.stderr,
                    )
                    # Artifact retained; do not change exit code (R3.7, R6.6)
        elif comment and not token:
            # Already reported above; just log for debugging
            logger.debug("CIRunner: comment skipped — no token.")

        # ------------------------------------------------------------------
        # Step 6: Fail closed on an incomplete scan, else findings-based exit code
        # ------------------------------------------------------------------
        if result.issues:
            print(
                f"Warning: the scan is incomplete ({len(result.issues)} issue(s)):",
                file=sys.stderr,
            )
            for issue in result.issues:
                print(f"  [{issue.kind}] {_secrets.redact(issue.message, token)}", file=sys.stderr)
            if not lenient:
                return 3
        return self._compute_exit_code(result.findings, fail_on)

    # -----------------------------------------------------------------
    # Internal helpers
    # -----------------------------------------------------------------

    def _run_all_formats(
        self,
        *,
        directory: str,
        base_ref: str | None,
        head_ref: str | None,
        exclude: list[str],
        token: str,
        delta_only: bool,
        verbose: bool = False,  # CI-BUG-08 fix
    ) -> ScanResult | None:
        """Scan all IaC formats, merge findings into one ScanResult.

        Returns None if a fatal error occurs (caller should return exit code 3).
        """
        from tmac.ci import secrets as _secrets
        from tmac.ci.git_diff import FORMAT_PATTERNS, GitRefError, changed_tf_files
        from tmac.models.finding import ScanIssue, ScanMetadata, ScanResult, ScanStatistics
        from tmac.scanner import ScanError, Scanner
        import time

        start = time.time()
        all_findings: list = []
        all_issues: list[ScanIssue] = []
        _fmt_results_cache: list = []  # track per-format results for suppressed_findings
        total_files = 0
        total_resources = 0
        rules_loaded = 0

        formats = list(FORMAT_PATTERNS.keys())

        # Fail closed: without usable refs nothing would be scanned and the run
        # would pass as if there were no changes.
        if delta_only and (not base_ref or not head_ref):
            missing = "base_ref" if not base_ref else "head_ref"
            print(
                f"Missing required ref: {missing} is not set. "
                "Provide --base-ref and --head-ref, or use --no-delta-only.",
                file=sys.stderr,
            )
            return None

        for fmt in formats:
            patterns = FORMAT_PATTERNS[fmt]

            if delta_only:
                try:
                    changed = changed_tf_files(
                        base_ref=base_ref,
                        head_ref=_diff_head(head_ref),
                        repo_dir=directory,
                        pattern=patterns,
                    )
                except (GitRefError, subprocess.CalledProcessError, OSError) as exc:
                    msg = _secrets.redact(f"Could not compute changed files: {exc}", token)
                    print(msg, file=sys.stderr)
                    return None
                if not changed:
                    continue

                import os as _os
                include_paths: list[str] | None = [
                    str(_os.path.join(_os.path.abspath(directory), p)) for p in changed
                ]
            else:
                include_paths = None

            parser = _parser_for_format(fmt)
            try:
                fmt_result = Scanner(parser=parser).run_scan(
                    directory=directory,
                    exclude_patterns=exclude,
                    include_paths=include_paths,
                    verbose=verbose,  # CI-BUG-08 fix
                )
            except ScanError as exc:
                msg = _secrets.redact(str(exc), token)
                print(f"CIRunner[all]: scan failed for {fmt}: {msg}", file=sys.stderr)
                return None

            all_findings.extend(fmt_result.findings)
            all_issues.extend(fmt_result.issues)
            _fmt_results_cache.append(fmt_result)
            total_files += fmt_result.files_scanned
            total_resources += fmt_result.statistics.total_resources
            rules_loaded = max(rules_loaded, fmt_result.rules_loaded)

        from tmac.models.finding import ScanStatistics, SuppressedFinding
        all_suppressed: list[SuppressedFinding] = []
        # aggregate suppressed_findings from each format scan
        for fmt_result_obj in _fmt_results_cache:
            all_suppressed.extend(getattr(fmt_result_obj, "suppressed_findings", []))

        return ScanResult(
            metadata=ScanMetadata(
                scanned_directory=directory,
                execution_time_seconds=time.time() - start,
            ),
            statistics=ScanStatistics.from_findings(all_findings, total_resources=total_resources),
            findings=all_findings,
            files_scanned=total_files,
            rules_loaded=rules_loaded,
            files_failed=sum(1 for i in all_issues if i.kind == "parse"),
            issues=all_issues,
            suppressed_findings=all_suppressed,
        )

    @staticmethod
    def _build_reporter(fmt: str) -> BaseReporter:
        """Return the reporter matching the requested format."""
        from tmac.reporters import get_reporter
        return get_reporter(fmt)

    @staticmethod
    def _build_publisher(ctx: CIContext, token: str) -> CommentPublisher | None:
        """Instantiate the appropriate publisher for the platform.

        Returns None when the platform is not recognized or the api_base is insecure.
        """
        from tmac.ci.publisher import (
            GitHubCommentPublisher,
            GitLabCommentPublisher,
        )

        # Security: refuse to send tokens over plain HTTP (V3 audit)
        api_base = ctx.api_base or ""
        if api_base and not api_base.startswith("https://"):
            logger.warning(
                "CIRunner: api_base '%s' does not use HTTPS — refusing to publish comment "
                "(token would be sent in plaintext). Set a valid HTTPS API URL.",
                api_base,
            )
            return None

        transport = _StdlibHttpTransport()
        platform = (ctx.platform or "").lower()
        if platform == "github":
            return GitHubCommentPublisher(transport, token)
        elif platform == "gitlab":
            return GitLabCommentPublisher(transport, token)
        else:
            logger.debug("CIRunner: unknown platform '%s' — skipping publish.", platform)
            return None
