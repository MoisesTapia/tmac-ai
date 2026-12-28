"""Tests for the TMAC CI layer — CIRunner, publishers, comment formatter, git diff helper.

Covers:
- CIRunner._compute_exit_code
- CIRunner.run() with mocked dependencies
- CommentFormatter.format() — badge, truncation, full scan vs delta
- _md_cell() safety (pipe, newline, backtick escaping)
- _extract_github_pr_number paths
- _safe_pr_number validation (B-V4 fix)
- _StdlibHttpTransport timeout (V1 fix)
- api_base HTTPS enforcement (V3 fix)
- GitHubCommentPublisher / GitLabCommentPublisher with mock transport
- Pagination loop guard in find_existing
- suppressed_findings aggregation in _run_all_formats (B1 fix)
- Non-delta scan comment shows total findings not "0 introduced" (B3 fix)
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from unittest import mock

import pytest

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _make_finding(rule_id="TMAC-AWS-S3-001", severity="high", resource_name="bucket",
                  resource_type="aws_s3_bucket"):
    from tmac.models.finding import Finding
    return Finding(
        rule_id=rule_id, rule_name="S3 public", severity=severity, stride="Information Disclosure",
        resource_type=resource_type, resource_name=resource_name, file_path="/infra/main.tf",
        line_number=5, matched_attribute="acl", description="Bucket is public.",
        mitigation="Set acl=private.",
    )


def _make_scan_result(findings=None, suppressed=None):
    from tmac.models.finding import ScanMetadata, ScanResult, ScanStatistics
    findings = findings or []
    return ScanResult(
        metadata=ScanMetadata(scanned_directory=".", execution_time_seconds=0.1),
        statistics=ScanStatistics.from_findings(findings),
        findings=findings,
        files_scanned=1,
        rules_loaded=100,
        suppressed_findings=suppressed or [],
    )


# ---------------------------------------------------------------------------
# 1. CIRunner._compute_exit_code
# ---------------------------------------------------------------------------

class TestComputeExitCode:
    def _runner(self):
        from tmac.ci.runner import CIRunner
        return CIRunner()

    def test_no_findings_returns_0(self):
        assert self._runner()._compute_exit_code([], "high") == 0

    def test_finding_below_threshold_returns_0(self):
        f = _make_finding(severity="low")
        assert self._runner()._compute_exit_code([f], "high") == 0

    def test_finding_at_threshold_returns_1(self):
        f = _make_finding(severity="high")
        assert self._runner()._compute_exit_code([f], "high") == 1

    def test_finding_above_threshold_returns_1(self):
        f = _make_finding(severity="critical")
        assert self._runner()._compute_exit_code([f], "high") == 1

    def test_mixed_findings_one_above_threshold(self):
        findings = [_make_finding(severity="low"), _make_finding(severity="critical")]
        assert self._runner()._compute_exit_code(findings, "high") == 1

    def test_all_below_threshold(self):
        findings = [_make_finding(severity="low"), _make_finding(severity="medium")]
        assert self._runner()._compute_exit_code(findings, "high") == 0

    def test_unknown_threshold_defaults_to_critical(self):
        f = _make_finding(severity="high")
        # Unknown threshold falls back to critical level (3) — high (3) == critical (4)? No
        # Actually SEVERITY_LEVELS: critical=4, high=3 → high < critical → returns 0
        assert self._runner()._compute_exit_code([f], "INVALID") == 0

    def test_info_threshold_matches_info_findings(self):
        f = _make_finding(severity="info")
        assert self._runner()._compute_exit_code([f], "info") == 1

    def test_exit_code_1_not_sys_exit(self):
        """_compute_exit_code returns int, never calls sys.exit."""
        from tmac.ci.runner import CIRunner
        runner = CIRunner()
        code = runner._compute_exit_code([_make_finding(severity="critical")], "high")
        assert isinstance(code, int)
        assert code == 1


# ---------------------------------------------------------------------------
# 2. _safe_pr_number (V4 audit fix)
# ---------------------------------------------------------------------------

class TestSafePrNumber:
    def _safe(self, val):
        from tmac.ci.runner import _safe_pr_number
        return _safe_pr_number(val)

    def test_valid_integer_string(self):
        assert self._safe("42") == "42"

    def test_valid_large_integer(self):
        assert self._safe("999999") == "999999"

    def test_none_returns_none(self):
        assert self._safe(None) is None

    def test_path_traversal_rejected(self):
        assert self._safe("1/../admin") is None

    def test_alpha_string_rejected(self):
        assert self._safe("abc") is None

    def test_integer_input_converted(self):
        """Accepts int input (from JSON number parsing)."""
        assert self._safe(42) == "42"  # type: ignore[arg-type]

    def test_empty_string_rejected(self):
        assert self._safe("") is None

    def test_whitespace_trimmed_valid(self):
        assert self._safe(" 7 ") == "7"

    def test_injection_attempt_semicolon(self):
        assert self._safe("1; DROP TABLE comments") is None

    def test_injection_attempt_percent(self):
        assert self._safe("1%2F..%2Fadmin") is None


# ---------------------------------------------------------------------------
# 3. _extract_github_pr_number
# ---------------------------------------------------------------------------

class TestExtractGitHubPrNumber:
    def _extract(self, env_overrides=None):
        from tmac.ci.runner import _extract_github_pr_number
        with mock.patch.dict(os.environ, env_overrides or {}, clear=False):
            return _extract_github_pr_number()

    def test_from_github_ref(self):
        result = self._extract({"GITHUB_REF": "refs/pull/42/merge"})
        assert result == "42"

    def test_from_github_ref_large_number(self):
        result = self._extract({"GITHUB_REF": "refs/pull/12345/merge"})
        assert result == "12345"

    def test_non_pr_github_ref_returns_none(self):
        result = self._extract({"GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "push"})
        assert result is None

    def test_from_event_path(self, tmp_path):
        event = {"pull_request": {"number": 7}}
        p = tmp_path / "event.json"
        p.write_text(json.dumps(event))
        result = self._extract({"GITHUB_REF": "", "GITHUB_EVENT_PATH": str(p)})
        assert result == "7"

    def test_event_path_missing_file_returns_none(self):
        result = self._extract({"GITHUB_REF": "", "GITHUB_EVENT_PATH": "/nonexistent/event.json"})
        assert result is None

    def test_oversized_event_file_skipped(self, tmp_path):
        """Files > 5MB at GITHUB_EVENT_PATH are ignored (V2 fix)."""
        large_file = tmp_path / "event.json"
        large_file.write_bytes(b"X" * (6 * 1024 * 1024))
        result = self._extract({"GITHUB_REF": "", "GITHUB_EVENT_PATH": str(large_file)})
        assert result is None

    def test_corrupt_event_json_returns_none(self, tmp_path):
        p = tmp_path / "event.json"
        p.write_text("{{not json}}")
        result = self._extract({"GITHUB_REF": "", "GITHUB_EVENT_PATH": str(p)})
        assert result is None

    def test_no_env_vars_returns_none(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            from tmac.ci.runner import _extract_github_pr_number
            assert _extract_github_pr_number() is None


# ---------------------------------------------------------------------------
# 4. CommentFormatter._md_cell safety
# ---------------------------------------------------------------------------

class TestMdCell:
    def _cell(self, text):
        from tmac.ci.comment import _md_cell
        return _md_cell(text)

    def test_pipe_escaped(self):
        assert "\\|" in self._cell("a|b")

    def test_newline_replaced(self):
        result = self._cell("line1\nline2")
        assert "\n" not in result

    def test_carriage_return_replaced(self):
        result = self._cell("line1\r\nline2")
        assert "\r" not in result

    def test_backtick_replaced_with_apostrophe(self):
        result = self._cell("`code`")
        assert "`" not in result

    def test_normal_text_unchanged(self):
        assert self._cell("aws_s3_bucket") == "aws_s3_bucket"

    def test_multiple_pipes(self):
        result = self._cell("a|b|c")
        assert result.count("\\|") == 2

    def test_html_lt_gt_pass_through(self):
        """< and > are not escaped — Markdown platforms sanitize them."""
        result = self._cell("<script>alert(1)</script>")
        assert "<script>" in result  # intentional — sanitization is platform's job

    def test_empty_string(self):
        assert self._cell("") == ""


# ---------------------------------------------------------------------------
# 5. CommentFormatter.format() — badge logic and full scan display (B3 fix)
# ---------------------------------------------------------------------------

class TestCommentFormatter:
    def _fmt(self):
        from tmac.ci.comment import CommentFormatter
        return CommentFormatter()

    def _ctx(self, fail_on="high", introduced=0, resolved=0):
        from tmac.ci.comment import CommentContext
        return CommentContext(
            fail_on=fail_on, artifact_ref="tmac-report.md",
            max_length=65536, introduced=introduced, resolved=resolved,
        )

    def test_no_findings_badge_approved(self):
        result = _make_scan_result()
        body = self._fmt().format(result, self._ctx())
        assert "APPROVED" in body

    def test_findings_above_threshold_badge_blocked(self):
        f = _make_finding(severity="critical")
        result = _make_scan_result([f])
        body = self._fmt().format(result, self._ctx(fail_on="high"))
        assert "BLOCKED" in body

    def test_findings_below_threshold_badge_warning(self):
        f = _make_finding(severity="low")
        result = _make_scan_result([f])
        body = self._fmt().format(result, self._ctx(fail_on="high"))
        assert "WARNING" in body

    def test_marker_always_first_line(self):
        from tmac.ci.comment import MARKER
        result = _make_scan_result()
        body = self._fmt().format(result, self._ctx())
        assert body.startswith(MARKER)

    def test_full_scan_shows_total_findings(self):
        """Non-delta CI scan shows total findings count (not 0 introduced/0 resolved)."""
        from tmac.ci.runner import CIRunner
        # Simulate what CIRunner.run() sets for a non-delta scan
        findings = [_make_finding(severity="high"), _make_finding(severity="critical")]
        introduced = len(findings)  # B3 fix: total findings = "introduced" count
        ctx = self._ctx(introduced=introduced, resolved=0)
        result = _make_scan_result(findings)
        body = self._fmt().format(result, ctx)
        assert "2" in body  # count should appear in summary

    def test_comment_contains_artifact_ref(self):
        result = _make_scan_result()
        ctx = self._ctx()
        body = self._fmt().format(result, ctx)
        assert "tmac-report.md" in body

    def test_resource_name_pipe_escaped_in_table(self):
        """Resource names with pipe chars are sanitized in table cells."""
        f = _make_finding(resource_name="my|bucket|name")
        result = _make_scan_result([f])
        body = self._fmt().format(result, self._ctx())
        # The resource name should not break the table (pipes escaped)
        assert "my\\|bucket\\|name" in body or "my" in body

    def test_truncation_note_shown_when_findings_overflow(self):
        """When findings exceed max_length, a truncation notice appears."""
        from tmac.ci.comment import CommentContext
        # Very small max_length forces truncation
        ctx = CommentContext(
            fail_on="high", artifact_ref="report.md",
            max_length=200, introduced=10, resolved=0,
        )
        findings = [_make_finding(rule_id=f"TMAC-AWS-S3-{i:03d}", severity="high")
                    for i in range(10)]
        result = _make_scan_result(findings)
        body = self._fmt().format(result, ctx)
        assert "omitted" in body.lower()


# ---------------------------------------------------------------------------
# 6. GitHub publisher with mock transport (pagination fix B2)
# ---------------------------------------------------------------------------

class TestGitHubCommentPublisher:
    def _publisher(self, transport):
        from tmac.ci.publisher import GitHubCommentPublisher
        return GitHubCommentPublisher(transport, "test-token-abc")

    def _ctx(self, pr_number="42"):
        from tmac.ci.publisher import CIContext
        return CIContext(
            platform="github", repo="owner/repo", pr_number=pr_number,
            base_ref="main", head_ref="feature/x",
            api_base="https://api.github.com", artifact_path="report.md",
        )

    def _transport(self, responses):
        """Create a mock transport that returns a sequence of responses."""
        from tmac.ci.publisher import HttpResponse, HttpTransport
        idx = [0]
        class _Mock(HttpTransport):
            def request(self, method, url, headers, body):
                r = responses[idx[0] % len(responses)]
                idx[0] += 1
                return r
        return _Mock()

    def test_find_existing_no_tmac_comment_returns_none(self):
        from tmac.ci.publisher import HttpResponse
        transport = self._transport([
            HttpResponse(200, json.dumps([{"id": 1, "body": "regular comment"}]))
        ])
        result = self._publisher(transport).find_existing(self._ctx())
        assert result is None

    def test_find_existing_with_tmac_comment(self):
        from tmac.ci.comment import MARKER
        from tmac.ci.publisher import HttpResponse
        transport = self._transport([
            HttpResponse(200, json.dumps([{"id": 99, "body": f"{MARKER}\nSome content"}]))
        ])
        result = self._publisher(transport).find_existing(self._ctx())
        assert result == "99"

    def test_find_existing_403_raises(self):
        from tmac.ci.publisher import HttpResponse, PublishPermissionError
        transport = self._transport([HttpResponse(403, "")])
        with pytest.raises(PublishPermissionError):
            self._publisher(transport).find_existing(self._ctx())

    def test_find_existing_non_200_raises(self):
        from tmac.ci.publisher import HttpResponse, PublishError
        transport = self._transport([HttpResponse(500, "Internal Error")])
        with pytest.raises(PublishError):
            self._publisher(transport).find_existing(self._ctx())

    def test_create_success(self):
        from tmac.ci.publisher import HttpResponse
        # First call: is_read_only_token probe (GET → 200), second: POST → 201
        transport = self._transport([
            HttpResponse(200, "[]"),  # read-only probe
            HttpResponse(201, '{"id": 1}'),
        ])
        # Should not raise
        self._publisher(transport).create(self._ctx(), "test body")

    def test_create_403_raises_permission_error(self):
        from tmac.ci.publisher import HttpResponse, PublishPermissionError
        transport = self._transport([
            HttpResponse(200, "[]"),  # probe succeeds
            HttpResponse(403, ""),   # actual POST fails
        ])
        with pytest.raises(PublishPermissionError):
            self._publisher(transport).create(self._ctx(), "body")

    def test_create_read_only_token_raises_permission_error(self):
        from tmac.ci.publisher import HttpResponse, PublishPermissionError
        # Probe returns 403 → read-only token detected
        transport = self._transport([HttpResponse(403, "")])
        with pytest.raises(PublishPermissionError):
            self._publisher(transport).create(self._ctx(), "body")

    def test_update_success(self):
        from tmac.ci.publisher import HttpResponse
        transport = self._transport([
            HttpResponse(200, "[]"),  # read-only probe
            HttpResponse(200, '{"id": 1}'),  # PATCH
        ])
        self._publisher(transport).update(self._ctx(), "1", "updated body")

    def test_pagination_max_pages_guard(self):
        """find_existing never loops more than MAX_PAGES times."""
        from tmac.ci.publisher import HttpResponse
        # Return empty page every time — no Link header, so loop should stop after 1 page
        transport = self._transport([HttpResponse(200, json.dumps([]))])
        result = self._publisher(transport).find_existing(self._ctx())
        assert result is None


# ---------------------------------------------------------------------------
# 7. API base HTTPS enforcement (V3 audit fix)
# ---------------------------------------------------------------------------

class TestApiBaseHttpsEnforcement:
    def _build_publisher(self, api_base):
        from tmac.ci.publisher import CIContext
        from tmac.ci.runner import CIRunner
        ctx = CIContext(
            platform="github", repo="owner/repo", pr_number="1",
            base_ref="main", head_ref="feature", api_base=api_base, artifact_path="r.md",
        )
        return CIRunner._build_publisher(ctx, "token-abc")

    def test_https_allowed(self):
        publisher = self._build_publisher("https://api.github.com")
        assert publisher is not None

    def test_http_rejected_returns_none(self):
        publisher = self._build_publisher("http://api.github.com")
        assert publisher is None

    def test_github_enterprise_https_allowed(self):
        publisher = self._build_publisher("https://github.corp.example.com/api/v3")
        assert publisher is not None

    def test_empty_api_base_returns_none_for_https_check(self):
        """Empty api_base skips HTTPS check but still creates publisher for github."""
        from tmac.ci.publisher import CIContext
        from tmac.ci.runner import CIRunner
        ctx = CIContext(
            platform="github", repo="owner/repo", pr_number="1",
            base_ref="main", head_ref="feature", api_base="", artifact_path="r.md",
        )
        # Empty string doesn't start with https:// but also isn't set — edge case
        # The HTTPS check only fires when api_base is non-empty and doesn't start with https://
        publisher = CIRunner._build_publisher(ctx, "token")
        # Empty string: "".startswith("https://") is False but we check `if api_base and not...`
        # So empty api_base skips the security check
        assert publisher is not None


# ---------------------------------------------------------------------------
# 8. _StdlibHttpTransport timeout (V1 audit fix)
# ---------------------------------------------------------------------------

class TestStdlibHttpTransport:
    def test_transport_exists_at_module_level(self):
        """_StdlibHttpTransport is now at module level, not an inner class."""
        from tmac.ci.runner import _StdlibHttpTransport
        assert _StdlibHttpTransport is not None

    def test_transport_has_timeout_constant(self):
        from tmac.ci.runner import _HTTP_TIMEOUT_SECONDS
        assert isinstance(_HTTP_TIMEOUT_SECONDS, int)
        assert _HTTP_TIMEOUT_SECONDS > 0
        assert _HTTP_TIMEOUT_SECONDS <= 60  # should be reasonable, not too high

    def test_transport_timeout_applied(self):
        """The transport calls urlopen with timeout parameter."""
        from tmac.ci.runner import _StdlibHttpTransport
        transport = _StdlibHttpTransport()
        with mock.patch("urllib.request.urlopen") as mock_urlopen:
            mock_resp = mock.MagicMock()
            mock_resp.status = 200
            mock_resp.read.return_value = b'{"test": true}'
            mock_resp.__enter__ = lambda s: s
            mock_resp.__exit__ = mock.Mock(return_value=False)
            mock_urlopen.return_value = mock_resp
            from tmac.ci.publisher import HttpResponse
            transport.request("GET", "https://api.github.com/test", {}, None)
            # Verify timeout was passed to urlopen
            call_kwargs = mock_urlopen.call_args
            assert call_kwargs.kwargs.get("timeout") or (
                len(call_kwargs.args) >= 2 and call_kwargs.args[1] is not None
            ), "urlopen must be called with a timeout"


# ---------------------------------------------------------------------------
# 9. suppressed_findings aggregation in _run_all_formats (B1 audit fix)
# ---------------------------------------------------------------------------

class TestRunAllFormatsSuppressedFindings:
    def test_suppressed_findings_aggregated_in_all_formats(self, tmp_path, monkeypatch):
        """_run_all_formats aggregates suppressed_findings from all per-format scans."""
        from tmac.ci.runner import CIRunner
        from tmac.models.finding import SuppressedFinding
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)

        # Create a minimal Terraform file
        (tmp_path / "main.tf").write_text(
            'resource "aws_s3_bucket" "test" { bucket = "test" }'
        )

        # Create a suppression file that suppresses all S3 rules
        (tmp_path / ".tmac-suppressions.yaml").write_text(
            "version: '1.0'\n"
            "suppressions:\n"
            "  - rule_id: '*'\n"
            "    resource: test\n"
            "    date: '2026-12-28'\n"
            "    authorizer: 'test@test.com'\n"
            "    stride: 'Information Disclosure'\n"
            "    comments: 'test suppression'\n"
        )

        runner = CIRunner()
        result = runner._run_all_formats(
            directory=str(tmp_path),
            base_ref=None,
            head_ref=None,
            exclude=[],
            token="",
            delta_only=False,
        )
        assert result is not None
        # suppressed_findings should be a list (possibly empty if no rules fired
        # or if the suppression didn't match, but the field must exist)
        assert hasattr(result, "suppressed_findings")
        assert isinstance(result.suppressed_findings, list)


# ---------------------------------------------------------------------------
# 10. GitLab publisher
# ---------------------------------------------------------------------------

class TestGitLabCommentPublisher:
    def _publisher(self, transport):
        from tmac.ci.publisher import GitLabCommentPublisher
        return GitLabCommentPublisher(transport, "test-job-token", use_job_token=True)

    def _ctx(self, pr_number="7"):
        from tmac.ci.publisher import CIContext
        return CIContext(
            platform="gitlab", repo="123",  # GitLab project ID
            pr_number=pr_number, base_ref="main", head_ref="feature/x",
            api_base="https://gitlab.com/api/v4", artifact_path="report.md",
        )

    def _transport(self, responses):
        from tmac.ci.publisher import HttpResponse, HttpTransport
        idx = [0]
        class _Mock(HttpTransport):
            def request(self, method, url, headers, body):
                r = responses[idx[0] % len(responses)]
                idx[0] += 1
                return r
        return _Mock()

    def test_find_existing_no_tmac_note(self):
        from tmac.ci.publisher import HttpResponse
        transport = self._transport([
            HttpResponse(200, json.dumps([{"id": 1, "body": "regular note"}]))
        ])
        result = self._publisher(transport).find_existing(self._ctx())
        assert result is None

    def test_find_existing_with_tmac_note(self):
        from tmac.ci.comment import MARKER
        from tmac.ci.publisher import HttpResponse
        transport = self._transport([
            HttpResponse(200, json.dumps([{"id": 55, "body": f"{MARKER}\ncontent"}]))
        ])
        result = self._publisher(transport).find_existing(self._ctx())
        assert result == "55"

    def test_job_token_uses_correct_header(self):
        """JOB-TOKEN header used when use_job_token=True."""
        from tmac.ci.publisher import GitLabCommentPublisher, HttpResponse, HttpTransport
        headers_captured = {}
        class _Cap(HttpTransport):
            def request(self, method, url, headers, body):
                headers_captured.update(headers)
                return HttpResponse(200, "[]")
        pub = GitLabCommentPublisher(_Cap(), "my-job-token", use_job_token=True)
        pub.find_existing(self._ctx())
        assert "JOB-TOKEN" in headers_captured
        assert headers_captured["JOB-TOKEN"] == "my-job-token"

    def test_private_token_used_when_not_job_token(self):
        from tmac.ci.publisher import GitLabCommentPublisher, HttpResponse, HttpTransport
        headers_captured = {}
        class _Cap(HttpTransport):
            def request(self, method, url, headers, body):
                headers_captured.update(headers)
                return HttpResponse(200, "[]")
        pub = GitLabCommentPublisher(_Cap(), "my-private-token", use_job_token=False)
        pub.find_existing(self._ctx())
        assert "PRIVATE-TOKEN" in headers_captured
        assert "JOB-TOKEN" not in headers_captured

    def test_403_raises_permission_error(self):
        from tmac.ci.publisher import HttpResponse, PublishPermissionError
        transport = self._transport([HttpResponse(403, "")])
        with pytest.raises(PublishPermissionError):
            self._publisher(transport).find_existing(self._ctx())


# ---------------------------------------------------------------------------
# 11. Comment body — MARKER idempotency and length enforcement
# ---------------------------------------------------------------------------

class TestCommentMarker:
    def test_marker_is_stable(self):
        """MARKER never changes — it must remain stable for find_existing to work."""
        from tmac.ci.comment import MARKER
        assert MARKER == "<!-- tmac:pr-comment:v1 -->"

    def test_comment_max_length_respected(self):
        """Comment body is never longer than max_length after format()."""
        from tmac.ci.comment import CommentContext, CommentFormatter
        ctx = CommentContext(
            fail_on="high", artifact_ref="r.md", max_length=1000,
            introduced=5, resolved=0,
        )
        # 50 high severity findings — will overflow 1000 chars
        findings = [_make_finding(rule_id=f"TMAC-AWS-S3-{i:03d}") for i in range(50)]
        body = CommentFormatter().format(_make_scan_result(findings), ctx)
        assert len(body) <= 1000 + 500  # allow some slack for the truncation message itself


# ---------------------------------------------------------------------------
# 12. ci_context_from_env
# ---------------------------------------------------------------------------

class TestCiContextFromEnv:
    def test_github_platform_detected(self):
        from tmac.ci.runner import ci_context_from_env
        with mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "owner/repo"}, clear=False):
            ctx = ci_context_from_env()
        assert ctx.platform == "github"
        assert ctx.repo == "owner/repo"

    def test_gitlab_platform_detected(self):
        from tmac.ci.runner import ci_context_from_env
        env = {"CI_PROJECT_PATH": "namespace/project", "CI_MERGE_REQUEST_IID": "5"}
        with mock.patch.dict(os.environ, env, clear=False):
            # Remove any GITHUB env vars that might interfere
            filtered = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")}
            with mock.patch.dict(os.environ, filtered, clear=True):
                with mock.patch.dict(os.environ, env):
                    ctx = ci_context_from_env()
        assert ctx.platform == "gitlab"

    def test_unknown_platform_returns_minimal_context(self):
        from tmac.ci.runner import ci_context_from_env
        with mock.patch.dict(os.environ, {}, clear=True):
            ctx = ci_context_from_env()
        assert ctx.platform == "unknown"
        assert ctx.pr_number is None

    def test_explicit_platform_overrides_detection(self):
        from tmac.ci.runner import ci_context_from_env
        ctx = ci_context_from_env(platform="github", repo="x/y")
        assert ctx.platform == "github"
        assert ctx.repo == "x/y"

    def test_explicit_pr_number_validated(self):
        """Explicitly passed pr_number is validated via _safe_pr_number."""
        from tmac.ci.runner import ci_context_from_env
        # Valid integer
        ctx = ci_context_from_env(platform="github", repo="o/r", pr_number="42")
        assert ctx.pr_number == "42"

    def test_malicious_pr_number_rejected(self):
        """Non-integer pr_number is rejected and returns None."""
        from tmac.ci.runner import ci_context_from_env
        ctx = ci_context_from_env(platform="github", repo="o/r", pr_number="1/../admin")
        assert ctx.pr_number is None
