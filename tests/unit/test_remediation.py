"""Unit tests for the AI remediation engine."""

import pytest
from unittest.mock import MagicMock, patch
from tmac.remediation.engine import (
    RemediationEngine,
    RemediationConfig,
    SuggestedFix,
    _build_prompt,
    _parse_response,
)
from tmac.models.resource import ResourceModel


def _make_finding(**kwargs):
    """Create a minimal Finding-like object."""
    defaults = dict(
        rule_id="TMAC-AWS-S3-001",
        rule_name="S3 Bucket public ACL",
        severity="Critical",
        stride="Information Disclosure",
        resource_type="aws_s3_bucket",
        resource_name="my_bucket",
        file_path="main.tf",
        line_number=5,
        matched_attribute="acl",
        description="Bucket has public ACL.",
        mitigation="Set acl = 'private'.",
        references=[],
        tags=[],
    )
    defaults.update(kwargs)
    # Use a simple namespace instead of the full Pydantic model
    obj = MagicMock()
    for k, v in defaults.items():
        setattr(obj, k, v)
    return obj


# ---------------------------------------------------------------------------
# _build_prompt
# ---------------------------------------------------------------------------

def test_build_prompt_includes_rule_metadata():
    finding = _make_finding()
    prompt = _build_prompt(finding, "terraform")
    assert "TMAC-AWS-S3-001" in prompt
    assert "aws_s3_bucket" in prompt
    assert "terraform" in prompt
    assert "STRIDE" in prompt
    assert "source code" not in prompt.lower() or "NEVER" in prompt


def test_build_prompt_does_not_include_source_code():
    finding = _make_finding(description="Some secret: sk-abc123xyz")
    prompt = _build_prompt(finding, "k8s")
    # The finding description IS included (it's public rule info, not source code)
    assert "Some secret" in prompt
    # But the full source file content is never referenced
    assert "main.tf" not in prompt  # file path not in prompt body


# ---------------------------------------------------------------------------
# _parse_response
# ---------------------------------------------------------------------------

def test_parse_response_valid():
    response = """
<fix>
  acl = "private"
</fix>
<explanation>
Changed ACL from public-read to private to prevent unauthorized access.
</explanation>
"""
    code, explanation = _parse_response(response)
    assert 'acl = "private"' in code
    assert "private" in explanation


def test_parse_response_missing_fix():
    code, explanation = _parse_response("No fix here, sorry.")
    assert code == ""
    assert explanation == ""


def test_parse_response_fix_only():
    response = "<fix>acl = 'private'</fix>"
    code, explanation = _parse_response(response)
    assert code == "acl = 'private'"
    assert explanation == ""


# ---------------------------------------------------------------------------
# RemediationEngine
# ---------------------------------------------------------------------------

class TestRemediationEngine:
    def test_suggest_empty_when_no_eligible_findings(self):
        cfg = RemediationConfig(min_severity="high")
        engine = RemediationEngine(cfg)
        findings = [_make_finding(severity="Low"), _make_finding(severity="Info")]
        result = engine.suggest(findings)
        assert result == []

    def test_suggest_respects_max_suggestions(self):
        cfg = RemediationConfig(max_suggestions=2, min_severity="info")
        engine = RemediationEngine(cfg)

        # Mock the provider
        mock_provider = MagicMock()
        mock_provider.complete.return_value = (
            "<fix>acl = 'private'</fix>"
            "<explanation>Fixed.</explanation>"
        )

        with patch.object(engine, "_build_provider", return_value=mock_provider):
            findings = [_make_finding(severity="Critical") for _ in range(5)]
            result = engine.suggest(findings)
        assert len(result) <= 2

    def test_suggest_returns_empty_on_provider_import_error(self):
        cfg = RemediationConfig(provider="openai", min_severity="info")
        engine = RemediationEngine(cfg)

        with patch.object(engine, "_build_provider", side_effect=ImportError("no openai")):
            result = engine.suggest([_make_finding(severity="Critical")])
        assert result == []

    def test_suggest_handles_llm_exception_gracefully(self):
        """LLM failure must NEVER break the pipeline."""
        cfg = RemediationConfig(min_severity="info")
        engine = RemediationEngine(cfg)

        mock_provider = MagicMock()
        mock_provider.complete.side_effect = Exception("API timeout")

        with patch.object(engine, "_build_provider", return_value=mock_provider):
            result = engine.suggest([_make_finding(severity="Critical")])
        # Returns empty list, does not raise
        assert isinstance(result, list)

    def test_suggest_sorts_by_severity(self):
        """Critical findings are suggested before High."""
        cfg = RemediationConfig(max_suggestions=10, min_severity="info")
        engine = RemediationEngine(cfg)

        mock_provider = MagicMock()
        mock_provider.complete.return_value = "<fix>fix</fix><explanation>ok</explanation>"

        with patch.object(engine, "_build_provider", return_value=mock_provider):
            findings = [
                _make_finding(severity="Low", rule_id="L"),
                _make_finding(severity="Critical", rule_id="C"),
                _make_finding(severity="High", rule_id="H"),
            ]
            result = engine.suggest(findings)

        # Critical first
        if len(result) >= 2:
            assert result[0].rule_id == "C"

    def test_suggested_fix_has_all_fields(self):
        cfg = RemediationConfig(min_severity="info", max_suggestions=1)
        engine = RemediationEngine(cfg)

        mock_provider = MagicMock()
        mock_provider.complete.return_value = (
            "<fix>  acl = 'private'</fix>"
            "<explanation>Changed to private.</explanation>"
        )

        with patch.object(engine, "_build_provider", return_value=mock_provider):
            result = engine.suggest([_make_finding(severity="Critical")], iac_format="terraform")

        assert len(result) == 1
        fix = result[0]
        assert fix.rule_id == "TMAC-AWS-S3-001"
        assert fix.iac_format == "terraform"
        assert fix.severity == "Critical"
        assert "private" in fix.suggested_code
        assert "Changed" in fix.explanation


# ---------------------------------------------------------------------------
# CommentFormatter with suggestions
# ---------------------------------------------------------------------------

def test_comment_formatter_includes_suggestions():
    from tmac.ci.comment import CommentFormatter, CommentContext
    from tmac.models.finding import ScanResult, ScanStatistics, ScanMetadata

    result = ScanResult(
        metadata=ScanMetadata(scanned_directory="."),
        statistics=ScanStatistics(),
        findings=[],
        files_scanned=0,
        rules_loaded=0,
    )
    ctx = CommentContext(fail_on="high", artifact_ref="report.md", max_length=65536,
                        introduced=0, resolved=0)
    fix = SuggestedFix(
        rule_id="TMAC-AWS-S3-001",
        resource_name="my_bucket",
        resource_type="aws_s3_bucket",
        attribute="acl",
        current_value="public-read",
        suggested_code='  acl = "private"',
        explanation="Changed public-read to private.",
        severity="Critical",
        stride="Information Disclosure",
        iac_format="terraform",
    )
    comment = CommentFormatter().format(result, ctx, suggestions=[fix])
    assert "AI-Suggested Fixes" in comment
    assert "TMAC-AWS-S3-001" in comment
    assert "```suggestion" in comment
    assert 'acl = "private"' in comment
    assert "source code" not in comment.lower() or "not" in comment.lower()


def test_comment_formatter_no_suggestions_section_when_empty():
    from tmac.ci.comment import CommentFormatter, CommentContext
    from tmac.models.finding import ScanResult, ScanStatistics, ScanMetadata
    result = ScanResult(
        metadata=ScanMetadata(scanned_directory="."),
        statistics=ScanStatistics(),
        findings=[],
        files_scanned=0,
        rules_loaded=0,
    )
    ctx = CommentContext(fail_on="high", artifact_ref="report.md", max_length=65536,
                        introduced=0, resolved=0)
    comment = CommentFormatter().format(result, ctx, suggestions=[])
    assert "AI-Suggested Fixes" not in comment
    assert "```suggestion" not in comment


# ---------------------------------------------------------------------------
# Config loading
# ---------------------------------------------------------------------------

def test_config_loads_remediation_section(tmp_path):
    from tmac.config import load_config
    cfg_file = tmp_path / ".tmac.yaml"
    cfg_file.write_text("""
remediation:
  enabled: true
  provider: anthropic
  model: claude-haiku-4-5
  max_suggestions: 3
  min_severity: critical
""")
    config = load_config(str(cfg_file))
    rem = config.get("remediation", {})
    assert rem["enabled"] is True
    assert rem["provider"] == "anthropic"
    assert rem["max_suggestions"] == 3


def test_config_loads_all_format_sections(tmp_path):
    from tmac.config import load_config, get_format_config
    cfg_file = tmp_path / ".tmac.yaml"
    cfg_file.write_text("""
global:
  fail_on: high
  exclude: ["node_modules"]
scan:
  dir: ./infra
cfn:
  dir: ./stacks
  fail_on: critical
k8s:
  dir: ./k8s
bicep:
  dir: ./azure
compose:
  dir: .
""")
    config = load_config(str(cfg_file))
    assert "scan" in config
    assert "cfn" in config
    assert "k8s" in config
    assert "bicep" in config
    assert "compose" in config
    # CFN overrides global fail_on
    cfn_cfg = get_format_config(config, "cfn")
    assert cfn_cfg["fail_on"] == "critical"
    # K8s inherits global fail_on
    k8s_cfg = get_format_config(config, "k8s")
    assert k8s_cfg["fail_on"] == "high"
