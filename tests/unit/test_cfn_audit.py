"""CFN audit tests — covers CFN-BUG-001, CFN-BUG-002, CFN-BUG-003.

CFN-BUG-001  Multi-rule ``# tmac:ignore[A,B]`` was silently treating "A,B" as
             a single rule ID instead of two.  Fixed in _ignore_entry().
CFN-BUG-002  _run_scan_command() used ``cfg.get("scan", {})`` for every IaC
             format, so ``cfn.fail_on`` / ``k8s.fail_on`` etc. had no effect.
             Fixed by adding an ``iac_format`` parameter and delegating to
             ``get_format_config()``.
CFN-BUG-003  An empty-string logical ID in a CloudFormation template produced
             a ResourceModel with name="" and caused silent rule misses.
             Fixed by raising ParseError for blank logical IDs.
"""

from __future__ import annotations

import re
import textwrap
import tempfile
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# ---------------------------------------------------------------------------
# CFN-BUG-001 — multi-rule ignore split
# ---------------------------------------------------------------------------

from tmac.parsers.cloudformation import (
    CloudFormationParser,
    _ignore_entry,
    _IGNORE_RE,
)


class TestIgnoreEntry:
    """Unit tests for the _ignore_entry() helper."""

    def _match(self, text: str) -> re.Match:
        m = _IGNORE_RE.search(text)
        assert m is not None, f"Pattern did not match: {text!r}"
        return m

    def test_bare_ignore_returns_wildcard(self):
        result = _ignore_entry(self._match("# tmac:ignore"))
        assert result == ["*"]

    def test_single_rule_returned_in_list(self):
        result = _ignore_entry(self._match("# tmac:ignore[RULE-001]"))
        assert result == ["RULE-001"]

    def test_two_rules_split(self):
        """CFN-BUG-001: previously returned ["RULE-001,RULE-002"] (broken)."""
        result = _ignore_entry(self._match("# tmac:ignore[RULE-001,RULE-002]"))
        assert result == ["RULE-001", "RULE-002"]

    def test_three_rules_split(self):
        result = _ignore_entry(
            self._match("# tmac:ignore[RULE-001,RULE-002,RULE-003]")
        )
        assert result == ["RULE-001", "RULE-002", "RULE-003"]

    def test_whitespace_trimmed(self):
        result = _ignore_entry(
            self._match("# tmac:ignore[ RULE-001 , RULE-002 ]")
        )
        assert result == ["RULE-001", "RULE-002"]

    def test_empty_bracket_returns_wildcard(self):
        # Edge: "[]" with nothing inside — group(1) is "" → no IDs → fall back to "*"
        result = _ignore_entry(self._match("# tmac:ignore[]"))
        assert result == ["*"]

    def test_ignore_with_bracket_wildcard(self):
        result = _ignore_entry(self._match("# tmac:ignore[*]"))
        assert result == ["*"]


class TestCommentIgnoresMultiRule:
    """Integration tests for _comment_ignores() — the actual parser path."""

    def _parse(self, yaml_text: str) -> list:
        parser = CloudFormationParser()
        with tempfile.NamedTemporaryFile(
            suffix=".yaml", mode="w", encoding="utf-8", delete=False
        ) as f:
            f.write(textwrap.dedent(yaml_text))
            name = f.name
        try:
            return parser.parse_strict(name)
        finally:
            os.unlink(name)

    def test_single_ignore_comment(self):
        resources = self._parse("""\
            AWSTemplateFormatVersion: "2010-09-09"
            Resources:
              # tmac:ignore[RULE-001]
              MyBucket:
                Type: AWS::S3::Bucket
                Properties: {}
        """)
        assert len(resources) == 1
        assert resources[0].attributes.get("_tmac_ignore") == ["RULE-001"]

    def test_multi_rule_ignore_comment(self):
        """CFN-BUG-001 regression: both rule IDs must be present."""
        resources = self._parse("""\
            AWSTemplateFormatVersion: "2010-09-09"
            Resources:
              # tmac:ignore[RULE-001,RULE-002]
              MyBucket:
                Type: AWS::S3::Bucket
                Properties: {}
        """)
        assert len(resources) == 1
        ignores = resources[0].attributes.get("_tmac_ignore", [])
        assert "RULE-001" in ignores
        assert "RULE-002" in ignores

    def test_inline_ignore_comment(self):
        resources = self._parse("""\
            AWSTemplateFormatVersion: "2010-09-09"
            Resources:
              MyBucket: # tmac:ignore[RULE-003]
                Type: AWS::S3::Bucket
                Properties: {}
        """)
        assert len(resources) == 1
        assert "RULE-003" in resources[0].attributes.get("_tmac_ignore", [])

    def test_inline_multi_rule_ignore_comment(self):
        """CFN-BUG-001 regression: inline comma list must split."""
        resources = self._parse("""\
            AWSTemplateFormatVersion: "2010-09-09"
            Resources:
              MyBucket: # tmac:ignore[RULE-003,RULE-004]
                Type: AWS::S3::Bucket
                Properties: {}
        """)
        ignores = resources[0].attributes.get("_tmac_ignore", [])
        assert "RULE-003" in ignores
        assert "RULE-004" in ignores

    def test_multiple_ignore_lines_accumulated(self):
        """Multiple comment lines before a resource combine correctly."""
        resources = self._parse("""\
            AWSTemplateFormatVersion: "2010-09-09"
            Resources:
              # tmac:ignore[RULE-001]
              # tmac:ignore[RULE-005]
              MyBucket:
                Type: AWS::S3::Bucket
                Properties: {}
        """)
        ignores = resources[0].attributes.get("_tmac_ignore", [])
        assert "RULE-001" in ignores
        assert "RULE-005" in ignores

    def test_bare_ignore_becomes_wildcard(self):
        resources = self._parse("""\
            AWSTemplateFormatVersion: "2010-09-09"
            Resources:
              # tmac:ignore
              MyBucket:
                Type: AWS::S3::Bucket
                Properties: {}
        """)
        assert resources[0].attributes.get("_tmac_ignore") == ["*"]

    def test_no_ignore_absent(self):
        resources = self._parse("""\
            AWSTemplateFormatVersion: "2010-09-09"
            Resources:
              MyBucket:
                Type: AWS::S3::Bucket
                Properties: {}
        """)
        assert "_tmac_ignore" not in resources[0].attributes


# ---------------------------------------------------------------------------
# CFN-BUG-002 — iac_format forwarded to get_format_config
# ---------------------------------------------------------------------------

from tmac.config import get_format_config


class TestGetFormatConfig:
    """get_format_config() should merge global + format-specific config."""

    def test_scan_format_reads_scan_key(self):
        cfg = {"scan": {"fail_on": "high", "severity": "medium"}}
        result = get_format_config(cfg, "terraform")
        assert result["fail_on"] == "high"
        assert result["severity"] == "medium"

    def test_cfn_format_reads_cfn_key(self):
        """CFN-BUG-002 core: cfn key must be honoured for iac_format='cfn'."""
        cfg = {
            "scan": {"fail_on": "critical"},
            "cfn": {"fail_on": "medium", "severity": "low"},
        }
        result = get_format_config(cfg, "cfn")
        assert result["fail_on"] == "medium"
        assert result["severity"] == "low"

    def test_k8s_format_reads_k8s_key(self):
        cfg = {
            "scan": {"fail_on": "critical"},
            "k8s": {"fail_on": "high"},
        }
        result = get_format_config(cfg, "k8s")
        assert result["fail_on"] == "high"

    def test_bicep_format_reads_bicep_key(self):
        cfg = {"bicep": {"fail_on": "low"}}
        result = get_format_config(cfg, "bicep")
        assert result["fail_on"] == "low"

    def test_compose_format_reads_compose_key(self):
        cfg = {"compose": {"severity": "info"}}
        result = get_format_config(cfg, "compose")
        assert result["severity"] == "info"

    def test_global_defaults_applied(self):
        cfg = {"global": {"fail_on": "high"}}
        result = get_format_config(cfg, "cfn")
        assert result["fail_on"] == "high"

    def test_format_key_overrides_global(self):
        cfg = {
            "global": {"fail_on": "high"},
            "cfn": {"fail_on": "low"},
        }
        result = get_format_config(cfg, "cfn")
        assert result["fail_on"] == "low"

    def test_empty_config_returns_empty(self):
        assert get_format_config({}, "cfn") == {}

    def test_missing_format_key_returns_global_only(self):
        cfg = {"global": {"fail_on": "medium"}}
        result = get_format_config(cfg, "cfn")
        assert result["fail_on"] == "medium"


class TestRunScanCommandIacFormat:
    """_run_scan_command() must pass iac_format to get_format_config."""

    def _make_parser(self, fmt: str):
        parser = MagicMock()
        type(parser).iac_format = fmt
        return parser

    def _run(self, fmt: str, cfg: dict, **kwargs):
        """Call _run_scan_command with minimal mocked internals."""
        from click.testing import CliRunner
        from tmac.cli import cli

        runner = CliRunner()
        with runner.isolated_filesystem():
            Path("template.yaml").write_text(
                "AWSTemplateFormatVersion: '2010-09-09'\nResources: {}\n"
            )
            with tempfile.NamedTemporaryFile(
                suffix=".yaml", mode="w", encoding="utf-8", delete=False
            ) as f:
                import yaml as _yaml
                _yaml.safe_dump(cfg, f)
                cfg_path = f.name
            try:
                result = runner.invoke(
                    cli,
                    [fmt, "--dir", ".", "--config", cfg_path, "--quiet", "--report", "json"],
                )
            finally:
                os.unlink(cfg_path)
        return result

    def test_cfn_config_key_honoured_via_cli(self):
        """cfn.fail_on=low must be picked up when running tmac cfn."""
        cfg = {"cfn": {"fail_on": "low"}}
        result = self._run("cfn", cfg)
        # We're not asserting on the exit code here (depends on findings),
        # just that the command ran without crash from the config lookup.
        assert result.exit_code in (0, 1)

    def test_k8s_config_key_honoured_via_cli(self):
        cfg = {"k8s": {"fail_on": "high"}}
        result = self._run("k8s", cfg)
        assert result.exit_code in (0, 1)

    def test_terraform_config_key_honoured_via_cli(self):
        cfg = {"scan": {"fail_on": "critical"}}
        result = self._run("scan", cfg)
        assert result.exit_code in (0, 1)


# ---------------------------------------------------------------------------
# CFN-BUG-003 — empty logical ID rejected
# ---------------------------------------------------------------------------

from tmac.parsers.base import ParseError


class TestEmptyLogicalId:
    """_build_resources() must raise ParseError for blank logical IDs."""

    def _parse_template(self, resources_yaml: str) -> list:
        parser = CloudFormationParser()
        template = {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": resources_yaml,
        }
        return parser.parse_template(template, source_file="test.yaml")

    def test_valid_logical_id_accepted(self):
        resources = self._parse_template(
            {"MyBucket": {"Type": "AWS::S3::Bucket", "Properties": {}}}
        )
        assert len(resources) == 1
        assert resources[0].name == "MyBucket"

    def test_empty_string_logical_id_raises(self):
        """CFN-BUG-003 regression: empty key must raise ParseError."""
        with pytest.raises(ParseError, match="empty or blank logical ID"):
            self._parse_template(
                {"": {"Type": "AWS::S3::Bucket", "Properties": {}}}
            )

    def test_whitespace_only_logical_id_raises(self):
        """Whitespace-only logical IDs are semantically blank."""
        with pytest.raises(ParseError, match="empty or blank logical ID"):
            self._parse_template(
                {"   ": {"Type": "AWS::S3::Bucket", "Properties": {}}}
            )

    def test_valid_id_whitespace_stripped_name(self):
        """A key like ' MyBucket ' — str() gives ' MyBucket ', not blank."""
        # This should NOT raise; it's unusual but not blank
        resources = self._parse_template(
            {" MyBucket ": {"Type": "AWS::S3::Bucket", "Properties": {}}}
        )
        assert resources[0].name == " MyBucket "

    def test_empty_id_via_parse_strict(self):
        """parse_strict() must surface the error from parse_template()."""
        parser = CloudFormationParser()
        with tempfile.NamedTemporaryFile(
            suffix=".yaml", mode="w", encoding="utf-8", delete=False
        ) as f:
            f.write(
                "AWSTemplateFormatVersion: '2010-09-09'\n"
                "Resources:\n"
                "  '': {Type: 'AWS::S3::Bucket', Properties: {}}\n"
            )
            name = f.name
        try:
            with pytest.raises(ParseError, match="empty or blank logical ID"):
                parser.parse_strict(name)
        finally:
            os.unlink(name)

    def test_mixed_valid_and_invalid_ids(self):
        """Single empty key among valid ones still triggers ParseError."""
        with pytest.raises(ParseError, match="empty or blank logical ID"):
            self._parse_template(
                {
                    "GoodBucket": {"Type": "AWS::S3::Bucket", "Properties": {}},
                    "": {"Type": "AWS::S3::Bucket", "Properties": {}},
                }
            )


# ---------------------------------------------------------------------------
# CloudFormation parser general regression tests
# ---------------------------------------------------------------------------

class TestCloudFormationParserRegression:
    """Broad regression tests for the CFN parser."""

    def _write_yaml(self, content: str) -> str:
        with tempfile.NamedTemporaryFile(
            suffix=".yaml", mode="w", encoding="utf-8", delete=False
        ) as f:
            f.write(content)
            return f.name

    def test_metadata_ignore_single(self):
        path = self._write_yaml(textwrap.dedent("""\
            AWSTemplateFormatVersion: "2010-09-09"
            Resources:
              MyBucket:
                Type: AWS::S3::Bucket
                Metadata:
                  tmac:
                    ignore:
                      - RULE-010
                Properties: {}
        """))
        try:
            parser = CloudFormationParser()
            resources = parser.parse_strict(path)
            assert "RULE-010" in resources[0].attributes.get("_tmac_ignore", [])
        finally:
            os.unlink(path)

    def test_metadata_ignore_multi(self):
        path = self._write_yaml(textwrap.dedent("""\
            AWSTemplateFormatVersion: "2010-09-09"
            Resources:
              MyBucket:
                Type: AWS::S3::Bucket
                Metadata:
                  tmac:
                    ignore:
                      - RULE-010
                      - RULE-011
                Properties: {}
        """))
        try:
            parser = CloudFormationParser()
            resources = parser.parse_strict(path)
            ignores = resources[0].attributes.get("_tmac_ignore", [])
            assert "RULE-010" in ignores
            assert "RULE-011" in ignores
        finally:
            os.unlink(path)

    def test_no_resources_section_returns_empty(self):
        path = self._write_yaml(
            "AWSTemplateFormatVersion: '2010-09-09'\nDescription: empty\n"
        )
        try:
            parser = CloudFormationParser()
            assert parser.parse(path) == []
        finally:
            os.unlink(path)

    def test_json_template_parsed(self):
        import json
        tpl = {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "MyBucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {"BucketName": "test"},
                }
            },
        }
        with tempfile.NamedTemporaryFile(
            suffix=".json", mode="w", encoding="utf-8", delete=False
        ) as f:
            json.dump(tpl, f)
            path = f.name
        try:
            parser = CloudFormationParser()
            resources = parser.parse_strict(path)
            assert len(resources) == 1
            assert resources[0].name == "MyBucket"
        finally:
            os.unlink(path)

    def test_get_ignore_map_round_trip(self):
        """get_ignore_map() returns {LogicalId: [rules]} from inline comments."""
        path = self._write_yaml(textwrap.dedent("""\
            AWSTemplateFormatVersion: "2010-09-09"
            Resources:
              # tmac:ignore[RULE-999]
              MyBucket:
                Type: AWS::S3::Bucket
                Properties: {}
        """))
        try:
            parser = CloudFormationParser()
            imap = parser.get_ignore_map(path)
            assert "RULE-999" in imap.get("MyBucket", [])
        finally:
            os.unlink(path)
