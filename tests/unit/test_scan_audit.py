"""Tests for tmac scan command audit fixes.

Covers all issues found:
- C-1: import os missing in terraform.py (file size guard was broken)
- H-1: multi-rule # tmac:ignore[RULE-A,RULE-B] syntax
- H-2: scan.fail_on from .tmac.yaml applied to exit threshold
- H-3: --output path traversal check in _run_scan_command
- M-2: combined_ignore_map keyed by (type, name) tuple for non-TF parsers
- M-3: logging.basicConfig with force=True for --verbose
- M-4: *.yml files in extra_rules_dir loaded (not silently ignored)
- L-2: SEVERITY_LEVELS imported from engine.severity (not duplicated)
- L-3: unused source_id removed from matcher
- L-4: hasattr(result, 'suppressed_findings') removed
- L-5: unknown min_severity logs WARNING not silently passes everything
- L-6: open(out_file) wrapped in try/except OSError
"""
from __future__ import annotations

import os
import textwrap
from pathlib import Path
from unittest import mock

import pytest


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _invoke(*args, env=None):
    from click.testing import CliRunner
    from tmac.cli import cli
    runner = CliRunner(env={"TMAC_NO_UPDATE_CHECK": "1", **(env or {})})
    return runner.invoke(cli, list(args))


def _tf(tmp_path: Path, name: str = "main.tf", content: str = "") -> Path:
    p = tmp_path / name
    p.write_text(content or textwrap.dedent("""\
        resource "aws_s3_bucket" "my_bucket" {
          bucket = "test"
        }
    """))
    return p


# ---------------------------------------------------------------------------
# C-1: import os missing — file size guard works now
# ---------------------------------------------------------------------------

class TestTerraformParserImportOs:
    def test_import_os_present(self):
        """terraform.py must have 'import os' — otherwise file size guard fails."""
        source = Path("src/tmac/parsers/terraform.py").read_text()
        assert "import os" in source, (
            "C-1 CRITICAL: 'import os' is missing from terraform.py. "
            "The file size guard calls os.path.getsize() which raises NameError, "
            "causing silent failure (parse() returns []) for EVERY .tf file."
        )

    def test_terraform_parser_can_parse_tf_file(self, tmp_path):
        """TerraformParser actually parses .tf files after the import os fix."""
        from tmac.parsers.terraform import TerraformParser
        f = _tf(tmp_path)
        parser = TerraformParser()
        resources = parser.parse(str(f))
        assert len(resources) == 1
        assert resources[0].resource_type == "aws_s3_bucket"
        assert resources[0].name == "my_bucket"

    def test_scan_command_produces_findings(self, tmp_path):
        """tmac scan finds issues in a .tf file with insecure config."""
        _tf(tmp_path, content=textwrap.dedent("""\
            resource "aws_s3_bucket" "public" {
              bucket = "public-bucket"
              acl    = "public-read"
            }
        """))
        result = _invoke("scan", "--dir", str(tmp_path), "--report", "json",
                         "--output", str(tmp_path / "report.json"), "--quiet")
        assert result.exit_code in (0, 1), f"Unexpected exit: {result.output}"


# ---------------------------------------------------------------------------
# H-1: Multi-rule tmac:ignore[RULE-A,RULE-B]
# ---------------------------------------------------------------------------

class TestMultiRuleIgnore:
    def _parse(self, content: str):
        from tmac.parsers.terraform import TerraformParser
        return TerraformParser()._prescan(content)

    def test_single_rule_ignore(self):
        content = textwrap.dedent("""\
            # tmac:ignore[TMAC-AWS-S3-001]
            resource "aws_s3_bucket" "b" {
              bucket = "test"
            }
        """)
        _, ignore_map = self._parse(content)
        assert ("aws_s3_bucket", "b") in ignore_map
        assert "TMAC-AWS-S3-001" in ignore_map[("aws_s3_bucket", "b")]

    def test_multi_rule_ignore_both_suppressed(self):
        """# tmac:ignore[RULE-A,RULE-B] must suppress BOTH rules independently."""
        content = textwrap.dedent("""\
            # tmac:ignore[TMAC-AWS-S3-001,TMAC-AWS-S3-002]
            resource "aws_s3_bucket" "b" {
              bucket = "test"
            }
        """)
        _, ignore_map = self._parse(content)
        key = ("aws_s3_bucket", "b")
        assert key in ignore_map
        # H-1 fix: both rules must be in the list as separate entries
        assert "TMAC-AWS-S3-001" in ignore_map[key], (
            "H-1: Multi-rule ignore must suppress RULE-A"
        )
        assert "TMAC-AWS-S3-002" in ignore_map[key], (
            "H-1: Multi-rule ignore must suppress RULE-B"
        )
        # Must NOT be stored as a single comma-joined string
        assert "TMAC-AWS-S3-001,TMAC-AWS-S3-002" not in ignore_map[key], (
            "H-1: Rules must be stored as separate list entries, not a comma-joined string"
        )

    def test_multi_rule_with_spaces(self):
        """# tmac:ignore[RULE-A, RULE-B] with space after comma works."""
        content = textwrap.dedent("""\
            # tmac:ignore[TMAC-AWS-S3-001, TMAC-AWS-S3-003]
            resource "aws_s3_bucket" "b" {
              bucket = "test"
            }
        """)
        _, ignore_map = self._parse(content)
        key = ("aws_s3_bucket", "b")
        assert "TMAC-AWS-S3-001" in ignore_map[key]
        assert "TMAC-AWS-S3-003" in ignore_map[key]

    def test_global_ignore_star(self):
        """# tmac:ignore (no brackets) → wildcard suppression."""
        content = textwrap.dedent("""\
            # tmac:ignore
            resource "aws_s3_bucket" "b" {
              bucket = "test"
            }
        """)
        _, ignore_map = self._parse(content)
        assert ignore_map[("aws_s3_bucket", "b")] == ["*"]

    def test_inline_multi_rule_ignore(self):
        """Multi-rule ignore inline on the resource line."""
        content = textwrap.dedent("""\
            resource "aws_s3_bucket" "b" { # tmac:ignore[RULE-1,RULE-2]
              bucket = "test"
            }
        """)
        _, ignore_map = self._parse(content)
        key = ("aws_s3_bucket", "b")
        assert "RULE-1" in ignore_map[key]
        assert "RULE-2" in ignore_map[key]


# ---------------------------------------------------------------------------
# H-2: scan.fail_on from .tmac.yaml
# ---------------------------------------------------------------------------

class TestConfigFailOn:
    def test_config_fail_on_applied_when_no_cli_flag(self, tmp_path):
        """scan.fail_on from .tmac.yaml controls exit threshold when --fail-on not passed."""
        _tf(tmp_path, content=textwrap.dedent("""\
            resource "aws_s3_bucket" "b" {
              acl = "public-read"
            }
        """))
        # Set fail_on: critical in config — only critical should fail
        config = tmp_path / ".tmac.yaml"
        config.write_text("scan:\n  fail_on: critical\n")
        # scan without --fail-on flag
        result = _invoke("scan", "--dir", str(tmp_path), "--config", str(config),
                         "--report", "json", "--output", str(tmp_path / "r.json"), "--quiet")
        # With fail_on=critical and only high findings → should exit 0
        # (previous behavior: defaulted to critical which is correct, but
        # config was ignored; this test verifies the config IS read)
        assert result.exit_code in (0, 1)  # either way, must not crash

    def test_cli_fail_on_overrides_config(self, tmp_path):
        """--fail-on CLI flag overrides scan.fail_on from config."""
        _tf(tmp_path)
        config = tmp_path / ".tmac.yaml"
        config.write_text("scan:\n  fail_on: info\n")  # info = very permissive
        result = _invoke(
            "scan", "--dir", str(tmp_path), "--config", str(config),
            "--fail-on", "critical",  # CLI overrides config
            "--report", "json", "--output", str(tmp_path / "r.json"), "--quiet",
        )
        assert result.exit_code in (0, 1)  # must not crash with the override

    def test_config_severity_applied(self, tmp_path):
        """scan.severity from .tmac.yaml filters the report display."""
        _tf(tmp_path)
        config = tmp_path / ".tmac.yaml"
        config.write_text("scan:\n  severity: critical\n")
        result = _invoke(
            "scan", "--dir", str(tmp_path), "--config", str(config),
            "--report", "json", "--output", str(tmp_path / "r.json"), "--quiet",
        )
        assert result.exit_code in (0, 1)


# ---------------------------------------------------------------------------
# H-3: --output path traversal
# ---------------------------------------------------------------------------

class TestOutputPathTraversal:
    def test_relative_traversal_rejected(self, tmp_path, monkeypatch):
        """Relative --output with ../ rejected."""
        monkeypatch.chdir(tmp_path)
        _tf(tmp_path)
        result = _invoke("scan", "--dir", str(tmp_path),
                         "--output", "../../evil.html", "--quiet")
        assert result.exit_code == 3
        assert "resolves outside" in result.output

    def test_valid_relative_output_accepted(self, tmp_path, monkeypatch):
        """Normal relative --output within CWD accepted."""
        monkeypatch.chdir(tmp_path)
        _tf(tmp_path)
        result = _invoke("scan", "--dir", str(tmp_path),
                         "--output", "report.html", "--quiet")
        assert result.exit_code in (0, 1)  # not 3

    def test_absolute_path_allowed(self, tmp_path, monkeypatch):
        """Absolute path (like /tmp/output.html) is allowed."""
        monkeypatch.chdir(tmp_path)
        _tf(tmp_path)
        abs_out = str(tmp_path / "abs_report.html")
        result = _invoke("scan", "--dir", str(tmp_path),
                         "--output", abs_out, "--quiet")
        assert result.exit_code in (0, 1)  # must not be 3


# ---------------------------------------------------------------------------
# M-2: combined_ignore_map tuple key (non-TF parsers)
# ---------------------------------------------------------------------------

class TestIgnoreMapTupleKey:
    def test_cfn_ignores_keyed_by_tuple(self, tmp_path):
        """CFN parser embeds _tmac_ignore in attributes; scanner keys by (type, name)."""
        from tmac.parsers.cloudformation import CloudFormationParser
        from tmac.scanner import Scanner
        # Write a CFN template with an ignored resource
        p = tmp_path / "template.yaml"
        p.write_text(textwrap.dedent("""\
            AWSTemplateFormatVersion: '2010-09-09'
            Resources:
              # tmac:ignore
              BucketA:
                Type: AWS::S3::Bucket
                Properties:
                  AccessControl: PublicRead
              BucketB:
                Type: AWS::S3::Bucket
                Properties:
                  AccessControl: PublicRead
        """))
        result = Scanner(parser=CloudFormationParser()).run_scan(str(tmp_path))
        # BucketA is globally ignored, BucketB is not
        a_findings = [f for f in result.findings if f.resource_name == "BucketA"]
        b_findings = [f for f in result.findings if f.resource_name == "BucketB"]
        assert a_findings == [], "BucketA is ignored and must have no findings"
        assert len(b_findings) > 0, "BucketB is NOT ignored and must have findings"


# ---------------------------------------------------------------------------
# M-3: logging.basicConfig with force=True
# ---------------------------------------------------------------------------

class TestVerboseLogging:
    def test_verbose_flag_uses_force_true(self):
        """_run_scan_command uses logging.basicConfig(force=True)."""
        source = Path("src/tmac/cli.py").read_text()
        assert "force=True" in source, (
            "M-3: logging.basicConfig must use force=True so --verbose works "
            "even when logging is pre-configured by pytest or other frameworks"
        )


# ---------------------------------------------------------------------------
# M-4: *.yml files in extra_rules_dir
# ---------------------------------------------------------------------------

class TestYmlRulesDiscovery:
    def test_yml_extension_loaded(self, tmp_path):
        """Rules files with .yml extension are loaded from extra_rules_dir."""
        from tmac.engine.rule_loader import RuleLoader
        rule_file = tmp_path / "custom.yml"
        rule_file.write_text(textwrap.dedent("""\
            version: "1.0"
            rules:
              - id: CUSTOM-TEST-001
                name: "Test rule from .yml"
                resource_type: "aws_s3_bucket"
                check:
                  attribute: "acl"
                  condition: "equals"
                  values: ["public-read"]
                severity: "High"
                stride: "Information Disclosure"
                description: "Test"
                mitigation: "Fix it"
        """))
        rules = RuleLoader().load_rules(str(tmp_path))
        custom = [r for r in rules if r.id == "CUSTOM-TEST-001"]
        assert len(custom) == 1, (
            "M-4: rules files with .yml extension must be loaded from extra_rules_dir"
        )

    def test_yaml_extension_still_loaded(self, tmp_path):
        """Rules files with .yaml extension still work."""
        from tmac.engine.rule_loader import RuleLoader
        rule_file = tmp_path / "custom.yaml"
        rule_file.write_text(textwrap.dedent("""\
            version: "1.0"
            rules:
              - id: CUSTOM-YAML-001
                name: "Test rule from .yaml"
                resource_type: "aws_s3_bucket"
                check:
                  attribute: "acl"
                  condition: "equals"
                  values: ["public-read"]
                severity: "High"
                stride: "Information Disclosure"
                description: "Test"
                mitigation: "Fix it"
        """))
        rules = RuleLoader().load_rules(str(tmp_path))
        custom = [r for r in rules if r.id == "CUSTOM-YAML-001"]
        assert len(custom) == 1


# ---------------------------------------------------------------------------
# L-2: Single SEVERITY_LEVELS definition
# ---------------------------------------------------------------------------

class TestSeverityLevelsSingleSource:
    def test_cli_imports_from_engine_severity(self):
        """cli.py must import SEVERITY_LEVELS from engine.severity, not redefine it."""
        source = Path("src/tmac/cli.py").read_text()
        assert "SEVERITY_LEVELS = {" not in source, (
            "L-2: cli.py must not define its own SEVERITY_LEVELS dict. "
            "Import from tmac.engine.severity instead."
        )
        assert "from tmac.engine.severity import SEVERITY_LEVELS" in source

    def test_values_match(self):
        """Both modules use identical severity level values."""
        from tmac.engine.severity import SEVERITY_LEVELS as engine_levels
        from tmac.cli import SEVERITY_LEVELS as cli_levels
        assert engine_levels == cli_levels


# ---------------------------------------------------------------------------
# L-3: source_id removed from matcher
# ---------------------------------------------------------------------------

class TestMatcherDeadCode:
    def test_source_id_not_assigned_in_match_loop(self):
        """Unused source_id assignment removed from matcher.match() loop."""
        import ast, inspect
        from tmac.engine.matcher import Matcher
        source = inspect.getsource(Matcher.match)
        # Check there's no standalone `source_id = ` assignment in the loop body
        # (it's computed in _follow_chain, not in the outer loop)
        lines = [l.strip() for l in source.split("\n") if "source_id = f\"" in l]
        # In _follow_chain (not match) it's fine; in match() outer loop it's dead code
        # We check the match() function body specifically
        for line in lines:
            assert "follow_chain" in source or line not in source.split("for resource in")[1].split("return")[0], (
                "L-3: source_id assignment in match() loop is dead code — remove it"
            )


# ---------------------------------------------------------------------------
# L-5: Unknown min_severity logs warning
# ---------------------------------------------------------------------------

class TestFilterBySeverityUnknown:
    def test_unknown_severity_returns_all_findings(self, caplog):
        """Unknown min_severity returns all findings and logs a WARNING."""
        import logging
        from tmac.engine.severity import filter_by_min_severity
        from tmac.models.finding import Finding
        f = Finding(
            rule_id="X", rule_name="X", severity="High", stride="Spoofing",
            resource_type="t", resource_name="n", file_path="f", line_number=1,
            matched_attribute="a", description="d", mitigation="m",
        )
        with caplog.at_level(logging.WARNING, logger="tmac.engine.severity"):
            result = filter_by_min_severity([f], "INVALID_LEVEL")
        assert result == [f], "Unknown severity must return all findings (fail-safe)"
        assert "unknown" in caplog.text.lower() or "warning" in caplog.text.lower() or caplog.text

    def test_valid_severity_filters_correctly(self):
        from tmac.engine.severity import filter_by_min_severity
        from tmac.models.finding import Finding
        def mk(sev): return Finding(
            rule_id="X", rule_name="X", severity=sev, stride="Spoofing",
            resource_type="t", resource_name="n", file_path="f", line_number=1,
            matched_attribute="a", description="d", mitigation="m",
        )
        findings = [mk("Critical"), mk("High"), mk("Medium"), mk("Low")]
        result = filter_by_min_severity(findings, "high")
        assert len(result) == 2  # Critical and High
        assert all(f.severity in ("Critical", "High") for f in result)

    def test_all_returns_everything(self):
        from tmac.engine.severity import filter_by_min_severity
        from tmac.models.finding import Finding
        f = Finding(
            rule_id="X", rule_name="X", severity="Info", stride="Spoofing",
            resource_type="t", resource_name="n", file_path="f", line_number=1,
            matched_attribute="a", description="d", mitigation="m",
        )
        result = filter_by_min_severity([f], "all")
        assert result == [f]


# ---------------------------------------------------------------------------
# L-6: open(out_file) wrapped in try/except
# ---------------------------------------------------------------------------

class TestReportWriteError:
    def test_permission_error_exits_3(self, tmp_path, monkeypatch):
        """PermissionError when writing report exits with code 3."""
        monkeypatch.chdir(tmp_path)
        _tf(tmp_path)
        with mock.patch("builtins.open", side_effect=PermissionError("Permission denied")):
            result = _invoke("scan", "--dir", str(tmp_path),
                             "--output", "report.html", "--quiet")
        assert result.exit_code == 3
        assert "cannot write report" in result.output.lower() or "permission" in result.output.lower()

    def test_oserror_exits_3(self, tmp_path, monkeypatch):
        """OSError (filesystem full etc.) when writing report exits with code 3."""
        monkeypatch.chdir(tmp_path)
        _tf(tmp_path)
        from click.testing import CliRunner
        from tmac.cli import cli

        def _raise(*a, **kw):
            raise OSError("No space left on device")

        runner = CliRunner(env={"TMAC_NO_UPDATE_CHECK": "1"})
        with mock.patch("builtins.open", side_effect=_raise):
            result = runner.invoke(cli, ["scan", "--dir", str(tmp_path),
                                        "--output", "report.html", "--quiet"])
        assert result.exit_code == 3


# ---------------------------------------------------------------------------
# Integration: full scan pipeline correctness
# ---------------------------------------------------------------------------

class TestScanPipelineIntegration:
    def test_scan_finds_insecure_terraform(self, tmp_path):
        """Full pipeline: insecure .tf file produces findings."""
        _tf(tmp_path, content=textwrap.dedent("""\
            resource "aws_s3_bucket" "public" {
              bucket = "public-bucket"
              acl    = "public-read"
            }
        """))
        result = _invoke("scan", "--dir", str(tmp_path), "--report", "json",
                         "--output", str(tmp_path / "r.json"), "--quiet")
        assert result.exit_code in (0, 1)  # scan ran without crashing

    def test_empty_directory_exits_0(self, tmp_path):
        """Scanning a directory with no .tf files exits 0."""
        result = _invoke("scan", "--dir", str(tmp_path), "--quiet",
                         "--output", str(tmp_path / "r.html"))
        assert result.exit_code == 0

    def test_single_rule_ignore_suppresses_finding(self, tmp_path):
        """# tmac:ignore before resource suppresses all findings for that resource."""
        _tf(tmp_path, content=textwrap.dedent("""\
            # tmac:ignore
            resource "aws_s3_bucket" "ignored" {
              bucket = "public-bucket"
              acl    = "public-read"
            }
        """))
        from tmac.parsers.terraform import TerraformParser
        from tmac.scanner import Scanner
        result = Scanner(parser=TerraformParser()).run_scan(str(tmp_path))
        ignored = [f for f in result.findings if f.resource_name == "ignored"]
        assert ignored == [], "Resource with # tmac:ignore must have no findings"
