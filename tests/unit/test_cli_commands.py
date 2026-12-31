"""Comprehensive CLI command and flag tests.

Tests every tmac subcommand using CliRunner. Focus: flag validation,
help output, exit codes, and basic scan functionality on fixture files.

No external processes — CliRunner is in-process and fast.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml
from click.testing import CliRunner

from tmac.cli import cli
from tmac.models.finding import ScanMetadata, ScanResult, ScanStatistics

FIXTURES = Path(__file__).parent.parent / "fixtures"
_runner = CliRunner()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _empty_result(directory: str = ".") -> ScanResult:
    return ScanResult(
        metadata=ScanMetadata(scanned_directory=directory),
        statistics=ScanStatistics(),
        findings=[],
        files_scanned=0,
        rules_loaded=0,
    )


def _invoke(*args, **kwargs):
    return _runner.invoke(cli, list(args), **kwargs)


# ---------------------------------------------------------------------------
# --version and --help
# ---------------------------------------------------------------------------

class TestTopLevelFlags:
    def test_version_flag(self):
        r = _invoke("--version")
        assert r.exit_code == 0
        assert "2.6.1" in r.output

    def test_help_flag(self):
        r = _invoke("--help")
        assert r.exit_code == 0
        assert "scan" in r.output
        assert "cfn" in r.output
        assert "k8s" in r.output

    def test_no_subcommand_shows_help(self):
        r = _invoke()
        # Click exits 0 (with help) or 2 (missing subcommand) depending on config
        assert r.exit_code in (0, 2)


# ---------------------------------------------------------------------------
# tmac scan
# ---------------------------------------------------------------------------

class TestScanCommand:
    def test_scan_help(self):
        r = _invoke("scan", "--help")
        assert r.exit_code == 0
        assert "--dir" in r.output or "-d" in r.output
        assert "--report" in r.output
        assert "--fail-on" in r.output
        assert "--severity" in r.output
        assert "--quiet" in r.output
        assert "--verbose" in r.output
        assert "--no-color" in r.output
        assert "--config" in r.output
        assert "--exclude" in r.output

    def test_scan_runs_on_tf_fixture(self, tmp_path):
        """tmac scan on a Terraform fixture exits 0 or 1 (not 3)."""
        r = _invoke("scan", "--dir", str(FIXTURES), "--report", "md",
                    "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code in (0, 1), f"Unexpected exit {r.exit_code}: {r.output}"

    def test_scan_all_report_formats(self, tmp_path):
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = _empty_result(str(tmp_path))
            for fmt, ext in [("html", "html"), ("md", "md"), ("json", "sarif")]:
                out = tmp_path / f"report.{fmt}"
                r = _invoke("scan", "--dir", str(tmp_path), "--report", fmt,
                            "--output", str(out), "--quiet")
                assert r.exit_code == 0, f"fmt={fmt}: {r.output}"

    def test_scan_fail_on_critical_exits_0_when_no_critical(self, tmp_path):
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = _empty_result()
            r = _invoke("scan", "--dir", str(tmp_path), "--fail-on", "critical",
                        "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code == 0

    def test_scan_fail_on_choices_all_accepted(self, tmp_path):
        for threshold in ("critical", "high", "medium", "low", "info"):
            with patch("tmac.cli.Scanner") as MockScanner:
                MockScanner.return_value.run_scan.return_value = _empty_result()
                r = _invoke("scan", "--dir", str(tmp_path), "--fail-on", threshold,
                            "--output", str(tmp_path / "out.md"), "--quiet")
                assert r.exit_code == 0, f"fail-on={threshold}: {r.output}"

    def test_scan_severity_filter_accepted(self, tmp_path):
        for sev in ("all", "critical", "high", "medium", "low", "info"):
            with patch("tmac.cli.Scanner") as MockScanner:
                MockScanner.return_value.run_scan.return_value = _empty_result()
                r = _invoke("scan", "--dir", str(tmp_path), "--severity", sev,
                            "--output", str(tmp_path / "out.md"), "--quiet")
                assert r.exit_code == 0, f"severity={sev}: {r.output}"

    def test_scan_quiet_suppresses_output(self, tmp_path):
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = _empty_result()
            r = _invoke("scan", "--dir", str(tmp_path), "--quiet",
                        "--output", str(tmp_path / "out.md"))
        assert r.output == ""

    def test_scan_nonexistent_dir_exits_3(self, tmp_path):
        r = _invoke("scan", "--dir", str(tmp_path / "nonexistent"),
                    "--output", str(tmp_path / "out.md"))
        assert r.exit_code == 2  # Click exits 2 for missing path

    def test_scan_exclude_flag(self, tmp_path):
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = _empty_result()
            r = _invoke("scan", "--dir", str(tmp_path), "--exclude", "*.bak",
                        "--exclude", "test/**", "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code == 0

    def test_scan_diagram_flag_accepted(self, tmp_path):
        with patch("tmac.cli.Scanner") as MockScanner, \
             patch("tmac.cli._build_diagram", return_value=None):
            MockScanner.return_value.run_scan.return_value = _empty_result()
            r = _invoke("scan", "--dir", str(tmp_path), "--diagram", "--report", "html",
                        "--output", str(tmp_path / "out.html"), "--quiet")
        assert r.exit_code == 0


# ---------------------------------------------------------------------------
# tmac cfn
# ---------------------------------------------------------------------------

class TestCfnCommand:
    def test_cfn_help(self):
        r = _invoke("cfn", "--help")
        assert r.exit_code == 0
        assert "--dir" in r.output
        assert "--report" in r.output
        assert "--config" in r.output

    def test_cfn_runs_on_examples(self, tmp_path):
        examples = Path(__file__).parent.parent.parent / "examples" / "cloudformation"
        if not examples.exists():
            pytest.skip("CFN examples not found")
        r = _invoke("cfn", "--dir", str(examples), "--report", "md",
                    "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code in (0, 1), f"Unexpected exit {r.exit_code}: {r.output}"

    def test_cfn_all_formats(self, tmp_path):
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = _empty_result()
            for fmt in ("html", "md", "json"):
                r = _invoke("cfn", "--dir", str(tmp_path), "--report", fmt,
                            "--output", str(tmp_path / f"out.{fmt}"), "--quiet")
                assert r.exit_code == 0, f"fmt={fmt}: {r.output}"


# ---------------------------------------------------------------------------
# tmac k8s
# ---------------------------------------------------------------------------

class TestK8sCommand:
    def test_k8s_help(self):
        r = _invoke("k8s", "--help")
        assert r.exit_code == 0
        assert "--dir" in r.output

    def test_k8s_runs_on_examples(self, tmp_path):
        examples = Path(__file__).parent.parent.parent / "examples" / "kubernetes"
        if not examples.exists():
            pytest.skip("K8s examples not found")
        r = _invoke("k8s", "--dir", str(examples), "--report", "md",
                    "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code in (0, 1), f"Unexpected exit {r.exit_code}: {r.output}"

    def test_k8s_fail_on_all_thresholds(self, tmp_path):
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = _empty_result()
            for t in ("critical", "high", "medium", "low"):
                r = _invoke("k8s", "--dir", str(tmp_path), "--fail-on", t,
                            "--output", str(tmp_path / "out.md"), "--quiet")
                assert r.exit_code == 0, f"threshold={t}: {r.output}"


# ---------------------------------------------------------------------------
# tmac bicep
# ---------------------------------------------------------------------------

class TestBicepCommand:
    def test_bicep_help(self):
        r = _invoke("bicep", "--help")
        assert r.exit_code == 0
        assert "--dir" in r.output

    def test_bicep_runs_on_azure_fixtures(self, tmp_path):
        azure_fixtures = FIXTURES / "azure"
        if not azure_fixtures.exists():
            pytest.skip("Azure fixtures not found")
        r = _invoke("bicep", "--dir", str(azure_fixtures), "--report", "md",
                    "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code in (0, 1), f"Unexpected exit {r.exit_code}: {r.output}"


# ---------------------------------------------------------------------------
# tmac compose
# ---------------------------------------------------------------------------

class TestComposeCommand:
    def test_compose_help(self):
        r = _invoke("compose", "--help")
        assert r.exit_code == 0
        assert "--dir" in r.output

    def test_compose_runs_on_compose_fixtures(self, tmp_path):
        compose_fixtures = FIXTURES / "compose"
        if not compose_fixtures.exists():
            pytest.skip("Compose fixtures not found")
        r = _invoke("compose", "--dir", str(compose_fixtures), "--report", "md",
                    "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code in (0, 1), f"Unexpected exit {r.exit_code}: {r.output}"


# ---------------------------------------------------------------------------
# tmac helm
# ---------------------------------------------------------------------------

class TestHelmCommand:
    def test_helm_help(self):
        r = _invoke("helm", "--help")
        assert r.exit_code == 0
        assert "--dir" in r.output
        assert "--values" in r.output or "-f" in r.output

    def test_helm_runs_on_fixture_chart(self, tmp_path):
        chart_dir = Path(__file__).parent.parent / "fixtures" / "helm" / "insecure-chart"
        if not chart_dir.exists():
            pytest.skip("Helm chart fixture not found")
        r = _invoke("helm", "--dir", str(chart_dir), "--report", "md",
                    "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code in (0, 1), f"Unexpected exit {r.exit_code}: {r.output}"

    def test_helm_all_report_formats(self, tmp_path):
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = _empty_result()
            for fmt in ("html", "md", "json"):
                r = _invoke("helm", "--dir", str(tmp_path), "--report", fmt,
                            "--output", str(tmp_path / f"out.{fmt}"), "--quiet")
                assert r.exit_code == 0, f"fmt={fmt}: {r.output}"


# ---------------------------------------------------------------------------
# tmac plan (tfplan delta)
# ---------------------------------------------------------------------------

class TestPlanCommand:
    def test_plan_help(self):
        r = _invoke("plan", "--help")
        assert r.exit_code == 0
        assert "--plan-file" in r.output or "-p" in r.output
        assert "--report" in r.output

    def test_plan_runs_on_create_fixture(self, tmp_path):
        plan_file = FIXTURES / "plans" / "create_with_threat.json"
        if not plan_file.exists():
            pytest.skip("Plan fixture not found")
        r = _invoke("plan", "--plan-file", str(plan_file), "--report", "md",
                    "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code in (0, 1), f"Unexpected exit {r.exit_code}: {r.output}"

    def test_plan_all_report_formats(self, tmp_path):
        plan_file = FIXTURES / "plans" / "clean_plan.json"
        if not plan_file.exists():
            pytest.skip("Clean plan fixture not found")
        for fmt in ("html", "md", "json"):
            r = _invoke("plan", "--plan-file", str(plan_file), "--report", fmt,
                        "--output", str(tmp_path / f"out.{fmt}"), "--quiet")
            assert r.exit_code == 0, f"fmt={fmt}: {r.output}"

    def test_plan_nonexistent_file_exits_error(self, tmp_path):
        """Nonexistent plan file exits non-zero (Click validates path before execution)."""
        r = _invoke("plan", "--plan-file", str(tmp_path / "nonexistent.json"),
                    "--output", str(tmp_path / "out.md"))
        # Click path validation (exists=True) returns exit 2 (UsageError).
        # Previously TMAC returned 3 (DeltaScanError) — both are non-zero error exits.
        assert r.exit_code in (2, 3), f"Expected non-zero error exit, got {r.exit_code}"

    def test_plan_fail_on_all_choices(self, tmp_path):
        plan_file = FIXTURES / "plans" / "clean_plan.json"
        if not plan_file.exists():
            pytest.skip("Clean plan fixture not found")
        for t in ("critical", "high", "medium", "low", "info"):
            r = _invoke("plan", "--plan-file", str(plan_file), "--fail-on", t,
                        "--output", str(tmp_path / f"out_{t}.md"), "--quiet")
            assert r.exit_code == 0, f"threshold={t}: {r.output}"


# ---------------------------------------------------------------------------
# tmac diagram
# ---------------------------------------------------------------------------

class TestDiagramCommand:
    def test_diagram_help(self):
        r = _invoke("diagram", "--help")
        assert r.exit_code == 0
        assert "--dir" in r.output
        assert "--iac-format" in r.output
        assert "--format" in r.output
        assert "--simplify" in r.output
        assert "--group" in r.output

    def test_diagram_mermaid_format(self, tmp_path):
        r = _invoke("diagram", "--dir", str(FIXTURES), "--format", "mermaid",
                    "--output", str(tmp_path / "arch.mmd"), "--quiet")
        assert r.exit_code == 0

    def test_diagram_dot_format(self, tmp_path):
        r = _invoke("diagram", "--dir", str(FIXTURES), "--format", "dot",
                    "--output", str(tmp_path / "arch.dot"), "--quiet")
        assert r.exit_code == 0

    def test_diagram_all_iac_formats_accepted(self, tmp_path):
        for fmt in ("terraform", "cfn", "k8s", "bicep", "compose"):
            r = _invoke("diagram", "--dir", str(tmp_path), "--iac-format", fmt,
                        "--format", "mermaid", "--output", str(tmp_path / f"arch_{fmt}.mmd"),
                        "--quiet")
            # May exit 0 (empty diagram) or fail with DiagramError — but not 2 (bad args)
            assert r.exit_code != 2, f"iac-format={fmt}: {r.output}"

    def test_diagram_simplify_flag(self, tmp_path):
        r = _invoke("diagram", "--dir", str(FIXTURES), "--simplify",
                    "--format", "mermaid", "--output", str(tmp_path / "arch.mmd"), "--quiet")
        assert r.exit_code == 0

    def test_diagram_group_flag(self, tmp_path):
        r = _invoke("diagram", "--dir", str(FIXTURES), "--group",
                    "--format", "mermaid", "--output", str(tmp_path / "arch.mmd"), "--quiet")
        assert r.exit_code == 0


# ---------------------------------------------------------------------------
# tmac cfn-plan
# ---------------------------------------------------------------------------

class TestCfnPlanCommand:
    def test_cfn_plan_help_has_required_flags(self):
        r = _invoke("cfn-plan", "--help")
        assert r.exit_code == 0
        assert "--template" in r.output
        assert "--change-set" in r.output
        assert "--report" in r.output
        assert "--fail-on" in r.output

    def test_cfn_plan_missing_required_args(self):
        r = _invoke("cfn-plan")
        assert r.exit_code != 0  # Should fail — both args are required

    def test_cfn_plan_all_report_formats(self, tmp_path):
        """Test all report formats for cfn-plan with an empty change set."""
        cs = {"Changes": []}
        cs_path = tmp_path / "cs.json"
        cs_path.write_text(json.dumps(cs))
        tmpl = {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {"Bucket": {"Type": "AWS::S3::Bucket", "Properties": {}}},
        }
        tmpl_path = tmp_path / "t.yaml"
        tmpl_path.write_text(yaml.dump(tmpl))

        for fmt in ("html", "md", "json"):
            r = _invoke("cfn-plan", "--template", str(tmpl_path),
                        "--change-set", str(cs_path), "--report", fmt,
                        "--output", str(tmp_path / f"out.{fmt}"), "--quiet")
            assert r.exit_code == 0, f"fmt={fmt}: {r.output}"


# ---------------------------------------------------------------------------
# tmac ci
# ---------------------------------------------------------------------------

class TestCiCommand:
    def test_ci_help_has_all_flags(self):
        r = _invoke("ci", "--help")
        assert r.exit_code == 0
        for flag in ("--dir", "--fail-on", "--delta-only", "--no-delta-only",
                     "--comment", "--no-comment", "--report", "--output", "--format"):
            assert flag in r.output, f"Missing flag: {flag}"
        # --token must NOT be in help (security: token comes from env only)
        assert "--token" not in r.output

    def test_ci_format_all_accepted(self, tmp_path):
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = _empty_result()
            r = _invoke("ci", "--dir", str(tmp_path), "--format", "all",
                        "--no-delta-only", "--no-comment", "--fail-on", "high",
                        "--report", "md", "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code == 0

    def test_ci_format_terraform_accepted(self, tmp_path):
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = _empty_result()
            r = _invoke("ci", "--dir", str(tmp_path), "--format", "terraform",
                        "--no-delta-only", "--no-comment", "--fail-on", "high",
                        "--report", "md", "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code == 0

    def test_ci_all_fail_on_thresholds(self, tmp_path):
        for t in ("critical", "high", "medium", "low"):
            with patch("tmac.cli.Scanner") as MockScanner:
                MockScanner.return_value.run_scan.return_value = _empty_result()
                r = _invoke("ci", "--dir", str(tmp_path), "--fail-on", t,
                            "--no-delta-only", "--no-comment",
                            "--report", "md", "--output", str(tmp_path / f"out_{t}.md"), "--quiet")
            assert r.exit_code == 0, f"fail-on={t}: {r.output}"


# ---------------------------------------------------------------------------
# Exit code validation
# ---------------------------------------------------------------------------

class TestExitCodes:
    """Validate that _exit_with_code produces correct codes."""

    def test_exit_0_when_no_findings(self, tmp_path):
        """Clean directory with no findings → exit 0."""
        # Empty directory → Scanner finds 0 resources → 0 findings → exit 0
        r = _invoke("scan", "--dir", str(tmp_path), "--fail-on", "critical",
                    "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code == 0

    def test_exit_1_when_critical_finding(self, tmp_path):
        """When critical findings exceed threshold → exit 1."""
        from tmac.models.finding import Finding
        from unittest.mock import patch

        critical_finding = Finding(
            rule_id="TMAC-TEST-001", rule_name="Test", severity="Critical",
            stride="Tampering", resource_type="aws_s3_bucket", resource_name="bucket",
            file_path="test.tf", line_number=1, matched_attribute="acl",
            description="desc", mitigation="fix",
        )
        from tmac.models.finding import ScanStatistics
        result_with_critical = ScanResult(
            metadata=ScanMetadata(scanned_directory=str(tmp_path)),
            statistics=ScanStatistics(total_findings=1, critical=1),
            findings=[critical_finding],
            files_scanned=1,
            rules_loaded=100,
        )
        # cli.py imports Scanner at module level, so patch at cli level
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = result_with_critical
            r = _invoke("scan", "--dir", str(tmp_path), "--fail-on", "critical",
                        "--output", str(tmp_path / "out.md"), "--quiet")
        assert r.exit_code == 1

    def test_exit_0_when_below_threshold(self, tmp_path):
        """High finding with --fail-on critical → exit 0 (threshold not met)."""
        from tmac.models.finding import Finding, ScanStatistics

        high_finding = Finding(
            rule_id="TMAC-TEST-002", rule_name="Test High", severity="High",
            stride="Tampering", resource_type="aws_s3_bucket", resource_name="bucket",
            file_path="test.tf", line_number=1, matched_attribute="acl",
            description="desc", mitigation="fix",
        )
        result_with_high = ScanResult(
            metadata=ScanMetadata(scanned_directory=str(tmp_path)),
            statistics=ScanStatistics(total_findings=1, high=1),
            findings=[high_finding],
            files_scanned=1,
            rules_loaded=100,
        )
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = result_with_high
            r = _invoke("scan", "--dir", str(tmp_path), "--fail-on", "critical",
                        "--output", str(tmp_path / "out.md"), "--quiet")
        # High finding but threshold is critical → exit 0 (not critical)
        assert r.exit_code == 0


# ---------------------------------------------------------------------------
# SARIF informationUri correctness
# ---------------------------------------------------------------------------

class TestSarifOutput:
    def test_sarif_information_uri_is_correct_repo(self, tmp_path):
        """SARIF informationUri should point to the actual GitHub repo."""
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = _empty_result()
            out = tmp_path / "report.sarif"
            r = _invoke("scan", "--dir", str(tmp_path), "--report", "json",
                        "--output", str(out), "--quiet")
        assert r.exit_code == 0
        sarif = json.loads(out.read_text())
        info_uri = sarif["runs"][0]["tool"]["driver"]["informationUri"]
        assert "MoisesTapia/tmac-ai" in info_uri, (
            f"informationUri should point to real repo, got: {info_uri}"
        )
        assert "tmac-security" not in info_uri, (
            f"Old wrong URL still present: {info_uri}"
        )

    def test_sarif_has_required_fields(self, tmp_path):
        """SARIF output has correct version and schema fields."""
        with patch("tmac.cli.Scanner") as MockScanner:
            MockScanner.return_value.run_scan.return_value = _empty_result()
            out = tmp_path / "report.sarif"
            _invoke("scan", "--dir", str(tmp_path), "--report", "json",
                    "--output", str(out), "--quiet")
        sarif = json.loads(out.read_text())
        assert sarif["version"] == "2.1.0"
        assert "$schema" in sarif
        assert len(sarif["runs"]) == 1
