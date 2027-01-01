"""Regression tests for the `tmac scan` and MCP server audit."""

import json
import os

import pytest
from click.testing import CliRunner

from tmac.cli import cli
from tmac.config import get_format_config, load_config
from tmac.scanner import Scanner

BUCKET = 'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n'
BROKEN = 'resource "aws_s3_bucket" "b" {\n  acl =\n'


def _project(root, files):
    for name, content in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(content, encoding="utf-8")
    return root


def _scan(directory, *args, command="scan"):
    out = directory / "report.json"
    result = CliRunner().invoke(
        cli, [command, "--dir", str(directory), "-r", "json", "-o", str(out),
              "--config", str(directory / ".tmac.yaml"), *args],
        env={"TMAC_NO_UPDATE_CHECK": "1"},
    )
    sarif = json.loads(out.read_text()) if out.exists() else None
    return result, sarif


def test_unparseable_file_does_not_pass(tmp_path):
    result, sarif = _scan(_project(tmp_path, {"a.tf": BROKEN}))
    assert result.exit_code == 3
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False


def test_findings_still_take_precedence_over_parse_errors(tmp_path):
    result, sarif = _scan(_project(tmp_path, {"a.tf": BROKEN, "b.tf": BUCKET}), "--fail-on", "low")
    assert result.exit_code == 1
    assert sarif["runs"][0]["results"]


def test_terraform_file_with_bom_is_analyzed(tmp_path):
    result = Scanner().run_scan(str(_project(tmp_path, {"main.tf": "\ufeff" + BUCKET})), config={})
    assert result.findings and not result.issues


@pytest.mark.parametrize("pattern,excluded", [("test", False), ("main.tf", True), ("infra/*", True)])
def test_exclude_ignores_parent_directory_names(tmp_path, pattern, excluded):
    root = _project(tmp_path / "latest-test-app", {"infra/main.tf": BUCKET})
    result = Scanner().run_scan(str(root), exclude_patterns=[pattern], config={})
    assert (result.files_scanned == 0) is excluded


def test_symlink_to_unrelated_file_is_not_read(tmp_path):
    secret = _project(tmp_path, {"secret.conf": "password = TOPSECRET\n"}) / "secret.conf"
    (tmp_path / "repo").mkdir()
    os.symlink(secret, tmp_path / "repo" / "main.tf")
    assert Scanner().run_scan(str(tmp_path / "repo"), config={}).files_scanned == 0


def test_symlink_to_shared_module_is_read(tmp_path):
    _project(tmp_path, {"shared/s3.tf": BUCKET})
    (tmp_path / "repo").mkdir()
    os.symlink(tmp_path / "shared" / "s3.tf", tmp_path / "repo" / "s3.tf")
    assert Scanner().run_scan(str(tmp_path / "repo"), config={}).findings


def test_global_and_format_excludes_apply(tmp_path):
    pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: {hostNetwork: true}\n"
    root = _project(tmp_path, {"skip/a.yaml": pod})
    for cfg in ({"k8s": {"exclude": ["skip"]}}, {"global": {"exclude": ["skip"]}}):
        from tmac.parsers.kubernetes import KubernetesParser
        assert Scanner(KubernetesParser()).run_scan(str(root), config=cfg).files_scanned == 0


def test_invalid_global_values_are_dropped(tmp_path):
    path = tmp_path / ".tmac.yaml"
    path.write_text("global:\n  fail_on: 3\n  exclude: docs\n  severity: hgih\n")
    assert load_config(str(path))["global"] == {}


def test_terraform_section_is_honoured():
    assert get_format_config({"terraform": {"fail_on": "low"}}, "terraform") == {"fail_on": "low"}


def test_markdown_report_keeps_names_inside_code_spans():
    from tmac.models.finding import Finding, ScanMetadata, ScanResult, ScanStatistics
    from tmac.reporters.markdown import MarkdownReporter

    finding = Finding(
        rule_id="R", rule_name="n", severity="High", stride="Tampering", resource_type="t",
        resource_name="x`\n[click](http://evil)", file_path="f", line_number=1,
        matched_attribute="a", description="d", mitigation="m",
    )
    report = MarkdownReporter().generate(ScanResult(
        metadata=ScanMetadata(scanned_directory="."), statistics=ScanStatistics(),
        findings=[finding], files_scanned=1, rules_loaded=1,
    ))
    assert "`t.x\u02cb [click](http://evil)`" in report


# -- MCP ------------------------------------------------------------------

@pytest.fixture
def server():
    pytest.importorskip("mcp")
    from tmac.mcp import server

    return server


def test_mcp_never_approves_what_it_did_not_analyze(server, tmp_path):
    for name, files in (("broken", {"a.tf": BROKEN}), ("empty", {"x.txt": ""})):
        root = str(_project(tmp_path / name, files))
        assert json.loads(server.tmac_scan(root))["status"] == "incomplete"
        assert json.loads(server.tmac_summary(root))["risk_level"] == "UNKNOWN"


@pytest.mark.parametrize("path", ["/etc", "~/.AWS", "~/.config/gcloud", "~/.azure/x", "~/.ssh"])
def test_mcp_blocks_sensitive_paths(server, path):
    with pytest.raises(ValueError):
        server._safe_path(path)


def test_mcp_rejects_bad_filters(server, tmp_path):
    root = str(_project(tmp_path, {"a.tf": BUCKET}))
    assert "error" in json.loads(server.tmac_get_findings(root, severity="hig"))
    assert "error" in json.loads(server.tmac_get_findings(root, limit=-1))
    assert "error" in json.loads(server.tmac_list_rules(iac_format="nope"))
    assert "error" in json.loads(server.tmac_explain(""))


def test_mcp_format_aliases(server):
    by_alias = json.loads(server.tmac_list_rules(iac_format="kubernetes", limit=1))
    assert by_alias["total"] == json.loads(server.tmac_list_rules(iac_format="k8s", limit=1))["total"]


def test_mcp_explain_includes_second_condition(server):
    assert json.loads(server.tmac_explain("tmac-az-nsg-003"))["check"]["and_check"]


def test_mcp_runtime_scan_reports_fetch_failures(server, monkeypatch):
    pytest.importorskip("boto3")
    from tmac.runtime.fetcher import RuntimeFetcher

    def fail(self):
        raise RuntimeError("AccessDenied")

    monkeypatch.setattr(RuntimeFetcher, "_fetch_ec2", fail)
    result = json.loads(server.tmac_runtime_scan(services="ec2"))
    assert result["status"] == "incomplete" and result["fetch_errors"] == {"ec2": "AccessDenied"}
