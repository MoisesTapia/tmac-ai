"""Helm render failures, policy-file changes in CI, and SARIF URI encoding."""

import json
import subprocess

import pytest
from click.testing import CliRunner

from tmac.ci.comment import CommentContext, CommentFormatter
from tmac.ci.publisher import CIContext
from tmac.ci.runner import CIRunner
from tmac.cli import cli
from tmac.models.finding import ScanMetadata, ScanResult, ScanStatistics
from tmac.parsers.helm import HelmParser
from tmac.reporters.json_report import _sarif_uri
from tmac.scanner import Scanner

POD = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: ok\nspec:\n  hostNetwork: true\n"


def _chart(root, templates, values=None):
    (root / "templates").mkdir(parents=True)
    (root / "Chart.yaml").write_text("name: c\nversion: 1.0.0\n")
    if values is not None:
        (root / "values.yaml").write_text(values)
    for name, content in templates.items():
        (root / "templates" / name).write_text(content)
    return root


def _scan(root):
    parser = HelmParser()
    parser._render_with_helm = lambda chart_dir: None  # built-in renderer
    return Scanner(parser=parser).run_scan(str(root), config={})


@pytest.mark.parametrize("template", [
    "apiVersion: v1\nkind: Pod\nmetadata: {name: [unclosed\n",
    '{{ include "library.deployment" . }}\n',
    "apiVersion: v1\nkind: {{ .Values.missing }}\nmetadata:\n  name: x\n",
])
def test_unrenderable_template_is_reported(tmp_path, template):
    result = _scan(_chart(tmp_path, {"bad.yaml": template, "ok.yaml": POD}))

    assert [i.file_path.endswith("bad.yaml") for i in result.issues] == [True]
    assert result.findings  # the other template is still analyzed


def test_clean_chart_has_no_issues(tmp_path):
    templates = {"ok.yaml": POD, "off.yaml": "# disabled\n", "_helpers.tpl": "x"}
    assert not _scan(_chart(tmp_path, templates, values="# nothing\n")).issues


def test_broken_values_file_is_reported(tmp_path):
    result = _scan(_chart(tmp_path, {"ok.yaml": POD}, values="a: [unclosed\n"))
    assert result.issues and result.issues[0].file_path.endswith("values.yaml")


def test_helm_command_fails_when_a_template_is_dropped(tmp_path, monkeypatch):
    monkeypatch.setattr(HelmParser, "_render_with_helm", lambda self, chart_dir: None)
    _chart(tmp_path, {"bad.yaml": "kind: Pod\nmetadata: {name: [x\n"})
    result = CliRunner().invoke(
        cli, ["helm", "--dir", str(tmp_path), "-r", "json", "-o", str(tmp_path / "r.json")],
        env={"TMAC_NO_UPDATE_CHECK": "1"},
    )
    assert result.exit_code == 3


# -- SARIF ----------------------------------------------------------------

def test_sarif_uri_is_percent_encoded():
    assert _sarif_uri("my dir/a#b?c%.tf") == "my%20dir/a%23b%3Fc%25.tf"
    assert _sarif_uri("infra/main.tf") == "infra/main.tf"


# -- policy files in CI ---------------------------------------------------

def _git(cwd, *args):
    subprocess.run(
        ["git", "-C", str(cwd), "-c", "user.email=a@b", "-c", "user.name=a",
         "-c", "commit.gpgsign=false", *args], check=True, capture_output=True,
    )


def _repo(root, base, change):
    _git(root, "init", "-q", "-b", "main")
    for name, content in base.items():
        (root / name).write_text(content)
    _git(root, "add", ".")
    _git(root, "commit", "-q", "--allow-empty", "-m", "base")
    _git(root, "checkout", "-q", "-b", "pr")
    for name, content in change.items():
        if content is None:
            (root / name).unlink()
        else:
            (root / name).write_text(content)
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "change")


def _run_ci(root, iac_format):
    ctx = CIContext(platform="github", repo="o/r", pr_number=None, base_ref="main",
                    head_ref="HEAD", api_base="https://api.github.com", artifact_path="r.md")
    return CIRunner().run(directory=str(root), plan_file=None, fail_on="high", report_fmt="md",
                          output=str(root / "out.md"), delta_only=True, comment=False,
                          exclude=[], ctx=ctx, iac_format=iac_format)


@pytest.mark.parametrize("iac_format", ["all", "terraform"])
@pytest.mark.parametrize("base,change", [
    ({}, {".tmac-suppressions.yaml": "suppressions: []\n"}),
    ({".tmac.yaml": "global:\n  fail_on: low\n"}, {".tmac.yaml": None}),
])
def test_ci_warns_about_policy_changes(tmp_path, monkeypatch, capsys, iac_format, base, change):
    _repo(tmp_path, base, change)
    monkeypatch.chdir(tmp_path)

    assert _run_ci(tmp_path, iac_format) == 0  # informative, not blocking
    assert "files that control which findings" in capsys.readouterr().err


def test_ci_is_silent_without_policy_changes(tmp_path, monkeypatch, capsys):
    _repo(tmp_path, {}, {"readme.txt": "x"})
    monkeypatch.chdir(tmp_path)
    _run_ci(tmp_path, "all")
    assert "files that control" not in capsys.readouterr().err


def test_comment_shows_policy_notice_within_length_limit():
    result = ScanResult(metadata=ScanMetadata(scanned_directory="."),
                        statistics=ScanStatistics(), findings=[], files_scanned=0, rules_loaded=0)
    ctx = CommentContext(fail_on="high", artifact_ref="r.md", max_length=65536,
                         introduced=0, resolved=0, policy_changes=(".tmac.yaml",))
    body = CommentFormatter().format(result, ctx)
    assert "Review required" in body and "`.tmac.yaml`" in body
