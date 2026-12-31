"""Regression tests: pytm code injection, and_check correlation, Helm lists, CI delta."""

import ast
import subprocess
from types import SimpleNamespace

import pytest
import yaml

from tmac.ci.git_diff import GitRefError, changed_tf_files
from tmac.ci.publisher import CIContext
from tmac.ci.runner import CIRunner
from tmac.engine.matcher import Matcher
from tmac.engine.rule_loader import RuleLoader
from tmac.models.resource import ResourceModel
from tmac.parsers.helm import _GoTemplateRenderer
from tmac.pytm_exporter import export_to_pytm

PAYLOADS = ['x\nPWNED()', 'x\rPWNED()', 'a\\', 'a")\nPWNED()\n("', "x\u2028PWNED()", "a\x00b"]


# -- pytm export ----------------------------------------------------------

@pytest.mark.parametrize("payload", PAYLOADS)
@pytest.mark.parametrize("field", ["name", "resource_type", "label", "model_name", "description"])
def test_pytm_export_cannot_be_injected(payload, field):
    name = payload if field == "name" else "web"
    rtype = payload if field == "resource_type" else "aws_instance"
    resources = [
        SimpleNamespace(name=name, resource_type=rtype, attributes={}),
        SimpleNamespace(name="db", resource_type="aws_db_instance", attributes={}),
    ]
    kwargs = {}
    if field == "model_name":
        kwargs["model_name"] = payload
    if field == "description":
        kwargs["model_description"] = payload
    edges = [(name, "db", payload if field == "label" else "uses")]

    tree = ast.parse(export_to_pytm(resources, edges, **kwargs).code)

    assert not any(isinstance(n, ast.Name) and n.id == "PWNED" for n in ast.walk(tree))


def test_pytm_export_keeps_names_exact():
    res = [SimpleNamespace(name='say "hi" ñ', resource_type="aws_instance", attributes={})]
    tree = ast.parse(export_to_pytm(res, []).code)
    assert 'say "hi" ñ' in [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)]


# -- and_check ------------------------------------------------------------

@pytest.fixture(scope="module")
def rules():
    return {r.id: r for r in RuleLoader().load_rules()}


def _fires(rule, attributes):
    resource = ResourceModel(
        resource_type=rule.resource_type, name="t", attributes=attributes, source_file="f"
    )
    return bool(Matcher().match([resource], [rule]))


def _nsg(*entries):
    return {"securityRules": [
        {"properties": {"destinationPortRange": port, "access": access}} for port, access in entries
    ]}


def test_nsg_conditions_must_hold_for_one_rule(rules):
    rule = rules["TMAC-AZ-NSG-003"]
    assert not _fires(rule, _nsg(("22", "Deny"), ("443", "Allow")))
    assert _fires(rule, _nsg(("443", "Allow"), ("22", "Allow")))


def test_rbac_conditions_must_hold_for_one_rule(rules):
    rule = rules["TMAC-K8S-RBAC-011"]
    split = {"rules": [{"resources": ["users"], "verbs": ["get"]},
                       {"resources": ["pods"], "verbs": ["impersonate"]}]}
    assert not _fires(rule, split)
    assert _fires(rule, {"rules": [{"resources": ["users"], "verbs": ["impersonate"]}]})


def test_security_group_port_and_cidr_must_share_a_block(rules):
    rule = rules["TMAC-AWS-SG-005"]
    port = rule.check.and_check.values[0]
    public = {"from_port": 443, "cidr_blocks": ["0.0.0.0/0"]}
    private = {"from_port": port, "cidr_blocks": ["10.0.0.0/8"]}
    assert not _fires(rule, {"ingress": [public, private]})
    assert _fires(rule, {"ingress": [public, {**private, "cidr_blocks": ["0.0.0.0/0"]}]})


# -- Helm -----------------------------------------------------------------

@pytest.mark.parametrize("value", [
    ["a, b", "x]"], [{"name": "A", "value": "b: c"}], ["line1\nline2"], [True, None, 3],
])
def test_helm_list_values_round_trip(value):
    renderer = _GoTemplateRenderer({"v": value}, {}, "r")
    assert yaml.safe_load(renderer.render("k: {{ .Values.v }}")) == {"k": value}


def test_helm_quote_escapes_value():
    renderer = _GoTemplateRenderer({"v": 'say "x"\\'}, {}, "r")
    assert yaml.safe_load(renderer.render("k: {{ .Values.v | quote }}")) == {"k": 'say "x"\\'}


# -- CI delta -------------------------------------------------------------

def _git(cwd, *args):
    subprocess.run(
        ["git", "-C", str(cwd), "-c", "user.email=a@b", "-c", "user.name=a",
         "-c", "commit.gpgsign=false", *args],
        check=True, capture_output=True,
    )


@pytest.fixture
def pr_checkout(tmp_path):
    """Detached PR checkout: the base branch exists only as origin/main."""
    up = tmp_path / "up"
    up.mkdir()
    _git(up, "init", "-q", "-b", "main")
    _git(up, "commit", "-q", "--allow-empty", "-m", "base")
    _git(up, "checkout", "-q", "-b", "feature")
    (up / "infra").mkdir()
    (up / "infra" / "máin.tf").write_text('resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n')
    _git(up, "add", ".")
    _git(up, "commit", "-q", "-m", "change")
    pr = tmp_path / "pr"
    _git(tmp_path, "clone", "-q", str(up), str(pr))
    _git(pr, "checkout", "-q", "--detach")
    _git(pr, "branch", "-q", "-D", "feature")
    return pr


def test_base_branch_resolves_through_origin(pr_checkout):
    assert changed_tf_files("main", "HEAD", str(pr_checkout)) == ["infra/máin.tf"]
    assert changed_tf_files("refs/heads/main", "HEAD", str(pr_checkout)) == ["infra/máin.tf"]
    with pytest.raises(GitRefError):
        changed_tf_files("nope", "HEAD", str(pr_checkout))


def test_changed_files_are_relative_to_scanned_directory(pr_checkout):
    assert changed_tf_files("main", "HEAD", str(pr_checkout / "infra")) == ["máin.tf"]


def _run_ci(directory, out, base, head, iac_format):
    ctx = CIContext(platform="github", repo="o/r", pr_number=None, base_ref=base,
                    head_ref=head, api_base="https://api.github.com", artifact_path=str(out))
    return CIRunner().run(directory=str(directory), plan_file=None, fail_on="low",
                          report_fmt="json", output=str(out), delta_only=True,
                          comment=False, exclude=[], ctx=ctx, iac_format=iac_format)


@pytest.mark.parametrize("iac_format", ["all", "terraform"])
def test_ci_finds_changes_in_subdirectory(pr_checkout, tmp_path, iac_format, monkeypatch):
    monkeypatch.setenv("GITHUB_HEAD_REF", "feature")
    out = tmp_path / "r.json"
    assert _run_ci(pr_checkout / "infra", out, "main", "feature", iac_format) == 1


@pytest.mark.parametrize("base,head", [(None, None), ("no-such-branch", "HEAD")])
def test_ci_all_formats_fails_closed_on_bad_refs(pr_checkout, tmp_path, base, head, monkeypatch):
    monkeypatch.delenv("GITHUB_HEAD_REF", raising=False)
    assert _run_ci(pr_checkout, tmp_path / "r.json", base, head, "all") == 3
