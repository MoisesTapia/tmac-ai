"""The built-in Helm renderer evaluates conditions and named templates."""

import pytest
import yaml

from tmac.engine.matcher import Matcher
from tmac.engine.rule_loader import RuleLoader
from tmac.models.resource import ResourceModel
from tmac.parsers.helm import HelmParser, _GoTemplateRenderer

VALUES = {"on": True, "off": False, "n": 3, "env": "prod", "empty": [], "m": {"b": 2, "a": 1}}


def _render(template, values=VALUES):
    renderer = _GoTemplateRenderer(values, {"name": "c", "version": "1.0.0"}, "rel")
    return yaml.safe_load(renderer.render(template)), renderer


@pytest.mark.parametrize("condition,expected", [
    (".Values.on", "yes"), (".Values.off", "no"), (".Values.missing.deep", "no"),
    ("not .Values.off", "yes"), ("and .Values.on .Values.off", "no"),
    ("or .Values.off .Values.on", "yes"), ('eq .Values.env "dev" "prod"', "yes"),
    ('ne .Values.env "prod"', "no"), ("gt .Values.n 2", "yes"), ("empty .Values.empty", "yes"),
    ('and (hasKey .Values.m "a") (eq .Release.Service "Helm")', "yes"),
    (".Values.off | default true", "yes"), (".Release.IsUpgrade", "no"),
])
def test_known_conditions_select_one_branch(condition, expected):
    template = "{{- if %s }}\na: yes\n{{- else }}\na: no\n{{- end }}\n" % condition
    assert yaml.safe_load(_GoTemplateRenderer(VALUES, {}, "r").render(template)) == {
        "a": expected == "yes"
    }


def test_else_if_chain():
    template = "{{ if .Values.off }}a: 1{{ else if .Values.on }}a: 2{{ else }}a: 3{{ end }}"
    assert _render(template)[0] == {"a": 2}


@pytest.mark.parametrize("condition", [
    '.Capabilities.APIVersions.Has "x"', "semverCompare \">1\" .Values.env", "$undefined",
])
def test_unknown_conditions_keep_every_branch(condition):
    template = "{{- if %s }}\na: 1\n{{- else }}\nb: 2\n{{- end }}\n" % condition
    assert _render(template)[0] == {"a": 1, "b": 2}


def test_reassignment_in_unknown_branch_does_not_decide_a_later_condition():
    template = (
        '{{- $x := "a" }}\n{{- if .Capabilities.foo }}\n{{- $x = "b" }}\n{{- end }}\n'
        '{{- if eq $x "a" }}\na: 1\n{{- end }}\n{{- if eq $x "b" }}\nb: 2\n{{- end }}\n'
    )
    assert _render(template)[0] == {"a": 1, "b": 2}


def test_range_with_variables():
    template = "l:\n{{- range $k, $v := .Values.m }}\n  {{ $k }}: {{ $v }}\n{{- end }}\n"
    assert _render(template)[0] == {"l": {"a": 1, "b": 2}}


def test_include_with_pipeline_and_context():
    template = (
        '{{- define "sel" -}}\napp: {{ .Chart.Name }}\nrel: {{ .Release.Name }}\n{{- end -}}\n'
        '{{- define "name" -}}\n{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 }}\n{{- end -}}\n'
        'name: {{ include "name" . }}\nlabels:\n  {{- include "sel" . | nindent 2 }}\n'
    )
    data, renderer = _render(template)
    assert data == {"name": "rel-c", "labels": {"app": "c", "rel": "rel"}}
    assert renderer.unresolved == []


def test_missing_include_is_reported():
    _, renderer = _render('a:\n  {{- include "lib.spec" . | nindent 2 }}\n')
    assert renderer.unresolved == ["include lib.spec"]


def _chart(root, files):
    for name, content in {"Chart.yaml": "name: c\nversion: 1.0.0\n", **files}.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(content)
    parser = HelmParser()
    parser._render_with_helm = lambda chart_dir: None
    return parser, parser.parse(str(root / "Chart.yaml"))


def test_helpers_file_and_library_chart_are_used(tmp_path):
    pod = (
        "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n"
        '  {{- include "app.host" . | nindent 2 }}\n  {{- include "lib.pid" . | nindent 2 }}\n'
    )
    parser, (resource,) = _chart(tmp_path, {
        "templates/_helpers.tpl": '{{- define "app.host" -}}\nhostNetwork: true\n{{- end }}\n',
        "charts/lib/templates/_lib.tpl": '{{- define "lib.pid" -}}\nhostPID: true\n{{- end }}\n',
        "templates/pod.yaml": pod,
    })
    assert resource.attributes["hostNetwork"] is True and resource.attributes["hostPID"] is True
    assert parser.issues == []


def test_disabled_manifest_is_not_an_issue(tmp_path):
    ingress = "{{- if .Values.on -}}\napiVersion: v1\nkind: Service\nmetadata: {name: s}\n{{- end }}\n"
    parser, resources = _chart(tmp_path, {"templates/s.yaml": ingress, "values.yaml": "on: false\n"})
    assert resources == [] and parser.issues == []


def test_conditions_are_not_decided_when_values_failed_to_load(tmp_path):
    service = "{{- if .Values.on }}\napiVersion: v1\nkind: Service\nmetadata: {name: s}\n{{- end }}\n"
    parser, resources = _chart(tmp_path, {"templates/s.yaml": service, "values.yaml": "a: [x\n"})
    assert len(resources) == 1 and parser.issues


@pytest.mark.parametrize("template", [
    '{{ define "a" }}{{ include "a" . }}{{ include "a" . }}{{ end }}{{ include "a" . }}',
    "{{ range .Values.l }}" * 5 + "x" + "{{ end }}" * 5,
    '{{ $x := "aaaaaaaaaa" }}' + '{{ $x = replace "a" "aaaaaaaaaa" $x }}' * 9 + "{{ $x }}",
    "{{ if 1 }}" * 3000 + "x" + "{{ end }}" * 3000,
])
def test_hostile_templates_are_bounded_and_reported(tmp_path, template):
    parser, resources = _chart(tmp_path, {
        "templates/bad.yaml": template,
        "values.yaml": "l: %s\n" % list(range(100)),
    })
    assert resources == [] and parser.issues


# -- runAsNonRoot: false --------------------------------------------------

@pytest.mark.parametrize("rule_id,resource_type,attributes", [
    ("TMAC-K8S-POD-024", "k8s_pod", {"securityContext": {"runAsNonRoot": False}}),
    ("TMAC-K8S-POD-025", "k8s_deployment", {"securityContext": {"runAsNonRoot": False}}),
    ("TMAC-K8S-POD-026", "k8s_pod", {"containers": [{"securityContext": {"runAsNonRoot": False}}]}),
    ("TMAC-K8S-POD-027", "k8s_deployment", {"containers": [{"securityContext": {"runAsNonRoot": False}}]}),
])
def test_run_as_non_root_false_is_a_finding(rule_id, resource_type, attributes):
    rule = next(r for r in RuleLoader().load_rules() if r.id == rule_id)

    def fires(attrs):
        resource = ResourceModel(resource_type=resource_type, name="t", attributes=attrs, source_file="f")
        return bool(Matcher().match([resource], [rule]))

    assert fires(attributes)
    enabled = yaml.safe_load(yaml.safe_dump(attributes).replace("false", "true"))
    assert not fires(enabled)
