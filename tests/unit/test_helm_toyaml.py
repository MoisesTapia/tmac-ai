"""The built-in Helm renderer must not drop ``toYaml`` blocks."""

import pytest
import yaml

from tmac.parsers.helm import HelmParser, _GoTemplateRenderer


def _render(template, values):
    renderer = _GoTemplateRenderer(values, {"name": "c"}, "r")
    return yaml.safe_load(renderer.render(template)), renderer.unresolved


SC = {"privileged": True, "runAsUser": 0}


@pytest.mark.parametrize("template", [
    "a:\n  sc:\n    {{- toYaml .Values.sc | nindent 4 }}\n",
    "a:\n  sc: {{ toYaml .Values.sc | nindent 4 }}\n",
    "a:\n  sc: {{- .Values.sc | toYaml | nindent 4 }}\n",
    "a:\n  sc:\n{{ toYaml .Values.sc | indent 4 }}\n",
    "a:\n  {{- with .Values.sc }}\n  sc:\n    {{- toYaml . | nindent 4 }}\n  {{- end }}\n",
    "{{- with .Values }}\na:\n  sc:\n    {{- toYaml .sc | nindent 4 }}\n{{- end }}\n",
    "a:\n  sc:\n    {{- if .Values.on }}\n    {{- toYaml $.Values.sc | nindent 4 }}\n    {{- end }}\n",
])
def test_toyaml_forms(template):
    assert _render(template, {"sc": SC, "on": True}) == ({"a": {"sc": SC}}, [])


def test_empty_with_block_is_omitted_and_else_used():
    template = "a: 1\n{{- with .Values.none }}\nb:\n  {{- toYaml . | nindent 2 }}\n{{- else }}\nc: 2\n{{- end }}\n"
    assert _render(template, {"none": {}}) == ({"a": 1, "c": 2}, [])


def test_range_serializes_every_item():
    template = "l:\n  {{- range .Values.items }}\n  - {{- toYaml . | nindent 4 }}\n  {{- end }}\n"
    items = [{"name": "a"}, {"name": "b"}]
    assert _render(template, {"items": items}) == ({"l": items}, [])


def test_values_are_not_evaluated_as_template():
    value = {"v": "{{ .Values.secret }}", "n": "a\n---\nb"}
    assert _render("a:\n  {{- toYaml .Values.x | nindent 2 }}\n", {"x": value}) == ({"a": value}, [])


def test_missing_value_renders_nothing_without_warning():
    assert _render("a:\n  {{- toYaml .Values.nope | nindent 2 }}\n", {}) == ({"a": None}, [])


def test_unsupported_expression_is_reported():
    _, unresolved = _render("a:\n  {{- toYaml (merge .Values.a .Values.b) | nindent 2 }}\n", {})
    assert unresolved


def test_security_context_from_values_is_analyzed(tmp_path):
    (tmp_path / "templates").mkdir()
    (tmp_path / "Chart.yaml").write_text("name: c\nversion: 1.0.0\n")
    (tmp_path / "values.yaml").write_text("sc: {privileged: true}\n")
    (tmp_path / "templates" / "p.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n"
        "    - name: c\n      securityContext:\n        {{- toYaml .Values.sc | nindent 8 }}\n"
    )
    parser = HelmParser()
    parser._render_with_helm = lambda chart_dir: None

    (pod,) = parser.parse(str(tmp_path / "Chart.yaml"))

    assert pod.attributes["containers"][0]["securityContext"] == {"privileged": True}
    assert parser.issues == []
