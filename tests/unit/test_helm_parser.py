"""Tests for the HelmParser — Helm chart template rendering and K8s parsing."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tmac.parsers.helm import HelmParser, _GoTemplateRenderer

FIXTURE_DIR = Path(__file__).parent.parent / "fixtures" / "helm"
INSECURE_CHART_DIR = FIXTURE_DIR / "insecure-chart"
INSECURE_CHART_YAML = INSECURE_CHART_DIR / "Chart.yaml"


# ── Go template renderer tests ─────────────────────────────────────────────

class TestGoTemplateRenderer:
    def _renderer(self, values=None, chart=None):
        return _GoTemplateRenderer(
            values=values or {},
            chart=chart or {"name": "test-chart", "version": "1.0.0"},
            release_name="test-release",
        )

    def test_values_substitution(self):
        r = self._renderer(values={"image": {"tag": "latest", "repository": "nginx"}})
        result = r.render("image: {{ .Values.image.repository }}:{{ .Values.image.tag }}")
        assert "nginx:latest" in result

    def test_release_name_substitution(self):
        r = self._renderer()
        result = r.render("name: {{ .Release.Name }}-app")
        assert "test-release-app" in result

    def test_chart_name_substitution(self):
        r = self._renderer()
        result = r.render("chart: {{ .Chart.Name }}-{{ .Chart.Version }}")
        assert "test-chart-1.0.0" in result

    def test_default_function_uses_fallback_when_missing(self):
        r = self._renderer(values={})
        result = r.render('pullPolicy: {{ default "IfNotPresent" .Values.image.pullPolicy }}')
        assert "IfNotPresent" in result

    def test_default_function_uses_value_when_present(self):
        r = self._renderer(values={"image": {"pullPolicy": "Always"}})
        result = r.render('pullPolicy: {{ default "IfNotPresent" .Values.image.pullPolicy }}')
        assert "Always" in result

    def test_boolean_values(self):
        r = self._renderer(values={"security": {"privileged": True}})
        result = r.render("privileged: {{ .Values.security.privileged }}")
        assert "true" in result

    def test_if_control_flow_stripped(self):
        r = self._renderer(values={})
        content = "{{ if .Values.enabled }}\nenabled: true\n{{ end }}"
        result = r.render(content)
        # Control flow markers should be gone
        assert "{{" not in result
        assert "}}" not in result

    def test_comments_stripped(self):
        r = self._renderer()
        result = r.render("{{/* this is a comment */}}\nfoo: bar")
        assert "comment" not in result
        assert "foo: bar" in result

    def test_include_stripped(self):
        r = self._renderer()
        result = r.render('labels:\n  {{ include "my-chart.labels" . }}')
        assert "include" not in result
        assert "{{" not in result

    def test_remaining_expressions_stripped(self):
        r = self._renderer()
        result = r.render("name: {{ .UnknownVar.path }}")
        # Should not raise, should produce clean YAML
        assert "{{" not in result


# ── HelmParser tests ───────────────────────────────────────────────────────

class TestHelmParserCanParse:
    def test_accepts_chart_yaml(self):
        p = HelmParser()
        assert p.can_parse("some/path/Chart.yaml") is True
        assert p.can_parse("/absolute/path/Chart.yaml") is True

    def test_rejects_other_files(self):
        p = HelmParser()
        assert p.can_parse("values.yaml") is False
        assert p.can_parse("templates/deployment.yaml") is False
        assert p.can_parse("chart.yaml") is False  # case-sensitive


class TestHelmParserParse:
    def test_parses_insecure_chart_fixture(self):
        """The insecure chart fixture should produce K8s resources."""
        p = HelmParser()
        resources = p.parse(str(INSECURE_CHART_YAML))
        assert len(resources) > 0

    def test_deployment_resource_type(self):
        p = HelmParser()
        resources = p.parse(str(INSECURE_CHART_YAML))
        types = {r.resource_type for r in resources}
        assert "k8s_deployment" in types

    def test_privileged_flag_is_resolved(self):
        """values.yaml sets privileged: true — this must survive rendering."""
        p = HelmParser()
        resources = p.parse(str(INSECURE_CHART_YAML))
        deployments = [r for r in resources if r.resource_type == "k8s_deployment"]
        assert deployments, "No deployment resource found"
        d = deployments[0]
        # The privileged: true should be in the rendered containers
        containers = d.attributes.get("containers", [])
        if containers:
            sc = containers[0].get("securityContext", {})
            # Either the value is bool True or string "true"
            assert sc.get("privileged") in (True, "true", 1), (
                f"Expected privileged=true, got: {sc}"
            )

    def test_release_name_substituted(self):
        """Release.Name should be substituted with 'insecure-chart'."""
        p = HelmParser()
        resources = p.parse(str(INSECURE_CHART_YAML))
        # Names should not contain '{{ .Release.Name }}'
        for r in resources:
            assert "{{" not in r.name, f"Unresolved template in name: {r.name}"

    def test_helm_metadata_in_attributes(self):
        p = HelmParser()
        resources = p.parse(str(INSECURE_CHART_YAML))
        for r in resources:
            assert "_helm_chart" in r.attributes

    def test_nonexistent_chart_returns_empty(self):
        p = HelmParser()
        result = p.parse("/nonexistent/path/Chart.yaml")
        assert result == []

    def test_strict_raises_on_bad_path(self):
        from tmac.parsers.base import ParseError
        p = HelmParser()
        with pytest.raises(ParseError):
            p.parse_strict("/nonexistent/path/Chart.yaml")


class TestHelmParserWithRuleEngine:
    def test_stride_rules_find_insecure_config(self):
        """The insecure chart should trigger at least one K8s STRIDE rule."""
        from tmac.engine.rule_loader import RuleLoader
        from tmac.engine.matcher import Matcher

        p = HelmParser()
        resources = p.parse(str(INSECURE_CHART_YAML))
        assert resources, "No resources parsed from insecure chart"

        rules = RuleLoader().load_rules()
        findings = Matcher().match(resources, rules)

        # The privileged container + runAsRoot should trigger rules
        assert len(findings) > 0, (
            f"Expected STRIDE findings on insecure Helm chart, got 0. "
            f"Resources: {[r.resource_type for r in resources]}"
        )

    def test_deep_merge_values(self):
        base = {"a": {"b": 1, "c": 2}, "d": 3}
        override = {"a": {"b": 99}, "e": 4}
        result = HelmParser._deep_merge(base, override)
        assert result["a"]["b"] == 99
        assert result["a"]["c"] == 2
        assert result["d"] == 3
        assert result["e"] == 4
