"""Unit tests for KubernetesParser — parsing, detection, normalization, and tmac:ignore."""

import pytest
from pathlib import Path

from tmac.parsers.kubernetes import KubernetesParser

FIXTURES = Path(__file__).parent.parent / "fixtures" / "k8s"


def _make_yaml(tmp_path: Path, content: str, name: str = "test.yaml") -> str:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return str(p)


# ---------------------------------------------------------------------------
# can_parse() — content-based detection
# ---------------------------------------------------------------------------

class TestCanParse:
    def test_accepts_pod_manifest(self, tmp_path):
        path = _make_yaml(tmp_path, "apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n")
        assert KubernetesParser().can_parse(path) is True

    def test_accepts_deployment(self, tmp_path):
        path = _make_yaml(tmp_path, "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\n")
        assert KubernetesParser().can_parse(path) is True

    def test_rejects_cloudformation(self, tmp_path):
        path = _make_yaml(tmp_path, "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n")
        assert KubernetesParser().can_parse(path) is False

    def test_rejects_docker_compose(self, tmp_path):
        path = _make_yaml(tmp_path, "version: '3'\nservices:\n  web:\n    image: nginx\n")
        assert KubernetesParser().can_parse(path) is False

    def test_rejects_github_actions(self, tmp_path):
        path = _make_yaml(tmp_path, "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n")
        assert KubernetesParser().can_parse(path) is False

    def test_rejects_plain_yaml(self, tmp_path):
        path = _make_yaml(tmp_path, "foo: bar\nbaz: 42\n")
        assert KubernetesParser().can_parse(path) is False


# ---------------------------------------------------------------------------
# parse() — basic resource extraction
# ---------------------------------------------------------------------------

class TestParse:
    def test_pod_resource_type_and_name(self, tmp_path):
        content = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: my-pod\n  namespace: app\nspec:\n  containers: []\n"
        path = _make_yaml(tmp_path, content)
        resources = KubernetesParser().parse(path)
        assert len(resources) == 1
        r = resources[0]
        assert r.resource_type == "k8s_pod"
        assert "my-pod" in r.name

    def test_deployment_resource_type(self, tmp_path):
        content = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:1.25
"""
        path = _make_yaml(tmp_path, content)
        resources = KubernetesParser().parse(path)
        assert len(resources) == 1
        assert resources[0].resource_type == "k8s_deployment"

    def test_cluster_role_resource_type(self, tmp_path):
        content = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: reader\nrules: []\n"
        path = _make_yaml(tmp_path, content)
        resources = KubernetesParser().parse(path)
        assert resources[0].resource_type == "k8s_cluster_role"

    def test_invalid_yaml_returns_empty(self, tmp_path):
        path = _make_yaml(tmp_path, "{ invalid yaml ]: [\n")
        resources = KubernetesParser().parse(path)
        assert resources == []

    def test_no_kind_skipped(self, tmp_path):
        path = _make_yaml(tmp_path, "apiVersion: v1\nmetadata:\n  name: x\n")
        resources = KubernetesParser().parse(path)
        assert resources == []


# ---------------------------------------------------------------------------
# Multi-document YAML
# ---------------------------------------------------------------------------

class TestMultiDoc:
    def test_multi_doc_counts(self):
        resources = KubernetesParser().parse(str(FIXTURES / "multi_doc.yaml"))
        assert len(resources) == 3

    def test_multi_doc_kinds(self):
        resources = KubernetesParser().parse(str(FIXTURES / "multi_doc.yaml"))
        types = {r.resource_type for r in resources}
        assert "k8s_service_account" in types
        assert "k8s_ingress" in types
        assert "k8s_secret" in types

    def test_rbac_fixture_has_two_resources(self):
        resources = KubernetesParser().parse(str(FIXTURES / "insecure_rbac.yaml"))
        assert len(resources) == 2


# ---------------------------------------------------------------------------
# Pod spec hoisting (workloads)
# ---------------------------------------------------------------------------

class TestPodSpecHoisting:
    def test_deployment_containers_are_hoisted(self):
        content = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:1.25
          securityContext:
            privileged: true
"""
        import tempfile, os
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8") as f:
            f.write(content)
            path = f.name
        try:
            resources = KubernetesParser().parse(path)
            assert len(resources) == 1
            attrs = resources[0].attributes
            # containers should be hoisted to top level
            assert "containers" in attrs
            assert attrs["containers"][0]["securityContext"]["privileged"] is True
        finally:
            os.unlink(path)

    def test_pod_containers_at_top_level(self):
        content = """
apiVersion: v1
kind: Pod
metadata:
  name: p
  namespace: default
spec:
  hostNetwork: true
  containers:
    - name: c
      image: alpine:3.18
      securityContext:
        privileged: true
"""
        import tempfile, os
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8") as f:
            f.write(content)
            path = f.name
        try:
            resources = KubernetesParser().parse(path)
            attrs = resources[0].attributes
            assert attrs["hostNetwork"] is True
            assert attrs["containers"][0]["securityContext"]["privileged"] is True
        finally:
            os.unlink(path)

    def test_cronjob_containers_hoisted(self):
        content = """
apiVersion: batch/v1
kind: CronJob
metadata:
  name: batch-job
  namespace: default
spec:
  schedule: "0 * * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: worker
              image: alpine:latest
"""
        import tempfile, os
        with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8") as f:
            f.write(content)
            path = f.name
        try:
            resources = KubernetesParser().parse(path)
            assert resources[0].resource_type == "k8s_cronjob"
            assert "containers" in resources[0].attributes
        finally:
            os.unlink(path)


# ---------------------------------------------------------------------------
# tmac:ignore — annotation-based suppression
# ---------------------------------------------------------------------------

class TestIgnore:
    def test_global_ignore_via_annotation(self, tmp_path):
        content = """
apiVersion: v1
kind: Pod
metadata:
  name: ignored-pod
  namespace: default
  annotations:
    tmac/ignore: "*"
spec:
  containers:
    - name: app
      image: nginx
      securityContext:
        privileged: true
"""
        path = _make_yaml(tmp_path, content)
        ignore_map = KubernetesParser().get_ignore_map(path)
        assert "default/ignored-pod" in ignore_map
        assert ignore_map["default/ignored-pod"] == ["*"]

    def test_rule_specific_ignore(self, tmp_path):
        content = """
apiVersion: v1
kind: Pod
metadata:
  name: partial-ignore
  namespace: default
  annotations:
    tmac/ignore: "TMAC-K8S-POD-001 TMAC-K8S-POD-010"
spec:
  containers:
    - name: app
      image: nginx
"""
        path = _make_yaml(tmp_path, content)
        ignore_map = KubernetesParser().get_ignore_map(path)
        name = "default/partial-ignore"
        assert name in ignore_map
        assert "TMAC-K8S-POD-001" in ignore_map[name]
        assert "TMAC-K8S-POD-010" in ignore_map[name]
        assert "*" not in ignore_map[name]

    def test_no_annotation_no_ignore(self, tmp_path):
        content = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: clean\n  namespace: default\nspec:\n  containers: []\n"
        path = _make_yaml(tmp_path, content)
        ignore_map = KubernetesParser().get_ignore_map(path)
        assert "default/clean" not in ignore_map


# ---------------------------------------------------------------------------
# Fixture files
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("fixture_file", list(FIXTURES.glob("*.yaml")))
def test_fixture_files_parse(fixture_file):
    resources = KubernetesParser().parse(str(fixture_file))
    assert isinstance(resources, list)
    # Every fixture should produce at least 1 resource
    assert len(resources) >= 1, f"{fixture_file.name} produced no resources"


def test_insecure_pod_attributes():
    resources = KubernetesParser().parse(str(FIXTURES / "insecure_pod.yaml"))
    assert len(resources) == 1
    attrs = resources[0].attributes
    assert attrs["hostNetwork"] is True
    assert attrs["hostPID"] is True
    containers = attrs["containers"]
    assert containers[0]["securityContext"]["privileged"] is True


def test_insecure_deployment_containers_hoisted():
    resources = KubernetesParser().parse(str(FIXTURES / "insecure_deployment.yaml"))
    r = next(r for r in resources if r.resource_type == "k8s_deployment")
    assert "containers" in r.attributes
    caps = r.attributes["containers"][0]["securityContext"]["capabilities"]["add"]
    assert "ALL" in caps
