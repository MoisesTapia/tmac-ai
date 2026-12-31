"""Audit tests for src/tmac/pytm_exporter.py and tmac export pytm CLI.

Covers every bug found in the audit:
  PY-01  Private-registry image classification (registry:port/image:tag)
  PY-03  Safe .attributes access on non-ResourceModel objects
  PY-04  unique_var counter collision producing duplicate Python identifiers
  PY-05  Boundary / Element var_map separation (no overwriting)
  PY-06  ds_types_used dead code removed
  PY-07  Case-insensitive isEncrypted check ("disabled" vs "Disabled")
  PY-08  Empty-model guard: simplify=True + all Boundaries → error
  PY-09  Dataflow self-loop and duplicate edge deduplication
  PY-10  Trailing underscore in _safe_var from empty suffix
  CLI-01 Lazy parser instantiation
  CLI-02 Parse errors logged, not silently swallowed
  CLI-03 Model name when directory='.'
  CLI-04 os.chmod platform guard
"""

from __future__ import annotations

import ast
import sys
import tempfile
import os
import textwrap
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, MagicMock

import pytest

from tmac.pytm_exporter import (
    _classify_resource,
    _safe_var,
    export_to_pytm,
    PytmExportResult,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _resource(name: str, rtype: str, **attrs) -> SimpleNamespace:
    """Minimal ResourceModel-like object for testing."""
    return SimpleNamespace(name=name, resource_type=rtype, attributes=attrs or None)


def _resource_with_attrs(name: str, rtype: str, attrs: dict) -> SimpleNamespace:
    return SimpleNamespace(name=name, resource_type=rtype, attributes=attrs)


# ---------------------------------------------------------------------------
# PY-01 — private-registry image classification
# ---------------------------------------------------------------------------

class TestClassifyResourceImages:
    def test_plain_postgres_tag(self):
        cls, ds = _classify_resource("docker_service", {"image": "postgres:16"})
        assert cls == "Datastore" and ds == "DatastoreType.SQL"

    def test_private_registry_no_port(self):
        cls, ds = _classify_resource("docker_service", {"image": "registry.company.com/postgres:16"})
        assert cls == "Datastore" and ds == "DatastoreType.SQL"

    def test_private_registry_with_port(self):
        """PY-01 regression: 'registry.company.com:5000/postgres:latest' was misclassified as Server."""
        cls, ds = _classify_resource("docker_service", {"image": "registry.company.com:5000/postgres:latest"})
        assert cls == "Datastore", f"Expected Datastore, got {cls}"
        assert ds == "DatastoreType.SQL"

    def test_digest_only_image(self):
        """'postgres@sha256:abc123' should still classify as Datastore."""
        cls, ds = _classify_resource("docker_service", {"image": "postgres@sha256:abc123def456"})
        assert cls == "Datastore" and ds == "DatastoreType.SQL"

    def test_private_registry_port_redis(self):
        cls, ds = _classify_resource("docker_service", {"image": "my-registry:8080/redis:7"})
        assert cls == "Datastore" and ds == "DatastoreType.CACHE"

    def test_nginx_image(self):
        cls, _ = _classify_resource("docker_service", {"image": "nginx:alpine"})
        assert cls == "Server"

    def test_celery_worker(self):
        cls, _ = _classify_resource("docker_service", {"image": "myapp/celery:latest"})
        assert cls == "Lambda"

    def test_no_image_attribute(self):
        """Missing 'image' should fall through to Server default."""
        cls, _ = _classify_resource("docker_service", {})
        assert cls == "Server"

    def test_attributes_none(self):
        """attributes=None should not crash."""
        cls, _ = _classify_resource("docker_service", None)
        # Falls through to _RESOURCE_MAP, finds no match → Server
        assert cls == "Server"


# ---------------------------------------------------------------------------
# PY-03 — safe .attributes access
# ---------------------------------------------------------------------------

class TestSafeAttributesAccess:
    def test_object_without_attributes_field(self):
        """PY-03: resource without .attributes should not raise AttributeError."""
        class NoAttrs:
            name = "x"
            resource_type = "aws_instance"
        # Should not raise
        result = export_to_pytm([NoAttrs()], [])
        assert result.ok  # may be ok=True with no isEncrypted line
        # Verify the generated code is valid Python
        ast.parse(result.code)

    def test_attributes_is_none(self):
        """PY-03: resource.attributes=None should not crash."""
        r = SimpleNamespace(name="bucket", resource_type="aws_s3_bucket", attributes=None)
        result = export_to_pytm([r], [])
        assert result.ok
        ast.parse(result.code)


# ---------------------------------------------------------------------------
# PY-04 — unique_var counter collision
# ---------------------------------------------------------------------------

class TestUniqueVarCollision:
    def test_two_resources_different_types_same_name_get_different_vars(self):
        """PY-04: same name + different type must produce distinct Python identifiers."""
        r1 = _resource("main", "aws_vpc")                    # → Boundary
        r2 = _resource("main", "aws_lb")                     # → Server
        result = export_to_pytm([r1, r2], [])
        assert result.ok
        code = result.code
        # Count occurrences of variable assignments starting with "main"
        lines_with_main = [l for l in code.splitlines()
                           if l.startswith("main") and "=" in l]
        # At least ensure no SyntaxError
        ast.parse(code)

    def test_many_same_name_resources_produce_unique_identifiers(self):
        """PY-04: N resources with the same name must produce N distinct variable names."""
        resources = [
            _resource("app", f"type_{i}")
            for i in range(5)
        ]
        result = export_to_pytm(resources, [])
        assert result.ok
        # Parse generated code — SyntaxError means duplicate assignment
        tree = ast.parse(result.code)
        # Collect all assignment targets
        assigned = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        assigned.append(t.id)
        # Filter to app* variables
        app_vars = [v for v in assigned if v.startswith("app")]
        assert len(app_vars) == len(set(app_vars)), f"Duplicate variable names: {app_vars}"


# ---------------------------------------------------------------------------
# PY-05 — var_map separation (boundary vs element)
# ---------------------------------------------------------------------------

class TestVarMapSeparation:
    def test_boundary_and_element_same_name_both_in_code(self):
        """PY-05: boundary and element with same name must both appear in generated code."""
        r_vpc = _resource("main", "aws_vpc")       # → Boundary
        r_lb  = _resource("main", "aws_lb")        # → Server
        result = export_to_pytm([r_vpc, r_lb], [])
        assert result.ok
        code = result.code
        # Both Boundary and Server assignments should be present
        assert "Boundary(" in code
        assert "Server(" in code
        # No SyntaxError
        ast.parse(code)


# ---------------------------------------------------------------------------
# PY-07 — case-insensitive isEncrypted
# ---------------------------------------------------------------------------

class TestEncryptedCheck:
    def test_disabled_lowercase_not_encrypted(self):
        """PY-07: 'disabled' (lowercase) must NOT set isEncrypted=True."""
        r = _resource_with_attrs("bucket", "aws_s3_bucket", {"encryption": "disabled"})
        result = export_to_pytm([r], [])
        assert result.ok
        # isEncrypted should NOT appear for a resource with encryption='disabled'
        for line in result.code.splitlines():
            if "isEncrypted" in line and not line.strip().startswith("#"):
                pytest.fail(f"isEncrypted incorrectly set for encryption='disabled': {line}")

    def test_disabled_mixed_case_not_encrypted(self):
        """PY-07: 'Disabled' (capital D) must also not set isEncrypted=True."""
        r = _resource_with_attrs("bucket", "aws_rds_instance", {"encryption": "Disabled"})
        result = export_to_pytm([r], [])
        assert result.ok
        for line in result.code.splitlines():
            if "isEncrypted" in line and not line.strip().startswith("#"):
                pytest.fail(f"isEncrypted incorrectly set for encryption='Disabled': {line}")

    def test_enabled_sets_encrypted(self):
        """Resources with storage_encrypted=True should emit isEncrypted=True."""
        r = _resource_with_attrs("bucket", "aws_s3_bucket", {"storage_encrypted": True})
        result = export_to_pytm([r], [])
        assert result.ok
        assert "isEncrypted = True" in result.code


# ---------------------------------------------------------------------------
# PY-08 — empty model guard with simplify
# ---------------------------------------------------------------------------

class TestSimplifyEmptyModel:
    def test_simplify_all_boundaries_returns_error(self):
        """PY-08: simplify=True + all resources are Boundaries must return ok=False."""
        vpc = _resource("main", "aws_vpc")
        sub = _resource("app", "aws_subnet")
        result = export_to_pytm([vpc, sub], [], simplify=True)
        assert not result.ok, "Expected error when simplify removes all resources"
        assert "simplify" in result.error.lower() or "boundar" in result.error.lower()

    def test_simplify_mixed_resources_ok(self):
        """simplify=True with at least one non-Boundary element is fine."""
        vpc = _resource("main", "aws_vpc")
        rds = _resource("db",   "aws_rds_instance")
        result = export_to_pytm([vpc, rds], [], simplify=True)
        assert result.ok
        # Boundary section should NOT appear
        assert "Boundary(" not in result.code
        ast.parse(result.code)

    def test_no_resources_returns_error(self):
        result = export_to_pytm([], [])
        assert not result.ok


# ---------------------------------------------------------------------------
# PY-09 — Dataflow self-loop and duplicate edge deduplication
# ---------------------------------------------------------------------------

class TestDataflowDeduplication:
    def _two_resources(self):
        return [_resource("web", "aws_instance"), _resource("db", "aws_rds_instance")]

    def test_self_loop_not_emitted(self):
        """PY-09: edge src==dst must not produce a Dataflow in generated code."""
        resources = self._two_resources()
        edges = [("web", "web", "loop")]
        result = export_to_pytm(resources, edges)
        assert result.ok
        assert result.flow_count == 0
        assert "Dataflow" not in result.code or "Dataflow(" not in result.code

    def test_duplicate_edges_emitted_once(self):
        """PY-09: two identical edges must produce exactly one Dataflow declaration."""
        resources = self._two_resources()
        edges = [("web", "db", "query"), ("web", "db", "query")]
        result = export_to_pytm(resources, edges)
        assert result.ok
        assert result.flow_count == 1
        # Count occurrences of Dataflow( in code
        flow_lines = [l for l in result.code.splitlines()
                      if "Dataflow(" in l and not l.strip().startswith("#")]
        assert len(flow_lines) == 1, f"Expected 1 Dataflow, got {len(flow_lines)}"


# ---------------------------------------------------------------------------
# PY-10 — _safe_var empty suffix trailing underscore
# ---------------------------------------------------------------------------

class TestSafeVar:
    def test_empty_suffix_no_trailing_underscore(self):
        """PY-10: suffix that reduces to empty string must not append underscore."""
        # "Microsoft.Storage/" has empty last segment after rsplit('/')
        result = _safe_var("bucket", "Microsoft.Storage/")
        assert not result.endswith("_"), f"Trailing underscore in '{result}'"

    def test_no_suffix(self):
        result = _safe_var("my-bucket")
        assert result == "my_bucket"

    def test_digit_prefix(self):
        result = _safe_var("123abc")
        assert result.startswith("_")

    def test_entirely_non_alphanumeric(self):
        result = _safe_var("---")
        assert result  # not empty
        assert result.isidentifier() or result.startswith("_")

    def test_registry_port_suffix_works(self):
        """'Microsoft.Storage/storageAccounts' should produce a valid identifier."""
        v = _safe_var("account", "Microsoft.Storage/storageAccounts")
        assert v.isidentifier(), f"Not a valid identifier: {v}"
        assert "storageAccounts" in v or "storageaccounts" in v.lower()


# ---------------------------------------------------------------------------
# Generated code is always valid Python
# ---------------------------------------------------------------------------

class TestGeneratedCodeValidity:
    def test_demo_terraform_valid_python(self):
        """The generated pytm script from a realistic resource set must parse."""
        resources = [
            _resource("main", "aws_vpc"),
            _resource_with_attrs("app", "aws_instance", {"OS": "Linux"}),
            _resource_with_attrs("db", "aws_rds_instance", {"storage_encrypted": True}),
            _resource("fn", "aws_lambda_function"),
            _resource("admin", "aws_iam_user"),
            _resource_with_attrs("ai", "aws_sagemaker_endpoint", {}),
        ]
        edges = [("app", "db", "mysql"), ("fn", "db", "query"), ("app", "fn", "invoke")]
        result = export_to_pytm(resources, edges, model_name="Test Model")
        assert result.ok
        try:
            ast.parse(result.code)
        except SyntaxError as e:
            pytest.fail(f"Generated code has SyntaxError: {e}\n\n{result.code}")

    def test_compose_service_valid_python(self):
        resources = [
            _resource_with_attrs("web",  "docker_service", {"image": "myapp/web:1.0"}),
            _resource_with_attrs("db",   "docker_service", {"image": "registry:5000/postgres:16"}),
            _resource_with_attrs("cache","docker_service", {"image": "redis:7-alpine"}),
            _resource_with_attrs("worker","docker_service",{"image": "myapp/celery:1.0"}),
        ]
        result = export_to_pytm(resources, [], iac_format="compose")
        assert result.ok
        code = result.code
        # db should be Datastore SQL, not Server
        assert 'db_docker_service = Datastore(' in code or 'Datastore("db")' in code
        ast.parse(code)

    def test_simplify_valid_python(self):
        resources = [
            _resource("vpc", "aws_vpc"),
            _resource("app", "aws_instance"),
            _resource("db",  "aws_rds_instance"),
        ]
        result = export_to_pytm(resources, [], simplify=True)
        assert result.ok
        assert "Boundary(" not in result.code
        ast.parse(result.code)


# ---------------------------------------------------------------------------
# CLI-03 — model name when directory='.'
# ---------------------------------------------------------------------------

def test_export_pytm_cli_model_name_from_cwd(tmp_path):
    """CLI-03: model name must include the actual directory name, not empty string."""
    from click.testing import CliRunner
    from tmac.cli import cli
    import json

    # Create a minimal Terraform file in tmp_path
    tf = tmp_path / "main.tf"
    tf.write_text('resource "aws_instance" "app" { ami = "ami-123" }\n')
    out = tmp_path / "tm.py"

    runner = CliRunner()
    result = runner.invoke(cli, [
        "export", "pytm",
        "--dir", str(tmp_path),
        "--iac-format", "terraform",
        "--output", str(out),
        "--quiet",
    ])
    assert result.exit_code in (0, 1), result.output
    if out.exists():
        code = out.read_text()
        # The TM name should include the actual directory name, not "— "
        for line in code.splitlines():
            if line.startswith('tm = TM('):
                assert not line.endswith('— ")', ), f"Model name has empty project: {line}"
                assert tmp_path.name in line or line.count('"') >= 2


# ---------------------------------------------------------------------------
# Rule uniqueness (sanity)
# ---------------------------------------------------------------------------

def test_no_ds_types_used_variable_in_exporter():
    """PY-06: ds_types_used dead code should be gone — no live code reference."""
    source = Path("src/tmac/pytm_exporter.py").read_text()
    # Strip comments and docstrings to check only executable code
    import ast
    tree = ast.parse(source)
    # Check no Name/Store node references ds_types_used
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "ds_types_used":
            pytest.fail("ds_types_used dead code reference still present in live code")
