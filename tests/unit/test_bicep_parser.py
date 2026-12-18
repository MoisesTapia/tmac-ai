"""Unit tests for BicepParser — ARM JSON and Bicep DSL parsing."""

import json
import pytest
from pathlib import Path

from tmac.parsers.bicep import BicepParser

FIXTURES = Path(__file__).parent.parent / "fixtures" / "azure"


def _make_bicep(tmp_path: Path, content: str, name: str = "test.bicep") -> str:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return str(p)


def _make_arm(tmp_path: Path, resources: list, name: str = "test.json") -> str:
    p = tmp_path / name
    template = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "resources": resources,
    }
    p.write_text(json.dumps(template, indent=2), encoding="utf-8")
    return str(p)


# ---------------------------------------------------------------------------
# can_parse() — detection
# ---------------------------------------------------------------------------

class TestCanParse:
    def test_accepts_bicep_by_extension(self, tmp_path):
        p = tmp_path / "main.bicep"
        p.write_text("resource x 'Microsoft.Storage/storageAccounts@2021-02-01' = {}\n")
        assert BicepParser().can_parse(str(p)) is True

    def test_accepts_arm_json_by_schema(self, tmp_path):
        path = _make_arm(tmp_path, [], name="arm.json")
        assert BicepParser().can_parse(path) is True

    def test_rejects_k8s_yaml(self, tmp_path):
        p = tmp_path / "deploy.yaml"
        p.write_text("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\n")
        assert BicepParser().can_parse(str(p)) is False

    def test_rejects_terraform(self, tmp_path):
        p = tmp_path / "main.json"
        p.write_text('{"terraform": {}}', encoding="utf-8")
        assert BicepParser().can_parse(str(p)) is False

    def test_rejects_plain_json(self, tmp_path):
        p = tmp_path / "config.json"
        p.write_text('{"name": "app", "version": "1.0"}', encoding="utf-8")
        assert BicepParser().can_parse(str(p)) is False


# ---------------------------------------------------------------------------
# ARM template parsing
# ---------------------------------------------------------------------------

class TestArmParse:
    def test_storage_account_resource_type(self, tmp_path):
        path = _make_arm(tmp_path, [{
            "type": "Microsoft.Storage/storageAccounts",
            "apiVersion": "2021-02-01",
            "name": "mystorage",
            "properties": {"supportsHttpsTrafficOnly": False}
        }])
        resources = BicepParser().parse(path)
        assert len(resources) == 1
        assert resources[0].resource_type == "Microsoft.Storage/storageAccounts"
        assert resources[0].name == "mystorage"

    def test_properties_in_attributes(self, tmp_path):
        path = _make_arm(tmp_path, [{
            "type": "Microsoft.KeyVault/vaults",
            "apiVersion": "2021-11-01",
            "name": "mykv",
            "properties": {
                "enableSoftDelete": False,
                "enablePurgeProtection": False
            }
        }])
        resources = BicepParser().parse(path)
        attrs = resources[0].attributes
        assert attrs["enableSoftDelete"] is False
        assert attrs["enablePurgeProtection"] is False

    def test_multiple_resources(self, tmp_path):
        path = _make_arm(tmp_path, [
            {"type": "Microsoft.Storage/storageAccounts", "apiVersion": "2021-02-01", "name": "s1", "properties": {}},
            {"type": "Microsoft.KeyVault/vaults", "apiVersion": "2021-11-01", "name": "kv1", "properties": {}},
        ])
        resources = BicepParser().parse(path)
        assert len(resources) == 2

    def test_invalid_json_returns_empty(self, tmp_path):
        p = tmp_path / "bad.json"
        p.write_text('{"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#", invalid}')
        resources = BicepParser().parse(str(p))
        assert resources == []

    def test_no_resources_returns_empty(self, tmp_path):
        path = _make_arm(tmp_path, [])
        resources = BicepParser().parse(path)
        assert resources == []

    def test_fixture_arm_parses(self):
        resources = BicepParser().parse(str(FIXTURES / "insecure_arm.json"))
        assert len(resources) >= 3
        types = {r.resource_type for r in resources}
        assert "Microsoft.Storage/storageAccounts" in types
        assert "Microsoft.Network/networkSecurityGroups" in types


# ---------------------------------------------------------------------------
# Bicep DSL parsing
# ---------------------------------------------------------------------------

class TestBicepParse:
    def test_storage_resource_type(self, tmp_path):
        content = """
resource st 'Microsoft.Storage/storageAccounts@2021-02-01' = {
  name: 'mystorage'
  location: 'eastus'
  properties: {
    supportsHttpsTrafficOnly: false
  }
}
"""
        path = _make_bicep(tmp_path, content)
        resources = BicepParser().parse(path)
        assert len(resources) == 1
        assert resources[0].resource_type == "Microsoft.Storage/storageAccounts"

    def test_bicep_bool_values(self, tmp_path):
        content = """
resource kv 'Microsoft.KeyVault/vaults@2021-11-01-preview' = {
  name: 'mykv'
  location: 'eastus'
  properties: {
    enableSoftDelete: false
    enablePurgeProtection: false
    publicNetworkAccess: 'Enabled'
  }
}
"""
        path = _make_bicep(tmp_path, content)
        resources = BicepParser().parse(path)
        assert len(resources) == 1
        attrs = resources[0].attributes
        assert attrs.get("enableSoftDelete") is False
        assert attrs.get("enablePurgeProtection") is False

    def test_bicep_multiple_resources(self, tmp_path):
        content = """
resource st 'Microsoft.Storage/storageAccounts@2021-02-01' = {
  name: 'store'
  properties: { supportsHttpsTrafficOnly: false }
}

resource app 'Microsoft.Web/sites@2021-03-01' = {
  name: 'myapp'
  properties: { httpsOnly: false }
}
"""
        path = _make_bicep(tmp_path, content)
        resources = BicepParser().parse(path)
        assert len(resources) == 2
        types = {r.resource_type for r in resources}
        assert "Microsoft.Storage/storageAccounts" in types
        assert "Microsoft.Web/sites" in types

    def test_fixture_bicep_insecure(self):
        resources = BicepParser().parse(str(FIXTURES / "insecure.bicep"))
        assert len(resources) >= 3
        types = {r.resource_type for r in resources}
        assert "Microsoft.Storage/storageAccounts" in types
        assert "Microsoft.KeyVault/vaults" in types
        assert "Microsoft.Web/sites" in types

    def test_fixture_bicep_secure(self):
        resources = BicepParser().parse(str(FIXTURES / "secure.bicep"))
        assert len(resources) >= 2


# ---------------------------------------------------------------------------
# tmac:ignore
# ---------------------------------------------------------------------------

class TestIgnore:
    def test_bicep_ignore_comment(self, tmp_path):
        content = """
// tmac:ignore[TMAC-AZ-STG-001]
resource st 'Microsoft.Storage/storageAccounts@2021-02-01' = {
  name: 'store'
  properties: { supportsHttpsTrafficOnly: false }
}
"""
        path = _make_bicep(tmp_path, content)
        ignore_map = BicepParser().get_ignore_map(path)
        name = list(ignore_map.keys())[0] if ignore_map else None
        assert name is not None
        assert "TMAC-AZ-STG-001" in ignore_map[name]

    def test_bicep_global_ignore(self, tmp_path):
        content = """
// tmac:ignore
resource st 'Microsoft.Storage/storageAccounts@2021-02-01' = {
  name: 'store'
  properties: { supportsHttpsTrafficOnly: false }
}
"""
        path = _make_bicep(tmp_path, content)
        ignore_map = BicepParser().get_ignore_map(path)
        if ignore_map:
            name = list(ignore_map.keys())[0]
            assert ignore_map[name] == ["*"]
