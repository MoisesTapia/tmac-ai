"""Bicep/Azure audit tests covering all bugs found and fixed.

BICEP-BUG-1  _extract_brace_block() ignored string literals — { or } inside a
             Bicep string ('Server=tcp:{host}') corrupted the brace depth counter.
             Fixed by delegating to _find_matching_brace().
BICEP-BUG-2  ARM line map keyed by resource name but looked up with rtype —
             all ARM resources got line_number = 0. Fixed: use name as key.
BICEP-BUG-3  Multi-rule // tmac:ignore[A,B] stored 'A,B' as one ID; both
             extract functions now split on comma.
BICEP-BUG-4  Empty Bicep array [] returned as ARM expression string "[]".
             Fixed: empty brackets → empty Python list [].
BICEP-BUG-5  Bicep uses '' (doubled single-quote) for string escaping, not \\.
             String parsing and brace/bracket matchers updated.
BICEP-BUG-7  'existing' Bicep resources were scanned as deployed resources,
             causing false positives. Now skipped.
AZ-RULE-1   NSG-001..006: rules fired on Deny rules and Outbound rules (false
             positives). Added and_check for access: Allow.
AZ-RULE-2   APP-003: siteConfig.authEnabled is not an ARM schema property — dead.
             Rule removed.
AZ-RULE-3   STG-006: blobServiceProperties is a child resource — dead. Removed.
AZ-RULE-4   SQL-006: transparentDataEncryption is a child resource — dead. Removed.
AZ-RULE-5   VNET-002: flowLogs not a VNet property; not_exists always true.
             Fixed to check enableVmProtection instead.
AZ-RULE-6   AUTO-001: used boolean true instead of string "Enabled". Fixed.
AZ-RULE-7   SRCH-002: authOptions.localSasEnabled not in ARM schema. Removed.
"""

from __future__ import annotations

import json
import textwrap
import tempfile
import os
from pathlib import Path

import pytest

from tmac.parsers.bicep import (
    BicepParser,
    _extract_brace_block,
    _find_matching_brace,
    _find_matching_bracket,
    _parse_bicep_value,
    _extract_bicep_ignores,
    _extract_arm_ignores,
)
from tmac.parsers.base import ParseError
from tmac.engine.matcher import Matcher
from tmac.engine.rule_loader import RuleLoader
from tmac.models.resource import ResourceModel

FIXTURES = Path(__file__).parent.parent / "fixtures" / "azure"

_loader = RuleLoader()
_all_az_rules = [r for r in _loader.load_rules() if r.id.startswith("TMAC-AZ-")]
_matcher = Matcher()


def _make_bicep(content: str) -> str:
    with tempfile.NamedTemporaryFile(
        suffix=".bicep", mode="w", encoding="utf-8", delete=False
    ) as f:
        f.write(textwrap.dedent(content))
        return f.name


def _make_arm(resources: list) -> str:
    template = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "resources": resources,
    }
    with tempfile.NamedTemporaryFile(
        suffix=".json", mode="w", encoding="utf-8", delete=False
    ) as f:
        json.dump(template, f, indent=2)
        return f.name


def _resource(rtype: str, **attrs) -> ResourceModel:
    return ResourceModel(resource_type=rtype, name="test", attributes=attrs, source_file="t.bicep")


def _scan_bicep(content: str) -> list:
    path = _make_bicep(content)
    try:
        resources = BicepParser().parse(path)
    finally:
        os.unlink(path)
    return _matcher.match(resources, _all_az_rules)


# ---------------------------------------------------------------------------
# BICEP-BUG-1 — _extract_brace_block uses _find_matching_brace
# ---------------------------------------------------------------------------

class TestBicepBug1BraceBlock:
    def test_brace_in_string_does_not_corrupt_depth(self):
        """A { inside a string value must not prematurely end the block."""
        bicep = """\
            resource st 'Microsoft.Storage/storageAccounts@2021-02-01' = {
              name: 'Server=tcp:{host}'
              properties: {
                supportsHttpsTrafficOnly: false
              }
            }
        """
        path = _make_bicep(bicep)
        try:
            resources = BicepParser().parse(path)
        finally:
            os.unlink(path)
        # Both attributes must be present
        assert len(resources) == 1
        assert resources[0].attributes.get("supportsHttpsTrafficOnly") is False

    def test_nested_resource_with_brace_in_string(self):
        """Multiple resources after one with braces in strings must all parse."""
        bicep = """\
            resource st 'Microsoft.Storage/storageAccounts@2021-02-01' = {
              name: 'conn: Server={host};'
              properties: { supportsHttpsTrafficOnly: false }
            }

            resource kv 'Microsoft.KeyVault/vaults@2021-11-01' = {
              name: 'my-kv'
              properties: {
                enableSoftDelete: false
              }
            }
        """
        path = _make_bicep(bicep)
        try:
            resources = BicepParser().parse(path)
        finally:
            os.unlink(path)
        assert len(resources) == 2
        types = {r.resource_type for r in resources}
        assert "Microsoft.Storage/storageAccounts" in types
        assert "Microsoft.KeyVault/vaults" in types

    def test_extract_brace_block_delegates_to_find_matching_brace(self):
        """_extract_brace_block must correctly extract even when string contains braces."""
        text = "{ name: 'it{s a {test}' ok: true }"
        result = _extract_brace_block(text, 0)
        assert "ok: true" in result
        assert "it{s a {test}" in result


# ---------------------------------------------------------------------------
# BICEP-BUG-2 — ARM line map lookup by name, not rtype
# ---------------------------------------------------------------------------

class TestBicepBug2ArmLineNumbers:
    def test_arm_resource_has_nonzero_line_number(self):
        """BUG-2: ARM resources must report their actual line number, not 0."""
        path = _make_arm([{
            "type": "Microsoft.Storage/storageAccounts",
            "apiVersion": "2021-02-01",
            "name": "mystorage",
            "properties": {"supportsHttpsTrafficOnly": False},
        }])
        try:
            resources = BicepParser().parse(path)
        finally:
            os.unlink(path)
        assert len(resources) == 1
        assert resources[0].line_number > 0, (
            "ARM resource line_number must be > 0 (was always 0 before BUG-2 fix)"
        )

    def test_two_arm_resources_have_different_line_numbers(self):
        """Each ARM resource should have its own line number."""
        path = _make_arm([
            {"type": "Microsoft.Storage/storageAccounts", "apiVersion": "2021", "name": "s1", "properties": {}},
            {"type": "Microsoft.KeyVault/vaults", "apiVersion": "2021", "name": "kv1", "properties": {}},
        ])
        try:
            resources = BicepParser().parse(path)
        finally:
            os.unlink(path)
        assert len(resources) == 2
        line_numbers = [r.line_number for r in resources]
        assert all(ln > 0 for ln in line_numbers)
        assert line_numbers[0] != line_numbers[1], "Different resources must have different line numbers"


# ---------------------------------------------------------------------------
# BICEP-BUG-3 — multi-rule comma split
# ---------------------------------------------------------------------------

class TestBicepBug3MultiRuleIgnore:
    def test_bicep_comma_split_stored(self):
        """BUG-3: // tmac:ignore[A,B] must store both A and B as separate entries."""
        bicep = """\
            // tmac:ignore[TMAC-AZ-STG-001,TMAC-AZ-STG-002]
            resource st 'Microsoft.Storage/storageAccounts@2021-02-01' = {
              name: 'mystorage'
              properties: { supportsHttpsTrafficOnly: false }
            }
        """
        path = _make_bicep(bicep)
        try:
            ignore_map = BicepParser().get_ignore_map(path)
        finally:
            os.unlink(path)
        ignores = next(iter(ignore_map.values())) if ignore_map else []
        assert "TMAC-AZ-STG-001" in ignores, "First rule must be in ignore list"
        assert "TMAC-AZ-STG-002" in ignores, "Second rule must be in ignore list"
        assert "TMAC-AZ-STG-001,TMAC-AZ-STG-002" not in ignores

    def test_bicep_comma_suppression_active(self):
        """Both comma-separated rules must be suppressed in the scan result."""
        bicep = """\
            // tmac:ignore[TMAC-AZ-STG-001,TMAC-AZ-STG-002]
            resource st 'Microsoft.Storage/storageAccounts@2021-02-01' = {
              name: 'mystorage'
              properties: {
                supportsHttpsTrafficOnly: false
                minimumTlsVersion: 'TLS1_0'
              }
            }
        """
        path = _make_bicep(bicep)
        try:
            resources = BicepParser().parse(path)
            ignore_map: dict = {}
            for r in resources:
                ignores = r.attributes.get("_tmac_ignore", [])
                if ignores:
                    ignore_map[(r.resource_type, r.name)] = ignores
            findings = _matcher.match(resources, _all_az_rules, ignore_map=ignore_map)
        finally:
            os.unlink(path)
        ids = {f.rule_id for f in findings}
        assert "TMAC-AZ-STG-001" not in ids
        assert "TMAC-AZ-STG-002" not in ids

    def test_arm_comma_split(self):
        """ARM // tmac:ignore[A,B] must also split correctly."""
        content = "// tmac:ignore[TMAC-AZ-STG-001,TMAC-AZ-STG-002]"
        from unittest.mock import patch
        # _extract_arm_ignores scans a snippet; test directly
        full_content = f'{content}\n"Microsoft.Storage/storageAccounts"\n'
        result = _extract_arm_ignores(full_content, "mystorage", "Microsoft.Storage/storageAccounts")
        assert "TMAC-AZ-STG-001" in result
        assert "TMAC-AZ-STG-002" in result


# ---------------------------------------------------------------------------
# BICEP-BUG-4 — empty array [] returns list not string
# ---------------------------------------------------------------------------

class TestBicepBug4EmptyArray:
    def test_empty_bicep_array_returns_list(self):
        """BUG-4: empty [] must return [] (Python list), not '[]' (string)."""
        value, _ = _parse_bicep_value("[]", 0)
        assert isinstance(value, list), f"Expected list, got {type(value).__name__}: {value!r}"
        assert value == []

    def test_empty_array_in_resource(self):
        """An empty ipRules array must be stored as [] not '[]'."""
        bicep = """\
            resource st 'Microsoft.Storage/storageAccounts@2021-02-01' = {
              name: 'st'
              properties: {
                networkAcls: {
                  ipRules: []
                }
              }
            }
        """
        path = _make_bicep(bicep)
        try:
            resources = BicepParser().parse(path)
        finally:
            os.unlink(path)
        assert len(resources) == 1
        # ipRules is nested inside networkAcls (not hoisted to top level)
        network_acls = resources[0].attributes.get("networkAcls", {})
        ip_rules = network_acls.get("ipRules") if isinstance(network_acls, dict) else None
        assert ip_rules == [], f"Expected [], got {ip_rules!r}"


# ---------------------------------------------------------------------------
# BICEP-BUG-5 — Bicep uses '' for string escaping, not backslash
# ---------------------------------------------------------------------------

class TestBicepBug5StringEscape:
    def test_doubled_quote_in_string(self):
        """BUG-5: 'it''s a value' must parse to "it's a value"."""
        value, _ = _parse_bicep_value("'it''s a value'", 0)
        assert value == "it's a value", f"Expected \"it's a value\", got {value!r}"

    def test_multiple_doubled_quotes(self):
        value, _ = _parse_bicep_value("'can''t stop won''t stop'", 0)
        assert value == "can't stop won't stop"

    def test_brace_matching_with_doubled_quote_in_string(self):
        """_find_matching_brace must correctly skip strings with '' escapes."""
        text = "{ name: 'it''s alive' inner: { x: 1 } }"
        end = _find_matching_brace(text, 0)
        assert text[end] == "}"
        assert end == len(text) - 1

    def test_bracket_matching_with_doubled_quote_in_string(self):
        text = "[ 'it''s a list' ]"
        end = _find_matching_bracket(text, 0)
        assert text[end] == "]"


# ---------------------------------------------------------------------------
# BICEP-BUG-7 — existing resources skipped
# ---------------------------------------------------------------------------

class TestBicepBug7ExistingResources:
    def test_existing_resource_not_returned(self):
        """BUG-7: 'existing' resource references must not appear in scan results."""
        bicep = """\
            resource existingKv 'Microsoft.KeyVault/vaults@2021-11-01' existing = {
              name: 'some-external-kv'
            }

            resource newStorage 'Microsoft.Storage/storageAccounts@2021-02-01' = {
              name: 'mystorage'
              properties: {
                supportsHttpsTrafficOnly: false
              }
            }
        """
        path = _make_bicep(bicep)
        try:
            resources = BicepParser().parse(path)
        finally:
            os.unlink(path)
        types = {r.resource_type for r in resources}
        assert "Microsoft.Storage/storageAccounts" in types
        assert "Microsoft.KeyVault/vaults" not in types, (
            "existing resource should be excluded from scan results"
        )

    def test_existing_resource_produces_no_findings(self):
        """An existing KV resource with soft delete disabled must not produce findings
        (since the template author cannot change that resource)."""
        bicep = """\
            resource existingKv 'Microsoft.KeyVault/vaults@2021-11-01' existing = {
              name: 'external-kv'
              properties: {
                enableSoftDelete: false
                enablePurgeProtection: false
              }
            }
        """
        path = _make_bicep(bicep)
        try:
            resources = BicepParser().parse(path)
            findings = _matcher.match(resources, _all_az_rules)
        finally:
            os.unlink(path)
        ids = {f.rule_id for f in findings}
        assert "TMAC-AZ-KV-001" not in ids
        assert "TMAC-AZ-KV-002" not in ids


# ---------------------------------------------------------------------------
# AZ-RULE-1 — NSG rules require access: Allow (no false positives from Deny)
# ---------------------------------------------------------------------------

class TestAzureRule1NSGDenyNotFiring:
    def _make_nsg_resource(self, port: str, access: str = "Allow") -> ResourceModel:
        return _resource(
            "Microsoft.Network/networkSecurityGroups",
            securityRules=[{"properties": {
                "destinationPortRange": port,
                "sourceAddressPrefix": "*",
                "access": access,
                "direction": "Inbound",
            }}],
        )

    def test_nsg003_fires_on_allow_ssh(self):
        """NSG-003 must fire when SSH is in an Allow rule."""
        r = self._make_nsg_resource("22", "Allow")
        rule = next(x for x in _all_az_rules if x.id == "TMAC-AZ-NSG-003")
        findings = _matcher.match([r], [rule])
        assert len(findings) == 1

    def test_nsg003_does_not_fire_on_deny_ssh(self):
        """AZ-RULE-1: NSG-003 must NOT fire when SSH is in a Deny rule."""
        r = self._make_nsg_resource("22", "Deny")
        rule = next(x for x in _all_az_rules if x.id == "TMAC-AZ-NSG-003")
        findings = _matcher.match([r], [rule])
        assert len(findings) == 0, (
            "NSG-003 must not fire for a Deny rule — Deny rules are security controls"
        )

    def test_nsg004_does_not_fire_on_deny_rdp(self):
        """AZ-RULE-1: NSG-004 must NOT fire for a Deny RDP rule."""
        r = self._make_nsg_resource("3389", "Deny")
        rule = next(x for x in _all_az_rules if x.id == "TMAC-AZ-NSG-004")
        findings = _matcher.match([r], [rule])
        assert len(findings) == 0

    def test_nsg001_does_not_fire_on_deny_all(self):
        """AZ-RULE-1: NSG-001 (wildcard source) must not fire on a Deny rule."""
        r = _resource(
            "Microsoft.Network/networkSecurityGroups",
            securityRules=[{"properties": {
                "sourceAddressPrefix": "*",
                "access": "Deny",
                "direction": "Inbound",
            }}],
        )
        rule = next(x for x in _all_az_rules if x.id == "TMAC-AZ-NSG-001")
        findings = _matcher.match([r], [rule])
        assert len(findings) == 0, "NSG-001 must not fire for a Deny rule"


# ---------------------------------------------------------------------------
# AZ-RULE-2/3/4 — Dead rules removed
# ---------------------------------------------------------------------------

def test_app003_rule_removed():
    """AZ-RULE-2: APP-003 (siteConfig.authEnabled — wrong attribute) must be removed."""
    ids = {r.id for r in _all_az_rules}
    assert "TMAC-AZ-APP-003" not in ids


def test_stg006_rule_removed():
    """AZ-RULE-3: STG-006 (blobServiceProperties — child resource) must be removed."""
    ids = {r.id for r in _all_az_rules}
    assert "TMAC-AZ-STG-006" not in ids


def test_sql006_rule_removed():
    """AZ-RULE-4: SQL-006 (transparentDataEncryption — child resource) must be removed."""
    ids = {r.id for r in _all_az_rules}
    assert "TMAC-AZ-SQL-006" not in ids


def test_srch002_rule_removed():
    """AZ-RULE-7: SRCH-002 (authOptions.localSasEnabled — non-existent) must be removed."""
    ids = {r.id for r in _all_az_rules}
    assert "TMAC-AZ-SRCH-002" not in ids


# ---------------------------------------------------------------------------
# AZ-RULE-5 — VNET-002 no longer fires unconditionally
# ---------------------------------------------------------------------------

def test_vnet002_does_not_fire_on_every_vnet():
    """AZ-RULE-5: VNET-002 must not fire unconditionally on a minimal VNet resource."""
    r = _resource(
        "Microsoft.Network/virtualNetworks",
        addressSpace={"addressPrefixes": ["10.0.0.0/8"]},
        enableVmProtection=True,
    )
    rule = next((x for x in _all_az_rules if x.id == "TMAC-AZ-VNET-002"), None)
    if rule is None:
        pytest.skip("VNET-002 rule not found")
    findings = _matcher.match([r], [rule])
    assert len(findings) == 0, (
        "VNET-002 must not fire when enableVmProtection is true"
    )


# ---------------------------------------------------------------------------
# AZ-RULE-6 — AUTO-001 uses string "Enabled" not boolean true
# ---------------------------------------------------------------------------

def test_auto001_fires_on_string_enabled():
    """AZ-RULE-6: AUTO-001 must fire when publicNetworkAccess is 'Enabled' (string)."""
    r = _resource("Microsoft.Automation/automationAccounts", publicNetworkAccess="Enabled")
    rule = next((x for x in _all_az_rules if x.id == "TMAC-AZ-AUTO-001"), None)
    if rule is None:
        pytest.skip("AUTO-001 rule not found")
    findings = _matcher.match([r], [rule])
    assert len(findings) == 1, "AUTO-001 must fire for publicNetworkAccess='Enabled'"


def test_auto001_does_not_fire_on_boolean_true():
    """AZ-RULE-6: AUTO-001 must NOT fire when publicNetworkAccess is boolean True."""
    r = _resource("Microsoft.Automation/automationAccounts", publicNetworkAccess=True)
    rule = next((x for x in _all_az_rules if x.id == "TMAC-AZ-AUTO-001"), None)
    if rule is None:
        pytest.skip("AUTO-001 rule not found")
    findings = _matcher.match([r], [rule])
    assert len(findings) == 0, (
        "AUTO-001 must not fire for boolean True — ARM schema uses string 'Enabled'"
    )


# ---------------------------------------------------------------------------
# Rule uniqueness
# ---------------------------------------------------------------------------

def test_azure_rule_ids_are_unique():
    all_ids = [r.id for r in _all_az_rules]
    duplicates = {rid for rid in all_ids if all_ids.count(rid) > 1}
    assert not duplicates, f"Duplicate Azure rule IDs: {sorted(duplicates)}"
