"""Integration tests: BicepParser + RuleLoader + Matcher against Azure fixtures."""

import json
import pytest
from pathlib import Path

from tmac.engine.matcher import Matcher
from tmac.engine.rule_loader import RuleLoader
from tmac.models.resource import ResourceModel
from tmac.parsers.bicep import BicepParser

FIXTURES = Path(__file__).parent.parent / "fixtures" / "azure"

_rules = [r for r in RuleLoader().load_rules() if r.id.startswith("TMAC-AZ-")]
_matcher = Matcher()


def _scan(fixture: str) -> list:
    resources = BicepParser().parse(str(FIXTURES / fixture))
    return _matcher.match(resources, _rules)


def _ids(findings) -> set:
    return {f.rule_id for f in findings}


def test_azure_rules_loaded():
    assert len(_rules) >= 80, f"Expected ≥80 Azure rules, got {len(_rules)}"
    assert all(r.id.startswith("TMAC-AZ-") for r in _rules)


# ---------------------------------------------------------------------------
# insecure.bicep
# ---------------------------------------------------------------------------

class TestInsecureBicep:
    def setup_method(self):
        self.findings = _scan("insecure.bicep")
        self.ids = _ids(self.findings)

    def test_https_only_fires(self):
        assert "TMAC-AZ-STG-001" in self.ids, "STG-001 (no HTTPS) should fire"

    def test_tls_version_fires(self):
        assert "TMAC-AZ-STG-002" in self.ids, "STG-002 (old TLS) should fire"

    def test_public_blob_fires(self):
        assert "TMAC-AZ-STG-003" in self.ids, "STG-003 (public blob) should fire"

    def test_network_allow_fires(self):
        assert "TMAC-AZ-STG-004" in self.ids, "STG-004 (network allow) should fire"

    def test_kv_soft_delete_fires(self):
        assert "TMAC-AZ-KV-001" in self.ids, "KV-001 (soft delete) should fire"

    def test_kv_purge_protection_fires(self):
        assert "TMAC-AZ-KV-002" in self.ids, "KV-002 (purge protection) should fire"

    def test_app_https_only_fires(self):
        assert "TMAC-AZ-APP-002" in self.ids, "APP-002 (httpsOnly) should fire"

    def test_app_remote_debug_fires(self):
        assert "TMAC-AZ-APP-004" in self.ids, "APP-004 (remote debugging) should fire"


# ---------------------------------------------------------------------------
# secure.bicep — no Critical/High
# ---------------------------------------------------------------------------

def test_secure_bicep_no_critical_high():
    findings = _scan("secure.bicep")
    critical_high = [f for f in findings if f.severity.lower() in ("critical", "high")]
    assert critical_high == [], (
        f"Secure Bicep should produce no Critical/High findings, got: "
        f"{[f.rule_id for f in critical_high]}"
    )


# ---------------------------------------------------------------------------
# insecure_arm.json
# ---------------------------------------------------------------------------

class TestInsecureArm:
    def setup_method(self):
        self.findings = _scan("insecure_arm.json")
        self.ids = _ids(self.findings)

    def test_storage_https_fires(self):
        assert "TMAC-AZ-STG-001" in self.ids, "STG-001 should fire in ARM"

    def test_nsg_wildcard_source_fires(self):
        assert "TMAC-AZ-NSG-001" in self.ids, "NSG-001 (wildcard source) should fire"

    def test_nsg_ssh_fires(self):
        assert "TMAC-AZ-NSG-003" in self.ids, "NSG-003 (SSH exposed) should fire"

    def test_acr_admin_fires(self):
        assert "TMAC-AZ-ACR-001" in self.ids, "ACR-001 (admin user) should fire"

    def test_sql_tls_fires(self):
        assert "TMAC-AZ-SQL-001" in self.ids, "SQL-001 (old TLS) should fire"

    def test_sql_sa_login_fires(self):
        assert "TMAC-AZ-SQL-002" in self.ids, "SQL-002 (sa login) should fire"


# ---------------------------------------------------------------------------
# Direct model tests (pure rule evaluation)
# ---------------------------------------------------------------------------

def _resource(rtype: str, **attrs) -> ResourceModel:
    return ResourceModel(resource_type=rtype, name="test", attributes=attrs, source_file="t.bicep")


def test_rdp_rule_fires():
    r = _resource(
        "Microsoft.Network/networkSecurityGroups",
        securityRules=[{"properties": {
            "destinationPortRange": "3389",
            "sourceAddressPrefix": "0.0.0.0/0",
            "access": "Allow",
            "direction": "Inbound",
        }}]
    )
    rule = next(x for x in _rules if x.id == "TMAC-AZ-NSG-004")
    findings = _matcher.match([r], [rule])
    assert len(findings) == 1


def test_vm_password_auth_fires():
    r = _resource(
        "Microsoft.Compute/virtualMachines",
        osProfile={"linuxConfiguration": {"disablePasswordAuthentication": False}}
    )
    rule = next(x for x in _rules if x.id == "TMAC-AZ-VM-001")
    findings = _matcher.match([r], [rule])
    assert len(findings) == 1


def test_cosmos_public_network_fires():
    r = _resource("Microsoft.DocumentDB/databaseAccounts", publicNetworkAccess="Enabled")
    rule = next(x for x in _rules if x.id == "TMAC-AZ-COSMOS-001")
    findings = _matcher.match([r], [rule])
    assert len(findings) == 1
