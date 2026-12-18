"""Integration tests: DockerComposeParser + RuleLoader + Matcher against Compose fixtures."""

import pytest
from pathlib import Path

from tmac.engine.matcher import Matcher
from tmac.engine.rule_loader import RuleLoader
from tmac.models.resource import ResourceModel
from tmac.parsers.compose import DockerComposeParser

FIXTURES = Path(__file__).parent.parent / "fixtures" / "compose"

_rules = [r for r in RuleLoader().load_rules() if r.id.startswith("TMAC-DC-")]
_matcher = Matcher()


def _scan(fixture: str) -> list:
    resources = DockerComposeParser().parse(str(FIXTURES / fixture))
    return _matcher.match(resources, _rules)


def _ids(findings) -> set:
    return {f.rule_id for f in findings}


def _resource(name: str = "svc", **attrs) -> ResourceModel:
    return ResourceModel(resource_type="docker_service", name=name, attributes=attrs, source_file="dc.yml")


def test_compose_rules_loaded():
    assert len(_rules) >= 25, f"Expected ≥25 Docker Compose rules, got {len(_rules)}"
    assert all(r.id.startswith("TMAC-DC-") for r in _rules)


# ---------------------------------------------------------------------------
# insecure.yml — all major rules should fire
# ---------------------------------------------------------------------------

class TestInsecureCompose:
    def setup_method(self):
        self.findings = _scan("insecure.yml")
        self.ids = _ids(self.findings)

    def test_privileged_fires(self):
        assert "TMAC-DC-PRIV-001" in self.ids, "PRIV-001 (privileged) should fire"

    def test_sys_admin_fires(self):
        assert "TMAC-DC-PRIV-005" in self.ids, "PRIV-005 (SYS_ADMIN) should fire"

    def test_net_admin_fires(self):
        assert "TMAC-DC-PRIV-007" in self.ids, "PRIV-007 (NET_ADMIN) should fire"

    def test_host_network_fires(self):
        assert "TMAC-DC-NS-001" in self.ids, "NS-001 (network_mode host) should fire"

    def test_docker_socket_fires(self):
        assert "TMAC-DC-VOL-001" in self.ids, "VOL-001 (docker socket) should fire"

    def test_etc_mounted_fires(self):
        assert "TMAC-DC-VOL-003" in self.ids, "VOL-003 (/etc mounted) should fire"

    def test_port_all_interfaces_fires(self):
        assert "TMAC-DC-NET-001" in self.ids, "NET-001 (port on 0.0.0.0) should fire"

    def test_ssh_port_fires(self):
        assert "TMAC-DC-NET-002" in self.ids, "NET-002 (SSH port) should fire"

    def test_credentials_in_env_fires(self):
        assert "TMAC-DC-SEC-001" in self.ids, "SEC-001 (credentials in env) should fire"

    def test_connection_string_fires(self):
        assert "TMAC-DC-SEC-002" in self.ids, "SEC-002 (connection string) should fire"

    def test_latest_image_fires(self):
        assert "TMAC-DC-IMG-001" in self.ids, "IMG-001 (latest image) should fire"

    def test_no_memory_limit_fires(self):
        assert "TMAC-DC-RES-001" in self.ids, "RES-001 (no memory limit) should fire"

    def test_seccomp_unconfined_fires(self):
        assert "TMAC-DC-CONF-001" in self.ids, "CONF-001 (seccomp unconfined) should fire"

    def test_logging_disabled_fires(self):
        assert "TMAC-DC-CONF-002" in self.ids, "CONF-002 (logging none) should fire"

    def test_pid_host_fires(self):
        assert "TMAC-DC-NS-002" in self.ids, "NS-002 (pid host) should fire"

    def test_database_port_exposed_fires(self):
        assert "TMAC-DC-NET-003" in self.ids, "NET-003 (database port exposed) should fire"


# ---------------------------------------------------------------------------
# secure.yml — no Critical/High
# ---------------------------------------------------------------------------

def test_secure_compose_no_critical_high():
    findings = _scan("secure.yml")
    critical_high = [f for f in findings if f.severity.lower() in ("critical", "high")]
    assert critical_high == [], (
        f"Secure Compose should produce no Critical/High findings, got: "
        f"{[f.rule_id for f in critical_high]}"
    )


# ---------------------------------------------------------------------------
# Direct model tests
# ---------------------------------------------------------------------------

def test_sys_module_capability():
    r = _resource(cap_add=["SYS_MODULE"])
    rule = next(x for x in _rules if x.id == "TMAC-DC-PRIV-006")
    findings = _matcher.match([r], [rule])
    assert len(findings) == 1


def test_root_path_volume():
    r = _resource(volumes=["/:/ ", "/:/host:rw"])
    rule = next(x for x in _rules if x.id == "TMAC-DC-VOL-002")
    findings = _matcher.match([r], [rule])
    assert len(findings) == 1


def test_device_exposed():
    r = _resource(devices=["/dev/kvm:/dev/kvm"])
    rule = next(x for x in _rules if x.id == "TMAC-DC-CONF-004")
    findings = _matcher.match([r], [rule])
    assert len(findings) == 1


def test_net_raw_capability():
    r = _resource(cap_add=["NET_RAW"])
    rule = next(x for x in _rules if x.id == "TMAC-DC-PRIV-009")
    findings = _matcher.match([r], [rule])
    assert len(findings) == 1


def test_ignore_suppresses(tmp_path):
    content = "services:\n# tmac:ignore[TMAC-DC-PRIV-001]\n  app:\n    image: test:latest\n    privileged: true\n"
    p = tmp_path / "docker-compose.yml"
    p.write_text(content)
    parser = DockerComposeParser()
    resources = parser.parse(str(p))
    ignore_map = parser.get_ignore_map(str(p))
    findings = _matcher.match(resources, _rules, ignore_map=ignore_map)
    ids = _ids(findings)
    assert "TMAC-DC-PRIV-001" not in ids, "Suppressed rule should not appear"
    # IMG-001 (latest) should still fire
    assert "TMAC-DC-IMG-001" in ids
