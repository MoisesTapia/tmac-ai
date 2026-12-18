"""Unit tests for DockerComposeParser — detection, parsing, and tmac:ignore."""

import pytest
from pathlib import Path

from tmac.parsers.compose import DockerComposeParser

FIXTURES = Path(__file__).parent.parent / "fixtures" / "compose"


def _make_compose(tmp_path: Path, content: str, name: str = "docker-compose.yml") -> str:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return str(p)


# ---------------------------------------------------------------------------
# can_parse()
# ---------------------------------------------------------------------------

class TestCanParse:
    def test_accepts_docker_compose_yml(self, tmp_path):
        p = tmp_path / "docker-compose.yml"
        p.write_text("services:\n  web:\n    image: nginx\n")
        assert DockerComposeParser().can_parse(str(p)) is True

    def test_accepts_compose_yaml(self, tmp_path):
        p = tmp_path / "compose.yaml"
        p.write_text("services:\n  web:\n    image: nginx\n")
        assert DockerComposeParser().can_parse(str(p)) is True

    def test_rejects_kubernetes_yaml(self, tmp_path):
        p = tmp_path / "deploy.yaml"
        p.write_text("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\n")
        assert DockerComposeParser().can_parse(str(p)) is False

    def test_rejects_plain_yaml(self, tmp_path):
        p = tmp_path / "config.yaml"
        p.write_text("foo: bar\nbaz: 42\n")
        assert DockerComposeParser().can_parse(str(p)) is False

    def test_rejects_bicep_json(self, tmp_path):
        p = tmp_path / "arm.json"
        p.write_text('{"$schema":"https://schema.management.azure.com/..."}')
        assert DockerComposeParser().can_parse(str(p)) is False


# ---------------------------------------------------------------------------
# parse() — basic service extraction
# ---------------------------------------------------------------------------

class TestParse:
    def test_single_service(self, tmp_path):
        content = "services:\n  web:\n    image: nginx:1.25\n"
        path = _make_compose(tmp_path, content)
        resources = DockerComposeParser().parse(path)
        assert len(resources) == 1
        assert resources[0].resource_type == "docker_service"
        assert resources[0].name == "web"
        assert resources[0].attributes["image"] == "nginx:1.25"

    def test_multiple_services(self, tmp_path):
        content = "services:\n  web:\n    image: nginx\n  db:\n    image: postgres\n  cache:\n    image: redis\n"
        path = _make_compose(tmp_path, content)
        resources = DockerComposeParser().parse(path)
        assert len(resources) == 3
        names = {r.name for r in resources}
        assert names == {"web", "db", "cache"}

    def test_privileged_attribute(self, tmp_path):
        content = "services:\n  app:\n    image: test\n    privileged: true\n"
        path = _make_compose(tmp_path, content)
        resources = DockerComposeParser().parse(path)
        assert resources[0].attributes["privileged"] is True

    def test_invalid_yaml_returns_empty(self, tmp_path):
        path = _make_compose(tmp_path, "services: {invalid yaml: [\n")
        resources = DockerComposeParser().parse(path)
        assert resources == []

    def test_no_services_returns_empty(self, tmp_path):
        path = _make_compose(tmp_path, "version: '3'\nvolumes:\n  data:\n")
        resources = DockerComposeParser().parse(path)
        assert resources == []

    def test_fixture_insecure(self):
        resources = DockerComposeParser().parse(str(FIXTURES / "insecure.yml"))
        assert len(resources) == 2
        names = {r.name for r in resources}
        assert "webapp" in names
        assert "database" in names

    def test_fixture_secure(self):
        resources = DockerComposeParser().parse(str(FIXTURES / "secure.yml"))
        assert len(resources) == 2


# ---------------------------------------------------------------------------
# Attributes: volumes, ports, cap_add, environment
# ---------------------------------------------------------------------------

class TestAttributes:
    def test_volumes_as_list(self, tmp_path):
        content = "services:\n  app:\n    image: test\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n      - ./data:/data\n"
        path = _make_compose(tmp_path, content)
        r = DockerComposeParser().parse(path)[0]
        assert "/var/run/docker.sock:/var/run/docker.sock" in r.attributes["volumes"]

    def test_ports_as_list(self, tmp_path):
        content = "services:\n  app:\n    image: test\n    ports:\n      - '8080:80'\n      - '443:443'\n"
        path = _make_compose(tmp_path, content)
        r = DockerComposeParser().parse(path)[0]
        assert "8080:80" in r.attributes["ports"]

    def test_environment_as_dict(self, tmp_path):
        content = "services:\n  app:\n    image: test\n    environment:\n      DB_PASSWORD: secret\n      APP_ENV: prod\n"
        path = _make_compose(tmp_path, content)
        r = DockerComposeParser().parse(path)[0]
        env = r.attributes["environment"]
        # environment is normalized to list of KEY=VALUE strings
        assert isinstance(env, list)
        assert any("DB_PASSWORD=secret" in e for e in env)

    def test_cap_add_as_list(self, tmp_path):
        content = "services:\n  app:\n    image: test\n    cap_add:\n      - SYS_ADMIN\n      - NET_ADMIN\n"
        path = _make_compose(tmp_path, content)
        r = DockerComposeParser().parse(path)[0]
        assert "SYS_ADMIN" in r.attributes["cap_add"]


# ---------------------------------------------------------------------------
# tmac:ignore suppression
# ---------------------------------------------------------------------------

class TestIgnore:
    def test_global_ignore_before_service(self, tmp_path):
        content = "services:\n# tmac:ignore\n  app:\n    image: test\n    privileged: true\n"
        path = _make_compose(tmp_path, content)
        ignore_map = DockerComposeParser().get_ignore_map(path)
        assert "app" in ignore_map
        assert ignore_map["app"] == ["*"]

    def test_rule_specific_ignore(self, tmp_path):
        content = "services:\n# tmac:ignore[TMAC-DC-PRIV-001]\n  app:\n    image: test\n    privileged: true\n"
        path = _make_compose(tmp_path, content)
        ignore_map = DockerComposeParser().get_ignore_map(path)
        assert "app" in ignore_map
        assert "TMAC-DC-PRIV-001" in ignore_map["app"]
        assert "*" not in ignore_map["app"]

    def test_no_ignore_no_map(self, tmp_path):
        content = "services:\n  clean:\n    image: nginx:1.25\n"
        path = _make_compose(tmp_path, content)
        ignore_map = DockerComposeParser().get_ignore_map(path)
        assert "clean" not in ignore_map
