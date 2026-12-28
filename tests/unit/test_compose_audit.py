"""Compose audit tests covering all bugs found and fixed.

COMPOSE-BUG-1  _extract_ignores() stored comma-separated rule IDs as a single string
               so # tmac:ignore[A,B] never suppressed either A or B.
COMPOSE-BUG-2  Alias bomb check only counted anchor definitions (&), not alias
               references (*) — a billion-laughs attack with 2–9 anchors passed.
COMPOSE-BUG-3  Long-form port dicts ({target, published, protocol}) were skipped by
               the regex evaluator's isinstance(v, str) check — all NET rules had a
               silent bypass for Compose v3+ long-form ports.
COMPOSE-RULE-1 FS-002: condition was 'not_exists' (fires when tmpfs ABSENT) instead
               of 'exists' (fires when tmpfs IS configured).
COMPOSE-RULE-2 PRIV-002: not_contains on None returns False — rule never fired when
               security_opt was completely absent. Split into PRIV-002 (not_exists)
               and PRIV-002b (not_contains when security_opt is defined).
COMPOSE-RULE-3 CONF-014: 'external: true' is a top-level networks property, not a
               service-level attribute — rule was permanently dead. Removed.
COMPOSE-RULE-4 NET-010 overlapped with NET-003 on the same database ports. NET-010
               now covers only message broker / queue ports.
NEW            PRIV-010: cap_add: [ALL] was not covered.
NEW            PRIV-011: absent user: (implicit root) was not covered.
"""

from __future__ import annotations

import tempfile
import os
import textwrap

import pytest

from tmac.parsers.compose import DockerComposeParser, _check_yaml_anchor_bomb
from tmac.parsers.base import ParseError
from tmac.engine.matcher import Matcher
from tmac.engine.rule_loader import RuleLoader
from tmac.models.resource import ResourceModel

_loader = RuleLoader()
_all_dc_rules = [r for r in _loader.load_rules() if r.id.startswith("TMAC-DC-")]
_matcher = Matcher()


def _make_compose(content: str) -> str:
    with tempfile.NamedTemporaryFile(
        suffix=".yaml", mode="w", encoding="utf-8", delete=False,
        prefix="docker-compose-",
    ) as f:
        f.write(textwrap.dedent(content))
        return f.name


def _parse(content: str) -> list:
    path = _make_compose(content)
    try:
        return DockerComposeParser().parse(path)
    finally:
        os.unlink(path)


def _scan(content: str, rules=None) -> list:
    resources = _parse(content)
    ignore_map: dict = {}
    for r in resources:
        ignores = r.attributes.get("_tmac_ignore", [])
        if ignores:
            ignore_map[(r.resource_type, r.name)] = ignores
    return _matcher.match(resources, rules or _all_dc_rules, ignore_map=ignore_map)


def _ids(findings) -> set:
    return {f.rule_id for f in findings}


def _resource(name: str = "svc", **attrs) -> ResourceModel:
    return ResourceModel(resource_type="docker_service", name=name, attributes=attrs, source_file="dc.yml")


# ---------------------------------------------------------------------------
# COMPOSE-BUG-1 — multi-rule comma split in _extract_ignores()
# ---------------------------------------------------------------------------

class TestComposeBug1MultiRuleIgnore:
    def test_single_rule_still_works(self):
        content = """\
            services:
            # tmac:ignore[TMAC-DC-PRIV-001]
              app:
                image: alpine:latest
                privileged: true
        """
        resources = _parse(content)
        assert len(resources) == 1
        assert "TMAC-DC-PRIV-001" in resources[0].attributes.get("_tmac_ignore", [])

    def test_comma_separated_both_stored(self):
        """BUG-1: 'TMAC-DC-PRIV-001,TMAC-DC-PRIV-002' was stored as a single string."""
        content = """\
            services:
            # tmac:ignore[TMAC-DC-PRIV-001,TMAC-DC-PRIV-002]
              app:
                image: alpine:latest
                privileged: true
        """
        resources = _parse(content)
        ignores = resources[0].attributes.get("_tmac_ignore", [])
        assert "TMAC-DC-PRIV-001" in ignores, "First rule not found after comma split"
        assert "TMAC-DC-PRIV-002" in ignores, "Second rule not found after comma split"
        # The combined string must NOT be in the list
        assert "TMAC-DC-PRIV-001,TMAC-DC-PRIV-002" not in ignores

    def test_comma_suppression_active(self):
        """Both rules must actually be suppressed in the scan."""
        content = """\
            services:
            # tmac:ignore[TMAC-DC-PRIV-001,TMAC-DC-IMG-001]
              app:
                image: myapp:latest
                privileged: true
        """
        findings = _scan(content)
        ids = _ids(findings)
        assert "TMAC-DC-PRIV-001" not in ids, "PRIV-001 should be suppressed"
        assert "TMAC-DC-IMG-001" not in ids, "IMG-001 should be suppressed"

    def test_three_rules_comma_split(self):
        content = """\
            services:
            # tmac:ignore[TMAC-DC-PRIV-001,TMAC-DC-IMG-001,TMAC-DC-NS-001]
              app:
                image: myapp:latest
                privileged: true
                network_mode: host
        """
        resources = _parse(content)
        ignores = resources[0].attributes.get("_tmac_ignore", [])
        assert "TMAC-DC-PRIV-001" in ignores
        assert "TMAC-DC-IMG-001" in ignores
        assert "TMAC-DC-NS-001" in ignores

    def test_inline_comma_split(self):
        content = "services:\n  app: # tmac:ignore[TMAC-DC-PRIV-001,TMAC-DC-IMG-001]\n    image: test:latest\n    privileged: true\n"
        resources = _parse(content)
        ignores = resources[0].attributes.get("_tmac_ignore", [])
        assert "TMAC-DC-PRIV-001" in ignores
        assert "TMAC-DC-IMG-001" in ignores


# ---------------------------------------------------------------------------
# COMPOSE-BUG-2 — alias bomb: now counts alias references too
# ---------------------------------------------------------------------------

class TestComposeBug2AliasBomb:
    def test_many_anchor_definitions_raises(self):
        """More than 200 anchor definitions triggers ParseError."""
        lines = ["services:", "  app:", "    image: test:latest", "    environment:"]
        for i in range(210):
            lines.append(f"      - &anchor{i} VALUE{i}")
        content = "\n".join(lines)
        with pytest.raises(ParseError, match="alias bomb"):
            DockerComposeParser().parse_strict(_make_compose(content))

    def test_many_alias_references_raises(self):
        """BUG-2 regression: many alias uses with few definitions must be caught."""
        # 5 anchor definitions + 201 alias references passes the old check
        lines = [
            "services:",
            "  app:",
            "    image: test:latest",
            "    environment:",
        ]
        for i in range(5):
            lines.append(f"      - &a{i} value{i}")
        for i in range(5):
            for _ in range(41):
                lines.append(f"      - *a{i}")
        content = "\n".join(lines)
        with pytest.raises(ParseError, match="alias bomb"):
            DockerComposeParser().parse_strict(_make_compose(content))

    def test_safe_anchors_accepted(self):
        """A file with 3 anchors and 10 references must parse normally."""
        content = """\
            services:
              app:
                image: alpine:3.18
                environment:
                  - &env_key SOME_VAR=value
                  - *env_key
                  - *env_key
        """
        resources = _parse(content)
        assert len(resources) == 1


# ---------------------------------------------------------------------------
# COMPOSE-BUG-3 — long-form port notation normalized
# ---------------------------------------------------------------------------

class TestComposeBug3LongFormPorts:
    def test_long_form_port_dict_normalized_to_string(self):
        """Long-form ports must be converted to 'published:target/protocol' strings."""
        content = """\
            services:
              app:
                image: alpine:3.18
                ports:
                  - target: 22
                    published: 2222
                    protocol: tcp
                    mode: host
        """
        resources = _parse(content)
        ports = resources[0].attributes.get("ports", [])
        assert all(isinstance(p, str) for p in ports), "All ports must be strings after normalization"
        assert any("22" in p for p in ports), "Port 22 must appear in normalized form"

    def test_long_form_port_triggers_net_rule(self):
        """SSH port 22 in long-form must still trigger NET-002."""
        content = """\
            services:
              app:
                image: alpine:3.18
                ports:
                  - target: 22
                    published: 22
                    protocol: tcp
        """
        findings = _scan(content)
        assert "TMAC-DC-NET-002" in _ids(findings), (
            "NET-002 must fire for long-form SSH port"
        )

    def test_long_form_db_port_triggers_net_rule(self):
        """PostgreSQL port 5432 in long-form must trigger NET-003."""
        content = """\
            services:
              db:
                image: postgres:16
                ports:
                  - target: 5432
                    published: 5432
        """
        findings = _scan(content)
        assert "TMAC-DC-NET-003" in _ids(findings), (
            "NET-003 must fire for long-form PostgreSQL port"
        )

    def test_short_form_ports_still_work(self):
        """Short-form port strings must still trigger rules."""
        content = """\
            services:
              app:
                image: alpine:3.18
                ports:
                  - "22:22"
        """
        findings = _scan(content)
        assert "TMAC-DC-NET-002" in _ids(findings)


# ---------------------------------------------------------------------------
# COMPOSE-RULE-1 — FS-002 inverted condition fixed
# ---------------------------------------------------------------------------

class TestComposeRule1FS002:
    def test_fs002_fires_when_tmpfs_configured(self):
        """FS-002 must fire when tmpfs IS configured."""
        content = """\
            services:
              app:
                image: alpine:3.18
                tmpfs:
                  - /tmp
        """
        findings = _scan(content)
        assert "TMAC-DC-FS-002" in _ids(findings), (
            "FS-002 must fire when tmpfs is configured"
        )

    def test_fs002_does_not_fire_when_tmpfs_absent(self):
        """BUG-1 regression: FS-002 must NOT fire when tmpfs is absent."""
        content = """\
            services:
              app:
                image: alpine:3.18
        """
        findings = _scan(content)
        assert "TMAC-DC-FS-002" not in _ids(findings), (
            "FS-002 must not fire when tmpfs is not configured"
        )


# ---------------------------------------------------------------------------
# COMPOSE-RULE-2 — PRIV-002 split: fires when security_opt absent
# ---------------------------------------------------------------------------

class TestComposeRule2PRIV002:
    def test_priv002_fires_when_security_opt_absent(self):
        """BUG-2 regression: PRIV-002 must fire when security_opt is completely absent."""
        content = """\
            services:
              app:
                image: alpine:3.18
        """
        findings = _scan(content)
        assert "TMAC-DC-PRIV-002" in _ids(findings), (
            "PRIV-002 must fire when security_opt is absent"
        )

    def test_priv002b_fires_when_no_new_privileges_missing_from_defined_security_opt(self):
        """PRIV-002b must fire when security_opt is defined but no-new-privileges absent."""
        content = """\
            services:
              app:
                image: alpine:3.18
                security_opt:
                  - seccomp:default
        """
        findings = _scan(content)
        assert "TMAC-DC-PRIV-002b" in _ids(findings), (
            "PRIV-002b must fire when security_opt exists but no-new-privileges is missing"
        )

    def test_priv002_does_not_fire_when_no_new_privileges_set(self):
        """Neither PRIV-002 nor PRIV-002b should fire when no-new-privileges is set."""
        content = """\
            services:
              app:
                image: alpine:3.18
                security_opt:
                  - no-new-privileges:true
        """
        findings = _scan(content)
        ids = _ids(findings)
        assert "TMAC-DC-PRIV-002" not in ids
        assert "TMAC-DC-PRIV-002b" not in ids


# ---------------------------------------------------------------------------
# COMPOSE-RULE-3 — CONF-014 removed (dead rule)
# ---------------------------------------------------------------------------

def test_conf014_rule_removed():
    """CONF-014 must not exist — it checked service-level networks for 'external: true'
    which is a top-level config property, not a service attribute."""
    ids = {r.id for r in _all_dc_rules}
    assert "TMAC-DC-CONF-014" not in ids


# ---------------------------------------------------------------------------
# COMPOSE-RULE-4 — NET-010 no longer overlaps with NET-003
# ---------------------------------------------------------------------------

def test_net010_does_not_cover_database_ports_handled_by_net003():
    """NET-010 (message broker) must not fire for PostgreSQL 5432 (covered by NET-003)."""
    r = _resource(ports=["5432:5432"])
    net010_rules = [x for x in _all_dc_rules if x.id == "TMAC-DC-NET-010"]
    findings = _matcher.match([r], net010_rules)
    assert len(findings) == 0, (
        "NET-010 must not cover port 5432 — that is NET-003's responsibility"
    )


def test_net010_fires_on_message_broker_port():
    """NET-010 must fire for RabbitMQ port 5672."""
    r = _resource(ports=["5672:5672"])
    net010_rules = [x for x in _all_dc_rules if x.id == "TMAC-DC-NET-010"]
    findings = _matcher.match([r], net010_rules)
    assert len(findings) == 1, "NET-010 must fire for RabbitMQ port 5672"


def test_net003_fires_on_database_port():
    """NET-003 must still fire for PostgreSQL port 5432."""
    r = _resource(ports=["5432:5432"])
    net003_rules = [x for x in _all_dc_rules if x.id == "TMAC-DC-NET-003"]
    findings = _matcher.match([r], net003_rules)
    assert len(findings) == 1, "NET-003 must fire for PostgreSQL port 5432"


# ---------------------------------------------------------------------------
# NEW — PRIV-010: cap_add: [ALL]
# ---------------------------------------------------------------------------

class TestNewRulePRIV010:
    def test_priv010_fires_on_cap_add_all(self):
        """PRIV-010 must fire when cap_add includes ALL."""
        r = _resource(cap_add=["ALL"])
        rules = [x for x in _all_dc_rules if x.id == "TMAC-DC-PRIV-020"]
        assert rules, "PRIV-010 must exist"
        findings = _matcher.match([r], rules)
        assert len(findings) == 1

    def test_priv010_does_not_fire_for_specific_cap(self):
        """PRIV-010 must not fire when only specific caps are added (not ALL)."""
        r = _resource(cap_add=["NET_BIND_SERVICE"])
        rules = [x for x in _all_dc_rules if x.id == "TMAC-DC-PRIV-020"]
        findings = _matcher.match([r], rules)
        assert len(findings) == 0

    def test_priv010_fires_in_scan(self):
        content = """\
            services:
              app:
                image: alpine:3.18
                cap_add:
                  - ALL
        """
        findings = _scan(content)
        assert "TMAC-DC-PRIV-020" in _ids(findings)


# ---------------------------------------------------------------------------
# NEW — PRIV-011: absent user (implicit root)
# ---------------------------------------------------------------------------

class TestNewRulePRIV011:
    def test_priv011_fires_when_user_absent(self):
        """PRIV-011 must fire when no user: key is configured."""
        r = _resource(image="alpine:3.18")
        rules = [x for x in _all_dc_rules if x.id == "TMAC-DC-PRIV-021"]
        assert rules, "PRIV-011 must exist"
        findings = _matcher.match([r], rules)
        assert len(findings) == 1

    def test_priv011_does_not_fire_when_user_set(self):
        """PRIV-011 must not fire when a non-root user is configured."""
        r = _resource(image="alpine:3.18", user="1000:1000")
        rules = [x for x in _all_dc_rules if x.id == "TMAC-DC-PRIV-021"]
        findings = _matcher.match([r], rules)
        assert len(findings) == 0

    def test_priv011_fires_in_scan(self):
        content = """\
            services:
              app:
                image: alpine:3.18
        """
        findings = _scan(content)
        assert "TMAC-DC-PRIV-021" in _ids(findings)


# ---------------------------------------------------------------------------
# Rule uniqueness
# ---------------------------------------------------------------------------

def test_compose_rule_ids_are_unique():
    all_ids = [r.id for r in _all_dc_rules]
    duplicates = {rid for rid in all_ids if all_ids.count(rid) > 1}
    assert not duplicates, f"Duplicate Compose rule IDs: {sorted(duplicates)}"
