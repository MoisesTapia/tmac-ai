"""Unit tests for the TMAC MCP Server tools."""

import json
import os
import pytest
from pathlib import Path

FIXTURES = Path(__file__).parent.parent / "fixtures"


def _load(result: str) -> dict:
    return json.loads(result)


# ---------------------------------------------------------------------------
# tmac_scan
# ---------------------------------------------------------------------------

class TestTmacScan:
    def test_scan_terraform_fixture(self):
        from tmac.mcp.server import tmac_scan
        result = _load(tmac_scan(str(FIXTURES), iac_format="terraform"))
        assert "total_findings" in result
        assert "by_severity" in result
        assert result["iac_format"] == "terraform"
        assert result["status"] in ("blocked", "warning", "approved")

    def test_scan_nonexistent_directory(self):
        from tmac.mcp.server import tmac_scan
        result = _load(tmac_scan("/nonexistent/path/xyz"))
        assert "error" in result

    def test_scan_unknown_format(self):
        from tmac.mcp.server import tmac_scan
        result = _load(tmac_scan(".", iac_format="cobol"))
        assert "error" in result

    def test_scan_compose_fixture(self, tmp_path):
        from tmac.mcp.server import tmac_scan
        compose = tmp_path / "docker-compose.yml"
        compose.write_text(
            "services:\n  app:\n    image: test:latest\n    privileged: true\n"
        )
        result = _load(tmac_scan(str(tmp_path), iac_format="compose"))
        assert result["total_findings"] > 0
        assert result["status"] in ("blocked", "warning")

    def test_scan_k8s_fixture(self, tmp_path):
        from tmac.mcp.server import tmac_scan
        k8s = tmp_path / "pod.yaml"
        k8s.write_text(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: test\n  namespace: default\n"
            "spec:\n  containers:\n    - name: app\n      image: nginx:latest\n"
        )
        result = _load(tmac_scan(str(tmp_path), iac_format="k8s"))
        assert "total_findings" in result


# ---------------------------------------------------------------------------
# tmac_get_findings
# ---------------------------------------------------------------------------

class TestTmacGetFindings:
    def test_filter_by_severity(self):
        from tmac.mcp.server import tmac_get_findings
        result = _load(tmac_get_findings(str(FIXTURES), severity="critical"))
        assert "findings" in result
        for f in result["findings"]:
            assert f["severity"].lower() == "critical"

    def test_filter_by_rule_id(self):
        from tmac.mcp.server import tmac_get_findings
        result = _load(tmac_get_findings(str(FIXTURES), rule_id="TMAC-AWS-S3-001"))
        assert "findings" in result
        for f in result["findings"]:
            assert f["rule_id"] == "TMAC-AWS-S3-001"

    def test_limit_respected(self):
        from tmac.mcp.server import tmac_get_findings
        result = _load(tmac_get_findings(str(FIXTURES), limit=5))
        assert len(result["findings"]) <= 5


# ---------------------------------------------------------------------------
# tmac_explain
# ---------------------------------------------------------------------------

class TestTmacExplain:
    def test_explain_known_rule(self):
        from tmac.mcp.server import tmac_explain
        result = _load(tmac_explain("TMAC-AWS-S3-001"))
        assert result["id"] == "TMAC-AWS-S3-001"
        assert "description" in result
        assert "mitigation" in result
        assert "stride" in result
        assert "severity" in result

    def test_explain_k8s_rule(self):
        from tmac.mcp.server import tmac_explain
        result = _load(tmac_explain("TMAC-K8S-POD-001"))
        assert result["id"] == "TMAC-K8S-POD-001"
        assert result["stride"] == "Elevation of Privilege"

    def test_explain_unknown_rule(self):
        from tmac.mcp.server import tmac_explain
        result = _load(tmac_explain("TMAC-NONEXISTENT-999"))
        assert "error" in result

    def test_explain_partial_match(self):
        from tmac.mcp.server import tmac_explain
        # Partial match should return suggestions
        result = _load(tmac_explain("S3-001"))
        assert "matches" in result or "id" in result


# ---------------------------------------------------------------------------
# tmac_list_rules
# ---------------------------------------------------------------------------

class TestTmacListRules:
    def test_list_all_rules(self):
        from tmac.mcp.server import tmac_list_rules
        result = _load(tmac_list_rules())
        assert result["total"] >= 1200
        assert len(result["rules"]) <= 100  # default limit

    def test_filter_by_iac_format(self):
        from tmac.mcp.server import tmac_list_rules
        result = _load(tmac_list_rules(iac_format="k8s"))
        assert result["total"] >= 80
        for rule in result["rules"]:
            assert rule["id"].startswith("TMAC-K8S-")

    def test_filter_by_severity_critical(self):
        from tmac.mcp.server import tmac_list_rules
        result = _load(tmac_list_rules(severity="Critical", limit=50))
        for rule in result["rules"]:
            assert rule["severity"] == "Critical"

    def test_filter_by_service(self):
        from tmac.mcp.server import tmac_list_rules
        result = _load(tmac_list_rules(service="s3"))
        assert result["total"] > 0
        for rule in result["rules"]:
            assert "s3" in rule["resource_type"].lower() or "s3" in rule["id"].lower()

    def test_limit(self):
        from tmac.mcp.server import tmac_list_rules
        result = _load(tmac_list_rules(limit=10))
        assert len(result["rules"]) <= 10


# ---------------------------------------------------------------------------
# tmac_summary
# ---------------------------------------------------------------------------

class TestTmacSummary:
    def test_summary_with_findings(self):
        from tmac.mcp.server import tmac_summary
        result = _load(tmac_summary(str(FIXTURES)))
        assert "risk_level" in result
        assert "narrative" in result
        assert "metrics" in result
        assert result["risk_level"] in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN")

    def test_summary_empty_directory_is_not_clean(self, tmp_path):
        from tmac.mcp.server import tmac_summary
        # Nothing analyzed (e.g. wrong directory or format) must not read as CLEAN
        result = _load(tmac_summary(str(tmp_path)))
        assert result["risk_level"] == "UNKNOWN"
        assert result["metrics"]["total_findings"] == 0

    def test_summary_has_narrative(self):
        from tmac.mcp.server import tmac_summary
        result = _load(tmac_summary(str(FIXTURES)))
        assert len(result["narrative"]) > 20


# ---------------------------------------------------------------------------
# tmac_diagram
# ---------------------------------------------------------------------------

class TestTmacDiagram:
    def test_diagram_terraform(self):
        from tmac.mcp.server import tmac_diagram
        result = _load(tmac_diagram(str(FIXTURES), iac_format="terraform"))
        assert "diagram" in result
        assert "nodes" in result
        assert result["format"] == "mermaid"
        assert "graph TD" in result["diagram"]

    def test_diagram_unsupported_format(self):
        from tmac.mcp.server import tmac_diagram
        result = _load(tmac_diagram(".", diagram_format="png"))
        assert "error" in result

    def test_diagram_compose(self, tmp_path):
        from tmac.mcp.server import tmac_diagram
        compose = tmp_path / "docker-compose.yml"
        compose.write_text(
            "services:\n  web:\n    image: nginx\n  db:\n    image: postgres\n    depends_on:\n      - web\n"
        )
        result = _load(tmac_diagram(str(tmp_path), iac_format="compose"))
        assert "diagram" in result
        assert result["nodes"] == 2
        assert result["edges"] >= 1


# ---------------------------------------------------------------------------
# MCP server registration
# ---------------------------------------------------------------------------

def test_mcp_server_has_seven_tools():
    from tmac.mcp.server import mcp
    tools = mcp._tool_manager.list_tools()
    tool_names = {t.name for t in tools}
    expected = {"tmac_scan", "tmac_get_findings", "tmac_explain", "tmac_list_rules",
                "tmac_summary", "tmac_diagram", "tmac_plan"}
    assert expected.issubset(tool_names), f"Missing tools: {expected - tool_names}"
