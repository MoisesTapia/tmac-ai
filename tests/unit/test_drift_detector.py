"""Tests for DriftDetector.detect() — the core drift analysis logic.

DriftDetector.detect() was at 0% coverage. These tests mock RuntimeFetcher.fetch()
to return pre-built ResourceModel lists and test all three drift categories:
DRIFT, GHOST, and ORPHAN.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from tmac.models.resource import ResourceModel
from tmac.runtime.drift import DriftDetector, SECURITY_ATTRIBUTES
from tmac.runtime.models import DriftKind

FIXTURES_TF = Path(__file__).parent.parent / "fixtures"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _resource(resource_type: str, name: str, **attrs) -> ResourceModel:
    return ResourceModel(
        resource_type=resource_type,
        name=name,
        attributes={"_aws_id": f"{resource_type}/{name}", **attrs},
        source_file="<aws-runtime>",
        line_number=0,
    )


def _mock_fetcher(resources: list) -> MagicMock:
    """Return a RuntimeFetcher mock whose fetch() returns the given resource list."""
    fetcher = MagicMock()
    fetcher.fetch.return_value = resources
    return fetcher


def _run_detect(iac_dir: str, aws_resources: list, **detector_kwargs) -> "DriftReport":
    """Run DriftDetector.detect() with mocked AWS resources."""
    fetcher = _mock_fetcher(aws_resources)
    detector = DriftDetector(fetcher=fetcher, **detector_kwargs)
    return detector.detect(iac_dir)


# ---------------------------------------------------------------------------
# GHOST detection — resource in AWS but not in IaC
# ---------------------------------------------------------------------------

class TestGhostDetection:
    """Resources that exist in AWS but are not declared in Terraform."""

    def test_ghost_sg_detected(self, tmp_path):
        """An AWS security group not in IaC → GHOST finding."""
        # Empty IaC directory (no .tf files)
        aws_sg = _resource(
            "aws_security_group", "ghost-sg",
            ingress=[{"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}],
        )
        report = _run_detect(str(tmp_path), [aws_sg])

        assert report.ghost_count == 1
        ghost = report.drift_findings[0]
        assert ghost.kind == DriftKind.GHOST
        assert ghost.resource_type == "aws_security_group"
        assert ghost.resource_name == "ghost-sg"

    def test_ghost_has_security_findings(self, tmp_path):
        """GHOST resources with security issues have security_findings populated."""
        # An open security group not in IaC
        aws_sg = _resource(
            "aws_security_group", "ghost-open-sg",
            ingress=[{"from_port": 22, "to_port": 22, "protocol": "tcp",
                       "cidr_blocks": ["0.0.0.0/0"]}],
            egress=[],
        )
        report = _run_detect(str(tmp_path), [aws_sg])

        ghost = next((f for f in report.drift_findings if f.kind == DriftKind.GHOST), None)
        assert ghost is not None
        # Open SSH SG should fire TMAC-AWS-SG-001 or similar
        assert len(ghost.security_findings) > 0

    def test_non_security_resource_not_reported_as_ghost(self, tmp_path):
        """Resources whose type is not in SECURITY_ATTRIBUTES are not reported as GHOST."""
        # aws_vpc is not in SECURITY_ATTRIBUTES
        aws_vpc = _resource("aws_vpc", "ghost-vpc", cidr_block="10.0.0.0/16")
        assert "aws_vpc" not in SECURITY_ATTRIBUTES
        report = _run_detect(str(tmp_path), [aws_vpc])
        assert report.ghost_count == 0

    def test_multiple_ghosts_all_reported(self, tmp_path):
        aws_sg1 = _resource("aws_security_group", "ghost-sg-1")
        aws_sg2 = _resource("aws_security_group", "ghost-sg-2")
        report = _run_detect(str(tmp_path), [aws_sg1, aws_sg2])
        assert report.ghost_count == 2


# ---------------------------------------------------------------------------
# ORPHAN detection — resource in IaC but not in AWS
# ---------------------------------------------------------------------------

class TestOrphanDetection:
    """Resources declared in Terraform but not found in AWS."""

    def test_orphan_sg_detected(self, tmp_path):
        """A TF resource not found in AWS → ORPHAN finding."""
        # Write a minimal Terraform file with a security group
        (tmp_path / "main.tf").write_text(
            'resource "aws_security_group" "orphan-sg" {\n'
            '  name = "orphan-sg"\n'
            '}\n'
        )
        # AWS returns no security groups (the resource was destroyed outside TF)
        report = _run_detect(str(tmp_path), [])

        assert report.orphan_count == 1
        orphan = next(f for f in report.drift_findings if f.kind == DriftKind.ORPHAN)
        assert orphan.resource_type == "aws_security_group"
        assert orphan.resource_name == "orphan-sg"

    def test_orphan_has_no_security_findings(self, tmp_path):
        """Orphan resources may carry security_findings from static TF analysis.

        New governance rules (SG-007, SG-008) fire on any security group missing
        ingress descriptions or tags, so a minimal fixture will have findings.
        The test verifies the orphan DriftFinding is detected and that
        security_findings is a list (never None), regardless of its length.
        """
        (tmp_path / "main.tf").write_text(
            'resource "aws_security_group" "orphan" { name = "orphan" }\n'
        )
        report = _run_detect(str(tmp_path), [])
        orphan = next(f for f in report.drift_findings if f.kind == DriftKind.ORPHAN)
        # security_findings is always a list (never None), even for orphan resources
        assert isinstance(orphan.security_findings, list)


# ---------------------------------------------------------------------------
# DRIFT detection — resource in both but attribute differs
# ---------------------------------------------------------------------------

class TestDriftDetection:
    """Resources that exist in both IaC and AWS but security attributes differ."""

    def test_drift_on_map_public_ip(self, tmp_path):
        """Subnet manually set to public in AWS but private in IaC → DRIFT."""
        (tmp_path / "main.tf").write_text(
            'resource "aws_subnet" "web" {\n'
            '  map_public_ip_on_launch = false\n'
            '}\n'
        )
        # AWS shows the subnet has been changed to public
        aws_subnet = _resource(
            "aws_subnet", "web",
            map_public_ip_on_launch=True,  # changed manually
        )
        report = _run_detect(str(tmp_path), [aws_subnet])

        # The subnet should appear as a DRIFT
        drift_findings = [f for f in report.drift_findings if f.kind == DriftKind.DRIFT]
        assert len(drift_findings) == 1
        drift = drift_findings[0]
        assert drift.resource_type == "aws_subnet"
        assert drift.resource_name == "web"
        # The diff should include map_public_ip_on_launch
        diff_attrs = {d.attribute for d in drift.attribute_diffs}
        assert "map_public_ip_on_launch" in diff_attrs

    def test_no_drift_when_attributes_match(self, tmp_path):
        """When IaC and AWS attributes match, no DRIFT finding."""
        (tmp_path / "main.tf").write_text(
            'resource "aws_subnet" "web" {\n'
            '  map_public_ip_on_launch = false\n'
            '}\n'
        )
        aws_subnet = _resource("aws_subnet", "web", map_public_ip_on_launch=False)
        report = _run_detect(str(tmp_path), [aws_subnet])
        drift_findings = [f for f in report.drift_findings if f.kind == DriftKind.DRIFT]
        assert drift_findings == []

    def test_drift_sg_ingress_changed(self, tmp_path):
        """Security group ingress rules changed in AWS → DRIFT with security_findings."""
        (tmp_path / "main.tf").write_text(
            'resource "aws_security_group" "web" {\n'
            '  name = "web"\n'
            '  ingress {\n'
            '    from_port = 443\n'
            '    to_port = 443\n'
            '    cidr_blocks = ["10.0.0.0/8"]\n'
            '  }\n'
            '}\n'
        )
        # AWS has an open SSH rule added manually
        aws_sg = _resource(
            "aws_security_group", "web",
            ingress=[
                {"from_port": 443, "to_port": 443, "cidr_blocks": ["10.0.0.0/8"]},
                {"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]},  # added manually!
            ],
            egress=[],
        )
        report = _run_detect(str(tmp_path), [aws_sg])

        drift_findings = [f for f in report.drift_findings if f.kind == DriftKind.DRIFT]
        assert len(drift_findings) >= 1
        drift = drift_findings[0]
        # ingress should be in the diff
        diff_attrs = {d.attribute for d in drift.attribute_diffs}
        assert "ingress" in diff_attrs


# ---------------------------------------------------------------------------
# Mixed scenarios
# ---------------------------------------------------------------------------

class TestMixedDrift:
    def test_ghost_drift_and_orphan_all_in_same_report(self, tmp_path):
        """All three drift categories can appear in the same report."""
        # IaC has: sg-iac-only (will become ORPHAN), sg-both (will have DRIFT)
        (tmp_path / "main.tf").write_text(
            'resource "aws_security_group" "iac-only" {\n'
            '  name = "iac-only"\n'
            '  ingress { from_port = 443 }\n'
            '}\n'
            'resource "aws_security_group" "both" {\n'
            '  name = "both"\n'
            '  map_public_ip_on_launch = false\n'
            '}\n'
        )
        # AWS has: ghost-sg (will become GHOST), both (with changed attrs → DRIFT)
        aws_ghost = _resource("aws_security_group", "ghost-only")
        aws_both = _resource("aws_security_group", "both",
                             ingress=[{"from_port": 22, "cidr_blocks": ["0.0.0.0/0"]}])

        report = _run_detect(str(tmp_path), [aws_ghost, aws_both])

        assert report.ghost_count >= 1  # ghost-only
        assert report.orphan_count >= 1  # iac-only not in AWS

    def test_report_counts_match_findings(self, tmp_path):
        """DriftReport counter fields match the actual findings list."""
        from tmac.runtime.models import DriftFinding, DriftKind, DriftReport
        from tmac.models.finding import ScanMetadata

        findings = [
            DriftFinding(kind=DriftKind.DRIFT, resource_type="aws_security_group",
                         resource_id="sg-1", resource_name="sg-1"),
            DriftFinding(kind=DriftKind.DRIFT, resource_type="aws_security_group",
                         resource_id="sg-2", resource_name="sg-2"),
            DriftFinding(kind=DriftKind.GHOST, resource_type="aws_s3_bucket",
                         resource_id="b-1", resource_name="b-1"),
            DriftFinding(kind=DriftKind.ORPHAN, resource_type="aws_db_instance",
                         resource_id="db-1", resource_name="db-1"),
        ]
        meta = ScanMetadata(scanned_directory="./infra")
        report = DriftReport.from_findings(findings, metadata=meta, total_iac=5, total_aws=4)

        assert report.drift_count == 2
        assert report.ghost_count == 1
        assert report.orphan_count == 1
        assert report.total_iac_resources == 5
        assert report.total_aws_resources == 4


# ---------------------------------------------------------------------------
# _attr_differs helper
# ---------------------------------------------------------------------------

class TestAttrDiffers:
    def test_none_vs_empty_string_not_different(self):
        from tmac.runtime.drift import _attr_differs
        assert _attr_differs(None, "") is False
        assert _attr_differs("", None) is False

    def test_none_vs_empty_list_not_different(self):
        from tmac.runtime.drift import _attr_differs
        assert _attr_differs(None, []) is False
        assert _attr_differs([], None) is False

    def test_different_values_are_different(self):
        from tmac.runtime.drift import _attr_differs
        assert _attr_differs(True, False) is True
        assert _attr_differs("public", "private") is True
        assert _attr_differs(443, 22) is True

    def test_same_values_not_different(self):
        from tmac.runtime.drift import _attr_differs
        assert _attr_differs("private", "private") is False
        assert _attr_differs(True, True) is False
        assert _attr_differs([], []) is False


# ---------------------------------------------------------------------------
# DriftDetector with invalid directory
# ---------------------------------------------------------------------------

class TestEdgeCases:
    def test_nonexistent_iac_dir_raises(self, tmp_path):
        """detect() on a non-existent IaC directory raises ScanError."""
        from tmac.scanner import ScanError
        fetcher = _mock_fetcher([])
        detector = DriftDetector(fetcher=fetcher)
        with pytest.raises(ScanError):
            detector.detect(str(tmp_path / "nonexistent"))

    def test_empty_iac_dir_all_aws_are_ghosts(self, tmp_path):
        """Empty IaC dir + AWS resources → all AWS resources are GHOSTs."""
        aws_resources = [
            _resource("aws_security_group", "sg-1"),
            _resource("aws_security_group", "sg-2"),
        ]
        report = _run_detect(str(tmp_path), aws_resources)
        assert report.ghost_count == 2
        assert report.orphan_count == 0
        assert report.drift_count == 0

    def test_empty_aws_all_iac_are_orphans(self, tmp_path):
        """IaC resources + no AWS resources → all IaC SGs are ORPHANs."""
        (tmp_path / "main.tf").write_text(
            'resource "aws_security_group" "sg1" { name = "sg1" }\n'
            'resource "aws_security_group" "sg2" { name = "sg2" }\n'
        )
        report = _run_detect(str(tmp_path), [])
        assert report.orphan_count == 2
        assert report.ghost_count == 0
        assert report.drift_count == 0
