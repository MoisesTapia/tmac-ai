"""Tests for CloudFormationParser — parsing, ignore map, and scanner integration.

Covers the bug fixed in wave 7: get_ignore_map() was accessing r.ignored_rules
(a non-existent field on ResourceModel) instead of r.attributes['_tmac_ignore'],
causing AttributeError on every CFN file.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from tmac.parsers.cloudformation import CloudFormationParser
from tmac.parsers.base import ParseError
from tmac.models.resource import ResourceModel


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_cfn_yaml(tmp_path: Path, resources: dict, name: str = "template.yaml") -> Path:
    """Write a minimal CFN YAML template and return its path."""
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
    }
    p = tmp_path / name
    p.write_text(yaml.dump(template))
    return p


def _write_cfn_json(tmp_path: Path, resources: dict, name: str = "template.json") -> Path:
    """Write a minimal CFN JSON template and return its path."""
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
    }
    p = tmp_path / name
    p.write_text(json.dumps(template))
    return p


def _s3_resource(name: str = "MyBucket", **extra_props) -> dict:
    return {
        name: {
            "Type": "AWS::S3::Bucket",
            "Properties": {"BucketName": "my-bucket", **extra_props},
        }
    }


# ---------------------------------------------------------------------------
# can_parse()
# ---------------------------------------------------------------------------

class TestCanParse:
    def test_cfn_yaml_recognized(self, tmp_path):
        p = _write_cfn_yaml(tmp_path, _s3_resource())
        assert CloudFormationParser().can_parse(str(p)) is True

    def test_cfn_json_recognized(self, tmp_path):
        p = _write_cfn_json(tmp_path, _s3_resource())
        assert CloudFormationParser().can_parse(str(p)) is True

    def test_non_cfn_yaml_rejected(self, tmp_path):
        p = tmp_path / "k8s.yaml"
        p.write_text("apiVersion: apps/v1\nkind: Deployment\n")
        assert CloudFormationParser().can_parse(str(p)) is False

    def test_package_json_rejected(self, tmp_path):
        p = tmp_path / "package.json"
        p.write_text('{"name": "test", "version": "1.0.0"}')
        assert CloudFormationParser().can_parse(str(p)) is False

    def test_missing_file_returns_false(self, tmp_path):
        assert CloudFormationParser().can_parse(str(tmp_path / "nonexistent.yaml")) is False


# ---------------------------------------------------------------------------
# parse() / parse_strict()
# ---------------------------------------------------------------------------

class TestParse:
    def test_parses_single_yaml_resource(self, tmp_path):
        p = _write_cfn_yaml(tmp_path, _s3_resource("Bucket1"))
        resources = CloudFormationParser().parse(str(p))
        assert len(resources) == 1
        r = resources[0]
        assert r.resource_type == "AWS::S3::Bucket"
        assert r.name == "Bucket1"
        assert r.source_file == str(p)

    def test_parses_single_json_resource(self, tmp_path):
        p = _write_cfn_json(tmp_path, _s3_resource("Bucket1"))
        resources = CloudFormationParser().parse(str(p))
        assert len(resources) == 1
        assert resources[0].resource_type == "AWS::S3::Bucket"

    def test_parses_multiple_resources(self, tmp_path):
        resources_dict = {
            "Bucket1": {"Type": "AWS::S3::Bucket", "Properties": {}},
            "Bucket2": {"Type": "AWS::S3::Bucket", "Properties": {}},
            "RdsInstance": {"Type": "AWS::RDS::DBInstance", "Properties": {}},
        }
        p = _write_cfn_yaml(tmp_path, resources_dict)
        resources = CloudFormationParser().parse(str(p))
        assert len(resources) == 3
        types = {r.resource_type for r in resources}
        assert "AWS::S3::Bucket" in types
        assert "AWS::RDS::DBInstance" in types

    def test_parse_stores_properties_in_attributes(self, tmp_path):
        resources_dict = {
            "Bucket": {
                "Type": "AWS::S3::Bucket",
                "Properties": {
                    "AccessControl": "PublicRead",
                    "BucketName": "my-public-bucket",
                },
            }
        }
        p = _write_cfn_yaml(tmp_path, resources_dict)
        resources = CloudFormationParser().parse(str(p))
        assert resources[0].attributes.get("AccessControl") == "PublicRead"
        assert resources[0].attributes.get("BucketName") == "my-public-bucket"

    def test_parse_returns_empty_on_missing_file(self, tmp_path):
        resources = CloudFormationParser().parse(str(tmp_path / "missing.yaml"))
        assert resources == []

    def test_parse_strict_raises_on_invalid_yaml(self, tmp_path):
        p = tmp_path / "bad.yaml"
        p.write_text("AWSTemplateFormatVersion: 2010-09-09\nResources:\n  - invalid")
        with pytest.raises(ParseError):
            CloudFormationParser().parse_strict(str(p))

    def test_parse_returns_empty_on_no_resources_section(self, tmp_path):
        p = tmp_path / "no_resources.yaml"
        p.write_text("AWSTemplateFormatVersion: 2010-09-09\nDescription: empty\n")
        resources = CloudFormationParser().parse(str(p))
        assert resources == []

    def test_cfn_ref_intrinsic_stored_as_dict(self, tmp_path):
        """CFN !Ref is normalized to {"Ref": "..."} and stored in attributes."""
        p = tmp_path / "ref.yaml"
        p.write_text(
            "AWSTemplateFormatVersion: '2010-09-09'\n"
            "Resources:\n"
            "  Bucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      BucketName: !Sub '${AWS::StackName}-bucket'\n"
        )
        resources = CloudFormationParser().parse(str(p))
        assert len(resources) == 1
        # BucketName is a deploy-time value — stored as a dict intrinsic
        bucket_name = resources[0].attributes.get("BucketName")
        assert isinstance(bucket_name, dict)  # {"Sub": "${AWS::StackName}-bucket"}

    def test_line_number_recorded(self, tmp_path):
        p = _write_cfn_yaml(tmp_path, {"Bucket": {"Type": "AWS::S3::Bucket", "Properties": {}}})
        resources = CloudFormationParser().parse(str(p))
        assert resources[0].line_number > 0


# ---------------------------------------------------------------------------
# get_ignore_map() — THE CRITICAL FIX (wave 7 audit)
# ---------------------------------------------------------------------------

class TestGetIgnoreMap:
    """Tests for CloudFormationParser.get_ignore_map() — was broken before wave 7 fix.

    Before the fix: accessed r.ignored_rules (non-existent on ResourceModel),
    raising AttributeError for EVERY CFN file.
    After the fix: reads from r.attributes['_tmac_ignore'] — same as K8s/Bicep/Compose.
    """

    def test_no_ignores_returns_empty_dict(self, tmp_path):
        """get_ignore_map on a template with NO tmac:ignore returns {}."""
        p = _write_cfn_yaml(tmp_path, {"Bucket": {"Type": "AWS::S3::Bucket", "Properties": {}}})
        result = CloudFormationParser().get_ignore_map(str(p))
        assert result == {}

    def test_comment_ignore_all_rules(self, tmp_path):
        """# tmac:ignore comment suppresses all rules for the resource."""
        p = tmp_path / "template.yaml"
        p.write_text(
            "AWSTemplateFormatVersion: '2010-09-09'\n"
            "Resources:\n"
            "  # tmac:ignore\n"
            "  PublicBucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      AccessControl: PublicRead\n"
        )
        result = CloudFormationParser().get_ignore_map(str(p))
        assert "PublicBucket" in result
        assert result["PublicBucket"] == ["*"]

    def test_comment_ignore_specific_rule(self, tmp_path):
        """# tmac:ignore[RULE-ID] suppresses only the specified rule."""
        p = tmp_path / "template.yaml"
        p.write_text(
            "AWSTemplateFormatVersion: '2010-09-09'\n"
            "Resources:\n"
            "  # tmac:ignore[TMAC-CFN-S3-001]\n"
            "  Bucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      AccessControl: PublicRead\n"
        )
        result = CloudFormationParser().get_ignore_map(str(p))
        assert "Bucket" in result
        assert "TMAC-CFN-S3-001" in result["Bucket"]
        assert "*" not in result["Bucket"]

    def test_inline_comment_ignore(self, tmp_path):
        """tmac:ignore inline on the resource line also works."""
        p = tmp_path / "template.yaml"
        p.write_text(
            "AWSTemplateFormatVersion: '2010-09-09'\n"
            "Resources:\n"
            "  Bucket: # tmac:ignore\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      AccessControl: PublicRead\n"
        )
        result = CloudFormationParser().get_ignore_map(str(p))
        assert "Bucket" in result
        assert result["Bucket"] == ["*"]

    def test_metadata_ignore(self, tmp_path):
        """Metadata: {tmac: {ignore: [...]}} also creates an ignore entry."""
        p = tmp_path / "template.yaml"
        p.write_text(
            "AWSTemplateFormatVersion: '2010-09-09'\n"
            "Resources:\n"
            "  Bucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Metadata:\n"
            "      tmac:\n"
            "        ignore:\n"
            "          - TMAC-CFN-S3-001\n"
            "          - TMAC-CFN-S3-002\n"
            "    Properties:\n"
            "      AccessControl: PublicRead\n"
        )
        result = CloudFormationParser().get_ignore_map(str(p))
        assert "Bucket" in result
        assert "TMAC-CFN-S3-001" in result["Bucket"]
        assert "TMAC-CFN-S3-002" in result["Bucket"]

    def test_non_ignored_resource_not_in_map(self, tmp_path):
        """Resources without ignore annotations are NOT in the ignore map."""
        p = tmp_path / "template.yaml"
        p.write_text(
            "AWSTemplateFormatVersion: '2010-09-09'\n"
            "Resources:\n"
            "  # tmac:ignore\n"
            "  IgnoredBucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties: {}\n"
            "  NormalBucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties: {}\n"
        )
        result = CloudFormationParser().get_ignore_map(str(p))
        assert "IgnoredBucket" in result
        assert "NormalBucket" not in result

    def test_missing_file_returns_empty_dict(self, tmp_path):
        """get_ignore_map on a missing file returns {} (not an exception)."""
        result = CloudFormationParser().get_ignore_map(str(tmp_path / "missing.yaml"))
        assert result == {}

    def test_json_template_no_ignores(self, tmp_path):
        """JSON templates don't support # tmac:ignore (no comment syntax) — returns {}."""
        p = _write_cfn_json(tmp_path, {"Bucket": {"Type": "AWS::S3::Bucket", "Properties": {}}})
        result = CloudFormationParser().get_ignore_map(str(p))
        assert result == {}


# ---------------------------------------------------------------------------
# Scanner integration with CFN ignore map
# ---------------------------------------------------------------------------

class TestScannerWithCfnIgnoreMap:
    """Verify that tmac cfn respects # tmac:ignore in CloudFormation templates."""

    def test_ignore_suppresses_finding_in_full_scan(self, tmp_path):
        """When a resource has # tmac:ignore, no findings are produced for it."""
        from tmac.scanner import Scanner

        p = tmp_path / "template.yaml"
        p.write_text(
            "AWSTemplateFormatVersion: '2010-09-09'\n"
            "Resources:\n"
            "  # tmac:ignore\n"
            "  PublicBucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      AccessControl: PublicRead\n"
        )
        result = Scanner(parser=CloudFormationParser()).run_scan(directory=str(tmp_path))
        # The PublicBucket would normally fire rules (PublicRead is insecure)
        # but tmac:ignore suppresses all findings for it
        public_findings = [f for f in result.findings if f.resource_name == "PublicBucket"]
        assert public_findings == [], (
            f"Expected no findings for PublicBucket (tmac:ignore), got: {[f.rule_id for f in public_findings]}"
        )

    def test_non_ignored_resource_still_produces_findings(self, tmp_path):
        """Resources without # tmac:ignore still produce findings."""
        from tmac.scanner import Scanner

        p = tmp_path / "template.yaml"
        p.write_text(
            "AWSTemplateFormatVersion: '2010-09-09'\n"
            "Resources:\n"
            "  # tmac:ignore\n"
            "  IgnoredBucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      AccessControl: PublicRead\n"
            "  NormalBucket:\n"
            "    Type: AWS::S3::Bucket\n"
            "    Properties:\n"
            "      AccessControl: PublicRead\n"
        )
        result = Scanner(parser=CloudFormationParser()).run_scan(directory=str(tmp_path))
        ignored_findings = [f for f in result.findings if f.resource_name == "IgnoredBucket"]
        normal_findings = [f for f in result.findings if f.resource_name == "NormalBucket"]
        assert ignored_findings == []
        assert len(normal_findings) > 0

    def test_specific_rule_ignore_suppresses_only_that_rule(self, tmp_path):
        """# tmac:ignore[RULE-ID] suppresses only the specified rule."""
        from tmac.scanner import Scanner

        # Find the first CFN S3 public access rule ID
        from tmac.engine.rule_loader import RuleLoader
        cfn_s3_rules = [r for r in RuleLoader().load_rules()
                        if r.id.startswith("TMAC-CFN-") and "s3" in r.resource_type.lower()]
        if not cfn_s3_rules:
            pytest.skip("No CFN S3 rules found — skipping specific rule ignore test")

        rule_to_ignore = cfn_s3_rules[0].id

        p = tmp_path / "template.yaml"
        p.write_text(
            f"AWSTemplateFormatVersion: '2010-09-09'\n"
            f"Resources:\n"
            f"  # tmac:ignore[{rule_to_ignore}]\n"
            f"  Bucket:\n"
            f"    Type: AWS::S3::Bucket\n"
            f"    Properties:\n"
            f"      AccessControl: PublicRead\n"
        )
        result = Scanner(parser=CloudFormationParser()).run_scan(directory=str(tmp_path))
        ignored_rule_findings = [f for f in result.findings
                                  if f.resource_name == "Bucket" and f.rule_id == rule_to_ignore]
        assert ignored_rule_findings == [], (
            f"Rule {rule_to_ignore} should be suppressed by tmac:ignore but still fires"
        )
