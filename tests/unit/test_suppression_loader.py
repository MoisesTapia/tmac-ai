"""Tests for suppression_loader.py and scanner+CLI suppression integration.

Covers:
- load_suppressions() — all file-loading paths
- _resolve_suppressions_file() — file resolution priority
- find_suppression() — query helper
- Scanner.run_scan() with active suppressions
- CLI output showing suppressed count
- ScanResult.suppressed_findings contents

Target coverage: 96%+ of suppression_loader.py
"""
from __future__ import annotations

import datetime
import os
import textwrap
from pathlib import Path

import pytest
import yaml

from tmac.models.suppression import SuppressionEntry
from tmac.suppression_loader import (
    DEFAULT_FILENAME,
    _resolve_suppressions_file,
    find_suppression,
    load_suppressions,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _past(days: int = 30) -> str:
    return (datetime.date.today() - datetime.timedelta(days=days)).isoformat()


def _future(days: int = 180) -> str:
    return (datetime.date.today() + datetime.timedelta(days=days)).isoformat()


def _write_suppressions(tmp_path: Path, suppressions: list, version: str = "1.0") -> Path:
    """Write a .tmac-suppressions.yaml file and return its path."""
    p = tmp_path / DEFAULT_FILENAME
    p.write_text(
        yaml.dump({"version": version, "suppressions": suppressions}),
        encoding="utf-8",
    )
    return p


def _valid_entry(**overrides) -> dict:
    """Return a valid suppression entry dict."""
    defaults = {
        "rule_id":    "TMAC-AWS-S3-001",
        "resource":   "aws_s3_bucket.logs",
        "date":       "2026-12-28",
        "authorizer": "john.doe@company.com",
        "stride":     "Information Disclosure",
        "comments":   "Internal bucket — not reachable from internet.",
        "service":    "logging",
    }
    defaults.update(overrides)
    return defaults


# ---------------------------------------------------------------------------
# 1. _resolve_suppressions_file()
# ---------------------------------------------------------------------------

class TestResolveSuppressionsFile:
    def test_no_file_anywhere_returns_none(self, tmp_path, monkeypatch):
        """When no suppression file exists in any location, returns None."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        result = _resolve_suppressions_file(str(tmp_path), "")
        assert result is None

    def test_default_file_found_in_directory(self, tmp_path, monkeypatch):
        """Default .tmac-suppressions.yaml in the scan directory is found."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        f = tmp_path / DEFAULT_FILENAME
        f.write_text("version: '1.0'\nsuppressions: []\n")
        result = _resolve_suppressions_file(str(tmp_path), "")
        assert result == f

    def test_env_var_override_valid_file(self, tmp_path, monkeypatch):
        """TMAC_SUPPRESSIONS_FILE env var pointing to existing file wins over default."""
        custom = tmp_path / "custom-suppressions.yaml"
        custom.write_text("version: '1.0'\nsuppressions: []\n")
        monkeypatch.setenv("TMAC_SUPPRESSIONS_FILE", str(custom))
        result = _resolve_suppressions_file(str(tmp_path), "")
        assert result == custom

    def test_env_var_override_missing_file_logs_and_falls_back(
        self, tmp_path, monkeypatch, caplog
    ):
        """TMAC_SUPPRESSIONS_FILE pointing to missing file logs warning and falls back."""
        monkeypatch.setenv("TMAC_SUPPRESSIONS_FILE", "/nonexistent/path/sup.yaml")
        # No default file either
        import logging
        with caplog.at_level(logging.WARNING, logger="tmac.suppression_loader"):
            result = _resolve_suppressions_file(str(tmp_path), "")
        assert result is None
        assert "TMAC_SUPPRESSIONS_FILE" in caplog.text

    def test_config_override_valid_file(self, tmp_path, monkeypatch):
        """config_override pointing to existing file is used."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        custom = tmp_path / "my-suppressions.yaml"
        custom.write_text("version: '1.0'\nsuppressions: []\n")
        result = _resolve_suppressions_file(str(tmp_path), str(custom))
        assert result == custom

    def test_config_override_missing_file_logs_and_falls_back(
        self, tmp_path, monkeypatch, caplog
    ):
        """config_override pointing to missing file logs warning."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        import logging
        with caplog.at_level(logging.WARNING, logger="tmac.suppression_loader"):
            result = _resolve_suppressions_file(str(tmp_path), "/nonexistent/sup.yaml")
        assert result is None
        assert "config suppressions_file" in caplog.text

    def test_env_var_takes_priority_over_config_override(self, tmp_path, monkeypatch):
        """Env var beats config_override when both point to valid files."""
        env_file = tmp_path / "env-sup.yaml"
        env_file.write_text("version: '1.0'\nsuppressions: []\n")
        cfg_file = tmp_path / "cfg-sup.yaml"
        cfg_file.write_text("version: '1.0'\nsuppressions: []\n")
        monkeypatch.setenv("TMAC_SUPPRESSIONS_FILE", str(env_file))
        result = _resolve_suppressions_file(str(tmp_path), str(cfg_file))
        assert result == env_file

    def test_env_var_whitespace_only_ignored(self, tmp_path, monkeypatch):
        """TMAC_SUPPRESSIONS_FILE='   ' (whitespace only) is treated as not set."""
        monkeypatch.setenv("TMAC_SUPPRESSIONS_FILE", "   ")
        result = _resolve_suppressions_file(str(tmp_path), "")
        assert result is None


# ---------------------------------------------------------------------------
# 2. load_suppressions() — file loading
# ---------------------------------------------------------------------------

class TestLoadSuppressionsFileHandling:
    def test_no_file_returns_empty_list(self, tmp_path, monkeypatch):
        """When no suppression file exists, returns empty list (not an error)."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        result = load_suppressions(str(tmp_path))
        assert result == []

    def test_empty_yaml_file_returns_empty(self, tmp_path):
        """Empty YAML file (None after parsing) returns empty list."""
        (tmp_path / DEFAULT_FILENAME).write_text("")
        result = load_suppressions(str(tmp_path))
        assert result == []

    def test_yaml_with_empty_suppressions_key(self, tmp_path):
        """suppressions: [] returns empty list."""
        (tmp_path / DEFAULT_FILENAME).write_text("version: '1.0'\nsuppressions: []\n")
        result = load_suppressions(str(tmp_path))
        assert result == []

    def test_corrupt_yaml_returns_empty(self, tmp_path):
        """Malformed YAML returns empty list (never raises)."""
        (tmp_path / DEFAULT_FILENAME).write_text("{{{{ invalid yaml :::::")
        result = load_suppressions(str(tmp_path))
        assert result == []

    def test_corrupt_yaml_logs_warning(self, tmp_path, caplog):
        """Malformed YAML logs a WARNING."""
        (tmp_path / DEFAULT_FILENAME).write_text("{{{{ invalid :::::")
        import logging
        with caplog.at_level(logging.WARNING, logger="tmac.suppression_loader"):
            load_suppressions(str(tmp_path))
        assert "failed to load" in caplog.text

    def test_non_mapping_yaml_returns_empty(self, tmp_path):
        """YAML that is a list (not a mapping) returns empty list."""
        (tmp_path / DEFAULT_FILENAME).write_text("- item1\n- item2\n")
        result = load_suppressions(str(tmp_path))
        assert result == []

    def test_non_mapping_yaml_logs_warning(self, tmp_path, caplog):
        (tmp_path / DEFAULT_FILENAME).write_text("- item1\n- item2\n")
        import logging
        with caplog.at_level(logging.WARNING, logger="tmac.suppression_loader"):
            load_suppressions(str(tmp_path))
        assert "not a YAML mapping" in caplog.text

    def test_missing_suppressions_key_returns_empty(self, tmp_path):
        """YAML with no 'suppressions' key returns empty list."""
        (tmp_path / DEFAULT_FILENAME).write_text("version: '1.0'\nother_key: value\n")
        result = load_suppressions(str(tmp_path))
        assert result == []

    def test_suppressions_not_a_list_returns_empty(self, tmp_path):
        """'suppressions' key is a dict, not a list → returns empty list."""
        (tmp_path / DEFAULT_FILENAME).write_text("version: '1.0'\nsuppressions:\n  key: value\n")
        result = load_suppressions(str(tmp_path))
        assert result == []

    def test_suppressions_not_list_logs_warning(self, tmp_path, caplog):
        (tmp_path / DEFAULT_FILENAME).write_text("version: '1.0'\nsuppressions:\n  key: value\n")
        import logging
        with caplog.at_level(logging.WARNING, logger="tmac.suppression_loader"):
            load_suppressions(str(tmp_path))
        assert "not a list" in caplog.text


# ---------------------------------------------------------------------------
# 3. load_suppressions() — entry parsing
# ---------------------------------------------------------------------------

class TestLoadSuppressionsEntryParsing:
    def test_valid_single_entry(self, tmp_path):
        """Single valid entry is loaded correctly."""
        _write_suppressions(tmp_path, [_valid_entry()])
        result = load_suppressions(str(tmp_path))
        assert len(result) == 1
        assert result[0].rule_id == "TMAC-AWS-S3-001"
        assert result[0].authorizer == "john.doe@company.com"

    def test_valid_multiple_entries(self, tmp_path):
        """Multiple valid entries are all loaded."""
        entries = [
            _valid_entry(rule_id="TMAC-AWS-S3-001"),
            _valid_entry(rule_id="TMAC-AWS-EC2-001"),
            _valid_entry(rule_id="TMAC-AWS-IAM-001"),
        ]
        _write_suppressions(tmp_path, entries)
        result = load_suppressions(str(tmp_path))
        assert len(result) == 3
        assert {e.rule_id for e in result} == {
            "TMAC-AWS-S3-001", "TMAC-AWS-EC2-001", "TMAC-AWS-IAM-001"
        }

    def test_entry_with_explicit_id(self, tmp_path):
        """Explicit ID in YAML is preserved."""
        entry = _valid_entry()
        entry["id"] = "CUSTOM-001"
        _write_suppressions(tmp_path, [entry])
        result = load_suppressions(str(tmp_path))
        assert result[0].id == "CUSTOM-001"

    def test_entry_without_id_gets_auto_id(self, tmp_path):
        """Entry without ID field gets an auto-generated SUP-XXXXXXXX ID."""
        _write_suppressions(tmp_path, [_valid_entry()])
        result = load_suppressions(str(tmp_path))
        assert result[0].id.startswith("SUP-")

    def test_invalid_entry_missing_authorizer_skipped(self, tmp_path):
        """Entry missing 'authorizer' is skipped (validation error)."""
        entry = _valid_entry()
        del entry["authorizer"]
        _write_suppressions(tmp_path, [entry])
        result = load_suppressions(str(tmp_path))
        assert result == []

    def test_invalid_entry_logs_warning(self, tmp_path, caplog):
        """Invalid entry logs a WARNING with the entry ID."""
        entry = _valid_entry()
        entry["id"] = "BAD-001"
        del entry["comments"]
        _write_suppressions(tmp_path, [entry])
        import logging
        with caplog.at_level(logging.WARNING, logger="tmac.suppression_loader"):
            load_suppressions(str(tmp_path))
        assert "BAD-001" in caplog.text or "invalid suppression" in caplog.text

    def test_non_dict_entry_skipped(self, tmp_path):
        """List item that is not a dict (e.g. a string) is skipped."""
        p = tmp_path / DEFAULT_FILENAME
        p.write_text("version: '1.0'\nsuppressions:\n  - 'just a string'\n  - null\n")
        result = load_suppressions(str(tmp_path))
        assert result == []

    def test_non_dict_entry_logs_warning(self, tmp_path, caplog):
        p = tmp_path / DEFAULT_FILENAME
        p.write_text("version: '1.0'\nsuppressions:\n  - 'not a dict'\n")
        import logging
        with caplog.at_level(logging.WARNING, logger="tmac.suppression_loader"):
            load_suppressions(str(tmp_path))
        assert "not a mapping" in caplog.text

    def test_mixed_valid_and_invalid_loads_valid_only(self, tmp_path):
        """2 valid + 1 invalid → 2 loaded."""
        invalid = _valid_entry()
        del invalid["comments"]  # missing required field
        entries = [_valid_entry(rule_id="TMAC-AWS-S3-001"), invalid, _valid_entry(rule_id="TMAC-AWS-EC2-001")]
        _write_suppressions(tmp_path, entries)
        result = load_suppressions(str(tmp_path))
        assert len(result) == 2

    def test_skipped_entries_log_summary_warning(self, tmp_path, caplog):
        """When entries are skipped, a summary WARNING is logged."""
        invalid = _valid_entry()
        del invalid["authorizer"]
        _write_suppressions(tmp_path, [invalid])
        import logging
        with caplog.at_level(logging.WARNING, logger="tmac.suppression_loader"):
            load_suppressions(str(tmp_path))
        # Either the per-entry warning or the summary should mention counts/issues
        assert caplog.text  # something was warned


# ---------------------------------------------------------------------------
# 4. load_suppressions() — expiry handling
# ---------------------------------------------------------------------------

class TestLoadSuppressionsExpiry:
    def test_expired_entry_excluded(self, tmp_path):
        """Expired suppression is NOT returned (finding is restored)."""
        expired = _valid_entry(expires=_past())
        _write_suppressions(tmp_path, [expired])
        result = load_suppressions(str(tmp_path))
        assert result == []

    def test_expired_entry_logs_warning(self, tmp_path, caplog):
        """Expired suppression logs a WARNING about the finding reappearing."""
        expired = _valid_entry(expires=_past())
        _write_suppressions(tmp_path, [expired])
        import logging
        with caplog.at_level(logging.WARNING, logger="tmac.suppression_loader"):
            load_suppressions(str(tmp_path))
        assert "expired" in caplog.text.lower()

    def test_non_expired_entry_included(self, tmp_path):
        """Non-expired suppression IS returned."""
        active = _valid_entry(expires=_future())
        _write_suppressions(tmp_path, [active])
        result = load_suppressions(str(tmp_path))
        assert len(result) == 1

    def test_mixed_active_and_expired(self, tmp_path):
        """2 active + 1 expired → 2 returned."""
        entries = [
            _valid_entry(rule_id="TMAC-AWS-S3-001", expires=_future()),
            _valid_entry(rule_id="TMAC-AWS-EC2-001", expires=_past()),  # expired
            _valid_entry(rule_id="TMAC-AWS-IAM-001"),  # no expiry → never expires
        ]
        _write_suppressions(tmp_path, entries)
        result = load_suppressions(str(tmp_path))
        assert len(result) == 2
        rule_ids = {e.rule_id for e in result}
        assert "TMAC-AWS-EC2-001" not in rule_ids  # expired

    def test_permanent_entry_always_included(self, tmp_path):
        """permanent=True entries are included even with expires in the past."""
        entry = _valid_entry(expires=_past(), permanent=True)
        _write_suppressions(tmp_path, [entry])
        result = load_suppressions(str(tmp_path))
        assert len(result) == 1

    def test_no_expiry_entry_always_included(self, tmp_path):
        """Entry without 'expires' field is always included."""
        entry = _valid_entry()  # no expires
        _write_suppressions(tmp_path, [entry])
        result = load_suppressions(str(tmp_path))
        assert len(result) == 1

    def test_all_expired_returns_empty(self, tmp_path):
        """When all entries are expired, returns empty list."""
        entries = [
            _valid_entry(rule_id="TMAC-AWS-S3-001", expires=_past()),
            _valid_entry(rule_id="TMAC-AWS-EC2-001", expires=_past()),
        ]
        _write_suppressions(tmp_path, entries)
        result = load_suppressions(str(tmp_path))
        assert result == []


# ---------------------------------------------------------------------------
# 5. find_suppression()
# ---------------------------------------------------------------------------

class TestFindSuppression:
    def _make_entry(self, rule_id: str, resource: str = "*", **kw) -> SuppressionEntry:
        return SuppressionEntry(
            rule_id=rule_id,
            resource=resource,
            date="2026-12-28",
            authorizer="a@b.com",
            stride="Information Disclosure",
            comments="reason",
            **kw,
        )

    def test_exact_match_returned(self):
        entries = [self._make_entry("TMAC-AWS-S3-001", "my_bucket")]
        result = find_suppression(entries, "TMAC-AWS-S3-001", "my_bucket")
        assert result is not None
        assert result.rule_id == "TMAC-AWS-S3-001"

    def test_no_match_returns_none(self):
        entries = [self._make_entry("TMAC-AWS-S3-001", "my_bucket")]
        result = find_suppression(entries, "TMAC-AWS-EC2-001", "web_server")
        assert result is None

    def test_empty_list_returns_none(self):
        result = find_suppression([], "TMAC-AWS-S3-001", "my_bucket")
        assert result is None

    def test_first_match_wins(self):
        """When multiple entries match, the first one is returned."""
        e1 = self._make_entry("TMAC-AWS-S3-001", "my_bucket")
        e1_copy = self._make_entry("TMAC-AWS-S3-001", "my_bucket")
        e1_copy = SuppressionEntry(
            id="SECOND",
            rule_id="TMAC-AWS-S3-001",
            resource="my_bucket",
            date="2026-12-28",
            authorizer="b@c.com",
            stride="Tampering",
            comments="second",
        )
        result = find_suppression([e1, e1_copy], "TMAC-AWS-S3-001", "my_bucket")
        assert result is e1

    def test_wildcard_rule_matches_any_rule(self):
        entries = [self._make_entry("*", "my_bucket")]
        result = find_suppression(entries, "TMAC-AWS-EC2-001", "my_bucket")
        assert result is not None

    def test_wildcard_resource_matches_any_resource(self):
        entries = [self._make_entry("TMAC-AWS-S3-001", "*")]
        result = find_suppression(entries, "TMAC-AWS-S3-001", "any_bucket_name")
        assert result is not None

    def test_composite_resource_type_match(self):
        """find_suppression with resource_type enables 'type.name' matching."""
        entry = self._make_entry("TMAC-AWS-S3-001", resource="aws_s3_bucket.my_bucket")
        result = find_suppression(
            [entry], "TMAC-AWS-S3-001", "my_bucket", resource_type="aws_s3_bucket"
        )
        assert result is not None

    def test_composite_resource_no_match_missing_type(self):
        """Without resource_type, composite resource string doesn't match."""
        entry = self._make_entry("TMAC-AWS-S3-001", resource="aws_s3_bucket.my_bucket")
        result = find_suppression([entry], "TMAC-AWS-S3-001", "my_bucket")
        assert result is None

    def test_multiple_entries_first_matched(self):
        """Finds first matching entry in a list with multiple non-matching entries."""
        entries = [
            self._make_entry("TMAC-AWS-EC2-001", "web"),
            self._make_entry("TMAC-AWS-S3-001", "logs"),  # ← this one matches
            self._make_entry("TMAC-AWS-IAM-001", "role"),
        ]
        result = find_suppression(entries, "TMAC-AWS-S3-001", "logs")
        assert result is not None
        assert result.rule_id == "TMAC-AWS-S3-001"

    def test_case_sensitive_resource_no_match(self):
        """Resource name matching is case-sensitive."""
        entries = [self._make_entry("TMAC-AWS-S3-001", "MyBucket")]
        assert find_suppression(entries, "TMAC-AWS-S3-001", "mybucket") is None

    def test_cfn_logical_id_match(self):
        """CFN LogicalIds match exactly."""
        entries = [self._make_entry("TMAC-CFN-S3-001", "WebBucket")]
        assert find_suppression(entries, "TMAC-CFN-S3-001", "WebBucket") is not None
        assert find_suppression(entries, "TMAC-CFN-S3-001", "webbucket") is None


# ---------------------------------------------------------------------------
# 6. Scanner integration — suppression applied during scan
# ---------------------------------------------------------------------------

class TestScannerSuppression:
    """End-to-end tests: .tmac-suppressions.yaml integrated with Scanner."""

    def _write_cfn(self, tmp_path: Path, name: str = "template.yaml") -> Path:
        """Write a CFN template with a known finding (TMAC-CFN-S3-001: PublicRead)."""
        p = tmp_path / name
        p.write_text(textwrap.dedent("""\
            AWSTemplateFormatVersion: '2010-09-09'
            Resources:
              PublicBucket:
                Type: AWS::S3::Bucket
                Properties:
                  BucketName: my-public-bucket
                  AccessControl: PublicRead
              PrivateBucket:
                Type: AWS::S3::Bucket
                Properties:
                  BucketName: my-private-bucket
        """))
        return p

    def test_no_suppression_file_produces_findings(self, tmp_path, monkeypatch):
        """Without a suppressions file, findings are reported normally."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        self._write_cfn(tmp_path)
        from tmac.parsers.cloudformation import CloudFormationParser
        from tmac.scanner import Scanner
        result = Scanner(parser=CloudFormationParser()).run_scan(str(tmp_path))
        # PublicRead should trigger TMAC-CFN-S3-001
        public_findings = [f for f in result.findings if f.resource_name == "PublicBucket"]
        assert len(public_findings) > 0
        assert result.suppressed_findings == []

    def test_suppression_removes_finding_from_findings(self, tmp_path, monkeypatch):
        """Finding matching suppression is NOT in ScanResult.findings."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        self._write_cfn(tmp_path)
        _write_suppressions(tmp_path, [_valid_entry(
            rule_id="TMAC-CFN-S3-001",
            resource="PublicBucket",
            stride="Information Disclosure",
        )])
        from tmac.parsers.cloudformation import CloudFormationParser
        from tmac.scanner import Scanner
        result = Scanner(parser=CloudFormationParser()).run_scan(str(tmp_path))
        suppressed_rule_ids = {sf.rule_id for sf in result.suppressed_findings}
        public_s3_001 = [
            f for f in result.findings
            if f.rule_id == "TMAC-CFN-S3-001" and f.resource_name == "PublicBucket"
        ]
        assert public_s3_001 == [], "Suppressed finding must not appear in findings"
        assert "TMAC-CFN-S3-001" in suppressed_rule_ids

    def test_suppression_stores_in_suppressed_findings(self, tmp_path, monkeypatch):
        """Suppressed finding appears in ScanResult.suppressed_findings."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        self._write_cfn(tmp_path)
        _write_suppressions(tmp_path, [_valid_entry(
            rule_id="TMAC-CFN-S3-001",
            resource="PublicBucket",
            stride="Information Disclosure",
            ticket="SEC-9999",
        )])
        from tmac.parsers.cloudformation import CloudFormationParser
        from tmac.scanner import Scanner
        result = Scanner(parser=CloudFormationParser()).run_scan(str(tmp_path))
        assert len(result.suppressed_findings) > 0
        sup = next(sf for sf in result.suppressed_findings if sf.rule_id == "TMAC-CFN-S3-001")
        assert sup.ticket == "SEC-9999"
        assert sup.authorizer == "john.doe@company.com"
        assert sup.stride == "Information Disclosure"

    def test_suppression_audit_fields_preserved(self, tmp_path, monkeypatch):
        """All audit-trail fields from the suppression file are stored in SuppressedFinding."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        self._write_cfn(tmp_path)
        _write_suppressions(tmp_path, [_valid_entry(
            rule_id="TMAC-CFN-S3-001",
            resource="PublicBucket",
            id="AUDIT-TEST",
            commit="deadbeef",
            service="frontend",
        )])
        from tmac.parsers.cloudformation import CloudFormationParser
        from tmac.scanner import Scanner
        result = Scanner(parser=CloudFormationParser()).run_scan(str(tmp_path))
        sups = [sf for sf in result.suppressed_findings if sf.rule_id == "TMAC-CFN-S3-001"]
        assert sups, "Expected a suppressed finding for TMAC-CFN-S3-001"
        sup = sups[0]
        assert sup.suppression_id == "AUDIT-TEST"
        assert sup.service == "frontend"

    def test_non_suppressed_finding_unaffected(self, tmp_path, monkeypatch):
        """Resource NOT in suppression file still produces findings."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        self._write_cfn(tmp_path)
        # Only suppress PublicBucket
        _write_suppressions(tmp_path, [_valid_entry(
            rule_id="TMAC-CFN-S3-001",
            resource="PublicBucket",
            stride="Information Disclosure",
        )])
        from tmac.parsers.cloudformation import CloudFormationParser
        from tmac.scanner import Scanner
        result = Scanner(parser=CloudFormationParser()).run_scan(str(tmp_path))
        # Findings for PrivateBucket should still appear (encryption, logging, etc.)
        private_findings = [f for f in result.findings if f.resource_name == "PrivateBucket"]
        assert len(private_findings) > 0

    def test_expired_suppression_does_not_apply(self, tmp_path, monkeypatch):
        """An expired suppression entry has NO effect — finding reappears."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        self._write_cfn(tmp_path)
        _write_suppressions(tmp_path, [_valid_entry(
            rule_id="TMAC-CFN-S3-001",
            resource="PublicBucket",
            stride="Information Disclosure",
            expires=(datetime.date.today() - datetime.timedelta(days=1)).isoformat(),
        )])
        from tmac.parsers.cloudformation import CloudFormationParser
        from tmac.scanner import Scanner
        result = Scanner(parser=CloudFormationParser()).run_scan(str(tmp_path))
        public_s3_001 = [
            f for f in result.findings
            if f.rule_id == "TMAC-CFN-S3-001" and f.resource_name == "PublicBucket"
        ]
        assert public_s3_001, "Expired suppression must NOT suppress the finding"
        assert result.suppressed_findings == []

    def test_wildcard_suppression_covers_all_resources(self, tmp_path, monkeypatch):
        """rule_id='TMAC-CFN-S3-001', resource='*' suppresses that rule everywhere."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        self._write_cfn(tmp_path)
        _write_suppressions(tmp_path, [_valid_entry(
            rule_id="TMAC-CFN-S3-001",
            resource="*",
            stride="Information Disclosure",
        )])
        from tmac.parsers.cloudformation import CloudFormationParser
        from tmac.scanner import Scanner
        result = Scanner(parser=CloudFormationParser()).run_scan(str(tmp_path))
        s3_001_findings = [f for f in result.findings if f.rule_id == "TMAC-CFN-S3-001"]
        assert s3_001_findings == [], "Wildcard resource suppression must remove rule from all resources"

    def test_suppression_count_in_scan_result(self, tmp_path, monkeypatch):
        """ScanResult.suppressed_findings has correct count."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        self._write_cfn(tmp_path)
        # Suppress one finding
        _write_suppressions(tmp_path, [_valid_entry(
            rule_id="TMAC-CFN-S3-001",
            resource="PublicBucket",
            stride="Information Disclosure",
        )])
        from tmac.parsers.cloudformation import CloudFormationParser
        from tmac.scanner import Scanner
        result = Scanner(parser=CloudFormationParser()).run_scan(str(tmp_path))
        # Exactly the suppressed findings for PublicBucket/TMAC-CFN-S3-001
        suppressed = [sf for sf in result.suppressed_findings if sf.rule_id == "TMAC-CFN-S3-001"]
        assert len(suppressed) == 1

    def test_suppression_does_not_affect_statistics(self, tmp_path, monkeypatch):
        """statistics.total_findings reflects only active (non-suppressed) findings."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        self._write_cfn(tmp_path)
        # Scan without suppression to get baseline
        from tmac.parsers.cloudformation import CloudFormationParser
        from tmac.scanner import Scanner
        result_base = Scanner(parser=CloudFormationParser()).run_scan(str(tmp_path))
        base_total = result_base.statistics.total_findings

        # Now add a suppression for one finding
        _write_suppressions(tmp_path, [_valid_entry(
            rule_id="TMAC-CFN-S3-001",
            resource="PublicBucket",
            stride="Information Disclosure",
        )])
        result_with_sup = Scanner(parser=CloudFormationParser()).run_scan(str(tmp_path))
        # Total should be less (suppressed findings excluded from stats)
        assert result_with_sup.statistics.total_findings < base_total
        # And suppressed_findings captures the difference
        assert len(result_with_sup.suppressed_findings) > 0


# ---------------------------------------------------------------------------
# 7. CLI output — suppressed count shown to user
# ---------------------------------------------------------------------------

class TestCLISuppressedOutput:
    def _write_cfn(self, tmp_path: Path) -> Path:
        p = tmp_path / "template.yaml"
        p.write_text(textwrap.dedent("""\
            AWSTemplateFormatVersion: '2010-09-09'
            Resources:
              PublicBucket:
                Type: AWS::S3::Bucket
                Properties:
                  AccessControl: PublicRead
        """))
        return p

    def test_no_suppressions_no_note_in_output(self, tmp_path, monkeypatch):
        """With no suppressions file, output does not mention 'suppressed'."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        self._write_cfn(tmp_path)
        from click.testing import CliRunner
        from tmac.cli import cli
        runner = CliRunner(env={"TMAC_NO_UPDATE_CHECK": "1"})
        result = runner.invoke(cli, [
            "cfn", "--dir", str(tmp_path),
            "--report", "md", "--output", str(tmp_path / "report.md"),
        ])
        assert "suppressed" not in result.output.lower()

    def test_suppressed_count_shown_in_output(self, tmp_path, monkeypatch):
        """With an active suppression, output shows '(N suppressed)'."""
        monkeypatch.delenv("TMAC_SUPPRESSIONS_FILE", raising=False)
        self._write_cfn(tmp_path)
        _write_suppressions(tmp_path, [_valid_entry(
            rule_id="TMAC-CFN-S3-001",
            resource="PublicBucket",
            stride="Information Disclosure",
        )])
        from click.testing import CliRunner
        from tmac.cli import cli
        runner = CliRunner(env={"TMAC_NO_UPDATE_CHECK": "1"})
        result = runner.invoke(cli, [
            "cfn", "--dir", str(tmp_path),
            "--report", "md", "--output", str(tmp_path / "report.md"),
        ])
        assert "suppressed" in result.output.lower(), (
            f"Expected 'suppressed' in output. Got: {result.output}"
        )
