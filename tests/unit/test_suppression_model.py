"""Tests for SuppressionEntry model — src/tmac/models/suppression.py.

Covers: validation, auto-ID generation, is_expired(), matches().
Target coverage: 100% of suppression.py
"""
from __future__ import annotations

import datetime
import hashlib

import pytest
from pydantic import ValidationError

from tmac.models.suppression import SuppressionEntry


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _minimal(**overrides) -> SuppressionEntry:
    """Return a valid SuppressionEntry with the minimum required fields."""
    defaults = {
        "rule_id":    "TMAC-AWS-S3-001",
        "date":       "2026-12-28",
        "authorizer": "john.doe@company.com",
        "stride":     "Information Disclosure",
        "comments":   "Internal bucket — not reachable from internet.",
    }
    defaults.update(overrides)
    return SuppressionEntry(**defaults)


def _past(days: int = 10) -> str:
    return (datetime.date.today() - datetime.timedelta(days=days)).isoformat()


def _future(days: int = 180) -> str:
    return (datetime.date.today() + datetime.timedelta(days=days)).isoformat()


def _yesterday() -> str:
    return (datetime.date.today() - datetime.timedelta(days=1)).isoformat()


def _today() -> str:
    return datetime.date.today().isoformat()


# ---------------------------------------------------------------------------
# 1. Construction — valid cases
# ---------------------------------------------------------------------------

class TestValidConstruction:
    def test_minimal_required_fields(self):
        """Entry with only the five required fields is valid."""
        e = _minimal()
        assert e.rule_id == "TMAC-AWS-S3-001"
        assert e.date == "2026-12-28"
        assert e.authorizer == "john.doe@company.com"
        assert e.stride == "Information Disclosure"
        assert e.comments == "Internal bucket — not reachable from internet."

    def test_all_fields(self):
        """Entry with every optional field populated is valid."""
        e = SuppressionEntry(
            id="SUP-TEST",
            rule_id="TMAC-AWS-EC2-001",
            resource="aws_instance.web",
            resource_type="aws_instance",
            date="2026-12-01",
            authorizer="sec-team@example.com",
            stride="Spoofing",
            comments="Legacy instance migrating to IMDSv2 — tracked in PROJ-123.",
            commit="abc1234ef",
            service="compute",
            severity="Critical",
            ticket="PROJ-123",
            expires=_future(),
            permanent=False,
        )
        assert e.id == "SUP-TEST"
        assert e.resource == "aws_instance.web"
        assert e.severity == "Critical"
        assert e.ticket == "PROJ-123"

    def test_resource_defaults_to_wildcard(self):
        """resource defaults to '*' when not provided."""
        e = _minimal()
        assert e.resource == "*"

    def test_optional_fields_default_to_empty(self):
        """Optional string fields default to empty string."""
        e = _minimal()
        assert e.commit == ""
        assert e.service == ""
        assert e.severity == ""
        assert e.ticket == ""
        assert e.resource_type == ""

    def test_expires_defaults_to_none(self):
        e = _minimal()
        assert e.expires is None

    def test_permanent_defaults_to_false(self):
        e = _minimal()
        assert e.permanent is False

    def test_rule_id_wildcard_accepted(self):
        """'*' is a valid rule_id."""
        e = _minimal(rule_id="*")
        assert e.rule_id == "*"

    def test_resource_wildcard_explicit(self):
        """'*' as explicit resource is accepted."""
        e = _minimal(resource="*")
        assert e.resource == "*"

    def test_whitespace_stripped_from_rule_id(self):
        """Leading/trailing whitespace is stripped from rule_id."""
        e = _minimal(rule_id="  TMAC-AWS-S3-001  ")
        assert e.rule_id == "TMAC-AWS-S3-001"

    def test_whitespace_stripped_from_authorizer(self):
        e = _minimal(authorizer="  user@example.com  ")
        assert e.authorizer == "user@example.com"

    def test_whitespace_stripped_from_comments(self):
        e = _minimal(comments="  justification  ")
        assert e.comments == "justification"

    def test_whitespace_stripped_from_stride(self):
        e = _minimal(stride="  Tampering  ")
        assert e.stride == "Tampering"

    def test_expires_none_is_valid(self):
        """expires=None is explicitly valid."""
        e = _minimal(expires=None)
        assert e.expires is None


# ---------------------------------------------------------------------------
# 2. Validation — invalid cases
# ---------------------------------------------------------------------------

class TestValidation:
    def test_empty_rule_id_raises(self):
        with pytest.raises(ValidationError, match="rule_id"):
            _minimal(rule_id="")

    def test_whitespace_only_rule_id_raises(self):
        with pytest.raises(ValidationError, match="rule_id"):
            _minimal(rule_id="   ")

    def test_empty_authorizer_raises(self):
        with pytest.raises(ValidationError, match="authorizer"):
            _minimal(authorizer="")

    def test_whitespace_only_authorizer_raises(self):
        with pytest.raises(ValidationError, match="authorizer"):
            _minimal(authorizer="   ")

    def test_empty_comments_raises(self):
        with pytest.raises(ValidationError, match="comments"):
            _minimal(comments="")

    def test_whitespace_only_comments_raises(self):
        with pytest.raises(ValidationError, match="comments"):
            _minimal(comments="  ")

    def test_empty_stride_raises(self):
        with pytest.raises(ValidationError, match="stride"):
            _minimal(stride="")

    def test_invalid_date_format_raises(self):
        """Non-ISO date string raises a validation error."""
        with pytest.raises(ValidationError, match="YYYY-MM-DD"):
            _minimal(date="28-12-2026")

    def test_invalid_date_raises_for_month_first(self):
        """US-style date format is rejected."""
        with pytest.raises(ValidationError, match="YYYY-MM-DD"):
            _minimal(date="12/28/2026")

    def test_invalid_expires_format_raises(self):
        with pytest.raises(ValidationError, match="YYYY-MM-DD"):
            _minimal(expires="next-year")

    def test_missing_required_rule_id(self):
        with pytest.raises(ValidationError):
            SuppressionEntry(
                date="2026-12-28",
                authorizer="a@b.com",
                stride="Tampering",
                comments="reason",
            )

    def test_missing_required_date(self):
        with pytest.raises(ValidationError):
            SuppressionEntry(
                rule_id="TMAC-AWS-S3-001",
                authorizer="a@b.com",
                stride="Tampering",
                comments="reason",
            )

    def test_missing_required_authorizer(self):
        with pytest.raises(ValidationError):
            SuppressionEntry(
                rule_id="TMAC-AWS-S3-001",
                date="2026-12-28",
                stride="Tampering",
                comments="reason",
            )

    def test_missing_required_stride(self):
        with pytest.raises(ValidationError):
            SuppressionEntry(
                rule_id="TMAC-AWS-S3-001",
                date="2026-12-28",
                authorizer="a@b.com",
                comments="reason",
            )

    def test_missing_required_comments(self):
        with pytest.raises(ValidationError):
            SuppressionEntry(
                rule_id="TMAC-AWS-S3-001",
                date="2026-12-28",
                authorizer="a@b.com",
                stride="Tampering",
            )


# ---------------------------------------------------------------------------
# 3. Auto-generated ID
# ---------------------------------------------------------------------------

class TestAutoId:
    def test_id_generated_when_absent(self):
        """ID is set automatically when not provided."""
        e = _minimal()
        assert e.id != ""
        assert e.id.startswith("SUP-")

    def test_id_format_is_sup_plus_8_hex_uppercase(self):
        """Auto-generated ID is 'SUP-' followed by 8 uppercase hex chars."""
        e = _minimal()
        suffix = e.id[4:]          # remove 'SUP-'
        assert len(suffix) == 8
        assert suffix == suffix.upper()
        int(suffix, 16)            # must be valid hex

    def test_explicit_id_preserved(self):
        """When ID is provided, it is not overwritten."""
        e = _minimal(id="MY-CUSTOM-ID")
        assert e.id == "MY-CUSTOM-ID"

    def test_auto_id_is_deterministic(self):
        """Same (rule_id, resource, date) → same auto-ID every time."""
        e1 = _minimal(rule_id="TMAC-AWS-S3-001", resource="my_bucket", date="2026-12-28")
        e2 = _minimal(rule_id="TMAC-AWS-S3-001", resource="my_bucket", date="2026-12-28")
        assert e1.id == e2.id

    def test_auto_id_differs_for_different_rule(self):
        e1 = _minimal(rule_id="TMAC-AWS-S3-001")
        e2 = _minimal(rule_id="TMAC-AWS-S3-002")
        assert e1.id != e2.id

    def test_auto_id_differs_for_different_resource(self):
        e1 = _minimal(resource="bucket_a")
        e2 = _minimal(resource="bucket_b")
        assert e1.id != e2.id

    def test_auto_id_differs_for_different_date(self):
        e1 = _minimal(date="2026-12-28")
        e2 = _minimal(date="2026-12-29")
        assert e1.id != e2.id

    def test_auto_id_matches_expected_hash(self):
        """Auto-ID is 'SUP-' + first 8 chars (uppercase) of SHA-256."""
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="*", date="2026-12-28")
        raw = "TMAC-AWS-S3-001:*:2026-12-28"
        expected = "SUP-" + hashlib.sha256(raw.encode()).hexdigest()[:8].upper()
        assert e.id == expected


# ---------------------------------------------------------------------------
# 4. is_expired()
# ---------------------------------------------------------------------------

class TestIsExpired:
    def test_not_expired_future_date(self):
        e = _minimal(expires=_future())
        assert e.is_expired() is False

    def test_expired_past_date(self):
        e = _minimal(expires=_past())
        assert e.is_expired() is True

    def test_expired_yesterday(self):
        e = _minimal(expires=_yesterday())
        assert e.is_expired() is True

    def test_expires_today_is_not_yet_expired(self):
        """Expires today means: re-review today, but still valid today."""
        e = _minimal(expires=_today())
        # today > today is False — still valid on the expiry date itself
        assert e.is_expired() is False

    def test_no_expiry_date_never_expires(self):
        e = _minimal(expires=None)
        assert e.is_expired() is False

    def test_permanent_never_expires_even_with_past_expires(self):
        """permanent=True overrides the expires field."""
        e = _minimal(expires=_past(), permanent=True)
        assert e.is_expired() is False

    def test_permanent_true_no_expires(self):
        e = _minimal(permanent=True)
        assert e.is_expired() is False

    def test_expired_with_invalid_expires_returns_false(self):
        """If expires is somehow an invalid date after construction, is_expired returns False."""
        e = _minimal()
        # Bypass validation by directly setting the field
        object.__setattr__(e, "expires", "not-a-date")
        assert e.is_expired() is False


# ---------------------------------------------------------------------------
# 5. matches()
# ---------------------------------------------------------------------------

class TestMatches:
    def test_exact_match_rule_and_resource(self):
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="my_bucket")
        assert e.matches("TMAC-AWS-S3-001", "my_bucket") is True

    def test_exact_rule_wildcard_resource(self):
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="*")
        assert e.matches("TMAC-AWS-S3-001", "any_bucket") is True
        assert e.matches("TMAC-AWS-S3-001", "another_bucket") is True

    def test_wildcard_rule_exact_resource(self):
        e = _minimal(rule_id="*", resource="my_bucket")
        assert e.matches("TMAC-AWS-S3-001", "my_bucket") is True
        assert e.matches("TMAC-AWS-EC2-001", "my_bucket") is True

    def test_both_wildcards_always_match(self):
        e = _minimal(rule_id="*", resource="*")
        assert e.matches("ANY-RULE-001", "any_resource") is True
        assert e.matches("TMAC-K8S-POD-001", "web_deployment") is True

    def test_no_match_wrong_rule_id(self):
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="my_bucket")
        assert e.matches("TMAC-AWS-S3-002", "my_bucket") is False

    def test_no_match_wrong_resource(self):
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="my_bucket")
        assert e.matches("TMAC-AWS-S3-001", "different_bucket") is False

    def test_no_match_both_wrong(self):
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="my_bucket")
        assert e.matches("TMAC-AWS-EC2-001", "web_server") is False

    def test_composite_resource_match(self):
        """'resource_type.resource_name' format is matched with resource_type arg."""
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="aws_s3_bucket.my_bucket")
        assert e.matches("TMAC-AWS-S3-001", "my_bucket", resource_type="aws_s3_bucket") is True

    def test_composite_resource_no_match_wrong_type(self):
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="aws_s3_bucket.my_bucket")
        assert e.matches("TMAC-AWS-S3-001", "my_bucket", resource_type="aws_ec2_instance") is False

    def test_composite_resource_no_match_missing_type(self):
        """When resource_type not provided, composite match doesn't fire."""
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="aws_s3_bucket.my_bucket")
        # resource_name != "aws_s3_bucket.my_bucket", no type to build composite → False
        assert e.matches("TMAC-AWS-S3-001", "my_bucket") is False

    def test_resource_name_exact_beats_composite_ambiguity(self):
        """If resource_name literally equals the stored resource, it matches."""
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="my_bucket")
        # Even without resource_type, exact match works
        assert e.matches("TMAC-AWS-S3-001", "my_bucket") is True

    def test_matches_is_case_sensitive(self):
        """Resource names are case-sensitive."""
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="MyBucket")
        assert e.matches("TMAC-AWS-S3-001", "mybucket") is False
        assert e.matches("TMAC-AWS-S3-001", "MyBucket") is True

    def test_matches_rule_case_sensitive(self):
        """Rule IDs are case-sensitive."""
        e = _minimal(rule_id="TMAC-AWS-S3-001")
        assert e.matches("tmac-aws-s3-001", "*") is False

    def test_wildcard_resource_with_resource_type(self):
        """Wildcard resource matches even when resource_type is provided."""
        e = _minimal(rule_id="TMAC-AWS-S3-001", resource="*")
        assert e.matches("TMAC-AWS-S3-001", "bucket", resource_type="aws_s3_bucket") is True

    def test_empty_resource_name_matches_empty_resource(self):
        """Edge case: empty resource name matches stored empty resource."""
        e = _minimal(resource="")
        assert e.matches("TMAC-AWS-S3-001", "") is True

    def test_matches_cfn_logical_id(self):
        """CFN LogicalIds (PascalCase) are matched exactly."""
        e = _minimal(rule_id="TMAC-CFN-S3-001", resource="WebBucket")
        assert e.matches("TMAC-CFN-S3-001", "WebBucket") is True
        assert e.matches("TMAC-CFN-S3-001", "webbucket") is False
