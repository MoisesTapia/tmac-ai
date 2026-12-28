"""Structured suppression model for TMAC.

A suppression is a formal, auditable record that justifies why a specific
STRIDE finding is intentionally not remediated. Unlike the inline
``# tmac:ignore`` comment (which provides no audit trail), suppression
entries in ``.tmac-suppressions.yaml`` capture:

- WHO authorized it (authorizer)
- WHEN it was approved (date, commit)
- WHY the rule is being suppressed (comments)
- WHAT threat is being accepted (stride, severity)
- HOW LONG it is valid (expires, permanent)

This enables the future ``tmac audit-suppressions`` command to detect:
- Expired suppressions that need re-review
- Missing required justification fields
- Suppressions by STRIDE category or service owner

Design:
- ``rule_id`` = "*" suppresses ALL rules for the given resource
- ``resource`` = "*" suppresses the given rule across ALL resources of the type
- Both ``"*"`` together suppresses all rules across all resources
  (use only for exceptional cases like test environments)
"""
from __future__ import annotations

import datetime
import hashlib
from typing import Optional

from pydantic import BaseModel, Field, field_validator, model_validator


class SuppressionEntry(BaseModel):
    """A single suppression entry with full audit trail."""

    # Identification
    id: str = ""
    """Unique suppression ID.  Auto-generated from (rule_id, resource, date)
    if not provided — allows stable referencing in reports and audit logs."""

    # What is being suppressed
    rule_id: str
    """Rule ID to suppress (e.g. 'TMAC-AWS-S3-001'), or '*' for all rules."""

    resource: str = "*"
    """Exact resource name (e.g. 'aws_s3_bucket.logs') or '*' for all resources
    of the implicit resource type.  For CFN, use the LogicalId."""

    resource_type: str = ""
    """Optional: narrow suppression to a specific resource type
    (e.g. 'aws_s3_bucket'). Ignored when resource == '*'."""

    # Audit trail — required fields
    date: str
    """ISO 8601 date when the suppression was added (YYYY-MM-DD)."""

    authorizer: str
    """Email or name of the person who approved this suppression."""

    stride: str
    """The STRIDE threat category being accepted:
    Spoofing, Tampering, Repudiation, Information Disclosure,
    Denial of Service, or Elevation of Privilege."""

    comments: str
    """Required: explain WHY this rule is suppressed and what compensating
    controls or mitigations are in place."""

    # Optional audit fields
    commit: str = ""
    """Git commit SHA when this suppression was added (for traceability)."""

    service: str = ""
    """The service, team, or component that owns this resource."""

    severity: str = ""
    """Severity of the suppressed rule (informational, stored for reports)."""

    ticket: str = ""
    """Issue tracker reference (e.g. 'SEC-1234', 'JIRA-567')."""

    expires: Optional[str] = None
    """ISO 8601 date after which this suppression should be re-reviewed
    (YYYY-MM-DD). None means no scheduled re-review (see permanent)."""

    permanent: bool = False
    """When True, this suppression never needs to be re-reviewed.
    Use only for findings that are architecturally accepted risks."""

    @field_validator("date", "expires", mode="before")
    @classmethod
    def _validate_date(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        try:
            datetime.date.fromisoformat(str(v))
        except ValueError:
            raise ValueError(f"Date must be in YYYY-MM-DD format, got: {v!r}")
        return str(v)

    @field_validator("rule_id")
    @classmethod
    def _validate_rule_id(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("rule_id must not be empty")
        return v

    @field_validator("authorizer", "comments", "stride")
    @classmethod
    def _require_non_empty(cls, v: str, info) -> str:
        v = v.strip()
        if not v:
            raise ValueError(f"{info.field_name} is required and must not be empty")
        return v

    @model_validator(mode="after")
    def _auto_generate_id(self) -> "SuppressionEntry":
        """Generate a stable ID from (rule_id, resource, date) if not provided."""
        if not self.id:
            raw = f"{self.rule_id}:{self.resource}:{self.date}"
            self.id = "SUP-" + hashlib.sha256(raw.encode()).hexdigest()[:8].upper()
        return self

    def is_expired(self) -> bool:
        """Return True if this suppression has passed its expiry date."""
        if self.permanent or not self.expires:
            return False
        try:
            return datetime.date.today() > datetime.date.fromisoformat(self.expires)
        except ValueError:
            return False

    def matches(self, rule_id: str, resource_name: str, resource_type: str = "") -> bool:
        """Return True if this entry suppresses the given rule + resource combination.

        Matching rules:
        - rule_id == "*" matches any rule
        - resource == "*" matches any resource
        - resource matches if it equals resource_name OR "{resource_type}.{resource_name}"
        """
        rule_match = self.rule_id == "*" or self.rule_id == rule_id
        if not rule_match:
            return False

        if self.resource == "*":
            return True

        # Exact resource name match
        if self.resource == resource_name:
            return True

        # "type.name" composite match (e.g. "aws_s3_bucket.my_bucket")
        if resource_type and self.resource == f"{resource_type}.{resource_name}":
            return True

        return False
