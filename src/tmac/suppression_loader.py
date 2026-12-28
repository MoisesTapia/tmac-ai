"""Loader for ``.tmac-suppressions.yaml`` — structured suppression audit trail.

Usage from Scanner:
    from tmac.suppression_loader import load_suppressions
    suppressions = load_suppressions(directory)   # loads .tmac-suppressions.yaml from directory

Format:
    version: "1.0"
    suppressions:
      - id: "SUP-001"             # auto-generated if omitted
        rule_id: "TMAC-AWS-S3-001"
        resource: "aws_s3_bucket.audit_logs"
        date: "2026-12-28"
        commit: "abc1234ef"
        service: "audit-logging"
        authorizer: "john.doe@company.com"
        stride: "Information Disclosure"
        severity: "High"
        comments: "Internal logging bucket — not internet-accessible. Reviewed 2026-12-28."
        expires: "2027-06-28"

Environment:
    TMAC_SUPPRESSIONS_FILE  — override the default file path.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import List

import yaml  # type: ignore

from tmac.models.suppression import SuppressionEntry

logger = logging.getLogger(__name__)

DEFAULT_FILENAME = ".tmac-suppressions.yaml"


def load_suppressions(
    directory: str,
    *,
    config_override: str = "",
) -> List[SuppressionEntry]:
    """Load suppression entries from the project suppression file.

    Search order:
    1. ``TMAC_SUPPRESSIONS_FILE`` environment variable (absolute path)
    2. ``config_override`` argument
    3. ``{directory}/.tmac-suppressions.yaml`` (default location)

    Returns an empty list when the file is absent — that's normal for projects
    that have no suppressions.  Logs a WARNING for parse errors (never crashes).

    Expired suppressions are included in the returned list but tagged via
    ``SuppressionEntry.is_expired()``. The caller decides how to handle them.
    """
    file_path = _resolve_suppressions_file(directory, config_override)
    if file_path is None:
        return []

    logger.debug("suppression_loader: loading suppressions from %s", file_path)
    try:
        with open(file_path, encoding="utf-8") as f:
            raw = yaml.safe_load(f)
    except (OSError, yaml.YAMLError) as e:
        logger.warning(
            "suppression_loader: failed to load %s: %s — no suppressions applied",
            file_path, e,
        )
        return []

    if not raw:
        return []
    if not isinstance(raw, dict):
        logger.warning(
            "suppression_loader: %s is not a YAML mapping — no suppressions applied",
            file_path,
        )
        return []

    raw_entries = raw.get("suppressions", [])
    if not isinstance(raw_entries, list):
        logger.warning(
            "suppression_loader: 'suppressions' in %s is not a list — skipping",
            file_path,
        )
        return []

    entries: List[SuppressionEntry] = []
    for i, raw_entry in enumerate(raw_entries):
        if not isinstance(raw_entry, dict):
            logger.warning(
                "suppression_loader: entry #%d in %s is not a mapping — skipping",
                i + 1, file_path,
            )
            continue
        try:
            entry = SuppressionEntry(**raw_entry)
            if entry.is_expired():
                logger.warning(
                    "suppression_loader: suppression '%s' (rule=%s, resource=%s) "
                    "expired on %s — it will be IGNORED and the finding will re-appear. "
                    "Review and update the suppression or remove it.",
                    entry.id, entry.rule_id, entry.resource, entry.expires,
                )
                # Expired suppressions are NOT added — the finding is restored
                continue
            entries.append(entry)
        except Exception as e:
            entry_id = raw_entry.get("id", f"#entry{i + 1}")
            logger.warning(
                "suppression_loader: invalid suppression '%s' in %s: %s — skipping",
                entry_id, file_path, e,
            )

    total = len(raw_entries)
    valid = len(entries)
    skipped = total - valid
    if skipped:
        logger.warning(
            "suppression_loader: %d of %d suppressions in %s could not be loaded "
            "(expired or invalid) — see warnings above.",
            skipped, total, file_path,
        )
    else:
        logger.debug("suppression_loader: loaded %d valid suppressions", valid)

    return entries


def _resolve_suppressions_file(directory: str, config_override: str) -> Path | None:
    """Return the resolved suppressions file path, or None if not found."""
    # 1. Environment variable override
    env_path = os.environ.get("TMAC_SUPPRESSIONS_FILE", "").strip()
    if env_path:
        p = Path(env_path)
        if p.exists():
            return p
        logger.warning(
            "suppression_loader: TMAC_SUPPRESSIONS_FILE='%s' does not exist — ignoring",
            env_path,
        )

    # 2. Explicit config override (from .tmac.yaml or CLI)
    if config_override:
        p = Path(config_override)
        if p.exists():
            return p
        logger.warning(
            "suppression_loader: config suppressions_file='%s' does not exist — ignoring",
            config_override,
        )

    # 3. Default: {directory}/.tmac-suppressions.yaml
    default = Path(directory) / DEFAULT_FILENAME
    if default.exists():
        return default

    return None


def find_suppression(
    entries: List[SuppressionEntry],
    rule_id: str,
    resource_name: str,
    resource_type: str = "",
) -> SuppressionEntry | None:
    """Return the first matching SuppressionEntry, or None.

    Checks all entries in order. The first match wins.
    Callers should pass validated (non-expired) entries from load_suppressions().
    """
    for entry in entries:
        if entry.matches(rule_id, resource_name, resource_type):
            return entry
    return None
