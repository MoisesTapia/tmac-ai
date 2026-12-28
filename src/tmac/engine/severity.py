"""Severity level ordering shared between the CLI, the CI module, and tests."""
import logging
from typing import List

logger = logging.getLogger(__name__)

SEVERITY_LEVELS: dict = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def filter_by_min_severity(findings: List, min_severity: str) -> List:
    """Return findings at or above min_severity (pass 'all' to return everything).

    L-5 audit fix: unknown severity strings log a warning instead of silently
    defaulting to 0 (info level), which would pass all findings through.
    """
    if min_severity == "all":
        return findings
    min_level = SEVERITY_LEVELS.get(min_severity.lower())
    if min_level is None:
        logger.warning(
            "Unknown min_severity %r — returning all findings. "
            "Valid values: %s",
            min_severity, ", ".join(SEVERITY_LEVELS.keys()),
        )
        return findings
    return [f for f in findings if SEVERITY_LEVELS.get(f.severity.lower(), 0) >= min_level]
