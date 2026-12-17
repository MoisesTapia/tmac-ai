"""Severity level ordering shared between the CLI, the CI module, and tests."""
from typing import List

SEVERITY_LEVELS: dict = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def filter_by_min_severity(findings: List, min_severity: str) -> List:
    """Return findings at or above min_severity (pass 'all' to return everything)."""
    if min_severity == "all":
        return findings
    min_level = SEVERITY_LEVELS.get(min_severity.lower(), 0)
    return [f for f in findings if SEVERITY_LEVELS.get(f.severity.lower(), 0) >= min_level]
