"""TMAC v2.2.0 — AWS Runtime Scan module.

Fetches live AWS infrastructure via boto3 and converts it to ResourceModel
objects compatible with the existing STRIDE rule engine.

Usage:
    from tmac.runtime.fetcher import RuntimeFetcher
    from tmac.runtime.drift import DriftDetector

Install the AWS extra:
    pip install tmac-stride[aws]
"""

from tmac.runtime.fetcher import RuntimeFetcher
from tmac.runtime.drift import DriftDetector, DriftReport
from tmac.runtime.models import RuntimeScanResult

__all__ = ["RuntimeFetcher", "DriftDetector", "DriftReport", "RuntimeScanResult"]
