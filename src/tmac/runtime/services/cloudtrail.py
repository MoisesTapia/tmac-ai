"""CloudTrail service fetcher."""

from __future__ import annotations

import logging
from typing import Any, List

from tmac.models.resource import ResourceModel

logger = logging.getLogger(__name__)

SOURCE = "<aws-runtime:cloudtrail>"


def fetch_trails(ct_client: Any) -> List[ResourceModel]:
    """Convert describe_trails() to ResourceModel list."""
    resources: List[ResourceModel] = []

    # B6 audit fix: use includeShadowTrails=True (was False) to include
    # multi-region trails visible in all regions. Without this, a multi-region
    # trail created in us-east-1 would be missing from eu-west-1 scans,
    # causing all CloudTrail IaC declarations to appear as ORPHAN findings.
    # Shadow trails are tagged with HomeRegion != scan region for filtering.
    response = ct_client.describe_trails(includeShadowTrails=True)
    for trail in response.get("trailList", []):
        name = trail.get("Name", trail.get("TrailARN", ""))

        # Get trail status (is logging?)
        is_logging = False
        try:
            status = ct_client.get_trail_status(Name=trail.get("TrailARN", name))
            is_logging = status.get("IsLogging", False)
        except Exception as _e:
            logger.debug("Could not get trail status for %s: %s", name, _e)

        resources.append(ResourceModel(
            resource_type="aws_cloudtrail",
            name=name,
            attributes={
                "name": name,
                "arn": trail.get("TrailARN", ""),
                "s3_bucket_name": trail.get("S3BucketName", ""),
                "s3_key_prefix": trail.get("S3KeyPrefix", ""),
                "include_global_service_events": trail.get("IncludeGlobalServiceEvents", False),
                "is_multi_region_trail": trail.get("IsMultiRegionTrail", False),
                "enable_log_file_validation": trail.get("LogFileValidationEnabled", False),
                "cloud_watch_logs_group_arn": trail.get("CloudWatchLogsLogGroupArn", "") or "",
                "kms_key_id": trail.get("KMSKeyId", "") or None,
                "is_logging": is_logging,
                "has_insight_selectors": bool(trail.get("HasInsightSelectors", False)),
                "_aws_id": trail.get("TrailARN", name),
            },
            source_file=SOURCE,
            line_number=0,
        ))

    logger.debug("Fetched %d CloudTrail trails", len(resources))
    return resources
