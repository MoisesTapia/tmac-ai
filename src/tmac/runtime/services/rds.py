"""RDS service fetcher — DB instances."""

from __future__ import annotations

import logging
from typing import Any, List

from tmac.models.resource import ResourceModel

logger = logging.getLogger(__name__)

SOURCE = "<aws-runtime:rds>"


def fetch_db_instances(rds_client: Any) -> List[ResourceModel]:
    """Convert describe_db_instances() to ResourceModel list."""
    resources: List[ResourceModel] = []
    paginator = rds_client.get_paginator("describe_db_instances")
    for page in paginator.paginate():
        for db in page.get("DBInstances", []):
            if db.get("DBInstanceStatus") in ("deleting", "deleted"):
                continue
            name = db.get("DBInstanceIdentifier", "")
            sg_ids = [sg["VpcSecurityGroupId"] for sg in db.get("VpcSecurityGroups", [])]
            resources.append(ResourceModel(
                resource_type="aws_db_instance",
                name=name,
                attributes={
                    "identifier": name,
                    "engine": db.get("Engine", ""),
                    "engine_version": db.get("EngineVersion", ""),
                    "instance_class": db.get("DBInstanceClass", ""),
                    "storage_encrypted": db.get("StorageEncrypted", False),
                    "kms_key_id": db.get("KmsKeyId", "") or None,
                    "publicly_accessible": db.get("PubliclyAccessible", False),
                    "multi_az": db.get("MultiAZ", False),
                    "deletion_protection": db.get("DeletionProtection", False),
                    "iam_database_authentication_enabled": db.get("IAMDatabaseAuthenticationEnabled", False),
                    "auto_minor_version_upgrade": db.get("AutoMinorVersionUpgrade", True),
                    "backup_retention_period": db.get("BackupRetentionPeriod", 0),
                    "copy_tags_to_snapshot": db.get("CopyTagsToSnapshot", False),
                    "performance_insights_enabled": db.get("PerformanceInsightsEnabled", False),
                    "ca_cert_identifier": db.get("CACertificateIdentifier", ""),
                    "vpc_security_group_ids": sg_ids,
                    "db_subnet_group_name": db.get("DBSubnetGroup", {}).get("DBSubnetGroupName", ""),
                    "_aws_id": db.get("DBInstanceArn", name),
                },
                source_file=SOURCE,
                line_number=0,
            ))
    logger.debug("Fetched %d RDS instances", len(resources))
    return resources
