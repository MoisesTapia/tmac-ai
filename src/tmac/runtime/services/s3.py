"""S3 service fetcher — buckets with ACL, encryption, logging, public access block."""

from __future__ import annotations

import logging
from typing import Any, List

from tmac.models.resource import ResourceModel

logger = logging.getLogger(__name__)

SOURCE = "<aws-runtime:s3>"


def fetch_buckets(s3_client: Any) -> List[ResourceModel]:
    """Fetch all S3 buckets and their security configurations."""
    resources: List[ResourceModel] = []

    response = s3_client.list_buckets()
    for bucket in response.get("Buckets", []):
        name = bucket["Name"]

        # --- ACL ---
        acl = "private"
        try:
            acl_resp = s3_client.get_bucket_acl(Bucket=name)
            grants = acl_resp.get("Grants", [])
            for grant in grants:
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                permission = grant.get("Permission", "")
                # S4 audit fix: also check AuthenticatedUsers (any AWS-authenticated user)
                # Previously only AllUsers was checked, allowing "public to all AWS users"
                # buckets to be reported as "private".
                if ("AllUsers" in uri or "AuthenticatedUsers" in uri) and permission in (
                    "READ", "WRITE", "FULL_CONTROL"
                ):
                    acl = "public-read" if permission == "READ" else "public-read-write"
                    break
        except Exception as _e:
            logger.debug("Skipped: %s", _e)

        # --- Encryption ---
        encryption: dict = {}
        try:
            enc_resp = s3_client.get_bucket_encryption(Bucket=name)
            rules = enc_resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            if rules:
                default = rules[0].get("ApplyServerSideEncryptionByDefault", {})
                encryption = {
                    "rule": [{
                        "apply_server_side_encryption_by_default": {
                            "sse_algorithm": default.get("SSEAlgorithm", ""),
                            "kms_master_key_id": default.get("KMSMasterKeyID", ""),
                        }
                    }]
                }
        except Exception as _e:
            logger.debug("Skipped: %s", _e)

        # --- Logging ---
        logging_enabled = False
        try:
            log_resp = s3_client.get_bucket_logging(Bucket=name)
            logging_enabled = "LoggingEnabled" in log_resp
        except Exception as _e:
            logger.debug("Skipped: %s", _e)

        # --- Versioning ---
        versioning = "Disabled"
        try:
            ver_resp = s3_client.get_bucket_versioning(Bucket=name)
            versioning = ver_resp.get("Status", "Disabled")
        except Exception as _e:
            logger.debug("Skipped: %s", _e)

        # --- Public Access Block ---
        public_access_block: dict = {}
        try:
            pab_resp = s3_client.get_public_access_block(Bucket=name)
            cfg = pab_resp.get("PublicAccessBlockConfiguration", {})
            public_access_block = {
                "block_public_acls": cfg.get("BlockPublicAcls", False),
                "block_public_policy": cfg.get("BlockPublicPolicy", False),
                "ignore_public_acls": cfg.get("IgnorePublicAcls", False),
                "restrict_public_buckets": cfg.get("RestrictPublicBuckets", False),
            }
        except Exception as _e:
            logger.debug("Skipped: %s", _e)

        # Main bucket resource
        resources.append(ResourceModel(
            resource_type="aws_s3_bucket",
            name=name,
            attributes={
                "bucket": name,
                "acl": acl,
                "logging": {"target_bucket": ""} if logging_enabled else {},
                "versioning": {"enabled": versioning == "Enabled"},
                "_aws_id": name,
            },
            source_file=SOURCE,
            line_number=0,
        ))

        # Public access block as separate resource (matches Terraform resource)
        # S5 audit fix: use bucket name (not "name-pab") so IaC matching works.
        # Terraform convention: resource "aws_s3_bucket_public_access_block" "my_bucket" {}
        # → name = "my_bucket" which often matches the bucket name or its TF resource name.
        if public_access_block:
            resources.append(ResourceModel(
                resource_type="aws_s3_bucket_public_access_block",
                name=name,  # was: f"{name}-pab" — never matched IaC names
                attributes={
                    "bucket": name,
                    **public_access_block,
                    "_aws_id": name,
                },
                source_file=SOURCE,
                line_number=0,
            ))

        # Encryption config as separate resource (matches Terraform resource)
        if encryption:
            resources.append(ResourceModel(
                resource_type="aws_s3_bucket_server_side_encryption_configuration",
                name=name,  # was: f"{name}-sse" — never matched IaC names
                attributes={
                    "bucket": name,
                    **encryption,
                    "_aws_id": name,
                },
                source_file=SOURCE,
                line_number=0,
            ))

        # ACL resource (matches aws_s3_bucket_acl)
        resources.append(ResourceModel(
            resource_type="aws_s3_bucket_acl",
            name=f"{name}-acl",
            attributes={
                "bucket": name,
                "acl": acl,
                "_aws_id": name,
            },
            source_file=SOURCE,
            line_number=0,
        ))

    logger.debug("Fetched %d S3 buckets → %d resource objects", len(response.get("Buckets", [])), len(resources))
    return resources
