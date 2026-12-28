"""KMS service fetcher — customer-managed keys."""

from __future__ import annotations

import logging
from typing import Any, List

from tmac.models.resource import ResourceModel

logger = logging.getLogger(__name__)

SOURCE = "<aws-runtime:kms>"


def fetch_keys(kms_client: Any) -> List[ResourceModel]:
    """Fetch customer-managed KMS keys and their rotation status."""
    resources: List[ResourceModel] = []
    paginator = kms_client.get_paginator("list_keys")

    for page in paginator.paginate():
        for key_stub in page.get("Keys", []):
            key_id = key_stub["KeyId"]
            try:
                meta = kms_client.describe_key(KeyId=key_id)["KeyMetadata"]

                # Only process customer-managed keys (not AWS-managed)
                if meta.get("KeyManager") != "CUSTOMER":
                    continue
                if meta.get("KeyState") in ("PendingDeletion", "Disabled"):
                    continue

                # Key rotation
                rotation_enabled = False
                try:
                    rot_resp = kms_client.get_key_rotation_status(KeyId=key_id)
                    rotation_enabled = rot_resp.get("KeyRotationEnabled", False)
                except Exception as _e:
                    logger.debug("Skipped: %s", _e)

                # Key policy (check for public access)
                policy_allows_all = False
                try:
                    policy_resp = kms_client.get_key_policy(KeyId=key_id, PolicyName="default")
                    policy_str = policy_resp.get("Policy", "{}")
                    policy_allows_all = '"Principal": "*"' in policy_str or '"AWS": "*"' in policy_str
                except Exception as _e:
                    logger.debug("Skipped: %s", _e)

                alias = meta.get("KeyId", key_id)
                try:
                    # Paginate list_aliases to handle keys with many aliases
                    alias_paginator = kms_client.get_paginator("list_aliases")
                    for alias_page in alias_paginator.paginate(KeyId=key_id):
                        for a in alias_page.get("Aliases", []):
                            if not a["AliasName"].startswith("alias/aws/"):
                                alias = a["AliasName"].replace("alias/", "")
                                break
                        else:
                            continue
                        break
                except Exception as _e:
                    logger.debug("Skipped: %s", _e)

                resources.append(ResourceModel(
                    resource_type="aws_kms_key",
                    name=alias,
                    attributes={
                        "key_id": key_id,
                        "arn": meta.get("Arn", ""),
                        "description": meta.get("Description", ""),
                        "enable_key_rotation": rotation_enabled,
                        "is_enabled": meta.get("Enabled", True),
                        "deletion_window_in_days": meta.get("PendingDeletionWindowInDays"),
                        "key_usage": meta.get("KeyUsage", "ENCRYPT_DECRYPT"),
                        "policy_allows_all_principals": policy_allows_all,
                        "_aws_id": meta.get("Arn", key_id),
                    },
                    source_file=SOURCE,
                    line_number=0,
                ))
            except Exception as e:
                logger.debug("Could not fetch KMS key %s: %s", key_id, e)

    logger.debug("Fetched %d KMS keys", len(resources))
    return resources
