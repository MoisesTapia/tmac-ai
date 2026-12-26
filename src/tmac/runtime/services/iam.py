"""IAM service fetcher — roles, policies, users."""

from __future__ import annotations

import json
import logging
from typing import Any, List
from urllib.parse import unquote_plus

from tmac.models.resource import ResourceModel

logger = logging.getLogger(__name__)

SOURCE = "<aws-runtime:iam>"


def fetch_roles(iam_client: Any) -> List[ResourceModel]:
    """Convert IAM roles + inline/attached policies to ResourceModel list."""
    resources: List[ResourceModel] = []
    paginator = iam_client.get_paginator("list_roles")

    for page in paginator.paginate():
        for role in page.get("Roles", []):
            role_name = role["RoleName"]

            # Assume role policy
            assume_policy = json.dumps(role.get("AssumeRolePolicyDocument", {}))

            # Inline policies
            inline_policies: list = []
            try:
                ip_paginator = iam_client.get_paginator("list_role_policies")
                for ip_page in ip_paginator.paginate(RoleName=role_name):
                    for policy_name in ip_page.get("PolicyNames", []):
                        try:
                            resp = iam_client.get_role_policy(
                                RoleName=role_name, PolicyName=policy_name
                            )
                            # Policy document is URL-encoded
                            doc = resp.get("PolicyDocument", {})
                            if isinstance(doc, str):
                                doc = json.loads(unquote_plus(doc))
                            inline_policies.append({
                                "name": policy_name,
                                "policy": json.dumps(doc),
                            })
                        except Exception as e:
                            logger.debug("Could not fetch inline policy %s: %s", policy_name, e)
            except Exception as e:
                logger.debug("Could not list inline policies for %s: %s", role_name, e)

            # Attached managed policies (inline in the role attributes for rule matching)
            managed_policies: list = []
            try:
                ap_paginator = iam_client.get_paginator("list_attached_role_policies")
                for ap_page in ap_paginator.paginate(RoleName=role_name):
                    for policy in ap_page.get("AttachedPolicies", []):
                        try:
                            # Get the policy document of the managed policy
                            pv = iam_client.get_policy(PolicyArn=policy["PolicyArn"])
                            version_id = pv["Policy"]["DefaultVersionId"]
                            pv_doc = iam_client.get_policy_version(
                                PolicyArn=policy["PolicyArn"],
                                VersionId=version_id,
                            )
                            doc = pv_doc.get("PolicyVersion", {}).get("Document", {})
                            managed_policies.append({
                                "name": policy["PolicyName"],
                                "arn": policy["PolicyArn"],
                                "policy": json.dumps(doc),
                            })
                        except Exception as e:
                            logger.debug("Could not fetch managed policy %s: %s", policy["PolicyArn"], e)
            except Exception as e:
                logger.debug("Could not list attached policies for %s: %s", role_name, e)

            resources.append(ResourceModel(
                resource_type="aws_iam_role",
                name=role_name,
                attributes={
                    "name": role_name,
                    "arn": role.get("Arn", ""),
                    "assume_role_policy": assume_policy,
                    "path": role.get("Path", "/"),
                    "max_session_duration": role.get("MaxSessionDuration", 3600),
                    "inline_policy": inline_policies,
                    "managed_policy_arns": [p["arn"] for p in managed_policies],
                    "_managed_policies": managed_policies,
                    "_aws_id": role.get("Arn", role_name),
                },
                source_file=SOURCE,
                line_number=0,
            ))

    logger.debug("Fetched %d IAM roles", len(resources))
    return resources


def fetch_users(iam_client: Any) -> List[ResourceModel]:
    """Fetch IAM users and flag security issues (console access, no MFA, old access keys)."""
    resources: List[ResourceModel] = []
    paginator = iam_client.get_paginator("list_users")

    for page in paginator.paginate():
        for user in page.get("Users", []):
            uname = user["UserName"]

            # Login profile (console access)
            has_console = False
            try:
                iam_client.get_login_profile(UserName=uname)
                has_console = True
            except iam_client.exceptions.NoSuchEntityException:
                pass
            except Exception as _e:
                logger.debug("Skipped: %s", _e)

            # MFA devices
            mfa_devices: list = []
            try:
                mfa_resp = iam_client.list_mfa_devices(UserName=uname)
                mfa_devices = mfa_resp.get("MFADevices", [])
            except Exception as _e:
                logger.debug("Skipped: %s", _e)

            # Access keys
            access_keys: list = []
            try:
                ak_resp = iam_client.list_access_keys(UserName=uname)
                access_keys = ak_resp.get("AccessKeyMetadata", [])
            except Exception as _e:
                logger.debug("Skipped: %s", _e)

            resources.append(ResourceModel(
                resource_type="aws_iam_user",
                name=uname,
                attributes={
                    "name": uname,
                    "arn": user.get("Arn", ""),
                    "path": user.get("Path", "/"),
                    "has_console_access": has_console,
                    "mfa_enabled": len(mfa_devices) > 0,
                    "mfa_device_count": len(mfa_devices),
                    "access_key_count": len(access_keys),
                    "active_access_keys": [
                        k for k in access_keys if k.get("Status") == "Active"
                    ],
                    "_aws_id": user.get("Arn", uname),
                },
                source_file=SOURCE,
                line_number=0,
            ))

    logger.debug("Fetched %d IAM users", len(resources))
    return resources
