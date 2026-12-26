"""Lambda service fetcher."""

from __future__ import annotations

import logging
from typing import Any, List

from tmac.models.resource import ResourceModel

logger = logging.getLogger(__name__)

SOURCE = "<aws-runtime:lambda>"


def fetch_functions(lambda_client: Any) -> List[ResourceModel]:
    """Convert list_functions() to ResourceModel list."""
    resources: List[ResourceModel] = []
    paginator = lambda_client.get_paginator("list_functions")

    for page in paginator.paginate():
        for fn in page.get("Functions", []):
            fname = fn["FunctionName"]

            # VPC config
            vpc = fn.get("VpcConfig", {})
            vpc_config: dict = {}
            if vpc.get("VpcId"):
                vpc_config = {
                    "vpc_id": vpc.get("VpcId", ""),
                    "subnet_ids": vpc.get("SubnetIds", []),
                    "security_group_ids": vpc.get("SecurityGroupIds", []),
                }

            # Function URL config (check if public)
            url_auth_type = None
            try:
                url_resp = lambda_client.get_function_url_config(FunctionName=fname)
                url_auth_type = url_resp.get("AuthType", "AWS_IAM")
            except lambda_client.exceptions.ResourceNotFoundException:
                pass
            except Exception as e:
                logger.debug("Could not get URL config for %s: %s", fname, e)

            resources.append(ResourceModel(
                resource_type="aws_lambda_function",
                name=fname,
                attributes={
                    "function_name": fname,
                    "runtime": fn.get("Runtime", ""),
                    "handler": fn.get("Handler", ""),
                    "role": fn.get("Role", ""),
                    "timeout": fn.get("Timeout", 3),
                    "memory_size": fn.get("MemorySize", 128),
                    "reserved_concurrent_executions": fn.get("ReservedConcurrentExecutions"),
                    "vpc_config": vpc_config if vpc_config else None,
                    # Tracing
                    "tracing_config": {
                        "mode": fn.get("TracingConfig", {}).get("Mode", "PassThrough")
                    },
                    # Public URL
                    "url_auth_type": url_auth_type,
                    "_aws_id": fn.get("FunctionArn", fname),
                },
                source_file=SOURCE,
                line_number=0,
            ))

    logger.debug("Fetched %d Lambda functions", len(resources))
    return resources
