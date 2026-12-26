"""EC2 service fetcher — instances, security groups, subnets."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, Dict, List

from tmac.models.resource import ResourceModel

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)

SOURCE = "<aws-runtime:ec2>"


def _tag(tags: List[Dict], key: str, default: str = "") -> str:
    """Extract a tag value by key from an AWS tags list."""
    for t in tags or []:
        if t.get("Key") == key:
            return t.get("Value", default)
    return default


def fetch_security_groups(ec2_client: Any) -> List[ResourceModel]:
    """Convert describe_security_groups() to ResourceModel list."""
    resources: List[ResourceModel] = []
    paginator = ec2_client.get_paginator("describe_security_groups")
    for page in paginator.paginate():
        for sg in page.get("SecurityGroups", []):
            name = _tag(sg.get("Tags", []), "Name") or sg.get("GroupName", sg["GroupId"])
            ingress = [
                {
                    "from_port": rule.get("FromPort", 0),
                    "to_port": rule.get("ToPort", 0),
                    "protocol": rule.get("IpProtocol", "-1"),
                    "cidr_blocks": [r["CidrIp"] for r in rule.get("IpRanges", [])],
                    "ipv6_cidr_blocks": [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])],
                }
                for rule in sg.get("IpPermissions", [])
            ]
            egress = [
                {
                    "from_port": rule.get("FromPort", 0),
                    "to_port": rule.get("ToPort", 0),
                    "protocol": rule.get("IpProtocol", "-1"),
                    "cidr_blocks": [r["CidrIp"] for r in rule.get("IpRanges", [])],
                }
                for rule in sg.get("IpPermissionsEgress", [])
            ]
            resources.append(ResourceModel(
                resource_type="aws_security_group",
                name=name,
                attributes={
                    "group_id": sg["GroupId"],
                    "group_name": sg.get("GroupName", ""),
                    "vpc_id": sg.get("VpcId", ""),
                    "description": sg.get("Description", ""),
                    "ingress": ingress,
                    "egress": egress,
                    "_aws_id": sg["GroupId"],
                },
                source_file=SOURCE,
                line_number=0,
            ))
    logger.debug("Fetched %d security groups", len(resources))
    return resources


def fetch_instances(ec2_client: Any) -> List[ResourceModel]:
    """Convert describe_instances() to ResourceModel list."""
    resources: List[ResourceModel] = []
    paginator = ec2_client.get_paginator("describe_instances")
    for page in paginator.paginate():
        for reservation in page.get("Reservations", []):
            for inst in reservation.get("Instances", []):
                if inst.get("State", {}).get("Name") in ("terminated", "shutting-down"):
                    continue
                name = _tag(inst.get("Tags", []), "Name") or inst["InstanceId"]
                sg_ids = [sg["GroupId"] for sg in inst.get("SecurityGroups", [])]
                resources.append(ResourceModel(
                    resource_type="aws_instance",
                    name=name,
                    attributes={
                        "instance_id": inst["InstanceId"],
                        "instance_type": inst.get("InstanceType", ""),
                        "ami": inst.get("ImageId", ""),
                        "subnet_id": inst.get("SubnetId", ""),
                        "vpc_security_group_ids": sg_ids,
                        "associate_public_ip_address": bool(inst.get("PublicIpAddress")),
                        "public_ip": inst.get("PublicIpAddress"),
                        "iam_instance_profile": (
                            inst.get("IamInstanceProfile", {}).get("Arn", "")
                        ),
                        "metadata_options": {
                            "http_tokens": inst.get("MetadataOptions", {}).get("HttpTokens", "optional"),
                            "http_endpoint": inst.get("MetadataOptions", {}).get("HttpEndpoint", "enabled"),
                        },
                        "ebs_optimized": inst.get("EbsOptimized", False),
                        "monitoring": inst.get("Monitoring", {}).get("State", "disabled"),
                        "_aws_id": inst["InstanceId"],
                    },
                    source_file=SOURCE,
                    line_number=0,
                ))
    logger.debug("Fetched %d EC2 instances", len(resources))
    return resources


def fetch_subnets(ec2_client: Any) -> List[ResourceModel]:
    """Convert describe_subnets() to ResourceModel list."""
    resources: List[ResourceModel] = []
    paginator = ec2_client.get_paginator("describe_subnets")
    for page in paginator.paginate():
        for subnet in page.get("Subnets", []):
            name = _tag(subnet.get("Tags", []), "Name") or subnet["SubnetId"]
            resources.append(ResourceModel(
                resource_type="aws_subnet",
                name=name,
                attributes={
                    "subnet_id": subnet["SubnetId"],
                    "vpc_id": subnet.get("VpcId", ""),
                    "cidr_block": subnet.get("CidrBlock", ""),
                    "availability_zone": subnet.get("AvailabilityZone", ""),
                    "map_public_ip_on_launch": subnet.get("MapPublicIpOnLaunch", False),
                    "_aws_id": subnet["SubnetId"],
                },
                source_file=SOURCE,
                line_number=0,
            ))
    logger.debug("Fetched %d subnets", len(resources))
    return resources
