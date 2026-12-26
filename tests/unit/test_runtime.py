"""Tests for the AWS Runtime Scan module (boto3 mocked)."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from tmac.models.resource import ResourceModel
from tmac.runtime.models import DriftKind


# ── EC2 service tests ──────────────────────────────────────────────────────

class TestFetchSecurityGroups:
    def test_basic_sg_conversion(self):
        from tmac.runtime.services.ec2 import fetch_security_groups

        mock_client = MagicMock()
        mock_client.get_paginator.return_value.paginate.return_value = [{
            "SecurityGroups": [{
                "GroupId": "sg-0abc123",
                "GroupName": "web-sg",
                "Description": "web",
                "VpcId": "vpc-0abc",
                "Tags": [{"Key": "Name", "Value": "web-sg"}],
                "IpPermissions": [{
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpProtocol": "tcp",
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                    "Ipv6Ranges": [],
                }],
                "IpPermissionsEgress": [{
                    "IpProtocol": "-1",
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }],
            }]
        }]

        resources = fetch_security_groups(mock_client)
        assert len(resources) == 1
        sg = resources[0]
        assert sg.resource_type == "aws_security_group"
        assert sg.name == "web-sg"
        assert sg.attributes["ingress"][0]["from_port"] == 22
        assert "0.0.0.0/0" in sg.attributes["ingress"][0]["cidr_blocks"]
        assert sg.attributes["_aws_id"] == "sg-0abc123"

    def test_sg_without_name_tag_uses_group_name(self):
        from tmac.runtime.services.ec2 import fetch_security_groups

        mock_client = MagicMock()
        mock_client.get_paginator.return_value.paginate.return_value = [{
            "SecurityGroups": [{
                "GroupId": "sg-xyz",
                "GroupName": "default",
                "Tags": [],
                "IpPermissions": [],
                "IpPermissionsEgress": [],
            }]
        }]

        resources = fetch_security_groups(mock_client)
        assert resources[0].name == "default"


class TestFetchInstances:
    def test_running_instance_fetched(self):
        from tmac.runtime.services.ec2 import fetch_instances

        mock_client = MagicMock()
        mock_client.get_paginator.return_value.paginate.return_value = [{
            "Reservations": [{
                "Instances": [{
                    "InstanceId": "i-0abc",
                    "InstanceType": "t3.medium",
                    "State": {"Name": "running"},
                    "SubnetId": "subnet-0abc",
                    "SecurityGroups": [{"GroupId": "sg-0abc"}],
                    "Tags": [{"Key": "Name", "Value": "web-server"}],
                    "MetadataOptions": {"HttpTokens": "optional"},
                    "IamInstanceProfile": {"Arn": "arn:aws:iam::123:instance-profile/my-profile"},
                }]
            }]
        }]

        resources = fetch_instances(mock_client)
        assert len(resources) == 1
        inst = resources[0]
        assert inst.resource_type == "aws_instance"
        assert inst.name == "web-server"
        assert inst.attributes["metadata_options"]["http_tokens"] == "optional"
        assert "sg-0abc" in inst.attributes["vpc_security_group_ids"]

    def test_terminated_instance_skipped(self):
        from tmac.runtime.services.ec2 import fetch_instances

        mock_client = MagicMock()
        mock_client.get_paginator.return_value.paginate.return_value = [{
            "Reservations": [{
                "Instances": [{
                    "InstanceId": "i-dead",
                    "InstanceType": "t2.micro",
                    "State": {"Name": "terminated"},
                    "Tags": [],
                    "SecurityGroups": [],
                    "MetadataOptions": {},
                }]
            }]
        }]

        resources = fetch_instances(mock_client)
        assert resources == []


# ── S3 service tests ───────────────────────────────────────────────────────

class TestFetchBuckets:
    def test_private_bucket_no_public_acl(self):
        from tmac.runtime.services.s3 import fetch_buckets

        mock_client = MagicMock()
        mock_client.list_buckets.return_value = {
            "Buckets": [{"Name": "my-private-bucket"}]
        }
        mock_client.get_bucket_acl.return_value = {
            "Grants": [{"Grantee": {"Type": "CanonicalUser"}, "Permission": "FULL_CONTROL"}]
        }
        mock_client.get_bucket_encryption.side_effect = Exception("NoSuchConfig")
        mock_client.get_bucket_logging.return_value = {}
        mock_client.get_bucket_versioning.return_value = {"Status": "Enabled"}
        mock_client.get_public_access_block.side_effect = Exception("NoSuchConfig")

        resources = fetch_buckets(mock_client)
        bucket = next(r for r in resources if r.resource_type == "aws_s3_bucket")
        assert bucket.name == "my-private-bucket"
        assert bucket.attributes["acl"] == "private"

    def test_public_bucket_detected(self):
        from tmac.runtime.services.s3 import fetch_buckets

        mock_client = MagicMock()
        mock_client.list_buckets.return_value = {"Buckets": [{"Name": "pub-bucket"}]}
        mock_client.get_bucket_acl.return_value = {
            "Grants": [{
                "Grantee": {
                    "Type": "Group",
                    "URI": "http://acs.amazonaws.com/groups/global/AllUsers"
                },
                "Permission": "READ"
            }]
        }
        mock_client.get_bucket_encryption.side_effect = Exception("NoSuchConfig")
        mock_client.get_bucket_logging.return_value = {}
        mock_client.get_bucket_versioning.return_value = {}
        mock_client.get_public_access_block.side_effect = Exception("NoSuchConfig")

        resources = fetch_buckets(mock_client)
        bucket = next(r for r in resources if r.resource_type == "aws_s3_bucket")
        assert bucket.attributes["acl"] == "public-read"


# ── RDS service tests ──────────────────────────────────────────────────────

class TestFetchDbInstances:
    def test_unencrypted_rds(self):
        from tmac.runtime.services.rds import fetch_db_instances

        mock_client = MagicMock()
        mock_client.get_paginator.return_value.paginate.return_value = [{
            "DBInstances": [{
                "DBInstanceIdentifier": "prod-mysql",
                "Engine": "mysql",
                "DBInstanceStatus": "available",
                "StorageEncrypted": False,
                "PubliclyAccessible": True,
                "MultiAZ": False,
                "DeletionProtection": False,
                "IAMDatabaseAuthenticationEnabled": False,
                "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-0abc"}],
                "BackupRetentionPeriod": 0,
            }]
        }]

        resources = fetch_db_instances(mock_client)
        assert len(resources) == 1
        db = resources[0]
        assert db.resource_type == "aws_db_instance"
        assert db.attributes["storage_encrypted"] is False
        assert db.attributes["publicly_accessible"] is True
        assert "sg-0abc" in db.attributes["vpc_security_group_ids"]


# ── KMS service tests ──────────────────────────────────────────────────────

class TestFetchKmsKeys:
    def test_customer_key_without_rotation(self):
        from tmac.runtime.services.kms import fetch_keys

        mock_client = MagicMock()
        mock_client.get_paginator.return_value.paginate.return_value = [{
            "Keys": [{"KeyId": "key-0abc123"}]
        }]
        mock_client.describe_key.return_value = {
            "KeyMetadata": {
                "KeyId": "key-0abc123",
                "Arn": "arn:aws:kms:us-east-1:123:key/key-0abc123",
                "KeyManager": "CUSTOMER",
                "KeyState": "Enabled",
                "Enabled": True,
                "KeyUsage": "ENCRYPT_DECRYPT",
                "Description": "my key",
            }
        }
        mock_client.get_key_rotation_status.return_value = {"KeyRotationEnabled": False}
        mock_client.get_key_policy.return_value = {"Policy": '{"Statement":[]}'}
        mock_client.list_aliases.return_value = {
            "Aliases": [{"AliasName": "alias/my-key"}]
        }

        resources = fetch_keys(mock_client)
        assert len(resources) == 1
        key = resources[0]
        assert key.resource_type == "aws_kms_key"
        assert key.attributes["enable_key_rotation"] is False

    def test_aws_managed_key_skipped(self):
        from tmac.runtime.services.kms import fetch_keys

        mock_client = MagicMock()
        mock_client.get_paginator.return_value.paginate.return_value = [{
            "Keys": [{"KeyId": "key-aws"}]
        }]
        mock_client.describe_key.return_value = {
            "KeyMetadata": {
                "KeyId": "key-aws",
                "KeyManager": "AWS",  # AWS-managed, should be skipped
                "KeyState": "Enabled",
                "Enabled": True,
            }
        }

        resources = fetch_keys(mock_client)
        assert resources == []


# ── RuntimeFetcher integration test ───────────────────────────────────────

class TestRuntimeFetcher:
    @patch("tmac.runtime.fetcher._require_boto3")
    def test_fetcher_import_error_message(self, mock_boto):
        mock_boto.side_effect = ImportError(
            "boto3 is required for AWS Runtime Scan. "
            "Install it with: pip install 'tmac-stride[aws]'"
        )
        with pytest.raises(ImportError, match="tmac-stride\\[aws\\]"):
            from tmac.runtime.fetcher import RuntimeFetcher
            RuntimeFetcher()

    def test_fetcher_init(self):
        """RuntimeFetcher initializes without boto3 until fetch() is called."""
        with patch("tmac.runtime.fetcher._require_boto3", return_value=MagicMock()):
            from tmac.runtime.fetcher import RuntimeFetcher
            fetcher = RuntimeFetcher(profile="test", region="eu-west-1")
            assert fetcher.profile == "test"
            assert fetcher.region == "eu-west-1"


# ── DriftDetector tests ────────────────────────────────────────────────────

class TestDriftModels:
    def test_drift_report_counts(self):
        from tmac.runtime.models import DriftFinding, DriftKind, DriftReport, AttributeDiff
        from tmac.models.finding import ScanMetadata

        findings = [
            DriftFinding(kind=DriftKind.DRIFT, resource_type="aws_security_group",
                         resource_id="sg-0abc", resource_name="web-sg",
                         attribute_diffs=[AttributeDiff(attribute="ingress", iac_value=[], aws_value=[{"from_port": 22}])]),
            DriftFinding(kind=DriftKind.GHOST, resource_type="aws_s3_bucket",
                         resource_id="unknown-bucket", resource_name="unknown-bucket"),
            DriftFinding(kind=DriftKind.ORPHAN, resource_type="aws_db_instance",
                         resource_id="old-db", resource_name="old-db"),
        ]
        metadata = ScanMetadata(scanned_directory="./infra")
        report = DriftReport.from_findings(findings, metadata=metadata, total_iac=10, total_aws=8)

        assert report.drift_count == 1
        assert report.ghost_count == 1
        assert report.orphan_count == 1
        assert report.total_iac_resources == 10
        assert report.total_aws_resources == 8
