"""RuntimeFetcher — orchestrates boto3 calls and returns List[ResourceModel].

The fetched resources use the same ResourceModel schema as the Terraform
parser, so the existing STRIDE rule engine works without modifications.

Install the AWS extra before using:
    pip install tmac-stride[aws]
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional

from tmac.models.resource import ResourceModel

logger = logging.getLogger(__name__)

# Services available for scanning
AVAILABLE_SERVICES = ["ec2", "s3", "rds", "iam", "lambda", "kms", "cloudtrail"]


def _require_boto3() -> Any:
    """Import boto3 or raise a clear error if not installed."""
    try:
        import boto3  # type: ignore
        return boto3
    except ImportError as e:
        raise ImportError(
            "boto3 is required for AWS Runtime Scan. "
            "Install it with: pip install 'tmac-stride[aws]'"
        ) from e


class RuntimeFetcher:
    """Fetches live AWS infrastructure and converts it to ResourceModel objects.

    Args:
        profile:    AWS profile name (from ~/.aws/credentials).
        region:     AWS region to scan.
        role_arn:   IAM role ARN to assume (cross-account / least-privilege).
        external_id: External ID for role assumption.
        services:   List of AWS services to scan. Defaults to all available.
    """

    def __init__(
        self,
        profile: Optional[str] = None,
        region: str = "us-east-1",
        role_arn: Optional[str] = None,
        external_id: Optional[str] = None,
        services: Optional[List[str]] = None,
    ) -> None:
        self._boto3 = _require_boto3()
        self.profile = profile
        self.region = region
        self.role_arn = role_arn
        self.external_id = external_id
        self.services = services or AVAILABLE_SERVICES
        self._session: Any = None
        self._session_expiry: float = 0.0  # Unix timestamp; 0 = not set

    def _get_session(self) -> Any:
        """Create or reuse a boto3 Session, with optional role assumption.

        For assumed-role sessions, the session is refreshed when the STS
        credentials are within 5 minutes of expiry (default lifetime: 1h).
        """
        import time as _time
        # Refresh if: session not created yet, OR assumed-role creds are near expiry
        if self._session is not None:
            if not self.role_arn or _time.time() < self._session_expiry - 300:
                return self._session  # still valid (> 5 min remaining)
            logger.debug("STS credentials near expiry — refreshing session")

        boto3 = self._boto3
        session = boto3.Session(
            profile_name=self.profile,
            region_name=self.region,
        )

        if self.role_arn:
            sts = session.client("sts")
            assume_kwargs: dict = {
                "RoleArn": self.role_arn,
                "RoleSessionName": "tmac-runtime-scan",
            }
            if self.external_id:
                assume_kwargs["ExternalId"] = self.external_id
            # B2 audit fix: wrap in try/except to prevent raw STS error messages
            # (which can include ARN, account ID, and boto3 request details) from
            # surfacing in logs via the per-service exception handler.
            try:
                response = sts.assume_role(**assume_kwargs)
            except Exception as exc:
                # Extract only the error code — not the full response which may
                # include the account ARN and other sensitive details.
                err_code = getattr(getattr(exc, "response", {}), "get", lambda k, d=None: d)("Error", {}).get("Code", "UnknownError")
                try:
                    err_code = exc.response["Error"]["Code"]  # type: ignore[union-attr]
                except Exception:
                    err_code = type(exc).__name__
                raise RuntimeError(
                    f"STS AssumeRole failed ({err_code}): "
                    "check that the role ARN is correct and the calling principal has sts:AssumeRole permission."
                ) from None
            creds = response["Credentials"]
            session = boto3.Session(
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                region_name=self.region,
            )
            # Store expiry as a Unix timestamp for comparison in future calls
            expiry = creds.get("Expiration")
            if expiry is not None:
                try:
                    import time as _t
                    self._session_expiry = expiry.timestamp()
                except Exception:
                    # Fallback: assume 1 hour from now
                    import time as _t
                    self._session_expiry = _t.time() + 3600

        self._session = session
        return session

    def _client(self, service: str) -> Any:
        """Create a boto3 client for the given service with a connection/read timeout.

        B3 audit fix: without a timeout, a slow AWS endpoint can hang the scan
        indefinitely in a CI/CD pipeline.
        """
        try:
            from botocore.config import Config as _BotocoreConfig  # type: ignore[import]
            _config = _BotocoreConfig(
                connect_timeout=10,
                read_timeout=30,
                retries={"max_attempts": 2, "mode": "standard"},
            )
        except ImportError:
            _config = None  # type: ignore[assignment]
        kwargs: dict = {"region_name": self.region}
        if _config is not None:
            kwargs["config"] = _config
        return self._get_session().client(service, **kwargs)

    def fetch(self) -> List[ResourceModel]:
        """Fetch all configured AWS services and return a flat list of ResourceModel.

        Returns:
            List of ResourceModel objects ready for the STRIDE rule engine.
        """
        all_resources: List[ResourceModel] = []
        # Services that could not be read: an empty result must not look clean.
        self.errors: Dict[str, str] = {}
        fetched_counts: Dict[str, int] = {}

        service_map = {
            "ec2": self._fetch_ec2,
            "s3": self._fetch_s3,
            "rds": self._fetch_rds,
            "iam": self._fetch_iam,
            "lambda": self._fetch_lambda,
            "kms": self._fetch_kms,
            "cloudtrail": self._fetch_cloudtrail,
        }

        for svc in self.services:
            if svc not in service_map:
                logger.warning("Unknown service '%s' — skipping", svc)
                self.errors[svc] = "unknown service"
                continue
            try:
                start = time.time()
                resources = service_map[svc]()
                elapsed = time.time() - start
                fetched_counts[svc] = len(resources)
                all_resources.extend(resources)
                logger.info("%-12s %3d resources (%.2fs)", svc, len(resources), elapsed)
            except Exception as e:
                logger.warning("Failed to fetch service '%s': %s", svc, e)
                self.errors[svc] = str(e)
                fetched_counts[svc] = 0

        total = sum(fetched_counts.values())
        logger.info(
            "Runtime fetch complete: %d resources from %s (region: %s)",
            total, self.region, ", ".join(f"{s}={c}" for s, c in fetched_counts.items()),
        )
        return all_resources

    # ── Per-service fetchers ───────────────────────────────────────────────

    def _fetch_ec2(self) -> List[ResourceModel]:
        from tmac.runtime.services.ec2 import (
            fetch_instances,
            fetch_security_groups,
            fetch_subnets,
        )
        client = self._client("ec2")
        resources: List[ResourceModel] = []
        resources.extend(fetch_security_groups(client))
        resources.extend(fetch_instances(client))
        resources.extend(fetch_subnets(client))
        return resources

    def _fetch_s3(self) -> List[ResourceModel]:
        from tmac.runtime.services.s3 import fetch_buckets
        # S3 is global — always use us-east-1 for the client
        client = self._get_session().client("s3", region_name="us-east-1")
        return fetch_buckets(client)

    def _fetch_rds(self) -> List[ResourceModel]:
        from tmac.runtime.services.rds import fetch_db_instances
        return fetch_db_instances(self._client("rds"))

    def _fetch_iam(self) -> List[ResourceModel]:
        from tmac.runtime.services.iam import fetch_roles, fetch_users
        # IAM is global
        client = self._get_session().client("iam", region_name="us-east-1")
        resources: List[ResourceModel] = []
        resources.extend(fetch_roles(client))
        resources.extend(fetch_users(client))
        return resources

    def _fetch_lambda(self) -> List[ResourceModel]:
        from tmac.runtime.services.lambda_svc import fetch_functions
        return fetch_functions(self._client("lambda"))

    def _fetch_kms(self) -> List[ResourceModel]:
        from tmac.runtime.services.kms import fetch_keys
        return fetch_keys(self._client("kms"))

    def _fetch_cloudtrail(self) -> List[ResourceModel]:
        from tmac.runtime.services.cloudtrail import fetch_trails
        return fetch_trails(self._client("cloudtrail"))
