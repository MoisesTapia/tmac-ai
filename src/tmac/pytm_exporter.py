"""pytm_exporter — generates OWASP pytm Python code from TMAC resource models.

Reads an IaC directory (Terraform, CFN, Kubernetes, Bicep, Compose) using
TMAC's parsers and emits a runnable tm.py Python script using pytm's abstract
element types.

Design principle
────────────────
Cloud provider resources are mapped to pytm's simple element vocabulary:
  Server       — compute, APIs, load balancers, proxies
  Datastore    — databases, caches, object storage, queues, streams
  Lambda       — serverless functions, jobs, batch workers
  LLM          — AI/ML services, generative AI
  Actor        — human users, IAM identities, service accounts
  Boundary     — VPCs, subnets, namespaces, security groups, WAFs
  ExternalEntity — external third-party services

The mapping is intentionally conservative: when in doubt, use Server.
Data flows are inferred from the TMAC dependency graph.

Generated script workflow:
  tmac export pytm --dir ./infra -o tm_infra.py
  python tm_infra.py --json pytm-output.json
"""

from __future__ import annotations

import json
import keyword
import logging
import re
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Comprehensive resource-type → (pytm_class, datastore_type, is_encrypted_check)
# ---------------------------------------------------------------------------
#
# Matching is by substring — evaluated in order, longest match wins.
# Covers: Terraform AWS/Azure/GCP, CloudFormation, Kubernetes, Docker Compose.
#
# Format: (substring, pytm_class, DatastoreType_or_None, notes)

_RESOURCE_MAP: list[tuple[str, str, str | None, str]] = [
    # ── LLM / AI ──────────────────────────────────────────────────────────
    ("bedrock",             "LLM",       None,                "AWS Bedrock"),
    ("sagemaker",           "LLM",       None,                "AWS SageMaker"),
    ("comprehend",          "LLM",       None,                "AWS Comprehend"),
    ("rekognition",         "LLM",       None,                "AWS Rekognition"),
    ("textract",            "LLM",       None,                "AWS Textract"),
    ("lex",                 "LLM",       None,                "AWS Lex"),
    ("polly",               "LLM",       None,                "AWS Polly"),
    ("transcribe",          "LLM",       None,                "AWS Transcribe"),
    ("translate",           "LLM",       None,                "AWS Translate"),
    ("personalize",         "LLM",       None,                "AWS Personalize"),
    ("cognitive",           "LLM",       None,                "Azure Cognitive Services"),
    ("openai",              "LLM",       None,                "OpenAI"),
    ("anthropic",           "LLM",       None,                "Anthropic"),
    ("vertexai",            "LLM",       None,                "GCP Vertex AI"),
    ("vertex_ai",           "LLM",       None,                "GCP Vertex AI"),
    ("aiplatform",          "LLM",       None,                "GCP AI Platform"),
    ("machinelearning",     "LLM",       None,                "Azure ML"),
    ("machine_learning",    "LLM",       None,                "Azure ML"),
    ("mlworkspace",         "LLM",       None,                "Azure ML Workspace"),

    # ── Lambda / Serverless ───────────────────────────────────────────────
    ("aws_lambda",          "Lambda",    None,                "AWS Lambda"),
    ("lambda_function",     "Lambda",    None,                "AWS Lambda"),
    ("function_app",        "Lambda",    None,                "Azure Function App"),
    ("google_cloudfunctions", "Lambda",  None,                "GCP Cloud Functions"),
    ("cloud_function",      "Lambda",    None,                "GCP Cloud Functions"),
    ("cloud_run",           "Lambda",    None,                "GCP Cloud Run"),
    ("aws_sfn",             "Lambda",    None,                "AWS Step Functions"),
    ("step_function",       "Lambda",    None,                "AWS Step Functions"),
    ("k8s_job",             "Lambda",    None,                "Kubernetes Job"),
    ("k8s_cronjob",         "Lambda",    None,                "Kubernetes CronJob"),
    ("batch",               "Lambda",    None,                "AWS/Azure Batch"),

    # ── Datastore — SQL ───────────────────────────────────────────────────
    ("aws_db_instance",     "Datastore", "DatastoreType.SQL", "AWS RDS"),
    ("aws_rds",             "Datastore", "DatastoreType.SQL", "AWS RDS"),
    ("aurora",              "Datastore", "DatastoreType.SQL", "AWS Aurora"),
    ("redshift",            "Datastore", "DatastoreType.SQL", "AWS Redshift"),
    ("aws_docdb",           "Datastore", "DatastoreType.NOSQL", "AWS DocumentDB"),
    ("Microsoft.Sql",       "Datastore", "DatastoreType.SQL", "Azure SQL"),
    ("sqlserver",           "Datastore", "DatastoreType.SQL", "SQL Server"),
    ("postgresql",          "Datastore", "DatastoreType.SQL", "PostgreSQL"),
    ("mysql",               "Datastore", "DatastoreType.SQL", "MySQL"),
    ("google_sql",          "Datastore", "DatastoreType.SQL", "GCP Cloud SQL"),
    ("alloydb",             "Datastore", "DatastoreType.SQL", "GCP AlloyDB"),
    ("spanner",             "Datastore", "DatastoreType.SQL", "GCP Spanner"),
    ("DBforPostgre",        "Datastore", "DatastoreType.SQL", "Azure PostgreSQL"),
    ("DBforMySQL",          "Datastore", "DatastoreType.SQL", "Azure MySQL"),
    ("aws_neptune",         "Datastore", "DatastoreType.NOSQL", "AWS Neptune"),

    # ── Datastore — NoSQL ─────────────────────────────────────────────────
    ("dynamodb",            "Datastore", "DatastoreType.NOSQL", "AWS DynamoDB"),
    ("cosmos",              "Datastore", "DatastoreType.NOSQL", "Azure Cosmos DB"),
    ("mongodb",             "Datastore", "DatastoreType.NOSQL", "MongoDB"),
    ("firestore",           "Datastore", "DatastoreType.NOSQL", "GCP Firestore"),
    ("bigtable",            "Datastore", "DatastoreType.NOSQL", "GCP Bigtable"),
    ("datastore",           "Datastore", "DatastoreType.NOSQL", "GCP Datastore"),
    ("opensearch",          "Datastore", "DatastoreType.NOSQL", "AWS OpenSearch"),
    ("elasticsearch",       "Datastore", "DatastoreType.NOSQL", "Elasticsearch"),
    ("k8s_config_map",      "Datastore", "DatastoreType.NOSQL", "K8s ConfigMap"),

    # ── Datastore — Cache ─────────────────────────────────────────────────
    ("elasticache",         "Datastore", "DatastoreType.CACHE", "AWS ElastiCache"),
    ("azure_cache",         "Datastore", "DatastoreType.CACHE", "Azure Cache for Redis"),
    ("redis",               "Datastore", "DatastoreType.CACHE", "Redis"),
    ("memcache",            "Datastore", "DatastoreType.CACHE", "Memcached"),
    ("memorystore",         "Datastore", "DatastoreType.CACHE", "GCP Memorystore"),

    # ── Datastore — File / Object storage ────────────────────────────────
    ("aws_s3",              "Datastore", "DatastoreType.FILE", "AWS S3"),
    ("s3_bucket",           "Datastore", "DatastoreType.FILE", "AWS S3"),
    ("storage_account",     "Datastore", "DatastoreType.FILE", "Azure Storage"),
    ("blob",                "Datastore", "DatastoreType.FILE", "Azure Blob"),
    ("google_storage",      "Datastore", "DatastoreType.FILE", "GCP GCS"),
    ("gcs",                 "Datastore", "DatastoreType.FILE", "GCP GCS"),
    ("efs",                 "Datastore", "DatastoreType.FILE", "AWS EFS"),
    ("fsx",                 "Datastore", "DatastoreType.FILE", "AWS FSx"),
    ("google_filestore",    "Datastore", "DatastoreType.FILE", "GCP Filestore"),

    # ── Datastore — Queue / Stream ────────────────────────────────────────
    ("sqs",                 "Datastore", "DatastoreType.NOSQL", "AWS SQS"),
    ("kinesis",             "Datastore", "DatastoreType.NOSQL", "AWS Kinesis"),
    ("msk",                 "Datastore", "DatastoreType.NOSQL", "AWS MSK Kafka"),
    ("service_bus",         "Datastore", "DatastoreType.NOSQL", "Azure Service Bus"),
    ("event_hub",           "Datastore", "DatastoreType.NOSQL", "Azure Event Hub"),
    ("pubsub",              "Datastore", "DatastoreType.NOSQL", "GCP Pub/Sub"),
    ("kafka",               "Datastore", "DatastoreType.NOSQL", "Kafka"),
    ("rabbitmq",            "Datastore", "DatastoreType.NOSQL", "RabbitMQ"),

    # ── Datastore — Secrets / Config ──────────────────────────────────────
    ("secretsmanager",      "Datastore", "DatastoreType.NOSQL", "AWS Secrets Manager"),
    ("ssm_parameter",       "Datastore", "DatastoreType.NOSQL", "AWS SSM Parameter Store"),
    ("key_vault",           "Datastore", "DatastoreType.NOSQL", "Azure Key Vault"),
    ("google_secret",       "Datastore", "DatastoreType.NOSQL", "GCP Secret Manager"),
    ("k8s_secret",          "Datastore", "DatastoreType.NOSQL", "K8s Secret"),

    # ── Actor — Human / Identity ──────────────────────────────────────────
    ("iam_user",            "Actor",     None,                "AWS IAM User"),
    ("iam_group",           "Actor",     None,                "AWS IAM Group"),
    ("service_account",     "Actor",     None,                "GCP/K8s Service Account"),
    ("k8s_service_account", "Actor",     None,                "K8s Service Account"),
    ("k8s_cluster_role",    "Actor",     None,                "K8s ClusterRole"),
    ("k8s_role",            "Actor",     None,                "K8s Role"),
    ("ad_user",             "Actor",     None,                "Azure AD User"),

    # ── Boundary — Network isolation ─────────────────────────────────────
    ("aws_vpc",             "Boundary",  None,                "AWS VPC"),
    ("vpc",                 "Boundary",  None,                "Virtual Private Cloud"),
    ("aws_subnet",          "Boundary",  None,                "AWS Subnet"),
    ("subnet",              "Boundary",  None,                "Subnet"),
    ("security_group",      "Boundary",  None,                "Security Group / Firewall"),
    ("network_security",    "Boundary",  None,                "Azure NSG / GCP Firewall"),
    ("vnet",                "Boundary",  None,                "Azure VNet"),
    ("virtualNetwork",      "Boundary",  None,                "Azure VNet"),
    ("k8s_namespace",       "Boundary",  None,                "K8s Namespace"),
    ("k8s_network_policy",  "Boundary",  None,                "K8s NetworkPolicy"),
    ("wafv2",               "Boundary",  None,                "AWS WAF"),
    ("waf",                 "Boundary",  None,                "WAF"),
    ("route_table",         "Boundary",  None,                "Route Table"),
    ("internet_gateway",    "Boundary",  None,                "Internet Gateway"),
    ("nat_gateway",         "Boundary",  None,                "NAT Gateway"),
    ("vpc_endpoint",        "Boundary",  None,                "VPC Endpoint"),
    ("availability_zone",   "Boundary",  None,                "Availability Zone"),
    ("k8s_ingress",         "Boundary",  None,                "K8s Ingress"),

    # ── Server — Compute ─────────────────────────────────────────────────
    ("aws_instance",        "Server",    None,                "EC2 Instance"),
    ("ec2",                 "Server",    None,                "EC2"),
    ("autoscaling",         "Server",    None,                "Auto Scaling Group"),
    ("launch_template",     "Server",    None,                "Launch Template"),
    ("ecs",                 "Server",    None,                "ECS Service/Task"),
    ("eks",                 "Server",    None,                "EKS Cluster"),
    ("k8s_deployment",      "Server",    None,                "K8s Deployment"),
    ("k8s_statefulset",     "Server",    None,                "K8s StatefulSet"),
    ("k8s_daemonset",       "Server",    None,                "K8s DaemonSet"),
    ("k8s_pod",             "Server",    None,                "K8s Pod"),
    ("k8s_replicaset",      "Server",    None,                "K8s ReplicaSet"),
    ("virtualMachine",      "Server",    None,                "Azure VM"),
    ("compute_instance",    "Server",    None,                "GCP Compute Instance"),
    ("google_compute",      "Server",    None,                "GCP Compute"),
    ("container_instance",  "Server",    None,                "Azure Container Instance"),
    ("managedCluster",      "Server",    None,                "AKS Cluster"),
    ("google_container",    "Server",    None,                "GCP GKE"),
    ("elastic_beanstalk",   "Server",    None,                "AWS Elastic Beanstalk"),
    ("apprunner",           "Server",    None,                "AWS App Runner"),
    ("lightsail",           "Server",    None,                "AWS Lightsail"),

    # ── Server — APIs / Networking ────────────────────────────────────────
    ("api_gateway",         "Server",    None,                "API Gateway"),
    ("apigateway",          "Server",    None,                "API Gateway"),
    ("apigw",               "Server",    None,                "API Gateway"),
    ("apim",                "Server",    None,                "Azure API Management"),
    ("apiManagement",       "Server",    None,                "Azure API Management"),
    ("aws_lb",              "Server",    None,                "AWS Load Balancer"),
    ("alb",                 "Server",    None,                "Application Load Balancer"),
    ("elb",                 "Server",    None,                "Elastic Load Balancer"),
    ("load_balancer",       "Server",    None,                "Load Balancer"),
    ("frontDoor",           "Server",    None,                "Azure Front Door"),
    ("application_gateway", "Server",    None,                "Azure App Gateway"),
    ("cloudfront",          "Server",    None,                "AWS CloudFront CDN"),
    ("cdn",                 "Server",    None,                "CDN"),
    ("route53",             "Server",    None,                "AWS Route53 DNS"),
    ("dns",                 "Server",    None,                "DNS"),
    ("k8s_service",         "Server",    None,                "K8s Service"),

    # ── Server — Auth / Identity ──────────────────────────────────────────
    ("cognito",             "Server",    None,                "AWS Cognito"),
    ("activeDirectory",     "Server",    None,                "Azure AD / Entra"),
    ("identityPlatform",    "Server",    None,                "GCP Identity Platform"),

    # ── Server — Messaging / Notifications ────────────────────────────────
    ("sns",                 "Server",    None,                "AWS SNS"),
    ("eventbridge",         "Server",    None,                "AWS EventBridge"),
    ("event_grid",          "Server",    None,                "Azure Event Grid"),
    ("google_pubsub",       "Server",    None,                "GCP Pub/Sub"),
    ("notification",        "Server",    None,                "Notification Service"),

    # ── Server — DevOps / CI/CD ───────────────────────────────────────────
    ("codebuild",           "Server",    None,                "AWS CodeBuild"),
    ("codepipeline",        "Server",    None,                "AWS CodePipeline"),
    ("codecommit",          "Server",    None,                "AWS CodeCommit"),
    ("codedeploy",          "Server",    None,                "AWS CodeDeploy"),
    ("ecr",                 "Server",    None,                "AWS ECR"),
    ("acr",                 "Server",    None,                "Azure Container Registry"),
    ("google_artifact",     "Server",    None,                "GCP Artifact Registry"),

    # ── Server — Web Apps ─────────────────────────────────────────────────
    ("web/sites",           "Server",    None,                "Azure App Service"),
    ("appservice",          "Server",    None,                "Azure App Service"),
    ("aws_amplify",         "Server",    None,                "AWS Amplify"),
    ("google_app_engine",   "Server",    None,                "GCP App Engine"),

    # ── Compose services (heuristic by image/name) ────────────────────────
    ("docker_service",      "Server",    None,                "Docker Compose service"),
]

# DatastoreType values that need the import
_DS_TYPES_NEEDED = {"DatastoreType.SQL", "DatastoreType.NOSQL",
                     "DatastoreType.FILE", "DatastoreType.CACHE",
                     "DatastoreType.MEMORY"}


def _classify_resource(resource_type: str, attributes: dict | None = None) -> tuple[str, str | None]:
    """Return (pytm_class, DatastoreType_or_None) for a resource type string.

    For Docker Compose services (resource_type='docker_service'), also inspects
    the 'image' attribute to disambiguate server vs datastore vs lambda.
    """
    rt = resource_type
    rt_lower = rt.lower()

    # Docker Compose: use the image name for more accurate classification
    if rt_lower == "docker_service" and attributes:
        raw_image = str(attributes.get("image", "")).lower()
        # PY-01 fix: strip digest FIRST (@sha256:...), then split on the last
        # segment's : only — avoids misclassifying "registry:5000/postgres" as
        # the registry hostname when the port colon is stripped away.
        raw_image = raw_image.split("@")[0]       # strip digest
        last_segment = raw_image.rsplit("/", 1)[-1]  # strip registry path
        image_name = last_segment.split(":")[0]   # strip tag from last segment
        # DB / cache images → Datastore (check cache BEFORE general DB list)
        if any(c in image_name for c in ["redis", "memcache", "dragonfly", "keydb", "valkey"]):
            return "Datastore", "DatastoreType.CACHE"
        if any(db in image_name for db in ["postgres", "mysql", "mariadb", "mongo",
                                            "elasticsearch", "cassandra", "couchdb", "influx",
                                            "clickhouse", "timescaledb", "mssql", "oracle"]):
            ds_type = "DatastoreType.SQL" if any(
                s in image_name for s in ["postgres", "mysql", "mariadb", "mssql", "oracle"]
            ) else "DatastoreType.NOSQL"
            return "Datastore", ds_type
        # Message brokers → Datastore
        if any(b in image_name for b in ["kafka", "rabbitmq", "nats", "activemq", "zookeeper"]):
            return "Datastore", "DatastoreType.NOSQL"
        # LLM / AI images
        if any(a in image_name for a in ["ollama", "localai", "text-generation", "llama"]):
            return "LLM", None
        # Worker / batch → Lambda
        if any(w in image_name for w in ["celery", "worker", "beat", "job", "cron", "sidekiq"]):
            return "Lambda", None
        # Proxy / reverse proxy → Server
        if any(p in image_name for p in ["nginx", "traefik", "caddy", "haproxy", "envoy"]):
            return "Server", None
        # Default for Compose: Server
        return "Server", None

    for fragment, cls, ds_type, _ in _RESOURCE_MAP:
        if fragment.lower() in rt_lower:
            return cls, ds_type
    return "Server", None  # safe default


def _py_str(value: Any) -> str:
    """Render an untrusted value as a double-quoted Python string literal.

    Names and descriptions come from the scanned repository, and the generated
    script is meant to be executed, so nothing may break out of the literal.
    """
    text = str(value).encode("utf-8", "replace").decode("utf-8")  # drop lone surrogates
    return json.dumps(text, ensure_ascii=False)


def _comment_text(value: Any) -> str:
    """Make an untrusted value safe to place inside a single-line ``#`` comment."""
    text = str(value).encode("utf-8", "replace").decode("utf-8")
    return "".join(ch if ch.isprintable() else " " for ch in text)


# Identifiers the generated script relies on; a resource variable must not shadow them.
_RESERVED_NAMES = frozenset({
    "tm", "TM", "Server", "Datastore", "Dataflow", "Boundary", "ExternalEntity",
    "Actor", "Lambda", "LLM", "Data", "Classification", "DatastoreType",
})


def _safe_var(name: str, suffix: str = "") -> str:
    """Convert a resource name + optional type suffix to a safe Python identifier."""
    base = re.sub(r"[^a-zA-Z0-9_]", "_", name)
    if suffix:
        # Use only the last segment of the type (e.g. "storageAccounts" from
        # "Microsoft.Storage/storageAccounts") to keep names short.
        suf = re.sub(r"[^a-zA-Z0-9_]", "_",
                     suffix.rsplit("/", 1)[-1].rsplit("::", 1)[-1])
        # PY-10 fix: only append suffix if non-empty (avoids trailing underscore
        # when suffix ends with "/" or "::", e.g. "Microsoft.Storage/")
        if suf:
            base = f"{base}_{suf}"
    if base and (base[0].isdigit() or keyword.iskeyword(base) or base in _RESERVED_NAMES):
        return "_" + base
    return base or "_resource"


# ---------------------------------------------------------------------------
# Main export function
# ---------------------------------------------------------------------------

@dataclass
class PytmExportResult:
    ok: bool
    code: str = ""
    resource_count: int = 0
    boundary_count: int = 0
    flow_count: int = 0
    error: str = ""


def export_to_pytm(
    resources: list[Any],
    graph_edges: list[tuple[str, str, str]],
    model_name: str = "TMAC Threat Model",
    model_description: str = "Generated by tmac export pytm",
    iac_format: str = "terraform",
    simplify: bool = False,
) -> PytmExportResult:
    """Generate pytm Python source code from TMAC resource models.

    Args:
        resources:        ResourceModel list from a TMAC scan.
        graph_edges:      (source_name, target_name, edge_label) tuples from TMAC graph.
        model_name:       Name for the pytm TM() object.
        model_description: Description for the TM.
        iac_format:       IaC format that was scanned (for annotation comment).
        simplify:         When True, Boundary elements are omitted for a leaner model.

    Returns:
        PytmExportResult with generated Python source code.
    """
    if not resources:
        return PytmExportResult(ok=False, error="No resources found to export.")

    # --- Classify all resources ---
    var_map: dict[str, str] = {}       # resource_name → python var name
    boundary_var_map: dict[str, str] = {}  # PY-05: separate map keeps boundary vars from being overwritten
    seen_vars: dict[str, int] = {}     # tracks ALL emitted variable names (including suffixed)

    def unique_var(name: str, rtype: str) -> str:
        """Return a unique Python identifier for this resource.

        PY-04 fix: the counter tracks emitted names (including f"{base}_{n}"
        forms) to prevent two resources receiving the same variable name.
        """
        base = _safe_var(name, rtype)
        # Find a name not yet emitted
        candidate = base
        n = 0
        while seen_vars.get(candidate, 0) > 0:
            n += 1
            candidate = f"{base}_{n}"
        seen_vars[candidate] = 1
        return candidate

    boundaries: list[Any] = []
    elements: list[Any] = []
    # PY-06: ds_types_used was dead code — DatastoreType is always imported.
    # Removed the set entirely; the import stays unconditional.

    for r in resources:
        attrs = getattr(r, 'attributes', None)   # PY-03: safe access
        cls, ds_type = _classify_resource(r.resource_type, attrs)
        if cls == "Boundary":
            boundaries.append((r, cls, ds_type))
        else:
            elements.append((r, cls, ds_type))

    # PY-08: bail out early when simplify would produce an empty model
    effective_elements = elements  # always; boundaries are only skipped visually
    if simplify and not elements:
        return PytmExportResult(
            ok=False,
            error=(
                f"--simplify produced an empty model: all {len(boundaries)} "
                "resources classified as Boundaries (VPC/subnet/NSG/etc.). "
                "Re-run without --simplify to include them."
            ),
        )

    # --- Build script lines ---
    lines: list[str] = []

    lines.append("#!/usr/bin/env python3")
    lines.append(f"# Generated by: tmac export pytm (iac_format={_comment_text(iac_format)})")
    lines.append("# Reference: https://github.com/OWASP/pytm")
    lines.append("#")
    lines.append("# Next steps:")
    lines.append("#   1. Review element classifications below and adjust as needed")
    lines.append("#   2. Add Data() objects and assign to Dataflows")
    lines.append("#   3. python tm_model.py --json pytm-output.json")
    lines.append("#      pytm produces architectural threats complementing TMAC's IaC scan")
    lines.append("")
    lines.append("from pytm import (")
    lines.append("    TM, Server, Datastore, Dataflow, Boundary, ExternalEntity,")
    lines.append("    Actor, Lambda, LLM, Data, Classification, DatastoreType,")
    lines.append(")")
    lines.append("")

    # TM definition
    lines.append(f"tm = TM({_py_str(model_name)})")
    lines.append(f"tm.description = {_py_str(model_description)}")
    lines.append("tm.isOrdered = True")
    lines.append("")

    # Boundaries (skipped when simplify=True)
    if boundaries and not simplify:
        lines.append("# ── Trust Boundaries ────────────────────────────────────────────────")
        lines.append("# VPCs, subnets, namespaces, security groups, NSGs")
        for r, cls, _ in boundaries:
            var = unique_var(r.name, r.resource_type)
            # PY-05: use separate boundary_var_map so elements with the same name
            # don't overwrite boundary entries in var_map (and vice versa).
            boundary_var_map[r.name] = var
            lines.append(f"{var} = Boundary({_py_str(r.name)})")
            lines.append(f"# {_comment_text(r.resource_type)}")
        lines.append("")

    if simplify and boundaries:
        lines.append("# ── Boundaries skipped (--simplify) ────────────────────────────────")
        lines.append(f"# {len(boundaries)} VPC/subnet/NSG/namespace resources omitted.")
        lines.append("# Re-run without --simplify to include network trust boundaries.")
        lines.append("")

    # Elements by class grouping for readability
    class_order = ["Actor", "LLM", "Lambda", "Datastore", "Server"]
    class_groups: dict[str, list] = {c: [] for c in class_order}
    for item in elements:
        cls = item[1]
        class_groups.get(cls, class_groups["Server"]).append(item)

    class_labels = {
        "Actor":     "Actors — IAM users, service accounts, roles",
        "LLM":       "LLM / AI Services",
        "Lambda":    "Lambda / Serverless / Jobs",
        "Datastore": "Datastores — databases, caches, queues, storage",
        "Server":    "Servers — compute, APIs, load balancers, messaging",
    }

    for cls in class_order:
        group = class_groups[cls]
        if not group:
            continue
        lines.append(f"# ── {class_labels[cls]} {'─' * max(0, 56 - len(class_labels[cls]))}")
        for r, rcls, ds_type in group:
            var = unique_var(r.name, r.resource_type)
            var_map[r.name] = var
            lines.append(f"{var} = {rcls}({_py_str(r.name)})")
            lines.append(f"# {_comment_text(r.resource_type)}")

            if rcls == "Datastore" and ds_type:
                lines.append(f"{var}.type = {ds_type}")
                # PY-03/PY-07 fixes: safe attrs access + case-insensitive "disabled"
                attrs = getattr(r, 'attributes', None) or {}
                enc_val = attrs.get("encryption")
                # PY-07: "disabled"/"Disabled"/"DISABLED" all mean not encrypted
                enc_is_disabled = (
                    enc_val is None
                    or enc_val is False
                    or str(enc_val).strip().lower() in ("disabled", "false", "0", "none", "no")
                )
                encrypted = (
                    bool(attrs.get("storage_encrypted")) or
                    bool(attrs.get("encrypted")) or
                    bool(attrs.get("supportsHttpsTrafficOnly")) or
                    bool(attrs.get("enableEncryption")) or
                    (enc_val is not None and not enc_is_disabled)
                )
                if encrypted:
                    lines.append(f"{var}.isEncrypted = True")

            elif rcls == "Server":
                attrs = getattr(r, 'attributes', None) or {}  # PY-03
                # Mark as third-party if it's an external service
                if any(k in r.resource_type.lower() for k in ["cloudfront", "cdn", "route53"]):
                    lines.append(f"{var}.isThirdParty = True")

            elif rcls == "LLM":
                lines.append(f"{var}.isThirdParty = True")
                lines.append(f"# TODO: set {var}.processesPersonalData, hasContentFiltering, etc.")

        lines.append("")

    # Data flows
    flow_count = 0
    if graph_edges:
        lines.append("# ── Data Flows ──────────────────────────────────────────────────────")
        lines.append("# Inferred from IaC resource dependencies (resource_id references).")
        lines.append("# Review and add protocol/dstPort/data attributes as needed.")

        # PY-09: deduplicate edges and filter self-loops
        seen_edges: set[tuple[str, str]] = set()
        for src_name, dst_name, label in graph_edges:
            if src_name == dst_name:
                continue  # skip self-loops
            if (src_name, dst_name) in seen_edges:
                continue  # skip duplicates
            seen_edges.add((src_name, dst_name))

            # PY-05: check element var_map first, then boundary_var_map
            src_var = (var_map.get(src_name)
                       or var_map.get(src_name.rsplit("/", 1)[-1])
                       or boundary_var_map.get(src_name)
                       or boundary_var_map.get(src_name.rsplit("/", 1)[-1]))
            dst_var = (var_map.get(dst_name)
                       or var_map.get(dst_name.rsplit("/", 1)[-1])
                       or boundary_var_map.get(dst_name)
                       or boundary_var_map.get(dst_name.rsplit("/", 1)[-1]))
            if not src_var or not dst_var:
                continue
            flow_var = f"flow_{_safe_var(src_name)}_to_{_safe_var(dst_name)}"
            lines.append(f"{flow_var} = Dataflow({src_var}, {dst_var}, {_py_str(label or f'→ {dst_name}')})")
            lines.append(f"# {flow_var}.protocol = 'HTTPS'")
            lines.append(f"# {flow_var}.dstPort = 443")
            flow_count += 1
        lines.append("")
    else:
        lines.append("# ── Data Flows ──────────────────────────────────────────────────────")
        lines.append("# No dependency edges detected automatically. Add Dataflow() declarations")
        lines.append("# for each meaningful data exchange between elements. Example:")
        if len(elements) >= 2:
            v1 = var_map.get(elements[0][0].name)
            v2 = var_map.get(elements[1][0].name)
            if v1 and v2:
                lines.append(f"# flow1 = Dataflow({v1}, {v2}, 'requests')")
                lines.append(f"# flow1.protocol = 'HTTPS'")
                lines.append(f"# flow1.dstPort = 443")
        lines.append("")

    lines.append("tm.process()")
    lines.append("")

    code = "\n".join(lines)
    return PytmExportResult(
        ok=True,
        code=code,
        resource_count=len(elements),
        boundary_count=0 if simplify else len(boundaries),
        flow_count=flow_count,
    )
