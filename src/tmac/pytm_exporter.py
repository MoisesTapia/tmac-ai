"""pytm_exporter — generates OWASP pytm Python code from TMAC resource models.

Reads an IaC directory (Terraform, CFN, Kubernetes, Bicep, Compose) using
TMAC's parsers, maps each resource to the appropriate pytm element type, and
emits a runnable tm.py Python script.

The generated script can then be run with pytm to produce:
  ./tm_<name>.py --dfd | dot -Tpng -o dfd.png
  ./tm_<name>.py --json output.json && tmac import pytm --file output.json

Mapping strategy (conservative — it's better to over-classify than miss):
  AWS/Azure compute (instance, function, lambda, ecs)   → Server or Lambda
  Databases (rds, dynamodb, sql, postgres, redis, etc.) → Datastore
  External APIs, CDN, load balancers                    → Server
  Users, IAM, identity principals                       → Actor
  VPCs, subnets, namespaces, security groups            → Boundary
  LLM/AI services (Bedrock, OpenAI, Cognitive)          → LLM
  Data flows: inferred from resource dependencies in the graph
  Everything else                                       → Server (safe default)
"""

from __future__ import annotations

import logging
import textwrap
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Resource type → pytm element class mapping
# ---------------------------------------------------------------------------

# Sorted longest-match first so "aws_lambda_function" wins over "aws_lambda"
_ELEMENT_MAP: list[tuple[str, str]] = [
    # LLM / AI services
    ("bedrock",          "LLM"),
    ("sagemaker",        "LLM"),
    ("cognitive",        "LLM"),
    ("openai",           "LLM"),
    ("anthropic",        "LLM"),
    ("azure_ml",         "LLM"),
    ("ai_service",       "LLM"),
    # Lambda / serverless
    ("lambda",           "Lambda"),
    ("function_app",     "Lambda"),
    ("aws_lambda",       "Lambda"),
    # Datastores
    ("rds",              "Datastore"),
    ("dynamodb",         "Datastore"),
    ("s3_bucket",        "Datastore"),
    ("aurora",           "Datastore"),
    ("redis",            "Datastore"),
    ("elasticache",      "Datastore"),
    ("sql",              "Datastore"),
    ("postgres",         "Datastore"),
    ("mysql",            "Datastore"),
    ("mongo",            "Datastore"),
    ("cosmos",           "Datastore"),
    ("storage_account",  "Datastore"),
    ("blob",             "Datastore"),
    ("table_storage",    "Datastore"),
    ("firestore",        "Datastore"),
    ("bigtable",         "Datastore"),
    ("datastore",        "Datastore"),
    ("database",         "Datastore"),
    ("db_instance",      "Datastore"),
    ("db_cluster",       "Datastore"),
    # Actors / identity
    ("iam_user",         "Actor"),
    ("iam_group",        "Actor"),
    ("service_account",  "Actor"),
    ("ad_user",          "Actor"),
    ("actor",            "Actor"),
    # Boundaries (network segregation)
    ("vpc",              "Boundary"),
    ("subnet",           "Boundary"),
    ("namespace",        "Boundary"),
    ("security_group",   "Boundary"),
    ("vnet",             "Boundary"),
    ("network_security", "Boundary"),
    ("boundary",         "Boundary"),
    ("availability_zone", "Boundary"),
    # Everything else → Server (safe default)
]

_DATASTORE_TYPES: dict[str, str] = {
    "rds":        "DatastoreType.SQL",
    "aurora":     "DatastoreType.SQL",
    "dynamodb":   "DatastoreType.NOSQL",
    "s3":         "DatastoreType.FILE",
    "blob":       "DatastoreType.FILE",
    "storage":    "DatastoreType.FILE",
    "redis":      "DatastoreType.CACHE",
    "elasticache": "DatastoreType.CACHE",
    "mongo":      "DatastoreType.NOSQL",
    "cosmos":     "DatastoreType.NOSQL",
}


def _element_class(resource_type: str) -> str:
    rt_lower = resource_type.lower()
    for fragment, cls in _ELEMENT_MAP:
        if fragment in rt_lower:
            return cls
    return "Server"


def _datastore_type(resource_type: str) -> str | None:
    rt_lower = resource_type.lower()
    for fragment, ds_type in _DATASTORE_TYPES.items():
        if fragment in rt_lower:
            return ds_type
    return None


def _safe_var(name: str, suffix: str = "") -> str:
    """Convert a resource name + optional type suffix to a safe Python variable identifier."""
    import re
    base = re.sub(r"[^a-zA-Z0-9_]", "_", name)
    if suffix:
        suf = re.sub(r"[^a-zA-Z0-9_]", "_", suffix.rsplit("/", 1)[-1].rsplit("_", 1)[-1])
        base = f"{base}_{suf}"
    if base and base[0].isdigit():
        base = "_" + base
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
    resources: list[Any],      # list[ResourceModel]
    graph_edges: list[tuple[str, str, str]],  # [(from_name, to_name, label)]
    model_name: str = "TMAC Threat Model",
    model_description: str = "Generated by tmac export pytm",
    iac_format: str = "terraform",
) -> PytmExportResult:
    """Generate pytm Python source code from TMAC resource models.

    Args:
        resources:        ResourceModel list from a TMAC scan.
        graph_edges:      List of (source_name, target_name, edge_label) tuples
                          from the TMAC graph builder.
        model_name:       Name for the pytm TM() object.
        model_description: Description for the TM.
        iac_format:       IaC format that was scanned (for annotation comment).

    Returns:
        PytmExportResult with generated Python source code.
    """
    if not resources:
        return PytmExportResult(ok=False, error="No resources found to export.")

    lines: list[str] = []
    var_map: dict[str, str] = {}       # resource_name → python var name
    boundaries: set[str] = set()       # boundary var names
    boundary_resources: list[Any] = []
    normal_resources: list[Any] = []

    # Separate boundaries from other elements
    seen_vars: dict[str, int] = {}  # for deduplication

    def unique_var(name: str, rtype: str) -> str:
        base = _safe_var(name, rtype)
        count = seen_vars.get(base, 0)
        seen_vars[base] = count + 1
        return base if count == 0 else f"{base}_{count}"

    for r in resources:
        cls = _element_class(r.resource_type)
        if cls == "Boundary":
            boundary_resources.append(r)
        else:
            normal_resources.append(r)

    # Header
    lines.append("#!/usr/bin/env python3")
    lines.append(f"# Generated by: tmac export pytm (iac_format={iac_format})")
    lines.append("# Run: python tm_model.py --json output.json")
    lines.append("#      tmac import pytm --file output.json")
    lines.append("")
    lines.append("from pytm import (")
    lines.append("    TM, Server, Datastore, Dataflow, Boundary,")
    lines.append("    Actor, Lambda, LLM, Data, Classification, DatastoreType,")
    lines.append(")")
    lines.append("")

    # TM definition
    safe_name = model_name.replace('"', "'")
    safe_desc = model_description.replace('"', "'")
    lines.append(f'tm = TM("{safe_name}")')
    lines.append(f'tm.description = "{safe_desc}"')
    lines.append("tm.isOrdered = True")
    lines.append("")

    # Boundaries
    if boundary_resources:
        lines.append("# ── Boundaries (VPCs, subnets, namespaces) ──────────────────────────")
        for r in boundary_resources:
            var = unique_var(r.name, r.resource_type)
            var_map[r.name] = var
            boundaries.add(var)
            safe_rname = r.name.replace('"', "'")
            lines.append(f'{var} = Boundary("{safe_rname}")')
        lines.append("")

    # Determine which element classes are used for imports comment
    classes_used: set[str] = set()

    # Elements
    lines.append("# ── Elements ────────────────────────────────────────────────────────")
    for r in normal_resources:
        cls = _element_class(r.resource_type)
        classes_used.add(cls)
        var = unique_var(r.name, r.resource_type)
        var_map[r.name] = var
        safe_rname = r.name.replace('"', "'")

        lines.append(f'{var} = {cls}("{safe_rname}")')

        # Add type annotation comment
        lines.append(f"# resource_type: {r.resource_type}")

        # Class-specific properties
        if cls == "Datastore":
            ds_type = _datastore_type(r.resource_type)
            if ds_type:
                lines.append(f"{var}.type = {ds_type}")
            # Check for encryption attributes
            attrs = r.attributes or {}
            encrypted = (
                attrs.get("storage_encrypted") or
                attrs.get("encrypted") or
                attrs.get("supportsHttpsTrafficOnly") or
                attrs.get("enableEncryption")
            )
            if encrypted is True:
                lines.append(f"{var}.isEncrypted = True")

        elif cls == "Server":
            # Check if hardened
            attrs = r.attributes or {}
            hardened = attrs.get("controls", {})
            if isinstance(hardened, dict) and hardened.get("isHardened"):
                lines.append(f"{var}.controls.isHardened = True")

        elif cls == "LLM":
            attrs = r.attributes or {}
            lines.append(f"{var}.isThirdParty = True")
            # Check if data handling attributes suggest PII
            lines.append(f"# TODO: set {var}.processesPersonalData, hasContentFiltering, etc.")

        lines.append("")

    # Data flows from graph edges
    flow_count = 0
    if graph_edges:
        lines.append("# ── Data Flows ──────────────────────────────────────────────────────")
        for src_name, dst_name, label in graph_edges:
            # Match edge names against both original resource names and variable names
            src_var = var_map.get(src_name) or var_map.get(src_name.split("/")[-1])
            dst_var = var_map.get(dst_name) or var_map.get(dst_name.split("/")[-1])
            if not src_var or not dst_var:
                continue
            safe_label = (label or f"{src_name} → {dst_name}").replace('"', "'")
            flow_var = f"flow_{_safe_var(src_name)}_to_{_safe_var(dst_name)}"
            lines.append(f'{flow_var} = Dataflow({src_var}, {dst_var}, "{safe_label}")')
            flow_count += 1
        lines.append("")

    if not graph_edges:
        lines.append("# ── Data Flows ──────────────────────────────────────────────────────")
        lines.append("# No dependency edges detected. Add Dataflow() declarations here.")
        lines.append("# Example:")
        for r in normal_resources[:2]:
            lines.append(f"#   {_safe_var(r.name)}")
        lines.append("")

    lines.append("tm.process()")
    lines.append("")

    code = "\n".join(lines)
    return PytmExportResult(
        ok=True,
        code=code,
        resource_count=len(normal_resources),
        boundary_count=len(boundary_resources),
        flow_count=flow_count,
    )
