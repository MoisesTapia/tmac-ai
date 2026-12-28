"""Builds a directed dependency graph from ResourceModel.

The HCL parser preserves references between resources as interpolation
strings, for example ``"${aws_vpc.main.id}"``. This module walks the
attributes of each resource, extracts those references and builds a directed
graph where each edge represents "resource A references resource B".
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Set, Tuple

from tmac.models.resource import ResourceModel

# Captures references such as: aws_vpc.main  /  aws_subnet.web.id
# Group 1 = resource_type, Group 2 = resource_name
# The Terraform resource type always contains an underscore (provider_resource),
# which avoids false positives like "t3.micro" or "10.0".
_REFERENCE_RE = re.compile(r"\b([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\.([A-Za-z_][A-Za-z0-9_-]*)")

# Prefixes that are not referenceable resources (variables, locals, data, etc.)
_NON_RESOURCE_PREFIXES = {"var", "local", "module", "data", "each", "count", "self", "path", "terraform"}


@dataclass(frozen=True)
class GraphNode:
    """A resource in the architecture graph."""

    resource_type: str
    name: str
    source_file: str = ""
    line_number: int = 0

    @property
    def id(self) -> str:
        return f"{self.resource_type}.{self.name}"


@dataclass(frozen=True)
class GraphEdge:
    """A directed dependency: source references target."""

    source: str
    target: str
    attribute: str = ""


@dataclass
class ResourceGraph:
    """Directed graph of resources and their dependencies."""

    nodes: List[GraphNode] = field(default_factory=list)
    edges: List[GraphEdge] = field(default_factory=list)

    def node_ids(self) -> Set[str]:
        return {n.id for n in self.nodes}


class GraphBuilder:
    """Builds a ResourceGraph from a list of ResourceModel."""

    def build(
        self,
        resources: List[ResourceModel],
        edge_extractor: "EdgeExtractor | None" = None,
    ) -> "ResourceGraph":
        """Build the graph.

        Args:
            resources:      Resources parsed from IaC files.
            edge_extractor: Strategy for detecting edges. When ``None``,
                            ``TerraformEdgeExtractor`` is used (backward
                            compatible default).
        """
        nodes = [
            GraphNode(
                resource_type=r.resource_type,
                name=r.name,
                source_file=r.source_file,
                line_number=r.line_number,
            )
            for r in resources
        ]
        valid_ids = {n.id for n in nodes}

        # Default to Terraform extractor for backward compatibility
        extractor: EdgeExtractor
        if edge_extractor is None:
            extractor = TerraformEdgeExtractor()
        else:
            extractor = edge_extractor

        edges: List[GraphEdge] = []
        seen: Set[Tuple[str, str, str]] = set()

        for resource in resources:
            source_id = f"{resource.resource_type}.{resource.name}"
            for ref_id, attr_name in extractor.extract_edges(resource, valid_ids):
                if ref_id != source_id:
                    key = (source_id, ref_id, attr_name)
                    if key not in seen:
                        seen.add(key)
                        edges.append(GraphEdge(source=source_id, target=ref_id, attribute=attr_name))

        return ResourceGraph(nodes=nodes, edges=edges)

    def _extract_references(self, value: Any) -> Set[str]:
        """Backward-compatible wrapper — delegates to _extract_tf_refs."""
        return _extract_tf_refs(value)


# ---------------------------------------------------------------------------
# Format-specific edge extractors
# ---------------------------------------------------------------------------

class EdgeExtractor:
    """Strategy for extracting directed edges from a ResourceModel.

    Subclass and override ``extract_edges`` to handle format-specific
    reference conventions (HCL interpolation, Ref/GetAtt, depends_on, etc.).
    """

    def extract_edges(
        self,
        resource: ResourceModel,
        valid_ids: Set[str],
    ) -> Set[Tuple[str, str]]:
        """Return ``{(ref_id, attr_name)}`` for every edge from *resource*.

        Only return edges whose ``ref_id`` exists in ``valid_ids``
        (the caller filters self-edges).
        """
        raise NotImplementedError


class TerraformEdgeExtractor(EdgeExtractor):
    """Extracts ``type.name`` HCL interpolation references (Terraform default)."""

    def extract_edges(self, resource: ResourceModel, valid_ids: Set[str]) -> Set[Tuple[str, str]]:
        result: Set[Tuple[str, str]] = set()
        for attr_name, value in resource.attributes.items():
            for ref_id in _extract_tf_refs(value):
                if ref_id in valid_ids:
                    result.add((ref_id, attr_name))
        return result


def _extract_tf_refs(value: Any) -> Set[str]:
    """Recursively extract ``type.name`` references from a Terraform attribute value."""
    refs: Set[str] = set()
    if isinstance(value, str):
        for match in _REFERENCE_RE.finditer(value):
            res_type, res_name = match.group(1), match.group(2)
            if res_type not in _NON_RESOURCE_PREFIXES:
                refs.add(f"{res_type}.{res_name}")
    elif isinstance(value, dict):
        for v in value.values():
            refs |= _extract_tf_refs(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            refs |= _extract_tf_refs(item)
    return refs


class CloudFormationEdgeExtractor(EdgeExtractor):
    """Extracts CFN Ref / Fn::GetAtt / DependsOn relationships.

    Builds a LogicalId → node_id lookup on first call so Ref/GetAtt can be
    resolved to the ``AWS::Resource::Type.LogicalId`` form used as node IDs.
    """

    def __init__(self, resources: List[ResourceModel]) -> None:
        # LogicalId (CFN resource name) → "ResourceType.LogicalId" node id
        self._id_map: Dict[str, str] = {
            r.name: f"{r.resource_type}.{r.name}" for r in resources
        }

    def extract_edges(self, resource: ResourceModel, valid_ids: Set[str]) -> Set[Tuple[str, str]]:
        result: Set[Tuple[str, str]] = set()
        for attr_name, value in resource.attributes.items():
            self._scan_cfn_value(value, attr_name, valid_ids, result)
        return result

    def _scan_cfn_value(
        self,
        value: Any,
        attr_name: str,
        valid_ids: Set[str],
        result: Set[Tuple[str, str]],
    ) -> None:
        if isinstance(value, dict):
            # {"Ref": "LogicalId"} → edge to that resource
            if "Ref" in value and len(value) == 1:
                ref_id = self._resolve(str(value["Ref"]))
                if ref_id and ref_id in valid_ids:
                    result.add((ref_id, f"{attr_name}[Ref]"))
            # {"Fn::GetAtt": ["LogicalId", "Attr"]} → edge to that resource
            elif "Fn::GetAtt" in value and len(value) == 1:
                get_att = value["Fn::GetAtt"]
                if isinstance(get_att, list) and len(get_att) >= 1:
                    ref_id = self._resolve(str(get_att[0]))
                    if ref_id and ref_id in valid_ids:
                        result.add((ref_id, f"{attr_name}[GetAtt]"))
            else:
                for v in value.values():
                    self._scan_cfn_value(v, attr_name, valid_ids, result)
        elif isinstance(value, (list, tuple)):
            for item in value:
                self._scan_cfn_value(item, attr_name, valid_ids, result)

    def _resolve(self, logical_id: str) -> str:
        return self._id_map.get(logical_id, "")


class KubernetesEdgeExtractor(EdgeExtractor):
    """Extracts K8s cross-resource references from known semantic fields.

    Kubernetes doesn't use a syntactic reference convention like Terraform.
    This extractor scans known fields where references live:
    - serviceAccountName → k8s_service_account
    - volumes.configMap.name → k8s_config_map
    - volumes.secret.secretName → k8s_secret
    - volumes.persistentVolumeClaim.claimName → k8s_persistent_volume_claim
    - envFrom.configMapRef.name → k8s_config_map
    - envFrom.secretRef.name → k8s_secret
    - ingressClassName / backend.service.name → k8s_ingress / k8s_service
    - roleRef.name → k8s_cluster_role or k8s_role
    """

    def extract_edges(self, resource: ResourceModel, valid_ids: Set[str]) -> Set[Tuple[str, str]]:
        result: Set[Tuple[str, str]] = set()
        attrs = resource.attributes
        ns = attrs.get("_metadata", {}).get("namespace", "default")

        # serviceAccountName → k8s_service_account
        sa = attrs.get("serviceAccountName")
        if sa and isinstance(sa, str):
            self._try_edge(f"k8s_service_account.{ns}/{sa}", "serviceAccountName", valid_ids, result)

        # roleRef (ClusterRoleBinding / RoleBinding)
        role_ref = attrs.get("roleRef")
        if isinstance(role_ref, dict):
            rname = role_ref.get("name", "")
            rkind = role_ref.get("kind", "")
            if rname and rkind:
                rtype = "k8s_cluster_role" if rkind == "ClusterRole" else "k8s_role"
                # ClusterRole is cluster-scoped (no namespace)
                target = f"{rtype}.{rname}" if rkind == "ClusterRole" else f"{rtype}.{ns}/{rname}"
                self._try_edge(target, "roleRef", valid_ids, result)

        # volumes: configMap, secret, persistentVolumeClaim
        for vol in attrs.get("volumes", []) or []:
            if not isinstance(vol, dict):
                continue
            if "configMap" in vol:
                name = vol["configMap"].get("name", "") if isinstance(vol["configMap"], dict) else vol["configMap"]
                self._try_edge(f"k8s_config_map.{ns}/{name}", "volumes[configMap]", valid_ids, result)
            if "secret" in vol:
                sname = vol["secret"].get("secretName", "") if isinstance(vol["secret"], dict) else vol["secret"]
                self._try_edge(f"k8s_secret.{ns}/{sname}", "volumes[secret]", valid_ids, result)
            if "persistentVolumeClaim" in vol:
                pvc = vol["persistentVolumeClaim"]
                cname = pvc.get("claimName", "") if isinstance(pvc, dict) else pvc
                self._try_edge(f"k8s_persistent_volume_claim.{ns}/{cname}", "volumes[pvc]", valid_ids, result)

        # containers envFrom: configMapRef, secretRef
        for c in attrs.get("containers", []) or []:
            if not isinstance(c, dict):
                continue
            for env_from in c.get("envFrom", []) or []:
                if not isinstance(env_from, dict):
                    continue
                if "configMapRef" in env_from:
                    n = env_from["configMapRef"].get("name", "")
                    self._try_edge(f"k8s_config_map.{ns}/{n}", "envFrom[configMap]", valid_ids, result)
                if "secretRef" in env_from:
                    n = env_from["secretRef"].get("name", "")
                    self._try_edge(f"k8s_secret.{ns}/{n}", "envFrom[secret]", valid_ids, result)

        # Ingress → Service
        for rule in attrs.get("rules", []) or []:
            if not isinstance(rule, dict):
                continue
            http = rule.get("http", {}) or {}
            for path_obj in http.get("paths", []) or []:
                if not isinstance(path_obj, dict):
                    continue
                backend = path_obj.get("backend", {}) or {}
                svc = backend.get("service", {}) or {}
                svc_name = svc.get("name", "")
                if svc_name:
                    self._try_edge(f"k8s_service.{ns}/{svc_name}", "backend.service", valid_ids, result)

        return result

    def _try_edge(
        self, target_id: str, attr: str, valid_ids: Set[str], result: Set[Tuple[str, str]]
    ) -> None:
        if target_id and target_id in valid_ids:
            result.add((target_id, attr))


class BicepEdgeExtractor(EdgeExtractor):
    """Extracts Azure Bicep/ARM dependencies from dependsOn arrays and known fields."""

    def __init__(self, resources: List[ResourceModel]) -> None:
        # name → "resource_type.name" for symbol-based lookup
        self._id_map: Dict[str, str] = {
            r.name: f"{r.resource_type}.{r.name}" for r in resources
        }

    def extract_edges(self, resource: ResourceModel, valid_ids: Set[str]) -> Set[Tuple[str, str]]:
        result: Set[Tuple[str, str]] = set()
        attrs = resource.attributes

        # ARM-level dependsOn (list of resource IDs or names)
        for dep in attrs.get("dependsOn", []) or []:
            if isinstance(dep, str):
                # Try direct name lookup first
                ref_id = self._id_map.get(dep, dep)
                if ref_id in valid_ids:
                    result.add((ref_id, "dependsOn"))

        # Subnet references: subnetId, virtualNetworkId
        for attr_name in ("subnetId", "virtualNetworkId", "networkSecurityGroupId",
                          "publicIPAddressId", "loadBalancerBackendAddressPoolId"):
            val = attrs.get(attr_name)
            if isinstance(val, str):
                # B3 audit fix: use word-boundary matching instead of plain substring
                # to avoid false positives (e.g. 'api' in '/subscriptions/.../my-old-api/...')
                for node_id in valid_ids:
                    name = node_id.split(".", 1)[-1] if "." in node_id else node_id
                    if name and re.search(r'(?<![A-Za-z0-9_-])' + re.escape(name) + r'(?![A-Za-z0-9_-])', val):
                        result.add((node_id, attr_name))
                        # Note: intentionally no 'break' here (B3 fix) — multiple
                        # resources can legitimately be referenced in a composite ARM ID

        return result


class ComposeEdgeExtractor(EdgeExtractor):
    """Extracts Docker Compose depends_on and volumes_from relationships."""

    def extract_edges(self, resource: ResourceModel, valid_ids: Set[str]) -> Set[Tuple[str, str]]:
        result: Set[Tuple[str, str]] = set()
        attrs = resource.attributes

        # depends_on: ["db", "redis"] or {"db": {"condition": "..."}}
        deps = attrs.get("depends_on", []) or []
        if isinstance(deps, dict):
            deps = list(deps.keys())
        for dep in deps:
            if isinstance(dep, str):
                target_id = f"docker_service.{dep}"
                if target_id in valid_ids:
                    result.add((target_id, "depends_on"))

        # volumes_from: ["container_name"]
        for vf in attrs.get("volumes_from", []) or []:
            if isinstance(vf, str):
                # volumes_from entries can be "service:ro" or just "service"
                svc_name = vf.split(":")[0]
                target_id = f"docker_service.{svc_name}"
                if target_id in valid_ids:
                    result.add((target_id, "volumes_from"))

        # network_mode: "service:other_service"
        network_mode = attrs.get("network_mode", "")
        if isinstance(network_mode, str) and network_mode.startswith("service:"):
            svc_name = network_mode.split(":", 1)[1]
            target_id = f"docker_service.{svc_name}"
            if target_id in valid_ids:
                result.add((target_id, "network_mode"))

        return result


def _extractor_for_format(fmt: str, resources: List[ResourceModel]) -> EdgeExtractor:
    """Return the appropriate EdgeExtractor for the given IaC format name.

    B7 audit fix: comparison is now case-insensitive — 'CFN' and 'cfn' both work.
    """
    fmt = fmt.lower()
    if fmt == "cfn":
        return CloudFormationEdgeExtractor(resources)
    if fmt == "k8s":
        return KubernetesEdgeExtractor()
    if fmt == "bicep":
        return BicepEdgeExtractor(resources)
    if fmt == "compose":
        return ComposeEdgeExtractor()
    return TerraformEdgeExtractor()
