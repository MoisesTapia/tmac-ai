"""KubernetesParser — parses Kubernetes YAML manifests for TMAC threat analysis.

Supports multi-document YAML files (separated by ---).
Maps kind → k8s_<lower_snake> resource type, metadata.name → ResourceModel.name.
For workload resources (Pod, Deployment, DaemonSet, etc.) the container spec is
hoisted to the top level so a single rule path works across all workload kinds:
  containers[*].securityContext.privileged  (not spec.template.spec.containers)
Suppressions: annotations key `tmac/ignore` (space-separated rule IDs, or "*").
"""

import logging
import os
import re
from typing import Any

import yaml  # type: ignore

from tmac.models.resource import IgnoreMap, ResourceModel
from tmac.parsers.base import BaseParser, ParseError
from tmac.parsers.terraform import merge_ignores

logger = logging.getLogger(__name__)

MAX_MANIFEST_BYTES = 10 * 1024 * 1024  # 10 MB guard
DETECTION_BYTES = 512 * 1024
MAX_YAML_ANCHORS = 200  # alias bomb protection — same limit as CFN parser


def _check_yaml_anchor_bomb(content: str, file_path: str) -> None:
    """Raise ParseError if content has too many YAML anchors (alias bomb guard)."""
    if content.count("&") > MAX_YAML_ANCHORS:
        real = len(re.findall(r"&[a-zA-Z0-9_-]+", content))
        if real > MAX_YAML_ANCHORS:
            raise ParseError(
                f"Failed to parse {file_path}: too many YAML anchors ({real}) — "
                f"possible alias bomb. Limit: {MAX_YAML_ANCHORS}."
            )

# Kubernetes manifests always have apiVersion + kind at the top.
_K8S_MARKER_RE = re.compile(r"apiVersion\s*:\s*\S+.*kind\s*:\s*\S+|kind\s*:\s*\S+.*apiVersion\s*:\s*\S+", re.DOTALL)

# Annotation key for suppression: tmac/ignore: "RULE-ID1 RULE-ID2" or "*"
_IGNORE_ANNOTATION = "tmac/ignore"
_IGNORE_INLINE_RE = re.compile(r"#\s*tmac:ignore(?:\[([^\]]+)\])?")

# Kinds that are workloads — their pod spec is hoisted to the top-level attributes.
_WORKLOAD_KINDS = frozenset({
    "Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet",
    "Job", "CronJob", "ReplicationController",
})

# kind → resource_type (snake_case with k8s_ prefix)
_KIND_MAP: dict[str, str] = {
    "Pod":                      "k8s_pod",
    "Deployment":               "k8s_deployment",
    "DaemonSet":                "k8s_daemonset",
    "StatefulSet":              "k8s_statefulset",
    "ReplicaSet":               "k8s_replicaset",
    "Job":                      "k8s_job",
    "CronJob":                  "k8s_cronjob",
    "ReplicationController":    "k8s_replication_controller",
    "ClusterRole":              "k8s_cluster_role",
    "Role":                     "k8s_role",
    "ClusterRoleBinding":       "k8s_cluster_role_binding",
    "RoleBinding":              "k8s_role_binding",
    "ServiceAccount":           "k8s_service_account",
    "NetworkPolicy":            "k8s_network_policy",
    "ConfigMap":                "k8s_config_map",
    "Secret":                   "k8s_secret",
    "Service":                  "k8s_service",
    "Ingress":                  "k8s_ingress",
    "Namespace":                "k8s_namespace",
    "LimitRange":               "k8s_limit_range",
    "ResourceQuota":            "k8s_resource_quota",
    "PodSecurityPolicy":        "k8s_pod_security_policy",
    "PodDisruptionBudget":      "k8s_pod_disruption_budget",
    "HorizontalPodAutoscaler":  "k8s_horizontal_pod_autoscaler",
    "ValidatingWebhookConfiguration": "k8s_validating_webhook_configuration",
    "MutatingWebhookConfiguration":   "k8s_mutating_webhook_configuration",
}


class KubernetesParser(BaseParser):
    """Parser for Kubernetes YAML manifests.

    - Supports multi-document YAML (separated by ---).
    - Workload resources (Pod, Deployment, DaemonSet, etc.) have their pod spec
      hoisted so container rules work at a consistent path regardless of kind.
    - Suppressions via annotation: `tmac/ignore: "RULE-ID"` or `tmac/ignore: "*"`.
    """

    iac_format: str = "k8s"
    file_patterns = ("*.yaml", "*.yml")

    def can_parse(self, file_path: str) -> bool:
        """Content-based detection: file must have both apiVersion and kind."""
        try:
            with open(file_path, "rb") as f:
                head = f.read(DETECTION_BYTES)
        except OSError:
            return False
        text = head.decode("utf-8", "ignore")
        # Must have apiVersion: and kind: (order-independent)
        return bool(re.search(r"^\s*apiVersion\s*:", text, re.MULTILINE) and
                    re.search(r"^\s*kind\s*:", text, re.MULTILINE))

    def parse(self, file_path: str) -> list[ResourceModel]:
        """Lenient parse: logs a warning and returns [] on any error."""
        try:
            return self.parse_strict(file_path)
        except ParseError as e:
            logger.warning("%s", e)
            return []

    def parse_strict(self, file_path: str) -> list[ResourceModel]:
        """Parse all documents in a Kubernetes YAML file, raising ParseError on failure."""
        try:
            if os.path.getsize(file_path) > MAX_MANIFEST_BYTES:
                raise ParseError(f"Failed to parse {file_path}: file exceeds {MAX_MANIFEST_BYTES} bytes")
            with open(file_path, encoding="utf-8-sig") as f:
                content = f.read()
        except (OSError, ValueError) as e:
            raise ParseError(f"Failed to parse {file_path}: {e}") from e

        _check_yaml_anchor_bomb(content, file_path)
        try:
            docs = list(yaml.safe_load_all(content))
        except yaml.YAMLError as e:
            raise ParseError(f"Failed to parse {file_path}: {e}") from e

        resources: list[ResourceModel] = []
        line_map = self._build_line_map(content)

        for doc in docs:
            if not isinstance(doc, dict):
                continue
            resource = self._doc_to_resource(doc, file_path, line_map, content)
            if resource is not None:
                resources.append(resource)

        return resources

    def get_ignore_map(self, file_path: str) -> IgnoreMap:
        """Suppressions per resource name: {name: ["*"] | ["RULE-ID-1", ...]}."""
        try:
            resources = self.parse_strict(file_path)
        except ParseError as e:
            logger.warning("Failed to read ignore map from %s: %s", file_path, e)
            return {}
        result: IgnoreMap = {}
        for r in resources:
            # Suppressions are stored in attributes["_tmac_ignore"]
            ignores = r.attributes.get("_tmac_ignore", [])
            if ignores:
                result[r.name] = ignores
        return result

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _doc_to_resource(
        self,
        doc: dict[str, Any],
        file_path: str,
        line_map: dict[str, int],
        content: str,
    ) -> ResourceModel | None:
        """Convert one YAML document to a ResourceModel, or None if unsupported."""
        kind: str = doc.get("kind", "")
        if not kind:
            return None

        resource_type = _KIND_MAP.get(kind, f"k8s_{kind.lower()}")
        metadata: dict[str, Any] = doc.get("metadata") or {}
        name: str = metadata.get("name", "") or ""
        namespace: str = metadata.get("namespace", "default")

        # Unique name: namespace/name or just name for cluster-scoped resources
        full_name = f"{namespace}/{name}" if name else kind.lower()

        line_number = line_map.get(full_name, line_map.get(name, 0))

        spec: dict[str, Any] = doc.get("spec") or {}
        attributes = self._build_attributes(kind, spec, doc, metadata, content, full_name)

        return ResourceModel(
            resource_type=resource_type,
            name=full_name,
            attributes=attributes,
            source_file=file_path,
            line_number=line_number,
        )

    def _build_attributes(
        self,
        kind: str,
        spec: dict[str, Any],
        doc: dict[str, Any],
        metadata: dict[str, Any],
        content: str,
        name: str,
    ) -> dict[str, Any]:
        """Build the attributes dict, hoisting pod spec for workload resources."""
        annotations: dict[str, Any] = metadata.get("annotations") or {}
        ignores = self._parse_ignore_annotation(annotations.get(_IGNORE_ANNOTATION, ""))

        # RBAC resources store their data at the doc root, not under spec.
        if kind in ("ClusterRole", "Role"):
            attrs = {"rules": doc.get("rules") or []}
        elif kind in ("ClusterRoleBinding", "RoleBinding"):
            attrs = {
                "roleRef": doc.get("roleRef") or {},
                "subjects": doc.get("subjects") or [],
            }
        # Admission webhook configurations store webhooks at the doc root.
        elif kind in ("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"):
            attrs = {"webhooks": doc.get("webhooks") or []}
        elif kind == "ConfigMap":
            # ConfigMap stores its content at the document root, not under spec
            attrs = {
                "data":       doc.get("data") or {},
                "binaryData": doc.get("binaryData") or {},
            }
        elif kind == "Secret":
            # Secret stores its content at the document root, not under spec
            attrs = {
                "data":       doc.get("data") or {},
                "stringData": doc.get("stringData") or {},
                "type":       doc.get("type", "Opaque"),
            }
        elif kind == "CronJob":
            # CronJob: spec.jobTemplate.spec.template.spec.containers
            job_spec = (spec.get("jobTemplate") or {}).get("spec") or {}
            pod_spec = (job_spec.get("template") or {}).get("spec") or {}
            attrs = {**spec, **self._hoist_pod_spec(pod_spec)}
        elif kind == "Job":
            # Job: spec.template.spec.containers
            pod_spec = (spec.get("template") or {}).get("spec") or {}
            attrs = {**spec, **self._hoist_pod_spec(pod_spec)}
        elif kind in _WORKLOAD_KINDS and kind != "Pod":
            # Deployment, DaemonSet, StatefulSet, ReplicaSet
            pod_spec = (spec.get("template") or {}).get("spec") or {}
            attrs = {**spec, **self._hoist_pod_spec(pod_spec)}
        elif kind == "Pod":
            attrs = {**spec}
        else:
            # Non-workload: use spec directly
            attrs = {**spec}

        # Inject suppression list as a private attribute (not part of the resource spec)
        if ignores:
            attrs["_tmac_ignore"] = ignores

        # Also keep metadata and labels for rule matching
        attrs["_metadata"] = metadata
        attrs["_kind"] = kind
        attrs["_labels"] = metadata.get("labels") or {}
        attrs["_annotations"] = metadata.get("annotations") or {}

        # Normalize Kubernetes labels/annotations with dots in keys
        # (dots are path separators in TMAC rules, so we can't use the raw label key).
        # Store synthesized booleans for commonly-checked labels.
        raw_labels: dict = metadata.get("labels") or {}
        attrs["_psa_enforce"] = raw_labels.get("pod-security.kubernetes.io/enforce", "")
        attrs["_psa_audit"] = raw_labels.get("pod-security.kubernetes.io/audit", "")
        attrs["_psa_warn"] = raw_labels.get("pod-security.kubernetes.io/warn", "")

        raw_annotations: dict = metadata.get("annotations") or {}
        # Cloud IRSA / Workload Identity annotations
        attrs["_aws_role_arn"] = raw_annotations.get("eks.amazonaws.com/role-arn", "")
        attrs["_azure_client_id"] = raw_annotations.get("azure.workload.identity/client-id", "")

        return attrs

    def _hoist_pod_spec(self, pod_spec: dict[str, Any]) -> dict[str, Any]:
        """Extract the meaningful fields from a pod spec to the top level.

        Hoisted fields:
          containers, initContainers, volumes, hostNetwork, hostPID, hostIPC,
          serviceAccountName, automountServiceAccountToken, securityContext,
          dnsPolicy, restartPolicy, tolerations, affinity
        """
        hoisted_keys = {
            "containers", "initContainers", "volumes",
            "hostNetwork", "hostPID", "hostIPC",
            "serviceAccountName", "automountServiceAccountToken",
            "securityContext", "dnsPolicy", "restartPolicy",
            "tolerations", "affinity", "nodeSelector",
        }
        return {k: v for k, v in pod_spec.items() if k in hoisted_keys}

    def _parse_ignore_annotation(self, value: str) -> list[str]:
        """Parse the tmac/ignore annotation value into a list of rule IDs."""
        if not value:
            return []
        value = value.strip()
        if value == "*":
            return ["*"]
        # Space or comma-separated rule IDs
        ids = [part.strip() for part in re.split(r"[\s,]+", value) if part.strip()]
        return ["*"] if "*" in ids else ids

    def _build_line_map(self, content: str) -> dict[str, int]:
        """Build a {name: line_number} map by scanning for 'name:' under 'metadata:'."""
        line_map: dict[str, int] = {}
        in_metadata = False
        namespace = "default"
        current_name = ""
        name_line = 0

        for lineno, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("metadata:"):
                in_metadata = True
                current_name = ""
                name_line = 0
            elif in_metadata and stripped.startswith("name:"):
                current_name = stripped[len("name:"):].strip().strip("\"'")
                name_line = lineno
            elif in_metadata and stripped.startswith("namespace:"):
                namespace = stripped[len("namespace:"):].strip().strip("\"'")
            elif stripped == "---" or (stripped and not stripped.startswith("#") and not line[0:1] == " "):
                if current_name and name_line:
                    full = f"{namespace}/{current_name}"
                    line_map[full] = name_line
                    line_map[current_name] = name_line
                in_metadata = False
                current_name = ""
                name_line = 0
                namespace = "default"

        if current_name and name_line:
            full = f"{namespace}/{current_name}"
            line_map[full] = name_line
            line_map[current_name] = name_line

        return line_map
