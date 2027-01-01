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

# Annotation key for suppression: tmac/ignore: "RULE-ID1 RULE-ID2" or "*"
_IGNORE_ANNOTATION = "tmac/ignore"
# Inline comment suppression in YAML source: # tmac:ignore  or  # tmac:ignore[RULE-A,RULE-B]
_IGNORE_INLINE_RE = re.compile(r"#\s*tmac:ignore(?:\[([^\]]+)\])?")


_DOCUMENT_MARKER_RE = re.compile(r"^---(\s|$)")
_LIST_ITEM_RE = re.compile(r"^-\s+(apiVersion|kind)\s*:")  # ownerReferences are indented


def _parse_ignore_comment(match: re.Match) -> list[str]:
    """Extract one or more rule IDs from a tmac:ignore comment match.

    ``# tmac:ignore`` (no brackets) → ["*"]
    ``# tmac:ignore[A]`` → ["A"]
    ``# tmac:ignore[A,B]`` → ["A", "B"]
    """
    rule_id = match.group(1)
    if rule_id is None:
        return ["*"]
    return [r.strip() for r in rule_id.split(",") if r.strip()] or ["*"]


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


def _split_documents(content: str) -> list[tuple[int, str]]:
    """``(lines before it, text)`` of each YAML document."""
    chunks: list[tuple[int, str]] = []
    current: list[str] = []
    start = 0
    for number, line in enumerate(content.splitlines(keepends=True)):
        if _DOCUMENT_MARKER_RE.match(line) and current:
            chunks.append((start, "".join(current)))
            current, start = [], number
        current.append(line)
    if current:
        chunks.append((start, "".join(current)))
    return chunks


def _expand_lists(docs: list) -> list:
    """Replace ``kind: List`` documents (e.g. ``kubectl get -o yaml``) by their items."""
    expanded: list = []
    for doc in docs:
        items = doc.get("items") if isinstance(doc, dict) else None
        if isinstance(items, list) and str(doc.get("kind", "")).endswith("List"):
            expanded.extend(items)
        else:
            expanded.append(doc)
    return expanded


def _apply_container_defaults(attrs: dict[str, Any]) -> None:
    """Set pod-level securityContext values that every container provides itself.

    Kubernetes lets these be set per container, so a pod where all containers set
    them is not missing them.
    """
    containers = [
        c for key in ("containers", "initContainers")
        for c in (attrs.get(key) or []) if isinstance(c, dict)
    ]
    if not containers:
        return
    contexts = [c.get("securityContext") or {} for c in containers]
    if not all(isinstance(c, dict) for c in contexts):
        return
    pod = dict(attrs.get("securityContext") or {})
    changed = False
    if all(c.get("runAsNonRoot") is True for c in contexts):
        changed = pod.get("runAsNonRoot") is not True
        pod["runAsNonRoot"] = True
    profiles = [c.get("seccompProfile") for c in contexts]
    unconfined = [p for p in profiles if isinstance(p, dict) and p.get("type") == "Unconfined"]
    if "seccompProfile" not in pod and (unconfined or all(isinstance(p, dict) for p in profiles)):
        pod["seccompProfile"] = (unconfined or profiles)[0]
        changed = True
    if changed:
        attrs["securityContext"] = pod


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
            list(yaml.compose_all(content, Loader=yaml.SafeLoader))  # errors with real line numbers
        except (yaml.YAMLError, RecursionError) as e:
            raise ParseError(f"Failed to parse {file_path}: {e}") from e

        resources: list[ResourceModel] = []
        # Line numbers and comments are resolved per document: two documents (a
        # Deployment and its Service) often share namespace and name.
        for offset, chunk in _split_documents(content):
            try:
                docs = list(yaml.safe_load_all(chunk))
            except (yaml.YAMLError, RecursionError) as e:
                raise ParseError(f"Failed to parse {file_path}: {e}") from e
            line_map = self._build_line_map(chunk)
            comment_ignores = self._comment_ignores(chunk, line_map)
            file_lines = {name: line + offset for name, line in line_map.items()}

            for doc in _expand_lists(docs):
                if not isinstance(doc, dict):
                    continue
                resource = self._doc_to_resource(doc, file_path, file_lines, chunk, comment_ignores)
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
        comment_ignores: IgnoreMap | None = None,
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
        attributes = self._build_attributes(
            kind, spec, doc, metadata, content, full_name,
            comment_ignores=comment_ignores,
        )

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
        comment_ignores: IgnoreMap | None = None,
    ) -> dict[str, Any]:
        """Build the attributes dict, hoisting pod spec for workload resources."""
        annotations: dict[str, Any] = metadata.get("annotations") or {}
        annotation_ignores = self._parse_ignore_annotation(annotations.get(_IGNORE_ANNOTATION, ""))
        # BUG-2 fix: also merge comment-based ignores (# tmac:ignore[...]) for this resource.
        inline_ignores = (comment_ignores or {}).get(name, [])
        ignores = merge_ignores(annotation_ignores, inline_ignores)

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

        if kind in _WORKLOAD_KINDS:
            _apply_container_defaults(attrs)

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
        """Map ``namespace/name`` (and ``name``) to the line of ``metadata.name``.

        Read from the YAML node tree, so any indentation or flow style works.
        """
        def entries(node: Any) -> dict[str, Any]:
            if not isinstance(node, yaml.MappingNode):
                return {}
            return {key.value: value for key, value in node.value if isinstance(key, yaml.ScalarNode)}

        line_map: dict[str, int] = {}
        try:
            documents = list(yaml.compose_all(content, Loader=yaml.SafeLoader))
        except (yaml.YAMLError, RecursionError):
            return line_map
        for document in documents:
            items = entries(document).get("items")
            nodes = items.value if isinstance(items, yaml.SequenceNode) else [document]
            for node in nodes:
                metadata = entries(entries(node).get("metadata"))
                name = metadata.get("name")
                if not isinstance(name, yaml.ScalarNode) or not name.value:
                    continue
                namespace = metadata.get("namespace")
                prefix = namespace.value if isinstance(namespace, yaml.ScalarNode) else "default"
                line = name.start_mark.line + 1
                line_map[f"{prefix}/{name.value}"] = line
                line_map[name.value] = line
        return line_map

    def _comment_ignores(self, content: str, line_map: dict[str, int]) -> IgnoreMap:
        """Collect # tmac:ignore[...] comment suppression from YAML source lines.

        BUG-2 fix: _IGNORE_INLINE_RE was compiled at module level but never called.
        This method scans backwards from each resource's name line all the way to the
        preceding document separator (---) or beginning of file, collecting any
        ``# tmac:ignore`` comments found along the way.  This handles comments placed
        above ``apiVersion:`` (the most natural location) as well as inline on the
        ``name:`` line itself.

        Returns:
            {full_name: [rule_ids]} merged from all comment lines found.
        """
        lines = content.splitlines()
        ignores: IgnoreMap = {}

        for name, lineno in line_map.items():
            if "/" not in name:
                # Keep only fully-qualified names (namespace/name) to avoid duplicates.
                continue
            found: list[str] = []

            # 1. Check the name line itself for an inline comment.
            if 0 < lineno <= len(lines):
                m = _IGNORE_INLINE_RE.search(lines[lineno - 1])
                if m:
                    found.extend(_parse_ignore_comment(m))

            # 2. Scan backward through ALL lines until a document separator (---) or
            #    the beginning of the file.  Collect every # tmac:ignore comment found.
            #    We don't stop at non-comment lines because the natural K8s placement is
            #    above "apiVersion:", which is separated from "name:" by "metadata:" etc.
            i = lineno - 2
            list_item_start = False
            while i >= 0:
                raw = lines[i]
                if _DOCUMENT_MARKER_RE.match(raw):
                    break
                # Above the start of a "kind: List" item only its own comments count.
                if list_item_start and not raw.lstrip().startswith("#"):
                    break
                m = _IGNORE_INLINE_RE.search(raw)
                if m:
                    found.extend(_parse_ignore_comment(m))
                list_item_start = list_item_start or bool(_LIST_ITEM_RE.match(raw))
                i -= 1

            if found:
                ignores[name] = merge_ignores(ignores.get(name, []), found)

        return ignores
