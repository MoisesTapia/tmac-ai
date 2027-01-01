import re
from collections import defaultdict
from typing import TYPE_CHECKING, Dict, List, Optional, Tuple

from tmac.models.resource import ResourceModel
from tmac.models.rule import ThreatRule
from tmac.models.finding import Finding
from tmac.engine.evaluator import Evaluator

if TYPE_CHECKING:
    from tmac.models.rule import RelatedResourceCheck

# IgnoreMap: resource_name → ["*"] (global) or ["RULE-ID-1", ...] (per-rule)
IgnoreMap = Dict[str, List[str]]

# EdgeIndex: (source_node_id, attribute_name) → [target_node_id, ...]
# Built from ResourceGraph.edges by the Scanner and passed to Matcher.match().
EdgeIndex = Dict[Tuple[str, str], List[str]]


# Kubernetes kinds that run a pod template, and the pod-spec settings to check.
_WORKLOAD_TYPES = (
    "k8s_pod", "k8s_daemonset", "k8s_statefulset", "k8s_replicaset",
    "k8s_job", "k8s_cronjob", "k8s_replication_controller",
)
_POD_SPEC_HEADS = frozenset({
    "containers", "initContainers", "volumes", "hostNetwork", "hostPID", "hostIPC",
    "securityContext", "automountServiceAccountToken", "_metadata",
})


def _signature(rule: ThreatRule) -> tuple:
    """Identifies what a rule checks, regardless of the workload kind it is written for."""
    check = rule.check
    # Image-tag regexes differ slightly between kinds but check the same thing.
    values = "" if check.condition == "regex" else repr(check.values)
    return check.attribute, check.condition, values


def _add_workload_rules(rules_by_type: Dict[str, List[ThreatRule]]) -> None:
    """Apply the built-in pod and deployment rules to the other workload kinds.

    A privileged pod template is as dangerous in a StatefulSet or CronJob as in a
    Deployment. A kind keeps its own rule when it has one for the same check.
    """
    sources = [
        rule
        for kind in ("k8s_deployment", "k8s_pod")
        for rule in rules_by_type.get(kind, [])
        if rule.id.startswith("TMAC-K8S-") and rule.check.attribute.split(".")[0] in _POD_SPEC_HEADS
    ]
    for kind in _WORKLOAD_TYPES:
        covered = {_signature(rule) for rule in rules_by_type.get(kind, [])}
        for rule in sources:
            if _signature(rule) in covered:
                continue
            if kind in ("k8s_job", "k8s_cronjob") and "Probe" in rule.check.attribute:
                continue  # probes are meaningless for run-to-completion pods
            covered.add(_signature(rule))
            name = re.sub(r"\s*\(Deployment[^)]*\)", "", rule.name)
            rules_by_type[kind].append(rule.model_copy(update={"name": name}))


class Matcher:
    """Matches resources against threat rules.

    Supports two matching modes:
    - **Single-resource** (always): evaluates ``rule.check`` against one resource's
      attributes in isolation. No graph required.
    - **Cross-resource** (v2.2.0, Terraform only): when ``rule.related_check`` is
      present and an ``edge_index`` + ``resource_index`` are supplied, the Matcher
      follows HCL reference edges (e.g. ``vpc_security_group_ids``) to the referenced
      resource and evaluates the secondary condition there.
    """

    def __init__(self) -> None:
        self.evaluator = Evaluator()

    def match(
        self,
        resources: List[ResourceModel],
        rules: List[ThreatRule],
        ignore_map: Optional[IgnoreMap] = None,
        # v2.2.0 graph parameters (optional — absent for non-Terraform formats)
        edge_index: Optional[EdgeIndex] = None,
        resource_index: Optional[Dict[str, ResourceModel]] = None,
    ) -> List[Finding]:
        findings: List[Finding] = []
        ignore_map = ignore_map or {}

        # Group rules by resource_type for O(1) lookup
        rules_by_type: Dict[str, List[ThreatRule]] = defaultdict(list)
        for rule in rules:
            rules_by_type[rule.resource_type].append(rule)
        _add_workload_rules(rules_by_type)

        for resource in resources:
            # L-3 audit fix: removed unused `source_id` variable that was computed
            # but never referenced in this loop (it's computed inside _follow_chain)

            # T-3 fix: ignore_map may be keyed by (type, name) tuple (TerraformParser)
            # or by name string alone (K8s, Bicep, Compose, CFN parsers).
            # Try tuple key first (new format), then fall back to string key.
            ignored_rules = (
                ignore_map.get((resource.resource_type, resource.name))
                or ignore_map.get(resource.name, [])
            )
            if "*" in ignored_rules:
                continue

            for rule in rules_by_type.get(resource.resource_type, []):
                if rule.id in ignored_rules:
                    continue

                # A partial definition (compose override file) says nothing about
                # the settings it does not mention.
                if resource.attributes.get("_partial") and self.evaluator.resolve_attribute(
                    rule.check.attribute, resource.attributes
                ) is None:
                    continue

                # ── Single-resource evaluation ──────────────────────────────
                primary_match = self.evaluator.evaluate(rule.check, resource.attributes)

                if not primary_match:
                    continue

                # ── Cross-resource evaluation (v2.2.0+) ─────────────────────
                if rule.related_check:
                    # Cross-resource rules require graph data.
                    # Silently skip if the scanner didn't supply it.
                    if edge_index is None or resource_index is None:
                        continue

                    terminal = self._follow_chain(
                        resource, rule.related_check, edge_index, resource_index
                    )
                    if terminal is None:
                        continue

                    findings.append(
                        Finding(
                            rule_id=rule.id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            stride=rule.stride,
                            resource_type=resource.resource_type,
                            resource_name=resource.name,
                            file_path=resource.source_file,
                            line_number=resource.line_number,
                            matched_attribute=rule.related_check.via_attribute,
                            description=rule.description,
                            mitigation=rule.mitigation,
                            references=rule.references,
                            tags=rule.tags,
                            related_resource_type=terminal.resource_type,
                            related_resource_name=terminal.name,
                        )
                    )

                else:
                    # Pure single-resource finding (rule has no related_check,
                    # or graph data not available)
                    findings.append(
                        Finding(
                            rule_id=rule.id,
                            rule_name=rule.name,
                            severity=rule.severity,
                            stride=rule.stride,
                            resource_type=resource.resource_type,
                            resource_name=resource.name,
                            file_path=resource.source_file,
                            line_number=resource.line_number,
                            matched_attribute=rule.check.attribute,
                            description=rule.description,
                            mitigation=rule.mitigation,
                            references=rule.references,
                            tags=rule.tags,
                        )
                    )

        return findings

    def _follow_chain(
        self,
        source: ResourceModel,
        rc: "RelatedResourceCheck",
        edge_index: EdgeIndex,
        resource_index: Dict[str, ResourceModel],
        _depth: int = 0,
    ) -> Optional[ResourceModel]:
        """Recursively follow a RelatedResourceCheck N-hop chain.

        2-hop (no and_then): returns the first related resource whose
        attributes satisfy rc.check.

        3+-hop (and_then set): rc.check is a passthrough confirming the
        intermediate has the edge attribute. Then and_then is applied to the
        next resource. Returns the terminal resource that violates the final
        condition.

        Returns the terminal ResourceModel, or None if no violation found.
        """
        if _depth > 8:
            return None

        source_id = f"{source.resource_type}.{source.name}"
        targets = edge_index.get((source_id, rc.via_attribute), [])

        for target_id in targets:
            related = resource_index.get(target_id)
            if related is None or related.resource_type != rc.resource_type:
                continue

            if rc.and_then:
                # Intermediate hop: passthrough condition must pass before following
                if not self.evaluator.evaluate(rc.check, related.attributes):
                    continue
                terminal = self._follow_chain(
                    related, rc.and_then, edge_index, resource_index, _depth + 1
                )
                if terminal is not None:
                    return terminal
            else:
                # Terminal hop: actual threat condition
                if self.evaluator.evaluate(rc.check, related.attributes):
                    return related

        return None


def build_edge_index(graph_edges: list) -> EdgeIndex:
    """Convert a list of GraphEdge objects into a fast adjacency dict.

    Args:
        graph_edges: ``ResourceGraph.edges`` list.

    Returns:
        ``{(source_id, attribute): [target_id, ...]}``
    """
    index: EdgeIndex = defaultdict(list)
    for edge in graph_edges:
        index[(edge.source, edge.attribute)].append(edge.target)
    return index