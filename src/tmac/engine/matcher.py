from collections import defaultdict
from typing import Dict, List, Optional, Tuple

from tmac.models.resource import ResourceModel
from tmac.models.rule import ThreatRule
from tmac.models.finding import Finding
from tmac.engine.evaluator import Evaluator

# IgnoreMap: resource_name → ["*"] (global) or ["RULE-ID-1", ...] (per-rule)
IgnoreMap = Dict[str, List[str]]

# EdgeIndex: (source_node_id, attribute_name) → [target_node_id, ...]
# Built from ResourceGraph.edges by the Scanner and passed to Matcher.match().
EdgeIndex = Dict[Tuple[str, str], List[str]]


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

        for resource in resources:
            ignored_rules = ignore_map.get(resource.name, [])
            if "*" in ignored_rules:
                continue

            source_id = f"{resource.resource_type}.{resource.name}"

            for rule in rules_by_type.get(resource.resource_type, []):
                if rule.id in ignored_rules:
                    continue

                # ── Single-resource evaluation ──────────────────────────────
                primary_match = self.evaluator.evaluate(rule.check, resource.attributes)

                if not primary_match:
                    continue

                # ── Cross-resource evaluation (v2.2.0) ──────────────────────
                if rule.related_check:
                    # Cross-resource rules require graph data.
                    # Silently skip if the scanner didn't supply it.
                    if edge_index is None or resource_index is None:
                        continue

                    rc = rule.related_check
                    targets = edge_index.get((source_id, rc.via_attribute), [])

                    matched_related: Optional[ResourceModel] = None
                    for target_id in targets:
                        related = resource_index.get(target_id)
                        if related is None or related.resource_type != rc.resource_type:
                            continue
                        if self.evaluator.evaluate(rc.check, related.attributes):
                            matched_related = related
                            break  # first offending related resource is enough

                    if matched_related is None:
                        # Primary condition matched but no related resource violated
                        # the secondary condition — not a finding for cross-resource rules.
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
                            matched_attribute=rc.via_attribute,
                            description=rule.description,
                            mitigation=rule.mitigation,
                            references=rule.references,
                            tags=rule.tags,
                            related_resource_type=matched_related.resource_type,
                            related_resource_name=matched_related.name,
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
