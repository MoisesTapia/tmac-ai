import logging
import re
from typing import Any, Dict, List

from tmac.models.resource import is_unresolved_reference
from tmac.models.rule import CheckCondition

logger = logging.getLogger(__name__)


# Lists whose every element must satisfy a setting on its own: one hardened
# container says nothing about the others.
_PER_ELEMENT_BLOCKS = frozenset(
    {"containers", "initContainers", "ContainerDefinitions", "Targets", "MethodSettings"}
)


def _coerce_scalar(value: Any, expected: List[Any]) -> Any:
    """"true"/"false"/"22" written as strings, when the rule compares bools or ints."""
    if not isinstance(value, str) or value in expected:
        return value
    text = value.strip().lower()
    if text in ("true", "false") and any(isinstance(v, bool) for v in expected):
        return text == "true"
    if text.isdigit() and any(type(v) is int for v in expected):
        return int(text)
    return value


def _collect(node: Any, parts: list) -> list:
    """Values at ``parts`` below ``node``, descending through nested lists of blocks.

    e.g. environment[*].environment_variable[*].type in HCL, where every block level is a
    list. Lists at the end of the path (e.g. cidr_blocks) are returned as-is, not flattened.
    """
    if not parts:
        return [node]
    if isinstance(node, dict):
        return _collect(node[parts[0]], parts[1:]) if parts[0] in node else []
    if isinstance(node, list):
        return [v for item in node if isinstance(item, dict) for v in _collect(item, parts)]
    return []


class Evaluator:
    """Evaluates rule conditions against resource attributes."""

    def evaluate(self, condition: CheckCondition, attributes: Dict[str, Any]) -> bool:
        """
        Evaluate a single check condition against the resource attributes.
        Returns True if the resource MATCHES the condition (meaning a finding),
        or False if it's secure or doesn't match.
        """
        if condition.and_check:
            chain = self._flatten(condition)
            if self._shares_block(chain):
                return self._evaluate_correlated(chain, attributes)

        head, _, path = condition.attribute.partition(".")
        if path and head in _PER_ELEMENT_BLOCKS and not condition.and_check:
            blocks = attributes.get(head)
            if isinstance(blocks, list) and any(isinstance(b, dict) for b in blocks):
                relative = condition.model_copy(update={"attribute": path})
                return any(self.evaluate(relative, b) for b in blocks if isinstance(b, dict))
            if head == "initContainers" and not blocks:
                return False  # there is no init container to be misconfigured

        val = self._get_attribute_value(condition.attribute, attributes)

        logger.debug(
            "Evaluating condition: attribute=%s, condition=%s, expected=%s, actual=%s",
            condition.attribute,
            condition.condition,
            condition.values,
            val,
        )

        # If the resolved value is a list of dicts (e.g. multiple ingress blocks),
        # evaluate against every element and return True if any element matches (any-semantics).
        # IMPORTANT: when and_check is present, evaluate it against the SAME block element
        # that satisfied the primary condition — not against the full resource attributes.
        # Evaluating and_check against `attributes` would cause false positives when
        # block A satisfies condition 1 and block B satisfies condition 2, even though
        # no single block satisfies both simultaneously.
        if isinstance(val, list) and val and all(isinstance(v, dict) for v in val):
            # List of block dicts — evaluate each block with both conditions together
            if condition.and_check:
                matched = any(
                    self._evaluate_condition(condition.condition, condition.values, item)
                    and self.evaluate(condition.and_check, item)
                    for item in val
                )
            else:
                matched = any(
                    self._evaluate_condition(condition.condition, condition.values, item)
                    for item in val
                )
            return matched  # and_check already applied inline; skip the bottom check
        elif isinstance(val, list) and val and not all(isinstance(v, dict) for v in val):
            # Could be scalars collected from multiple blocks OR a native scalar list.
            # Try per-element any-semantics first; if the whole-list evaluation differs,
            # prefer the whole-list result (native list attributes like cidr_blocks).
            # Heuristic: if the attribute path contains a dot, it was collected from blocks.
            if "." in condition.attribute:
                matched = any(
                    self._evaluate_condition(condition.condition, condition.values, item)
                    for item in val
                )
            else:
                matched = self._evaluate_condition(condition.condition, condition.values, val)
        else:
            matched = self._evaluate_condition(condition.condition, condition.values, val)

        if matched and condition.and_check:
            matched = matched and self.evaluate(condition.and_check, attributes)

        return matched

    @staticmethod
    def _flatten(condition: CheckCondition) -> List[CheckCondition]:
        """Turn an ``and_check`` chain into a flat list of single conditions."""
        chain: List[CheckCondition] = []
        node: Any = condition
        while node is not None:
            chain.append(node.model_copy(update={"and_check": None}))
            node = node.and_check
        return chain

    @staticmethod
    def _shares_block(chain: List[CheckCondition]) -> bool:
        """True if two conditions read fields below the same top-level block."""
        heads = [c.attribute.split(".")[0] for c in chain if "." in c.attribute]
        return len(heads) != len(set(heads))

    def _evaluate_correlated(self, chain: List[CheckCondition], attributes: Dict[str, Any]) -> bool:
        """AND the conditions, requiring those under one block to hold for the same element.

        ``rules.resources`` + ``rules.verbs`` must both be true of a single entry in
        ``rules``; one entry matching the first and another the second is not a match.
        """
        head = chain[0].attribute.split(".")[0]
        group = [c for c in chain if c.attribute.split(".")[0] == head]
        rest = [c for c in chain if c.attribute.split(".")[0] != head]
        node = attributes.get(head)
        blocks = [node] if isinstance(node, dict) else node if isinstance(node, list) else []
        blocks = [b for b in blocks if isinstance(b, dict)]

        if len(group) > 1 and blocks and all("." in c.attribute for c in group):
            relative = [c.model_copy(update={"attribute": c.attribute.split(".", 1)[1]}) for c in group]
            matched = any(self._evaluate_correlated(relative, block) for block in blocks)
        else:
            matched = all(self.evaluate(c, attributes) for c in group)

        return matched and (not rest or self._evaluate_correlated(rest, attributes))

    def resolve_attribute(self, attribute_path: str, attributes: Dict[str, Any]) -> Any:
        """Resolve a dotted attribute path; values from repeated blocks come back as a list."""
        return self._get_attribute_value(attribute_path, attributes)

    def _get_attribute_value(self, attribute_path: str, attributes: Dict[str, Any]) -> Any:
        parts = attribute_path.split(".")
        current: Any = attributes
        for i, part in enumerate(parts):
            if isinstance(current, dict):
                current = current.get(part, None)
            elif isinstance(current, list) and current and isinstance(current[0], dict):
                # We have a list of blocks (e.g. multiple ingress rules).
                # Collect the value of `part` from every element and return the list
                # so the caller can apply `any` semantics across all blocks.
                result = [v for v in _collect(current, parts[i:]) if v is not None]
                return result if result else None
            else:
                return None
        return current

    def _evaluate_condition(self, condition: str, expected_values: List[Any], actual_value: Any) -> bool:
        if condition == "exists":
            return actual_value is not None
        if condition == "not_exists":
            return actual_value is None

        # Convert list of single element to single element for comparison
        if isinstance(actual_value, list) and len(actual_value) == 1:
            actual_value = actual_value[0]

        # Deploy-time value (CloudFormation !Ref, !Sub, ...): it exists, but cannot be
        # compared statically — no comparison condition should produce a finding from it.
        if is_unresolved_reference(actual_value):
            return False

        if condition in ("equals", "not_equals", "in", "not_in"):
            actual_value = _coerce_scalar(actual_value, expected_values)

        if condition == "equals":
            return actual_value in expected_values if expected_values else False
        if condition == "not_equals":
            return actual_value not in expected_values if expected_values else False
        if condition == "in":
            return actual_value in expected_values
        if condition == "not_in":
            return actual_value not in expected_values
        if condition == "contains":
            if isinstance(actual_value, list):
                return any(v in actual_value for v in expected_values)
            elif isinstance(actual_value, str) and expected_values:
                return expected_values[0] in actual_value
            elif isinstance(actual_value, dict) and expected_values:
                # Test for key presence in a dict
                return any(v in actual_value for v in expected_values)
            return False
        if condition == "not_contains":
            if isinstance(actual_value, list):
                return all(v not in actual_value for v in expected_values)
            elif isinstance(actual_value, str) and expected_values:
                return expected_values[0] not in actual_value
            elif isinstance(actual_value, dict) and expected_values:
                return all(v not in actual_value for v in expected_values)
            return False
        if condition == "regex":
            if not actual_value or not expected_values:
                return False
            pattern = re.compile(str(expected_values[0]))
            # For a list of strings (e.g. volumes, ports, cap_add), apply any-semantics:
            # the rule fires if ANY element in the list matches the pattern.
            if isinstance(actual_value, list):
                return any(isinstance(v, str) and bool(pattern.search(v)) for v in actual_value)
            return bool(pattern.search(str(actual_value)))
        if condition == "not_regex":
            # Like regex, an absent/empty value never matches (use not_exists for absence).
            if not actual_value or not expected_values:
                return False
            pattern = re.compile(str(expected_values[0]))
            # For a list of strings, fire if ANY element does NOT match the pattern.
            if isinstance(actual_value, list):
                return any(isinstance(v, str) and not pattern.search(v) for v in actual_value)
            return not pattern.search(str(actual_value))
        return False
