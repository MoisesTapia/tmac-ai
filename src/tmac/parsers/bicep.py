"""BicepParser — parses Azure Bicep (.bicep) and ARM template (.json) files for TMAC.

Supports two formats:
  - ARM templates (JSON/JSONC): resources[] array with type/name/properties.
  - Bicep DSL (.bicep): resource declarations parsed with a custom tokenizer.

ARM expressions ([variables('x')], [concat(...)]) are stored as-is — they are
deploy-time values that cannot be statically compared (similar to CFN Ref/Fn::*).
"""

import json
import logging
import os
import re
from typing import Any

from tmac.models.resource import IgnoreMap, ResourceModel
from tmac.parsers.base import BaseParser, ParseError

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB guard
DETECTION_BYTES = 4096

# ARM template JSON schema marker
_ARM_SCHEMA_RE = re.compile(
    r"\$schema.*schema\.management\.azure\.com", re.IGNORECASE
)

# Bicep resource declaration:
#   resource <symbol> '<type>@<apiVersion>' [existing] = { ... }
#
# BUG-7 fix: 'existing' resources are REFERENCES to already-deployed resources
# that this template does not manage. Including them in the scan would produce
# false positives for configurations the template author cannot change.
# The regex now captures whether 'existing' is present so it can be skipped.
_BICEP_RESOURCE_RE = re.compile(
    r"^resource\s+(\w+)\s+'([^']+)'\s*(existing\s*)?=\s*\{",
    re.MULTILINE,
)

# tmac:ignore in ARM comments or Bicep comments
_IGNORE_RE = re.compile(r"//\s*tmac:ignore(?:\[([^\]]+)\])?")


class BicepParser(BaseParser):
    """Parser for Azure Bicep (.bicep) files and ARM templates (.json/.jsonc).

    - ARM JSON: full parsing of resources[] with type/name/properties.
    - Bicep: regex + brace-matching tokenizer to extract resource blocks.
    - tmac:ignore via comments: // tmac:ignore or // tmac:ignore[RULE-ID]
    - ARM expressions are stored as plain strings (not resolved).
    """

    iac_format: str = "bicep"
    file_patterns = ("*.bicep", "*.json", "*.jsonc", "*.template")

    def can_parse(self, file_path: str) -> bool:
        """Content-based detection: Bicep by extension, ARM by $schema."""
        if file_path.endswith(".bicep"):
            return True
        try:
            with open(file_path, "rb") as f:
                head = f.read(DETECTION_BYTES)
        except OSError:
            return False
        text = head.decode("utf-8", "ignore")
        return bool(_ARM_SCHEMA_RE.search(text))

    def parse(self, file_path: str) -> list[ResourceModel]:
        """Lenient parse: logs a warning and returns [] on error."""
        try:
            return self.parse_strict(file_path)
        except ParseError as e:
            logger.warning("%s", e)
            return []

    def parse_strict(self, file_path: str) -> list[ResourceModel]:
        """Parse raising ParseError on failure."""
        try:
            if os.path.getsize(file_path) > MAX_FILE_BYTES:
                raise ParseError(f"Failed to parse {file_path}: file exceeds {MAX_FILE_BYTES} bytes")
            with open(file_path, encoding="utf-8-sig") as f:
                content = f.read()
        except (OSError, ValueError) as e:
            raise ParseError(f"Failed to parse {file_path}: {e}") from e

        if file_path.endswith(".bicep"):
            return self._parse_bicep(content, file_path)
        return self._parse_arm(content, file_path)

    def get_ignore_map(self, file_path: str) -> IgnoreMap:
        """Suppressions per resource name: {name: ['*'] | ['RULE-ID-1', ...]}."""
        try:
            resources = self.parse_strict(file_path)
        except ParseError as e:
            logger.warning("Failed to read ignore map from %s: %s", file_path, e)
            return {}
        result: IgnoreMap = {}
        for r in resources:
            ignores = r.attributes.get("_tmac_ignore", [])
            if ignores:
                result[r.name] = ignores
        return result

    # ------------------------------------------------------------------
    # ARM template parser
    # ------------------------------------------------------------------

    def _parse_arm(self, content: str, file_path: str) -> list[ResourceModel]:
        """Parse an ARM template JSON file."""
        # Strip JSONC comments (// and /* */)
        clean = _strip_json_comments(content)
        try:
            data = json.loads(clean)
        except (json.JSONDecodeError, ValueError) as e:
            raise ParseError(f"Failed to parse {file_path}: {e}") from e

        if not isinstance(data, dict):
            raise ParseError(f"Failed to parse {file_path}: top-level value is not an object")

        raw_resources = data.get("resources", [])
        if not raw_resources:
            logger.warning("No 'resources' in ARM template %s", file_path)
            return []

        line_map = _build_arm_line_map(content)
        result: list[ResourceModel] = []
        for res in raw_resources:
            if not isinstance(res, dict):
                continue
            resource = self._arm_resource_to_model(res, file_path, line_map, content)
            if resource is not None:
                result.append(resource)
        return result

    def _arm_resource_to_model(
        self,
        res: dict[str, Any],
        file_path: str,
        line_map: dict[str, int],
        content: str,
    ) -> ResourceModel | None:
        rtype: str = res.get("type", "")
        if not rtype:
            return None

        name: str = str(res.get("name", "") or rtype.rsplit("/", 1)[-1])
        # Resolve simple ARM name expressions: [variables('x')] → keep as-is
        props: dict[str, Any] = res.get("properties") or {}
        sku: dict[str, Any] = res.get("sku") or {}
        kind: str = res.get("kind", "")

        line_number = line_map.get(name, 0)  # BUG-2 fix: was line_map.get(rtype, 0)
        # Look for inline tmac:ignore in the JSON (search around the resource in source)
        ignores = _extract_arm_ignores(content, name, rtype)

        attrs: dict[str, Any] = {
            **props,
            "_sku": sku,
            "_kind": kind,
            "_apiVersion": res.get("apiVersion", ""),
        }
        if sku:
            attrs["sku"] = sku
        if kind:
            attrs["kind"] = kind
        if ignores:
            attrs["_tmac_ignore"] = ignores

        return ResourceModel(
            resource_type=rtype,
            name=name,
            attributes=attrs,
            source_file=file_path,
            line_number=line_number,
        )

    # ------------------------------------------------------------------
    # Bicep parser
    # ------------------------------------------------------------------

    def _parse_bicep(self, content: str, file_path: str) -> list[ResourceModel]:
        """Parse a Bicep file, extracting resource declarations."""
        result: list[ResourceModel] = []

        for m in _BICEP_RESOURCE_RE.finditer(content):
            symbol = m.group(1)
            type_ver = m.group(2)
            is_existing = bool(m.group(3))  # BUG-7 fix: skip existing references

            if is_existing:
                logger.debug("Skipping 'existing' resource reference: %s in %s", symbol, file_path)
                continue

            rtype = type_ver.split("@")[0]

            # Extract the brace body starting at the opening {
            body_start = m.end() - 1  # points to '{'
            try:
                body_text = _extract_brace_block(content, body_start)
            except ValueError:
                logger.warning("Could not extract body for resource %s in %s", symbol, file_path)
                continue

            attrs = _parse_bicep_object(body_text)
            line_number = content[:m.start()].count("\n") + 1

            # Extract properties sub-object if present
            props = attrs.get("properties", {})
            if isinstance(props, dict):
                attrs.update(props)

            # tmac:ignore from comment on the line before the resource declaration
            ignores = _extract_bicep_ignores(content, m.start())
            if ignores:
                attrs["_tmac_ignore"] = ignores

            # Resource name: use 'name' property or symbol
            name_val = attrs.get("name", symbol)
            if isinstance(name_val, str):
                # Strip ARM expressions: [variables('x')] → keep token
                name: str = name_val.strip("'")
            else:
                name = symbol

            result.append(ResourceModel(
                resource_type=rtype,
                name=name,
                attributes=attrs,
                source_file=file_path,
                line_number=line_number,
            ))

        return result


# ------------------------------------------------------------------
# Bicep tokenizer helpers
# ------------------------------------------------------------------

def _extract_brace_block(text: str, start: int) -> str:
    """Return the text of a balanced {...} block starting at ``start``.

    BUG-1 fix: the original loop did not skip single-quoted string literals,
    so a ``{`` or ``}`` inside a Bicep string value (e.g. ``'Server=tcp:{host}'``)
    would corrupt the brace-depth counter, truncating or overshooting the resource
    body.  Now delegates to ``_find_matching_brace()``, which correctly skips strings.
    """
    if text[start] != "{":
        raise ValueError(f"Expected '{{' at position {start}")
    end = _find_matching_brace(text, start)
    return text[start + 1 : end]


def _parse_bicep_object(text: str) -> dict[str, Any]:
    """
    Parse a Bicep object body (without outer braces) into a Python dict.

    Handles:
    - key: 'string'  → str
    - key: 123       → int/float
    - key: true/false/null  → bool/None
    - key: { ... }   → nested dict
    - key: [ ... ]   → list (simplified)
    - ARM expressions: [concat(...)] → str (kept as-is)
    - Bicep string templates: '...' → str
    """
    result: dict[str, Any] = {}
    pos = 0
    text = text.strip()

    while pos < len(text):
        # Skip whitespace and comments
        pos = _skip_whitespace_and_comments(text, pos)
        if pos >= len(text):
            break

        # Read key (identifier or quoted string)
        key_match = re.match(r"([a-zA-Z_][a-zA-Z0-9_]*)\s*:", text[pos:])
        if not key_match:
            # Skip unrecognized line
            nl = text.find("\n", pos)
            pos = nl + 1 if nl != -1 else len(text)
            continue

        key = key_match.group(1)
        pos += key_match.end()
        pos = _skip_whitespace_and_comments(text, pos)

        if pos >= len(text):
            break

        value, pos = _parse_bicep_value(text, pos)
        result[key] = value

    return result


def _parse_bicep_value(text: str, pos: int) -> tuple[Any, int]:
    """Parse a single Bicep value at position, return (value, new_pos)."""
    pos = _skip_whitespace_and_comments(text, pos)
    if pos >= len(text):
        return None, pos

    c = text[pos]

    # Nested object
    if c == "{":
        end = _find_matching_brace(text, pos)
        body = text[pos + 1 : end]
        return _parse_bicep_object(body), end + 1

    # Array
    if c == "[":
        # Could be ARM expression [concat(...)] or Bicep array [..., ...]
        # Check if it's an ARM expression (no line breaks inside, single bracket)
        bracket_end = _find_matching_bracket(text, pos)
        inner = text[pos + 1 : bracket_end]
        # BUG-4 fix: empty brackets are always a Bicep empty array [], never an ARM
        # expression. The original code returned the string "[]" for empty brackets,
        # which broke rules that check array attributes via not_exists/contains.
        if not inner.strip():
            return [], bracket_end + 1
        if "\n" not in inner and not inner.strip().startswith("'"):
            # ARM expression — keep as string
            return f"[{inner}]", bracket_end + 1
        # Bicep array
        items = _parse_bicep_array(inner)
        return items, bracket_end + 1

    # Single-quoted string: 'value'
    # BUG-5 fix: Bicep uses '' (doubled single-quote) for escaping, not backslash.
    # The original code broke on strings like 'it''s a value', terminating at the
    # first ' of the '' escape sequence.
    if c == "'":
        end = pos + 1
        while end < len(text):
            if text[end] == "'":
                # Check for doubled quote ('' escape)
                if end + 1 < len(text) and text[end + 1] == "'":
                    end += 2  # skip both quotes of the '' escape
                    continue
                break
            end += 1
        value = text[pos + 1 : end].replace("''", "'")
        return value, end + 1

    # Number
    num_match = re.match(r"-?\d+(\.\d+)?", text[pos:])
    if num_match:
        num_str = num_match.group(0)
        value = float(num_str) if "." in num_str else int(num_str)
        return value, pos + num_match.end()

    # Boolean / null
    for literal, val in [("true", True), ("false", False), ("null", None)]:
        if text[pos:].startswith(literal) and not text[pos + len(literal) : pos + len(literal) + 1].isalnum():
            return val, pos + len(literal)

    # Identifier (variable reference, function call, etc.) — read until separator
    id_match = re.match(r"[a-zA-Z_][a-zA-Z0-9_.()'\[\], ]*", text[pos:])
    if id_match:
        val = id_match.group(0).rstrip()
        return val, pos + len(val)

    # Fallback: advance one character
    return text[pos], pos + 1


def _parse_bicep_array(inner: str) -> list[Any]:
    """Parse comma- or newline-separated Bicep array items."""
    items = []
    pos = 0
    while pos < len(inner):
        pos = _skip_whitespace_and_comments(inner, pos)
        if pos >= len(inner):
            break
        if inner[pos] in (",", "\n"):
            pos += 1
            continue
        value, pos = _parse_bicep_value(inner, pos)
        items.append(value)
    return items


def _skip_whitespace_and_comments(text: str, pos: int) -> int:
    """Advance past whitespace and // line comments."""
    while pos < len(text):
        if text[pos] in (" ", "\t", "\r", "\n"):
            pos += 1
        elif text[pos : pos + 2] == "//":
            nl = text.find("\n", pos)
            pos = nl + 1 if nl != -1 else len(text)
        elif text[pos : pos + 2] == "/*":
            end = text.find("*/", pos + 2)
            pos = end + 2 if end != -1 else len(text)
        else:
            break
    return pos


def _find_matching_brace(text: str, start: int) -> int:
    """Return the index of the closing } matching the { at start.

    BUG-5/6 fix: use Bicep's '' doubling escape (not backslash) when skipping
    single-quoted string literals inside brace blocks.
    """
    depth = 0
    i = start
    while i < len(text):
        c = text[i]
        if c == "'":
            # Enter a single-quoted string — skip to closing quote.
            # Bicep escapes ' as '' (doubled), not backslash.
            i += 1
            while i < len(text):
                if text[i] == "'":
                    if i + 1 < len(text) and text[i + 1] == "'":
                        i += 2  # '' escape — continue inside string
                        continue
                    break  # closing quote
                i += 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(text) - 1


def _find_matching_bracket(text: str, start: int) -> int:
    """Return the index of the closing ] matching the [ at start.

    BUG-5/6 fix: use Bicep's '' doubling escape when skipping string literals.
    """
    depth = 0
    i = start
    while i < len(text):
        c = text[i]
        if c == "'":
            i += 1
            while i < len(text):
                if text[i] == "'":
                    if i + 1 < len(text) and text[i + 1] == "'":
                        i += 2
                        continue
                    break
                i += 1
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(text) - 1


# ------------------------------------------------------------------
# ARM / Bicep ignore comment helpers
# ------------------------------------------------------------------

def _extract_bicep_ignores(content: str, resource_start: int) -> list[str]:
    """Find tmac:ignore comments on the lines immediately before the resource.

    BUG-3 fix: comma-separated rule IDs in ``// tmac:ignore[A,B]`` were stored
    as the full string ``"A,B"`` rather than being split into ``["A", "B"]``.
    """
    lines_before = content[:resource_start].splitlines()
    ignores: list[str] = []
    for line in reversed(lines_before[-5:]):
        m = _IGNORE_RE.search(line)
        if m:
            rule_id = m.group(1)
            if rule_id is None:
                ignores.insert(0, "*")
            else:
                ignores[0:0] = [r.strip() for r in rule_id.split(",") if r.strip()]
        elif line.strip() and not line.strip().startswith("//"):
            break
    return ["*"] if "*" in ignores else ignores


def _extract_arm_ignores(content: str, name: str, rtype: str) -> list[str]:
    """Find // tmac:ignore comments near the resource name in ARM JSON.

    BUG-3 fix: same comma-split fix as _extract_bicep_ignores().
    """
    # Simple heuristic: scan 3 lines before the resource type appears
    idx = content.find(f'"{rtype}"')
    if idx == -1:
        return []
    start = max(0, idx - 300)
    snippet = content[start:idx]
    ignores: list[str] = []
    for line in snippet.splitlines()[-5:]:
        m = _IGNORE_RE.search(line)
        if m:
            rule_id = m.group(1)
            if rule_id is None:
                ignores.append("*")
            else:
                ignores.extend(r.strip() for r in rule_id.split(",") if r.strip())
    return ["*"] if "*" in ignores else ignores


# ------------------------------------------------------------------
# Line number helpers
# ------------------------------------------------------------------

def _build_arm_line_map(content: str) -> dict[str, int]:
    """Map resource name → first line number in the ARM JSON source.

    Previously keyed by resource type, which caused all resources of the same
    type (e.g. multiple NSGs) to share the first one's line number.
    Now keyed by name so each resource gets its own line.
    """
    line_map: dict[str, int] = {}
    lines = content.splitlines()
    for lineno, line in enumerate(lines, start=1):
        # Match "name": "value" patterns
        m = re.search(r'"name"\s*:\s*"([^"]+)"', line)
        if m and m.group(1) not in line_map:
            line_map[m.group(1)] = lineno
    return line_map


# ------------------------------------------------------------------
# JSONC comment stripper
# ------------------------------------------------------------------

def _strip_json_comments(text: str) -> str:
    """Remove // line comments and /* block comments from JSON/JSONC."""
    result = []
    i = 0
    in_string = False
    while i < len(text):
        c = text[i]
        if in_string:
            if c == "\\" and i + 1 < len(text):
                result.append(c)
                result.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_string = False
            result.append(c)
        else:
            if c == '"':
                in_string = True
                result.append(c)
            elif text[i : i + 2] == "//":
                # Line comment — replace with spaces to preserve line numbers
                nl = text.find("\n", i)
                if nl == -1:
                    break
                result.append("\n")
                i = nl
            elif text[i : i + 2] == "/*":
                end = text.find("*/", i + 2)
                if end == -1:
                    break
                # Preserve newlines inside block comments
                block = text[i : end + 2]
                result.append("\n" * block.count("\n"))
                i = end + 2
                continue
            else:
                result.append(c)
        i += 1
    return "".join(result)
