import hcl2
import logging
import os
import re
from io import StringIO
from typing import Dict, List, Optional, Tuple

from hcl2.utils import SerializationOptions

from tmac.parsers.base import BaseParser, ParseError
from tmac.models.resource import IgnoreMap, ResourceModel

logger = logging.getLogger(__name__)


def merge_ignores(existing: List[str], new: List[str]) -> List[str]:
    """Merge rule-ID lists without duplicates; any '*' collapses the result to global."""
    merged = list(existing)
    for rid in new:
        if rid not in merged:
            merged.append(rid)
    return ["*"] if "*" in merged else merged

# python-hcl2 >= 5 changed the default serialization: strings keep HCL quoting ('"web"'
# instead of 'web') and blocks get an __is_block__ marker.  These options restore the
# pre-5 shape so existing rules keep matching against plain values.
_HCL_OPTIONS = SerializationOptions(
    with_comments=False,
    explicit_blocks=False,
    preserve_heredocs=False,
    strip_string_quotes=True,
)


class TerraformParser(BaseParser):
    """Parser for Terraform HCL format (.tf files) and OpenTofu (.tofu files)."""

    iac_format: str = "terraform"
    file_patterns: tuple = ("*.tf", "*.tofu")
    # 10 MB guard — consistent with KubernetesParser; real .tf files are rarely > 1 MB
    MAX_FILE_BYTES: int = 10 * 1024 * 1024

    def can_parse(self, file_path: str) -> bool:
        """Accept .tf and .tofu files."""
        return file_path.endswith(".tf") or file_path.endswith(".tofu")

    def parse(self, file_path: str) -> List[ResourceModel]:
        resources: List[ResourceModel] = []
        try:
            if os.path.getsize(file_path) > self.MAX_FILE_BYTES:
                logger.warning(
                    "Skipping %s: file exceeds %d bytes", file_path, self.MAX_FILE_BYTES
                )
                return []
            with open(file_path, "r", encoding="utf-8-sig") as f:
                content = f.read()

            line_map, ignore_map = self._prescan(content)

            parsed = hcl2.load(StringIO(content), serialization_options=_HCL_OPTIONS)  # type: ignore

            if "resource" in parsed:
                for block in parsed["resource"]:
                    for res_type, res_dict in block.items():
                        for res_name, res_attrs in res_dict.items():
                            line_number = line_map.get((res_type, res_name), 0)
                            resources.append(
                                ResourceModel(
                                    resource_type=res_type,
                                    name=res_name,
                                    attributes=res_attrs,
                                    source_file=file_path,
                                    line_number=line_number,
                                )
                            )
            return resources
        except Exception as e:
            logger.warning("Failed to parse %s: %s", file_path, e)
            return []

    def get_ignore_map(self, file_path: str) -> IgnoreMap:
        """Return the ignore_map for a file without full parsing."""
        try:
            with open(file_path, "r", encoding="utf-8-sig") as f:
                content = f.read()
            _, ignore_map = self._prescan(content)
            return ignore_map
        except Exception as e:
            logger.warning("Failed to read ignore map from %s: %s", file_path, e)
            return {}

    def parse_strict(self, file_path: str) -> List[ResourceModel]:
        """Like parse() but raises ParseError on failure instead of returning []."""
        resources: List[ResourceModel] = []
        try:
            if os.path.getsize(file_path) > self.MAX_FILE_BYTES:
                raise ParseError(f"Failed to parse {file_path}: file exceeds {self.MAX_FILE_BYTES} bytes")
            with open(file_path, "r", encoding="utf-8-sig") as f:
                content = f.read()
            line_map, ignore_map = self._prescan(content)
            parsed = hcl2.load(StringIO(content), serialization_options=_HCL_OPTIONS)  # type: ignore
            if "resource" in parsed:
                for block in parsed["resource"]:
                    for res_type, res_dict in block.items():
                        for res_name, res_attrs in res_dict.items():
                            line_number = line_map.get((res_type, res_name), 0)
                            resources.append(
                                ResourceModel(
                                    resource_type=res_type,
                                    name=res_name,
                                    attributes=res_attrs,
                                    source_file=file_path,
                                    line_number=line_number,
                                )
                            )
            return resources
        except Exception as exc:
            raise ParseError(f"Failed to parse {file_path}: {exc}") from exc

    def _prescan(self, content: str) -> Tuple[Dict[Tuple[str, str], int], IgnoreMap]:
        """
        Single-pass pre-scan of raw .tf content.

        Returns:
            line_map:   {(resource_type, resource_name): line_number}  (1-indexed)
            ignore_map: {(resource_type, resource_name): ["*"] | ["RULE-ID-1", ...]}

        Note: ignore_map is keyed by (resource_type, resource_name) tuple — not name alone
        — to prevent cross-type collisions when two resources share the same name (T-3 fix).

        Note on tmac:ignore placement: comments must appear directly BEFORE the resource
        declaration line (or inline on the same line). Comments placed inside the resource
        block body are silently ignored — HCL does not expose inner comments to static
        analysis and there is no reliable way to associate them with the outer resource.
        A DEBUG-level log is emitted so users can discover this behavior.
        """
        line_map: Dict[Tuple[str, str], int] = {}
        ignore_map: IgnoreMap = {}

        lines = content.splitlines()

        # Accumulate consecutive tmac:ignore[RULE-ID] comments above a resource block.
        # pending_ignores holds the rule IDs (or ["*"] for global) collected so far.
        pending_ignores: Optional[List[str]] = None

        resource_re = re.compile(
            r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"'
        )
        # Matches:  # tmac:ignore           → global
        # Matches:  # tmac:ignore[RULE-ID]  → per-rule
        ignore_re = re.compile(
            r"#\s*tmac:ignore(?:\[([^\]]+)\])?"
        )

        for lineno, line in enumerate(lines, start=1):
            res_match = resource_re.match(line)
            inline_ignore = ignore_re.search(line)

            if res_match:
                res_type = res_match.group(1)
                res_name = res_match.group(2)
                line_map[(res_type, res_name)] = lineno

                # Collect ignores: inline on the resource line takes precedence,
                # then any accumulated pending_ignores from preceding lines.
                all_ignores: List[str] = []

                if inline_ignore:
                    rule_id = inline_ignore.group(1)
                    if rule_id is None:
                        all_ignores.append("*")
                    else:
                        # H-1 audit fix: support comma-separated rule IDs in brackets
                        # e.g. # tmac:ignore[TMAC-AWS-S3-001,TMAC-AWS-S3-002]
                        for rid in rule_id.split(","):
                            rid = rid.strip()
                            if rid:
                                all_ignores.append(rid)

                if pending_ignores:
                    for rid in pending_ignores:
                        if rid not in all_ignores:
                            all_ignores.append(rid)

                if all_ignores:
                    existing = ignore_map.get((res_type, res_name), [])
                    # Merge: if any entry is "*", collapse to global
                    merged = list(existing)
                    for rid in all_ignores:
                        if rid not in merged:
                            merged.append(rid)
                    if "*" in merged:
                        ignore_map[(res_type, res_name)] = ["*"]
                    else:
                        ignore_map[(res_type, res_name)] = merged

                # Reset pending after consuming (whether used or not)
                pending_ignores = None

            elif inline_ignore and not res_match:
                # This is a standalone comment line — accumulate for the next resource block
                # H-1 audit fix: also split comma-separated rule IDs in standalone comments
                rule_id = inline_ignore.group(1)
                if rule_id is None:
                    entries = ["*"]
                else:
                    entries = [r.strip() for r in rule_id.split(",") if r.strip()]

                if pending_ignores is None:
                    pending_ignores = entries
                else:
                    for entry in entries:
                        if entry not in pending_ignores:
                            pending_ignores.append(entry)
            else:
                # Any non-ignore, non-resource line resets the pending accumulator
                # (only blank lines and comments should be between ignore and resource)
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    if pending_ignores:
                        # T-2 fix: warn if a tmac:ignore was pending but got discarded
                        # because a non-comment line appeared before the resource block.
                        # This catches the common mistake of putting tmac:ignore INSIDE
                        # the resource body — it must be BEFORE the resource { line.
                        logger.debug(
                            "tmac:ignore comment at line %d will not be applied — "
                            "it must appear immediately before the 'resource' declaration, "
                            "not inside the resource body. Line: %s",
                            lineno, line.rstrip(),
                        )
                    pending_ignores = None

        return line_map, ignore_map
