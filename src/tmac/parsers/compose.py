"""DockerComposeParser — parses Docker Compose files for TMAC threat analysis.

Supports docker-compose.yml, docker-compose.yaml, compose.yml, compose.yaml.
Maps each service → ResourceModel(resource_type='docker_service', name=<service>).
Attributes are the full service dict so rules can access any path.
Suppressions: # tmac:ignore or # tmac:ignore[RULE-ID] inline comments.

Note: top-level volumes and networks are NOT parsed as ResourceModels.
Only services are extracted. This may be extended in a future version.
"""

import logging
import os
import re
from typing import Any

import yaml  # type: ignore

from tmac.models.resource import IgnoreMap, ResourceModel
from tmac.parsers.base import BaseParser, ParseError

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MB guard
MAX_YAML_ANCHORS = 200  # alias bomb protection


def _check_yaml_anchor_bomb(content: str, file_path: str) -> None:
    """Raise ParseError if content has suspiciously many YAML anchors OR aliases.

    YAML alias bombs define a small anchor and reference it exponentially.  The
    original check only counted anchor *definitions* (&name) but NOT alias
    *uses* (*name).  With 2–9 definitions but thousands of alias references the
    check would pass while yaml.safe_load() still expands all aliases in memory.
    Both definitions and references are now counted.
    """
    anchor_count = content.count("&")
    alias_count = content.count("*")
    if max(anchor_count, alias_count) > MAX_YAML_ANCHORS:
        real_anchors = len(re.findall(r"&[a-zA-Z0-9_-]+", content))
        real_aliases = len(re.findall(r"\*[a-zA-Z0-9_-]+", content))
        if max(real_anchors, real_aliases) > MAX_YAML_ANCHORS:
            raise ParseError(
                f"Failed to parse {file_path}: too many YAML anchors/aliases "
                f"({real_anchors} anchors, {real_aliases} aliases) — "
                f"possible alias bomb. Limit: {MAX_YAML_ANCHORS}."
            )

# A Compose file has a top-level 'services:' key.
_COMPOSE_MARKER_RE = re.compile(r"^\s*services\s*:", re.MULTILINE)

# tmac:ignore in a # comment on the same line or the line before the service
_IGNORE_RE = re.compile(r"#\s*tmac:ignore(?:\[([^\]]+)\])?")


class DockerComposeParser(BaseParser):
    """Parser for Docker Compose files (YAML).

    - file_patterns covers all canonical Compose filenames.
    - can_parse() rejects plain YAML that isn't a Compose file.
    - Each service becomes a ResourceModel with resource_type='docker_service'.
    - tmac:ignore via inline # comments.

    Note: Top-level volumes and networks are not currently extracted as
    ResourceModels — only services are. This may be extended in a future version.
    """

    iac_format: str = "compose"
    file_patterns = (
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    )

    def can_parse(self, file_path: str) -> bool:
        """Accept only Compose filenames or files with a top-level services: key."""
        basename = os.path.basename(file_path)
        if basename in self.file_patterns:
            return True
        # Also accept any .yml/.yaml that has services: at the root
        if not (file_path.endswith(".yml") or file_path.endswith(".yaml")):
            return False
        try:
            with open(file_path, "rb") as f:
                head = f.read(4096)
            return bool(_COMPOSE_MARKER_RE.search(head.decode("utf-8", "ignore")))
        except OSError:
            return False

    def parse(self, file_path: str) -> list[ResourceModel]:
        """Lenient parse: logs a warning and returns [] on error."""
        try:
            return self.parse_strict(file_path)
        except ParseError as e:
            logger.warning("%s", e)
            return []

    def parse_strict(self, file_path: str) -> list[ResourceModel]:
        """Parse a Compose file, raising ParseError on failure."""
        try:
            if os.path.getsize(file_path) > MAX_FILE_BYTES:
                raise ParseError(f"Failed to parse {file_path}: file exceeds {MAX_FILE_BYTES} bytes")
            with open(file_path, encoding="utf-8-sig") as f:
                content = f.read()
        except (OSError, ValueError) as e:
            raise ParseError(f"Failed to parse {file_path}: {e}") from e

        try:
            _check_yaml_anchor_bomb(content, file_path)
            data = yaml.safe_load(content)
        except yaml.YAMLError as e:
            raise ParseError(f"Failed to parse {file_path}: {e}") from e

        if not isinstance(data, dict):
            raise ParseError(f"Failed to parse {file_path}: top-level value is not a mapping")

        services = data.get("services") or {}
        if not services:
            logger.warning("No services defined in %s", file_path)
            return []

        line_map = self._build_line_map(content)
        inline_ignores = self._extract_ignores(content)
        resources: list[ResourceModel] = []

        for svc_name, svc_config in services.items():
            if not isinstance(svc_config, dict):
                svc_config = {}

            line_number = line_map.get(svc_name, 0)
            attrs = dict(svc_config)

            # Normalize environment to list of "KEY=VALUE" strings for rule matching.
            # Compose allows either a dict (KEY: VALUE) or a list (KEY=VALUE).
            env = attrs.get("environment")
            if isinstance(env, dict):
                attrs["environment"] = [f"{k}={v}" for k, v in env.items()]
            elif not isinstance(env, list):
                attrs.pop("environment", None)

            # Normalize ports: Compose allows either short-form strings
            # ("127.0.0.1:8080:80") or long-form dicts ({target, published, ...}).
            # Port rules use regex matching against strings, so long-form dicts are
            # converted to "published:target/protocol" strings here to avoid silent
            # bypasses of NET-001/002/003/010/011.
            raw_ports = attrs.get("ports")
            if isinstance(raw_ports, list):
                normalized_ports: list[str] = []
                for p in raw_ports:
                    if isinstance(p, str):
                        normalized_ports.append(p)
                    elif isinstance(p, dict):
                        published = p.get("published", "")
                        target = p.get("target", "")
                        protocol = p.get("protocol", "tcp")
                        if published and target:
                            normalized_ports.append(f"{published}:{target}/{protocol}")
                        elif target:
                            normalized_ports.append(f"{target}/{protocol}")
                attrs["ports"] = normalized_ports

            # Inject suppress list from inline comments
            ignores = inline_ignores.get(svc_name, [])
            if ignores:
                attrs["_tmac_ignore"] = ignores

            resources.append(ResourceModel(
                resource_type="docker_service",
                name=svc_name,
                attributes=attrs,
                source_file=file_path,
                line_number=line_number,
            ))

        return resources

    def get_ignore_map(self, file_path: str) -> IgnoreMap:
        """Suppressions per service name."""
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
    # Private helpers
    # ------------------------------------------------------------------

    def _build_line_map(self, content: str) -> dict[str, int]:
        """Return {service_name: line_number} from the YAML source."""
        line_map: dict[str, int] = {}
        in_services = False
        for lineno, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("services:"):
                in_services = True
                continue
            if in_services:
                # Service names are top-level keys under services: (indented with 2+ spaces)
                # but not deeper keys
                m = re.match(r"^  ([a-zA-Z0-9_.-]+)\s*:", line)
                if m:
                    name = m.group(1)
                    if name not in line_map:
                        line_map[name] = lineno
                elif line and not line[0].isspace():
                    # Hit a sibling top-level key (volumes, networks, etc.)
                    in_services = False
        return line_map

    def _extract_ignores(self, content: str) -> dict[str, list[str]]:
        """Return {service_name: [rule_ids]} from # tmac:ignore comments."""
        ignores: dict[str, list[str]] = {}
        lines = content.splitlines()
        # Find all services
        services_start = -1
        for i, line in enumerate(lines):
            if line.strip().startswith("services:"):
                services_start = i
                break
        if services_start == -1:
            return {}

        # Scan from services: onwards
        pending: list[str] = []
        for line in lines[services_start + 1 :]:
            # Top-level key (non-indented, not a comment) ends services block
            if line and not line[0].isspace() and not line[0] == "#":
                break

            stripped = line.strip()

            # Service name line (2-space indented)
            svc_m = re.match(r"^  ([a-zA-Z0-9_.-]+)\s*:", line)
            if svc_m:
                svc_name = svc_m.group(1)
                if pending:
                    ignores[svc_name] = list(pending)
                    pending = []
                # Check inline ignore on the same line
                inline = _IGNORE_RE.search(line)
                if inline:
                    rule_id = inline.group(1)
                    if rule_id is None:
                        ignores.setdefault(svc_name, []).append("*")
                    else:
                        ignores.setdefault(svc_name, []).extend(
                            r.strip() for r in rule_id.split(",") if r.strip()
                        )
                continue

            # Comment line (any indentation level)
            if stripped.startswith("#"):
                m = _IGNORE_RE.search(line)
                if m:
                    rule_id = m.group(1)
                    if rule_id is None:
                        pending.append("*")
                    else:
                        # COMPOSE-BUG-1 fix: split comma-separated rule IDs so
                        # # tmac:ignore[A,B] correctly suppresses both A and B.
                        pending.extend(r.strip() for r in rule_id.split(",") if r.strip())
                else:
                    # Non-ignore comment resets accumulator
                    pending = []
            else:
                # Non-comment, non-service-name line clears pending
                pending = []

        return {k: (["*"] if "*" in v else v) for k, v in ignores.items()}
