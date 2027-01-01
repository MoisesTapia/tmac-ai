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
_COMPOSE_MARKER_RE = re.compile(r"^services\s*:", re.MULTILINE)
_CANONICAL_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
# "$$", "${NAME}", "${NAME:-default}" / "${NAME?error}", "$NAME"
_VARIABLE_RE = re.compile(r"\$\$|\$\{(\w+)(?:(:?[-?+])([^{}]*))?\}|\$([A-Za-z_]\w*)")
_LOOPBACK_PREFIXES = ("127.", "[::1]:", "::1:", "localhost:")


def _interpolate(value: Any, unset_is_empty: bool = False) -> Any:
    """Apply Compose interpolation as if no variable were set.

    Defaults are what a deployment gets, so they are analyzed. In environment
    values (``unset_is_empty``) a variable without default is not a hardcoded value.
    """
    if isinstance(value, dict):
        return {k: _interpolate(v, unset_is_empty) for k, v in value.items()}
    if isinstance(value, list):
        return [_interpolate(v, unset_is_empty) for v in value]
    if not isinstance(value, str) or "$" not in value:
        return value

    def replace(match: "re.Match") -> str:
        if match[0] == "$$":
            return "$"
        if match[2] and match[2].endswith("-"):
            return match[3]
        return "" if unset_is_empty or match[2] else match[0]

    return _VARIABLE_RE.sub(replace, value)


def _normalize_ports(ports: list) -> list[str]:
    """``[host_ip:]published:target[/udp]`` strings of the ports reachable from outside."""
    normalized: list[str] = []
    for port in ports:
        if isinstance(port, dict):
            published, target = port.get("published", ""), port.get("target", "")
            if not target:
                continue
            text = f"{published}:{target}" if published else f"{target}"
            if published and port.get("host_ip"):
                text = f"{port['host_ip']}:{text}"
            text += f"/{port.get('protocol', 'tcp')}"
        else:
            text = str(port)
        text = text.removesuffix("/tcp")
        if not text.startswith(_LOOPBACK_PREFIXES):
            normalized.append(text)
    return normalized


def _normalize_volume(volume: Any) -> str | None:
    """Long-form volume as ``source:target[:options]``; None if nothing is mounted from the host."""
    if not isinstance(volume, dict):
        return str(volume)
    if not volume.get("source"):
        return None
    options = ["ro"] if volume.get("read_only") else []
    bind = volume.get("bind")
    if isinstance(bind, dict) and bind.get("propagation"):
        options.append(str(bind["propagation"]))
    text = f"{volume['source']}:{volume.get('target', '')}"
    return f"{text}:{','.join(options)}" if options else text


def _apply_resource_limits(attrs: dict[str, Any]) -> None:
    """``mem_limit``/``cpus`` and ``deploy.resources.limits`` express the same limits."""
    deploy = attrs.get("deploy") if isinstance(attrs.get("deploy"), dict) else {}
    resources = deploy.get("resources") if isinstance(deploy.get("resources"), dict) else {}
    limits = resources.get("limits") if isinstance(resources.get("limits"), dict) else {}
    pairs = (("mem_limit", "memory"), ("cpus", "cpus"), ("pids_limit", "pids"))
    for service_key, limit_key in pairs:
        if limits.get(limit_key) is not None:
            attrs.setdefault(service_key, limits[limit_key])
    own = {limit_key: attrs[key] for key, limit_key in pairs[:2] if attrs.get(key) is not None}
    if own and not limits:
        attrs["deploy"] = {**deploy, "resources": {**resources, "limits": own}}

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
    # Includes override and environment files (docker-compose.prod.yml, app.compose.yaml).
    file_patterns = (
        "docker-compose*.yml",
        "docker-compose*.yaml",
        "compose*.yml",
        "compose*.yaml",
        "*.compose.yml",
        "*.compose.yaml",
    )

    def can_parse(self, file_path: str) -> bool:
        """Accept only Compose filenames or files with a top-level services: key."""
        basename = os.path.basename(file_path)
        if basename in _CANONICAL_NAMES:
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
        inline_ignores = self._extract_ignores(content, line_map)
        resources: list[ResourceModel] = []

        for svc_name, svc_config in services.items():
            if not isinstance(svc_config, dict):
                svc_config = {}

            line_number = line_map.get(str(svc_name), 0)
            attrs = {k: _interpolate(v) for k, v in svc_config.items() if k != "environment"}

            # Normalize environment to list of "KEY=VALUE" strings for rule matching.
            # Compose allows either a dict (KEY: VALUE) or a list (KEY=VALUE); a key
            # without value is passed through from the host.
            env = svc_config.get("environment")
            if isinstance(env, dict):
                env = [k if v is None else f"{k}={v}" for k, v in env.items()]
            if isinstance(env, list):
                attrs["environment"] = _interpolate(env, unset_is_empty=True)

            if isinstance(attrs.get("ports"), list):
                attrs["ports"] = _normalize_ports(attrs["ports"])
            if isinstance(attrs.get("volumes"), list):
                attrs["volumes"] = [
                    v for v in map(_normalize_volume, attrs["volumes"]) if v is not None
                ]
            if isinstance(attrs.get("env_file"), list):
                attrs["env_file"] = [
                    f.get("path", "") if isinstance(f, dict) else f for f in attrs["env_file"]
                ]

            user = attrs.get("user")
            if user is not None:
                user = str(user)
                attrs["user"] = "root" if user.split(":")[0] in ("0", "root") else user

            # Override files define only what they change.
            if not any(k in svc_config for k in ("image", "build", "extends")):
                attrs["_partial"] = True
            _apply_resource_limits(attrs)

            # Inject suppress list from inline comments
            ignores = inline_ignores.get(str(svc_name), [])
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
        """Return {service_name: line_number}, whatever the indentation or style."""
        try:
            root = yaml.compose(content, Loader=yaml.SafeLoader)
        except (yaml.YAMLError, RecursionError):
            return {}
        if not isinstance(root, yaml.MappingNode):
            return {}
        for key, value in root.value:
            if key.value == "services" and isinstance(value, yaml.MappingNode):
                return {str(k.value): k.start_mark.line + 1 for k, _ in value.value}
        return {}

    def _extract_ignores(self, content: str, line_map: dict[str, int]) -> dict[str, list[str]]:
        """``# tmac:ignore`` comments on the service line or in the comments right above."""
        lines = content.splitlines()
        ignores: dict[str, list[str]] = {}
        for service, lineno in line_map.items():
            if not 0 < lineno <= len(lines):
                continue
            candidates = [lines[lineno - 1]]
            i = lineno - 2
            while i >= 0 and (not lines[i].strip() or lines[i].lstrip().startswith("#")):
                candidates.append(lines[i])
                i -= 1
            found: list[str] = []
            for line in candidates:
                match = _IGNORE_RE.search(line)
                if match is None:
                    continue
                if match[1] is None:
                    found.append("*")
                else:
                    found.extend(r.strip() for r in match[1].split(",") if r.strip())
            if found:
                ignores[service] = ["*"] if "*" in found else found
        return ignores
