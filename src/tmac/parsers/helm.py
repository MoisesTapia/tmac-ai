"""HelmParser — renders Helm chart templates and passes them to the K8s rule engine.

A Helm chart is detected by the presence of ``Chart.yaml`` in a directory.
The parser:

1. Loads ``Chart.yaml`` for chart name/version context variables.
2. Loads ``values.yaml`` (and any ``values/*.yaml`` overrides) for default values.
3. Renders every ``templates/*.yaml`` file by substituting Go template expressions
   with their resolved or default values.
4. Parses the rendered YAML documents using the same ``_doc_to_resource()`` logic
   as the ``KubernetesParser``, so all 85+ K8s STRIDE rules apply without change.

No external dependencies — the renderer is a pure-Python regex-based approximation
of Go template evaluation that handles the patterns found in the vast majority of
real-world Helm charts (variable substitution, defaults, control-flow stripping).
If the full ``helm`` CLI is available on PATH, it is used instead for a more accurate
render (``helm template`` produces exact output).

Usage::

    tmac helm --dir ./my-chart
    tmac helm --dir ./my-chart --values custom-values.yaml
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml  # type: ignore

from tmac.models.resource import IgnoreMap, ResourceModel
from tmac.parsers.base import BaseParser, ParseError

logger = logging.getLogger(__name__)

# Files inside templates/ that are NOT manifests (helpers, NOTES, etc.)
_NON_MANIFEST_PATTERNS = re.compile(
    r"^(_.*\.tpl|_.*\.yaml|_.*\.yml|NOTES\.txt)$", re.IGNORECASE
)

# A template whose source declares a manifest, and evidence that one was rendered.
_MANIFEST_SOURCE_RE = re.compile(r"(?m)^(?:kind\s*:|\{\{-?\s*(?:include|template)\b)")
_RENDERED_KIND_RE = re.compile(r"(?m)^kind\s*:\s*\S")
_SOURCE_RE = re.compile(r"(?m)^# Source: (.+)$")

# Maximum rendered template size (10 MB)
_MAX_TEMPLATE_BYTES = 10 * 1024 * 1024

# Maximum YAML anchor definitions (alias bomb protection — same limit as other parsers)
_MAX_YAML_ANCHORS = 200


# ---------------------------------------------------------------------------
# Simplified Go template renderer
# ---------------------------------------------------------------------------

class _GoTemplateRenderer:
    """Minimal Go template renderer for Helm chart templates.

    Handles the patterns found in the vast majority of real-world charts:
    - Variable substitution: ``{{ .Values.xxx }}``, ``{{ .Release.xxx }}``,
      ``{{ .Chart.xxx }}``
    - Default function: ``{{ default "val" .Values.xxx }}``
    - Required function: ``{{ required "msg" .Values.xxx }}``
    - Quote function: ``{{ quote .Values.xxx }}``
    - Control flow stripping: ``{{ if }}``, ``{{ else }}``, ``{{ end }}``,
      ``{{ range }}``, ``{{ with }}``
    - Include/template stripping: ``{{ include "..." . }}``, ``{{ template }}``
    - toYaml / nindent stripping
    - Comment removal: ``{{/* ... */}}``
    - Remaining ``{{ ... }}`` → empty string
    """

    def __init__(
        self,
        values: Dict[str, Any],
        chart: Dict[str, Any],
        release_name: str = "my-release",
    ) -> None:
        self._values = values
        self._chart_ctx = {
            "Name": chart.get("name", "chart"),
            "Version": chart.get("version", "1.0.0"),
            "AppVersion": chart.get("appVersion", "1.0.0"),
            "Description": chart.get("description", ""),
        }
        self._release_ctx = {
            "Name": release_name,
            "Namespace": "default",
            "Service": "Helm",
            "IsInstall": "true",
            "IsUpgrade": "false",
        }

    # ------------------------------------------------------------------ #
    #  Public interface                                                     #
    # ------------------------------------------------------------------ #

    def render(self, template_content: str) -> str:
        """Render a Go template string to plain YAML."""
        s = template_content

        # 0. Remove Go comments {{/* ... */}}
        s = re.sub(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", "", s, flags=re.DOTALL)

        # 1. Remove define/block helper sections (they don't produce output)
        s = re.sub(
            r"\{\{-?\s*define\s+[^}]*\}\}.*?\{\{-?\s*end\s*-?\}\}",
            "", s, flags=re.DOTALL,
        )

        # 2. {{ default "fallback" .Values.path }} → resolved or fallback
        s = re.sub(
            r'\{\{-?\s*default\s+"([^"]+)"\s+\.Values\.([.\w]+)\s*-?\}\}',
            lambda m: self._resolve_values_path(m.group(2)) or m.group(1),
            s,
        )
        s = re.sub(
            r"\{\{-?\s*default\s+'([^']+)'\s+\.Values\.([.\w]+)\s*-?\}\}",
            lambda m: self._resolve_values_path(m.group(2)) or m.group(1),
            s,
        )

        # 3. {{ required "msg" .Values.path }} → resolved or empty
        s = re.sub(
            r'\{\{-?\s*required\s+"[^"]+"\s+\.Values\.([.\w]+)\s*-?\}\}',
            lambda m: self._resolve_values_path(m.group(1)),
            s,
        )

        # 4. {{ include "name" . }} / {{ template "name" . }} → remove
        s = re.sub(r"\{\{-?\s*(?:include|template)\s+[^}]*-?\}\}", "", s)

        # 5. {{ toYaml ... | nindent N }} / {{ toYaml ... | indent N }} → remove
        s = re.sub(r"\{\{-?\s*toYaml\s+[^|}]*\|[^}]*-?\}\}", "", s)

        # 6. {{ quote .Values.xxx }} or {{ .Values.xxx | quote }} → "value"
        s = re.sub(
            r'\{\{-?\s*quote\s+\.Values\.([.\w]+)\s*-?\}\}',
            lambda m: json.dumps(self._resolve_values_path(m.group(1)), ensure_ascii=False),
            s,
        )
        s = re.sub(
            r'\{\{-?\s*\.Values\.([.\w]+)\s*\|\s*quote\s*-?\}\}',
            lambda m: json.dumps(self._resolve_values_path(m.group(1)), ensure_ascii=False),
            s,
        )

        # 7. {{ .Values.path }} plain (no quote wrapper)
        s = re.sub(
            r"\{\{-?\s*\.Values\.([.\w]+)\s*-?\}\}",
            lambda m: self._resolve_values_path(m.group(1)),
            s,
        )

        # 8. {{ .Release.xxx }}
        s = re.sub(
            r"\{\{-?\s*\.Release\.(\w+)\s*-?\}\}",
            lambda m: str(self._release_ctx.get(m.group(1), "my-release")),
            s,
        )

        # 9. {{ .Chart.xxx }}
        s = re.sub(
            r"\{\{-?\s*\.Chart\.(\w+)\s*-?\}\}",
            lambda m: str(self._chart_ctx.get(m.group(1), "")),
            s,
        )

        # 10. Control-flow keywords → remove (keep content between them)
        s = re.sub(r"\{\{-?\s*(?:if|else if|else|with)\s*[^}]*-?\}\}", "", s)
        s = re.sub(r"\{\{-?\s*range\s+[^}]*-?\}\}", "", s)
        s = re.sub(r"\{\{-?\s*end\s*-?\}\}", "", s)

        # 11. {{ .Values.xxx | upper/lower/trim/... }} → resolve without pipe transform
        s = re.sub(
            r"\{\{-?\s*\.Values\.([.\w]+)\s*\|[^}]*-?\}\}",
            lambda m: self._resolve_values_path(m.group(1)),
            s,
        )

        # 12. Remove any remaining {{ ... }} expressions
        s = re.sub(r"\{\{-?[^}]*-?\}\}", "", s)

        # 13. Clean up lines that became empty after stripping
        lines = s.splitlines()
        cleaned: List[str] = []
        for line in lines:
            stripped = line.strip()
            # Drop lines that are only dashes (artifact of stripping)
            if stripped == "---" or stripped:
                cleaned.append(line)
        return "\n".join(cleaned)

    # ------------------------------------------------------------------ #
    #  Private helpers                                                     #
    # ------------------------------------------------------------------ #

    def _resolve_values_path(self, dotted_path: str) -> str:
        """Resolve a dotted values path (e.g. 'image.tag') to a string value."""
        parts = dotted_path.split(".")
        current: Any = self._values
        for part in parts:
            if isinstance(current, dict):
                current = current.get(part)
            else:
                return ""
            if current is None:
                return ""
        if isinstance(current, bool):
            return "true" if current else "false"
        if isinstance(current, (int, float)):
            return str(current)
        if isinstance(current, str):
            return current
        # Lists (e.g. capabilities, env) are emitted as JSON, which is valid
        # single-line YAML with strings, nested maps and booleans kept intact.
        if isinstance(current, list):
            try:
                return json.dumps(current, ensure_ascii=False, default=str)
            except (TypeError, ValueError):
                logger.warning("Could not render list value .Values.%s", dotted_path)
                return ""
        if isinstance(current, dict):
            # Return empty string for dicts — they should be expanded as YAML blocks
            # by the template logic, not inline here.
            return ""
        return ""


# ---------------------------------------------------------------------------
# HelmParser
# ---------------------------------------------------------------------------

class HelmParser(BaseParser):
    """Parser for Helm chart directories.

    Detection: a directory contains a Helm chart if it has ``Chart.yaml``.
    The ``file_patterns`` is ``("Chart.yaml",)`` so ``discover_files`` finds
    chart roots, not individual template files.

    ``parse(chart_yaml_path)`` processes the entire chart: renders all
    ``templates/*.yaml`` files and returns the K8s ResourceModel list.
    """

    iac_format: str = "k8s"  # Helm renders to K8s YAML
    file_patterns: tuple = ("Chart.yaml",)

    def can_parse(self, file_path: str) -> bool:
        """Accept only ``Chart.yaml`` files (chart roots)."""
        return os.path.basename(file_path) == "Chart.yaml"

    def parse(self, file_path: str) -> List[ResourceModel]:
        """Parse a Helm chart rooted at the directory containing ``Chart.yaml``.

        Args:
            file_path: Absolute path to ``Chart.yaml``.

        Returns:
            List of K8s ResourceModel objects from the rendered templates.
        """
        chart_dir = str(Path(file_path).parent)
        try:
            return self._parse_chart(chart_dir, file_path)
        except Exception as e:
            logger.warning("Failed to parse Helm chart at %s: %s", chart_dir, e)
            return []

    def parse_strict(self, file_path: str) -> List[ResourceModel]:
        """Like parse() but raises ParseError on failure."""
        if not os.path.isfile(file_path):
            raise ParseError(f"Chart.yaml not found: {file_path}")
        chart_dir = str(Path(file_path).parent)
        try:
            return self._parse_chart(chart_dir, file_path)
        except ParseError:
            raise
        except Exception as e:
            raise ParseError(f"Failed to parse Helm chart at {chart_dir}: {e}") from e

    def get_ignore_map(self, file_path: str) -> IgnoreMap:
        resources = self.parse(file_path)
        result: IgnoreMap = {}
        for r in resources:
            ignores = r.attributes.get("_tmac_ignore", [])
            if ignores:
                result[r.name] = ignores
        return result

    # ------------------------------------------------------------------ #
    #  Private chart processing                                            #
    # ------------------------------------------------------------------ #

    def _parse_chart(
        self,
        chart_dir: str,
        chart_yaml_path: str,
        extra_values: Optional[List[str]] = None,
    ) -> List[ResourceModel]:
        """Core chart processing logic."""
        # (file, message) for everything that could not be analyzed; the Scanner
        # reports them so that a dropped template never looks like a clean one.
        self.issues: List[Tuple[str, str]] = []

        # 1. Load Chart.yaml
        chart_meta = self._load_yaml_file(chart_yaml_path) or {}
        chart_name = chart_meta.get("name", Path(chart_dir).name)

        # 2. Load default values
        values: Dict[str, Any] = {}
        values_path = Path(chart_dir) / "values.yaml"
        if values_path.exists():
            loaded = self._load_yaml_file(str(values_path))
            self._check_values_file(values_path, loaded)
            if isinstance(loaded, dict):
                values = loaded

        # Merge extra values files (--values flag)
        for vf in (extra_values or []):
            override = self._load_yaml_file(vf)
            self._check_values_file(Path(vf), override)
            if isinstance(override, dict):
                values = self._deep_merge(values, override)

        # 3. Try helm CLI first (most accurate), fall back to regex renderer
        rendered_docs = self._render_with_helm(chart_dir)
        if rendered_docs is None:
            logger.debug(
                "helm CLI not available — using built-in template renderer for %s",
                chart_name,
            )
            rendered_docs = self._render_with_regex(
                chart_dir, chart_meta, values, chart_name
            )

        # 4. Parse rendered YAML documents with the K8s parser logic
        resources = self._parse_rendered_docs(rendered_docs, chart_dir, chart_name)
        logger.debug(
            "Helm chart '%s': %d resources from %d documents",
            chart_name, len(resources), len(rendered_docs),
        )
        return resources

    def _report(self, source: str, message: str) -> None:
        logger.warning("%s", message)
        self.issues.append((source, message))

    def _check_values_file(self, path: Path, loaded: Any) -> None:
        """Report a values file that is missing or has content but was not loaded."""
        if isinstance(loaded, dict):
            return
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            lines = ["unreadable"]
        if any(line.strip() and not line.lstrip().startswith(("#", "---", "{}")) for line in lines):
            self._report(str(path), f"Values file could not be loaded: {path}")

    def _render_with_helm(self, chart_dir: str) -> Optional[List[str]]:
        """Attempt to render the chart using the ``helm template`` CLI.

        Returns list of YAML document strings, or None if helm is unavailable.
        """
        helm_bin = shutil.which("helm")
        if not helm_bin:
            return None
        try:
            result = subprocess.run(
                [helm_bin, "template", "tmac-scan", chart_dir, "--debug=false"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if result.returncode != 0:
                logger.warning(
                    "helm template failed, using the built-in renderer: %s", result.stderr[:500]
                )
                return None
            # Split into individual YAML documents
            docs = [d for d in result.stdout.split("\n---\n") if d.strip()]
            return docs
        except Exception as e:
            logger.debug("helm CLI failed: %s", e)
            return None

    def _render_with_regex(
        self,
        chart_dir: str,
        chart_meta: Dict[str, Any],
        values: Dict[str, Any],
        chart_name: str,
    ) -> List[str]:
        """Render templates using the built-in Go template renderer."""
        renderer = _GoTemplateRenderer(
            values=values,
            chart=chart_meta,
            release_name=chart_name,
        )
        templates_dir = Path(chart_dir) / "templates"
        if not templates_dir.exists():
            logger.debug("No templates/ directory found in %s", chart_dir)
            return []

        docs: List[str] = []
        resolved_templates_dir = templates_dir.resolve()
        for tmpl_file in sorted(templates_dir.rglob("*.yaml")) + sorted(templates_dir.rglob("*.yml")):
            # HELM-BUG-009 fix: reject symlinks that escape the templates/ directory
            try:
                tmpl_resolved = tmpl_file.resolve()
                if not tmpl_resolved.is_relative_to(resolved_templates_dir):
                    self._report(str(tmpl_file), f"Template links outside the chart: {tmpl_file}")
                    continue
            except (OSError, ValueError):
                continue
            if _NON_MANIFEST_PATTERNS.match(tmpl_file.name):
                continue
            try:
                raw = tmpl_file.read_text(encoding="utf-8")
                if len(raw) > _MAX_TEMPLATE_BYTES:
                    self._report(str(tmpl_file), f"Template is too large: {tmpl_file}")
                    continue
                rendered = renderer.render(raw)
                if _MANIFEST_SOURCE_RE.search(raw) and not _RENDERED_KIND_RE.search(rendered):
                    # e.g. a manifest produced entirely by "include" from a library chart
                    self._report(
                        str(tmpl_file),
                        f"Template produced no resource with the built-in renderer: {tmpl_file} "
                        "(install the helm CLI for an exact render)",
                    )
                    continue
                # Split on YAML document separator
                for doc in rendered.split("\n---\n"):
                    if doc.strip():
                        # Same header "helm template" emits, used to name the file.
                        docs.append(f"# Source: {tmpl_file}\n{doc}")
            except (OSError, UnicodeDecodeError) as e:
                # HELM-BUG-008 fix: I/O errors are always worth logging at WARNING.
                self._report(str(tmpl_file), f"Failed to read template {tmpl_file}: {type(e).__name__}")
            except Exception as e:
                self._report(str(tmpl_file), f"Failed to render template {tmpl_file}: {type(e).__name__}")

        return docs

    def _parse_rendered_docs(
        self,
        yaml_docs: List[str],
        chart_dir: str,
        chart_name: str,
    ) -> List[ResourceModel]:
        """Parse rendered YAML document strings into ResourceModel objects."""
        from tmac.parsers.kubernetes import KubernetesParser

        k8s_parser = KubernetesParser()
        resources: List[ResourceModel] = []

        for doc_str in yaml_docs:
            source_match = _SOURCE_RE.search(doc_str)
            source = source_match.group(1).strip() if source_match else chart_dir
            try:
                doc = yaml.safe_load(doc_str)
                if doc is None:  # only comments: a disabled template
                    continue
                if not isinstance(doc, dict) or not doc.get("kind"):
                    self._report(source, f"Rendered template is not a Kubernetes manifest: {source}")
                    continue
                # Comment suppressions are located by resource name, so they need a line
                # map of this document; findings still report no line number.
                ignores = k8s_parser._comment_ignores(doc_str, k8s_parser._build_line_map(doc_str))
                resource = k8s_parser._doc_to_resource(
                    doc,
                    file_path=f"<helm:{chart_name}>",
                    line_map={},
                    content=doc_str,
                    comment_ignores=ignores,
                )
            except yaml.YAMLError:
                self._report(source, f"Template did not render to valid YAML: {source}")
                continue
            except Exception as e:
                self._report(source, f"Could not analyze template {source}: {type(e).__name__}")
                continue
            if resource is not None:
                # Tag with Helm chart metadata
                resource.attributes["_helm_chart"] = chart_name
                resource.attributes["_helm_chart_dir"] = chart_dir
                resources.append(resource)

        return resources

    # ------------------------------------------------------------------ #
    #  Utility helpers                                                     #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _load_yaml_file(path: str) -> Any:
        """Load a YAML file, returning None on failure.

        HELM-BUG-001 fix: check for YAML alias bombs before parsing.
        Values files and Chart.yaml are as much of an attack surface as
        templates — a malicious chart with hundreds of anchors in values.yaml
        could cause memory exhaustion via yaml.safe_load() alias expansion.
        """
        try:
            with open(path, encoding="utf-8") as f:
                content = f.read()
        except Exception as e:
            logger.debug("Could not read file %s: %s", path, e)
            return None

        # HELM-BUG-001: check for alias bomb before parsing
        anchor_count = content.count("&")
        alias_count = content.count("*")
        if max(anchor_count, alias_count) > _MAX_YAML_ANCHORS:
            import re as _re_ab
            real_anchors = len(_re_ab.findall(r"&[a-zA-Z0-9_-]+", content))
            real_aliases = len(_re_ab.findall(r"\*[a-zA-Z0-9_-]+", content))
            if max(real_anchors, real_aliases) > _MAX_YAML_ANCHORS:
                logger.warning(
                    "Skipping %s: too many YAML anchors/aliases (%d anchors, %d aliases) "
                    "— possible alias bomb. Limit: %d.",
                    path, real_anchors, real_aliases, _MAX_YAML_ANCHORS,
                )
                return None

        # HELM-BUG-002: check file size (redundant but explicit guard before parse)
        if len(content.encode("utf-8")) > _MAX_TEMPLATE_BYTES:
            logger.warning("Skipping large YAML file: %s (%d bytes)", path, len(content))
            return None

        try:
            return yaml.safe_load(content)
        except Exception as e:
            logger.debug("Could not parse YAML file %s: %s", path, e)
            return None

    @staticmethod
    def _deep_merge(base: Dict, override: Dict) -> Dict:
        """Deep-merge two dicts (override wins on scalar conflicts)."""
        result = dict(base)
        for k, v in override.items():
            if k in result and isinstance(result[k], dict) and isinstance(v, dict):
                result[k] = HelmParser._deep_merge(result[k], v)
            else:
                result[k] = v
        return result
