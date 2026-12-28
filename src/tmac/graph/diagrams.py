"""Renderers for the ResourceGraph to different diagram formats.

Supported formats:
- mermaid: Mermaid text (graph TD), native rendering in GitHub/GitLab/Markdown.
- dot:     Graphviz DOT format (text), convertible to SVG/PNG with `dot`.
- drawio:  mxGraphModel XML, editable in draw.io / diagrams.net.
"""

import html
import logging
import re
import shutil
import subprocess
from typing import Dict, List, Optional

from tmac.graph.builder import ResourceGraph

logger = logging.getLogger(__name__)

# Warn when a graph exceeds this size — most renderers struggle above ~500 nodes.
_MAX_RECOMMENDED_NODES = 500
# Graphviz subprocess timeout in seconds — prevents CI pipeline hangs on huge graphs.
_GRAPHVIZ_TIMEOUT_SECONDS = 120


def _sanitize_id(node_id: str) -> str:
    """Convert 'aws_vpc.main' into an id that is safe for Mermaid/DOT.

    All non-alphanumeric/underscore characters become underscores.
    NOTE: this can produce collisions — use _build_id_map() for rendering
    to get a collision-free mapping across a full graph.
    """
    return re.sub(r"[^A-Za-z0-9_]", "_", node_id)


def _build_id_map(node_ids) -> Dict[str, str]:
    """Build a collision-free id map for a set of node IDs.

    Fixes S2 (audit): 'aws_vpc.my-bucket' and 'aws_vpc.my_bucket' both
    sanitize to 'aws_vpc_my_bucket'. This function appends numeric suffixes
    to deduplicate, so each original node_id maps to a unique rendered ID.
    """
    seen: Dict[str, int] = {}
    result: Dict[str, str] = {}
    for nid in sorted(node_ids):  # sort for deterministic output
        base = re.sub(r"[^A-Za-z0-9_]", "_", nid)
        count = seen.get(base, 0)
        seen[base] = count + 1
        result[nid] = base if count == 0 else f"{base}_{count}"
    return result


def _dot_escape(s: str) -> str:
    """Escape a string for safe use inside a DOT double-quoted label.

    Fixes S1 (audit): backslash must be first to avoid double-escaping.
    """
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _mermaid_escape_label(s: str) -> str:
    """Escape a string for safe use inside a Mermaid node label.

    Fixes S4 (audit): double-quotes terminate the label string; brackets
    would corrupt node definitions.
    """
    return (
        s.replace("\\", "\\\\")
        .replace('"', "&quot;")
        .replace("[", "(")
        .replace("]", ")")
    )


def _mermaid_escape_edge_label(s: str) -> str:
    """Escape edge attribute for safe use inside Mermaid pipe delimiters |...|.

    Pipe characters would split the label.
    """
    return s.replace("|", "/")


def _short_label(node_id: str) -> str:
    """Readable label: 'aws_vpc.main' → 'aws_vpc\\nmain'."""
    if "." in node_id:
        rtype, name = node_id.split(".", 1)
        return f"{rtype}\\n{name}"
    return node_id


Groups = Optional[Dict[str, List[str]]]


class MermaidRenderer:
    """Renders the graph as a Mermaid diagram (flowchart)."""

    def render(self, graph: ResourceGraph, groups: Groups = None) -> str:
        if len(graph.nodes) > _MAX_RECOMMENDED_NODES:
            logger.warning(
                "Graph has %d nodes — most Mermaid renderers struggle above %d. "
                "Consider --simplify or --exclude-type to reduce size.",
                len(graph.nodes), _MAX_RECOMMENDED_NODES,
            )
        # Pre-build collision-free ID map (S2 fix) and O(1) node lookup (B1 fix)
        id_map = _build_id_map(n.id for n in graph.nodes)
        node_map = {n.id: n for n in graph.nodes}

        lines: List[str] = ["graph TD"]

        if groups:
            grouped_ids = {nid for ids in groups.values() for nid in ids}
            for label, node_ids in groups.items():
                # S4 fix: escape the group label
                safe_label = _mermaid_escape_label(label)
                lines.append(f'    subgraph {_sanitize_id(label)}["{safe_label}"]')
                for nid in sorted(node_ids):
                    node = node_map.get(nid)
                    if node is None:
                        continue
                    safe_type = _mermaid_escape_label(node.resource_type)
                    safe_name = _mermaid_escape_label(node.name)
                    lines.append(
                        f'        {id_map[nid]}["{safe_type}<br/>{safe_name}"]'
                    )
                lines.append("    end")
            for node in sorted(graph.nodes, key=lambda n: n.id):
                if node.id not in grouped_ids:
                    safe_type = _mermaid_escape_label(node.resource_type)
                    safe_name = _mermaid_escape_label(node.name)
                    lines.append(
                        f'    {id_map[node.id]}["{safe_type}<br/>{safe_name}"]'
                    )
        else:
            for node in sorted(graph.nodes, key=lambda n: n.id):
                safe_type = _mermaid_escape_label(node.resource_type)
                safe_name = _mermaid_escape_label(node.name)
                lines.append(f'    {id_map[node.id]}["{safe_type}<br/>{safe_name}"]')

        for edge in graph.edges:
            src = id_map.get(edge.source, _sanitize_id(edge.source))
            tgt = id_map.get(edge.target, _sanitize_id(edge.target))
            if edge.attribute:
                # S4 fix: escape pipe chars in edge attribute labels
                safe_attr = _mermaid_escape_edge_label(edge.attribute)
                lines.append(f"    {src} -->|{safe_attr}| {tgt}")
            else:
                lines.append(f"    {src} --> {tgt}")

        return "\n".join(lines) + "\n"


class DotRenderer:
    """Renders the graph as Graphviz DOT."""

    def render(self, graph: ResourceGraph, groups: Groups = None) -> str:
        if len(graph.nodes) > _MAX_RECOMMENDED_NODES:
            logger.warning(
                "Graph has %d nodes — Graphviz may be slow or produce unreadable output above %d.",
                len(graph.nodes), _MAX_RECOMMENDED_NODES,
            )
        # Pre-build collision-free ID map (S2 fix) and O(1) lookup (B1 fix)
        id_map = _build_id_map(n.id for n in graph.nodes)
        node_map = {n.id: n for n in graph.nodes}

        lines: List[str] = [
            "digraph tmac_architecture {",
            "    rankdir=LR;",
            '    node [shape=box, style="rounded,filled", fillcolor="#e8f0fe", fontname="Helvetica"];',
            '    edge [fontname="Helvetica", fontsize=10, color="#5f6368"];',
        ]

        def node_stmt(node) -> str:
            # S1 fix: escape both resource_type and name in DOT double-quoted string
            label = f"{_dot_escape(node.resource_type)}\\n{_dot_escape(node.name)}"
            return f'{id_map[node.id]} [label="{label}"];'

        if groups:
            grouped_ids = {nid for ids in groups.values() for nid in ids}
            for idx, (label, node_ids) in enumerate(groups.items()):
                # S1 fix: escape cluster label
                lines.append(f'    subgraph cluster_{idx} {{')
                lines.append(f'        label="{_dot_escape(label)}";')
                lines.append('        style="rounded";')
                lines.append('        color="#9aa0a6";')
                for nid in sorted(node_ids):
                    node = node_map.get(nid)
                    if node is not None:
                        lines.append(f"        {node_stmt(node)}")
                lines.append("    }")
            for node in sorted(graph.nodes, key=lambda n: n.id):
                if node.id not in grouped_ids:
                    lines.append(f"    {node_stmt(node)}")
        else:
            for node in sorted(graph.nodes, key=lambda n: n.id):
                lines.append(f"    {node_stmt(node)}")

        for edge in graph.edges:
            src = id_map.get(edge.source, _sanitize_id(edge.source))
            tgt = id_map.get(edge.target, _sanitize_id(edge.target))
            # S1 fix: escape edge attribute labels
            attr = f' [label="{_dot_escape(edge.attribute)}"]' if edge.attribute else ""
            lines.append(f"    {src} -> {tgt}{attr};")

        lines.append("}")
        return "\n".join(lines) + "\n"


class DrawioRenderer:
    """Renders the graph as mxGraphModel XML (draw.io / diagrams.net)."""

    def render(self, graph: ResourceGraph, groups: Groups = None) -> str:
        if groups:
            logger.warning(
                "DrawioRenderer does not support grouping (--group flag). "
                "Groups will be ignored. Use --format mermaid or --format dot for grouped output."
            )
        cells: List[str] = []
        node_cell_ids: Dict[str, str] = {}

        # Simple grid layout
        cols = max(1, int(len(graph.nodes) ** 0.5))
        x_step, y_step = 200, 120
        cell_counter = 2  # 0 and 1 are reserved by draw.io

        for idx, node in enumerate(sorted(graph.nodes, key=lambda n: n.id)):
            cell_id = str(cell_counter)
            node_cell_ids[node.id] = cell_id
            cell_counter += 1
            col, row = idx % cols, idx // cols
            x, y = col * x_step, row * y_step
            label = html.escape(f"{node.resource_type}\n{node.name}")
            cells.append(
                f'        <mxCell id="{cell_id}" value="{label}" '
                f'style="rounded=1;whiteSpace=wrap;html=1;fillColor=#dae8fc;strokeColor=#6c8ebf;" '
                f'vertex="1" parent="1">\n'
                f'          <mxGeometry x="{x}" y="{y}" width="160" height="60" as="geometry"/>\n'
                f"        </mxCell>"
            )

        for edge in graph.edges:
            src_cell = node_cell_ids.get(edge.source)
            tgt_cell = node_cell_ids.get(edge.target)
            if not src_cell or not tgt_cell:
                continue
            cell_id = str(cell_counter)
            cell_counter += 1
            label = html.escape(edge.attribute)
            cells.append(
                f'        <mxCell id="{cell_id}" value="{label}" '
                f'style="endArrow=classic;html=1;" edge="1" parent="1" '
                f'source="{src_cell}" target="{tgt_cell}">\n'
                f'          <mxGeometry relative="1" as="geometry"/>\n'
                f"        </mxCell>"
            )

        body = "\n".join(cells)
        return (
            '<mxfile host="tmac">\n'
            '  <diagram name="TMAC Architecture">\n'
            "    <mxGraphModel dx=\"800\" dy=\"600\" grid=\"1\" gridSize=\"10\" "
            'guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" '
            'pageScale="1" pageWidth="850" pageHeight="1100" math="0" shadow="0">\n'
            "      <root>\n"
            '        <mxCell id="0"/>\n'
            '        <mxCell id="1" parent="0"/>\n'
            f"{body}\n"
            "      </root>\n"
            "    </mxGraphModel>\n"
            "  </diagram>\n"
            "</mxfile>\n"
        )


_RENDERERS = {
    "mermaid": MermaidRenderer,
    "dot": DotRenderer,
    "drawio": DrawioRenderer,
}

# Image formats that require Graphviz (`dot`) installed on the system.
IMAGE_FORMATS = {"png", "svg", "pdf"}


def render_graph(graph: ResourceGraph, fmt: str, groups: Groups = None) -> str:
    """Render the graph in the given format."""
    fmt = fmt.lower()
    renderer_cls = _RENDERERS.get(fmt)
    if renderer_cls is None:
        raise ValueError(f"Unsupported diagram format: {fmt}. Use: {', '.join(_RENDERERS)}")
    return renderer_cls().render(graph, groups)


def graphviz_available() -> bool:
    """True if the Graphviz `dot` binary is available on the PATH."""
    return shutil.which("dot") is not None


def render_image(graph: ResourceGraph, output_path: str, image_format: str, groups: Groups = None) -> None:
    """Render the graph to an image (png/svg/pdf) using Graphviz.

    Requires the `dot` binary installed. Raises RuntimeError if it is not available.
    """
    image_format = image_format.lower()
    if image_format not in IMAGE_FORMATS:
        raise ValueError(f"Unsupported image format: {image_format}. Use: {', '.join(IMAGE_FORMATS)}")
    if not graphviz_available():
        raise RuntimeError(
            "Graphviz is not installed (`dot` binary not found). "
            "Install it with `brew install graphviz` (macOS) or `apt-get install graphviz` (Linux), "
            "or generate the diagram in mermaid/dot/drawio format."
        )

    dot_source = DotRenderer().render(graph, groups)
    try:
        subprocess.run(
            ["dot", f"-T{image_format}", "-o", output_path],
            input=dot_source.encode("utf-8"),
            check=True,
            capture_output=True,
            timeout=_GRAPHVIZ_TIMEOUT_SECONDS,  # B2 fix: prevent CI pipeline hangs
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Graphviz timed out after {_GRAPHVIZ_TIMEOUT_SECONDS}s rendering the diagram. "
            "The graph may be too large. Try --simplify or --exclude-type to reduce it."
        ) from exc
    except subprocess.CalledProcessError as exc:  # pragma: no cover
        stderr = exc.stderr.decode("utf-8", errors="replace") if exc.stderr else ""
        raise RuntimeError(f"Graphviz failed to render the image: {stderr}") from exc
