"""Service for generating architecture diagrams from any IaC format."""

import logging
from pathlib import Path
from typing import List, Optional

from tmac.graph.builder import EdgeExtractor, GraphBuilder, ResourceGraph, _extractor_for_format
from tmac.graph.diagrams import render_graph
from tmac.graph.filters import DEFAULT_NOISE_TYPES, filter_graph
from tmac.graph.metadata import MetadataExtractor, ResourceMetadata
from tmac.models.resource import ResourceModel
from tmac.parsers.base import BaseParser
from tmac.scanner import _is_excluded, discover_files

logger = logging.getLogger(__name__)


class DiagramError(Exception):
    """Raised when the diagram cannot be generated."""
    pass


class DiagramService:
    """Reads an IaC directory, builds the dependency graph and renders it.

    Args:
        parser:        Parser to use for file discovery and parsing.
                       Defaults to ``TerraformParser`` for backward compatibility.
        iac_format:    IaC format name used to select the edge extractor
                       (terraform, cfn, k8s, bicep, compose).
                       Defaults to "terraform".
        edge_extractor: Override the edge extractor directly. When provided,
                        ``iac_format`` is ignored for edge extraction.
    """

    def __init__(
        self,
        parser: Optional[BaseParser] = None,
        iac_format: str = "terraform",
        edge_extractor: Optional[EdgeExtractor] = None,
    ) -> None:
        if parser is None:
            from tmac.parsers.terraform import TerraformParser
            self._parser = TerraformParser()
        else:
            self._parser = parser
        self._iac_format = iac_format
        self._edge_extractor_override = edge_extractor

    def parse_resources(
        self,
        directory: str,
        exclude_patterns: Optional[List[str]] = None,
    ) -> List[ResourceModel]:
        scan_path = Path(directory)
        if not scan_path.exists() or not scan_path.is_dir():
            raise DiagramError(f"Directory not accessible: {directory}")

        exclude_patterns = exclude_patterns or []

        # Use the parser-aware file discovery (same logic as Scanner)
        files = discover_files(scan_path, self._parser, exclude_patterns)
        logger.debug(
            "Discovered %d files for format '%s' in %s",
            len(files), self._iac_format, directory,
        )

        all_resources: List[ResourceModel] = []
        for f in files:
            try:
                all_resources.extend(self._parser.parse(str(f)))
            except Exception as exc:
                # B4 audit fix: wrap raw parser exceptions so the CLI catches them
                # cleanly as DiagramError instead of showing a raw traceback.
                raise DiagramError(f"Failed to parse {f}: {exc}") from exc
        return all_resources

    def build_graph(
        self,
        directory: str,
        exclude_patterns: Optional[List[str]] = None,
        simplify: bool = False,
        exclude_types: Optional[List[str]] = None,
    ) -> ResourceGraph:
        all_resources = self.parse_resources(directory, exclude_patterns)

        # Choose the edge extractor: explicit override > format-based > default
        if self._edge_extractor_override is not None:
            extractor: EdgeExtractor = self._edge_extractor_override
        else:
            extractor = _extractor_for_format(self._iac_format, all_resources)

        graph = GraphBuilder().build(all_resources, edge_extractor=extractor)
        logger.debug("Built graph: %d nodes, %d edges", len(graph.nodes), len(graph.edges))

        types_to_hide: set = set(exclude_types or [])
        if simplify:
            types_to_hide |= DEFAULT_NOISE_TYPES
        if types_to_hide:
            graph = filter_graph(graph, types_to_hide)
            logger.debug(
                "Filtered graph: %d nodes, %d edges (hidden types: %s)",
                len(graph.nodes), len(graph.edges), ", ".join(sorted(types_to_hide)),
            )
        return graph

    def extract_metadata(
        self,
        directory: str,
        exclude_patterns: Optional[List[str]] = None,
    ) -> List[ResourceMetadata]:
        all_resources = self.parse_resources(directory, exclude_patterns)
        metadata = MetadataExtractor().extract(all_resources)
        logger.debug("Extracted metadata for %d resources", len(metadata))
        return metadata

    def generate(
        self,
        directory: str,
        fmt: str = "mermaid",
        exclude_patterns: Optional[List[str]] = None,
    ) -> str:
        graph = self.build_graph(directory, exclude_patterns)
        return render_graph(graph, fmt)
