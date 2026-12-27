from abc import ABC, abstractmethod
from typing import List
from ..models.resource import ResourceModel


class ParseError(Exception):
    """Raised by parse_strict() when a file cannot be parsed."""


class BaseParser(ABC):
    """Abstract base class for Infrastructure as Code parsers."""

    # Glob patterns for files this parser handles (e.g. ("*.tf",) or ("*.yaml", "*.yml")).
    file_patterns: tuple = ("*",)

    # IaC format name used by the Scanner and CIRunner for edge extraction
    # and format-specific logic. Must match the keys in FORMAT_PATTERNS.
    iac_format: str = "terraform"

    def can_parse(self, file_path: str) -> bool:
        """Return True if this parser should handle the given file.

        Subclasses may override to add content-based detection (e.g. CloudFormation).
        The default implementation returns True for any file — relies solely on file_patterns.
        """
        return True

    @abstractmethod
    def parse(self, file_path: str) -> List[ResourceModel]:
        """
        Parse an IaC file and return a list of ResourceModels.

        On parse failure, implementations should log a warning and return [].

        Args:
            file_path: Path to the IaC file

        Returns:
            List of normalized ResourceModels extracted from the file
        """
        pass

    def parse_strict(self, file_path: str) -> List[ResourceModel]:
        """
        Like parse() but raises ParseError on failure instead of returning [].

        Useful in tests and contexts where silent failure is not acceptable.
        """
        result = self.parse(file_path)
        # parse() returns [] on error; re-parse to surface the exception.
        if not result:
            # Try once more without the exception guard so the error propagates.
            try:
                return self._parse_strict_impl(file_path)
            except Exception as exc:
                raise ParseError(f"Failed to parse {file_path}: {exc}") from exc
        return result

    def _parse_strict_impl(self, file_path: str) -> List[ResourceModel]:
        """
        Internal hook for parse_strict().  Subclasses may override to provide
        a raising variant; the default delegates to parse() (safe fallback).
        """
        return self.parse(file_path)
