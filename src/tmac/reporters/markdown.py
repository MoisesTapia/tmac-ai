from jinja2 import Environment, FileSystemLoader, select_autoescape
from pathlib import Path
from tmac.reporters.base import BaseReporter
from tmac.models.finding import ScanResult
from tmac.delta.models import DeltaScanResult

class MarkdownReporter(BaseReporter):
    """Generates a Markdown report intended for Pull Request comments."""

    def generate(self, result: ScanResult, diagram: str | None = None) -> str:
        templates_dir = Path(__file__).parent.parent / "templates"
        # autoescape prevents Markdown/HTML injection via resource names or
        # value_before/value_after fields (e.g. pipe chars breaking tables).
        env = Environment(
            loader=FileSystemLoader(templates_dir),
            autoescape=select_autoescape(["html", "htm", "j2"]),
        )

        # Values placed in `code spans` come from the scanned repository: a
        # backtick or newline would let them break out into free Markdown.
        env.filters["inline"] = lambda v: " ".join(str(v).replace("`", "\u02cb").split())

        if isinstance(result, DeltaScanResult):
            template = env.get_template("report_delta.md.j2")
        else:
            template = env.get_template("report.md.j2")

        return template.render(result=result, diagram=diagram)
