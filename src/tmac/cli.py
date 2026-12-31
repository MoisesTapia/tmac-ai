import logging
import os
import sys

import click

from tmac.errors import SecureCLI, handle_unexpected_error
from tmac.reporters.base import BaseReporter
from tmac.reporters.html import HTMLReporter
from tmac.reporters.json_report import JSONReporter
from tmac.reporters.markdown import MarkdownReporter
from tmac.reporters import get_reporter
from tmac.delta.scanner import DeltaScanError, DeltaScanner
from tmac.graph.service import DiagramError, DiagramService
from tmac.graph.diagrams import IMAGE_FORMATS, render_graph, render_image
from tmac.graph.grouping import group_by_name
from tmac.graph.metadata import render_metadata
from tmac.scanner import ScanError, Scanner
from tmac.parsers.cloudformation import CloudFormationParser
from tmac.parsers.kubernetes import KubernetesParser
from tmac.parsers.bicep import BicepParser
from tmac.parsers.compose import DockerComposeParser
from tmac.parsers.terraform import TerraformParser
from tmac.cfn_plan import CFNPlanError, CFNPlanScanner
from tmac.engine.severity import SEVERITY_LEVELS  # L-2 audit fix: single source of truth


class _SecureGroup(SecureCLI, click.Group):
    """Click Group subclass with ASVS V16.5.3 global catch-all error handler."""
    pass


from tmac import __version__ as _tmac_version

@click.group(cls=_SecureGroup)
@click.version_option(version=_tmac_version, prog_name="TMAC")
def cli() -> None:
    """TMAC (Threat Modeling as Code) - Static Analysis for IaC."""
    # Auto-check for updates in the background (fail-safe, cached 24h).
    # Skipped in CI/CD environments via TMAC_NO_UPDATE_CHECK=1.
    from tmac.updater import check_for_update, print_update_notice
    latest = check_for_update()
    if latest:
        print_update_notice(latest)


# ---------------------------------------------------------------------------
# Shared scan command implementation — eliminates ~200 lines of duplication
# and wires the --config flag to Scanner.run_scan() (P3 audit refactor).
# ---------------------------------------------------------------------------

def _run_scan_command(
    parser: "BaseParser",
    report_prefix: str,
    directory: str,
    report: str,
    output: str,
    rules_dir: str,
    config_path: str,
    fail_on: str,
    severity: str,
    quiet: bool,
    exclude: tuple,
    no_color: bool,
    with_diagram: bool,
    verbose: bool,
    remote_rules: bool = False,
    iac_format: str = "terraform",
) -> None:
    """Shared implementation for all IaC format scan commands (DRY / P3 refactor).

    Handles: logging setup, config loading (--config now WIRED), scanner execution,
    report generation, summary output, and exit code determination.

    Args:
        parser:        Parser instance for the target IaC format.
        report_prefix: Default output filename prefix (e.g. 'tmac-report').
        config_path:   Path to .tmac.yaml config file (from --config flag).
                       Previously this flag was silently ignored — now it is
                       loaded and passed to Scanner.run_scan() as a pre-loaded
                       config dict.
        remote_rules:  When True, fetch newer rules from GitHub Pages if available
                       and append them to the scan.
        (other args):  Direct pass-through from Click option values.
    """
    if verbose:
        logging.basicConfig(level=logging.DEBUG, force=True, format="%(levelname)s: %(message)s")
    if no_color:
        os.environ["NO_COLOR"] = "1"

    fmt = report or "html"
    out_file = output or f"{report_prefix}.{fmt}"

    # H-3 audit fix: reject relative --output paths that escape the working directory
    # (absolute paths are allowed for CI pipelines writing to /tmp/ etc.)
    from pathlib import Path as _PPath
    if output and not _PPath(output).is_absolute():
        _resolved = _PPath(output).resolve()
        _cwd = _PPath.cwd().resolve()
        if not str(_resolved).startswith(str(_cwd)):
            click.echo(
                f"Error: --output path '{output}' resolves outside the current directory. "
                "Use an absolute path or a path that stays within the working directory.",
                err=True,
            )
            sys.exit(3)
    # Previously this flag was declared but silently ignored (audit bug B1).
    from tmac.config import load_config, ConfigError
    from pathlib import Path as _Path
    # For non-default config paths that don't exist, skip the load entirely
    # (truly use defaults). Only warn if user explicitly specified a custom path.
    if config_path and config_path != ".tmac.yaml" and not _Path(config_path).exists():
        click.echo(
            f"Warning: config file not found: {config_path!r} — using defaults.",
            err=True,
        )
        cfg: dict = {}
    else:
        try:
            cfg = load_config(config_path) if config_path else {}
        except ConfigError as exc:
            click.echo(str(exc), err=True)
            sys.exit(3)

    # CFN-BUG-002 fix: use get_format_config() so format-specific config keys
    # (cfn.fail_on, k8s.severity, bicep.fail_on, etc.) in .tmac.yaml are
    # honoured.  Previously this was hardcoded to cfg.get("scan", {}) which
    # only worked for Terraform and silently ignored every other format's config.
    from tmac.config import get_format_config
    scan_cfg = get_format_config(cfg, iac_format)
    threshold = (fail_on or scan_cfg.get("fail_on") or "critical").lower()
    min_sev = severity or scan_cfg.get("severity") or "all"

    # Wire remote rules: if --remote-rules flag is set (or config enables it),
    # attempt to fetch a newer rules version from GitHub Pages. Use it as the
    # extra rules_dir when available (supplements / overrides built-in rules).
    # Note: if --rules-dir is ALSO specified, remote rules are skipped and a
    # warning is shown so the user knows --remote-rules had no effect.
    effective_rules_dir = rules_dir
    if remote_rules:
        if effective_rules_dir:
            if not quiet:
                click.echo(
                    "Warning: --remote-rules ignored because --rules-dir is set. "
                    "Remove --rules-dir to use remote rules.",
                    err=True,
                )
        else:
            from tmac.remote_rules import get_remote_rules_dir as _get_remote
            remote_dir = _get_remote()
            if remote_dir:
                effective_rules_dir = remote_dir
                if not quiet:
                    click.echo(f"Using remote rules from cache: {remote_dir}", err=True)

    # F-5 fix: run scan with min_severity="all" so ALL findings are returned.
    try:
        result = Scanner(parser=parser).run_scan(
            directory=directory,
            rules_dir=effective_rules_dir,
            exclude_patterns=list(exclude),
            min_severity="all",   # always fetch all findings; filter below for display
            verbose=verbose,
            config=cfg,  # ← config is now forwarded from --config flag
        )
    except ScanError as exc:
        click.echo(str(exc), err=True)
        sys.exit(3)

    # Compute exit code from ALL findings (before display filter) — F-5 fix.
    all_findings = result.findings

    # Apply --severity filter for display/report only.
    from tmac.engine.severity import filter_by_min_severity as _filter_sev
    display_findings = _filter_sev(all_findings, min_sev)
    # Rebuild statistics for the report using filtered findings only
    from tmac.models.finding import ScanStatistics as _SS
    result = result.model_copy(update={
        "findings": display_findings,
        "statistics": _SS.from_findings(display_findings, total_resources=result.statistics.total_resources),
    })

    iac_fmt = getattr(type(parser), "iac_format", "terraform")
    diagram_src = (
        _build_diagram(directory, parser, iac_fmt, list(exclude))
        if with_diagram and fmt in ("html", "md")
        else None
    )
    reporter: BaseReporter = get_reporter(fmt)
    try:
        with open(out_file, "w", encoding="utf-8") as fh:
            fh.write(reporter.generate(result, diagram=diagram_src))
    except OSError as exc:
        # L-6 audit fix: show a clear error when the output file can't be written
        # (directory doesn't exist, permission denied, filesystem full, etc.)
        click.echo(f"Error: cannot write report to '{out_file}': {exc}", err=True)
        sys.exit(3)

    if not quiet:
        suppressed_count = len(result.suppressed_findings)
        suppressed_note = f" ({suppressed_count} suppressed)" if suppressed_count else ""
        click.echo(
            f"Scan complete: {result.statistics.total_findings} findings{suppressed_note}. "
            f"Report saved to {out_file}"
        )

    # Exit code from ALL findings at or above --fail-on threshold (F-5 fix)
    _exit_with_code(all_findings, threshold)


@cli.command()
@click.option("--dir", "-d", "directory", default=".", type=click.Path(exists=True), help="Directory to scan.")
@click.option("--report", "-r", type=click.Choice(["html", "json", "md"]), help="Output format.")
@click.option("--output", "-o", type=click.Path(), help="Output file path.")
@click.option("--rules-dir", type=click.Path(exists=True), help="Additional rules directory.")
@click.option("--config", type=click.Path(), default=".tmac.yaml", help="Configuration file path.")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), help="Severity threshold for exit 1.")
@click.option("--severity", type=click.Choice(["all", "critical", "high", "medium", "low", "info"]), help="Minimum severity to show.")
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--exclude", "-e", "exclude", multiple=True, type=click.STRING, help="Glob patterns to exclude (repeatable).")
@click.option("--no-color", "no_color", is_flag=True, help="Disable ANSI color output.")
@click.option("--diagram", "with_diagram", is_flag=True, help="Embed an architecture diagram (Mermaid) in HTML/MD reports.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
@click.option("--remote-rules", "remote_rules", is_flag=True, help="Download latest rules from GitHub Pages when available.")
def scan(
    directory: str,
    report: str,
    output: str,
    rules_dir: str,
    config: str,
    fail_on: str,
    severity: str,
    quiet: bool,
    exclude: tuple,
    no_color: bool,
    with_diagram: bool,
    verbose: bool,
    remote_rules: bool,
) -> None:
    """Scan Terraform / OpenTofu infrastructure code for STRIDE security threats."""
    _run_scan_command(
        parser=TerraformParser(),  # direct instantiation — no need to create a full Scanner
        report_prefix="tmac-report",
        directory=directory, report=report, output=output,
        rules_dir=rules_dir, config_path=config, fail_on=fail_on,
        severity=severity, quiet=quiet, exclude=exclude,
        no_color=no_color, with_diagram=with_diagram, verbose=verbose,
        remote_rules=remote_rules,
        iac_format="terraform",
    )


@cli.command()
@click.option("--dir", "-d", "directory", default=".", type=click.Path(exists=True), help="Directory containing CloudFormation templates.")
@click.option("--report", "-r", type=click.Choice(["html", "json", "md"]), help="Output format.")
@click.option("--output", "-o", type=click.Path(), help="Output file path.")
@click.option("--rules-dir", type=click.Path(exists=True), help="Additional rules directory.")
@click.option("--config", type=click.Path(), default=".tmac.yaml", help="Configuration file path.")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), help="Severity threshold for exit 1.")
@click.option("--severity", type=click.Choice(["all", "critical", "high", "medium", "low", "info"]), help="Minimum severity to show.")
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--exclude", "-e", "exclude", multiple=True, type=click.STRING, help="Glob patterns to exclude (repeatable).")
@click.option("--no-color", "no_color", is_flag=True, help="Disable ANSI color output.")
@click.option("--diagram", "with_diagram", is_flag=True, help="Embed an architecture diagram (Mermaid) in HTML/MD reports.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
@click.option("--remote-rules", "remote_rules", is_flag=True, help="Download latest rules from GitHub Pages when available.")
def cfn(
    directory: str,
    report: str,
    output: str,
    rules_dir: str,
    config: str,
    fail_on: str,
    severity: str,
    quiet: bool,
    exclude: tuple,
    no_color: bool,
    with_diagram: bool,
    verbose: bool,
    remote_rules: bool,
) -> None:
    """Scan AWS CloudFormation templates (YAML/JSON) for security threats."""
    _run_scan_command(
        parser=CloudFormationParser(),
        report_prefix="tmac-cfn-report",
        directory=directory, report=report, output=output,
        rules_dir=rules_dir, config_path=config, fail_on=fail_on,
        severity=severity, quiet=quiet, exclude=exclude,
        no_color=no_color, with_diagram=with_diagram, verbose=verbose,
        remote_rules=remote_rules,
        iac_format="cfn",
    )


@cli.command()
@click.option("--dir", "-d", "directory", default=".", type=click.Path(exists=True), help="Directory containing Kubernetes YAML manifests.")
@click.option("--report", "-r", type=click.Choice(["html", "json", "md"]), help="Output format.")
@click.option("--output", "-o", type=click.Path(), help="Output file path.")
@click.option("--rules-dir", type=click.Path(exists=True), help="Additional rules directory.")
@click.option("--config", type=click.Path(), default=".tmac.yaml", help="Configuration file path.")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), help="Severity threshold for exit 1.")
@click.option("--severity", type=click.Choice(["all", "critical", "high", "medium", "low", "info"]), help="Minimum severity to show.")
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--exclude", "-e", "exclude", multiple=True, type=click.STRING, help="Glob patterns to exclude (repeatable).")
@click.option("--no-color", "no_color", is_flag=True, help="Disable ANSI color output.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
@click.option("--diagram", "with_diagram", is_flag=True, help="Embed an architecture diagram (Mermaid) in HTML/MD reports.")
@click.option("--remote-rules", "remote_rules", is_flag=True, help="Download latest rules from GitHub Pages when available.")
def k8s(
    directory: str,
    report: str,
    output: str,
    rules_dir: str,
    config: str,
    fail_on: str,
    severity: str,
    quiet: bool,
    exclude: tuple,
    no_color: bool,
    with_diagram: bool,
    verbose: bool,
    remote_rules: bool,
) -> None:
    """Scan Kubernetes YAML manifests for STRIDE security threats."""
    _run_scan_command(
        parser=KubernetesParser(),
        report_prefix="tmac-k8s-report",
        directory=directory, report=report, output=output,
        rules_dir=rules_dir, config_path=config, fail_on=fail_on,
        severity=severity, quiet=quiet, exclude=exclude,
        no_color=no_color, with_diagram=with_diagram, verbose=verbose,
        remote_rules=remote_rules,
        iac_format="k8s",
    )


@cli.command()
@click.option("--dir", "-d", "directory", default=".", type=click.Path(exists=True), help="Directory containing Bicep/ARM templates.")
@click.option("--report", "-r", type=click.Choice(["html", "json", "md"]), help="Output format.")
@click.option("--output", "-o", type=click.Path(), help="Output file path.")
@click.option("--rules-dir", type=click.Path(exists=True), help="Additional rules directory.")
@click.option("--config", type=click.Path(), default=".tmac.yaml", help="Configuration file path.")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), help="Severity threshold for exit 1.")
@click.option("--severity", type=click.Choice(["all", "critical", "high", "medium", "low", "info"]), help="Minimum severity to show.")
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--exclude", "-e", "exclude", multiple=True, type=click.STRING, help="Glob patterns to exclude (repeatable).")
@click.option("--no-color", "no_color", is_flag=True, help="Disable ANSI color output.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
@click.option("--diagram", "with_diagram", is_flag=True, help="Embed an architecture diagram (Mermaid) in HTML/MD reports.")
@click.option("--remote-rules", "remote_rules", is_flag=True, help="Download latest rules from GitHub Pages when available.")
def bicep(
    directory: str,
    report: str,
    output: str,
    rules_dir: str,
    config: str,
    fail_on: str,
    severity: str,
    quiet: bool,
    exclude: tuple,
    no_color: bool,
    with_diagram: bool,
    verbose: bool,
    remote_rules: bool,
) -> None:
    """Scan Azure Bicep (.bicep) and ARM templates (.json) for STRIDE security threats."""
    _run_scan_command(
        parser=BicepParser(),
        report_prefix="tmac-azure-report",
        directory=directory, report=report, output=output,
        rules_dir=rules_dir, config_path=config, fail_on=fail_on,
        severity=severity, quiet=quiet, exclude=exclude,
        no_color=no_color, with_diagram=with_diagram, verbose=verbose,
        remote_rules=remote_rules,
        iac_format="bicep",
    )


@cli.command()
@click.option("--dir", "-d", "directory", default=".", type=click.Path(exists=True), help="Directory containing Docker Compose files.")
@click.option("--report", "-r", type=click.Choice(["html", "json", "md"]), help="Output format.")
@click.option("--output", "-o", type=click.Path(), help="Output file path.")
@click.option("--rules-dir", type=click.Path(exists=True), help="Additional rules directory.")
@click.option("--config", type=click.Path(), default=".tmac.yaml", help="Configuration file path.")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), help="Severity threshold for exit 1.")
@click.option("--severity", type=click.Choice(["all", "critical", "high", "medium", "low", "info"]), help="Minimum severity to show.")
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--exclude", "-e", "exclude", multiple=True, type=click.STRING, help="Glob patterns to exclude (repeatable).")
@click.option("--no-color", "no_color", is_flag=True, help="Disable ANSI color output.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
@click.option("--diagram", "with_diagram", is_flag=True, help="Embed an architecture diagram (Mermaid) in HTML/MD reports.")
@click.option("--remote-rules", "remote_rules", is_flag=True, help="Download latest rules from GitHub Pages when available.")
def compose(
    directory: str,
    report: str,
    output: str,
    rules_dir: str,
    config: str,
    fail_on: str,
    severity: str,
    quiet: bool,
    exclude: tuple,
    no_color: bool,
    with_diagram: bool,
    verbose: bool,
    remote_rules: bool,
) -> None:
    """Scan Docker Compose files for STRIDE security threats."""
    _run_scan_command(
        parser=DockerComposeParser(),
        report_prefix="tmac-compose-report",
        directory=directory, report=report, output=output,
        rules_dir=rules_dir, config_path=config, fail_on=fail_on,
        severity=severity, quiet=quiet, exclude=exclude,
        no_color=no_color, with_diagram=with_diagram, verbose=verbose,
        remote_rules=remote_rules,
        iac_format="compose",
    )


@cli.command()
@click.option("--plan-file", "-p", required=True, type=click.Path(exists=True), help="Path to the tfplan.json or tofu show -json output.")
@click.option("--report", "-r", type=click.Choice(["html", "json", "md"]), help="Output format.")
@click.option("--output", "-o", type=click.Path(), help="Output file path.")
@click.option("--rules-dir", type=click.Path(exists=True), help="Additional rules directory.")
@click.option("--config", type=click.Path(), default=".tmac.yaml", help="Configuration file path (for extra rules_dir).")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), default="critical", show_default=True, help="Severity threshold for exit 1 (evaluated on introduced findings).")
@click.option("--severity", type=click.Choice(["all", "critical", "high", "medium", "low", "info"]), default="all", show_default=True, help="Minimum severity to show in the report (does not affect exit code).")
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--no-color", "no_color", is_flag=True, help="Disable ANSI color output.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
def plan(
    plan_file: str,
    report: str,
    output: str,
    rules_dir: str,
    config: str,
    fail_on: str,
    severity: str,
    quiet: bool,
    no_color: bool,
    verbose: bool,
) -> None:
    """Analyze a tfplan.json to detect the STRIDE risk delta.

    Answers: 'what new threats does this Terraform plan introduce?'

    \b
    Generate the plan file:
        terraform plan -out=plan.bin
        terraform show -json plan.bin > tfplan.json
        # or for OpenTofu:
        tofu show -json plan.bin > tfplan.json

    Then analyze:
        tmac plan --plan-file tfplan.json
    """
    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")
    if no_color:
        os.environ["NO_COLOR"] = "1"

    fmt = report or "html"
    out_file = output or f"tmac-delta-report.{fmt}"
    threshold = (fail_on or "critical").lower()
    min_sev = severity or "all"

    # Resolve rules_dir from --config if not explicitly set
    from tmac.config import load_config, ConfigError
    from pathlib import Path as _Path
    effective_rules_dir = rules_dir
    if not effective_rules_dir and config:
        try:
            cfg = load_config(config) if config and _Path(config).exists() else {}
            effective_rules_dir = cfg.get("scan", {}).get("rules_dir") or effective_rules_dir
        except ConfigError:
            pass

    try:
        result = DeltaScanner().run(
            plan_file=plan_file,
            rules_dir=effective_rules_dir,
            verbose=verbose,
            min_severity="all",   # always fetch all; filter below for display (F-5 fix)
        )
    except DeltaScanError as exc:
        click.echo(str(exc), err=True)
        sys.exit(3)

    # Exit code from ALL introduced findings (before display filter)
    all_introduced = result.findings

    # Apply --severity filter for display/report only
    from tmac.engine.severity import filter_by_min_severity as _filter_sev
    display_findings = _filter_sev(all_introduced, min_sev)
    from tmac.models.finding import ScanStatistics as _SS
    result = result.model_copy(update={
        "findings": display_findings,
        "statistics": _SS.from_findings(display_findings, total_resources=result.statistics.total_resources),
        "findings_introduced": len(display_findings),
    })

    reporter: BaseReporter = get_reporter(fmt)
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(reporter.generate(result))

    if not quiet:
        net = len(all_introduced) - result.findings_resolved
        sign = "+" if net >= 0 else ""
        click.echo(
            f"Delta scan: {len(all_introduced)} introduced, "
            f"{result.findings_resolved} resolved (net: {sign}{net}). "
            f"Report saved to {out_file}"
        )

    _exit_with_code(all_introduced, threshold)


@cli.command(name="helm")
@click.option("--dir", "-d", "directory", default=".", type=click.Path(exists=True), help="Directory containing one or more Helm charts (detected by Chart.yaml).")
@click.option("--values", "-f", "values_files", multiple=True, type=click.Path(exists=True), help="Additional values file (repeatable, like helm -f). Later files override earlier ones.")
@click.option("--report", "-r", type=click.Choice(["html", "json", "md"]), default="html", show_default=True)
@click.option("--output", "-o", type=click.Path(), default=None)
@click.option("--rules-dir", type=click.Path(exists=True))
@click.option("--config", type=click.Path(), default=".tmac.yaml")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), default="high", show_default=True)
@click.option("--severity", type=click.Choice(["all", "critical", "high", "medium", "low", "info"]), default="all", show_default=True)
@click.option("--quiet", "-q", is_flag=True)
@click.option("--exclude", "-e", "exclude", multiple=True, type=click.STRING)
@click.option("--no-color", "no_color", is_flag=True)
@click.option("--verbose", "-v", is_flag=True)
def helm_scan(
    directory: str,
    values_files: tuple,
    report: str,
    output: str,
    rules_dir: str,
    config: str,
    fail_on: str,
    severity: str,
    quiet: bool,
    exclude: tuple,
    no_color: bool,
    verbose: bool,
) -> None:
    """Scan Helm chart templates for STRIDE security threats.

    Detects Helm charts by the presence of Chart.yaml in the directory tree.
    Renders templates using the helm CLI (if available) or the built-in
    Go template renderer, then applies all Kubernetes STRIDE rules.

    \b
    Examples:
        tmac helm --dir ./charts/my-app
        tmac helm --dir ./charts --values prod-values.yaml --fail-on critical
        tmac helm --dir . --report html --output helm-report.html
    """
    from pathlib import Path as _Path
    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")
    if no_color:
        os.environ["NO_COLOR"] = "1"

    from tmac.parsers.helm import HelmParser
    from tmac.scanner import Scanner, ScanError

    parser = HelmParser()
    _extra_values = list(values_files)

    if _extra_values:
        def _parse_with_values(fp):
            chart_dir = str(_Path(fp).parent)
            return parser._parse_chart(chart_dir, fp, extra_values=_extra_values)

        parser.parse = _parse_with_values
        parser.parse_strict = _parse_with_values

    fmt = report or "html"
    out_file = output or f"tmac-helm-report.{fmt}"
    threshold = (fail_on or "high").lower()
    min_sev = severity or "all"

    # F-5 fix: run with min_severity="all" so ALL findings are returned.
    # Exit code is computed from unfiltered findings. --severity filter applies to display only.
    try:
        result = Scanner(parser=parser).run_scan(
            directory=directory,
            rules_dir=rules_dir,
            exclude_patterns=list(exclude),
            min_severity="all",   # always fetch all; filter below for display
            verbose=verbose,
        )
    except ScanError as exc:
        click.echo(str(exc), err=True)
        sys.exit(3)

    # Compute exit code from ALL findings (before display filter) — F-5 fix.
    all_findings = result.findings

    # Apply --severity filter for display/report only.
    from tmac.engine.severity import filter_by_min_severity as _filter_sev
    display_findings = _filter_sev(all_findings, min_sev)
    from tmac.models.finding import ScanStatistics as _SS
    result = result.model_copy(update={
        "findings": display_findings,
        "statistics": _SS.from_findings(display_findings, total_resources=result.statistics.total_resources),
    })

    reporter: BaseReporter = get_reporter(fmt)
    with open(out_file, "w", encoding="utf-8") as fh:
        fh.write(reporter.generate(result))

    if not quiet:
        click.echo(
            f"Helm scan complete: {result.statistics.total_findings} findings "
            f"across {result.files_scanned} chart(s). Report saved to {out_file}"
        )

    _exit_with_code(all_findings, threshold)


@cli.command(name="cfn-plan")
@click.option("--template", "-t", required=True, type=click.Path(exists=True), help="Path to the CloudFormation template file (YAML or JSON).")
@click.option("--change-set", "-c", "change_set_file", required=True, type=click.Path(exists=True), help="Path to the change set JSON (from: aws cloudformation describe-change-set --output json > file.json).")
@click.option("--report", "-r", type=click.Choice(["html", "json", "md"]), default="md", help="Output format.")
@click.option("--output", "-o", type=click.Path(), help="Output file path.")
@click.option("--rules-dir", type=click.Path(exists=True), help="Additional CFN rules directory.")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), default="high", help="Severity threshold for non-zero exit.")
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--no-color", "no_color", is_flag=True, help="Disable ANSI color output.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
def cfn_plan(
    template: str,
    change_set_file: str,
    report: str,
    output: str,
    rules_dir: str,
    fail_on: str,
    quiet: bool,
    no_color: bool,
    verbose: bool,
) -> None:
    """Analyze a CloudFormation change set for STRIDE risk delta.

    Scans only the resources being Added or Modified, answering:
    'what new threat does this stack update introduce?'

    Generate the change set:

    \b
        aws cloudformation create-change-set --stack-name S --change-set-name R \\
            --template-body file://template.yaml
        aws cloudformation describe-change-set \\
            --stack-name S --change-set-name R > change-set.json

    Then analyze:

    \b
        tmac cfn-plan --template template.yaml --change-set change-set.json
    """
    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")
    if no_color:
        os.environ["NO_COLOR"] = "1"

    fmt = report or "md"
    out_file = output or f"tmac-cfn-delta.{fmt}"
    threshold = fail_on.lower()

    try:
        result = CFNPlanScanner(rules_dir=rules_dir).run(
            change_set_file=change_set_file,
            template_file=template,
            verbose=verbose,
        )
    except CFNPlanError as exc:
        click.echo(str(exc), err=True)
        sys.exit(3)

    from tmac.models.finding import ScanResult, ScanStatistics
    scan_result = ScanResult(
        metadata=result.metadata,
        statistics=ScanStatistics.from_findings(result.findings, total_resources=result.changes_analyzed),
        findings=result.findings,
        files_scanned=1,  # 1 template file was scanned (not the number of changes)
        rules_loaded=result.rules_loaded,
        issues=result.issues,
    )

    reporter: BaseReporter = get_reporter(fmt)
    report_content = reporter.generate(scan_result)
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(report_content)

    if not quiet:
        net = result.findings_introduced - result.findings_resolved
        sign = "+" if net >= 0 else ""
        click.echo(
            f"CFN plan: {result.findings_introduced} threats introduced, "
            f"{result.findings_resolved} resolved (net: {sign}{net}). "
            f"Report saved to {out_file}"
        )

    _exit_with_code(result.findings, threshold)


# ===========================================================================
# `tmac import` — Command group for importing external threat model outputs
#   tmac import pytm         → OWASP pytm reports
#   tmac import threat-dragon → (future) OWASP Threat Dragon JSON
# ===========================================================================

@cli.group(name="import", invoke_without_command=True)
@click.pass_context
def import_group(ctx: click.Context) -> None:
    """Import threat model outputs from other tools into TMAC.

    \b
    Supported sources:
      tmac import pytm --file output.json   OWASP pytm (--json / threats db / Markdown)
    """
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


def _run_import_pytm(
    pytm_file: str,
    report: str,
    output: str | None,
    fail_on: str,
    severity: str,
    quiet: bool,
    no_color: bool,
    verbose: bool,
) -> None:
    """Shared implementation for `tmac import pytm`."""
    import os
    if verbose:
        logging.basicConfig(level=logging.DEBUG, force=True, format="%(levelname)s: %(message)s")
    if no_color:
        os.environ["NO_COLOR"] = "1"

    from tmac.pytm_importer import parse_pytm_file
    from tmac.models.finding import Finding, ScanResult, ScanStatistics, ScanMetadata
    from tmac.reporters import get_reporter
    from tmac.engine.severity import filter_by_min_severity as _filter_sev
    from pathlib import Path as _PPath

    parse_result = parse_pytm_file(pytm_file)
    if not parse_result.ok:
        click.echo(f"Error: {parse_result.error}", err=True)
        sys.exit(3)

    findings: list[Finding] = []
    for pf in parse_result.findings:
        try:
            findings.append(Finding(
                rule_id=pf.rule_id,
                rule_name=pf.rule_name,
                severity=pf.severity,
                stride=pf.stride,
                resource_type=pf.resource_type,
                resource_name=pf.resource_name,
                file_path=pf.file_path,
                line_number=pf.line_number,
                matched_attribute=pf.matched_attribute,
                description=pf.description,
                mitigation=pf.mitigation,
                references=pf.references,
                tags=pf.tags,
            ))
        except Exception as exc:  # noqa: BLE001
            logger.warning("Could not convert pytm finding %s: %s", pf.rule_id, exc)

    threshold = (fail_on or "high").lower()
    min_sev = severity or "all"
    all_findings = findings
    display_findings = _filter_sev(all_findings, min_sev)

    stats = ScanStatistics.from_findings(display_findings, total_resources=len(display_findings))
    metadata = ScanMetadata(scanned_directory=str(_PPath(pytm_file).parent))
    scan_result = ScanResult(
        findings=display_findings, statistics=stats, metadata=metadata,
        suppressed_findings=[], issues=[],
    )

    fmt = report or "html"
    out_file = output or f"pytm-report.{fmt}"
    reporter = get_reporter(fmt)
    try:
        with open(out_file, "w", encoding="utf-8") as fh:
            fh.write(reporter.generate(scan_result))
    except OSError as exc:
        click.echo(f"Error: cannot write report to '{out_file}': {exc}", err=True)
        sys.exit(3)

    if not quiet:
        fmt_label = {
            "json_output": "pytm --json output",
            "threats_db": "pytm threats database",
            "markdown": "pytm Markdown report",
        }.get(parse_result.source_format, "pytm file")
        click.echo(
            f"pytm import: {len(display_findings)} finding(s) from {fmt_label}. "
            f"Report saved to {out_file}"
        )

    _exit_with_code(all_findings, threshold)


@import_group.command(name="pytm")
@click.option("--file", "-f", "pytm_file", required=True, type=click.Path(exists=True),
              help="pytm output file (.json from --json flag, threats DB, or Markdown report).")
@click.option("--report", "-r", type=click.Choice(["html", "json", "md"]), default="html",
              show_default=True, help="Output report format.")
@click.option("--output", "-o", type=click.Path(), default=None,
              help="Output file path (default: pytm-report.<format>).")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]),
              default="high", show_default=True, help="Severity threshold for exit code 1.")
@click.option("--severity", type=click.Choice(["all", "critical", "high", "medium", "low", "info"]),
              default="all", show_default=True, help="Minimum severity to include in report.")
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--no-color", "no_color", is_flag=True, help="Disable ANSI color output.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
def import_pytm(
    pytm_file: str, report: str, output: str | None,
    fail_on: str, severity: str, quiet: bool, no_color: bool, verbose: bool,
) -> None:
    """Import an OWASP pytm threat model output into TMAC.

    Supported pytm output formats:

    \b
      Format A — pytm --json output.json  (JSON object with findings array)
      Format B — pytm threats database    (JSON array of threat rules)
      Format C — pytm Markdown report     (generated with --report template.md)

    \b
    Workflow:
      ./tm.py --json pytm-output.json
      tmac import pytm --file pytm-output.json --report html

    Exit codes: 0 = clean  |  1 = findings above threshold  |  3 = error
    """
    _run_import_pytm(pytm_file, report, output, fail_on, severity, quiet, no_color, verbose)


# Keep the old `import-pytm` name as a hidden alias for backward compatibility
@cli.command(name="import-pytm", hidden=True)
@click.option("--file", "-f", "pytm_file", required=True, type=click.Path(exists=True))
@click.option("--report", "-r", type=click.Choice(["html", "json", "md"]), default="html")
@click.option("--output", "-o", type=click.Path(), default=None)
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), default="high")
@click.option("--severity", type=click.Choice(["all", "critical", "high", "medium", "low", "info"]), default="all")
@click.option("--quiet", "-q", is_flag=True)
@click.option("--no-color", "no_color", is_flag=True)
@click.option("--verbose", "-v", is_flag=True)
def import_pytm_compat(pytm_file, report, output, fail_on, severity, quiet, no_color, verbose):
    """Alias for 'tmac import pytm' (deprecated — use the new form)."""
    click.echo("Note: 'tmac import-pytm' is deprecated. Use 'tmac import pytm'.", err=True)
    _run_import_pytm(pytm_file, report, output, fail_on, severity, quiet, no_color, verbose)


# ===========================================================================
# `tmac export` — Command group for exporting TMAC data to other formats
#   tmac export pytm         → OWASP pytm Python script
#   tmac export threat-dragon → (future) OWASP Threat Dragon JSON
# ===========================================================================

@cli.group(name="export", invoke_without_command=True)
@click.pass_context
def export_group(ctx: click.Context) -> None:
    """Export TMAC threat models to other tool formats.

    \b
    Supported targets:
      tmac export pytm --dir ./infra   Generate runnable pytm Python script
    """
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@export_group.command(name="pytm")
@click.option("--dir", "-d", "directory", default=".", type=click.Path(exists=True),
              help="IaC directory to scan.")
@click.option("--iac-format", "iac_format",
              type=click.Choice(["terraform", "cfn", "k8s", "bicep", "compose"]),
              default="terraform", show_default=True, help="IaC format.")
@click.option("--output", "-o", type=click.Path(), default=None,
              help="Output Python file (default: tm_<format>.py).")
@click.option("--model-name", default=None,
              help="Name for the pytm TM() object (default: derived from directory).")
@click.option("--exclude", "-e", "exclude", multiple=True, type=click.STRING,
              help="Glob patterns to exclude (repeatable).")
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
def export_pytm(
    directory: str,
    iac_format: str,
    output: str | None,
    model_name: str | None,
    exclude: tuple,
    quiet: bool,
    verbose: bool,
) -> None:
    """Export an IaC directory as a runnable OWASP pytm Python script.

    Scans the IaC directory, maps each resource to a pytm element (Server,
    Datastore, Lambda, LLM, Actor, Boundary), and generates Python code
    that can be run directly with pytm to produce DFDs, sequence diagrams,
    and threat reports.

    \b
    Workflow:
      tmac export pytm --dir ./infra --iac-format terraform -o tm_infra.py
      python tm_infra.py --json pytm-output.json
      tmac import pytm --file pytm-output.json --report html

    The generated script has placeholders you can refine (data flows,
    classifications, control attributes) before running pytm.
    """
    if verbose:
        logging.basicConfig(level=logging.DEBUG, force=True, format="%(levelname)s: %(message)s")

    import os
    from pathlib import Path as _PPath

    # --- Parse IaC files ---
    from tmac.parsers.terraform import TerraformParser
    from tmac.parsers.cloudformation import CloudFormationParser
    from tmac.parsers.kubernetes import KubernetesParser
    from tmac.parsers.bicep import BicepParser
    from tmac.parsers.compose import DockerComposeParser
    from tmac.scanner import discover_files
    from tmac.pytm_exporter import export_to_pytm

    _parser_map = {
        "terraform": TerraformParser(),
        "cfn": CloudFormationParser(),
        "k8s": KubernetesParser(),
        "bicep": BicepParser(),
        "compose": DockerComposeParser(),
    }
    parser = _parser_map[iac_format]

    scan_path = _PPath(directory).resolve()
    files = discover_files(scan_path, parser, list(exclude), None)

    all_resources = []
    for f in files:
        try:
            all_resources.extend(parser.parse_strict(str(f)))
        except Exception:  # noqa: BLE001
            pass

    if not all_resources:
        click.echo(
            f"No {iac_format} resources found in {directory}. "
            "Check --dir and --iac-format.",
            err=True,
        )
        sys.exit(3)

    # --- Build graph edges for data flows ---
    graph_edges: list[tuple[str, str, str]] = []
    try:
        from tmac.graph.service import DiagramService
        svc = DiagramService(parser=parser, iac_format=iac_format)
        graph = svc.build_graph(directory, exclude_patterns=list(exclude))
        # graph.edges is List[GraphEdge] with .source, .target, .attribute
        for edge in graph.edges:
            graph_edges.append((edge.source, edge.target, edge.attribute))
    except Exception as exc:  # noqa: BLE001
        logging.getLogger(__name__).debug("Could not build graph for data flows: %s", exc)

    # --- Generate pytm code ---
    name = model_name or f"TMAC {iac_format.upper()} — {_PPath(directory).name}"
    desc = (
        f"Threat model generated by 'tmac export pytm' from {iac_format} IaC "
        f"in {directory}. Edit data flows and element properties before running pytm."
    )

    result = export_to_pytm(
        resources=all_resources,
        graph_edges=graph_edges,
        model_name=name,
        model_description=desc,
        iac_format=iac_format,
    )

    if not result.ok:
        click.echo(f"Error: {result.error}", err=True)
        sys.exit(3)

    # --- Write output ---
    out_file = output or f"tm_{iac_format}.py"
    try:
        with open(out_file, "w", encoding="utf-8") as fh:
            fh.write(result.code)
        os.chmod(out_file, 0o755)  # make executable
    except OSError as exc:
        click.echo(f"Error: cannot write to '{out_file}': {exc}", err=True)
        sys.exit(3)

    if not quiet:
        click.echo(
            f"pytm export: {result.resource_count} elements, "
            f"{result.boundary_count} boundaries, {result.flow_count} data flows. "
            f"Script saved to {out_file}"
        )
        click.echo(
            f"Next steps:\n"
            f"  python {out_file} --json pytm-output.json\n"
            f"  tmac import pytm --file pytm-output.json --report html"
        )


@cli.command()
@click.option("--dir", "-d", "directory", default=".", type=click.Path(exists=True), help="IaC directory to analyze.")
@click.option("--iac-format", "iac_format", type=click.Choice(["terraform", "cfn", "k8s", "bicep", "compose"]), default="terraform", help="IaC format to diagram (default: terraform).")
@click.option("--format", "-f", "diagram_format", type=click.Choice(["mermaid", "dot", "drawio", "png", "svg", "pdf"]), default="mermaid", help="Diagram output format.")
@click.option("--output", "-o", type=click.Path(), help="Output file path.")
@click.option("--metadata", "metadata_flag", is_flag=True, help="Also generate a document with the configuration of each resource.")
@click.option("--metadata-format", type=click.Choice(["md", "json"]), default="md", help="Metadata document format.")
@click.option("--simplify", "-s", is_flag=True, help="Hide plumbing resources (IAM, permissions, policies) for a more readable diagram.")
@click.option("--group", "-g", "group_flag", is_flag=True, help="Group resources by microservice (subgraphs).")
@click.option("--exclude-type", "exclude_types", multiple=True, type=click.STRING, help="Resource type to hide from the diagram (repeatable).")
@click.option("--exclude", "-e", "exclude", multiple=True, type=click.STRING, help="Glob patterns to exclude (repeatable).")
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
def diagram(
    directory: str,
    iac_format: str,
    diagram_format: str,
    output: str,
    metadata_flag: bool,
    metadata_format: str,
    simplify: bool,
    group_flag: bool,
    exclude_types: tuple,
    exclude: tuple,
    quiet: bool,
    verbose: bool,
) -> None:
    """Generate an architecture diagram from the IaC dependency graph.

    Supports Terraform (default), CloudFormation, Kubernetes, Azure Bicep,
    and Docker Compose. Use --iac-format to select the format.
    """
    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")

    ext = {"mermaid": "mmd", "dot": "dot", "drawio": "drawio", "png": "png", "svg": "svg", "pdf": "pdf"}[diagram_format]
    out_file = output or f"tmac-diagram.{ext}"
    exclude_patterns = list(exclude)

    # S3 audit fix: validate output path to prevent path traversal via relative ../..
    # sequences. We allow absolute paths (CI pipelines often write to /tmp/) but
    # reject relative paths that escape the current directory.
    from pathlib import Path as _PPath
    if not _PPath(out_file).is_absolute():
        _resolved_out = _PPath(out_file).resolve()
        _safe_root = _PPath.cwd().resolve()
        if not str(_resolved_out).startswith(str(_safe_root)):
            click.echo(
                f"Error: --output path '{out_file}' resolves outside the current directory. "
                "Use an absolute path or a relative path that stays within the working directory.",
                err=True,
            )
            sys.exit(3)

    # Build the right parser for the requested format
    from tmac.parsers.terraform import TerraformParser as _TFP
    if iac_format == "cfn":
        from tmac.parsers.cloudformation import CloudFormationParser
        parser_instance = CloudFormationParser()
    elif iac_format == "k8s":
        from tmac.parsers.kubernetes import KubernetesParser
        parser_instance = KubernetesParser()
    elif iac_format == "bicep":
        from tmac.parsers.bicep import BicepParser
        parser_instance = BicepParser()
    elif iac_format == "compose":
        from tmac.parsers.compose import DockerComposeParser
        parser_instance = DockerComposeParser()
    else:
        parser_instance = _TFP()

    service = DiagramService(parser=parser_instance, iac_format=iac_format)

    try:
        graph = service.build_graph(
            directory,
            exclude_patterns=exclude_patterns,
            simplify=simplify,
            exclude_types=list(exclude_types),
        )
        groups = group_by_name(graph) if group_flag else None
        if diagram_format in IMAGE_FORMATS:
            render_image(graph, out_file, diagram_format, groups)
        else:
            content = render_graph(graph, diagram_format, groups)
            with open(out_file, "w", encoding="utf-8") as f:
                f.write(content)
    except DiagramError as exc:
        click.echo(str(exc), err=True)
        sys.exit(3)
    except RuntimeError as exc:
        click.echo(str(exc), err=True)
        sys.exit(3)

    if not quiet:
        click.echo(
            f"Diagram generated: {len(graph.nodes)} resources, {len(graph.edges)} connections. "
            f"Saved to {out_file}"
        )

    if metadata_flag:
        try:
            metadata = service.extract_metadata(directory, exclude_patterns=exclude_patterns)
        except DiagramError as exc:
            click.echo(str(exc), err=True)
            sys.exit(3)
        meta_ext = "json" if metadata_format == "json" else "md"
        meta_file = f"tmac-metadata.{meta_ext}"
        with open(meta_file, "w", encoding="utf-8") as f:
            f.write(render_metadata(metadata, metadata_format))
        if not quiet:
            click.echo(f"Metadata for {len(metadata)} resources saved to {meta_file}")


@cli.command()
@click.option("--dir", "-d", "directory", default=".", type=click.Path(exists=True), help="Directory to scan.")
@click.option("--plan-file", "-p", type=click.Path(), default=None, help="Path to tfplan.json or tofu show -json output (Terraform only).")
@click.option("--base-ref", default=None, help="Base git ref for delta comparison.")
@click.option("--head-ref", default=None, help="Head git ref for delta comparison.")
@click.option("--delta-only/--no-delta-only", default=True, help="Restrict scan to changed IaC files (default: on).")
@click.option("--comment/--no-comment", default=True, help="Publish a PR/MR comment (default: on).")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), default="high", help="Severity threshold for non-zero exit.")
@click.option("--report", "-r", type=click.Choice(["html", "json", "md"]), default="md", help="Report format.")
@click.option("--output", "-o", type=click.Path(), default=None, help="Output file path for the report.")
@click.option("--platform", type=click.Choice(["github", "gitlab"]), default=None, help="CI platform (auto-detected when not provided).")
@click.option("--format", "iac_format", type=click.Choice(["terraform", "cfn", "k8s", "bicep", "compose", "all"]), default="terraform", help="IaC format to scan. Use 'all' to scan every format in the diff.")
@click.option("--suggest-fixes", "suggest_fixes", is_flag=True, default=False, help="Use AI to propose inline fix suggestions in the PR comment (v1.9.0). Requires remediation.provider config or env vars.")
@click.option("--exclude", "-e", multiple=True, help="Glob patterns to exclude (repeatable).")
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--no-color", "no_color", is_flag=True, help="Disable ANSI color output.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
def ci(
    directory: str,
    plan_file: str,
    base_ref: str,
    head_ref: str,
    delta_only: bool,
    comment: bool,
    fail_on: str,
    report: str,
    output: str,
    platform: str,
    iac_format: str,
    suggest_fixes: bool,
    exclude: tuple,
    quiet: bool,
    no_color: bool,
    verbose: bool,
) -> None:
    """Run a CI-native delta scan, write the report, and publish a PR/MR comment.

    Supports all IaC formats: terraform (default), cfn, k8s, bicep, compose, all.
    Use --format all to scan every changed IaC file regardless of type.
    """
    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")
    if no_color:
        os.environ["NO_COLOR"] = "1"

    # Validate refs when delta_only is active and no plan_file supplied
    if delta_only and not plan_file and iac_format != "all":
        if base_ref is None:
            click.echo("Error: --base-ref is required for delta-only mode", err=True)
            sys.exit(3)
        if head_ref is None:
            click.echo("Error: --head-ref is required for delta-only mode", err=True)
            sys.exit(3)

    from tmac.ci.runner import CIRunner, ci_context_from_env

    ctx = ci_context_from_env(
        platform=platform,
        base_ref=base_ref,
        head_ref=head_ref,
    )

    runner = CIRunner()
    exit_code = runner.run(
        directory=directory,
        plan_file=plan_file,
        fail_on=fail_on,
        report_fmt=report,
        output=output,
        delta_only=delta_only,
        comment=comment,
        exclude=list(exclude),
        ctx=ctx,
        iac_format=iac_format,
        suggest_fixes=suggest_fixes,
    )
    sys.exit(exit_code)


def _build_diagram(directory: str, parser, iac_format: str, exclude_patterns: list) -> "str | None":
    """Build a Mermaid diagram for embedding in HTML/MD reports.

    Returns the Mermaid source string, or None if generation fails.
    """
    try:
        graph = DiagramService(parser=parser, iac_format=iac_format).build_graph(
            directory, exclude_patterns=exclude_patterns, simplify=True
        )
        if not graph.nodes:
            return None
        return render_graph(graph, "mermaid")
    except DiagramError as exc:
        click.echo(f"Warning: could not generate diagram: {exc}", err=True)
        return None


def _exit_with_code(findings: list, threshold: str) -> None:
    """Determine and apply exit code based on findings and threshold.

    Exit codes:
      0 = no findings at or above threshold
      1 = findings at or above threshold
      3 = execution error (set directly at call sites)
    """
    threshold_val = SEVERITY_LEVELS.get(threshold, SEVERITY_LEVELS["critical"])
    max_sev = max((SEVERITY_LEVELS.get(f.severity.lower(), -1) for f in findings), default=-1)

    if max_sev < threshold_val:
        sys.exit(0)
    # Any finding at or above threshold → exit 1
    sys.exit(1)


if __name__ == "__main__":
    cli()


# ─────────────────────────────────────────────────────────────────────────────
# AWS Runtime Scan commands (v2.3.0)
# ─────────────────────────────────────────────────────────────────────────────

import re as _re
_IAM_ARN_RE = _re.compile(r'^arn:aws(?:-[a-z]+)?:iam::\d{12}:role/[\w+=,.@/-]{1,64}$')
_AWS_REGION_RE = _re.compile(r'^[a-z]{2}-[a-z]+-\d$')

def _validate_aws_inputs(role_arn: str | None, region: str, svc_list: list) -> None:
    """Validate AWS-specific CLI inputs before making any API calls.

    S2/S3/S4 audit fix: validate role ARN format, region format, and service list
    to prevent log injection, confusing errors, and unnecessary API calls.
    """
    from tmac.runtime.fetcher import AVAILABLE_SERVICES
    if role_arn and not _IAM_ARN_RE.match(role_arn):
        raise click.BadParameter(
            f"Invalid IAM role ARN format: '{role_arn}'. "
            "Expected: arn:aws:iam::123456789012:role/RoleName",
            param_hint="--role-arn",
        )
    if not _AWS_REGION_RE.match(region):
        raise click.BadParameter(
            f"Invalid AWS region: '{region}'. Expected format: us-east-1",
            param_hint="--region",
        )
    unknown = [s for s in svc_list if s not in AVAILABLE_SERVICES]
    if unknown:
        raise click.BadParameter(
            f"Unknown services: {', '.join(unknown)}. "
            f"Available: {', '.join(AVAILABLE_SERVICES)}",
            param_hint="--services",
        )

@cli.command(name="aws-scan")
@click.option("--profile", "-p", default=None, help="AWS profile name (~/.aws/credentials).")
@click.option("--region", "-r", default="us-east-1", show_default=True, help="AWS region to scan.")
@click.option("--role-arn", default=None, help="IAM role ARN to assume (cross-account).")
@click.option("--external-id", default=None, help="External ID for role assumption.")
@click.option(
    "--services", "-s", default=",".join(["ec2", "s3", "rds", "iam", "lambda", "kms", "cloudtrail"]),
    show_default=True,
    help="Comma-separated list of AWS services to scan.",
)
@click.option("--report", type=click.Choice(["html", "json", "md"]), default="html", show_default=True, help="Output format.")
@click.option("--output", "-o", type=click.Path(), default=None, help="Output file path.")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), default="high", show_default=True)
@click.option("--severity", type=click.Choice(["all", "critical", "high", "medium", "low", "info"]), default="all", show_default=True)
@click.option("--quiet", "-q", is_flag=True, help="Suppress stdout output.")
@click.option("--verbose", "-v", is_flag=True, help="Enable debug logging.")
def aws_scan(
    profile: str,
    region: str,
    role_arn: str,
    external_id: str,
    services: str,
    report: str,
    output: str,
    fail_on: str,
    severity: str,
    quiet: bool,
    verbose: bool,
) -> None:
    """Scan live AWS infrastructure for STRIDE threats (requires boto3).

    Connects to AWS via boto3 and applies the same 1,435+ STRIDE rules used
    for Terraform/CloudFormation scanning against your real infrastructure.

    \b
    Examples:
        tmac aws-scan --profile prod --region us-east-1
        tmac aws-scan --profile dev --services ec2,rds --fail-on critical
        tmac aws-scan --role-arn arn:aws:iam::123:role/TmacScanner
    """
    import logging, time
    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")

    try:
        from tmac.runtime.fetcher import RuntimeFetcher
    except ImportError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(3)

    svc_list = [s.strip() for s in services.split(",") if s.strip()]
    _validate_aws_inputs(role_arn, region, svc_list)
    fetcher = RuntimeFetcher(
        profile=profile,
        region=region,
        role_arn=role_arn,
        external_id=external_id,
        services=svc_list,
    )

    if not quiet:
        click.echo(f"🔍 Scanning AWS account (region: {region}, services: {', '.join(svc_list)})...")

    start = time.time()
    try:
        all_resources = fetcher.fetch()
    except Exception as e:
        click.echo(f"Error fetching AWS resources: {e}", err=True)
        sys.exit(3)

    # Run the standard scan pipeline on the fetched resources
    from tmac.engine.matcher import Matcher, build_edge_index
    from tmac.engine.rule_loader import RuleLoader
    from tmac.engine.severity import filter_by_min_severity
    from tmac.graph.builder import GraphBuilder, _extractor_for_format
    from tmac.models.finding import ScanMetadata, ScanStatistics

    rules = RuleLoader().load_rules()
    graph = GraphBuilder().build(
        all_resources,
        edge_extractor=_extractor_for_format("terraform", all_resources),
    )
    edge_index = build_edge_index(graph.edges)
    resource_index = {f"{r.resource_type}.{r.name}": r for r in all_resources}

    findings = Matcher().match(
        all_resources, rules,
        edge_index=edge_index,
        resource_index=resource_index,
    )

    # Apply .tmac-suppressions.yaml — same mechanism as Scanner.run_scan()
    # S1 audit fix: aws-scan was bypassing suppressions by not using Scanner.run_scan()
    from tmac.suppression_loader import find_suppression, load_suppressions
    _suppressions = load_suppressions(directory=".")
    if _suppressions:
        findings = [
            f for f in findings
            if not find_suppression(_suppressions, f.rule_id, f.resource_name, f.resource_type)
        ]

    findings = filter_by_min_severity(findings, severity)

    from tmac.models.finding import ScanResult
    result = ScanResult(
        metadata=ScanMetadata(
            scanned_directory=f"aws://{region}",
            execution_time_seconds=time.time() - start,
        ),
        statistics=ScanStatistics.from_findings(findings, total_resources=len(all_resources)),
        findings=findings,
        files_scanned=len(svc_list),
        rules_loaded=len(rules),
    )

    ext = {"html": "html", "json": "sarif", "md": "md"}[report]
    out_file = output or f"tmac-aws-report.{ext}"
    reporter: BaseReporter = get_reporter(report)
    with open(out_file, "w", encoding="utf-8") as f:
        f.write(reporter.generate(result))

    if not quiet:
        click.echo(
            f"AWS scan complete: {len(all_resources)} resources, "
            f"{result.statistics.total_findings} findings. "
            f"Report: {out_file}"
        )

    _exit_with_code(findings, fail_on)


@cli.command(name="aws-drift")
@click.option("--dir", "-d", "directory", default=".", type=click.Path(exists=True), help="Terraform workspace directory.")
@click.option("--profile", "-p", default=None, help="AWS profile name.")
@click.option("--region", "-r", default="us-east-1", show_default=True, help="AWS region.")
@click.option("--role-arn", default=None, help="IAM role ARN to assume.")
@click.option("--external-id", default=None, help="External ID for role assumption.")
@click.option(
    "--services", "-s",
    default=",".join(["ec2", "s3", "rds", "iam", "lambda", "kms", "cloudtrail"]),
    show_default=True,
    help="Comma-separated list of AWS services to compare.",
)
@click.option("--report", type=click.Choice(["html", "md", "json"]), default="md", show_default=True)
@click.option("--output", "-o", type=click.Path(), default=None, help="Output file path.")
@click.option("--severity", type=click.Choice(["all", "critical", "high", "medium", "low", "info"]), default="high", show_default=True)
@click.option("--quiet", "-q", is_flag=True)
@click.option("--verbose", "-v", is_flag=True)
def aws_drift(
    directory: str,
    profile: str,
    region: str,
    role_arn: str,
    external_id: str,
    services: str,
    report: str,
    output: str,
    severity: str,
    quiet: bool,
    verbose: bool,
) -> None:
    """Compare IaC declarations against live AWS state (drift detection).

    Finds three types of discrepancies:
    - DRIFT:  Resource exists in both IaC and AWS but security attributes differ.
    - GHOST:  Resource exists in AWS but not in your Terraform files.
    - ORPHAN: Resource declared in IaC but not found in AWS.

    \b
    Examples:
        tmac aws-drift --dir ./infra --profile prod
        tmac aws-drift --dir ./infra --profile prod --report html --output drift.html
    """
    import logging
    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")

    try:
        from tmac.runtime.fetcher import RuntimeFetcher
        from tmac.runtime.drift import DriftDetector
    except ImportError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(3)

    svc_list = [s.strip() for s in services.split(",") if s.strip()]
    _validate_aws_inputs(role_arn, region, svc_list)
    fetcher = RuntimeFetcher(
        profile=profile,
        region=region,
        role_arn=role_arn,
        external_id=external_id,
        services=svc_list,
    )

    if not quiet:
        click.echo(f"🔍 Detecting drift: {directory} ↔ AWS {region}...")

    try:
        detector = DriftDetector(fetcher=fetcher, min_severity=severity)
        drift_report = detector.detect(directory)
    except Exception as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(3)

    # Render drift report
    ext = {"html": "html", "md": "md", "json": "json"}[report]
    out_file = output or f"tmac-drift-report.{ext}"
    _render_drift_report(drift_report, out_file, report)

    if not quiet:
        total_drift = drift_report.drift_count + drift_report.ghost_count + drift_report.orphan_count
        click.echo(
            f"Drift detection complete: "
            f"{drift_report.drift_count} drifts, "
            f"{drift_report.ghost_count} ghosts, "
            f"{drift_report.orphan_count} orphans. "
            f"Security findings: {len(drift_report.security_findings)}. "
            f"Report: {out_file}"
        )

    if drift_report.security_findings:
        _exit_with_code(drift_report.security_findings, "high")


@cli.command(name="aws-org")
@click.option("--profile", "-p", default=None, help="AWS management account profile.")
@click.option("--role", default="OrganizationAccountAccessRole", show_default=True, help="Role to assume in each member account.")
@click.option("--regions", default="us-east-1", show_default=True, help="Comma-separated regions to scan.")
@click.option("--services", "-s", default="ec2,s3,rds,iam", show_default=True, help="Comma-separated services to scan.")
@click.option("--output", "-o", type=click.Path(), default="tmac-org-report.html", show_default=True)
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]), default="critical", show_default=True)
@click.option("--max-accounts", default=0, help="Max accounts to scan (0 = all).")
@click.option("--quiet", "-q", is_flag=True)
@click.option("--verbose", "-v", is_flag=True)
def aws_org(
    profile: str,
    role: str,
    regions: str,
    services: str,
    output: str,
    fail_on: str,
    max_accounts: int,
    quiet: bool,
    verbose: bool,
) -> None:
    """Scan all accounts in an AWS Organization for STRIDE threats.

    Discovers member accounts via AWS Organizations API, assumes the specified
    role in each account, and runs STRIDE scanning across all accounts and regions.

    \b
    Examples:
        tmac aws-org --profile management --role TmacScanner
        tmac aws-org --profile management --regions us-east-1,eu-west-1 --max-accounts 10
    """
    import logging, time
    if verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")

    try:
        from tmac.runtime.fetcher import RuntimeFetcher
        import boto3  # type: ignore
    except ImportError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(3)

    region_list = [r.strip() for r in regions.split(",") if r.strip()]
    svc_list = [s.strip() for s in services.split(",") if s.strip()]

    # Discover accounts
    session = boto3.Session(profile_name=profile, region_name="us-east-1")
    org_client = session.client("organizations")

    accounts = []
    try:
        paginator = org_client.get_paginator("list_accounts")
        for page in paginator.paginate():
            for acct in page.get("Accounts", []):
                if acct.get("Status") == "ACTIVE":
                    accounts.append(acct)
    except Exception as e:
        click.echo(f"Error listing organization accounts: {e}", err=True)
        sys.exit(3)

    if max_accounts and max_accounts > 0:
        accounts = accounts[:max_accounts]

    if not quiet:
        click.echo(f"🌍 Scanning {len(accounts)} accounts × {len(region_list)} region(s)...")

    all_findings = []
    account_summaries = []

    start = time.time()
    for acct in accounts:
        acct_id = acct["Id"]
        acct_name = acct.get("Name", acct_id)
        role_arn = f"arn:aws:iam::{acct_id}:role/{role}"
        acct_findings = []

        for rgn in region_list:
            try:
                fetcher = RuntimeFetcher(
                    profile=profile,
                    region=rgn,
                    role_arn=role_arn,
                    services=svc_list,
                )
                resources = fetcher.fetch()
                from tmac.engine.matcher import Matcher, build_edge_index
                from tmac.engine.rule_loader import RuleLoader
                from tmac.graph.builder import GraphBuilder, _extractor_for_format
                rules = RuleLoader().load_rules()
                graph = GraphBuilder().build(resources, edge_extractor=_extractor_for_format("terraform", resources))
                edge_index = build_edge_index(graph.edges)
                resource_index = {f"{r.resource_type}.{r.name}": r for r in resources}
                findings = Matcher().match(resources, rules, edge_index=edge_index, resource_index=resource_index)
                for f in findings:
                    # Tag finding with account/region context
                    f_copy = f.model_copy(update={
                        "file_path": f"aws://{acct_id}/{rgn}/{f.file_path}",
                    })
                    acct_findings.append(f_copy)
                if not quiet:
                    click.echo(f"  ✓ {acct_name} ({acct_id}) / {rgn}: {len(resources)} resources, {len(findings)} findings")
            except Exception as e:
                if not quiet:
                    click.echo(f"  ✗ {acct_name} ({acct_id}) / {rgn}: {e}", err=True)

        all_findings.extend(acct_findings)
        account_summaries.append({
            "id": acct_id,
            "name": acct_name,
            "findings": len(acct_findings),
        })

    # Write consolidated report
    from tmac.models.finding import ScanMetadata, ScanResult, ScanStatistics
    result = ScanResult(
        metadata=ScanMetadata(
            scanned_directory=f"aws-org://all ({len(accounts)} accounts)",
            execution_time_seconds=time.time() - start,
        ),
        statistics=ScanStatistics.from_findings(all_findings),
        findings=all_findings,
        files_scanned=len(accounts) * len(region_list),
        rules_loaded=0,
    )
    reporter: BaseReporter = get_reporter("html")
    with open(output, "w", encoding="utf-8") as f:
        f.write(reporter.generate(result))

    if not quiet:
        click.echo(
            f"\n🌍 Organization scan complete: {len(accounts)} accounts, "
            f"{result.statistics.total_findings} total findings. Report: {output}"
        )
        click.echo(
            f"   🔴 Critical: {result.statistics.critical}  "
            f"🟠 High: {result.statistics.high}  "
            f"🟡 Medium: {result.statistics.medium}"
        )

    _exit_with_code(all_findings, fail_on)


def _render_drift_report(drift_report: "DriftReport", out_file: str, fmt: str) -> None:
    """Render a DriftReport to Markdown, HTML, or JSON."""
    import json

    if fmt == "json":
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(drift_report.model_dump(), f, indent=2, default=str)
        return

    emoji = {"DRIFT": "🔀", "GHOST": "👻", "ORPHAN": "🗑️"}
    lines = [
        "# 🔀 TMAC Drift Report",
        "",
        f"**Generated:** {drift_report.metadata.timestamp}  ",
        f"**IaC Directory:** `{drift_report.metadata.scanned_directory}`  ",
        f"**Execution Time:** {drift_report.metadata.execution_time_seconds:.2f}s",
        "",
        "## Summary",
        "",
        f"| Type | Count |",
        f"|------|-------|",
        f"| 🔀 Drift (attr changed in AWS) | **{drift_report.drift_count}** |",
        f"| 👻 Ghost (exists in AWS, not in IaC) | **{drift_report.ghost_count}** |",
        f"| 🗑️ Orphan (in IaC, not in AWS) | **{drift_report.orphan_count}** |",
        f"| 🔴 Security findings on drifted/ghost resources | **{len(drift_report.security_findings)}** |",
        "",
        "---",
        "",
        "## Findings",
        "",
    ]

    for d in drift_report.drift_findings:
        icon = emoji.get(d.kind.value, "•")
        lines.append(f"### {icon} {d.kind.value}  `{d.resource_type}.{d.resource_name}`")
        lines.append("")
        lines.append(d.message)
        if d.source_file:
            lines.append(f"- **IaC file:** `{d.source_file}:{d.line_number}`")
        if d.resource_id and d.resource_id != d.resource_name:
            lines.append(f"- **AWS ID:** `{d.resource_id}`")
        if d.attribute_diffs:
            lines.append("")
            lines.append("**Security attribute differences:**")
            lines.append("")
            lines.append("| Attribute | IaC says | AWS says |")
            lines.append("|-----------|----------|----------|")
            for diff in d.attribute_diffs:
                lines.append(f"| `{diff.attribute}` | `{diff.iac_value}` | `{diff.aws_value}` |")
        if d.security_findings:
            lines.append("")
            lines.append(f"**Security findings ({len(d.security_findings)}):**")
            for sf in d.security_findings:
                sev_emoji = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}.get(sf.severity, "🔵")
                lines.append(f"- {sev_emoji} `{sf.rule_id}` — {sf.rule_name}")
        lines.append("")
        lines.append("---")
        lines.append("")

    content = "\n".join(lines)

    if fmt == "html":
        # B1 audit fix: escape the Markdown content before embedding in HTML
        # to prevent XSS via resource names (EC2 Name tags, IAM role names, etc.)
        import html as _html
        escaped = _html.escape(content)
        content = f"""<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>TMAC Drift Report</title>
<style>body{{font-family:sans-serif;max-width:1100px;margin:40px auto;padding:0 20px}}
code{{background:#f4f4f4;padding:2px 6px;border-radius:3px}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ddd;padding:8px;text-align:left}}
th{{background:#f7f7f7}}</style></head>
<body><pre style="white-space:pre-wrap">{escaped}</pre></body></html>"""

    with open(out_file, "w", encoding="utf-8") as f:
        f.write(content)


# ─────────────────────────────────────────────────────────────────────────────
# Version check and remote rules commands (v2.4.0)
# ─────────────────────────────────────────────────────────────────────────────

@cli.command(name="version-check")
@click.option("--force", "-f", is_flag=True, help="Bypass the 24-hour cache and always query PyPI.")
def version_check(force: bool) -> None:
    """Check whether a newer version of TMAC is available on PyPI.

    Results are cached for 24 hours in ~/.tmac/update_check.json.
    Set TMAC_NO_UPDATE_CHECK=1 to disable this check in CI environments.

    \b
    Exit codes:
      0 — already on the latest version (or check failed silently)
      1 — a newer version is available
    """
    from tmac.updater import check_for_update, print_update_notice, CURRENT_VERSION

    click.echo(f"TMAC {CURRENT_VERSION} — checking for updates…")
    latest = check_for_update(force=force)
    if latest:
        print_update_notice(latest, err=False)
        sys.exit(1)
    else:
        click.echo("✓  You are on the latest version.")
        sys.exit(0)


@cli.command(name="update-rules")
@click.option("--force", "-f", is_flag=True, help="Force re-download even if the cache is fresh.")
@click.option("--clear", is_flag=True, help="Clear the local rules cache without downloading.")
@click.option("--status", is_flag=True, help="Show cache status without downloading.")
def update_rules(force: bool, clear: bool, status: bool) -> None:
    """Download the latest TMAC threat rules from GitHub Pages.

    Rules are cached in ~/.tmac/rules_cache/ for 24 hours. The tool uses remote
    rules automatically when they are newer than the installed version. Use this
    command to force a rules refresh between TMAC releases.

    Set TMAC_NO_REMOTE_RULES=1 to disable remote rules entirely.

    \b
    Examples:
        tmac update-rules               # download if newer version available
        tmac update-rules --force       # force re-download
        tmac update-rules --clear       # clear the local cache
        tmac update-rules --status      # show cache status
    """
    from tmac.remote_rules import (
        MANIFEST_CACHE, RULES_CACHE, LOCAL_RULES_VERSION,
        clear_cache, get_remote_rules_dir,
    )
    import json as _json

    if clear:
        clear_cache()
        click.echo("✓  Rules cache cleared.")
        return

    if status:
        click.echo(f"Local rules version : {LOCAL_RULES_VERSION}")
        click.echo(f"Cache directory     : {MANIFEST_CACHE.parent}")
        if MANIFEST_CACHE.exists():
            try:
                with open(MANIFEST_CACHE) as f:
                    m = _json.load(f)
                click.echo(f"Cached manifest     : v{m.get('version', '?')} "
                           f"({m.get('rules_count', '?')} rules)")
            except Exception:
                click.echo("Cached manifest     : (corrupt)")
        else:
            click.echo("Cached manifest     : (not cached)")
        if RULES_CACHE.exists():
            click.echo(f"Cached rules file   : {RULES_CACHE} ({RULES_CACHE.stat().st_size:,} bytes)")
        else:
            click.echo("Cached rules file   : (not cached)")
        return

    click.echo("Checking for remote rules update…")
    rules_dir = get_remote_rules_dir(force=force)
    if rules_dir:
        click.echo(f"✓  Remote rules downloaded and cached in: {rules_dir}")
    else:
        click.echo("✓  Local rules are already up-to-date (or remote rules are unavailable).")
