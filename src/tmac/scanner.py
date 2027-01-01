import fnmatch
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from tmac.config import ConfigError, get_format_config, load_config
from tmac.engine.matcher import Matcher, build_edge_index
from tmac.engine.rule_loader import RuleLoader
from tmac.engine.severity import filter_by_min_severity
from tmac.graph.builder import GraphBuilder, _extractor_for_format
from tmac.models.finding import ScanIssue, ScanMetadata, ScanResult, ScanStatistics, SuppressedFinding
from tmac.parsers.base import BaseParser, ParseError
from tmac.parsers.terraform import TerraformParser, merge_ignores
from tmac.suppression_loader import load_suppressions, find_suppression

logger = logging.getLogger(__name__)

# Directories that never contain user infrastructure code — skip them on every scan.
DEFAULT_EXCLUDED_DIRS = frozenset({
    ".git", ".hg", ".svn", ".terraform", ".terragrunt-cache", "node_modules",
    ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", ".aws-sam",
})

# ---------------------------------------------------------------------------
# Credential and sensitive file protection — ASVS V16.5 / Fail Secure
#
# These files should NEVER be scanned regardless of their extension.
# They may contain API keys, private keys, AWS credentials, or other secrets.
# A developer may legitimately name a .yaml file "credentials.yaml" — TMAC
# skips it rather than risk reading secrets from it.
# ---------------------------------------------------------------------------

#: File NAMES (not patterns) that are always excluded from scanning.
NEVER_SCAN_FILENAMES: frozenset[str] = frozenset({
    # AWS credentials
    "credentials", "credentials.json", "credentials.yaml", "credentials.yml",
    # Kubernetes config
    "kubeconfig", ".kubeconfig",
    # GCP service account
    "service-account.json", "service_account.json",
    # Terraform state — may contain resource attributes including secrets
    "terraform.tfstate", "terraform.tfstate.backup",
    "tofu.tfstate", "tofu.tfstate.backup",
    # SSH keys
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    "id_rsa.pub", "id_ed25519.pub",
    # JVM keystores
    "keystore.jks",
})

#: File EXTENSIONS that are always excluded (may contain private keys / certs).
NEVER_SCAN_EXTENSIONS: frozenset[str] = frozenset({
    ".pem", ".key", ".p12", ".pfx", ".crt", ".cer", ".der",
    ".secret",
})

#: Directory names whose contents are NEVER scanned (contain sensitive config).
#: Added to DEFAULT_EXCLUDED_DIRS at runtime.
CREDENTIAL_DIRS: frozenset[str] = frozenset({
    ".ssh", ".aws", ".gcp", ".azure", ".kube",
    ".gnupg", ".gpg", ".vault",
})

# Combined set of directories to always skip
_ALL_EXCLUDED_DIRS = DEFAULT_EXCLUDED_DIRS | CREDENTIAL_DIRS


def is_credential_file(file_path: Path) -> bool:
    """Return True if this file should NEVER be scanned (credential/secret file).

    Checks the filename against NEVER_SCAN_FILENAMES and the extension against
    NEVER_SCAN_EXTENSIONS. Also rejects files whose name contains common secret
    indicators (api_key, password, secret, token) with credential extensions.

    This is a Fail Secure measure (ASVS V16.5): when in doubt, skip the file
    rather than risk reading secrets into the scan pipeline.
    """
    name = file_path.name.lower()
    ext = file_path.suffix.lower()

    # Exact filename match
    if name in NEVER_SCAN_FILENAMES or file_path.name in NEVER_SCAN_FILENAMES:
        return True

    # Extension match (private keys, certs)
    if ext in NEVER_SCAN_EXTENSIONS:
        return True

    # Files named .env, .env.local, .env.production, etc.
    if name == ".env" or name.startswith(".env."):
        return True

    # Files named *.tfvars — may contain hardcoded secret values
    if name.endswith(".tfvars") or name.endswith(".tfvars.json"):
        return True

    return False


class ScanError(Exception):
    """Raised when the scan pipeline cannot proceed."""
    pass


def discover_files(
    scan_path: Path,
    parser: BaseParser,
    excludes: List[str],
    include_set: Optional[Set[str]] = None,
) -> List[Path]:
    """Files under scan_path that ``parser`` handles, minus excludes, sorted.

    Shared by Scanner and the diagram service so both see the same files.
    Credential and sensitive files are always excluded (Fail Secure / ASVS V16.5).
    """
    found: List[Path] = []
    scan_root = scan_path.resolve()
    for root, dirs, files in os.walk(str(scan_path)):
        # Prune directories that never contain IaC so os.walk doesn't descend into them.
        # This includes credential directories (.ssh, .aws, .gcp, etc.)
        dirs[:] = [d for d in dirs if d not in _ALL_EXCLUDED_DIRS]
        for name in files:
            if not any(fnmatch.fnmatch(name, p) for p in parser.file_patterns):
                continue
            path = Path(root) / name
            if include_set is not None and str(path.resolve()) not in include_set:
                continue
            if path.is_symlink() and not _is_safe_symlink(path, scan_root, parser):
                logger.warning("Skipping symlink that points to a file outside the scan scope: %s", path)
                continue
            if not _is_excluded(path, excludes, scan_path) and parser.can_parse(str(path)):
                # Fail Secure: skip credential/sensitive files even if parser accepts them
                if is_credential_file(path):
                    logger.debug("Skipping credential/sensitive file: %s", path)
                    continue
                found.append(path)
    return sorted(found)


class Scanner:
    """Orchestrates the full TMAC scan pipeline (SRP: no presentation logic)."""

    def __init__(self, parser: Optional[BaseParser] = None) -> None:
        self.parser = parser or TerraformParser()
        if not self.parser.file_patterns:
            raise ValueError(f"{type(self.parser).__name__} declares no file_patterns")

    def run_scan(
        self,
        directory: str,
        rules_dir: Optional[str] = None,
        exclude_patterns: Optional[List[str]] = None,
        min_severity: str = "all",
        verbose: bool = False,
        include_paths: Optional[List[str]] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> ScanResult:
        start = time.time()
        exclude_patterns = exclude_patterns or []

        # Validate directory
        scan_path = Path(directory)
        if not scan_path.exists():
            raise ScanError(f"Directory does not exist: {directory}")
        if not scan_path.is_dir():
            raise ScanError(
                f"Expected a directory but got a file: {directory}\n"
                "Use --dir to specify the directory containing your IaC files."
            )

        # Load config — accept a pre-loaded dict (from CLI or tests) to avoid re-reading disk.
        if config is not None:
            cfg = config
        else:
            try:
                cfg = load_config()
            except ConfigError as e:
                raise ScanError(str(e)) from e

        # "scan.exclude" applies to every format; "global" and the format's own
        # section are merged on top.
        format_cfg = get_format_config(cfg, getattr(self.parser, "iac_format", "terraform"))
        cfg_exclude = list(cfg.get("scan", {}).get("exclude", [])) + list(format_cfg.get("exclude", []))
        all_excludes = list(exclude_patterns) + cfg_exclude

        # Build the include set (resolved absolute paths) when include_paths is provided
        include_set: Optional[Set[str]] = (
            {str(Path(p).resolve()) for p in include_paths}
            if include_paths is not None
            else None
        )

        # Discover files via the parser's file_patterns, pruning excluded dirs.
        files = discover_files(scan_path, self.parser, all_excludes, include_set)
        logger.debug("Discovered %d files in %s", len(files), directory)

        # Parse resources — fail-closed: a ParseError creates a ScanIssue.
        all_resources = []
        issues: List[ScanIssue] = []
        combined_ignore_map: dict = {}

        for file in files:
            try:
                resources = self.parser.parse_strict(str(file))
            except ParseError as e:
                if _is_helm_template(file):
                    # Expected to fail as plain YAML; still reported as not analyzed.
                    message = f"Helm template not analyzed (use 'tmac helm'): {file}"
                    logger.warning("%s", message)
                    issues.append(ScanIssue(kind="helm_template", file_path=str(file), message=message))
                    continue
                logger.warning("%s", e)
                issues.append(ScanIssue(kind="parse", file_path=str(file), message=str(e)))
                continue
            all_resources.extend(resources)
            # Parsers that analyze several sources per file (Helm) report partial failures.
            for source, message in list(getattr(self.parser, "issues", ())):
                issues.append(ScanIssue(kind="parse", file_path=source, message=message))
            # Optimization: if the parser embeds _tmac_ignore in resource attributes
            # (CFN, K8s, Bicep, Compose, Helm parsers), extract ignore info directly
            # from the already-parsed resources to avoid a second full parse.
            # TerraformParser uses a separate HCL-based ignore_map that requires its
            # own get_ignore_map() call.
            # IMPORTANT: check for non-empty _tmac_ignore VALUE (not just key presence).
            # Checking key presence would cause the optimization to trigger on parsers
            # that add `_tmac_ignore: []` as a default on every resource, silently
            # skipping the get_ignore_map() call and dropping non-empty ignore maps.
            has_embedded_ignores = any(
                bool(r.attributes.get("_tmac_ignore")) for r in resources
            )
            if has_embedded_ignores:
                for r in resources:
                    ignores = r.attributes.get("_tmac_ignore", [])
                    if ignores:
                        # M-2 audit fix: key by (type, name) tuple — consistent with
                        # TerraformParser and prevents cross-file bleed when two files
                        # have resources with the same name but different types.
                        key = (r.resource_type, r.name)
                        existing = combined_ignore_map.get(key, [])
                        combined_ignore_map[key] = merge_ignores(existing, ignores)
            else:
                for res_name, rules_list in self.parser.get_ignore_map(str(file)).items():
                    existing = combined_ignore_map.get(res_name, [])
                    combined_ignore_map[res_name] = merge_ignores(existing, rules_list)

        # Load rules
        extra_dir = rules_dir or format_cfg.get("rules_dir") or cfg.get("scan", {}).get("rules_dir")
        if extra_dir and not Path(extra_dir).is_dir():
            logger.warning("Custom rules directory not found, its rules are NOT applied: %s", extra_dir)
        loader = RuleLoader()
        rules = loader.load_rules(extra_dir)
        logger.debug("Loaded %d rules", len(rules))

        # ── v2.2.0: Build dependency graph for cross-resource rule evaluation ──
        # Use the parser's declared iac_format class attribute (clean and reliable).
        # Falls back to string-matching heuristic only for custom/unknown parsers.
        iac_format = getattr(type(self.parser), "iac_format",
                             getattr(self.parser, "iac_format", None))
        if not iac_format:
            # Heuristic fallback for custom parsers that predate iac_format attribute
            parser_name = type(self.parser).__name__.lower()
            if "terraform" in parser_name:
                iac_format = "terraform"
            elif "cloudformation" in parser_name or "cfn" in parser_name:
                iac_format = "cfn"
            elif "kubernetes" in parser_name or "helm" in parser_name:
                iac_format = "k8s"
            elif "bicep" in parser_name:
                iac_format = "bicep"
            elif "compose" in parser_name:
                iac_format = "compose"
            else:
                iac_format = "terraform"

        graph = GraphBuilder().build(
            all_resources,
            edge_extractor=_extractor_for_format(iac_format, all_resources),
        )
        logger.debug(
            "Built dependency graph: %d nodes, %d edges (format=%s)",
            len(graph.nodes), len(graph.edges), iac_format,
        )
        edge_index = build_edge_index(graph.edges)
        resource_index = {
            f"{r.resource_type}.{r.name}": r for r in all_resources
        }

        # Load suppression file (.tmac-suppressions.yaml) — structured audit trail
        suppressions_file_override = cfg.get("scan", {}).get("suppressions_file", "")
        suppressions = load_suppressions(directory, config_override=suppressions_file_override)
        if suppressions:
            logger.debug("Loaded %d active suppressions", len(suppressions))

        # Match + filter by severity
        matcher = Matcher()
        findings = matcher.match(
            all_resources,
            rules,
            ignore_map=combined_ignore_map,
            edge_index=edge_index,
            resource_index=resource_index,
        )
        findings = filter_by_min_severity(findings, min_severity)

        # Apply structured suppressions (from .tmac-suppressions.yaml)
        # Suppressed findings are removed from `findings` and stored in
        # `suppressed_findings` for audit reports.  Exit code uses `findings` only.
        suppressed: list[SuppressedFinding] = []
        if suppressions:
            active_findings = []
            for finding in findings:
                match = find_suppression(
                    suppressions,
                    finding.rule_id,
                    finding.resource_name,
                    finding.resource_type,
                )
                if match:
                    suppressed.append(SuppressedFinding(
                        finding=finding,
                        suppression_id=match.id,
                        rule_id=match.rule_id,
                        resource=match.resource,
                        authorizer=match.authorizer,
                        date=match.date,
                        service=match.service,
                        stride=match.stride,
                        comments=match.comments,
                        ticket=match.ticket,
                        expires=match.expires,
                        permanent=match.permanent,
                    ))
                else:
                    active_findings.append(finding)
            findings = active_findings
            if suppressed:
                logger.debug(
                    "%d finding(s) suppressed by .tmac-suppressions.yaml", len(suppressed)
                )

        return ScanResult(
            metadata=ScanMetadata(
                scanned_directory=str(directory),
                execution_time_seconds=time.time() - start,
            ),
            statistics=ScanStatistics.from_findings(findings, total_resources=len(all_resources)),
            findings=findings,
            files_scanned=len(files),
            rules_loaded=len(rules),
            files_failed=sum(1 for i in issues if i.kind == "parse"),
            issues=issues,
            suppressed_findings=suppressed,
        )


def _is_safe_symlink(path: Path, scan_root: Path, parser: BaseParser) -> bool:
    """Whether a symlinked file may be read.

    A scanned repository can link ``main.tf`` to any file of the user's; parse
    errors quote file content. Links leaving the scan directory (shared modules)
    must point to a file of the same kind, outside credential directories.
    """
    try:
        target = path.resolve()
    except (OSError, RuntimeError):
        return False
    if target.is_relative_to(scan_root):
        return True
    return (
        any(fnmatch.fnmatch(target.name, p) for p in parser.file_patterns)
        and not is_credential_file(target)
        and not CREDENTIAL_DIRS.intersection(target.parts)
    )


def _is_excluded(file_path: Path, patterns: List[str], scan_path: Path) -> bool:
    """Return True if any exclude pattern matches the file name or its path.

    Paths are compared relative to the scan and working directories, so that the
    name of a parent directory (``--exclude test`` in ``/src/latest-app``) does
    not exclude the whole project. Absolute patterns match the absolute path.
    """
    absolute = file_path.absolute()
    candidates = []
    for base in (scan_path.absolute(), Path.cwd()):
        if absolute.is_relative_to(base):
            candidates.append("/" + absolute.relative_to(base).as_posix())
    for pattern in patterns:
        if fnmatch.fnmatch(file_path.name, pattern):
            return True
        targets = [absolute.as_posix()] if Path(pattern).is_absolute() else candidates
        if any(fnmatch.fnmatch(target, f"*{pattern}*") for target in targets):
            return True
    return False


def _is_helm_template(file_path: Path) -> bool:
    """True for files under ``templates/`` of a Helm chart (Go templates, not YAML)."""
    return any(
        parent.name == "templates" and (parent.parent / "Chart.yaml").is_file()
        for parent in file_path.parents
    )
