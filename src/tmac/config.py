"""Configuration loader for .tmac.yaml.

Supports all 5 IaC formats and AI remediation settings (v1.9.0).

Example .tmac.yaml:

    # Global defaults (apply to all formats unless overridden)
    global:
      fail_on: high
      exclude: [".terraform", "node_modules"]

    # Per-format scan settings
    scan:          # Terraform / OpenTofu (*.tf, *.tofu)
      dir: ./infra
      exclude: [".terraform"]
      rules_dir: ./my-rules

    cfn:           # AWS CloudFormation
      dir: ./stacks
      fail_on: critical

    k8s:           # Kubernetes
      dir: ./k8s
      exclude: ["test/**"]

    bicep:         # Azure Bicep / ARM
      dir: ./azure

    compose:       # Docker Compose
      dir: .
      fail_on: critical

    # Report defaults
    report:
      format: html       # html | md | json
      fail_on: high
      severity: all

    # AI auto-remediation (v1.9.0) — optional
    remediation:
      enabled: false
      provider: anthropic      # openai | anthropic | ollama
      model: claude-haiku-4-5  # or gpt-4o-mini, llama3, etc.
      base_url: ""             # Ollama: http://localhost:11434/v1
      max_suggestions: 5       # max findings to suggest fixes for per scan
      min_severity: high       # only suggest for high and critical
      context_lines: 5         # source code lines around the finding
"""

import logging
import yaml  # type: ignore
from pathlib import Path
from typing import Any, Dict

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Allowed keys per section
# ---------------------------------------------------------------------------

_FORMATS = {"terraform", "cfn", "k8s", "bicep", "compose"}

ALLOWED_TOP_KEYS = {"global", "scan", "cfn", "k8s", "bicep", "compose", "helm", "report", "remediation"}
ALLOWED_FORMAT_KEYS = {"dir", "exclude", "rules_dir", "fail_on", "severity"}
ALLOWED_GLOBAL_KEYS = {"fail_on", "severity", "exclude"}
ALLOWED_REPORT_KEYS = {"format", "fail_on", "severity"}
ALLOWED_REMEDIATION_KEYS = {
    "enabled", "provider", "model", "base_url",
    "max_suggestions", "min_severity", "context_lines",
}
ALLOWED_FORMATS = {"html", "json", "md"}
ALLOWED_FAIL_ON = {"critical", "high", "medium", "low", "info"}
ALLOWED_PROVIDERS = {"openai", "anthropic", "ollama"}

# "scan" is the legacy name for the terraform section — keep for backward compat
ALLOWED_TOP_KEYS.add("scan")


class ConfigError(Exception):
    """Raised when the config file has syntax errors or is unreadable."""
    pass


def load_config(config_path: str = ".tmac.yaml") -> Dict[str, Any]:
    """Load and validate .tmac.yaml, returning a clean dict.

    Returns an empty dict if the file does not exist.
    Unknown keys are warned about and silently dropped rather than raising
    (defensive: future versions add keys; old CLI should not break).
    """
    path = Path(config_path)
    if not path.exists():
        return {}

    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = f.read()
    except OSError as e:
        raise ConfigError(f"Cannot read config file {config_path}: {e}") from e

    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as e:
        raise ConfigError(f"YAML syntax error in {config_path}: {e}") from e

    if not data:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"Config file {config_path} must be a YAML mapping.")

    # Warn about truly unknown top-level keys
    unknown_top = set(data.keys()) - ALLOWED_TOP_KEYS
    if unknown_top:
        logger.warning("Unknown top-level keys in %s: %s — ignoring", config_path, sorted(unknown_top))

    result: Dict[str, Any] = {}

    # --- global section ---
    if "global" in data and isinstance(data["global"], dict):
        result["global"] = _validate_section(data["global"], ALLOWED_GLOBAL_KEYS, "global", config_path)
        _validate_values(result["global"], "global", config_path)

    # --- format-specific scan sections ---
    # "scan" is the legacy Terraform key; also accept "terraform"
    for key in ("scan", "terraform", "cfn", "k8s", "bicep", "compose", "helm"):
        if key in data and isinstance(data[key], dict):
            result[key] = _validate_section(data[key], ALLOWED_FORMAT_KEYS, key, config_path)
            _validate_values(result[key], key, config_path)

    # --- report section ---
    if "report" in data and isinstance(data["report"], dict):
        report = _validate_section(data["report"], ALLOWED_REPORT_KEYS, "report", config_path)
        if "format" in report and report["format"] not in ALLOWED_FORMATS:
            logger.warning("report.format '%s' is not valid (allowed: %s) — ignoring",
                           report["format"], sorted(ALLOWED_FORMATS))
            del report["format"]
        if "fail_on" in report:
            _validate_fail_on(report, "report", config_path)
        result["report"] = report

    # --- remediation section ---
    if "remediation" in data and isinstance(data["remediation"], dict):
        rem = _validate_section(data["remediation"], ALLOWED_REMEDIATION_KEYS, "remediation", config_path)
        if "provider" in rem and rem["provider"] not in ALLOWED_PROVIDERS:
            logger.warning("remediation.provider '%s' is not valid (allowed: %s) — ignoring",
                           rem["provider"], sorted(ALLOWED_PROVIDERS))
            del rem["provider"]
        result["remediation"] = rem

    return result


def get_format_config(config: Dict[str, Any], iac_format: str) -> Dict[str, Any]:
    """Return the merged config for a specific IaC format.

    Merges: global defaults → format-specific overrides.
    'scan' and 'terraform' are both aliases for the Terraform format.
    """
    merged: Dict[str, Any] = {}

    # Apply global defaults first
    global_cfg = config.get("global", {})
    if "exclude" in global_cfg:
        merged["exclude"] = list(global_cfg["exclude"])
    if "fail_on" in global_cfg:
        merged["fail_on"] = global_cfg["fail_on"]
    if "severity" in global_cfg:
        merged["severity"] = global_cfg["severity"]

    # Apply format-specific overrides
    keys = ("terraform", "scan") if iac_format in ("terraform", "scan") else (iac_format,)
    for key in keys:  # "scan" wins over "terraform" when both are present
        fmt_cfg = config.get(key, {})
        if isinstance(fmt_cfg, dict):
            merged.update(fmt_cfg)

    return merged


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _validate_section(section: dict, allowed: set, name: str, config_path: str) -> dict:
    unknown = set(section.keys()) - allowed
    if unknown:
        logger.warning("Unknown keys in '%s' section of %s: %s — ignoring",
                       name, config_path, sorted(unknown))
    return {k: v for k, v in section.items() if k in allowed}


def _validate_values(section: dict, name: str, config_path: str) -> None:
    """Drop values that would be misread or crash later, with a warning."""
    if "fail_on" in section:
        _validate_fail_on(section, name, config_path)
    if "exclude" in section and section["exclude"] is None:
        del section["exclude"]
    if "exclude" in section:
        _validate_exclude(section, name, config_path)
    if "severity" in section:
        val = section["severity"]
        if isinstance(val, str) and val.lower() in ALLOWED_FAIL_ON | {"all"}:
            section["severity"] = val.lower()
        else:
            logger.warning("'%s.severity' value %r is not valid — ignoring", name, val)
            del section["severity"]
    for key in ("dir", "rules_dir"):
        if section.get(key) is None:
            section.pop(key, None)  # "key:" with no value means unset
        elif not isinstance(section[key], str):
            logger.warning("'%s.%s' must be a string — ignoring", name, key)
            del section[key]


def _validate_fail_on(section: dict, name: str, config_path: str) -> None:
    val = section.get("fail_on", "")
    if not isinstance(val, str):
        # Non-string value (int, bool) would crash with AttributeError later when
        # cli.py calls threshold.lower(). Discard it and use the CLI default.
        logger.warning(
            "'%s.fail_on' must be a string, got %s (%r) — ignoring",
            name, type(val).__name__, val,
        )
        del section["fail_on"]
    elif val.lower() not in ALLOWED_FAIL_ON:
        logger.warning("'%s.fail_on' value '%s' is not valid (allowed: %s) — ignoring",
                       name, val, sorted(ALLOWED_FAIL_ON))
        del section["fail_on"]
    else:
        section["fail_on"] = val.lower()


def _validate_exclude(section: dict, name: str, config_path: str) -> None:
    val = section.get("exclude")
    if not isinstance(val, list) or not all(isinstance(i, str) for i in val):
        logger.warning("'%s.exclude' must be a list of strings — ignoring", name)
        del section["exclude"]
