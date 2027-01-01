#!/usr/bin/env python3
"""Generate the TMAC rules manifest and remote rules YAML for GitHub Pages.

This script reads all built-in YAML rule files, produces:
Run by pages.yml on the latest release tag; outputs are not committed.

  - ``docs/rules/manifest.json``  — lightweight metadata used by the CLI to
    determine whether the remote rules are newer than the installed version.
  - ``docs/rules/threats_remote.yaml``  — the full consolidated rules file that
    the CLI downloads when an update is available.

Usage:
    python scripts/generate_rules_manifest.py [--version VERSION]

The script is run by the GitHub Actions workflow ``.github/workflows/rules-manifest.yml``
on every push to main that modifies any rules file.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml  # type: ignore

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent
RULES_ROOT = ROOT / "src" / "tmac" / "rules"
OUTPUT_DIR = ROOT / "DOCS" / "rules"  # uppercase DOCS — consistent with existing DOCS/ dir

RULE_DIRS = [
    RULES_ROOT / "aws",
    RULES_ROOT / "cfn",
    RULES_ROOT / "k8s",
    RULES_ROOT / "azure",
    RULES_ROOT / "compose",
]

REQUIRED_RULE_FIELDS = {"id", "name", "resource_type", "check", "severity", "stride"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_all_rules() -> list[dict]:
    """Load and return all rule dicts from every rules directory."""
    rules: dict[str, dict] = {}
    for rules_dir in RULE_DIRS:
        if not rules_dir.exists():
            continue
        for yaml_file in sorted(rules_dir.glob("threats*.yaml")):
            try:
                with open(yaml_file, encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if not data or "rules" not in data:
                    continue
                for rule in data["rules"]:
                    if not isinstance(rule, dict):
                        continue
                    if not (REQUIRED_RULE_FIELDS <= set(rule.keys())):
                        continue
                    rules[rule["id"]] = rule
            except Exception as e:
                print(f"Warning: failed to load {yaml_file}: {e}", file=sys.stderr)
    return list(rules.values())


def _build_remote_yaml(rules: list[dict], version: str) -> str:
    """Build the full consolidated YAML string for threats_remote.yaml."""
    header = {
        "version": "1.0",
        "metadata": {
            "description": f"TMAC consolidated remote rules v{version}",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "rules_count": len(rules),
            "source": "https://github.com/MoisesTapia/tmac-ai",
        },
    }
    # Dump header first, then append rules (avoids YAML anchor issues with large objects)
    rules_block = {"rules": rules}
    return yaml.dump(header, sort_keys=False, allow_unicode=True) + \
           yaml.dump(rules_block, sort_keys=False, allow_unicode=True)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="Generate TMAC rules manifest for GitHub Pages")
    parser.add_argument("--version", default="2.6.1", help="Rules version string")
    parser.add_argument("--output-dir", default=str(OUTPUT_DIR), help="Output directory")
    args = parser.parse_args()

    version = args.version
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Load all rules
    print("Loading rules…")
    rules = _load_all_rules()
    print(f"  → {len(rules)} rules loaded")

    # Build the consolidated YAML
    remote_yaml = _build_remote_yaml(rules, version)
    rules_file = output_dir / "threats_remote.yaml"
    rules_file.write_text(remote_yaml, encoding="utf-8")
    print(f"  → Wrote {rules_file} ({len(remote_yaml):,} bytes)")

    # Compute SHA-256 of the rules file for integrity verification
    sha256 = hashlib.sha256(remote_yaml.encode("utf-8")).hexdigest()

    # Build the manifest
    manifest = {
        "version": version,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "rules_count": len(rules),
        "rules_file": "threats_remote.yaml",
        "sha256": sha256,
        "download_url": (
            "https://moisestapia.github.io/tmac-ai/rules/threats_remote.yaml"
        ),
        "changelog_url": (
            "https://github.com/MoisesTapia/tmac-ai/blob/main/CHANGELOG.md"
        ),
    }
    manifest_file = output_dir / "manifest.json"
    manifest_file.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"  → Wrote {manifest_file}")
    print(f"\nManifest v{version}: {len(rules)} rules, SHA-256: {sha256[:16]}…")


if __name__ == "__main__":
    main()
