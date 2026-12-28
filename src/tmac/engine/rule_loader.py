import logging
import yaml  # type: ignore
from pathlib import Path
from typing import List, Dict, Optional

from pydantic import ValidationError

from tmac.models.rule import ThreatRule

logger = logging.getLogger(__name__)

REQUIRED_FILE_FIELDS = {"version", "rules"}
REQUIRED_RULE_FIELDS = {"id", "name", "resource_type", "check", "severity", "stride"}


class RuleLoader:
    """Loads and parses the threat rules from YAML."""

    def load_rules(self, extra_rules_dir: Optional[str] = None) -> List[ThreatRule]:
        rules: Dict[str, ThreatRule] = {}

        # Load built-in rules (threats.yaml + threats_extended.yaml, etc.)
        base_dir = Path(__file__).parent.parent / "rules" / "aws"
        for threats_file in sorted(base_dir.glob("threats*.yaml")):
            self._load_file(threats_file, rules)

        # Load built-in CloudFormation rules
        cfn_dir = Path(__file__).parent.parent / "rules" / "cfn"
        if cfn_dir.exists():
            for threats_file in sorted(cfn_dir.glob("threats*.yaml")):
                self._load_file(threats_file, rules)

        # Load built-in Kubernetes rules
        k8s_dir = Path(__file__).parent.parent / "rules" / "k8s"
        if k8s_dir.exists():
            for threats_file in sorted(k8s_dir.glob("threats*.yaml")):
                self._load_file(threats_file, rules)

        # Load built-in Azure rules
        azure_dir = Path(__file__).parent.parent / "rules" / "azure"
        if azure_dir.exists():
            for threats_file in sorted(azure_dir.glob("threats*.yaml")):
                self._load_file(threats_file, rules)

        # Load built-in Docker Compose rules
        compose_dir = Path(__file__).parent.parent / "rules" / "compose"
        if compose_dir.exists():
            for threats_file in sorted(compose_dir.glob("threats*.yaml")):
                self._load_file(threats_file, rules)

        # Optional custom rules
        if extra_rules_dir:
            extra_path = Path(extra_rules_dir)
            if extra_path.exists() and extra_path.is_dir():
                # M-4 audit fix: glob both .yaml and .yml extensions
                for yaml_file in sorted(
                    list(extra_path.glob("*.yaml")) + list(extra_path.glob("*.yml"))
                ):
                    self._load_file(yaml_file, rules)

        return list(rules.values())

    def _validate_file(self, data: dict, file_path: Path) -> bool:
        missing = REQUIRED_FILE_FIELDS - set(data.keys())
        if missing:
            logger.warning(
                "File %s missing required fields: %s — skipping", file_path, missing
            )
            return False
        return True

    def _validate_rule(self, rule_data: dict, file_path: Path) -> bool:
        missing = REQUIRED_RULE_FIELDS - set(rule_data.keys())
        if missing:
            rule_id = rule_data.get("id", "<unknown>")
            logger.warning(
                "Rule %s in %s missing fields: %s — skipping", rule_id, file_path, missing
            )
            return False
        return True

    def _load_file(self, file_path: Path, rules_dict: Dict[str, ThreatRule]) -> None:
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)

            if not data:
                logger.warning("File %s is empty or invalid — skipping", file_path)
                return

            if not self._validate_file(data, file_path):
                return

            for rule_data in data["rules"]:
                if not self._validate_rule(rule_data, file_path):
                    continue
                try:
                    rule = ThreatRule(**rule_data)
                except ValidationError as e:
                    logger.warning(
                        "Rule %s in %s is invalid — skipping: %s",
                        rule_data.get("id", "<unknown>"),
                        file_path,
                        "; ".join(err["msg"] for err in e.errors()),
                    )
                    continue
                # Warn if rule ID already exists — a custom rules_dir can silently
                # override built-in security rules, which is a security concern.
                if rule.id in rules_dict:
                    logger.warning(
                        "Rule ID '%s' in %s overrides an existing rule with the same ID. "
                        "Use --allow-override to suppress this warning.",
                        rule.id, file_path,
                    )
                rules_dict[rule.id] = rule
        except Exception as e:
            logger.warning("Failed to load rules from %s: %s", file_path, e)
