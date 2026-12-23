"""AI remediation engine — generates inline fix suggestions for STRIDE findings.

Privacy guarantee: only rule metadata + the specific misconfigured attribute
value are sent to the LLM. Source code is NEVER transmitted.

Supported providers:
  - openai   — requires OPENAI_API_KEY env var
  - anthropic — requires ANTHROPIC_API_KEY env var
  - ollama   — local, no API key; requires TMAC_OLLAMA_BASE_URL or base_url config
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import Any, Optional

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Public data types
# ---------------------------------------------------------------------------

@dataclass
class SuggestedFix:
    """An LLM-generated fix suggestion for one finding."""

    rule_id: str
    resource_name: str
    resource_type: str
    attribute: str            # the misconfigured attribute path
    current_value: Any        # what the attribute is set to now
    suggested_code: str       # the fix as a code snippet (for the PR suggestion block)
    explanation: str          # one-sentence explanation
    severity: str
    stride: str
    iac_format: str           # terraform | cfn | k8s | bicep | compose


@dataclass
class RemediationConfig:
    """Configuration for the remediation engine (from .tmac.yaml or CLI)."""

    provider: str = "anthropic"
    model: str = "claude-haiku-4-5"
    base_url: str = ""
    max_suggestions: int = 5
    min_severity: str = "high"
    context_lines: int = 0
    timeout_seconds: int = 30


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class RemediationEngine:
    """Generates AI fix suggestions for a list of STRIDE findings.

    Usage::

        engine = RemediationEngine(config)
        fixes = engine.suggest(findings, iac_format="terraform")

    The engine respects max_suggestions and min_severity from the config.
    If the LLM is unavailable or raises, it logs a warning and returns an
    empty list — scan results are always preserved.
    """

    _SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

    def __init__(self, config: RemediationConfig | None = None) -> None:
        self._config = config or RemediationConfig()

    def suggest(self, findings: list, iac_format: str = "terraform") -> list[SuggestedFix]:
        """Return fix suggestions for the most severe findings.

        Args:
            findings:   List of Finding objects from a scan result.
            iac_format: IaC format name for context in the prompt.

        Returns:
            List of SuggestedFix objects, one per finding (up to max_suggestions).
            Returns [] if the LLM is unavailable.
        """
        cfg = self._config
        min_rank = self._SEVERITY_RANK.get(cfg.min_severity.lower(), 4)

        # Filter and sort findings by severity
        eligible = [
            f for f in findings
            if self._SEVERITY_RANK.get(f.severity.lower(), 0) >= min_rank
        ]
        eligible.sort(
            key=lambda f: self._SEVERITY_RANK.get(f.severity.lower(), 0),
            reverse=True,
        )
        eligible = eligible[: cfg.max_suggestions]

        if not eligible:
            return []

        try:
            provider = self._build_provider()
        except (ImportError, ValueError) as e:
            logger.warning("TMAC remediation: cannot initialize LLM provider — %s", e)
            return []

        suggestions: list[SuggestedFix] = []
        for finding in eligible:
            try:
                fix = self._suggest_one(finding, iac_format, provider)
                if fix:
                    suggestions.append(fix)
            except Exception as e:
                logger.warning(
                    "TMAC remediation: failed to generate fix for %s/%s — %s",
                    finding.resource_type, finding.resource_name, e,
                )
        return suggestions

    def _suggest_one(self, finding, iac_format: str, provider) -> Optional[SuggestedFix]:
        """Call the LLM for a single finding."""
        prompt = _build_prompt(finding, iac_format)
        response = provider.complete(prompt, timeout=self._config.timeout_seconds)

        if not response:
            return None

        suggested_code, explanation = _parse_response(response)
        if not suggested_code:
            return None

        return SuggestedFix(
            rule_id=finding.rule_id,
            resource_name=finding.resource_name,
            resource_type=finding.resource_type,
            attribute=finding.matched_attribute,
            current_value=None,  # not sent for privacy
            suggested_code=suggested_code,
            explanation=explanation,
            severity=finding.severity,
            stride=finding.stride,
            iac_format=iac_format,
        )

    def _build_provider(self):
        cfg = self._config
        if cfg.provider == "openai":
            return _OpenAIProvider(cfg.model, cfg.base_url or None)
        if cfg.provider == "anthropic":
            return _AnthropicProvider(cfg.model)
        if cfg.provider == "ollama":
            base = cfg.base_url or os.environ.get("TMAC_OLLAMA_BASE_URL", "http://localhost:11434/v1")
            return _OpenAIProvider(cfg.model, base, api_key="ollama")
        raise ValueError(f"Unknown provider '{cfg.provider}'. Use: openai, anthropic, ollama.")


# ---------------------------------------------------------------------------
# Prompt builder
# ---------------------------------------------------------------------------

def _build_prompt(finding, iac_format: str) -> str:
    """Build the LLM prompt. Only rule metadata is included — no source code."""
    return f"""You are a DevSecOps expert. A security scanner found this STRIDE threat in an IaC file.

FINDING:
  Rule ID:       {finding.rule_id}
  Rule name:     {finding.rule_name}
  Severity:      {finding.severity}
  STRIDE:        {finding.stride}
  Format:        {iac_format}
  Resource type: {finding.resource_type}
  Resource name: {finding.resource_name}
  Attribute:     {finding.matched_attribute}

DESCRIPTION:
{finding.description}

MITIGATION:
{finding.mitigation}

TASK:
Write a minimal code snippet that fixes this finding for the resource type "{finding.resource_type}" in {iac_format} format.
The snippet should be a small block showing only the fixed attribute(s), suitable for a GitHub PR suggestion.

Respond in this exact format (nothing else):
<fix>
<the corrected attribute or block here>
</fix>
<explanation>
One sentence explaining the change.
</explanation>"""


def _parse_response(response: str) -> tuple[str, str]:
    """Extract fix and explanation from the LLM response."""
    fix_code = ""
    explanation = ""

    if "<fix>" in response and "</fix>" in response:
        start = response.index("<fix>") + len("<fix>")
        end = response.index("</fix>")
        fix_code = response[start:end].strip()

    if "<explanation>" in response and "</explanation>" in response:
        start = response.index("<explanation>") + len("<explanation>")
        end = response.index("</explanation>")
        explanation = response[start:end].strip()

    return fix_code, explanation


# ---------------------------------------------------------------------------
# LLM provider implementations
# ---------------------------------------------------------------------------

class _OpenAIProvider:
    """OpenAI-compatible provider (also works with Ollama)."""

    def __init__(self, model: str, base_url: Optional[str] = None, api_key: Optional[str] = None) -> None:
        try:
            from openai import OpenAI
        except ImportError:
            raise ImportError(
                "openai package not installed. Run: pip install 'tmac-stride[remediation]'"
            )
        key = api_key or os.environ.get("OPENAI_API_KEY", "")
        if not key and not base_url:
            raise ValueError("OPENAI_API_KEY environment variable is not set.")
        kwargs: dict = {"api_key": key or "placeholder"}
        if base_url:
            kwargs["base_url"] = base_url
        from openai import OpenAI  # re-import after check
        self._client = OpenAI(**kwargs)
        self._model = model

    def complete(self, prompt: str, timeout: int = 30) -> str:
        response = self._client.chat.completions.create(
            model=self._model,
            messages=[{"role": "user", "content": prompt}],
            max_tokens=512,
            temperature=0.1,
            timeout=timeout,
        )
        return response.choices[0].message.content or ""


class _AnthropicProvider:
    """Anthropic Claude provider."""

    def __init__(self, model: str) -> None:
        try:
            import anthropic as _anthropic
        except ImportError:
            raise ImportError(
                "anthropic package not installed. Run: pip install 'tmac-stride[remediation]'"
            )
        key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not key:
            raise ValueError("ANTHROPIC_API_KEY environment variable is not set.")
        import anthropic as _anthropic  # re-import after check
        self._client = _anthropic.Anthropic(api_key=key)
        self._model = model

    def complete(self, prompt: str, timeout: int = 30) -> str:
        import anthropic as _anthropic
        response = self._client.messages.create(
            model=self._model,
            max_tokens=512,
            messages=[{"role": "user", "content": prompt}],
        )
        return response.content[0].text if response.content else ""
