"""TMAC v1.9.0 — AI auto-remediation engine.

Proposes inline fixes for STRIDE findings using an LLM. Supports OpenAI,
Anthropic (Claude), and Ollama (local models). The source code is NEVER
sent — only rule metadata and the specific misconfigured attribute value.
"""
from tmac.remediation.engine import RemediationEngine, SuggestedFix

__all__ = ["RemediationEngine", "SuggestedFix"]
