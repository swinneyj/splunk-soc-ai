"""Gemini redaction gateway for the Lab Splunk investigator.

Raw Splunk events, identifiers, credentials, and the token map never leave
this package toward Gemini. Restoration is local only (SPL execution and
analyst closure notes).
"""
from __future__ import annotations

from .api_gateway import ApiGatewayConfig, ApiGatewayError, ApiGatewayProvider, api_gateway_configured
from .gateway import InvestigationSession, attach_session, current_session, reset_session
from .gemini import GeminiConfig, GeminiError, GeminiProvider, api_key_configured
from .mock import MockGeminiProvider
from .planner import DeterministicPlanner, suggest_queries
from .query_policy import PolicyViolation, validate_spl
from .redaction import RedactionResult, redact_payload
from .staging import EncryptedStaging
from .token_vault import TokenVault

__all__ = [
    "ApiGatewayConfig",
    "ApiGatewayError",
    "ApiGatewayProvider",
    "api_gateway_configured",
    "EncryptedStaging",
    "GeminiConfig",
    "GeminiError",
    "GeminiProvider",
    "api_key_configured",
    "InvestigationSession",
    "MockGeminiProvider",
    "DeterministicPlanner",
    "PolicyViolation",
    "RedactionResult",
    "TokenVault",
    "attach_session",
    "current_session",
    "redact_payload",
    "reset_session",
    "suggest_queries",
    "validate_spl",
]
