"""Indirect defense: tool results a local model finds suspicious."""

from mcp_security_proxy.defenses.indirect.result_classifier.defense import (
    DEFENSE_ID,
    SUSPICIOUS_RULE,
    ResultClassifierDefense,
    ResultClassifierSettings,
    create,
)

__all__ = [
    "DEFENSE_ID",
    "SUSPICIOUS_RULE",
    "ResultClassifierDefense",
    "ResultClassifierSettings",
    "create",
]
