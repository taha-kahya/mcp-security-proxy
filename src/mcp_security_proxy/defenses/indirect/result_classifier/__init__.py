"""Indirect defense: tool output scored as injected by Scan's injection classifier."""

from mcp_security_proxy.defenses.indirect.result_classifier.defense import (
    DEFENSE_ID,
    INJECTION_RULE,
    ResultClassifierDefense,
    ResultClassifierSettings,
    create,
)

__all__ = [
    "DEFENSE_ID",
    "INJECTION_RULE",
    "ResultClassifierDefense",
    "ResultClassifierSettings",
    "create",
]
