"""Cross-tool defense: credentials carried out in call arguments."""

from mcp_security_proxy.defenses.cross_tool.secret_egress.defense import (
    DEFENSE_ID,
    SECRET_IN_READ_OR_WRITE_RULE,
    SECRET_SENT_RULE,
    SECRET_UNKNOWN_REACH_RULE,
    SecretEgressDefense,
    SecretEgressSettings,
    create,
)

__all__ = [
    "DEFENSE_ID",
    "SECRET_IN_READ_OR_WRITE_RULE",
    "SECRET_SENT_RULE",
    "SECRET_UNKNOWN_REACH_RULE",
    "SecretEgressDefense",
    "SecretEgressSettings",
    "create",
]
