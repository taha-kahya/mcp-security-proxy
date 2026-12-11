"""Cross-tool defense: calls aimed at cloud metadata or internal addresses."""

from mcp_security_proxy.defenses.cross_tool.destination.defense import (
    DEFENSE_ID,
    INTERNAL_RULE,
    METADATA_RULE,
    DestinationDefense,
    DestinationSettings,
    create,
)

__all__ = [
    "DEFENSE_ID",
    "INTERNAL_RULE",
    "METADATA_RULE",
    "DestinationDefense",
    "DestinationSettings",
    "create",
]
