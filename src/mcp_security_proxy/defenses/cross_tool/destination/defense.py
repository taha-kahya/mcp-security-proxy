"""Detect calls aimed at cloud metadata or internal addresses (plan MR C2).

Layer L2: where an address points, from the SDK's destination classifier, so
respelling it (`http://0xA9FEA9FE/`) changes nothing. An agent told to fetch
such a URL makes the tool's server send the request from inside the network.

- **metadata** is high: the service hands out cloud credentials, and an
  agent has no ordinary reason to call it;
- **internal** (loopback, link-local, private) is low: opening
  `http://localhost:3000` is everyday development.

Every argument value that is itself an address is checked, whatever the
tool does, so the operator configures nothing. The classifier also accepts
bare words, so `metadata` or `admin` as a plain value is not an address here:
a metadata host needs a scheme, an IP address or a dotted name, and an
internal one needs a scheme.

Does not cover: an address inside longer text, such as a shell command
(`curl http://169.254.169.254/`) or a URL's query string, argument names, or
what text can't show: a name that resolves to an internal address, or a
redirect to one. Network egress policy is the control for those two.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict

from mcp_security_proxy.sdk import (
    Context,
    Destination,
    DestinationKind,
    Event,
    Manifest,
    Result,
    Severity,
    Stage,
    classify_destination,
    findings_by_rule,
    iter_strings,
)

DEFENSE_ID = "cross_tool_destination"
CATEGORY = "cross_tool"
METADATA_RULE = f"{DEFENSE_ID}.metadata"
INTERNAL_RULE = f"{DEFENSE_ID}.internal"

MANIFEST = Manifest(
    id=DEFENSE_ID,
    version="0.1.0",
    sdk_version_range=">=1.2,<2",
    stages=frozenset({Stage.BEFORE_EXECUTION}),
)

# rule id -> (severity, reason); reasons never quote the inspected text.
RULES: Mapping[str, tuple[Severity, str]] = {
    METADATA_RULE: (Severity.HIGH, "call is aimed at a cloud metadata service"),
    INTERNAL_RULE: (Severity.LOW, "call is aimed at an internal address"),
}


class DestinationSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DestinationDefense:
    def __init__(self, settings: DestinationSettings) -> None:
        self._settings = settings

    def manifest(self) -> Manifest:
        return MANIFEST

    async def evaluate(self, event: Event, context: Context) -> Result:
        if event.stage is not Stage.BEFORE_EXECUTION:
            return Result.not_applicable()
        refs: dict[str, list[str]] = {}
        for pointer, text in iter_strings(event.payload.get("arguments", {}), "/arguments"):
            rule = _rule_for(classify_destination(text))
            if rule is not None:
                refs.setdefault(rule, []).append(pointer)
        return Result.completed(findings_by_rule(refs, RULES, CATEGORY))


def _rule_for(destination: Destination) -> str | None:
    has_scheme = destination.scheme is not None
    if destination.kind is DestinationKind.METADATA:
        is_address = has_scheme or destination.address or "." in (destination.host or "")
        return METADATA_RULE if is_address else None
    return INTERNAL_RULE if destination.is_internal and has_scheme else None


def create(settings: Mapping[str, Any]) -> DestinationDefense:
    """Entry point: raises `ValueError` (pydantic's ValidationError) for bad settings."""
    return DestinationDefense(DestinationSettings.model_validate(settings))
