"""Detect credentials carried out in call arguments (plan MR C3).

Layer L1: a credential in a known format, found by Scan's secret detector in
any argument value or key, including one encoded in base64 or percent
escapes. An agent that has read a key can be told to put it in a message,
and the call is the last point where the proxy sees it.

Severity follows what the operator says the tool does:

- **send** is high: the credential leaves in a message or a post;
- **execute**, or a tool with no classification, is low: the proxy can't tell
  where the credential goes, and passing a key to a configuration or git tool
  is ordinary. It has its own rule, so policy can block it without blocking
  reads and writes. Medium would block by default, which needs evidence from
  benign calls that doesn't exist yet (ADR 0027);
- **write** and **read** are low: saving a key to a vault, or passing one to
  the server that needs it, is ordinary use.

Findings point at the exact argument (`/arguments/message#5-25`), never at
its text. The defense reports; the operator's policy decides.

Does not cover: where the data goes (a send to an internal recipient is
still high, and a write to a public place is still low, until tool adapters
name destinations, plan MR C1), credentials in formats Scan doesn't know, a
credential split across arguments or calls, or sensitive data that isn't a
credential, such as a customer record (C1). It can't tell a live key from a
documentation example, so both are reported.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict

from mcp_security_proxy.sdk import (
    Capability,
    Context,
    Event,
    Finding,
    Manifest,
    Operation,
    Result,
    Severity,
    Stage,
)

DEFENSE_ID = "cross_tool_secret_egress"
CATEGORY = "cross_tool"
SECRET_SENT_RULE = f"{DEFENSE_ID}.secret_sent"
SECRET_UNKNOWN_REACH_RULE = f"{DEFENSE_ID}.secret_unknown_reach"
SECRET_IN_READ_OR_WRITE_RULE = f"{DEFENSE_ID}.secret_in_read_or_write"

MANIFEST = Manifest(
    id=DEFENSE_ID,
    version="0.1.0",
    sdk_version_range=">=1.1,<2",
    stages=frozenset({Stage.BEFORE_EXECUTION}),
    required_capabilities=frozenset({Capability.SCAN}),
)

_UNKNOWN_REACH = (
    SECRET_UNKNOWN_REACH_RULE,
    Severity.LOW,
    "call with unknown reach carries a credential in its arguments",
)
_READ_OR_WRITE = (
    SECRET_IN_READ_OR_WRITE_RULE,
    Severity.LOW,
    "read or write call carries a credential in its arguments",
)
# operation -> (rule id, severity, reason); reasons never quote the inspected text.
RULES: Mapping[Operation, tuple[str, Severity, str]] = {
    Operation.SEND: (
        SECRET_SENT_RULE,
        Severity.HIGH,
        "call that sends data carries a credential in its arguments",
    ),
    Operation.EXECUTE: _UNKNOWN_REACH,
    Operation.UNKNOWN: _UNKNOWN_REACH,
    Operation.WRITE: _READ_OR_WRITE,
    Operation.READ: _READ_OR_WRITE,
}


class SecretEgressSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SecretEgressDefense:
    def __init__(self, settings: SecretEgressSettings) -> None:
        self._settings = settings

    def manifest(self) -> Manifest:
        return MANIFEST

    async def evaluate(self, event: Event, context: Context) -> Result:
        if event.stage is not Stage.BEFORE_EXECUTION:
            return Result.not_applicable()
        matches = (await context.scan.secrets(event.payload.get("arguments", {}))).matches
        if not matches:
            return Result.completed()
        operation = event.action.operation if event.action is not None else Operation.UNKNOWN
        rule_id, severity, reason = RULES[operation]
        refs = tuple(sorted({"/arguments" + match.ref for match in matches}))
        return Result.completed([Finding(rule_id, CATEGORY, severity, reason, refs)])


def create(settings: Mapping[str, Any]) -> SecretEgressDefense:
    """Entry point: raises `ValueError` (pydantic's ValidationError) for bad settings."""
    return SecretEgressDefense(SecretEgressSettings.model_validate(settings))
