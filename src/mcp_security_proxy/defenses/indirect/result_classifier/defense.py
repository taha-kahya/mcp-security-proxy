"""Record tool results that a local model finds suspicious (ADR 0031).

A web page or ticket can ask the model politely, in ordinary words, to send a
file somewhere. `indirect_result_injection` knows fixed phrases and misses it.
Scan's result stage reads every result's text with a small model, before
inspection, and this defense reports the ones it marked.

The model is tuned to miss little, so about 1 in 17 harmless results is marked.
A mark is therefore a low finding, for the audit log: it is not evidence enough
to withhold a result.

Only `text` blocks and structured content are read. A result with another kind
of block is `unsupported`, and a text that was not scored in time makes the
inspection `failed`; neither counts as clean. The reference config allows both,
because this defense only records.

Does not cover: upstream errors, progress messages and server instructions.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, ConfigDict

from mcp_security_proxy.sdk import (
    Capability,
    ContentBlock,
    ContentSource,
    Context,
    Event,
    Finding,
    Manifest,
    Result,
    Severity,
    Stage,
)

DEFENSE_ID = "indirect_result_classifier"
CATEGORY = "indirect"
SUSPICIOUS_RULE = f"{DEFENSE_ID}.suspicious"
REASON = "a local model finds that this tool output may carry instructions to the agent"

TEXT, STRUCTURED = "text", "structured"

MANIFEST = Manifest(
    id=DEFENSE_ID,
    version="0.1.0",
    sdk_version_range=">=1.3,<2",
    stages=frozenset({Stage.BEFORE_DELIVERY}),
    required_capabilities=frozenset({Capability.SCAN, Capability.SCAN_RESULT_CLASSIFIER}),
)


class ResultClassifierSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ResultClassifierDefense:
    def __init__(self, settings: ResultClassifierSettings) -> None:
        self._settings = settings

    def manifest(self) -> Manifest:
        return MANIFEST

    async def evaluate(self, event: Event, context: Context) -> Result:
        blocks = event.content
        if event.stage is not Stage.BEFORE_DELIVERY or not all(map(_from_result, blocks)):
            return Result.not_applicable()
        unread = sorted({block.type for block in blocks} - {TEXT, STRUCTURED})
        if unread:
            return Result.unsupported(f"{', '.join(unread)} content")
        refs = []
        for index, block in enumerate(blocks):
            pointer, value = _read(index, block)
            if (await context.scan.injection(value)).matches:
                refs.append(pointer)
        if not refs:
            return Result.completed()
        return Result.completed(
            [Finding(SUSPICIOUS_RULE, CATEGORY, Severity.LOW, REASON, tuple(refs))]
        )


def _from_result(block: ContentBlock) -> bool:
    return block.provenance.source is ContentSource.TOOL_RESULT


def _read(index: int, block: ContentBlock) -> tuple[str, Any]:
    """The block's JSON Pointer in the result, and the value Scan scored."""
    if block.type == STRUCTURED:
        return "/structuredContent", block.data
    return f"/content/{index}/text", block.data["text"]


def create(settings: Mapping[str, Any]) -> ResultClassifierDefense:
    return ResultClassifierDefense(ResultClassifierSettings.model_validate(settings))
