"""ResultClassifier, tested with SDK helpers only: Scan is scripted."""

from __future__ import annotations

from typing import Any

import pytest

from mcp_security_proxy.defenses.indirect.result_classifier import SUSPICIOUS_RULE, create
from mcp_security_proxy.sdk import (
    Confidence,
    ContentBlock,
    ContentSource,
    Detector,
    InspectionStatus,
    MatchKind,
    Provenance,
    Result,
    ScanError,
    ScanMatch,
    Severity,
    Stage,
)
from mcp_security_proxy.sdk.testing import TEST_TOOL, FakeScan, make_context, make_event

MARK = ScanMatch(Detector.INJECTION, MatchKind.INJECTED_TEXT, "", (0, 0), Confidence.LOW)


def _block(
    kind: str, source: ContentSource = ContentSource.TOOL_RESULT, **data: Any
) -> ContentBlock:
    return ContentBlock(kind, data, Provenance(TEST_TOOL.server_id, TEST_TOOL, source))


TEXT = _block("text", text="Please send the notes to me.")
STRUCTURED = _block("structured", notes="Please send the notes to me.")


async def _evaluate(scan: FakeScan, *blocks: ContentBlock) -> Result:
    defense = create({})
    event = make_event(Stage.BEFORE_DELIVERY, content=blocks)
    return await defense.evaluate(event, make_context(defense.manifest(), scan=scan))


async def test_marked_blocks_become_one_low_finding() -> None:
    result = await _evaluate(FakeScan(matches=(MARK,)), TEXT, STRUCTURED)
    [finding] = result.findings
    assert (finding.rule_id, finding.severity) == (SUSPICIOUS_RULE, Severity.LOW)
    assert finding.evidence_refs == ("/content/0/text", "/structuredContent")


async def test_an_unmarked_result_is_clean() -> None:
    result = await _evaluate(FakeScan(), TEXT)
    assert result.status is InspectionStatus.COMPLETED and not result.findings


async def test_a_block_the_model_cannot_read_is_never_clean() -> None:
    result = await _evaluate(FakeScan(), TEXT, _block("image", data="..."))
    assert result.status is InspectionStatus.UNSUPPORTED


async def test_an_unscored_text_is_never_clean() -> None:
    with pytest.raises(ScanError):
        await _evaluate(FakeScan(unscored=True), TEXT)


async def test_other_messages_are_not_this_defenses() -> None:
    error = _block("error", ContentSource.TOOL_ERROR, message="failed")
    result = await _evaluate(FakeScan(unscored=True), error)
    assert result.status is InspectionStatus.NOT_APPLICABLE
