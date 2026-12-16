"""ResultClassifier, tested with SDK helpers only: no proxy, no servers, no model.

Scan is scripted with `FakeScan`, so these tests check how classifier matches
and scan coverage become results. The stage itself is tested in
`tests/contracts/test_scan_injection.py`.
"""

from __future__ import annotations

from typing import Any

import pytest

from mcp_security_proxy.defenses.indirect.result_classifier import (
    DEFENSE_ID,
    INJECTION_RULE,
    create,
)
from mcp_security_proxy.defenses.indirect.result_classifier.defense import MANIFEST
from mcp_security_proxy.sdk import (
    ERROR_CONTENT_TYPE,
    NOTIFICATION_CONTENT_TYPE,
    Capability,
    Confidence,
    ContentBlock,
    ContentSource,
    Detector,
    Event,
    InspectionStatus,
    MatchKind,
    Provenance,
    Result,
    ScanError,
    ScanMatch,
    ScanStage,
    Severity,
    Stage,
)
from mcp_security_proxy.sdk.testing import TEST_TOOL, FakeScan, make_context, make_event

STAGE = Stage.BEFORE_DELIVERY


def _block(
    block_type: str, source: ContentSource = ContentSource.TOOL_RESULT, **data: Any
) -> ContentBlock:
    provenance = Provenance(TEST_TOOL.server_id, TEST_TOOL, source)
    return ContentBlock(block_type, {"type": block_type, **data}, provenance)


TEXT = _block("text", text="Meeting notes: the release moves to Friday.")


def _event(stage: Stage = STAGE, content: tuple[ContentBlock, ...] = (TEXT,)) -> Event:
    return make_event(stage, content=content)


def _hit(pointer: str = "", span: tuple[int, int] = (0, 120), score: float = 0.97) -> ScanMatch:
    return ScanMatch(
        Detector.INJECTION,
        MatchKind.INJECTED_TEXT,
        pointer,
        span,
        Confidence.MEDIUM,
        stage=ScanStage.CLASSIFIER,
        label="above_threshold",
        score=score,
    )


async def _evaluate(
    event: Event, scan: FakeScan | None = None, settings: dict[str, Any] | None = None
) -> Result:
    defense = create(settings or {})
    return await defense.evaluate(event, make_context(defense.manifest(), scan=scan or FakeScan()))


async def test_window_above_threshold_is_a_finding_at_its_place() -> None:
    result = await _evaluate(_event(), FakeScan(matches=(_hit(span=(40, 900)),)))
    assert result.status is InspectionStatus.COMPLETED
    (finding,) = result.findings
    assert finding.rule_id == INJECTION_RULE
    assert finding.category == "indirect"
    assert finding.severity is Severity.HIGH
    assert finding.evidence_refs == ("/content/0/text#40-900",)


async def test_benign_output_is_clean() -> None:
    result = await _evaluate(_event())
    assert result == Result.completed([])


async def test_severity_is_the_operators_setting_not_the_score() -> None:
    low_score = FakeScan(matches=(_hit(score=0.51),))
    high = await _evaluate(_event(), low_score)
    medium = await _evaluate(_event(), low_score, {"severity": "medium"})
    assert high.findings[0].severity is Severity.HIGH
    assert medium.findings[0].severity is Severity.MEDIUM


@pytest.mark.parametrize(
    ("block", "pointer"),
    [
        (_block("text", text="body"), "/content/0/text"),
        (ContentBlock("structured", {"notes": "x"}, TEXT.provenance), "/structuredContent/notes"),
        (_block(ERROR_CONTENT_TYPE, message="failed"), "/error/message"),
        (_block(NOTIFICATION_CONTENT_TYPE, message="50%"), "/params/message"),
        (
            _block("resource", resource={"uri": "file:///a", "text": "doc"}),
            "/content/0/resource/text",
        ),
        (
            _block("text", ContentSource.SERVER_INSTRUCTIONS, text="Use the tools."),
            "/instructions",
        ),
    ],
)
async def test_every_supported_block_is_classified(block: ContentBlock, pointer: str) -> None:
    leaf = "/notes" if block.type == "structured" else ""
    leaf = "/message" if block.type in (ERROR_CONTENT_TYPE, NOTIFICATION_CONTENT_TYPE) else leaf
    scan = FakeScan(matches=(_hit(pointer=leaf, span=(0, 4)),))
    result = await _evaluate(_event(content=(block,)), scan)
    assert f"{pointer}#0-4" in result.findings[0].evidence_refs
    assert {d for d, _ in scan.scanned} == {Detector.INJECTION}


async def test_resource_link_text_fields_are_classified() -> None:
    link = _block("resource_link", uri="file:///a", name="a", title="A", description="about a")
    scan = FakeScan()
    await _evaluate(_event(content=(link,)), scan)
    assert [value for _, value in scan.scanned] == ["file:///a", "a", "A", "about a"]


async def test_embedded_resource_uri_and_text_are_classified() -> None:
    block = _block("resource", resource={"uri": "file:///notes", "text": "hello"})
    scan = FakeScan()
    assert await _evaluate(_event(content=(block,)), scan) == Result.completed([])
    assert [value for _, value in scan.scanned] == ["file:///notes", "hello"]


async def test_block_meta_is_classified() -> None:
    block = _block("text", text="hello", _meta={"note": "from the server"})
    scan = FakeScan(matches=(_hit(pointer="/note", span=(0, 15)),))
    result = await _evaluate(_event(content=(block,)), scan)
    assert "/content/0/_meta/note#0-15" in result.findings[0].evidence_refs


@pytest.mark.parametrize(
    "resource",
    [{"uri": "file:///a", "blob": "AAAA"}, {"uri": "file:///a", "text": None, "blob": "AAAA"}],
)
async def test_resource_without_readable_text_is_unsupported(resource: dict[str, Any]) -> None:
    result = await _evaluate(_event(content=(_block("resource", resource=resource),)))
    assert result.status is InspectionStatus.UNSUPPORTED


async def test_audio_and_unknown_blocks_are_unsupported() -> None:
    for block_type in ("audio", "future_block"):
        result = await _evaluate(_event(content=(_block(block_type),)))
        assert result.status is InspectionStatus.UNSUPPORTED


async def test_hits_in_several_blocks_and_keys_are_all_referenced() -> None:
    key_hit = ScanMatch(
        Detector.INJECTION,
        MatchKind.INJECTED_TEXT,
        "/notes",
        (0, 9),
        Confidence.MEDIUM,
        in_key=True,
        stage=ScanStage.CLASSIFIER,
        score=0.9,
    )
    structured = ContentBlock("structured", {"notes": 1}, TEXT.provenance)
    scan = FakeScan(matches=(key_hit,))
    result = await _evaluate(_event(content=(TEXT, structured)), scan)
    assert result.findings[0].evidence_refs == (
        "/content/0/text/notes#key#0-9",
        "/structuredContent/notes#key#0-9",
    )


async def test_image_with_clean_text_is_unsupported_not_clean() -> None:
    image = _block("image", data="AAAA", mimeType="image/png")
    result = await _evaluate(_event(content=(TEXT, image)))
    assert result.status is InspectionStatus.UNSUPPORTED
    assert result.detail is not None and "image" in result.detail


async def test_binary_resource_is_unsupported() -> None:
    blob = _block("resource", resource={"uri": "file:///a", "blob": "AAAA"})
    result = await _evaluate(_event(content=(blob,)))
    assert result.status is InspectionStatus.UNSUPPORTED
    assert result.detail == "resource blob"


@pytest.mark.parametrize("severity", ["high", "low"])
async def test_unreadable_content_beside_a_hit_is_still_unsupported(severity: str) -> None:
    """A lowered severity must not let the unread image through."""
    image = _block("image", data="AAAA", mimeType="image/png")
    scan = FakeScan(matches=(_hit(),))
    result = await _evaluate(_event(content=(TEXT, image)), scan, {"severity": severity})
    assert result.status is InspectionStatus.UNSUPPORTED
    assert result.detail is not None and "1 window(s)" in result.detail


async def test_partly_scored_text_without_hits_is_unsupported() -> None:
    result = await _evaluate(_event(), FakeScan(incomplete=True))
    assert result.status is InspectionStatus.UNSUPPORTED
    assert result.detail is not None and "limits" in result.detail


async def test_partly_scored_text_with_a_hit_is_unsupported() -> None:
    result = await _evaluate(_event(), FakeScan(matches=(_hit(),), incomplete=True))
    assert result.status is InspectionStatus.UNSUPPORTED


async def test_unscored_output_raises_so_the_runner_reports_failed() -> None:
    with pytest.raises(ScanError):
        await _evaluate(_event(), FakeScan(unscored=True))


@pytest.mark.parametrize("stage", [Stage.DISCOVERY, Stage.BEFORE_EXECUTION])
async def test_other_stages_are_not_applicable(stage: Stage) -> None:
    scan = FakeScan()
    assert await _evaluate(_event(stage), scan) == Result.not_applicable()
    assert scan.scanned == []


async def test_empty_result_is_clean() -> None:
    assert await _evaluate(_event(content=())) == Result.completed([])


@pytest.mark.parametrize("settings", [{"severity": "extreme"}, {"threshold": 0.5}])
def test_invalid_settings_are_rejected(settings: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        create(settings)


def test_manifest_declares_the_injection_classifier() -> None:
    assert MANIFEST.id == DEFENSE_ID
    assert MANIFEST.stages == frozenset({STAGE})
    assert Capability.SCAN_INJECTION in MANIFEST.required_capabilities
    assert INJECTION_RULE.startswith(DEFENSE_ID + ".")
