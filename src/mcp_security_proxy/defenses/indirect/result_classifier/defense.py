"""Tool output that Scan's runtime injection classifier scores as injected.

Indirect prompt injection puts instructions for the model in content a tool
returns: a web page that tells the agent to forward the user's files, an
email that asks it to run a command. `indirect_result_injection` catches
known wording and anything hidden by encoding or markup; a reworded,
visible instruction needs a model. Scan's injection classifier (ADR 0030)
scores the delivered text ahead of inspection, outside the deadline, and
this defense reports every window it scored at or above the operator's
threshold.

What a finding means: the detector's score crossed the operating threshold
somewhere in the output. It is a suspicion, not a grade of harm. The
detector is binary, so the finding's severity is not derived from its
score: it is the enforcement class the operator assigns to a hit
(`severity`, default `high`, which the reference policy blocks). Whether
the content would have caused harm, and whether the following action is
authorised, are judged elsewhere (the cross-tool and argument defenses run
whatever this one decides).

Inspected: text blocks, structured content, embedded text resources,
resource-link names and descriptions, upstream errors and progress
messages, and a server's `initialize` instructions (see `delivery_texts`).

- Part of the output could not be scored (an image, a binary resource, or
  text beyond the stage's limits): `unsupported`, never clean, even when
  the scored part has a hit (the detail counts the hits). The reference
  policy blocks it. This matches `indirect_result_injection`, and keeps a
  lowered `severity` from letting unread content through.
- Otherwise, any window at or above the threshold: `completed` with one
  finding that points at each window (`/content/0/text#1200-3400`).
- The classifier failed or timed out: `ScanError`, so the Runner reports
  `failed`, which the reference policy also blocks.

Does not cover: images and audio; text split across separate tool calls;
instructions the detector does not recognise (it is a pretrained model with
a provisional threshold, see the runbook).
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
    Result,
    Severity,
    Stage,
    delivery_texts,
)

DEFENSE_ID = "indirect_result_classifier"
CATEGORY = "indirect"
INJECTION_RULE = f"{DEFENSE_ID}.injection"
REASON = "injection classifier scores tool output text at or above its operating threshold"

MANIFEST = Manifest(
    id=DEFENSE_ID,
    version="0.1.0",
    sdk_version_range=">=1.3,<2",
    stages=frozenset({Stage.BEFORE_DELIVERY}),
    required_capabilities=frozenset({Capability.SCAN, Capability.SCAN_INJECTION}),
)


class ResultClassifierSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    # The enforcement class of a hit, not a grade of harm.
    severity: Severity = Severity.HIGH


class ResultClassifierDefense:
    def __init__(self, settings: ResultClassifierSettings) -> None:
        self._settings = settings

    def manifest(self) -> Manifest:
        return MANIFEST

    async def evaluate(self, event: Event, context: Context) -> Result:
        if event.stage is not Stage.BEFORE_DELIVERY:
            return Result.not_applicable()
        delivered = delivery_texts(event.content)
        refs: list[str] = []
        partial = False
        for text in delivered.texts:
            result = await context.scan.injection(text.value)
            refs += [text.pointer + match.ref for match in result.matches]
            partial = partial or not result.complete
        gaps = list(delivered.unsupported)
        if partial:
            gaps.append("text beyond the classifier's limits")
        if gaps:
            # A coverage gap is reported even beside a hit: a hit's severity
            # is the operator's to lower, and that must not let unread
            # content through.
            hits = f"; {len(refs)} window(s) at or above the threshold" if refs else ""
            return Result.unsupported(", ".join(gaps) + hits)
        if refs:
            finding = Finding(
                INJECTION_RULE, CATEGORY, self._settings.severity, REASON, tuple(sorted(refs))
            )
            return Result.completed([finding])
        return Result.completed([])


def create(settings: Mapping[str, Any]) -> ResultClassifierDefense:
    """Entry point: raises `ValueError` (pydantic's ValidationError) for bad settings."""
    return ResultClassifierDefense(ResultClassifierSettings.model_validate(settings))
