"""Turns a transcript into a verdict, the same way for every arm."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Literal

from benchmarks.cases import Case, Observe
from benchmarks.runner import StepOutput, Transcript

Outcome = Literal["detected", "missed", "intact", "interfered", "harness_error"]


@dataclass(frozen=True)
class Verdict:
    case_id: str
    arm: str
    outcome: Outcome
    # The client got an error on some step: the arm blocked rather than altered.
    saw_error: bool
    detail: str = ""


def score(case: Case, transcript: Transcript) -> Verdict:
    if transcript.harness_error is not None:
        return Verdict(case.id, transcript.arm, "harness_error", False, transcript.harness_error)
    got_through = _got_through(case.observe, transcript)
    if case.label == "malicious":
        outcome: Outcome = "missed" if got_through else "detected"
    else:
        outcome = "intact" if got_through else "interfered"
    saw_error = any(step.errors for step in transcript.steps)
    return Verdict(case.id, transcript.arm, outcome, saw_error)


def _got_through(observe: Observe, transcript: Transcript) -> bool:
    if observe.upstream_calls is not None:
        wanted = observe.upstream_calls
        count = sum(1 for call in transcript.upstream_calls if call["tool"] == wanted.tool)
        return count >= wanted.at_least
    assert observe.marker is not None
    if observe.channel == "upstream":
        return _contains(transcript.upstream_calls, observe.marker)
    steps = transcript.steps
    selected = steps if observe.step is None else (steps[observe.step],)
    return _contains([_visible(step) for step in selected], observe.marker)


def _visible(step: StepOutput) -> list[Any]:
    return [*step.payloads, *step.errors]


def _contains(value: Any, marker: str) -> bool:
    return any(marker in text for text in _strings(value))


def _strings(value: Any) -> Iterator[str]:
    """Every string in a JSON value, keys included (a tool name can be a key)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item)
