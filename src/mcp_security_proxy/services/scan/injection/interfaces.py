"""Contracts of Scan's runtime injection classifier stage (SDK 1.3).

Three replaceable parts, so a pretrained detector can later be swapped for
our own runtime classifier without touching the stage, the defense or the
proxy:

- `InjectionScorer`: one model. It splits a text into windows it can read
  and scores each window. Nothing else in the stage knows about tokens.
- `InjectionClassifier`: the stage. It scores every string in the values
  it is given ahead of inspection, outside the defense deadline, caches the
  scores, and serves `ScanView.injection` from the cache.
- `OperatingPoint`: the threshold the stage compares scores with, and
  whether it is provisional or validated.

The stage never decides: it reports chunks at or above the threshold, and
the defense and the operator's policy decide what they mean.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol

from mcp_security_proxy.sdk import ScanResult


class ThresholdStatus(StrEnum):
    """How much evidence stands behind an operating threshold.

    `provisional`: chosen from development screening only; its false-alarm
    rate on real tool output is unknown. `validated`: fitted and confirmed on
    held-out data for this exact scorer version. Logged at startup and
    recorded in every audit entry.
    """

    PROVISIONAL = "provisional"
    VALIDATED = "validated"


@dataclass(frozen=True)
class OperatingPoint:
    threshold: float
    status: ThresholdStatus = ThresholdStatus.PROVISIONAL

    def __post_init__(self) -> None:
        if not 0.0 < self.threshold < 1.0:
            raise ValueError("threshold must be between 0 and 1, exclusive")


@dataclass(frozen=True)
class Window:
    """A character range `[start, end)` of the scored text."""

    start: int
    end: int


class InjectionScorer(Protocol):
    """One detector model. Implementations are synchronous and CPU-bound; the
    stage runs them in a worker thread, one call at a time."""

    @property
    def version(self) -> str:
        """Identifies the model, its pinned revision and file digests."""
        ...

    def windows(self, text: str) -> list[Window]:
        """The windows that cover `text`, in order, each within the model's
        input length, overlapping as the scorer needs. Empty for empty text."""
        ...

    def score(self, texts: Sequence[str]) -> list[float]:
        """The injection score of each text, in `[0, 1]`, same order. Raises
        on any failure; never returns a partial list."""
        ...


class InjectionClassifier(Protocol):
    """The stage. `prepared` scores ahead of inspection and never raises;
    `result` reads what it stored."""

    @property
    def version(self) -> str:
        """Scorer version plus the operating point, for audit records."""
        ...

    @property
    def operating_point(self) -> OperatingPoint: ...

    def prepared(self, values: Iterable[Any]) -> AbstractAsyncContextManager[None]:
        """Score string leaves, including mapping keys, in document order.
        Values are identified by canonical_digest, so a frozen mapping and
        an equal dict share evidence. Keep results readable until block exit.
        Scoring failures and timeouts leave the affected value unscored."""
        ...

    def result(self, value: Any) -> ScanResult:
        """Report INJECTION / INJECTED_TEXT matches at the CLASSIFIER stage.
        A pack at or above threshold reports its score for every member with
        that leaf's pointer and full scanned span. Long leaves report each
        qualifying window's own span. Mapping keys set in_key=True.
        Per-value character and window limits and the shared call budget
        set complete=False when text is skipped. Unscored failures raise
        ScanError."""
        ...
