"""Scan's result stage: mark suspicious tool results before they are inspected.

`prepare` scores a result's texts in a worker thread, before the proxy takes
the task lock and outside the defense deadline. `result` only reads what was
stored. A text that was not scored raises `ScanError`: unknown, never clean.

A text is split into overlapping windows and its score is the highest window's.
Scoring stops at the first batch that holds a suspicious window, since more
windows cannot change the answer. One result is scored at a time; waiting for
the model and using it share one `timeout`, after which the result's remaining
texts stay unscored. A batch cannot be interrupted, so an abandoned one runs to
its end, and the next result waits for it within its own timeout.

The cache is keyed by the text's SHA-256 and holds one boolean per text, never
content.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import threading
from collections.abc import Iterable, Sequence
from typing import Any, Protocol

import anyio
import anyio.to_thread

from mcp_security_proxy.sdk import (
    Confidence,
    Detector,
    MatchKind,
    ScanError,
    ScanMatch,
    ScanResult,
    ScanStage,
    thaw,
)
from mcp_security_proxy.services.scan.cache import LruCache
from mcp_security_proxy.services.scan.results.blobs import without_blobs
from mcp_security_proxy.services.scan.results.checkpoints import ResultCheckpoint

logger = logging.getLogger(__name__)

DEFAULT_CACHE_ENTRIES = 10_000
DEFAULT_TIMEOUT_SECONDS = 2.0
SUSPICIOUS = "suspicious"
_BATCH = 4  # windows; more make an abandoned call hold the model for longer
_POLL_SECONDS = 0.01

Window = Sequence[int]  # token ids


class WindowScorer(Protocol):
    """Blocking; the stage calls it in a worker thread, one call at a time."""

    def windows(self, text: str) -> list[list[int]]: ...

    def margins(self, windows: Sequence[Window]) -> list[float]:
        """log(P(injection) / P(safe)) for each window."""
        ...


class ResultClassifier:
    def __init__(
        self,
        scorer: WindowScorer,
        checkpoint: ResultCheckpoint,
        *,
        cache_entries: int = DEFAULT_CACHE_ENTRIES,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self._scorer = scorer
        self._cut = checkpoint.suspicious
        self._cache: LruCache[bool] = LruCache(cache_entries)
        self._lock = anyio.Lock()
        self._timeout = timeout
        self._busy = threading.Event()
        self.version = f"results-{checkpoint.name}"

    async def prepare(self, values: Iterable[Any]) -> None:
        """Score the values not scored yet. Never raises for a scoring
        failure: it is logged and the value stays unscored."""
        texts = {_digest(text): text for text in map(_as_text, values)}
        if all(self._cache.get(digest) is not None for digest in texts):
            return
        with anyio.move_on_after(self._timeout) as limit:
            async with self._lock:
                for digest, text in texts.items():
                    if self._cache.get(digest) is None:
                        await self._score(digest, text)
        if limit.cancelled_caught:
            logger.warning("result classifier timed out; a tool result stays unscored")

    def result(self, value: Any) -> ScanResult:
        suspicious = self._cache.get(_digest(_as_text(value)))
        if suspicious is None:
            raise ScanError("the result classifier has not scored this text")
        return ScanResult((_MATCH,) if suspicious else (), self.version)

    async def _score(self, digest: str, text: str) -> None:
        while self._busy.is_set():  # an abandoned batch is still running
            await anyio.sleep(_POLL_SECONDS)
        try:
            self._cache.put(digest, await self._is_suspicious(text))
        except Exception as exc:
            # The message may quote content; log the type only.
            logger.error("result classifier failed: %s", type(exc))

    async def _is_suspicious(self, text: str) -> bool:
        windows = await self._in_worker(lambda: self._scorer.windows(without_blobs(text)))
        for start in range(0, len(windows), _BATCH):
            batch = windows[start : start + _BATCH]
            margins = await self._in_worker(lambda batch=batch: self._scorer.margins(batch))
            if len(margins) != len(batch) or any(map(math.isnan, margins)):
                raise ValueError("the scorer returned no usable score for a window")
            if max(margins) > self._cut:
                return True
        return False

    async def _in_worker(self, work: Any) -> Any:
        def run() -> Any:
            # Set here, not before the await: a call cancelled before its
            # thread starts would otherwise leave the stage busy for good.
            self._busy.set()
            try:
                return work()
            finally:
                self._busy.clear()

        return await anyio.to_thread.run_sync(run, abandon_on_cancel=True)


# The model reads the text as a whole and does not say where the evidence is.
_MATCH = ScanMatch(
    detector=Detector.INJECTION,
    kind=MatchKind.INJECTED_TEXT,
    pointer="",
    span=(0, 0),
    confidence=Confidence.LOW,
    stage=ScanStage.CLASSIFIER,
    label=SUSPICIOUS,
)


def _as_text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(thaw(value), ensure_ascii=False)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
