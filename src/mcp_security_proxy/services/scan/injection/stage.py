"""Score tool results before inspection and hold their evidence through delivery."""

from __future__ import annotations

import logging
import math
import threading
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter
from typing import Any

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
    canonical_digest,
)

from ..cache import LruCache
from ..walk import text_leaves
from .hf_scorer import HuggingFaceScorer
from .interfaces import InjectionScorer, OperatingPoint, Window

logger = logging.getLogger(__name__)
_Key = tuple[str, str, OperatingPoint]


@dataclass(frozen=True)
class InjectionStats:
    max_score: float | None
    windows_scored: int
    windows_skipped: int
    latency_ms: float


@dataclass
class _Entry:
    result: ScanResult
    stats: InjectionStats
    holders: int = 0


class InjectionStage:
    """Serialize scoring across callers. Only the event loop publishes worker results."""

    def __init__(
        self,
        scorer: InjectionScorer,
        operating_point: OperatingPoint,
        *,
        min_chars: int = 1,
        max_windows: int = 64,
        cache_entries: int = 10000,
        timeout: float = 10.0,
    ) -> None:
        if min_chars < 0 or max_windows < 0 or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("invalid injection stage limits")
        self._scorer = scorer
        self.operating_point = operating_point
        self.version = (
            f"{scorer.version}+threshold={operating_point.threshold}/{operating_point.status}"
        )
        self._min_chars = min_chars
        self._max_windows = max_windows
        self._timeout = timeout
        self._cache: LruCache[_Entry] = LruCache(cache_entries)
        self._held: dict[_Key, _Entry] = {}
        self._lock = anyio.Lock()
        self._busy = threading.Lock()

    def _key(self, value: Any) -> _Key:
        return canonical_digest(value), self._scorer.version, self.operating_point

    def _lookup(self, key: _Key) -> _Entry | None:
        return self._held.get(key) or self._cache.get(key)

    def _entry(self, value: Any) -> _Entry:
        try:
            entry = self._lookup(self._key(value))
        except Exception as exc:
            raise ScanError("invalid injection scan value") from exc
        if entry is None:
            raise ScanError("injection classifier has not scored this value")
        return entry

    def result(self, value: Any) -> ScanResult:
        return self._entry(value).result

    def stats(self, value: Any) -> InjectionStats:
        return self._entry(value).stats

    @asynccontextmanager
    async def prepared(self, values: Iterable[Any]) -> AsyncIterator[None]:
        start = perf_counter()
        entries: dict[_Key, _Entry] = {}
        listing: dict[_Key, Any] = {}
        count = 0
        try:
            with anyio.fail_after(self._timeout):
                for value in values:
                    count += 1
                    listing.setdefault(self._key(value), value)
                await self._prepare(listing, entries)
        except Exception as exc:
            logger.error(
                "injection failed values=%d error=%s",
                len(listing) - len(entries),
                type(exc).__name__,
            )

        stats = [entry.stats for entry in entries.values()]
        logger.info(
            "injection values=%d windows=%d max_score=%s ms=%.2f",
            count,
            sum(s.windows_scored for s in stats),
            max((s.max_score for s in stats if s.max_score is not None), default=None),
            (perf_counter() - start) * 1000,
        )
        for key, entry in entries.items():
            self._held.setdefault(key, entry).holders += 1
        try:
            yield
        finally:
            for key in entries:
                entry = self._held[key]
                entry.holders -= 1
                if not entry.holders:
                    del self._held[key]

    async def _prepare(self, listing: dict[_Key, Any], entries: dict[_Key, _Entry]) -> None:
        # Keep hits even if we time out waiting for another caller.
        for key in listing:
            if (entry := self._lookup(key)) is not None:
                entries[key] = entry
        if len(entries) == len(listing):
            return
        async with self._lock:
            for key, value in listing.items():
                if key in entries:
                    continue
                # Another request may have filled the cache while we waited.
                entry = self._lookup(key)
                if entry is None:
                    if self._busy.locked():
                        logger.error("injection busy values=%d", len(listing) - len(entries))
                        return
                    try:
                        entry = await anyio.to_thread.run_sync(
                            self._run, value, abandon_on_cancel=True
                        )
                    except Exception as exc:
                        logger.error("injection failed values=1 error=%s", type(exc).__name__)
                        continue
                    self._cache.put(key, entry)
                entries[key] = entry

    def _run(self, value: Any) -> _Entry:
        # A cancelled worker may start late or outlive the async lock.
        if not self._busy.acquire(blocking=False):
            raise RuntimeError("scorer still busy")
        try:
            return self._score(value)
        finally:
            self._busy.release()

    def _score(self, value: Any) -> _Entry:
        start = perf_counter()
        spans: list[tuple[str, Window]] = []
        texts: list[str] = []
        skipped = 0
        for leaf in text_leaves(value):
            if leaf.in_key or len(leaf.text) < self._min_chars or not leaf.text.strip():
                continue
            windows = self._scorer.windows(leaf.text)
            _check_coverage(windows, len(leaf.text))
            remaining = self._max_windows - len(texts)
            skipped += max(0, len(windows) - remaining)
            for w in windows[:remaining]:
                spans.append((leaf.pointer, w))
                texts.append(leaf.text[w.start : w.end])
        scores = self._scorer.score(texts) if texts else []
        if len(scores) != len(texts) or not all(0 <= x <= 1 for x in scores):
            raise ValueError("invalid injection scores")
        matches = tuple(
            ScanMatch(
                detector=Detector.INJECTION,
                kind=MatchKind.INJECTED_TEXT,
                pointer=pointer,
                span=(w.start, w.end),
                score=score,
                confidence=Confidence.MEDIUM,
                stage=ScanStage.CLASSIFIER,
                label="above_threshold",
            )
            for (pointer, w), score in zip(spans, scores, strict=True)
            if score >= self.operating_point.threshold
        )
        return _Entry(
            ScanResult(matches, self.version, complete=not skipped),
            InjectionStats(
                max(scores, default=None), len(scores), skipped, (perf_counter() - start) * 1000
            ),
        )


def _check_coverage(windows: list[Window], length: int) -> None:
    """A broken scorer must not turn gaps into a complete, clean result."""
    covered = 0
    for window in windows:
        if not 0 <= window.start <= covered or not window.start < window.end <= length:
            raise ValueError("invalid injection window")
        covered = max(covered, window.end)
    if covered != length:
        raise ValueError("incomplete injection windows")


def load_injection_classifier(
    model_dir: Path,
    operating_point: OperatingPoint,
    *,
    name: str | None = None,
    device: str = "cpu",
    threads: int = 1,
    overlap: int = 64,
    batch_size: int = 4,
    min_chars: int = 1,
    max_windows: int = 64,
    cache_entries: int = 10000,
    timeout: float = 10.0,
) -> InjectionStage:
    """Use the directory basename as detector name unless explicitly supplied."""
    scorer = HuggingFaceScorer(
        model_dir,
        name or model_dir.name,
        device=device,
        threads=threads,
        overlap=overlap,
        batch_size=batch_size,
    )
    return InjectionStage(
        scorer,
        operating_point,
        min_chars=min_chars,
        max_windows=max_windows,
        cache_entries=cache_entries,
        timeout=timeout,
    )
