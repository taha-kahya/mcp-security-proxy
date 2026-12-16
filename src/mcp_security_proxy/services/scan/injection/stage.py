"""Score tool results before inspection and hold their evidence through delivery."""

from __future__ import annotations

import logging
import math
import threading
from collections.abc import AsyncIterator, Iterable, Iterator
from contextlib import asynccontextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from itertools import islice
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
from ..walk import TextLeaf, text_leaves
from .hf_scorer import HuggingFaceScorer
from .interfaces import InjectionScorer, OperatingPoint, Window

logger = logging.getLogger(__name__)
# Fallback for scorers without a declared batch size.
_DEFAULT_SCORE_CHUNK = 4
_Key = tuple[str, str, OperatingPoint]


@dataclass(frozen=True)
class InjectionStats:
    """Counts packs and individual windows. Skipped units are a lower bound."""

    max_score: float | None
    windows_scored: int
    windows_skipped: int
    latency_ms: float


@dataclass
class _Entry:
    result: ScanResult
    stats: InjectionStats
    holders: int = 0
    call_only: bool = False


@dataclass
class _Budget:
    remaining: int


@dataclass
class _Unit:
    text: str
    spans: list[tuple[TextLeaf, Window]]


def _check_cancel(cancel: threading.Event) -> None:
    if cancel.is_set():
        raise RuntimeError("injection scoring abandoned")


class InjectionStage:
    """Serialize scoring across callers. Only the event loop publishes worker results."""

    def __init__(
        self,
        scorer: InjectionScorer,
        operating_point: OperatingPoint,
        *,
        min_chars: int = 1,
        max_windows: int = 64,
        pack_chars: int = 1_000,
        max_chars: int = 1_000_000,
        max_windows_per_call: int = 256,
        cache_entries: int = 10000,
        timeout: float = 10.0,
    ) -> None:
        if (
            min(min_chars, max_windows, max_chars, max_windows_per_call) < 0
            or pack_chars < 1
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("invalid injection stage limits")
        self._scorer = scorer
        self.operating_point = operating_point
        self.version = (
            f"{scorer.version}+threshold={operating_point.threshold}/{operating_point.status}"
        )
        self._min_chars = min_chars
        self._max_windows = max_windows
        self._pack_chars = pack_chars
        self._max_chars = max_chars
        self._max_windows_per_call = max_windows_per_call
        self._current: ContextVar[dict[_Key, _Entry] | None] = ContextVar("current", default=None)
        self._timeout = timeout
        self._cache: LruCache[_Entry] = LruCache(cache_entries)
        self._held: dict[_Key, _Entry] = {}
        self._lock = anyio.Lock()
        self._worker_lock = threading.Lock()
        self._busy: anyio.Event | None = None

    def _key(self, value: Any) -> _Key:
        return canonical_digest(value), self._scorer.version, self.operating_point

    def _lookup(self, key: _Key) -> _Entry | None:
        return self._held.get(key) or self._cache.get(key)

    def _entry(self, value: Any) -> _Entry:
        try:
            key = self._key(value)
            entry = (self._current.get() or {}).get(key) or self._lookup(key)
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
                    try:
                        key = self._key(value)
                    except Exception as exc:
                        # Left unscored: `result` raises ScanError for it.
                        logger.error("injection failed values=1 error=%s", type(exc).__name__)
                        continue
                    listing.setdefault(key, value)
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
        # Call-limited results must neither poison the cache nor mask a more
        # complete result prepared concurrently for another request.
        token = self._current.set({**(self._current.get() or {}), **entries})
        for key, entry in entries.items():
            if entry.call_only:
                continue
            self._held.setdefault(key, entry).holders += 1
        try:
            yield
        finally:
            self._current.reset(token)
            for key, entry in entries.items():
                if entry.call_only:
                    continue
                entry = self._held[key]
                entry.holders -= 1
                if not entry.holders:
                    del self._held[key]

    async def _prepare(self, listing: dict[_Key, Any], entries: dict[_Key, _Entry]) -> None:
        budget = _Budget(self._max_windows_per_call)
        # Keep hits even if we time out waiting for another caller.
        for key in listing:
            if (entry := self._lookup(key)) is not None:
                entries[key] = entry
        if len(entries) == len(listing):
            return
        # Reserve 10% of the deadline (up to 50 ms) for a useful batch.
        cutoff = anyio.current_effective_deadline() - min(0.05, self._timeout / 10)
        with anyio.move_on_at(cutoff) as waiting:
            await self._lock.acquire()
        if waiting.cancelled_caught:
            logger.error("injection busy values=%d", len(listing) - len(entries))
            return
        failed = 0
        try:
            for key, value in listing.items():
                if key in entries:
                    continue
                # Another request may have filled the cache while we waited.
                entry = self._lookup(key)
                if entry is None:
                    if not budget.remaining:
                        entries[key] = _Entry(
                            ScanResult((), self.version, complete=False),
                            InjectionStats(None, 0, 1, 0.0),
                            call_only=True,
                        )
                        continue
                    call_limited = budget.remaining < self._max_windows
                    try:
                        entry = await self._dispatch(value, budget, cutoff)
                    except Exception as exc:
                        logger.error("injection failed values=1 error=%s", type(exc).__name__)
                        failed += 1
                        continue
                    if entry is None:
                        logger.error(
                            "injection busy values=%d", len(listing) - len(entries) - failed
                        )
                        return
                    if call_limited and not entry.result.complete:
                        entry.call_only = True
                    else:
                        self._cache.put(key, entry)
                entries[key] = entry
        finally:
            self._lock.release()

    async def _dispatch(self, value: Any, budget: _Budget, cutoff: float) -> _Entry | None:
        cancel = threading.Event()
        while anyio.current_time() < cutoff:
            with self._worker_lock:
                busy = self._busy
            if busy is not None:
                # An abandoned batch can outlive the async lock.
                with anyio.move_on_at(cutoff):
                    await busy.wait()
                continue
            done = anyio.Event()
            try:
                entry = await anyio.to_thread.run_sync(
                    self._run, value, budget, cancel, done, abandon_on_cancel=True
                )
            except BaseException:
                # Serialize cancellation with the worker's check and claim.
                with self._worker_lock:
                    cancel.set()
                raise
            if entry is not None:
                return entry
            # Lost the claim. Retry this value within the original deadline.
        return None

    def _run(
        self, value: Any, budget: _Budget, cancel: threading.Event, done: anyio.Event
    ) -> _Entry | None:
        with self._worker_lock:
            _check_cancel(cancel)
            if self._busy is not None:
                return None
            self._busy = done
        try:
            return self._score(value, budget, cancel)
        finally:
            with self._worker_lock:
                self._busy = None
            # Only an abandoned worker can have a waiter.
            if cancel.is_set():
                # The loop may already be gone at shutdown; nobody waits then.
                with suppress(RuntimeError):
                    anyio.from_thread.run_sync(done.set)

    def _append(self, pack: _Unit, leaf: TextLeaf, text: str) -> bool:
        if len(pack.text) + 1 + len(text) > self._pack_chars:
            return False
        candidate = pack.text + "\n" + text
        windows = list(islice(self._windows(candidate), 2))
        if len(windows) != 1:
            return False
        if windows[0] != Window(0, len(candidate)):
            raise ValueError("invalid injection pack coverage")
        pack.text = candidate
        pack.spans.append((leaf, Window(0, len(text))))
        return True

    def _units(self, value: Any, limit: int, cancel: threading.Event) -> tuple[list[_Unit], int]:
        units: list[_Unit] = []
        pack: _Unit | None = None
        remaining = self._max_chars
        skipped = 0
        clipped = False
        for leaf in text_leaves(value):
            _check_cancel(cancel)
            if not leaf.text:
                continue
            if not remaining:
                clipped = True
                break
            text = leaf.text[:remaining]
            remaining -= len(text)
            clipped = len(text) < len(leaf.text)
            if len(text) < self._min_chars or not text.strip():
                continue
            if pack is not None and self._append(pack, leaf, text):
                continue
            if len(units) >= limit:
                return units, skipped + 1

            # A multi-window leaf never shares a unit, even at its tail.
            pack = None
            covered = 0
            for window in self._windows(text):
                _check_cancel(cancel)
                if not 0 <= window.start <= covered or not covered < window.end <= len(text):
                    raise ValueError("invalid injection window")
                covered = window.end
                unit = _Unit(text[window.start : window.end], [(leaf, window)])
                units.append(unit)
                if window.start == 0 and covered == len(text) and len(text) < self._pack_chars:
                    pack = unit
                if len(units) == limit and covered < len(text):
                    skipped += 1
                    break
            else:
                if covered != len(text):
                    raise ValueError("incomplete injection windows")
        # A character cutoff can fall inside an already skipped window.
        return units, max(skipped, int(clipped))

    def _windows(self, text: str) -> Iterator[Window]:
        # Prefer streaming when available, retaining the list-only scorer contract.
        stream = getattr(self._scorer, "iter_windows", self._scorer.windows)
        return iter(stream(text))

    def _score(self, value: Any, budget: _Budget, cancel: threading.Event) -> _Entry:
        start = perf_counter()
        units, skipped = self._units(value, min(self._max_windows, budget.remaining), cancel)
        texts = [unit.text for unit in units]
        # Failed score calls also consume their allocation.
        budget.remaining -= len(texts)
        scores: list[float] = []
        batch_size = getattr(self._scorer, "batch_size", _DEFAULT_SCORE_CHUNK)
        for i in range(0, len(texts), batch_size):
            _check_cancel(cancel)
            scores += self._scorer.score(texts[i : i + batch_size])
        if len(scores) != len(texts) or not all(0 <= x <= 1 for x in scores):
            raise ValueError("invalid injection scores")
        matches = tuple(
            ScanMatch(
                detector=Detector.INJECTION,
                kind=MatchKind.INJECTED_TEXT,
                pointer=leaf.pointer,
                in_key=leaf.in_key,
                span=(w.start, w.end),
                score=score,
                confidence=Confidence.MEDIUM,
                stage=ScanStage.CLASSIFIER,
                label="above_threshold",
            )
            for unit, score in zip(units, scores, strict=True)
            if score >= self.operating_point.threshold
            for leaf, w in unit.spans
        )
        return _Entry(
            ScanResult(matches, self.version, complete=not skipped),
            InjectionStats(
                max(scores, default=None), len(scores), skipped, (perf_counter() - start) * 1000
            ),
        )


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
    pack_chars: int = 1_000,
    max_chars: int = 1_000_000,
    max_windows_per_call: int = 256,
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
        max_windows_per_call=max_windows_per_call,
        max_chars=max_chars,
        pack_chars=pack_chars,
        cache_entries=cache_entries,
        timeout=timeout,
    )
