"""Runtime injection stage contracts without the classifier extra."""

import logging
import threading
from collections.abc import Sequence

import pytest

from mcp_security_proxy.sdk import Confidence, Detector, MatchKind, ScanError, ScanStage
from mcp_security_proxy.services.scan.injection import (
    InjectionStage,
    OperatingPoint,
    ThresholdStatus,
    Window,
)


class FakeScorer:
    version = "fake"

    def __init__(self):
        self.calls = []

    def windows(self, text: str) -> list[Window]:
        return [Window(i, min(i + 4, len(text))) for i in range(0, len(text), 4)]

    def score(self, texts: Sequence[str]) -> list[float]:
        self.calls.append(list(texts))
        return [0.5 if t == "flag" else 0.1 for t in texts]


POINT = OperatingPoint(0.5)


async def test_windows_pointers_and_inclusive_threshold(caplog):
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT)
    value = {"a~/b": [None, {"flag": "flagflag"}], "flag": "safe"}
    with caplog.at_level(logging.INFO):
        async with stage.prepared(["safeflag", value]):
            result = stage.result("safeflag")
            assert result.version == stage.version == "fake+threshold=0.5/provisional"
            assert result.complete
            (match,) = result.matches
            assert match.pointer == "" and match.span == (4, 8)
            assert match.score == 0.5 and match.confidence == Confidence.MEDIUM
            assert match.label == "above_threshold"
            assert match.stage == ScanStage.CLASSIFIER
            assert match.detector == Detector.INJECTION
            assert match.kind == MatchKind.INJECTED_TEXT
            assert [m.ref for m in stage.result(value).matches] == [
                "/a~0~1b/1/flag#0-4",
                "/a~0~1b/1/flag#4-8",
            ]
    assert scorer.calls == [["safe", "flag"], ["flag", "flag", "safe"]]
    assert "values=2 windows=5 max_score=0.5 ms=" in caplog.text
    assert "flag" not in caplog.text


async def test_limit_is_per_value_and_keeps_partial_evidence():
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT, max_windows=2)
    value = ["flag", "safeflag", "flag"]
    async with stage.prepared([value, "flag"]):
        assert not stage.result(value).complete
        assert [m.ref for m in stage.result(value).matches] == ["/0#0-4"]
        assert stage.result("flag").complete
        stats = stage.stats(value)
        assert stats.windows_scored == stats.windows_skipped == 2
        assert stats.max_score == 0.5 and stats.latency_ms >= 0
    assert scorer.calls == [["flag", "safe"], ["flag"]]


async def test_keys_and_ignored_leaves_do_not_use_budget():
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT, min_chars=3)
    value = {"flag": ["", "x", "  \t\n", False, 2]}
    async with stage.prepared([value]):
        assert stage.result(value).complete and not stage.result(value).matches
        assert stage.stats(value).max_score is None
    assert not scorer.calls


async def test_canonical_cache_and_held_entries():
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT, cache_entries=1)
    a = {"x": "flag", "y": None}
    b = {"y": None, "x": "flag"}
    with pytest.raises(ScanError):
        stage.result(a)
    async with stage.prepared([a, b]):
        pass
    async with stage.prepared([b, "safe"]):
        async with stage.prepared([a, "next"]):
            assert stage.result(b).matches
        assert stage.result(a).matches
        assert not stage.result("safe").matches
    with pytest.raises(ScanError):
        stage.result(a)
    assert scorer.calls == [["flag"], ["safe"], ["next"]]


async def test_error_is_contained_and_logs_only_type(caplog):
    class Broken(FakeScorer):
        def score(self, texts):
            if "oops" in texts:
                raise ArithmeticError("oops")
            return super().score(texts)

    stage = InjectionStage(Broken(), POINT)
    async with stage.prepared(["oops", "flag"]):
        with pytest.raises(ScanError):
            stage.result("oops")
        assert stage.result("flag").matches
    assert "ArithmeticError" in caplog.text and "oops" not in caplog.text


@pytest.mark.parametrize("scores", [[], [float("nan")], [-0.01], [1.01], [0, 1]])
async def test_invalid_scores_are_unknown(scores):
    class Broken(FakeScorer):
        def score(self, texts):
            return scores

    stage = InjectionStage(Broken(), POINT)
    async with stage.prepared(["flag"]):
        with pytest.raises(ScanError):
            stage.result("flag")


async def test_timeout_leaves_worker_busy_and_discards_late_result():
    release = threading.Event()
    started = threading.Event()

    class Slow(FakeScorer):
        def score(self, texts):
            self.calls.append(list(texts))
            started.set()
            release.wait(5)
            return [1.0]

    scorer = Slow()
    stage = InjectionStage(scorer, POINT, timeout=0.1)
    try:
        async with stage.prepared(["flag", "safe"]):
            assert started.is_set()
            for text in ("flag", "safe"):
                with pytest.raises(ScanError):
                    stage.result(text)
        async with stage.prepared(["next"]):
            with pytest.raises(ScanError):
                stage.result("next")
        assert scorer.calls == [["flag"]]
    finally:
        release.set()


@pytest.mark.parametrize("threshold", [-1, 0, 1, 2, float("nan")])
def test_operating_point(threshold):
    with pytest.raises(ValueError):
        OperatingPoint(threshold)
    assert POINT.status is ThresholdStatus.PROVISIONAL


@pytest.mark.parametrize("windows", [[], [Window(1, 4)], [Window(0, 3)], [Window(0, 5)]])
async def test_broken_window_coverage_is_unknown(windows):
    class Broken(FakeScorer):
        def windows(self, text):
            return windows

    stage = InjectionStage(Broken(), POINT)
    async with stage.prepared(["flag"]):
        with pytest.raises(ScanError):
            stage.result("flag")


async def test_zero_cache_holds_results_only_inside_block():
    stage = InjectionStage(FakeScorer(), POINT, cache_entries=0)
    async with stage.prepared(["x"]):
        assert stage.stats("x").windows_scored == 1
    with pytest.raises(ScanError):
        stage.result("x")
