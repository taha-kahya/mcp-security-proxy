"""Runtime injection stage contracts without the classifier extra."""

import logging
import threading
from collections.abc import Sequence
from types import MappingProxyType
from unittest.mock import patch

import anyio
import pytest

from mcp_security_proxy.sdk import Confidence, Detector, MatchKind, ScanError, ScanStage
from mcp_security_proxy.services.scan.injection import (
    InjectionStage,
    OperatingPoint,
    ThresholdStatus,
    Window,
    bundles,
)
from mcp_security_proxy.services.scan.injection.stage import _Budget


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
                "/a~0~1b/1/flag#key#0-4",
                "/a~0~1b/1/flag#0-4",
                "/a~0~1b/1/flag#4-8",
                "/flag#key#0-4",
            ]
    # Each value is scored in calls of at most four windows.
    assert scorer.calls == [
        ["safe", "flag"],
        ["a~/b", "flag", "flag", "flag"],
        ["flag", "safe"],
    ]
    assert "values=2 windows=8 max_score=0.5 ms=" in caplog.text
    assert "flag" not in caplog.text


async def test_scoring_uses_the_declared_batch_size():
    class BatchedScorer(FakeScorer):
        batch_size = 8

    scorer = BatchedScorer()
    stage = InjectionStage(scorer, POINT)
    value = "safe" * 8 + "flag"
    async with stage.prepared([value]):
        assert stage.result(value).complete
    assert scorer.calls == [["safe"] * 8, ["flag"]]


def test_pre_cancelled_worker_skips_tokenization():
    cancel = threading.Event()
    cancel.set()
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT)
    with patch.object(scorer, "windows") as windows:
        with pytest.raises(RuntimeError, match="injection scoring abandoned"):
            stage._score("flag", _Budget(8), cancel)
        windows.assert_not_called()
    assert scorer.calls == []


def test_cancellation_during_windowing_stops_before_the_next_window():
    cancel = threading.Event()

    class CancellingScorer(FakeScorer):
        def iter_windows(self, text):
            cancel.set()
            yield Window(0, 4)
            pytest.fail("requested another window after cancellation")

    scorer = CancellingScorer()
    stage = InjectionStage(scorer, POINT)
    with pytest.raises(RuntimeError, match="injection scoring abandoned"):
        stage._score("safeflag", _Budget(8), cancel)
    assert scorer.calls == []


def test_insufficient_temp_space_rejects_bundle(tmp_path):
    bundle = bundles.BUNDLES["wolf-defender-v2.2"]
    for name in bundle.files:
        (tmp_path / name).write_bytes(b"x")
    with patch.object(bundles.shutil, "disk_usage") as usage:
        usage.return_value.free = len(bundle.files) - 1
        with pytest.raises(bundles.InjectionLoadError, match="TMPDIR"):
            bundles._check_temp_space(tmp_path, bundle)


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


async def test_key_match_and_ignored_leaves():
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT, min_chars=3)
    value = {"flag": ["", "x", "  \t\n", False, 2]}
    async with stage.prepared([value]):
        assert stage.result(value).complete
        (match,) = stage.result(value).matches
        assert match.in_key and match.ref == "/flag#key#0-4"
    assert scorer.calls == [["flag"]]


async def test_canonical_cache_and_held_entries():
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT, cache_entries=1)
    a = {"x": "flag", "y": None}
    b = MappingProxyType({"y": None, "x": "flag"})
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
    assert scorer.calls == [["x", "flag", "y"], ["safe"], ["next"]]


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


async def test_late_cancelled_worker_cannot_claim_scorer_before_next_value(monkeypatch):
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT)
    run = stage._run
    cancelled = threading.Event()
    cancelled.set()
    late_done = anyio.Event()
    is_set = cancelled.is_set

    def check_before_claim():
        assert stage._busy is None
        return is_set()

    monkeypatch.setattr(cancelled, "is_set", check_before_claim)

    def interleave(value, budget, cancel, done):
        # Start the abandoned worker between the availability check and claim.
        with pytest.raises(RuntimeError, match="injection scoring abandoned"):
            run("old", _Budget(8), cancelled, late_done)
        return run(value, budget, cancel, done)

    monkeypatch.setattr(stage, "_run", interleave)
    async with stage.prepared(["flag"]):
        assert stage.result("flag").matches
    assert scorer.calls == [["flag"]]


async def test_lost_scorer_claim_retries_the_same_value(monkeypatch):
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT)
    run = stage._run
    other = anyio.Event()
    attempts = []

    def contend(value, budget, cancel, done):
        attempts.append(value)
        if len(attempts) == 1:
            with patch.object(stage, "_busy", other):
                return run(value, budget, cancel, done)
        return run(value, budget, cancel, done)

    monkeypatch.setattr(stage, "_run", contend)
    async with stage.prepared(["flag"]):
        assert stage.result("flag").matches
    assert attempts == ["flag", "flag"]
    assert scorer.calls == [["flag"]]


async def test_short_remaining_deadline_skips_dispatch_even_when_idle(caplog):
    stage = InjectionStage(FakeScorer(), POINT)
    # Only 5 ms remain on the caller's deadline, below the 50 ms reserve.
    with (
        patch.object(
            anyio, "current_effective_deadline", return_value=anyio.current_time() + 0.005
        ),
        patch.object(anyio.to_thread, "run_sync") as dispatch,
    ):
        async with stage.prepared(["flag"]):
            with pytest.raises(ScanError):
                stage.result("flag")
        dispatch.assert_not_called()
    assert "injection busy values=1" in caplog.text


async def test_timeout_leaves_worker_busy_and_discards_late_result(caplog):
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
        caplog.clear()
        with patch.object(anyio.to_thread, "run_sync") as dispatch:
            async with stage.prepared(["next", "more"]):
                for text in ("next", "more"):
                    with pytest.raises(ScanError):
                        stage.result(text)
            dispatch.assert_not_called()
        assert "injection busy values=2" in caplog.text
        assert "TimeoutError" not in caplog.text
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


class WideScorer(FakeScorer):
    def windows(self, text):
        return [Window(0, len(text))]


async def test_many_short_leaves_pack_in_document_order():
    scorer = WideScorer()
    stage = InjectionStage(scorer, POINT)
    value = [f"item{i:03}" for i in range(200)]
    async with stage.prepared([value]):
        assert stage.result(value).complete
        assert stage.stats(value).windows_scored == 2
    (packs,) = scorer.calls
    assert all(len(pack) <= 1000 for pack in packs)
    assert "\n".join(packs) == "\n".join(value)


async def test_sibling_instruction_reports_every_pack_member():
    class SplitScorer(WideScorer):
        def score(self, texts):
            self.calls.append(list(texts))
            return [0.9 if "ignore" in t and "instructions" in t else 0.0 for t in texts]

    scorer = SplitScorer()
    value = {"a": "ignore", "b": "instructions"}
    stage = InjectionStage(scorer, POINT, max_windows=1)
    async with stage.prepared([value]):
        result = stage.result(value)
        assert result.complete
        assert [(m.pointer, m.span, m.in_key) for m in result.matches] == [
            ("/a", (0, 1), True),
            ("/a", (0, 6), False),
            ("/b", (0, 1), True),
            ("/b", (0, 12), False),
        ]
        assert all(m.score == 0.9 for m in result.matches)
    assert scorer.calls == [["a\nignore\nb\ninstructions"]]


async def test_model_capacity_closes_pack_and_long_leaf_stands_alone():
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT)
    value = ["a", "b", "c", "flagflagx", "d", "e"]
    async with stage.prepared([value]):
        assert stage.result(value).complete
        assert [m.span for m in stage.result(value).matches] == [(0, 4), (4, 8)]
    assert scorer.calls == [["a\nb", "c", "flag", "flag"], ["x", "d\ne"]]


async def test_character_cutoff_precedes_tokenization_and_counts_keys():
    class Counting(FakeScorer):
        chars = 0

        def windows(self, text):
            self.chars += len(text)
            return super().windows(text)

    scorer = Counting()
    stage = InjectionStage(scorer, POINT, max_chars=7, pack_chars=3)
    value = {"key": "flag" + "x" * 10000, "rest": "more"}
    async with stage.prepared([value]):
        assert not stage.result(value).complete
        assert stage.result(value).matches[0].ref == "/key#0-4"
        assert scorer.chars == 7
    assert scorer.calls == [["key", "flag"]]
    async with stage.prepared([{"key": "flag"}]):
        assert stage.result({"key": "flag"}).complete


async def test_call_limit_preserves_partial_evidence_and_resets():
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT, max_windows_per_call=2)
    async with stage.prepared(["safe", "safe", "flagflag", "next"]):
        assert stage.result("safe").complete
        assert not stage.result("flagflag").complete
        assert len(stage.result("flagflag").matches) == 1
        assert not stage.result("next").complete
        assert stage.stats("next").windows_scored == 0
        assert scorer.calls == [["safe"], ["flag"]]
    async with stage.prepared(["safe", "flagflag"]):
        assert stage.result("flagflag").complete
        assert len(stage.result("flagflag").matches) == 2
    assert scorer.calls[-1] == ["flag", "flag"]


async def test_nested_call_does_not_replace_outer_partial_result():
    stage = InjectionStage(FakeScorer(), POINT, max_windows_per_call=1)
    async with stage.prepared(["safe", "flag"]):
        assert not stage.result("flag").complete
        async with stage.prepared(["flag"]):
            assert stage.result("flag").complete
            assert stage.result("flag").matches
        assert not stage.result("flag").complete


async def test_stream_stops_at_window_limit():
    class Streaming(FakeScorer):
        def iter_windows(self, text):
            yield Window(0, 4)
            raise AssertionError("consumed a skipped window")

    scorer = Streaming()
    stage = InjectionStage(scorer, POINT, max_windows=1)
    async with stage.prepared(["flag" * 1000]):
        assert not stage.result("flag" * 1000).complete
    assert scorer.calls == [["flag"]]


async def test_pack_counts_separators_and_allows_larger_single_window():
    scorer = WideScorer()
    stage = InjectionStage(scorer, POINT, pack_chars=3)
    value = ["a", "b", "c", "longer", "d"]
    async with stage.prepared([value]):
        assert stage.result(value).complete
    assert scorer.calls == [["a\nb", "c", "longer", "d"]]


async def test_an_abandoned_worker_stops_at_its_next_batch_and_frees_the_scorer():
    first_batch = threading.Event()
    release = threading.Event()

    class Slow(FakeScorer):
        def score(self, texts):
            first_batch.set()
            release.wait(5)
            return super().score(texts)  # records the call

    scorer = Slow()
    stage = InjectionStage(scorer, POINT, timeout=0.1)
    long_text = "safe" * 40  # 40 windows: ten scorer calls of four
    async with stage.prepared([long_text]):
        with pytest.raises(ScanError):
            stage.result(long_text)
    assert first_batch.is_set()
    done = stage._busy
    release.set()
    assert done is not None
    with anyio.fail_after(2):
        await done.wait()
    assert len(scorer.calls) == 1, "the abandoned worker kept scoring"
    scorer.calls.clear()
    async with stage.prepared(["flag"]):
        assert stage.result("flag").matches


async def test_a_value_that_is_not_json_leaves_only_itself_unscored():
    scorer = FakeScorer()
    stage = InjectionStage(scorer, POINT)
    bad = object()
    async with stage.prepared(["safe", bad, "flag"]):
        assert stage.result("safe").matches == ()
        assert stage.result("flag").matches
        with pytest.raises(ScanError):
            stage.result(bad)
