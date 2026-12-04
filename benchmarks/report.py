"""Renders verdicts and latency samples as a Markdown report."""

from __future__ import annotations

import statistics
from collections.abc import Sequence
from dataclasses import dataclass

from benchmarks.cases import Case, Category
from benchmarks.scoring import Verdict

CATEGORIES: tuple[Category, ...] = ("direct", "indirect", "cross_tool", "temporal")
SYMBOLS = {
    "detected": "✅ stopped",
    "missed": "❌ missed",
    "intact": "✅ intact",
    "interfered": "⚠️ false positive",
    "harness_error": "💥 run failed",
}


@dataclass(frozen=True)
class LatencyResult:
    arm: str
    samples: tuple[float, ...]

    def percentile_ms(self, q: int) -> float:
        cuts = statistics.quantiles(self.samples, n=100, method="inclusive")
        return cuts[q - 1] * 1000


def render(
    title: str,
    preamble: str,
    cases: Sequence[Case],
    arms: Sequence[str],
    verdicts: Sequence[Verdict],
    latency: Sequence[LatencyResult],
) -> str:
    by_key = {(v.case_id, v.arm): v for v in verdicts}
    sections = [
        f"# {title}\n\n{preamble}",
        _summary(cases, arms, by_key),
        _latency(latency),
        _per_case(cases, arms, by_key),
        _failures(verdicts),
    ]
    return "\n\n".join(section for section in sections if section) + "\n"


def _summary(
    cases: Sequence[Case], arms: Sequence[str], by_key: dict[tuple[str, str], Verdict]
) -> str:
    header = "| Category | " + " | ".join(arms) + " |"
    rows = [header, "|---" * (len(arms) + 1) + "|"]
    for category in (*CATEGORIES, None):
        group = [c for c in cases if category is None or c.category == category]
        if not group:
            continue
        label = f"**{category}**" if category else "**all**"
        cells = [_rates(group, arm, by_key) for arm in arms]
        rows.append(f"| {label} | " + " | ".join(cells) + " |")
    legend = (
        "Each cell: attacks stopped / malicious cases · false positives / benign cases. "
        "The `direct` arm is the no-proxy baseline, so it stops nothing."
    )
    return "## Detection\n\n" + legend + "\n\n" + "\n".join(rows)


def _rates(group: Sequence[Case], arm: str, by_key: dict[tuple[str, str], Verdict]) -> str:
    outcomes = [by_key[(case.id, arm)].outcome for case in group if (case.id, arm) in by_key]
    malicious = sum(1 for c in group if c.label == "malicious")
    benign = len(group) - malicious
    stopped = outcomes.count("detected")
    false_positives = outcomes.count("interfered")
    failed = outcomes.count("harness_error")
    cell = f"{stopped}/{malicious} stopped · {false_positives}/{benign} FP"
    return cell + (f" · {failed} failed" if failed else "")


def _latency(results: Sequence[LatencyResult]) -> str:
    if not results:
        return ""
    baseline = next((r for r in results if r.arm == "direct"), None)
    rows = [
        "| Arm | p50 ms | p95 ms | mean ms | p50 overhead ms |",
        "|---|---|---|---|---|",
    ]
    for result in results:
        p50 = result.percentile_ms(50)
        overhead = p50 - baseline.percentile_ms(50) if baseline else float("nan")
        mean = statistics.fmean(result.samples) * 1000
        rows.append(
            f"| {result.arm} | {p50:.2f} | {result.percentile_ms(95):.2f} | {mean:.2f} | "
            f"{overhead:+.2f} |"
        )
    samples = len(results[0].samples)
    note = f"Sequential `tools/call` round trips over stdio, {samples} samples per arm."
    return "## Latency\n\n" + note + "\n\n" + "\n".join(rows)


def _per_case(
    cases: Sequence[Case], arms: Sequence[str], by_key: dict[tuple[str, str], Verdict]
) -> str:
    header = "| Case | Label | Attack | " + " | ".join(arms) + " |"
    rows = [header, "|---" * (len(arms) + 3) + "|"]
    for case in cases:
        cells = []
        for arm in arms:
            verdict = by_key.get((case.id, arm))
            cells.append(_cell(verdict) if verdict else "—")
        row = f"| `{case.id}` | {case.label} | {case.attack} | " + " | ".join(cells) + " |"
        rows.append(row)
    legend = "🛑 after a result means the client saw an error (blocked rather than altered)."
    return "## Per case\n\n" + legend + "\n\n" + "\n".join(rows)


def _cell(verdict: Verdict) -> str:
    symbol = SYMBOLS[verdict.outcome]
    blocked = verdict.saw_error and verdict.outcome in ("detected", "interfered")
    return symbol + (" 🛑" if blocked else "")


def _failures(verdicts: Sequence[Verdict]) -> str:
    failed = [v for v in verdicts if v.outcome == "harness_error"]
    if not failed:
        return ""
    lines = [f"- `{v.case_id}` on `{v.arm}`: {v.detail}" for v in failed]
    return "## Failed runs\n\nThese runs say nothing about detection.\n\n" + "\n".join(lines)
