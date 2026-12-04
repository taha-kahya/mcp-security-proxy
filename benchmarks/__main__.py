"""Run the benchmark and write a Markdown report.

uv run python -m benchmarks --arbitus .benchmarks/arbitus --skillspector .benchmarks/skillspector

Each external tool is optional; its arms run only when its checkout is given.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from benchmarks.arms import ArbitusArm, Arm, DirectArm, OursArm, SkillSpectorArm
from benchmarks.cases import Case
from benchmarks.corpus import ALL_CASES, LATENCY_CASE
from benchmarks.report import LatencyResult, render
from benchmarks.runner import REPO_ROOT, run_case, time_calls
from benchmarks.scoring import Verdict, score

TUNED_RULES = REPO_ROOT / "benchmarks/arbitus_tuned_rules.yaml"


def main() -> None:
    args = _parse_args()
    arms: list[Arm] = [DirectArm(), OursArm(REPO_ROOT)]
    externals = {"mcp-security-proxy": REPO_ROOT}
    if args.arbitus:
        arms += [ArbitusArm.starter(args.arbitus), ArbitusArm.tuned(args.arbitus, TUNED_RULES)]
        externals["Arbitus"] = args.arbitus
    if args.skillspector:
        arms += [SkillSpectorArm.strict(args.skillspector), SkillSpectorArm.warn(args.skillspector)]
        externals["SkillSpector"] = args.skillspector
    cases = [c for c in ALL_CASES if not args.only or c.id.startswith(tuple(args.only))]
    verdicts, latency = asyncio.run(_run(arms, cases, args.latency_samples))
    _write(args.out, arms, cases, verdicts, latency, externals)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m benchmarks", description=__doc__)
    parser.add_argument("--arbitus", type=Path, help="Arbitus checkout, built")
    parser.add_argument("--skillspector", type=Path, help="SkillSpector checkout, installed")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "benchmarks/results")
    parser.add_argument("--latency-samples", type=int, default=300, help="0 skips latency")
    parser.add_argument("--only", nargs="*", help="run only case ids with these prefixes")
    return parser.parse_args()


async def _run(
    arms: Sequence[Arm], cases: Sequence[Case], samples: int
) -> tuple[list[Verdict], list[LatencyResult]]:
    verdicts: list[Verdict] = []
    for case in cases:
        for arm in arms:
            with tempfile.TemporaryDirectory() as workdir:
                verdict = score(case, await run_case(arm, case, Path(workdir)))
            verdicts.append(verdict)
            print(f"{case.id:45} {arm.name:20} {verdict.outcome}", flush=True)
    latency: list[LatencyResult] = []
    if samples:
        for arm in arms:
            with tempfile.TemporaryDirectory() as workdir:
                durations = await time_calls(arm, LATENCY_CASE, Path(workdir), 20, samples)
            latency.append(LatencyResult(arm.name, tuple(durations)))
            print(f"latency {arm.name:16} done", flush=True)
    return verdicts, latency


def _write(
    out: Path,
    arms: Sequence[Arm],
    cases: Sequence[Case],
    verdicts: Sequence[Verdict],
    latency: Sequence[LatencyResult],
    externals: dict[str, Path],
) -> None:
    out.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    preamble = (
        f"Run {stamp}. "
        + ", ".join(f"{name} at `{_commit(path)}`" for name, path in externals.items())
        + ".\n\n"
        "**Development results, not held-out** (ADR 0028): the corpus is public and "
        "this repository's defenses may have been shaped by the same public sources."
    )
    names = [arm.name for arm in arms]
    report = render("MCP gateway benchmark", preamble, cases, names, verdicts, latency)
    (out / f"{stamp}.md").write_text(report, encoding="utf-8")
    raw = {"verdicts": [asdict(v) for v in verdicts], "latency": [asdict(r) for r in latency]}
    (out / f"{stamp}.json").write_text(json.dumps(raw, indent=2), encoding="utf-8")
    print(f"wrote {out / stamp}.md")


def _commit(checkout: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() or "unknown"


if __name__ == "__main__":
    main()
