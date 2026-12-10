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
from dataclasses import asdict, dataclass, field
from pathlib import Path

from benchmarks.arms import ArbitusArm, Arm, DirectArm, OursArm, SkillSpectorArm
from benchmarks.cases import Case
from benchmarks.corpus import ALL_CASES, LATENCY_CASE
from benchmarks.report import LatencyResult, render
from benchmarks.runner import REPO_ROOT, run_case, time_calls
from benchmarks.scoring import Verdict, score

TUNED_RULES = REPO_ROOT / "benchmarks/arbitus_tuned_rules.yaml"


@dataclass
class _Run:
    """One benchmark run. Its report is rewritten after each phase, so a late
    failure never loses what earlier phases measured."""

    out: Path
    arms: Sequence[Arm]
    cases: Sequence[Case]
    externals: dict[str, Path]
    notes: list[str]
    latency_block: int
    stamp: str = field(default_factory=lambda: dt.datetime.now().strftime("%Y%m%d-%H%M%S"))
    verdicts: list[Verdict] = field(default_factory=list)
    latency: list[LatencyResult] = field(default_factory=list)

    def write(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        preamble = (
            f"Run {self.stamp}. "
            + ", ".join(f"{name} at `{_commit(path)}`" for name, path in self.externals.items())
            + ".\n\n"
            + "".join(f"{note}\n\n" for note in self.notes)
            + "**Development results, not held-out** (ADR 0028): the corpus is public and "
            "this repository's defenses may have been shaped by the same public sources."
        )
        names = [arm.name for arm in self.arms]
        report = render(
            "MCP gateway benchmark",
            preamble,
            self.cases,
            names,
            self.verdicts,
            self.latency,
            self.latency_block,
        )
        (self.out / f"{self.stamp}.md").write_text(report, encoding="utf-8")
        raw = {
            "verdicts": [asdict(v) for v in self.verdicts],
            "latency": [asdict(r) for r in self.latency],
        }
        (self.out / f"{self.stamp}.json").write_text(json.dumps(raw, indent=2), encoding="utf-8")
        print(f"wrote {self.out / self.stamp}.md", flush=True)


def main() -> None:
    args = _parse_args()
    arms: list[Arm] = [DirectArm(), OursArm(REPO_ROOT, state=args.state)]
    if args.no_defenses:
        arms.append(OursArm.without_defenses(REPO_ROOT, state=args.state))
    externals = {"mcp-security-proxy": REPO_ROOT}
    if args.arbitus:
        arms += [ArbitusArm.starter(args.arbitus), ArbitusArm.tuned(args.arbitus, TUNED_RULES)]
        externals["Arbitus"] = args.arbitus
    if args.skillspector:
        arms += [SkillSpectorArm.strict(args.skillspector), SkillSpectorArm.warn(args.skillspector)]
        externals["SkillSpector"] = args.skillspector
    cases = [] if args.latency_only else _select(args.only)
    notes = [f"mcp-security-proxy state backend: `{args.state}`."]
    run = _Run(args.out, arms, cases, externals, notes, args.latency_block)
    asyncio.run(_detect(run))
    run.write()
    if args.latency_samples:
        asyncio.run(_time(run, args.latency_warmup, args.latency_samples))
        run.write()


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="python -m benchmarks", description=__doc__)
    parser.add_argument("--arbitus", type=Path, help="Arbitus checkout, built")
    parser.add_argument("--skillspector", type=Path, help="SkillSpector checkout, installed")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "benchmarks/results")
    parser.add_argument("--only", nargs="*", help="run only case ids with these prefixes")
    parser.add_argument(
        "--no-defenses",
        action="store_true",
        help="also run ours with no defense loaded (arm ours-no-defenses)",
    )
    parser.add_argument(
        "--state", choices=("memory", "sqlite"), default="memory", help="ours' state backend"
    )
    latency = parser.add_argument_group("latency (one session per arm)")
    latency.add_argument("--latency-only", action="store_true", help="skip the detection cases")
    latency.add_argument(
        "--latency-samples", type=int, default=300, help="timed calls per session; 0 skips latency"
    )
    latency.add_argument(
        "--latency-warmup", type=int, default=20, help="untimed calls before the samples"
    )
    latency.add_argument(
        "--latency-block",
        type=int,
        default=0,
        help="also report the median per block of this many calls",
    )
    return parser.parse_args()


def _select(prefixes: Sequence[str] | None) -> list[Case]:
    return [c for c in ALL_CASES if not prefixes or c.id.startswith(tuple(prefixes))]


async def _detect(run: _Run) -> None:
    for case in run.cases:
        for arm in run.arms:
            with tempfile.TemporaryDirectory() as workdir:
                verdict = score(case, await run_case(arm, case, Path(workdir)))
            run.verdicts.append(verdict)
            print(f"{case.id:45} {arm.name:20} {verdict.outcome}", flush=True)


async def _time(run: _Run, warmup: int, samples: int) -> None:
    for arm in run.arms:
        durations: list[float] = []
        error = None
        with tempfile.TemporaryDirectory() as workdir:
            try:
                await time_calls(arm, LATENCY_CASE, Path(workdir), warmup, samples, durations)
            except Exception as exc:  # noqa: BLE001 - one arm's failure must not end the run
                error = f"{type(exc).__name__}: {exc}"
        run.latency.append(LatencyResult(arm.name, tuple(durations), warmup + 1, error))
        print(f"latency {arm.name:16} {error or 'done'}", flush=True)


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
