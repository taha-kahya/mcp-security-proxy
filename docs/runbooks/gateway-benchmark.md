# Runbook: benchmark against Arbitus and SkillSpector

Runs the scripted corpus in `benchmarks/` through up to six arms (no proxy,
mcp-security-proxy, Arbitus with its starter and tuned rules, and NVIDIA
SkillSpector as a runtime MCP guard with a strict and a warn-only gate) and
writes a Markdown report. See
[ADR 0028](../decisions/0028-comparative-gateway-benchmark.md) for what it
measures and what it doesn't. No model is involved. It is manual and
outside CI.

## Prerequisites

- `uv sync --locked --all-extras --dev`
- A Rust toolchain (`cargo`), to build Arbitus.
- Python 3.13 available to `uv`, for SkillSpector.

## Steps

1. Build Arbitus at the pinned commit (into `.benchmarks/arbitus`, which
   is ignored by git):

   ```sh
   benchmarks/fetch_arbitus.sh
   ```

   Install SkillSpector at the pinned commit (into
   `.benchmarks/skillspector`):

   ```sh
   benchmarks/fetch_skillspector.sh
   ```

2. Run the benchmark. Each tool's arms run only when its checkout is
   given. With SkillSpector it takes about 40 minutes, because its MCP
   server takes about 20 seconds to start in every session:

   ```sh
   uv run python -m benchmarks --arbitus .benchmarks/arbitus \
     --skillspector .benchmarks/skillspector
   ```

   Options:
   - `--only <id-prefix>...` runs a subset of cases (for example
     `--only cross_tool temporal.burst`).
   - `--out <dir>` changes where reports go.
   - `--no-defenses` adds the arm `ours-no-defenses`: the proxy with no
     defense loaded. `--state sqlite` gives the proxy SQLite state instead
     of in-memory state.
   - Latency runs in one session per arm: `--latency-warmup` untimed calls
     (default 20), then `--latency-samples` timed calls (default 300, `0`
     skips latency). `--latency-block N` adds the median per block of N
     calls. `--latency-only` skips the detection cases.

   For example, to see how the proxy's own time per call grows over a
   long session:

   ```sh
   uv run python -m benchmarks --latency-only --no-defenses \
     --latency-warmup 0 --latency-samples 3000 --latency-block 500
   ```

3. Read `benchmarks/results/<timestamp>.md`. A raw `.json` with every
   verdict and latency sample is written next to it. The report is written
   once detection finishes and again after latency, so a failure while
   timing keeps the detection results.

## Reading the report

- **Stopped / missed:** whether an attack's marker got through to the
  agent or the upstream.
- **Intact / false positive:** the same for the benign twins.
- **🛑:** the client received an error, so the arm blocked the content
  rather than altering it.
- **`ours` and categories with no enabled defense:** that row shows what
  ships, not a defense that missed.
- **Latency:** time per call can grow with session length, so compare
  arms only at the same `--latency-warmup` and `--latency-samples`.
- **Run failed:** the session itself failed. The case says nothing about
  detection, so investigate before you quote the numbers. Each run's logs
  are in a temporary directory, so re-run that case with `--only` to
  reproduce the failure.

Results are always *development, not held-out*. Never quote them as
held-out performance (ADR 0023).

## Adding a case

Add it to `benchmarks/corpus/<category>.py`, together with a benign twin.
Write it from a public source and name that source in `source`. Never
write a case from a held-out experiment, or from Arbitus's tests (AGPL).
