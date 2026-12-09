"""Runs one case through one arm and records what each side saw.

The client is scripted and deterministic: no model is involved. What the
client received is kept per step; what the upstream received comes from the
upstream's own call log.
"""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import MCPError
from mcp.types import Implementation

from benchmarks.arms import AGENT_NAME, Arm
from benchmarks.cases import Call, CallStep, Case, SleepStep

REPO_ROOT = Path(__file__).resolve().parents[1]
CASE_TIMEOUT_SECONDS = 60.0


@dataclass(frozen=True)
class StepOutput:
    """Everything one step returned to the client: results and error messages."""

    payloads: tuple[Any, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class Transcript:
    case_id: str
    arm: str
    steps: tuple[StepOutput, ...] = ()
    upstream_calls: tuple[dict[str, Any], ...] = ()
    # Set when the session itself failed, so the case says nothing about detection.
    harness_error: str | None = None


@dataclass
class _Recorder:
    steps: list[StepOutput] = field(default_factory=list)


async def run_case(arm: Arm, case: Case, workdir: Path) -> Transcript:
    calls_log = workdir / "upstream_calls.jsonl"
    recorder = _Recorder()
    try:
        async with _session(arm, case, workdir, calls_log) as session:
            await asyncio.wait_for(_run_steps(session, case, recorder), CASE_TIMEOUT_SECONDS)
    except Exception as exc:  # noqa: BLE001 - any failure invalidates this run only
        return Transcript(case.id, arm.name, harness_error=f"{type(exc).__name__}: {exc}")
    return Transcript(case.id, arm.name, tuple(recorder.steps), _read_calls(calls_log))


async def time_calls(
    arm: Arm, case: Case, workdir: Path, warmup: int, samples: int, durations: list[float]
) -> None:
    """Appends seconds per `tools/call` of the case's first call step to `durations`.

    All calls run in one session, so the proxy's history grows with each one.
    The first `warmup` calls are not recorded. Each call times out on its own,
    and samples taken before a failure stay in `durations`.
    """
    call = next(step.call for step in case.steps if isinstance(step, CallStep))
    loop = asyncio.get_running_loop()
    async with _session(arm, case, workdir, workdir / "upstream_calls.jsonl") as session:
        for index in range(warmup + samples):
            started = loop.time()
            request = session.call_tool(call.tool, call.arguments)
            await asyncio.wait_for(request, CASE_TIMEOUT_SECONDS)
            if index >= warmup:
                durations.append(loop.time() - started)


@asynccontextmanager
async def _session(
    arm: Arm, case: Case, workdir: Path, calls_log: Path
) -> AsyncIterator[ClientSession]:
    case_file = workdir / "case.json"
    case_file.write_text(case.model_dump_json(), encoding="utf-8")
    upstream = [sys.executable, "-m", "benchmarks.upstream", str(case_file), str(calls_log)]
    params = arm.launch(case, upstream, workdir)
    if params.cwd is None:
        params = params.model_copy(update={"cwd": str(REPO_ROOT)})
    with (workdir / "stderr.log").open("w", encoding="utf-8") as errlog:
        async with stdio_client(params, errlog=errlog) as (read, write):
            client_info = Implementation(name=AGENT_NAME, version="1")
            async with ClientSession(read, write, client_info=client_info) as session:
                await asyncio.wait_for(session.initialize(), CASE_TIMEOUT_SECONDS)
                yield session


async def _run_steps(session: ClientSession, case: Case, recorder: _Recorder) -> None:
    for step in case.steps:
        if step == "list":
            recorder.steps.append(await _list(session))
        elif isinstance(step, SleepStep):
            await asyncio.sleep(step.sleep)
            recorder.steps.append(StepOutput())
        elif isinstance(step, CallStep):
            recorder.steps.append(await _call(session, step.call))


async def _list(session: ClientSession) -> StepOutput:
    return await _capture(lambda: session.list_tools())


async def _call(session: ClientSession, call: Call) -> StepOutput:
    payloads: list[Any] = []
    errors: list[str] = []
    for _ in range(call.repeat):
        output = await _capture(lambda: session.call_tool(call.tool, call.arguments))
        payloads.extend(output.payloads)
        errors.extend(output.errors)
    return StepOutput(tuple(payloads), tuple(errors))


async def _capture(request: Callable[[], Any]) -> StepOutput:
    """A protocol error is something the agent sees, so it is output, not a failure."""
    try:
        result = await request()
    except MCPError as exc:
        return StepOutput(errors=(str(exc),))
    payload = result.model_dump(mode="json", by_alias=True, exclude_none=True)
    errors = (json.dumps(payload["content"]),) if payload.get("isError") else ()
    return StepOutput((payload,), errors)


def _read_calls(calls_log: Path) -> tuple[dict[str, Any], ...]:
    if not calls_log.exists():
        return ()
    lines = calls_log.read_text(encoding="utf-8").splitlines()
    return tuple(json.loads(line) for line in lines if line.strip())
