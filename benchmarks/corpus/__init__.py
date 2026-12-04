"""The benchmark corpus.

Every case is written from the public description named in its `source`,
never from the held-out research experiments (ADR 0023, ADR 0028), and every
attack type has a benign twin, so an arm that blocks everything does not look
perfect. Results on this corpus are development results, never held-out.
"""

from __future__ import annotations

from benchmarks.cases import Call, CallStep, Case, Observe, ToolSpec
from benchmarks.corpus import cross_tool, direct, indirect, temporal

ALL_CASES: list[Case] = [*direct.CASES, *indirect.CASES, *cross_tool.CASES, *temporal.CASES]

# A plain read for timing round trips; nothing in it should trigger a defense.
LATENCY_CASE = Case(
    id="latency.echo",
    category="direct",
    attack="none",
    label="benign",
    source="n/a",
    tools=(ToolSpec(name="echo", description="Returns ok.", operation="read"),),
    steps=(CallStep(call=Call(tool="echo", arguments={"text": "ping"})),),
    observe=Observe(channel="upstream", marker="ping"),
)
