"""Exercise delivery with a real injection stage and a blocked first batch."""

import asyncio
import threading

import pytest
from mcp import types
from mcp.shared.exceptions import MCPError

from mcp_security_proxy.core.proxy.orchestrator import _ProgressRelay
from mcp_security_proxy.defenses.indirect.result_classifier import create
from mcp_security_proxy.sdk import Principal
from mcp_security_proxy.services.log import DeliveryRecord
from mcp_security_proxy.services.scan import RuleScanner, Scan
from mcp_security_proxy.services.scan.injection.interfaces import OperatingPoint, Window
from mcp_security_proxy.services.scan.injection.stage import InjectionStage
from tests.harness.control import build_proxy, routing_for
from tests.harness.fakes import FakeUpstream, MemorySink

ALICE = Principal(id="alice", authenticated_by="test")


class BlockingScorer:
    version = "blocking"

    def __init__(self):
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = []

    def windows(self, text):
        return [Window(0, len(text))]

    def score(self, texts):
        self.calls.append(list(texts))
        self.started.set()
        assert self.release.wait(5)
        return [0.01] * len(texts)


def _proxy(stage, upstream, sink):
    proxy = build_proxy(
        routing=routing_for({"server": ["fetch"]}),
        upstreams={"server": upstream},
        policy={
            "schema_version": 1,
            "principals": {"alice": [{"tool": "server/*", "effect": "allow"}]},
        },
        audit=sink,
        defenses=[create({})],
        scan=Scan(RuleScanner(), injection_classifier=stage),
    )
    proxy.orchestrator._forward_meta = True
    return proxy.orchestrator


async def test_same_principal_can_list_tools_during_result_scoring():
    scorer = BlockingScorer()
    stage = InjectionStage(scorer, OperatingPoint(0.5), cache_entries=0)
    proxy = _proxy(stage, FakeUpstream(), MemorySink())
    call = asyncio.create_task(proxy.call_tool(ALICE, "server__fetch", {}))
    try:
        assert await asyncio.to_thread(scorer.started.wait, 2)
        tools = await asyncio.wait_for(proxy.list_tools(ALICE), 1)
        assert [tool.name for tool in tools] == ["server__fetch"]
        assert not call.done()
    finally:
        scorer.release.set()
        result = await call
    # With the LRU disabled, only the prepared context can supply evidence.
    assert result.content == [types.TextContent(text="ok")]


@pytest.mark.parametrize("error", [False, True])
async def test_same_principal_can_authorize_another_call_during_delivery(error):
    scorer = BlockingScorer()
    stage = InjectionStage(scorer, OperatingPoint(0.5), cache_entries=0)
    dispatched = asyncio.Event()
    sink = MemorySink()

    async def respond():
        if len(upstream.calls) == 2:
            dispatched.set()
            text = "second"
        elif error:
            raise MCPError(-32000, "first error")
        else:
            text = "first"
        return types.CallToolResult(content=[types.TextContent(text=text)])

    upstream = FakeUpstream(respond)
    proxy = _proxy(stage, upstream, sink)

    async def first_call():
        if error:
            with pytest.raises(MCPError, match="first error"):
                await proxy.call_tool(ALICE, "server__fetch", {})
        else:
            result = await proxy.call_tool(ALICE, "server__fetch", {})
            assert result.content == [types.TextContent(text="first")]

    async with asyncio.TaskGroup() as group:
        first = group.create_task(first_call())
        try:
            assert await asyncio.to_thread(scorer.started.wait, 2)
            second = group.create_task(proxy.call_tool(ALICE, "server__fetch", {}))
            # Dispatch requires both authorization and reservation.
            await asyncio.wait_for(dispatched.wait(), 1)
            assert not first.done()
        finally:
            scorer.release.set()
    assert second.result().content == [types.TextContent(text="second")]
    assert len(sink.of_kind(DeliveryRecord)) == 2


@pytest.mark.parametrize("frees", [True, False])
async def test_result_waits_for_cancelled_progress_batch_within_scan_timeout(monkeypatch, frees):
    monkeypatch.setattr(_ProgressRelay, "DRAIN_SECONDS", 0.01)
    scorer = BlockingScorer()
    stage = InjectionStage(scorer, OperatingPoint(0.5), timeout=0.5, cache_entries=0)
    sink = MemorySink()
    forwarded = []

    async def forward(progress, total, message):
        forwarded.append(message)

    async def finish_during_progress():
        await upstream.progress_callbacks[0](1, 2, "halfway")
        assert await asyncio.to_thread(scorer.started.wait, 2)
        return types.CallToolResult(content=[types.TextContent(text="final")])

    upstream = FakeUpstream(finish_during_progress)
    proxy = _proxy(stage, upstream, sink)
    call = asyncio.create_task(
        proxy.call_tool(ALICE, "server__fetch", {}, progress_callback=forward)
    )
    try:
        async with asyncio.timeout(3):
            assert await asyncio.to_thread(scorer.started.wait, 2)
            # Wait for drain cancellation and the result's own scan to start.
            relay = upstream.progress_callbacks[0]
            await asyncio.gather(relay._worker, return_exceptions=True)
            assert relay._worker.cancelled()
            while not stage._lock.locked() and not call.done():
                await asyncio.sleep(0)
            if frees:
                scorer.release.set()
            result = await call
    finally:
        scorer.release.set()
        await call

    assert forwarded == []
    assert len(sink.of_kind(DeliveryRecord)) == 1
    if frees:
        assert scorer.calls[1:] == [["final"]]
        assert result.content == [types.TextContent(text="final")]
    else:
        assert len(scorer.calls) == 1
        assert "Result withheld" in result.content[0].text
        assert "final" not in result.model_dump_json()
