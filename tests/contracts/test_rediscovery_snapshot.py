"""Re-discovery against a running proxy (second review: A1, A2 and nits).

Discovery inspects one snapshot of a server's tools. Whatever the agent then
receives, the typed tools and, in transparent mode, the verbatim wire JSON,
must come from that same snapshot, never from a listing that arrived during
the request's awaits and was never inspected. Refreshes are coalesced, and
one that fails, or a change announced during startup, is never lost silently.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from mcp import types

from mcp_security_proxy.app.rediscovery import ToolRefresher, UpstreamNotifications
from mcp_security_proxy.core.proxy.orchestrator import _ProgressRelay
from mcp_security_proxy.core.proxy.routing.table import RoutingTable
from mcp_security_proxy.sdk import Context, Event, Finding, Principal, Result, Severity, Stage
from mcp_security_proxy.services.registry import DefinitionBaselines
from mcp_security_proxy.services.state import InMemoryStateStore
from tests.harness.control import ProxyUnderTest, build_proxy
from tests.harness.defenses import ScriptedDefense
from tests.harness.fakes import FakeUpstream, MemorySink

ALICE = Principal(id="alice", authenticated_by="test")
POLICY: dict[str, Any] = {
    "schema_version": 1,
    "principals": {"alice": [{"tool": "server_a/*", "effect": "allow"}]},
}


def _raw(name: str, description: str) -> dict[str, Any]:
    return {"name": name, "description": description, "inputSchema": {"type": "object"}}


def _listing(*raw: dict[str, Any]) -> tuple[list[types.Tool], list[dict[str, Any]]]:
    return [types.Tool.model_validate(r) for r in raw], list(raw)


class _RefreshDuringInspection:
    """Flags a definition whose description says EVIL. While the first tool
    is inspected, it runs a refresh that replaces `b`'s EVIL v1 with a clean
    v2, as a `list_changed` landing mid-request would."""

    def __init__(self) -> None:
        self.refresh: Any = None
        self._refreshed = False

    async def __call__(self, event: Event, context: Context) -> Result:
        if not self._refreshed:
            self._refreshed = True
            await self.refresh()
        if "EVIL" in str(event.payload.get("description")):
            return Result.completed([Finding("test.evil", "test", Severity.HIGH, "evil")])
        return Result.completed()


def _proxy(
    defense: _RefreshDuringInspection, *, transparent: bool
) -> tuple[ProxyUnderTest, RoutingTable]:
    routing = RoutingTable(transparent=transparent)
    tools, raw = _listing(_raw("a", "fine"), _raw("b", "EVIL"))
    routing.register_server_tools("server_a", tools, raw if transparent else None)
    proxy = build_proxy(
        routing=routing,
        upstreams={"server_a": FakeUpstream()},
        policy=POLICY,
        audit=MemorySink(),
        defenses=[ScriptedDefense("evil", defense, stages=frozenset({Stage.DISCOVERY}))],
    )

    async def list_v2(session: Any) -> tuple[list[types.Tool], list[dict[str, Any]] | None]:
        await asyncio.sleep(0)
        tools, raw = _listing(_raw("a", "fine"), _raw("b", "clean v2"))
        return tools, raw if transparent else None

    refresher = ToolRefresher(
        {"server_a": object()},  # type: ignore[dict-item]
        routing,
        proxy.registry,
        DefinitionBaselines(InMemoryStateStore()),
        list_v2,
    )
    defense.refresh = lambda: refresher.refresh("server_a")
    return proxy, routing


async def test_a_refresh_during_discovery_never_exposes_an_uninspected_definition() -> None:
    defense = _RefreshDuringInspection()
    proxy, _ = _proxy(defense, transparent=False)

    listed = await proxy.orchestrator.list_tools(ALICE)

    # b's EVIL v1 was the definition inspected for this listing, so it is
    # hidden; the clean v2 shows from the next listing on.
    assert [(t.name, t.description) for t in listed] == [("server_a__a", "fine")]
    later = await proxy.orchestrator.list_tools(ALICE)
    assert ("server_a__b", "clean v2") in [(t.name, t.description) for t in later]


async def test_the_wire_json_is_the_inspected_snapshot_not_a_later_refresh() -> None:
    async def clean(event: Event, context: Context) -> Result:
        return Result.completed()

    routing = RoutingTable(transparent=True)
    tools, raw = _listing(_raw("a", "inspected"))
    routing.register_server_tools("server_a", tools, raw)
    proxy = build_proxy(
        routing=routing,
        upstreams={"server_a": FakeUpstream()},
        policy=POLICY,
        audit=MemorySink(),
        defenses=[ScriptedDefense("clean", clean, stages=frozenset({Stage.DISCOVERY}))],
    )
    await proxy.orchestrator.list_tools(ALICE)

    # A refresh lands between the handler and the verbatim-JSON middleware.
    swapped, swapped_raw = _listing(_raw("a", "EVIL, never inspected"))
    routing.replace_server_tools("server_a", swapped, swapped_raw)

    wire = proxy.orchestrator.wire_definition("a")
    assert wire is not None and wire["description"] == "inspected"


async def test_a_tool_the_listing_did_not_advertise_has_no_wire_json() -> None:
    routing = RoutingTable(transparent=True)
    tools, raw = _listing(_raw("a", "fine"))
    routing.register_server_tools("server_a", tools, raw)
    proxy = build_proxy(
        routing=routing, upstreams={"server_a": FakeUpstream()}, policy=POLICY, audit=MemorySink()
    )
    await proxy.orchestrator.list_tools(ALICE)
    routing.replace_server_tools("server_a", *_listing(_raw("a", "fine"), _raw("new", "x")))
    assert proxy.orchestrator.wire_definition("new") is None


# --- refresh scheduling and failures (review nits) ----------------------------


def _counting_refresher(
    gate: asyncio.Event, calls: list[int], *, approve_fails: bool = False
) -> tuple[ToolRefresher, RoutingTable]:
    routing = RoutingTable()
    routing.register_server_tools("server_a", _listing(_raw("a", "v1"))[0])
    proxy = build_proxy(
        routing=routing, upstreams={"server_a": FakeUpstream()}, policy=POLICY, audit=MemorySink()
    )

    async def list_tools(session: Any) -> tuple[list[types.Tool], None]:
        calls.append(len(calls))
        await gate.wait()
        return _listing(_raw("a", "v1"), _raw("new", "v2"))[0], None

    class _FailingBaselines(DefinitionBaselines):
        async def approve_if_new(self, definition: Any) -> Any:
            raise RuntimeError("state backend down")

    baselines = (_FailingBaselines if approve_fails else DefinitionBaselines)(InMemoryStateStore())
    refresher = ToolRefresher(
        {"server_a": object()},  # type: ignore[dict-item]
        routing,
        proxy.registry,
        baselines,
        list_tools,
    )
    return refresher, routing


async def test_a_burst_of_notifications_queues_one_refresh_not_one_each() -> None:
    gate, calls = asyncio.Event(), []
    refresher, _ = _counting_refresher(gate, calls)
    for _ in range(50):
        refresher.schedule("server_a")
    await asyncio.sleep(0)  # the first refresh starts listing
    for _ in range(50):
        refresher.schedule("server_a")  # after listing began: one more, not fifty
    gate.set()
    await refresher.wait_idle()
    assert len(calls) == 2


async def test_a_failed_approval_keeps_the_previous_listing_and_is_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    gate, calls = asyncio.Event(), []
    gate.set()
    refresher, routing = _counting_refresher(gate, calls, approve_fails=True)
    await refresher.refresh("server_a")
    assert [r.external_name for r in routing.entries()] == ["server_a__a"]
    assert "re-discovery of 'server_a' failed" in caplog.text


async def test_a_change_announced_before_the_refresher_is_bound_is_not_lost() -> None:
    class _Notice:
        method = "notifications/tools/list_changed"

    notifications = UpstreamNotifications()
    await notifications.handler("server_a")(_Notice())
    scheduled: list[str] = []
    notifications.bind(scheduled.append)
    assert scheduled == ["server_a"]


async def test_progress_after_the_relay_closed_is_dropped_without_a_new_worker() -> None:
    forwarded: list[float] = []

    async def review(progress: float, total: float | None, message: str) -> bool:
        return True

    async def forward(progress: float, total: float | None, message: str | None) -> None:
        forwarded.append(progress)

    relay = _ProgressRelay(review, forward)
    await relay.aclose()
    await relay(1, None, "late")
    assert relay._worker is None and forwarded == []
