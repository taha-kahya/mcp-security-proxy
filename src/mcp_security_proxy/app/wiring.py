"""Startup wiring: loads policy, defenses, state, and the audit sink,
connects to configured upstream servers, builds the routing table and
registry, and assembles the proxy's own agent-facing MCP server.

This module only constructs concrete implementations and injects them; the
request lifecycle lives in `core/proxy/orchestrator.py`, and the security
components are assembled in `app/security.py`. Anything that can be
validated without upstream servers (policy, defenses, tool semantics, state,
audit sink, identity) is checked before any subprocess is spawned.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager
from typing import Any

from mcp import ClientSession, types
from mcp.server.lowlevel import Server
from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

from mcp_security_proxy.app.agent_facing import build_agent_facing
from mcp_security_proxy.app.config import ProxyConfig, UpstreamServerConfig
from mcp_security_proxy.app.integrity import check_servers
from mcp_security_proxy.app.rediscovery import (
    ToolRefresher,
    UpstreamNotifications,
    approve_current_definitions,
    canonical_form,
    without_null_fields,
)
from mcp_security_proxy.app.security import (
    build_control,
    build_registry,
    load_security,
    open_state,
)
from mcp_security_proxy.core.proxy.audit import inspection_summaries
from mcp_security_proxy.core.proxy.control import ProxyControl
from mcp_security_proxy.core.proxy.instructions import STARTUP_PRINCIPAL, compose, releasable
from mcp_security_proxy.core.proxy.orchestrator import ProxyOrchestrator
from mcp_security_proxy.core.proxy.routing.correlation import CorrelationTracker
from mcp_security_proxy.core.proxy.routing.table import RoutingTable
from mcp_security_proxy.core.proxy.server import build_proxy_server
from mcp_security_proxy.core.proxy.transport.stdio_client import connect_stdio_upstream
from mcp_security_proxy.core.proxy.transport.streamable_http_client import (
    spawn_streamable_http_upstream,
)
from mcp_security_proxy.core.runner import DefenseCatalog, EntryPointCatalog
from mcp_security_proxy.services.history import History
from mcp_security_proxy.services.log import AuditSink, InstructionsRecord, JsonlAuditSink
from mcp_security_proxy.services.policy import PolicyError, PolicySnapshot
from mcp_security_proxy.services.registry import DefinitionBaselines

logger = logging.getLogger(__name__)


class ProxyApp:
    def __init__(
        self,
        server: Server,
        serve: Callable[[Server], Awaitable[None]],
        refresher: ToolRefresher | None = None,
    ) -> None:
        self.server = server
        self._serve = serve
        # Re-discovery on `tools/list_changed` (T2); exposed for tests.
        self.refresher = refresher

    async def serve(self) -> None:
        await self._serve(self.server)


def _connect_upstream(
    upstream: UpstreamServerConfig, command: str, notifications: UpstreamNotifications
) -> AbstractAsyncContextManager[ClientSession]:
    """`command` is what to launch: for a pinned server, the file that was hashed."""
    handler = notifications.handler(upstream.id)
    if upstream.transport == "stdio":
        return connect_stdio_upstream(
            command, upstream.args, handler, env=upstream.env, cwd=upstream.cwd
        )
    assert upstream.port is not None and upstream.url is not None  # enforced by config validation
    return spawn_streamable_http_upstream(
        command,
        upstream.args,
        upstream.host,
        upstream.port,
        upstream.url,
        handler,
        env=upstream.env,
        cwd=upstream.cwd,
    )


class _RawToolPage(BaseModel):
    """One `tools/list` page kept as plain JSON objects, so the upstream's key
    order and any field the typed model does not declare survive."""

    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)

    tools: list[dict[str, Any]]
    next_cursor: str | None = None


async def _raw_tool_definitions(session: ClientSession) -> list[dict[str, Any]]:
    """Every page of the upstream's tool list, fetched once, as raw JSON objects."""
    tools: list[dict[str, Any]] = []
    seen: set[str] = set()
    cursor: str | None = None
    while True:
        params = types.PaginatedRequestParams(cursor=cursor) if cursor else None
        page = await session.send_request(types.ListToolsRequest(params=params), _RawToolPage)
        tools.extend(page.tools)
        cursor = page.next_cursor
        if not cursor:
            return tools
        if cursor in seen:
            raise ValueError("upstream tools/list repeated a pagination cursor")
        seen.add(cursor)


def _share_tool_listing_with_session(session: ClientSession, tools: list[types.Tool]) -> None:
    """Give the session the listing already fetched, so it never lists again.

    The SDK checks a tool result against the output schema cached by
    `ClientSession.list_tools()`, and calls `list_tools()` itself the first time
    it meets a tool it has not cached. Transparent mode fetches the raw list
    without `list_tools()`, so without this a second `tools/list` would happen
    at the first call, and an upstream could serve a different `outputSchema`
    than the one inspected. The SDK has no public way to seed that cache, so
    this uses the same private method `list_tools()` uses to fill it; a test
    (`test_the_upstream_is_listed_once_*`) fails if the SDK stops behaving so.
    """
    session._absorb_tool_listing(types.ListToolsResult(tools=tools), complete=True)


async def _discover_tools(
    sessions: Mapping[str, ClientSession], *, transparent: bool = False
) -> RoutingTable:
    routing_table = RoutingTable(transparent=transparent)
    for server_id, session in sessions.items():
        tools, raw = await _list_server_tools(session, transparent=transparent)
        routing_table.register_server_tools(server_id, tools, raw)
    return routing_table


async def _list_server_tools(
    session: ClientSession, *, transparent: bool
) -> tuple[list[types.Tool], list[dict[str, Any]] | None]:
    """One server's tools, at startup and on re-discovery (T2)."""
    if transparent:
        # One fetch: the typed tool is built from the same JSON object the
        # agent will receive and the defenses and Registry will see.
        raw = await _raw_tool_definitions(session)
        tools = [types.Tool.model_validate(definition) for definition in raw]
        _share_tool_listing_with_session(session, tools)
        return tools, raw
    return list((await session.list_tools()).tools), None


def _upstream_identity(
    sessions: Mapping[str, ClientSession],
) -> tuple[types.Implementation | None, str | None]:
    """The sole upstream's `serverInfo` and `instructions`, as it reported them
    on initialize. No `serverInfo` means the proxy keeps its own name."""
    (session,) = sessions.values()  # transparent mode has exactly one (see ProxyConfig)
    return session.server_info, session.instructions


async def _inspected_instructions(
    sessions: Mapping[str, ClientSession], control: ProxyControl, audit: AuditSink
) -> str | None:
    """Each upstream's instructions that inspection released, in the proxy's
    own block (I4); the rest are withheld and logged."""
    forwarded: dict[str, str] = {}
    for server_id, session in sessions.items():
        text = session.instructions
        if not text:
            continue
        reports = await control.inspect_instructions(server_id, text)
        released = releasable(reports)
        await audit.write(
            InstructionsRecord(
                principal_id=STARTUP_PRINCIPAL.id,
                authenticated_by=STARTUP_PRINCIPAL.authenticated_by,
                server_id=server_id,
                forwarded=released,
                inspections=inspection_summaries(reports),
            )
        )
        if released:
            forwarded[server_id] = text
        else:
            logger.warning(
                "withholding %r's instructions: inspection did not release them", server_id
            )
    return compose(forwarded)


def _ensure_policy_targets_exist(policy: PolicySnapshot, routing_table: RoutingTable) -> None:
    unmatched = policy.unmatched_patterns(routed.tool_id for routed in routing_table.entries())
    if unmatched:
        names = ", ".join(str(pattern) for pattern in unmatched)
        raise PolicyError(f"policy rules match no discovered tool: {names}")


def warn_about_principal_mismatches(
    policy: PolicySnapshot, identity_principal_ids: frozenset[str]
) -> None:
    """Mismatches fail safe (default deny), so they are warned about, not fatal:
    one policy file may legitimately serve configs with different identities."""
    for principal_id in sorted(policy.principal_ids - identity_principal_ids):
        logger.warning(
            "policy principal %r matches no configured identity; its rules apply to nobody",
            principal_id,
        )
    for principal_id in sorted(identity_principal_ids - policy.principal_ids):
        logger.warning(
            "principal %r has no policy entry; every tool will be denied to it",
            principal_id,
        )


async def _recover_history(history: History) -> None:
    migrated = await history.migrate_legacy()
    if migrated:
        logger.warning(
            "%d task(s) had history in the old single-record format; rewritten as logs "
            "(ADR 0029), and their history versions restart at 1",
            migrated,
        )
    recovered = await history.recover_interrupted()
    if recovered:
        logger.warning(
            "%d task(s) had operations interrupted by a restart; marked outcome-unknown",
            recovered,
        )


@asynccontextmanager
async def build_app(
    config: ProxyConfig, catalog: DefenseCatalog | None = None
) -> AsyncIterator[ProxyApp]:
    """`catalog` defaults to the installed `mcp_security_proxy.defenses` entry points."""
    security = load_security(config, catalog or EntryPointCatalog())
    audit = JsonlAuditSink.create(config.audit_log_path)
    agent_facing = build_agent_facing(config)
    warn_about_principal_mismatches(security.policy, config.agent_principal_ids())
    integrity = check_servers(config.servers)

    async with AsyncExitStack() as stack:
        state = open_state(config.state)
        stack.push_async_callback(state.close)
        history = History(state)
        await _recover_history(history)

        notifications = UpstreamNotifications()
        sessions = {
            upstream.id: await stack.enter_async_context(
                _connect_upstream(upstream, integrity[upstream.id].command, notifications)
            )
            for upstream in config.servers
        }
        routing_table = await _discover_tools(sessions, transparent=config.transparent)
        _ensure_policy_targets_exist(security.policy, routing_table)
        registry = build_registry(routing_table, security.tool_semantics)
        baselines = DefinitionBaselines(
            state, canonical_form(config.transparent), equivalent=without_null_fields
        )
        await approve_current_definitions(registry, baselines)
        refresher = ToolRefresher(
            sessions,
            routing_table,
            registry,
            baselines,
            lambda session: _list_server_tools(session, transparent=config.transparent),
        )
        notifications.bind(refresher.schedule)
        stack.push_async_callback(refresher.aclose)

        control = build_control(security, registry, history, state)
        orchestrator = ProxyOrchestrator(
            routing=routing_table,
            upstreams=sessions,
            control=control,
            audit=audit,
            correlation=CorrelationTracker(),
            forward_meta=config.transparent,
            unmasked_meta_keys=config.audit_meta_allowlist,
        )
        server_info, instructions = (
            _upstream_identity(sessions)
            if config.transparent
            else (None, await _inspected_instructions(sessions, control, audit))
        )
        if instructions and config.transparent:
            logger.warning(
                "transparent mode forwards the upstream's server instructions unchanged "
                "(ADR 0023 decision 4); they are not inspected"
            )
        server = build_proxy_server(
            orchestrator,
            agent_facing.identity,
            server_info,
            instructions,
            verbatim_tools=config.transparent,
        )
        yield ProxyApp(server, agent_facing.serve, refresher)
