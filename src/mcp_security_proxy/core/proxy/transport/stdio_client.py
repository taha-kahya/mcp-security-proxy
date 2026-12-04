"""Proxy's outbound stdio connection to a single upstream MCP server."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from mcp import ClientSession
from mcp.client.session import MessageHandlerFnT
from mcp.client.stdio import StdioServerParameters, stdio_client


@asynccontextmanager
async def connect_stdio_upstream(
    command: str,
    args: list[str],
    message_handler: MessageHandlerFnT | None = None,
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> AsyncIterator[ClientSession]:
    """`message_handler` receives the server's notifications, such as
    `notifications/tools/list_changed`.

    The child starts from the MCP SDK's filtered default environment; `env`
    entries are added on top of it. A variable of the proxy's own environment
    that the SDK does not pass stays absent. `cwd` is the child's working
    directory (the proxy's own when omitted)."""
    params = StdioServerParameters(command=command, args=args, env=env, cwd=cwd)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write, message_handler=message_handler) as session:
            await session.initialize()
            yield session
