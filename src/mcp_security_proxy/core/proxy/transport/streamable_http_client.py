"""Proxy's outbound Streamable HTTP connection to a single upstream MCP server.

Per 0003, the proxy still owns the upstream subprocess's lifecycle even over
HTTP. Unlike stdio, connecting doesn't reuse the subprocess's own stdio pipes:
the proxy must wait for the spawned process's HTTP listener to come up, then
connect by URL. Session resumption (Last-Event-ID) is explicitly out of scope
for V1 -- see 0008.
"""

from __future__ import annotations

import asyncio
import os
import socket
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from mcp import ClientSession
from mcp.client.session import MessageHandlerFnT
from mcp.client.streamable_http import streamable_http_client


class UpstreamProcessExited(RuntimeError):
    def __init__(self, exit_code: int) -> None:
        self.exit_code = exit_code
        super().__init__(f"upstream server process exited with code {exit_code} before listening")


class UpstreamPortInUse(RuntimeError):
    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        super().__init__(f"{host}:{port} is already in use by another process")


def ensure_port_free(host: str, port: int) -> None:
    try:
        with socket.create_connection((host, port), timeout=0.2):
            pass
    except OSError:
        return
    raise UpstreamPortInUse(host, port)


def wait_until_listening(
    poll: Callable[[], int | None], host: str, port: int, timeout_seconds: float = 10.0
) -> None:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        exit_code = poll()
        if exit_code is not None:
            raise UpstreamProcessExited(exit_code)
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"upstream server did not start listening on {host}:{port}")


@asynccontextmanager
async def spawn_streamable_http_upstream(
    command: str,
    args: list[str],
    host: str,
    port: int,
    url: str,
    message_handler: MessageHandlerFnT | None = None,
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> AsyncIterator[ClientSession]:
    """The child inherits the proxy's whole environment, with `env` entries
    added on top; `cwd` is its working directory (the proxy's own when
    omitted)."""
    await asyncio.to_thread(ensure_port_free, host, port)

    # stdout/stderr must never be inherited: if the proxy's own agent-facing
    # transport is stdio, an inherited stdout here would interleave this
    # subprocess's own output (e.g. uvicorn's access log) into the proxy's
    # stdio protocol stream and corrupt it.
    process = await asyncio.create_subprocess_exec(
        command,
        *args,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
        env={**os.environ, **env} if env is not None else None,
        cwd=cwd,
    )
    try:
        await asyncio.to_thread(wait_until_listening, lambda: process.returncode, host, port)
        async with streamable_http_client(url) as streams:
            read, write = streams[0], streams[1]
            async with ClientSession(read, write, message_handler=message_handler) as session:
                await session.initialize()
                yield session
    finally:
        if process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except TimeoutError:
                process.kill()
                await process.wait()
