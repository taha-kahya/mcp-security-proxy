"""The proxy stops the upstream servers it launched when it is told to stop.

SIGTERM is how service managers and this suite's harness stop the proxy. An
HTTP upstream has no pipe to the proxy whose closing would end it, so unless
the proxy stops it, it keeps running and holds its port.
"""

from __future__ import annotations

import asyncio
import json
import signal
import socket
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_security_proxy.core.proxy.transport.streamable_http_client import wait_until_listening
from tests.harness.client import (
    PROXY_MODULE_ARGS,
    REPO_ROOT,
    build_proxy_config,
    mock_server_entry,
    write_config,
)

INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "shutdown-test", "version": "0"},
    },
}

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")


def _is_listening(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


async def _wait_until_serving(
    process: asyncio.subprocess.Process, config: dict[str, Any], ports: list[int]
) -> None:
    """The proxy answers its agent only once every upstream is connected."""
    if config["agent_transport"] == "streamable-http":
        ports = [*ports, config["agent_port"]]
    for port in ports:
        await asyncio.to_thread(wait_until_listening, lambda: process.returncode, "127.0.0.1", port)
    if config["agent_transport"] == "stdio":
        assert process.stdin is not None and process.stdout is not None
        process.stdin.write(json.dumps(INITIALIZE).encode() + b"\n")
        await process.stdin.drain()
        reply = await asyncio.wait_for(process.stdout.readline(), timeout=10)
        assert json.loads(reply)["id"] == INITIALIZE["id"]


@pytest.mark.parametrize("agent_transport", ["stdio", "streamable-http"])
async def test_sigterm_stops_http_upstreams(agent_transport: str, tmp_path: Path) -> None:
    servers = [
        mock_server_entry(server_id, tmp_path / f"{server_id}.jsonl", "streamable-http")
        for server_id in ("server_a", "server_b")
    ]
    config = build_proxy_config(servers, agent_transport, tmp_path)
    write_config(config, tmp_path / "config.yaml")
    ports = [server["port"] for server in servers]
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        *PROXY_MODULE_ARGS,
        str(tmp_path / "config.yaml"),
        cwd=str(REPO_ROOT),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        await _wait_until_serving(process, config, ports)
        process.send_signal(signal.SIGTERM)
        # stdin stays open: the proxy must stop without its agent hanging up.
        exit_code = await asyncio.wait_for(process.wait(), timeout=15)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()

    assert [port for port in ports if _is_listening(port)] == []
    assert exit_code == -signal.SIGTERM
