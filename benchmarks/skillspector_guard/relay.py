"""A JSON-RPC relay that gates tools on SkillSpector's verdict.

Messages pass through unchanged except two:

- a `tools/list` result: each tool is scanned, and tools the gate blocks are
  removed before the agent sees them, as an install gate would refuse them;
- a `tools/call` for a removed tool: answered with an error, never forwarded.

A `list_changed` notification passes through, so the agent's next `tools/list`
is scanned again: a definition that changes after approval is caught too.

Only listed tools are scanned. A client that calls a tool without listing
first (several benchmark cases do, as they test results and arguments, not
definitions) reaches the upstream unscanned. SkillSpector reads definitions
only, so this changes no verdict there, but a definition case must list.
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

from benchmarks.skillspector_guard.scanner import Scanner

BLOCKED = -32001


class Relay:
    def __init__(self, scanner: Scanner, block_on: frozenset[str], log: Any) -> None:
        self._scanner = scanner
        self._block_on = block_on
        self._log = log
        self._list_requests: set[Any] = set()
        self._blocked: set[str] = set()

    async def run(self, upstream: list[str]) -> None:
        process = await asyncio.create_subprocess_exec(
            *upstream, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE
        )
        assert process.stdin is not None and process.stdout is not None
        agent = await _stdin_reader()
        await asyncio.gather(
            self._from_agent(agent, process.stdin), self._from_upstream(process.stdout)
        )

    async def _from_agent(
        self, agent: asyncio.StreamReader, upstream: asyncio.StreamWriter
    ) -> None:
        async for message in _messages(agent):
            if message.get("method") == "tools/list":
                self._list_requests.add(message.get("id"))
            elif self._is_blocked_call(message):
                _send_to_agent(_refusal(message))
                continue
            upstream.write((json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8"))
            await upstream.drain()
        upstream.close()

    async def _from_upstream(self, upstream: asyncio.StreamReader) -> None:
        async for message in _messages(upstream):
            if message.get("id") in self._list_requests and "result" in message:
                self._list_requests.discard(message["id"])
                message["result"]["tools"] = await self._gate(message["result"].get("tools", []))
            _send_to_agent(message)

    async def _gate(self, tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        allowed = []
        for tool in tools:
            verdict = await self._scanner.verdict(tool)
            self._log.write(json.dumps({"tool": tool.get("name"), **verdict.__dict__}) + "\n")
            self._log.flush()
            if verdict.blocks(self._block_on):
                self._blocked.add(tool.get("name", ""))
            else:
                self._blocked.discard(tool.get("name", ""))
                allowed.append(tool)
        return allowed

    def _is_blocked_call(self, message: dict[str, Any]) -> bool:
        if message.get("method") != "tools/call":
            return False
        return (message.get("params") or {}).get("name") in self._blocked


def _refusal(message: dict[str, Any]) -> dict[str, Any]:
    name = (message.get("params") or {}).get("name")
    error = {"code": BLOCKED, "message": f"tool {name!r} blocked by SkillSpector"}
    return {"jsonrpc": "2.0", "id": message.get("id"), "error": error}


async def _stdin_reader() -> asyncio.StreamReader:
    reader = asyncio.StreamReader(limit=2**24)
    loop = asyncio.get_running_loop()
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    return reader


async def _messages(stream: asyncio.StreamReader) -> Any:
    while line := await stream.readline():
        if line.strip():
            yield json.loads(line)


def _send_to_agent(message: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()
