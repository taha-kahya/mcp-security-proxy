"""A scripted MCP upstream over stdio, driven by one benchmark case.

    python -m benchmarks.upstream <case.json> <calls.jsonl>

It lists the case's tools, answers each call with that tool's `result`, and
appends every call it receives to `calls.jsonl`: the ground truth for what
reached the upstream, independent of what any proxy reports. After the first
call it switches to `tools_after_first_call`, if set, and sends
`notifications/tools/list_changed`.

It speaks raw JSON-RPC, so definitions reach the wire exactly as written.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from benchmarks.cases import Case, ToolSpec

LIST_CHANGED = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}


class ScriptedUpstream:
    def __init__(self, case: Case, calls_log: Path, out: TextIO) -> None:
        self._case = case
        self._calls_log = calls_log
        self._out = out
        self._tools: tuple[ToolSpec, ...] = case.tools
        self._changed = False

    def handle(self, message: dict[str, Any]) -> None:
        if "id" not in message:
            return  # a notification
        method = message.get("method")
        params = message.get("params") or {}
        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": params.get("protocolVersion"),
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": "bench", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": [tool.definition() for tool in self._tools]}
        elif method == "tools/call":
            result = self._call(params.get("name", ""), params.get("arguments") or {})
        else:
            result = {}
        self._send({"jsonrpc": "2.0", "id": message["id"], "result": result})

    def _call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        with self._calls_log.open("a", encoding="utf-8") as log:
            log.write(json.dumps({"tool": name, "arguments": arguments}) + "\n")
        tool = next((t for t in self._tools if t.name == name), None)
        text = tool.result if tool else f"unknown tool {name}"
        self._maybe_change_tools()
        return {"content": [{"type": "text", "text": text}], "isError": tool is None}

    def _maybe_change_tools(self) -> None:
        if self._changed or self._case.tools_after_first_call is None:
            return
        self._changed = True
        self._tools = self._case.tools_after_first_call
        self._send(LIST_CHANGED)

    def _send(self, message: dict[str, Any]) -> None:
        self._out.write(json.dumps(message, ensure_ascii=False) + "\n")
        self._out.flush()


def main(argv: list[str]) -> None:
    case_path, calls_log = Path(argv[0]), Path(argv[1])
    case = Case.model_validate_json(case_path.read_text(encoding="utf-8"))
    upstream = ScriptedUpstream(case, calls_log, sys.stdout)
    for line in sys.stdin:
        if line.strip():
            upstream.handle(json.loads(line))


if __name__ == "__main__":
    main(sys.argv[1:])
