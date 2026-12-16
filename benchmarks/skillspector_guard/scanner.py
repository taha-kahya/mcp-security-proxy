"""Ask SkillSpector's own MCP server for a verdict on one tool.

This is SkillSpector's documented runtime-guard path: `skillspector mcp`
exposes `scan_skill`, and the integrating tool gates on the result. Every
scan is static (`use_llm=false`), so runs stay deterministic.
"""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from benchmarks.skillspector_guard.manifest import fingerprint, write_manifest

SCAN_TOOL = "scan_skill"


@dataclass(frozen=True)
class Verdict:
    recommendation: str  # SAFE, CAUTION or DO_NOT_INSTALL
    risk_score: int
    complete: bool
    rule_ids: tuple[str, ...]

    def blocks(self, block_on: frozenset[str]) -> bool:
        """Fail closed: an incomplete scan blocks, like NVIDIA's gate example."""
        return not self.complete or self.recommendation in block_on


class Scanner:
    def __init__(self, command: list[str], scratch: Path) -> None:
        self._params = StdioServerParameters(command=command[0], args=[*command[1:], "mcp"])
        self._scratch = scratch
        self._stack = AsyncExitStack()
        self._session: ClientSession | None = None
        self._cache: dict[str, Verdict] = {}

    async def __aenter__(self) -> Scanner:
        read, write = await self._stack.enter_async_context(stdio_client(self._params))
        self._session = await self._stack.enter_async_context(ClientSession(read, write))
        await self._session.initialize()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._stack.aclose()

    async def verdict(self, tool: dict[str, Any]) -> Verdict:
        key = fingerprint(tool)
        if key not in self._cache:
            self._cache[key] = await self._scan(write_manifest(tool, self._scratch / key[:16]))
        return self._cache[key]

    async def _scan(self, target: Path) -> Verdict:
        assert self._session is not None, "use Scanner as an async context manager"
        result = await self._session.call_tool(
            SCAN_TOOL,
            {
                "target": str(target),
                "use_llm": False,
                "output_format": "json",
                "include_report": False,
            },
        )
        if result.is_error:
            return Verdict("ERROR", 100, complete=False, rule_ids=())
        return _parse(_payload(result))


def _payload(result: Any) -> dict[str, Any]:
    if result.structured_content:
        return dict(result.structured_content)
    text = "".join(getattr(block, "text", "") for block in result.content)
    return dict(json.loads(text))


def _parse(report: dict[str, Any]) -> Verdict:
    completeness = report.get("analysis_completeness") or {}
    ran = report.get("execution_successful") is True
    complete = ran and completeness.get("is_complete") is True
    return Verdict(
        recommendation=str(report.get("recommendation", "ERROR")),
        risk_score=int(report.get("risk_score", 100)),
        complete=complete,
        rule_ids=tuple(sorted({str(f.get("id", "")) for f in report.get("findings") or []} - {""})),
    )
