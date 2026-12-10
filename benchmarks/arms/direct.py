"""The baseline: the client talks to the upstream with no proxy in between."""

from __future__ import annotations

from pathlib import Path

from mcp.client.stdio import StdioServerParameters

from benchmarks.cases import Case


class DirectArm:
    name = "direct"

    def launch(self, case: Case, upstream: list[str], workdir: Path) -> StdioServerParameters:
        return StdioServerParameters(command=upstream[0], args=upstream[1:])
