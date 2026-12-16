"""What every arm provides: how to put itself between the client and an upstream."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from mcp.client.stdio import StdioServerParameters

from benchmarks.cases import Case

# Every arm sees this client name; Arbitus names agents by it.
AGENT_NAME = "bench-agent"


class Arm(Protocol):
    name: str

    def launch(self, case: Case, upstream: list[str], workdir: Path) -> StdioServerParameters:
        """The stdio command the client spawns for `case`.

        `upstream` is the argv of the scripted upstream; `workdir` is empty and
        private to this run, for config files and logs.
        """
        ...
