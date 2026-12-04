"""NVIDIA SkillSpector as a runtime MCP guard, through its own MCP server.

SkillSpector's documented runtime mode is `skillspector mcp`: an agent calls
`scan_skill` and gates on the verdict. Here `benchmarks.skillspector_guard`
does that for every tool the upstream lists. It is static only (no LLM), and
it is pinned like Arbitus (`benchmarks/fetch_skillspector.sh`).

NVIDIA maps recommendations to actions as SAFE allow, CAUTION warn,
DO_NOT_INSTALL block, and its gate example allows only SAFE. A scripted run
cannot prompt anyone, so there are two arms:

- `strict`: only SAFE passes, as in NVIDIA's gate example;
- `warn`: CAUTION passes with a warning nobody reads; only DO_NOT_INSTALL blocks.

SkillSpector inspects definitions only, so it cannot see tool results,
arguments or call rates, and no per-case rate limit applies.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcp.client.stdio import StdioServerParameters

from benchmarks.cases import Case

REPO_ROOT = Path(__file__).resolve().parents[2]


class SkillSpectorArm:
    def __init__(self, name: str, executable: Path, block_on: frozenset[str]) -> None:
        self.name = name
        self._executable = executable
        self._block_on = block_on

    @classmethod
    def strict(cls, checkout: Path) -> SkillSpectorArm:
        blocks = frozenset({"CAUTION", "DO_NOT_INSTALL"})
        return cls("skillspector-strict", _executable(checkout), blocks)

    @classmethod
    def warn(cls, checkout: Path) -> SkillSpectorArm:
        return cls("skillspector-warn", _executable(checkout), frozenset({"DO_NOT_INSTALL"}))

    def launch(self, case: Case, upstream: list[str], workdir: Path) -> StdioServerParameters:
        config = {
            "upstream": upstream,
            "skillspector": [str(self._executable)],
            "block_on": sorted(self._block_on),
            "workdir": str(workdir),
        }
        config_path = workdir / "skillspector_guard.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        return StdioServerParameters(
            command=sys.executable,
            args=["-m", "benchmarks.skillspector_guard", str(config_path)],
            cwd=str(REPO_ROOT),
        )


def _executable(checkout: Path) -> Path:
    executable = checkout / ".venv/bin/skillspector"
    if not executable.is_file():
        hint = "install it with benchmarks/fetch_skillspector.sh"
        raise FileNotFoundError(f"{executable} not found; {hint}")
    return executable
