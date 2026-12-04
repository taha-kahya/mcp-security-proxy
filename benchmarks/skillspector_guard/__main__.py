"""Run the SkillSpector guard between an agent and one upstream, over stdio.

    python -m benchmarks.skillspector_guard <config.json>

The config names the upstream argv, the SkillSpector executable, the
recommendations that block a tool, and a private work directory.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from benchmarks.skillspector_guard.relay import Relay
from benchmarks.skillspector_guard.scanner import Scanner


async def _main(config_path: Path) -> None:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    workdir = Path(config["workdir"])
    with (workdir / "skillspector_verdicts.jsonl").open("a", encoding="utf-8") as log:
        async with Scanner(config["skillspector"], workdir / "manifests") as scanner:
            relay = Relay(scanner, frozenset(config["block_on"]), log)
            await relay.run(config["upstream"])


if __name__ == "__main__":
    asyncio.run(_main(Path(sys.argv[1])))
