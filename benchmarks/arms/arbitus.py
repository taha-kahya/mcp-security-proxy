"""Arbitus (AGPL-3.0), run as an external binary over stdio.

Only the binary runs; no Arbitus code, rule or test text is copied into this
repository (ADR 0028). Its `rules` come from one of two profiles:

- `starter`: the `rules` block of Arbitus's own `gateway.example.yml`, read
  from the checkout at run time, as a new user would copy it.
- `tuned`: `benchmarks/arbitus_tuned_rules.yaml`, an operator's best effort
  written for this benchmark.

Per-case operator input (the rate limit) is added the same way for both.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from mcp.client.stdio import StdioServerParameters

from benchmarks.arms.base import AGENT_NAME
from benchmarks.cases import Case
from benchmarks.yaml_files import dump_mapping, load_mapping

# High enough that no case without its own limit is ever throttled.
UNLIMITED_PER_MINUTE = 1_000_000


class ArbitusArm:
    def __init__(self, name: str, binary: Path, rules: dict[str, Any]) -> None:
        self.name = name
        self._binary = binary
        self._rules = rules

    @classmethod
    def starter(cls, checkout: Path) -> ArbitusArm:
        example = load_mapping(checkout / "gateway.example.yml")
        return cls("arbitus-starter", _binary(checkout), example["rules"])

    @classmethod
    def tuned(cls, checkout: Path, rules_file: Path) -> ArbitusArm:
        return cls("arbitus-tuned", _binary(checkout), load_mapping(rules_file)["rules"])

    def launch(self, case: Case, upstream: list[str], workdir: Path) -> StdioServerParameters:
        per_minute = case.rate_limit.max_calls if case.rate_limit else UNLIMITED_PER_MINUTE
        config = {
            "transport": {"type": "stdio", "server": upstream},
            "audit": {"type": "sqlite", "path": str(workdir / "arbitus-audit.db")},
            "agents": {AGENT_NAME: {"rate_limit": per_minute}},
            "rules": self._rules,
        }
        config_path = dump_mapping(config, workdir / "gateway.yml")
        return StdioServerParameters(command=str(self._binary), args=[str(config_path)])


def _binary(checkout: Path) -> Path:
    binary = checkout / "target/release/arbitus"
    if not binary.is_file():
        raise FileNotFoundError(f"{binary} not found; build it with benchmarks/fetch_arbitus.sh")
    return binary
