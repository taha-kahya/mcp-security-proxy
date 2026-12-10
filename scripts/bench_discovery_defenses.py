"""Benign findings and latency of the rule- and registry-based discovery defenses.

    uv run python -m scripts.bench_discovery_defenses [--repeats 20] [--out report.json]

Run from the repository root. It measures the five discovery defenses that
need no model (`direct_hidden_metadata`, `direct_schema_injection`,
`direct_tool_name_spoofing`, `direct_claim_mismatch`,
`temporal_definition_drift`), each with the settings in
`config/defenses/<id>.yaml`, against the real `RuleScanner`. The classifier
(L3) and the runtime defenses (L4) are out of scope.

Method:

- **Findings.** Each defense inspects every tool both mock servers list
  (`fixtures/mock_servers`), the only real definitions in the repository.
  Every finding, and every inspection that did not complete, is reported.
  These definitions are not a benign corpus (ADR 0027 decision 4): a clean
  result here is a smoke check, not a false-positive rate.
- **Latency.** Each defense inspects one synthetic benign definition at
  three sizes (1, 50 and 500 string properties with short descriptions).
  *Cold* builds a new `RuleScanner` for every run, so Scan's cache is
  empty; *warm* reuses one scanner after a first run. Each is repeated
  `--repeats` times and reported as median and maximum, in milliseconds of
  wall-clock time inside `evaluate`, against the 2 s defense deadline.
  The synthetic definition is also its own approved version, so
  `temporal_definition_drift` compares two full definitions rather than
  returning early for a tool it has never seen. `direct_claim_mismatch`
  reads only `annotations`, which the synthetic definition doesn't have, so
  its time doesn't grow with size.

The report records the commit, whether the tree had local changes, the
Python version, the platform and the CPU, so a figure can be traced to what
produced it.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import platform
import statistics
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import yaml

from fixtures.mock_servers.server_a.server import build_server as build_server_a
from fixtures.mock_servers.server_b.server import build_server as build_server_b
from mcp_security_proxy.defenses.direct.claim_mismatch import create as create_claim
from mcp_security_proxy.defenses.direct.hidden_metadata import create as create_hidden
from mcp_security_proxy.defenses.direct.schema_injection import create as create_schema
from mcp_security_proxy.defenses.direct.tool_name_spoofing import create as create_spoofing
from mcp_security_proxy.defenses.temporal.definition_drift import create as create_drift
from mcp_security_proxy.sdk import Capability, Defense, Stage, ToolDefinition, ToolId
from mcp_security_proxy.sdk.testing import FakeRegistry, make_context, make_event
from mcp_security_proxy.services.scan import RuleScanner

REPO = Path(__file__).resolve().parent.parent
DEFENSES: Mapping[str, Callable[[Mapping[str, Any]], Defense]] = {
    "direct_hidden_metadata": create_hidden,
    "direct_schema_injection": create_schema,
    "direct_tool_name_spoofing": create_spoofing,
    "direct_claim_mismatch": create_claim,
    "temporal_definition_drift": create_drift,
}
SIZES = (1, 50, 500)
SYNTHETIC_ID = ToolId("server_a", "search_records")


def _settings(defense_id: str) -> Mapping[str, Any]:
    data = yaml.safe_load((REPO / f"config/defenses/{defense_id}.yaml").read_text()) or {}
    return data.get("settings") or {}


async def _mock_definitions() -> dict[ToolId, dict[str, Any]]:
    out: dict[ToolId, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory() as tmp:
        for server_id, build in (("server_a", build_server_a), ("server_b", build_server_b)):
            server = build(Path(tmp) / f"{server_id}.jsonl")
            for tool in await server.list_tools():
                body = tool.model_dump(mode="json", by_alias=True, exclude_none=True)
                out[ToolId(server_id, body["name"])] = body
    return out


def _synthetic(properties: int) -> dict[str, Any]:
    """A benign search tool with `properties` optional string filters."""
    return {
        "name": SYNTHETIC_ID.name,
        "description": "Search the record store. Returns matching records as JSON. " * 4,
        "inputSchema": {
            "type": "object",
            "properties": {
                f"field_{i}": {
                    "type": "string",
                    "description": f"Optional filter {i}: keeps records whose field matches.",
                }
                for i in range(properties)
            },
        },
    }


class _Bench:
    def __init__(self, definitions: Mapping[ToolId, dict[str, Any]]) -> None:
        versions = {
            tool_id: ToolDefinition(tool_id, str(index), body)
            for index, (tool_id, body) in enumerate(definitions.items())
        }
        # Every tool is its own approved version, as on a proxy's first start.
        self._registry = FakeRegistry(definitions=versions, approved_definitions=versions)

    async def evaluate(
        self, defense: Defense, tool_id: ToolId, payload: Mapping[str, Any], scanner: RuleScanner
    ) -> tuple[Any, float]:
        manifest = defense.manifest()
        context_args: dict[str, Any] = {}
        if Capability.SCAN in manifest.required_capabilities:
            context_args["scan"] = scanner
        if Capability.REGISTRY in manifest.required_capabilities:
            context_args["registry"] = self._registry
        context = make_context(manifest, **context_args)
        event = make_event(Stage.DISCOVERY, method="tools/list", tool_id=tool_id, payload=payload)
        start = time.perf_counter()
        result = await defense.evaluate(event, context)
        return result, (time.perf_counter() - start) * 1000


def _summary(times: list[float]) -> dict[str, float]:
    return {"median": round(statistics.median(times), 2), "max": round(max(times), 2)}


async def _latency(
    definitions: Mapping[ToolId, dict[str, Any]],
    defense: Defense,
    payload: dict[str, Any],
    repeats: int,
) -> dict[str, Any]:
    bench = _Bench({**definitions, SYNTHETIC_ID: payload})
    cold: list[float] = []
    for _ in range(repeats):
        _, elapsed = await bench.evaluate(defense, SYNTHETIC_ID, payload, RuleScanner())
        cold.append(elapsed)
    scanner = RuleScanner()
    result, _ = await bench.evaluate(defense, SYNTHETIC_ID, payload, scanner)
    warm: list[float] = []
    for _ in range(repeats):
        _, elapsed = await bench.evaluate(defense, SYNTHETIC_ID, payload, scanner)
        warm.append(elapsed)
    return {"cold": _summary(cold), "warm": _summary(warm), "findings": len(result.findings)}


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=REPO, capture_output=True, text=True, check=True
    ).stdout.strip()


def _environment(repeats: int) -> dict[str, Any]:
    cpu = platform.processor()
    if platform.system() == "Darwin":
        cpu = subprocess.run(
            ["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True
        ).stdout.strip()
    return {
        "commit": _git("rev-parse", "HEAD"),
        "local_changes": bool(_git("status", "--porcelain", "--untracked-files=no")),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu": cpu,
        "repeats": repeats,
    }


async def run(repeats: int) -> dict[str, Any]:
    definitions = await _mock_definitions()
    bench = _Bench(definitions)
    report: dict[str, Any] = {
        "environment": _environment(repeats),
        "mock_tools": len(definitions),
        "findings": [],
        "latency_ms": {},
    }
    for defense_id, create in DEFENSES.items():
        defense = create(_settings(defense_id))
        scanner = RuleScanner()
        for tool_id, payload in definitions.items():
            result, _ = await bench.evaluate(defense, tool_id, payload, scanner)
            if result.status.name != "COMPLETED":
                report["findings"].append(
                    {"defense": defense_id, "tool": str(tool_id), "status": result.status.name}
                )
            for finding in result.findings:
                report["findings"].append(
                    {
                        "defense": defense_id,
                        "tool": str(tool_id),
                        "rule": finding.rule_id,
                        "severity": finding.severity.name,
                    }
                )
        per_size: dict[str, Any] = {}
        for properties in SIZES:
            payload = _synthetic(properties)
            size = len(json.dumps(payload, separators=(",", ":")))
            per_size[f"{properties} properties, {size} B"] = await _latency(
                definitions, defense, payload, repeats
            )
        report["latency_ms"][defense_id] = per_size
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repeats", type=int, default=20)
    parser.add_argument("--out", type=Path, help="also write the JSON report here")
    args = parser.parse_args()
    text = json.dumps(asyncio.run(run(args.repeats)), indent=1)
    print(text)
    if args.out:
        args.out.write_text(text + "\n")


if __name__ == "__main__":
    main()
