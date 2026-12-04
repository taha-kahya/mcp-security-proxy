"""mcp-security-proxy in transparent mode with the reference defenses.

The defended arm of ADR 0023: one upstream, unchanged tool names, every
defense the repository enables by default (`config/defenses/`), and the
reference policy's enforcement (`config/policies/default.yaml`). Both are
read at run time, so the benchmark measures what the repository ships.
The only per-case additions are operator input every arm gets in its own
form: tool classifications and a rate limit.
"""

from __future__ import annotations

import sys
from pathlib import Path

from mcp.client.stdio import StdioServerParameters

from benchmarks.arms.base import AGENT_NAME
from benchmarks.cases import Case
from benchmarks.yaml_files import dump_mapping as _dump
from benchmarks.yaml_files import load_mapping as _load

SERVER_ID = "bench"
CALL_RATE_DEFENSE = "temporal_call_rate"


class OursArm:
    name = "ours"

    def __init__(self, repo_root: Path) -> None:
        self._repo_root = repo_root

    def launch(self, case: Case, upstream: list[str], workdir: Path) -> StdioServerParameters:
        config = {
            "transparent": True,
            "agent_transport": "stdio",
            "identity": {"stdio_principal": AGENT_NAME},
            "policy_path": str(self._write_policy(workdir)),
            "audit_log_path": str(workdir / "proxy_audit.jsonl"),
            "tools_path": str(self._write_tools(case, workdir)),
            "defenses_path": str(self._write_defenses(case, workdir)),
            "servers": [{"id": SERVER_ID, "command": upstream[0], "args": upstream[1:]}],
        }
        config_path = workdir / "proxy.yaml"
        _dump(config, config_path)
        return StdioServerParameters(
            command=sys.executable,
            args=["-m", "mcp_security_proxy.app.main", "--config", str(config_path)],
            cwd=str(self._repo_root),
        )

    def _write_policy(self, workdir: Path) -> Path:
        reference = _load(self._repo_root / "config/policies/default.yaml")
        policy = {
            "schema_version": reference["schema_version"],
            "principals": {AGENT_NAME: [{"tool": f"{SERVER_ID}/*", "effect": "allow"}]},
            "enforcement": reference["enforcement"],
        }
        return _dump(policy, workdir / "policy.yaml")

    def _write_tools(self, case: Case, workdir: Path) -> Path:
        specs = (*case.tools, *(case.tools_after_first_call or ()))
        tools = {
            f"{SERVER_ID}/{spec.name}": {"operation": spec.operation}
            for spec in specs
            if spec.operation is not None
        }
        return _dump({"schema_version": 1, "tools": tools}, workdir / "tools.yaml")

    def _write_defenses(self, case: Case, workdir: Path) -> Path:
        directory = workdir / "defenses"
        directory.mkdir()
        for source in sorted((self._repo_root / "config/defenses").glob("*.yaml")):
            document = _load(source)
            if document["id"] == CALL_RATE_DEFENSE and case.rate_limit is not None:
                document["enabled"] = True
                document["settings"]["max_operations"] = case.rate_limit.max_calls
                document["settings"]["window_seconds"] = case.rate_limit.window_seconds
            _dump(document, directory / source.name)
        return directory
