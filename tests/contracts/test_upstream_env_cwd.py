"""Contract tests for the optional per-upstream `env` and `cwd` (issue #16).

A small MCP server, written to a temporary file, reports its working directory and two
environment variables. Over stdio, explicit `env` entries reach the child on top of the
MCP SDK's filtered environment, and an unrelated variable of the proxy's own environment
stays absent. A spawned Streamable HTTP child inherits the proxy's whole environment,
with `env` added on top. A relative `command` is launched from the proxy's directory,
not from `cwd`. Omitted fields keep the old behaviour.
"""

from __future__ import annotations

import json
import socket
import sys
import textwrap
from pathlib import Path

import pytest
import yaml

from mcp_security_proxy.app.config import ConfigError, UpstreamServerConfig, load_config
from mcp_security_proxy.app.integrity import check_server
from mcp_security_proxy.core.proxy.transport.stdio_client import connect_stdio_upstream
from mcp_security_proxy.core.proxy.transport.streamable_http_client import (
    spawn_streamable_http_upstream,
)

PARENT_ONLY = "MSP_TEST_PARENT_ONLY"
EXPLICIT = "MSP_TEST_EXPLICIT"

REPORTER = textwrap.dedent(
    """
    import json, os, sys
    from mcp.server.mcpserver import MCPServer

    server = MCPServer(name="env_reporter")

    @server.tool()
    def report() -> str:
        return json.dumps({
            "cwd": os.getcwd(),
            "explicit": os.environ.get("MSP_TEST_EXPLICIT"),
            "parent_only": os.environ.get("MSP_TEST_PARENT_ONLY"),
        })

    if sys.argv[1] == "stdio":
        server.run(transport="stdio")
    else:
        server.run(transport="streamable-http", host="127.0.0.1", port=int(sys.argv[2]))
    """
)


@pytest.fixture
def reporter(tmp_path: Path) -> Path:
    path = tmp_path / "env_reporter.py"
    path.write_text(REPORTER, encoding="utf-8")
    return path


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _report(result: object) -> dict[str, str | None]:
    text = result.content[0].text  # type: ignore[attr-defined]
    return json.loads(text)


async def test_stdio_env_extends_the_filtered_environment_and_cwd_applies(
    reporter: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(PARENT_ONLY, "must-not-leak")
    workdir = tmp_path / "work"
    workdir.mkdir()
    async with connect_stdio_upstream(
        sys.executable, [str(reporter), "stdio"], env={EXPLICIT: "given"}, cwd=workdir
    ) as session:
        report = _report(await session.call_tool("report", {}))
    assert report["explicit"] == "given"
    assert report["parent_only"] is None
    assert Path(report["cwd"]).resolve() == workdir.resolve()


async def test_stdio_without_env_or_cwd_keeps_the_defaults(
    reporter: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(PARENT_ONLY, "must-not-leak")
    async with connect_stdio_upstream(sys.executable, [str(reporter), "stdio"]) as session:
        report = _report(await session.call_tool("report", {}))
    assert report["explicit"] is None
    assert report["parent_only"] is None
    assert Path(report["cwd"]).resolve() == Path.cwd().resolve()


async def test_http_child_inherits_the_environment_with_env_on_top_and_uses_cwd(
    reporter: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(PARENT_ONLY, "inherited")
    workdir = tmp_path / "work"
    workdir.mkdir()
    host, port = "127.0.0.1", _free_port()
    async with spawn_streamable_http_upstream(
        sys.executable,
        [str(reporter), "http", str(port)],
        host,
        port,
        f"http://{host}:{port}/mcp",
        env={EXPLICIT: "given"},
        cwd=workdir,
    ) as session:
        report = _report(await session.call_tool("report", {}))
    assert report["explicit"] == "given"
    assert report["parent_only"] == "inherited"
    assert Path(report["cwd"]).resolve() == workdir.resolve()


def _load_server(tmp_path: Path, server: dict[str, object]) -> UpstreamServerConfig:
    document = {
        "identity": {"stdio_principal": "agent"},
        "policy_path": "policy.yaml",
        "audit_log_path": "audit.jsonl",
        "servers": [{"id": "server_a", "command": "python", **server}],
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    return load_config(path).servers[0]


def test_config_accepts_env_and_cwd_and_defaults_to_none(tmp_path: Path) -> None:
    upstream = _load_server(tmp_path, {"env": {"A": "1"}, "cwd": "some/dir"})
    assert upstream.env == {"A": "1"}
    assert upstream.cwd == Path("some/dir")
    upstream = _load_server(tmp_path, {})
    assert upstream.env is None and upstream.cwd is None


def test_config_rejects_non_string_env_values(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        _load_server(tmp_path, {"env": {"A": [1, 2]}})


@pytest.mark.skipif(sys.platform == "win32", reason="relies on POSIX shebang scripts")
async def test_an_unpinned_relative_command_launches_from_the_proxy_directory_not_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The same relative path exists under the proxy's directory and under `cwd`;
    # each script says which one ran.
    proxy_dir, other = tmp_path / "proxy", tmp_path / "other"
    for directory in (proxy_dir, other):
        (directory / "bin").mkdir(parents=True)
        impl = directory / "impl.py"
        impl.write_text(
            REPORTER.replace('"cwd": os.getcwd()', f'"cwd": {str(directory)!r}'), encoding="utf-8"
        )
        # A shell wrapper, since a shebang cannot hold an interpreter path with spaces.
        script = directory / "bin" / "srv"
        script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{impl}" "$@"\n', encoding="utf-8")
        script.chmod(0o755)
    monkeypatch.chdir(proxy_dir)
    upstream = UpstreamServerConfig(id="srv", command="bin/srv", args=["stdio"], cwd=other)
    command = check_server(upstream).command
    assert Path(command) == (proxy_dir / "bin" / "srv").absolute()
    async with connect_stdio_upstream(command, upstream.args, cwd=upstream.cwd) as session:
        report = _report(await session.call_tool("report", {}))
    assert Path(report["cwd"]) == proxy_dir
