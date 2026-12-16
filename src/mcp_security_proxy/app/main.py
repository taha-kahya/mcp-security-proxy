from __future__ import annotations

import argparse
import asyncio
import signal
from pathlib import Path
from types import FrameType

from mcp_security_proxy.app.config import load_config
from mcp_security_proxy.app.wiring import ProxyApp, build_app


async def _run(config_path: Path) -> None:
    """Serve until the agent hangs up or SIGTERM arrives, then clean up.

    By default SIGTERM ends the process at once, and the upstream servers the
    proxy launched would outlive it. Here it cancels this task instead, so
    `build_app` stops them first.
    """
    config = load_config(config_path)
    loop, task = asyncio.get_running_loop(), asyncio.current_task()
    assert task is not None
    terminated = False

    def on_sigterm(signum: int, frame: FrameType | None) -> None:
        nonlocal terminated
        terminated = True
        _ignore_sigterm()
        loop.call_soon_threadsafe(task.cancel)

    # Not `loop.add_signal_handler`: uvicorn replaces this handler while it
    # serves, and raises the signal again for it after a graceful shutdown.
    signal.signal(signal.SIGTERM, on_sigterm)
    try:
        async with build_app(config) as app:
            await _serve(app)
    except asyncio.CancelledError:
        if not terminated:
            raise
        # A stdio server can't be cancelled while it waits for a line from
        # the agent, so end the process here rather than wait for it.
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.raise_signal(signal.SIGTERM)


async def _serve(app: ProxyApp) -> None:
    # A separate task, so cancelling the caller doesn't wait for the server.
    serving = asyncio.create_task(app.serve())
    try:
        await asyncio.wait({serving})
    finally:
        _ignore_sigterm()
        serving.cancel()
    await serving


def _ignore_sigterm() -> None:
    """Cleanup has begun: another SIGTERM must not interrupt it."""
    signal.signal(signal.SIGTERM, signal.SIG_IGN)


def main() -> None:
    parser = argparse.ArgumentParser(description="MCP security proxy")
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    asyncio.run(_run(args.config))


if __name__ == "__main__":
    main()
