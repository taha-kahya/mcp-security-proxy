"""In-memory State, for tests and deployments that need no restart recovery."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from mcp_security_proxy.sdk import ABSENT, VersionedValue
from mcp_security_proxy.services.state.store import (
    Change,
    Deletion,
    LogChange,
    Scope,
    StateStore,
    UpdateResult,
    VersionedLog,
    Write,
)


@dataclass
class _Log:
    version: int = 0
    entries: list[Any] = field(default_factory=list)


class InMemoryStateStore(StateStore):
    """No method awaits, so each one runs atomically on the event loop
    without a lock. Everything is lost when the process exits."""

    def __init__(self) -> None:
        self._records: dict[tuple[Scope, str], VersionedValue] = {}
        self._logs: dict[tuple[Scope, str], _Log] = {}

    async def read(self, scope: Scope, key: str) -> VersionedValue:
        return self._records.get((scope, key), ABSENT)

    async def read_scope(self, scope: Scope) -> Mapping[str, VersionedValue]:
        return {key: value for (s, key), value in self._records.items() if s == scope}

    async def scopes(self, owner: str) -> list[Scope]:
        owned = {s for s, _ in (*self._records, *self._logs) if s.owner == owner}
        return sorted(owned, key=lambda s: (s.principal_id, s.task_id))

    async def log_version(self, scope: Scope, log: str) -> int:
        stored = self._logs.get((scope, log))
        return stored.version if stored else 0

    async def read_log(self, scope: Scope, log: str) -> VersionedLog:
        stored = self._logs.get((scope, log))
        return VersionedLog(stored.version, tuple(stored.entries)) if stored else VersionedLog(0)

    async def _apply(self, changes: Sequence[Write]) -> UpdateResult:
        conflicts = tuple(c for c in changes if self._version(c) != c.expected_version)
        if conflicts:
            return UpdateResult(applied=False, conflicts=conflicts)
        for change in changes:
            if isinstance(change, LogChange):
                self._check_positions(change)
        for change in changes:
            self._write(change)
        return UpdateResult(applied=True)

    def _version(self, change: Write) -> int:
        if isinstance(change, LogChange):
            return self._logs.get((change.scope, change.log), _Log()).version
        return self._records.get((change.scope, change.key), ABSENT).version

    def _check_positions(self, change: LogChange) -> None:
        length = len(self._logs.get((change.scope, change.log), _Log()).entries)
        missing = sorted(p for p in change.replace if not 0 <= p < length)
        if missing:
            raise ValueError(f"log {change.log!r} has no entries at positions {missing}")

    def _write(self, change: Write) -> None:
        if isinstance(change, Change):
            self._records[(change.scope, change.key)] = VersionedValue(
                change.expected_version + 1, change.value
            )
        elif isinstance(change, Deletion):
            self._records.pop((change.scope, change.key), None)
        else:
            log = self._logs.setdefault((change.scope, change.log), _Log())
            for position, entry in change.replace.items():
                log.entries[position] = entry
            log.entries.extend(change.append)
            log.version += 1
