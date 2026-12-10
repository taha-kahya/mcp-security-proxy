"""SQLite-backed State, so history and defense state survive a restart.

Uses the standard library's `sqlite3`. Every operation runs in a worker
thread under one lock, and `apply` runs inside a `BEGIN IMMEDIATE`
transaction, so a multi-record update is atomic. The connection holds an
exclusive lock on the file until it closes, so a second proxy process
pointed at the same database refuses to start instead of racing this one.

A log is a row in `logs` (its version and length) plus one row per entry in
`log_entries`, so appending or replacing an entry writes only that entry
(ADR 0029).
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, TypeVar

from mcp_security_proxy.sdk import ABSENT, VersionedValue, thaw
from mcp_security_proxy.services.state.store import (
    Change,
    Deletion,
    LogChange,
    Scope,
    StateInUseError,
    StateStore,
    StateUnavailableError,
    UpdateResult,
    VersionedLog,
    Write,
)

# 1: records only. 2: adds logs (ADR 0029); a schema-1 file is upgraded in place.
_SCHEMA_VERSION = 2
_KNOWN_SCHEMAS = (0, 1, _SCHEMA_VERSION)
_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS records (
        owner TEXT NOT NULL,
        principal_id TEXT NOT NULL,
        task_id TEXT NOT NULL,
        key TEXT NOT NULL,
        version INTEGER NOT NULL,
        value TEXT NOT NULL,
        PRIMARY KEY (owner, principal_id, task_id, key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS logs (
        owner TEXT NOT NULL,
        principal_id TEXT NOT NULL,
        task_id TEXT NOT NULL,
        log TEXT NOT NULL,
        version INTEGER NOT NULL,
        length INTEGER NOT NULL,
        PRIMARY KEY (owner, principal_id, task_id, log)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS log_entries (
        owner TEXT NOT NULL,
        principal_id TEXT NOT NULL,
        task_id TEXT NOT NULL,
        log TEXT NOT NULL,
        position INTEGER NOT NULL,
        value TEXT NOT NULL,
        PRIMARY KEY (owner, principal_id, task_id, log, position)
    )
    """,
)
_SCOPE_WHERE = "owner = ? AND principal_id = ? AND task_id = ?"

_T = TypeVar("_T")


def _scope_params(scope: Scope) -> tuple[str, str, str]:
    return (scope.owner, scope.principal_id, scope.task_id)


def _encode(value: Any) -> str:
    return json.dumps(thaw(value))


def _claim_and_initialize(connection: sqlite3.Connection, path: Path) -> None:
    """In exclusive locking mode, the lock `BEGIN EXCLUSIVE` takes is kept
    after the transaction ends, until the connection closes (or the process
    exits, so a crashed proxy never leaves the file locked)."""
    try:
        connection.execute("PRAGMA locking_mode = EXCLUSIVE")
        connection.execute("BEGIN EXCLUSIVE")
    except sqlite3.OperationalError as exc:
        if exc.sqlite_errorcode == sqlite3.SQLITE_BUSY:
            raise StateInUseError(
                f"state database {path} is in use by another process; "
                "run one proxy per state database"
            ) from exc
        raise StateUnavailableError(f"cannot open state database {path}: {exc}") from exc
    try:
        found = connection.execute("PRAGMA user_version").fetchone()[0]
        if found not in _KNOWN_SCHEMAS:
            raise StateUnavailableError(f"state database {path} has unknown schema {found}")
        for statement in _SCHEMA:
            connection.execute(statement)
        connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
        connection.execute("COMMIT")
    except sqlite3.Error as exc:
        raise StateUnavailableError(f"cannot open state database {path}: {exc}") from exc


class SqliteStateStore(StateStore):
    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection
        self._lock = threading.Lock()

    @classmethod
    def open(cls, path: Path) -> SqliteStateStore:
        """Create or open the database and take sole ownership of it, refusing
        one with an unknown schema or one another process holds."""
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            # timeout=0: a held database fails at once rather than after a wait.
            connection = sqlite3.connect(
                path, check_same_thread=False, isolation_level=None, timeout=0
            )
        except sqlite3.Error as exc:
            raise StateUnavailableError(f"cannot open state database {path}: {exc}") from exc
        try:
            _claim_and_initialize(connection, path)
        except BaseException:
            connection.close()
            raise
        return cls(connection)

    async def read(self, scope: Scope, key: str) -> VersionedValue:
        def query() -> VersionedValue:
            row = self._connection.execute(
                f"SELECT version, value FROM records WHERE {_SCOPE_WHERE} AND key = ?",
                (*_scope_params(scope), key),
            ).fetchone()
            return ABSENT if row is None else VersionedValue(row[0], json.loads(row[1]))

        return await self._run(query)

    async def read_scope(self, scope: Scope) -> Mapping[str, VersionedValue]:
        def query() -> Mapping[str, VersionedValue]:
            rows = self._connection.execute(
                f"SELECT key, version, value FROM records WHERE {_SCOPE_WHERE}",
                _scope_params(scope),
            ).fetchall()
            return {key: VersionedValue(version, json.loads(value)) for key, version, value in rows}

        return await self._run(query)

    async def scopes(self, owner: str) -> list[Scope]:
        def query() -> list[Scope]:
            rows = self._connection.execute(
                "SELECT principal_id, task_id FROM records WHERE owner = ? "
                "UNION SELECT principal_id, task_id FROM logs WHERE owner = ? "
                "ORDER BY principal_id, task_id",
                (owner, owner),
            ).fetchall()
            return [Scope(owner, principal_id, task_id) for principal_id, task_id in rows]

        return await self._run(query)

    async def log_version(self, scope: Scope, log: str) -> int:
        return await self._run(lambda: self._log_head(scope, log)[0])

    async def read_log(self, scope: Scope, log: str) -> VersionedLog:
        def query() -> VersionedLog:
            version, _ = self._log_head(scope, log)
            rows = self._connection.execute(
                f"SELECT value FROM log_entries WHERE {_SCOPE_WHERE} AND log = ? ORDER BY position",
                (*_scope_params(scope), log),
            ).fetchall()
            return VersionedLog(version, tuple(json.loads(value) for (value,) in rows))

        return await self._run(query)

    async def _apply(self, changes: Sequence[Write]) -> UpdateResult:
        return await self._run(lambda: self._apply_in_transaction(changes))

    async def close(self) -> None:
        await self._run(self._connection.close)

    def _apply_in_transaction(self, changes: Sequence[Write]) -> UpdateResult:
        connection = self._connection
        connection.execute("BEGIN IMMEDIATE")
        try:
            conflicts = tuple(c for c in changes if self._stored_version(c) != c.expected_version)
            if not conflicts:
                for change in changes:
                    self._write(change)
        except BaseException:
            connection.execute("ROLLBACK")
            raise
        connection.execute("ROLLBACK" if conflicts else "COMMIT")
        return UpdateResult(applied=not conflicts, conflicts=conflicts)

    def _stored_version(self, change: Write) -> int:
        if isinstance(change, LogChange):
            return self._log_head(change.scope, change.log)[0]
        row = self._connection.execute(
            f"SELECT version FROM records WHERE {_SCOPE_WHERE} AND key = ?",
            (*_scope_params(change.scope), change.key),
        ).fetchone()
        return 0 if row is None else int(row[0])

    def _log_head(self, scope: Scope, log: str) -> tuple[int, int]:
        """(version, length) of a log; (0, 0) if it is missing."""
        row = self._connection.execute(
            f"SELECT version, length FROM logs WHERE {_SCOPE_WHERE} AND log = ?",
            (*_scope_params(scope), log),
        ).fetchone()
        return (0, 0) if row is None else (int(row[0]), int(row[1]))

    def _write(self, change: Write) -> None:
        if isinstance(change, Change):
            self._write_record(change)
        elif isinstance(change, Deletion):
            self._connection.execute(
                f"DELETE FROM records WHERE {_SCOPE_WHERE} AND key = ?",
                (*_scope_params(change.scope), change.key),
            )
        else:
            self._write_log(change)

    def _write_record(self, change: Change) -> None:
        self._connection.execute(
            "INSERT INTO records (owner, principal_id, task_id, key, version, value) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (owner, principal_id, task_id, key) "
            "DO UPDATE SET version = excluded.version, value = excluded.value",
            (
                *_scope_params(change.scope),
                change.key,
                change.expected_version + 1,
                _encode(change.value),
            ),
        )

    def _write_log(self, change: LogChange) -> None:
        connection = self._connection
        where = (*_scope_params(change.scope), change.log)
        _, length = self._log_head(change.scope, change.log)
        missing = sorted(p for p in change.replace if not 0 <= p < length)
        if missing:
            raise ValueError(f"log {change.log!r} has no entries at positions {missing}")
        connection.executemany(
            f"UPDATE log_entries SET value = ? WHERE {_SCOPE_WHERE} AND log = ? AND position = ?",
            [(_encode(entry), *where, position) for position, entry in change.replace.items()],
        )
        connection.executemany(
            "INSERT INTO log_entries (owner, principal_id, task_id, log, position, value) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [
                (*where, length + offset, _encode(entry))
                for offset, entry in enumerate(change.append)
            ],
        )
        connection.execute(
            "INSERT INTO logs (owner, principal_id, task_id, log, version, length) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (owner, principal_id, task_id, log) "
            "DO UPDATE SET version = excluded.version, length = excluded.length",
            (*where, change.expected_version + 1, length + len(change.append)),
        )

    async def _run(self, operation: Callable[[], _T]) -> _T:
        def locked() -> _T:
            with self._lock:
                return operation()

        try:
            return await asyncio.to_thread(locked)
        except sqlite3.Error as exc:
            raise StateUnavailableError(f"state database error: {exc}") from exc
