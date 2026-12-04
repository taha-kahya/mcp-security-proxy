"""History: task-scoped operation history and committed security signals.

Each task's history is one State log (ADR 0029): every operation and signal
is an entry, in the order it was recorded, and the log's version identifies
exactly what a decision was based on. Operations move from `pending`
(reserved before dispatch) to `completed`, `failed`, or `unknown`. History
records what was authorized and what happened; it is not a free-form log and
does not infer intent.

A write appends or replaces only its own entries, and History keeps each
task's decoded history in memory, so neither depends on how long the history
is. The copy is checked against the log's version before every use, and
read again only when another writer changed the log.

History serializes its own work per task. Callers that must decide and
reserve against the same snapshot still serialize per task themselves (the
proxy does), because History cannot know which snapshot a decision used.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from functools import partial
from typing import Any
from uuid import uuid4

from mcp_security_proxy.sdk import (
    Action,
    HistorySnapshot,
    OperationRecord,
    OperationStatus,
    Signal,
    ToolId,
)
from mcp_security_proxy.services.history.codec import (
    OPERATION_ENTRY,
    legacy_entries,
    operation_entry,
    operation_from_json,
    signal_entry,
    signal_from_json,
)
from mcp_security_proxy.services.state import (
    Deletion,
    LogChange,
    StateStore,
    StateUnavailableError,
    TaskRef,
    UpdateResult,
    VersionedLog,
    Write,
)

HISTORY_OWNER = "history"
_LOG = "events"
# Before ADR 0029, a task's whole history was one record under this key.
_LEGACY_KEY = "task"
_MAX_ATTEMPTS = 50

Clock = Callable[[], datetime]


class UnknownOperationError(KeyError):
    """No operation with that id exists in the task's history."""


@dataclass(frozen=True)
class _Edit:
    """Log entries to write, and how to update the copy in memory once written."""

    append: tuple[Any, ...] = ()
    replace: Mapping[int, Any] = field(default_factory=dict)
    commit: Callable[[], None] = lambda: None


@dataclass
class _TaskHistory:
    """One task's history as committed, decoded from its log.

    Mutated only through an `_Edit` whose write was applied. Snapshots share
    its tuples, which are replaced, never changed, so a snapshot stays as it
    was taken.
    """

    version: int = 0
    length: int = 0
    operations: tuple[OperationRecord, ...] = ()
    signals: tuple[Signal, ...] = ()
    # operation id -> (its position in the log, its index in `operations`)
    places: dict[str, tuple[int, int]] = field(default_factory=dict)

    @classmethod
    def from_log(cls, log: VersionedLog) -> _TaskHistory:
        history = cls(version=log.version, length=len(log.entries))
        operations: list[OperationRecord] = []
        signals: list[Signal] = []
        for position, entry in enumerate(log.entries):
            if entry["kind"] == OPERATION_ENTRY:
                record = operation_from_json(entry["record"])
                history.places[record.operation_id] = (position, len(operations))
                operations.append(record)
            else:
                signals.append(signal_from_json(entry["record"]))
        history.operations, history.signals = tuple(operations), tuple(signals)
        return history

    def snapshot(self, task_id: str) -> HistorySnapshot:
        return HistorySnapshot(
            task_id=task_id,
            version=self.version,
            operations=self.operations,
            signals=self.signals,
        )

    def add_operation(self, record: OperationRecord) -> _Edit:
        place = (self.length, len(self.operations))

        def commit() -> None:
            self.places[record.operation_id] = place
            self.operations = (*self.operations, record)

        return _Edit(append=(operation_entry(record),), commit=commit)

    def set_statuses(self, statuses: Mapping[str, OperationStatus]) -> _Edit:
        updated: dict[int, OperationRecord] = {}
        entries: dict[int, Any] = {}
        for operation_id, status in statuses.items():
            if operation_id not in self.places:
                raise UnknownOperationError(operation_id)
            position, index = self.places[operation_id]
            updated[index] = replace(self.operations[index], status=status)
            entries[position] = operation_entry(updated[index])

        def commit() -> None:
            operations = list(self.operations)
            for index, record in updated.items():
                operations[index] = record
            self.operations = tuple(operations)

        return _Edit(replace=entries, commit=commit)

    def add_signals(self, signals: Sequence[Signal]) -> _Edit:
        def commit() -> None:
            self.signals = (*self.signals, *signals)

        return _Edit(append=tuple(signal_entry(s) for s in signals), commit=commit)

    def apply(self, edit: _Edit) -> None:
        edit.commit()
        self.length += len(edit.append)
        self.version += 1


class History:
    def __init__(self, state: StateStore, clock: Clock = lambda: datetime.now(UTC)) -> None:
        self._state = state
        self._clock = clock
        self._tasks: dict[TaskRef, _TaskHistory] = {}
        self._locks: defaultdict[TaskRef, asyncio.Lock] = defaultdict(asyncio.Lock)

    async def snapshot(self, task: TaskRef) -> HistorySnapshot:
        async with self._locks[task]:
            return (await self._load(task)).snapshot(task.task_id)

    async def reserve(
        self, task: TaskRef, *, correlation_id: str, tool_id: ToolId, action: Action
    ) -> OperationRecord:
        """Record an authorized operation as pending, before it is dispatched."""
        record = OperationRecord(
            operation_id=uuid4().hex,
            correlation_id=correlation_id,
            tool_id=tool_id,
            action=action,
            status=OperationStatus.PENDING,
            started_at=self._clock(),
        )
        await self._write(task, lambda history: history.add_operation(record))
        return record

    async def finish(self, task: TaskRef, operation_id: str, status: OperationStatus) -> None:
        await self._write(task, lambda history: history.set_statuses({operation_id: status}))

    async def record_signals(
        self, task: TaskRef, signals: Iterable[Signal], *, alongside: Sequence[Write] = ()
    ) -> UpdateResult:
        """Append `signals` and apply `alongside` in one atomic update, so
        neither is stored without the other.

        Retries only while History itself is contended. If a change in
        `alongside` is stale, nothing is written and the result lists it.
        """
        signals, alongside = tuple(signals), tuple(alongside)
        if not signals:
            return await self._state.apply(alongside) if alongside else UpdateResult(applied=True)
        return await self._write(task, lambda history: history.add_signals(signals), alongside)

    async def migrate_legacy(self) -> int:
        """At startup, before recovery: rewrite each history stored as one
        record (before ADR 0029) as a log, deleting the record in the same
        update. Returns how many tasks were migrated."""
        migrated = 0
        for scope in await self._state.scopes(HISTORY_OWNER):
            legacy = await self._state.read(scope, _LEGACY_KEY)
            if not legacy.exists:
                continue
            if await self._state.log_version(scope, _LOG) != 0:
                raise StateUnavailableError(f"history for {scope} is stored in both formats")
            entries = tuple(legacy_entries(legacy.value))
            result = await self._state.apply(
                [
                    LogChange(scope, _LOG, 0, append=entries),
                    Deletion(scope, _LEGACY_KEY, legacy.version),
                ]
            )
            if not result.applied:
                raise StateUnavailableError(f"history for {scope} changed during migration")
            migrated += 1
        return migrated

    async def recover_interrupted(self) -> int:
        """At startup: operations still pending were cut off by a restart, so
        whether they took effect is unknown. Returns how many tasks had any."""
        recovered = 0
        for scope in await self._state.scopes(HISTORY_OWNER):
            task = TaskRef(scope.principal_id, scope.task_id)
            snapshot = await self.snapshot(task)
            pending = {
                op.operation_id: OperationStatus.UNKNOWN
                for op in snapshot.operations
                if op.status is OperationStatus.PENDING
            }
            if pending:
                await self._write(task, partial(_TaskHistory.set_statuses, statuses=pending))
                recovered += 1
        return recovered

    async def _write(
        self,
        task: TaskRef,
        plan: Callable[[_TaskHistory], _Edit],
        alongside: Sequence[Write] = (),
    ) -> UpdateResult:
        scope = task.scope(HISTORY_OWNER)
        async with self._locks[task]:
            for _ in range(_MAX_ATTEMPTS):
                history = await self._load(task)
                edit = plan(history)
                change = LogChange(scope, _LOG, history.version, edit.append, edit.replace)
                result = await self._state.apply([change, *alongside])
                if result.applied:
                    history.apply(edit)
                    return result
                if any(c.scope != scope for c in result.conflicts):
                    return result
                # Another writer changed the log: read it again and re-plan.
                self._tasks.pop(task, None)
        raise StateUnavailableError(f"history for {task} stayed contended; update abandoned")

    async def _load(self, task: TaskRef) -> _TaskHistory:
        """The task's history, read from State only when the copy is stale."""
        scope = task.scope(HISTORY_OWNER)
        cached = self._tasks.get(task)
        if cached is not None and cached.version == await self._state.log_version(scope, _LOG):
            return cached
        loaded = _TaskHistory.from_log(await self._state.read_log(scope, _LOG))
        self._tasks[task] = loaded
        return loaded
