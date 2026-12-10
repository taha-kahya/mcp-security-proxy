"""History behavior, run against both State adapters."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mcp_security_proxy.sdk import Operation, OperationRecord, OperationStatus, Signal, ToolId
from mcp_security_proxy.sdk.testing import action
from mcp_security_proxy.services.history import HISTORY_OWNER, History, UnknownOperationError
from mcp_security_proxy.services.history.codec import operation_to_json, signal_to_json
from mcp_security_proxy.services.state import (
    Change,
    InMemoryStateStore,
    Scope,
    SqliteStateStore,
    StateStore,
    TaskRef,
    VersionedLog,
)

ALICE = TaskRef("alice", "alice")
BOB = TaskRef("bob", "bob")
WRITE_TOOL = ToolId("server_a", "write_record")


@pytest.fixture(params=["memory", "sqlite"])
async def state(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncIterator[StateStore]:
    store: StateStore = (
        InMemoryStateStore()
        if request.param == "memory"
        else SqliteStateStore.open(tmp_path / "state.sqlite3")
    )
    yield store
    await store.close()


async def _reserve(history: History, task: TaskRef = ALICE) -> str:
    record = await history.reserve(
        task, correlation_id="c", tool_id=WRITE_TOOL, action=action(Operation.WRITE)
    )
    return record.operation_id


async def test_empty_history_has_version_zero(state: StateStore) -> None:
    snapshot = await History(state).snapshot(ALICE)
    assert snapshot.version == 0 and snapshot.operations == () and snapshot.task_id == "alice"


async def test_reserved_operations_are_pending_until_finished(state: StateStore) -> None:
    history = History(state)
    operation_id = await _reserve(history)

    [pending] = (await history.snapshot(ALICE)).operations
    assert pending.status is OperationStatus.PENDING and pending.tool_id == WRITE_TOOL

    await history.finish(ALICE, operation_id, OperationStatus.COMPLETED)
    snapshot = await history.snapshot(ALICE)
    assert snapshot.operations[0].status is OperationStatus.COMPLETED
    assert snapshot.version == 2


async def test_finishing_an_unknown_operation_raises(state: StateStore) -> None:
    with pytest.raises(UnknownOperationError):
        await History(state).finish(ALICE, "missing", OperationStatus.COMPLETED)


async def test_tasks_are_isolated(state: StateStore) -> None:
    history = History(state)
    await _reserve(history, ALICE)

    assert (await history.snapshot(BOB)).operations == ()


async def test_signals_are_committed_with_provenance(state: StateStore) -> None:
    history = History(state)
    await history.record_signals(ALICE, [Signal("sensitivity", 1, "scanner", {"level": "high"})])

    [signal] = (await history.snapshot(ALICE)).signals_of("sensitivity")
    assert signal.producer == "scanner" and signal.value["level"] == "high"


async def test_signals_are_not_kept_when_a_change_alongside_is_stale(state: StateStore) -> None:
    history = History(state)
    scope = ALICE.scope("defense:scanner")
    await state.compare_and_set(scope, "seen", 0, 1)
    signal = Signal("sensitivity", 1, "scanner", {"level": "high"})

    stale = await history.record_signals(ALICE, [signal], alongside=[Change(scope, "seen", 0, 2)])
    assert not stale.applied and [c.key for c in stale.conflicts] == ["seen"]
    assert (await history.snapshot(ALICE)).signals == ()
    assert (await state.read(scope, "seen")).value == 1

    fresh = await history.record_signals(ALICE, [signal], alongside=[Change(scope, "seen", 1, 2)])
    assert fresh.applied
    assert len((await history.snapshot(ALICE)).signals) == 1
    assert (await state.read(scope, "seen")).value == 2


async def test_concurrent_reservations_are_all_kept(state: StateStore) -> None:
    history = History(state)
    await asyncio.gather(*(_reserve(history) for _ in range(15)))

    assert len((await history.snapshot(ALICE)).operations) == 15


async def test_recovery_marks_interrupted_operations_unknown(state: StateStore) -> None:
    history = History(state)
    finished = await _reserve(history, ALICE)
    await history.finish(ALICE, finished, OperationStatus.COMPLETED)
    await _reserve(history, ALICE)
    await _reserve(history, BOB)

    assert await History(state).recover_interrupted() == 2

    statuses = [op.status for op in (await history.snapshot(ALICE)).operations]
    assert statuses == [OperationStatus.COMPLETED, OperationStatus.UNKNOWN]
    assert (await history.snapshot(BOB)).operations[0].status is OperationStatus.UNKNOWN


# --- the log and its copy in memory (ADR 0029) -----------------------------------


async def test_a_second_history_on_the_same_store_sees_every_write(state: StateStore) -> None:
    first, second = History(state), History(state)
    operation_id = await _reserve(first)
    assert len((await second.snapshot(ALICE)).operations) == 1

    await second.finish(ALICE, operation_id, OperationStatus.COMPLETED)
    await _reserve(second)

    snapshot = await first.snapshot(ALICE)
    assert [op.status for op in snapshot.operations] == [
        OperationStatus.COMPLETED,
        OperationStatus.PENDING,
    ]
    assert snapshot.version == 3


async def test_a_snapshot_is_unchanged_by_later_writes(state: StateStore) -> None:
    history = History(state)
    operation_id = await _reserve(history)
    before = await history.snapshot(ALICE)

    await history.finish(ALICE, operation_id, OperationStatus.FAILED)
    await _reserve(history)

    assert [op.status for op in before.operations] == [OperationStatus.PENDING]


async def test_history_survives_reopening_the_state(tmp_path: Path) -> None:
    path = tmp_path / "state.sqlite3"
    first = SqliteStateStore.open(path)
    operation_id = await _reserve(History(first))
    await History(first).finish(ALICE, operation_id, OperationStatus.COMPLETED)
    await History(first).record_signals(ALICE, [Signal("sensitivity", 1, "scanner", {})])
    await first.close()

    reopened = SqliteStateStore.open(path)
    snapshot = await History(reopened).snapshot(ALICE)
    await reopened.close()

    assert [op.status for op in snapshot.operations] == [OperationStatus.COMPLETED]
    assert len(snapshot.signals) == 1 and snapshot.version == 3


class _CountingStore(InMemoryStateStore):
    def __init__(self) -> None:
        super().__init__()
        self.full_reads = 0

    async def read_log(self, scope: Scope, log: str) -> VersionedLog:
        self.full_reads += 1
        return await super().read_log(scope, log)


async def test_calls_never_read_the_whole_history_again() -> None:
    """The regression ADR 0029 fixes: each call decoded the full history."""
    state = _CountingStore()
    history = History(state)
    for _ in range(50):
        operation_id = await _reserve(history)
        await history.snapshot(ALICE)
        await history.finish(ALICE, operation_id, OperationStatus.COMPLETED)
        await history.record_signals(ALICE, [Signal("s", 1, "p", {})])

    assert state.full_reads == 1  # the first load only


async def test_old_single_record_histories_are_migrated(state: StateStore) -> None:
    pending = OperationRecord(
        operation_id="op-1",
        correlation_id="c",
        tool_id=WRITE_TOOL,
        action=action(Operation.WRITE),
        status=OperationStatus.PENDING,
        started_at=datetime(2026, 11, 1, tzinfo=UTC),
    )
    legacy = {
        "operations": [operation_to_json(pending)],
        "signals": [signal_to_json(Signal("sensitivity", 1, "scanner", {"level": "high"}))],
    }
    scope = ALICE.scope(HISTORY_OWNER)
    await state.compare_and_set(scope, "task", 0, legacy)
    await state.compare_and_set(scope, "task", 1, legacy)  # an old version 2

    history = History(state)
    assert await history.migrate_legacy() == 1
    assert await history.migrate_legacy() == 0
    assert await history.recover_interrupted() == 1

    snapshot = await history.snapshot(ALICE)
    assert [op.operation_id for op in snapshot.operations] == ["op-1"]
    assert snapshot.operations[0].status is OperationStatus.UNKNOWN
    assert snapshot.signals_of("sensitivity")[0].value["level"] == "high"
    assert not (await state.read(scope, "task")).exists
