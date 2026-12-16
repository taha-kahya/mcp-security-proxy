"""Runner planning and execution, using scripted in-test defenses."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

import anyio
import pytest

from mcp_security_proxy.core.runner import (
    ContextFactory,
    DefenseLoadError,
    DefenseSpec,
    InspectionScope,
    Runner,
    StaticCatalog,
    build_plan,
)
from mcp_security_proxy.sdk import (
    Capability,
    Context,
    Defense,
    Event,
    Finding,
    HistorySnapshot,
    InspectionStatus,
    Result,
    ScanResult,
    Severity,
    Signal,
    Stage,
    StateChange,
    VersionedValue,
)
from mcp_security_proxy.sdk.testing import (
    TEST_PRINCIPAL,
    FakePolicy,
    FakeRegistry,
    FakeScan,
    make_event,
)
from mcp_security_proxy.services.state import (
    DefenseStateStore,
    InMemoryStateStore,
    TaskRef,
    defense_owner,
)
from tests.harness.defenses import ScriptedDefense

ALL_CAPABILITIES = frozenset(Capability)
TASK = TaskRef(TEST_PRINCIPAL.id, "task")
SCAN = FakeScan()


def _catalog(*defenses: ScriptedDefense) -> StaticCatalog:
    def factory_for(defense: ScriptedDefense) -> Callable[[Mapping[str, Any]], Defense]:
        return lambda settings: defense

    return StaticCatalog({d.id: factory_for(d) for d in defenses})


def _plan(*defenses: ScriptedDefense, available: frozenset[Capability] = ALL_CAPABILITIES) -> Any:
    specs = [DefenseSpec(d.id) for d in defenses]
    return build_plan(specs, _catalog(*defenses), available)


def _runner(*defenses: ScriptedDefense, state: InMemoryStateStore | None = None) -> Runner:
    contexts = ContextFactory(DefenseStateStore(state or InMemoryStateStore()), SCAN)
    return Runner(_plan(*defenses), contexts, deadline_seconds=0.2)


def _scope() -> InspectionScope:
    return InspectionScope(
        principal=TEST_PRINCIPAL,
        task=TASK,
        policy=FakePolicy(),
        registry=FakeRegistry(),
        history=HistorySnapshot(task_id=TASK.task_id, version=7),
    )


async def _inspect(runner: Runner, stage: Stage = Stage.BEFORE_EXECUTION) -> dict[str, Result]:
    reports = await runner.inspect(make_event(stage), _scope())
    return {report.defense_id: report.result for report in reports}


# --- planning ---------------------------------------------------------------


def test_enabled_but_uninstalled_defense_is_rejected() -> None:
    with pytest.raises(DefenseLoadError, match="not installed"):
        build_plan([DefenseSpec("missing")], StaticCatalog({}), ALL_CAPABILITIES)


def test_invalid_settings_are_rejected_at_startup() -> None:
    def factory(settings: Mapping[str, Any]) -> Defense:
        raise ValueError("max must be positive")

    with pytest.raises(DefenseLoadError, match="rejected its settings"):
        build_plan([DefenseSpec("strict")], StaticCatalog({"strict": factory}), ALL_CAPABILITIES)


def test_manifest_id_must_match_the_configured_name() -> None:
    impostor = ScriptedDefense("other")
    catalog = StaticCatalog({"expected": lambda settings: impostor})
    with pytest.raises(DefenseLoadError, match="manifest id"):
        build_plan([DefenseSpec("expected")], catalog, ALL_CAPABILITIES)


def test_incompatible_sdk_range_is_rejected() -> None:
    with pytest.raises(DefenseLoadError, match="supports SDK"):
        _plan(ScriptedDefense("future", sdk_range=">=2.0"))


def test_unavailable_capability_is_rejected() -> None:
    defense = ScriptedDefense("needs_history", capabilities=frozenset({Capability.HISTORY}))
    with pytest.raises(DefenseLoadError, match="unavailable"):
        _plan(defense, available=frozenset({Capability.REGISTRY}))


def test_required_signal_without_a_producer_is_rejected() -> None:
    with pytest.raises(DefenseLoadError, match="no enabled defense produces"):
        _plan(ScriptedDefense("consumer", requires=frozenset({"sensitivity"})))


def test_signal_dependency_cycles_are_rejected() -> None:
    a = ScriptedDefense("a", requires=frozenset({"y"}), produces=frozenset({"x"}))
    b = ScriptedDefense("b", requires=frozenset({"x"}), produces=frozenset({"y"}))
    with pytest.raises(DefenseLoadError, match="cycle"):
        _plan(a, b)


def test_producers_run_before_consumers_regardless_of_config_order() -> None:
    consumer = ScriptedDefense("a_consumer", requires=frozenset({"sensitivity"}))
    producer = ScriptedDefense("z_producer", produces=frozenset({"sensitivity"}))
    plan = _plan(consumer, producer)

    order = [p.manifest.id for p in plan.for_stage(Stage.BEFORE_EXECUTION)]
    assert order == ["z_producer", "a_consumer"]


# --- execution --------------------------------------------------------------


async def test_only_defenses_for_the_event_stage_run() -> None:
    discovery = ScriptedDefense("discovery_only", stages=frozenset({Stage.DISCOVERY}))
    runner = _runner(discovery, ScriptedDefense("execution_only"))

    assert list(await _inspect(runner)) == ["execution_only"]
    assert not runner.applies_to(Stage.BEFORE_DELIVERY)


async def test_failures_are_reported_distinctly_from_clean_inspections() -> None:
    async def raises(event: Event, context: Context) -> Result:
        raise RuntimeError("secret-bearing message")

    async def hangs(event: Event, context: Context) -> Result:
        await anyio.sleep(5)
        return Result.completed()

    async def malformed(event: Event, context: Context) -> Any:
        return {"status": "completed"}

    async def unsupported(event: Event, context: Context) -> Result:
        return Result.unsupported("image content")

    runner = _runner(
        ScriptedDefense("clean"),
        ScriptedDefense("raises", raises),
        ScriptedDefense("hangs", hangs),
        ScriptedDefense("malformed", malformed),
        ScriptedDefense("unsupported", unsupported),
    )
    results = await _inspect(runner)

    assert results["clean"].status is InspectionStatus.COMPLETED
    assert results["raises"].status is InspectionStatus.FAILED
    assert results["raises"].detail == "raised RuntimeError"
    assert results["hangs"].detail == "deadline exceeded"
    assert results["malformed"].status is InspectionStatus.FAILED
    assert results["unsupported"].status is InspectionStatus.UNSUPPORTED


async def test_using_an_undeclared_capability_fails_the_inspection() -> None:
    async def peeks(event: Event, context: Context) -> Result:
        _ = context.history
        return Result.completed()

    results = await _inspect(_runner(ScriptedDefense("peeks", peeks)))
    assert results["peeks"].detail == "raised CapabilityNotGrantedError"


async def test_scan_is_granted_only_to_defenses_that_declare_it() -> None:
    async def normalize(event: Event, context: Context) -> Result:
        assert await context.scan.skeleton("text") == "text"
        assert await context.scan.skeletons(["text"]) == {"text": "text"}
        return Result.completed()

    scanning = ScriptedDefense("scanning", normalize, capabilities=frozenset({Capability.SCAN}))
    plain = ScriptedDefense("plain")
    reports = await _runner(scanning, plain).inspect(make_event(), _scope())
    assert all(report.status == InspectionStatus.COMPLETED for report in reports)
    assert all(report.scan_versions == () for report in reports)
    assert plain.seen_contexts[0].grants.scan is None


async def test_signals_reach_consumers_and_failed_producers_fail_them() -> None:
    async def produce(event: Event, context: Context) -> Result:
        return Result.completed(signals=[Signal("sensitivity", 1, "producer", "high")])

    async def consume(event: Event, context: Context) -> Result:
        assert [s.value for s in context.signals_of("sensitivity")] == ["high"]
        return Result.completed()

    async def broken(event: Event, context: Context) -> Result:
        raise RuntimeError

    producer = ScriptedDefense("producer", produce, produces=frozenset({"sensitivity"}))
    consumer = ScriptedDefense("consumer", consume, requires=frozenset({"sensitivity"}))
    assert (await _inspect(_runner(producer, consumer)))["consumer"].status is (
        InspectionStatus.COMPLETED
    )

    failing = ScriptedDefense("producer", broken, produces=frozenset({"sensitivity"}))
    results = await _inspect(_runner(failing, consumer))
    assert results["consumer"].status is InspectionStatus.FAILED
    assert "producer" in (results["consumer"].detail or "")


async def test_signals_with_a_false_producer_or_undeclared_type_fail() -> None:
    async def spoofs(event: Event, context: Context) -> Result:
        return Result.completed(signals=[Signal("sensitivity", 1, "someone_else", "x")])

    async def undeclared(event: Event, context: Context) -> Result:
        return Result.completed(signals=[Signal("other", 1, "undeclared", "x")])

    results = await _inspect(
        _runner(
            ScriptedDefense("spoofs", spoofs, produces=frozenset({"sensitivity"})),
            ScriptedDefense("undeclared", undeclared),
        )
    )
    assert results["spoofs"].status is InspectionStatus.FAILED
    assert results["undeclared"].status is InspectionStatus.FAILED


async def test_a_finding_of_the_wrong_type_fails_the_inspection() -> None:
    async def wrong_type(event: Event, context: Context) -> Result:
        return Result(InspectionStatus.COMPLETED, findings=("not a Finding",))  # type: ignore[arg-type]

    results = await _inspect(_runner(ScriptedDefense("wrong_type", wrong_type)))
    assert results["wrong_type"].status is InspectionStatus.FAILED
    assert results["wrong_type"].detail == "returned a str, not Finding"


async def test_a_finding_with_an_invalid_severity_fails_the_inspection() -> None:
    async def bad_severity(event: Event, context: Context) -> Result:
        finding = Finding("bad.rule", "test", "urgent", "test finding")  # type: ignore[arg-type]
        return Result.completed([finding])

    results = await _inspect(_runner(ScriptedDefense("bad_severity", bad_severity)))
    assert results["bad_severity"].status is InspectionStatus.FAILED
    assert results["bad_severity"].detail == (
        "finding 'bad.rule' has severity 'urgent', not a Severity"
    )


async def test_state_changes_without_declaring_private_state_fail_the_inspection() -> None:
    async def proposes(event: Event, context: Context) -> Result:
        return Result.completed(state_changes=[StateChange("k", 0, "v")])

    results = await _inspect(_runner(ScriptedDefense("proposes", proposes)))
    assert results["proposes"].status is InspectionStatus.FAILED
    assert results["proposes"].detail == "proposed state changes without declaring private_state"


async def test_a_finding_outside_the_defense_namespace_fails_the_inspection() -> None:
    async def borrows(event: Event, context: Context) -> Result:
        return Result.completed([Finding("other.rule", "test", Severity.HIGH, "test finding")])

    async def lookalike(event: Event, context: Context) -> Result:
        return Result.completed([Finding("ownsx.rule", "test", Severity.HIGH, "test finding")])

    async def own(event: Event, context: Context) -> Result:
        return Result.completed(
            [
                Finding("own", "test", Severity.LOW, "test finding"),
                Finding("own.rule", "test", Severity.LOW, "test finding"),
            ]
        )

    results = await _inspect(
        _runner(
            ScriptedDefense("borrows", borrows),
            ScriptedDefense("owns", lookalike),
            ScriptedDefense("own", own),
        )
    )
    assert results["borrows"].status is InspectionStatus.FAILED
    assert results["borrows"].detail == (
        "finding rule id 'other.rule' is not 'borrows' and does not start with 'borrows.'"
    )
    assert results["owns"].status is InspectionStatus.FAILED
    assert results["own"].status is InspectionStatus.COMPLETED


async def test_two_changes_to_one_key_fail_the_inspection() -> None:
    async def repeats(event: Event, context: Context) -> Result:
        return Result.completed(state_changes=[StateChange("k", 0, 1), StateChange("k", 0, 2)])

    defense = ScriptedDefense(
        "repeats", repeats, capabilities=frozenset({Capability.PRIVATE_STATE})
    )
    results = await _inspect(_runner(defense))
    assert results["repeats"].status is InspectionStatus.FAILED
    assert results["repeats"].detail == "proposed more than one change for keys ['k']"


async def test_context_carries_trusted_scope_and_own_private_state() -> None:
    state = InMemoryStateStore()
    await state.compare_and_set(TASK.scope(defense_owner("stateful")), "seen", 0, ["x"])
    await state.compare_and_set(TASK.scope(defense_owner("other")), "seen", 0, ["leak"])
    defense = ScriptedDefense(
        "stateful", capabilities=frozenset({Capability.PRIVATE_STATE, Capability.HISTORY})
    )

    await _inspect(_runner(defense, state=state))

    [context] = defense.seen_contexts
    assert context.principal == TEST_PRINCIPAL and context.task_id == "task"
    assert context.state_version == 7
    assert context.private_state.get("seen") == VersionedValue(1, ["x"])
    assert context.history.version == 7


class VersionedScan(FakeScan):
    async def poisoning(self, definition: Mapping[str, Any]) -> ScanResult:
        return ScanResult((), definition["name"])


async def test_defenses_in_one_inspection_keep_scan_versions_separate() -> None:
    def scanning(name: str) -> ScriptedDefense:
        async def inspect(event: Event, context: Context) -> Result:
            await context.scan.poisoning({"name": name})
            return Result.completed()

        return ScriptedDefense(name, inspect, capabilities=frozenset({Capability.SCAN}))

    contexts = ContextFactory(DefenseStateStore(InMemoryStateStore()), VersionedScan())
    runner = Runner(_plan(scanning("first"), scanning("second")), contexts)
    reports = await runner.inspect(make_event(), _scope())
    assert all(report.status == InspectionStatus.COMPLETED for report in reports)
    assert {report.defense_id: report.scan_versions for report in reports} == {
        "first": ("first",),
        "second": ("second",),
    }


async def test_scan_error_records_no_version() -> None:
    async def inspect(event: Event, context: Context) -> Result:
        await context.scan.injection("unscored")
        return Result.completed()

    defense = ScriptedDefense("scanning", inspect, capabilities=frozenset({Capability.SCAN}))
    contexts = ContextFactory(DefenseStateStore(InMemoryStateStore()), FakeScan(unscored=True))
    [report] = await Runner(_plan(defense), contexts).inspect(make_event(), _scope())
    assert report.status == InspectionStatus.FAILED
    assert report.result.detail == "raised ScanError"
    assert report.scan_versions == ()


async def test_deadline_preserves_completed_scan_version() -> None:
    async def inspect(event: Event, context: Context) -> Result:
        await context.scan.instructions("ok")
        await anyio.sleep_forever()

    defense = ScriptedDefense("scanning", inspect, capabilities=frozenset({Capability.SCAN}))
    [report] = await _runner(defense).inspect(make_event(), _scope())
    assert report.status == InspectionStatus.FAILED
    assert report.result.detail == "deadline exceeded"
    assert report.scan_versions == (SCAN.version,)


async def test_concurrent_evaluations_keep_scan_versions_separate() -> None:

    both_scanned = anyio.Event()
    first_scanned = anyio.Event()

    async def inspect(event: Event, context: Context) -> Result:
        await context.scan.poisoning(event.payload)
        if event.payload["name"] == "first":
            first_scanned.set()
            await both_scanned.wait()
        else:
            both_scanned.set()
        return Result.completed()

    defense = ScriptedDefense("scanning", inspect, capabilities=frozenset({Capability.SCAN}))
    contexts = ContextFactory(DefenseStateStore(InMemoryStateStore()), VersionedScan())
    runner = Runner(_plan(defense), contexts)

    async def check(name: str) -> None:
        [report] = await runner.inspect(make_event(payload={"name": name}), _scope())
        assert report.status == InspectionStatus.COMPLETED
        assert report.scan_versions == (name,)

    async with anyio.create_task_group() as group:
        group.start_soon(check, "first")
        with anyio.fail_after(2):
            await first_scanned.wait()
        await check("second")
