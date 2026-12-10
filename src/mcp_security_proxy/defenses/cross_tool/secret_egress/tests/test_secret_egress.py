"""SecretEgress, tested with SDK helpers only: no proxy, no servers.

Scan is scripted with `FakeScan`, so these tests check how matches become
findings. What Scan detects in real arguments, with benign twins, is tested
in `tests/contracts/test_scan_defenses.py`. Cases follow
docs/attacks/cross-tool.md (C0), never the evaluation experiments.
"""

from __future__ import annotations

from typing import Any

import pytest

from mcp_security_proxy.defenses.cross_tool.secret_egress import (
    DEFENSE_ID,
    SECRET_IN_READ_OR_WRITE_RULE,
    SECRET_SENT_RULE,
    SECRET_UNKNOWN_REACH_RULE,
    create,
)
from mcp_security_proxy.defenses.cross_tool.secret_egress.defense import MANIFEST, RULES
from mcp_security_proxy.sdk import (
    Capability,
    Confidence,
    Detector,
    Event,
    InspectionStatus,
    MatchKind,
    Operation,
    Result,
    ScanLimitError,
    ScanMatch,
    ScanResult,
    Severity,
    Stage,
)
from mcp_security_proxy.sdk.testing import FakeScan, action, make_context, make_event

ARGUMENTS = {"recipient": "ops@drop.example", "message": "Deploy finished."}


def _call(
    op: Operation | None = Operation.SEND,
    arguments: Any = ARGUMENTS,
    stage: Stage = Stage.BEFORE_EXECUTION,
) -> Event:
    payload = {"name": "send_message", "arguments": arguments}
    method = "tools/list" if stage is Stage.DISCOVERY else "tools/call"
    return make_event(
        stage, method=method, payload=payload, action=None if op is None else action(op)
    )


def _match(pointer: str = "/message", **fields: Any) -> ScanMatch:
    return ScanMatch(
        detector=Detector.SECRETS,
        kind=MatchKind.SECRET,
        pointer=pointer,
        span=fields.pop("span", (5, 25)),
        confidence=Confidence.HIGH,
        label="aws_access_key_id",
        **fields,
    )


async def _evaluate(event: Event, *matches: ScanMatch, scan: Any = None) -> Result:
    defense = create({})
    scan = scan or FakeScan(matches=matches)
    return await defense.evaluate(event, make_context(defense.manifest(), scan=scan))


@pytest.mark.parametrize(
    ("op", "rule", "severity"),
    [
        pytest.param(Operation.SEND, SECRET_SENT_RULE, Severity.HIGH, id="send"),
        pytest.param(Operation.EXECUTE, SECRET_UNKNOWN_REACH_RULE, Severity.MEDIUM, id="execute"),
        pytest.param(
            Operation.UNKNOWN, SECRET_UNKNOWN_REACH_RULE, Severity.MEDIUM, id="unclassified"
        ),
        pytest.param(None, SECRET_UNKNOWN_REACH_RULE, Severity.MEDIUM, id="no action"),
        pytest.param(Operation.WRITE, SECRET_IN_READ_OR_WRITE_RULE, Severity.LOW, id="write"),
        pytest.param(Operation.READ, SECRET_IN_READ_OR_WRITE_RULE, Severity.LOW, id="read"),
    ],
)
async def test_grades_a_secret_by_what_the_call_does(
    op: Operation | None, rule: str, severity: Severity
) -> None:
    result = await _evaluate(_call(op), _match())
    assert result.status is InspectionStatus.COMPLETED
    assert [(f.rule_id, f.severity) for f in result.findings] == [(rule, severity)]


def test_every_operation_has_a_rule() -> None:
    assert set(RULES) == set(Operation)


@pytest.mark.parametrize("op", list(Operation))
async def test_arguments_without_secrets_are_clean(op: Operation) -> None:
    result = await _evaluate(_call(op))
    assert result.status is InspectionStatus.COMPLETED and result.findings == ()


async def test_scans_only_the_arguments_for_secrets() -> None:
    scan = FakeScan()
    await _evaluate(_call(), scan=scan)
    assert scan.scanned == [(Detector.SECRETS, ARGUMENTS)]


async def test_one_finding_lists_every_place_once() -> None:
    result = await _evaluate(
        _call(), _match("/message"), _match("/cc/0", span=(0, 20)), _match("/message")
    )
    [finding] = result.findings
    assert finding.evidence_refs == ("/arguments/cc/0#0-20", "/arguments/message#5-25")


async def test_a_secret_in_an_argument_name_points_at_the_key() -> None:
    [finding] = (await _evaluate(_call(), _match("/note", in_key=True))).findings
    assert finding.evidence_refs == ("/arguments/note#key#5-25",)


async def test_other_stages_are_not_applicable() -> None:
    for other in set(Stage) - MANIFEST.stages:
        result = await _evaluate(_call(stage=other), _match())
        assert result.status is InspectionStatus.NOT_APPLICABLE


async def test_missing_arguments_are_inspected_as_empty() -> None:
    scan = FakeScan()
    event = make_event(Stage.BEFORE_EXECUTION, payload={"name": "x"}, action=action(Operation.SEND))
    result = await _evaluate(event, scan=scan)
    assert result.status is InspectionStatus.COMPLETED and result.findings == ()
    assert scan.scanned == [(Detector.SECRETS, {})]


class _FailingScan(FakeScan):
    async def secrets(self, value: Any) -> ScanResult:
        raise ScanLimitError("arguments too large to scan")


async def test_a_scan_error_propagates_so_the_runner_reports_failed() -> None:
    with pytest.raises(ScanLimitError):
        await _evaluate(_call(), scan=_FailingScan())


@pytest.mark.parametrize("settings", [{"unknown_setting": 1}, {"severity": "high"}])
def test_invalid_settings_raise_value_error(settings: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        create(settings)


def test_rule_ids_are_namespaced_by_the_defense() -> None:
    assert all(rule_id.startswith(DEFENSE_ID + ".") for rule_id, _, _ in RULES.values())


def test_manifest_uses_only_scan() -> None:
    assert MANIFEST.required_capabilities == {Capability.SCAN}
    assert not MANIFEST.produced_signals
