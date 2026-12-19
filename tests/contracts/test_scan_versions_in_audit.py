"""Scanner provenance follows each defense from evaluation to the audit sink."""

from unittest.mock import patch

import pytest

from mcp_security_proxy.core.proxy import audit
from mcp_security_proxy.sdk import Capability, Context, Event, InspectionStatus, Result, Stage
from mcp_security_proxy.services.log import DeliveryRecord, InspectionSummary
from mcp_security_proxy.services.scan import RuleScanner, Scan
from tests.contracts.test_result_classifier_proxy import ALICE, POLICY, ScriptedClassifier
from tests.harness.control import build_proxy, routing_for
from tests.harness.defenses import ScriptedDefense
from tests.harness.fakes import FakeUpstream, MemorySink


@pytest.mark.parametrize("fail", [False, True])
async def test_delivery_records_versions_returned_before_evaluation_ends(fail: bool) -> None:
    classifier, rules, sink = ScriptedClassifier(), RuleScanner(), MemorySink()
    classifier.version = "scripted-digest+threshold=0.5/provisional"

    async def inspect(event: Event, context: Context) -> Result:
        await context.scan.injection("ok")
        if fail:
            raise RuntimeError("failed after scoring")
        await context.scan.instructions("ok")
        await context.scan.instructions("ok")
        return Result.completed()

    defense = ScriptedDefense(
        "scanning",
        inspect,
        stages=frozenset({Stage.BEFORE_DELIVERY}),
        capabilities=frozenset({Capability.SCAN}),
    )
    proxy = build_proxy(
        routing=routing_for({"server_a": ["fetch"]}),
        upstreams={"server_a": FakeUpstream()},
        policy=POLICY,
        audit=sink,
        defenses=[defense],
        scan=Scan(rules, injection_classifier=classifier),
    )

    with patch.object(audit, "inspection_summaries", wraps=audit.inspection_summaries) as summaries:
        await proxy.orchestrator.call_tool(ALICE, "server_a__fetch", {})

    [report] = summaries.call_args.args[0]
    [delivery] = sink.of_kind(DeliveryRecord)
    [summary] = delivery.inspections
    expected = (classifier.version,) if fail else (rules.version, classifier.version)
    assert report.status == (InspectionStatus.FAILED if fail else InspectionStatus.COMPLETED)
    assert summary.status == report.status
    assert report.scan_versions == summary.scan_versions == expected
    assert delivery.model_dump(mode="json")["inspections"][0]["scan_versions"] == list(expected)


def test_legacy_inspection_summary_defaults_to_an_empty_scan_versions_array() -> None:
    summary = InspectionSummary.model_validate_json(
        '{"defense_id":"legacy","defense_version":"1.0","status":"completed"}'
    )
    assert summary.scan_versions == ()
    assert summary.model_dump(mode="json")["scan_versions"] == []
