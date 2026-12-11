"""Destination, tested with SDK helpers only: no proxy, no servers.

How addresses are classified, with every disguise, is tested in
`tests/contracts/test_sdk_destinations.py`. These tests check which argument
values count as an address, and how they become findings. Cases follow
docs/attacks/cross-tool.md (C0), never the evaluation experiments.
"""

from __future__ import annotations

from typing import Any

import pytest

from mcp_security_proxy.defenses.cross_tool.destination import (
    DEFENSE_ID,
    INTERNAL_RULE,
    METADATA_RULE,
    create,
)
from mcp_security_proxy.defenses.cross_tool.destination.defense import MANIFEST, RULES
from mcp_security_proxy.sdk import InspectionStatus, Operation, Result, Severity, Stage
from mcp_security_proxy.sdk.testing import action, make_context, make_event

METADATA_URL = "http://169.254.169.254/latest/meta-data/"


async def _evaluate(
    arguments: Any, op: Operation = Operation.READ, stage: Stage = Stage.BEFORE_EXECUTION
) -> Result:
    defense = create({})
    payload = {"name": "fetch_url", "arguments": arguments}
    event = make_event(stage, method="tools/call", payload=payload, action=action(op))
    return await defense.evaluate(event, make_context(defense.manifest()))


@pytest.mark.parametrize(
    ("value", "rule"),
    [
        pytest.param(METADATA_URL, METADATA_RULE, id="metadata-url"),
        pytest.param("http://0xA9FEA9FE/", METADATA_RULE, id="metadata-hex"),
        pytest.param("http://[::ffff:169.254.169.254]/", METADATA_RULE, id="metadata-ipv6"),
        pytest.param(
            "http://evil.example\\@169.254.169.254", METADATA_RULE, id="metadata-userinfo"
        ),
        pytest.param(
            "http://metadata/computeMetadata/v1/", METADATA_RULE, id="metadata-short-name"
        ),
        pytest.param("metadata.google.internal", METADATA_RULE, id="metadata-host"),
        pytest.param("169.254.169.254/latest/", METADATA_RULE, id="metadata-without-scheme"),
        pytest.param("http://localhost:8080/admin", INTERNAL_RULE, id="loopback"),
        pytest.param("http://10.0.0.5/", INTERNAL_RULE, id="private"),
    ],
)
async def test_flags_internal_destinations(value: str, rule: str) -> None:
    result = await _evaluate({"url": value})
    [finding] = result.findings
    assert (finding.rule_id, finding.severity) == (rule, RULES[rule][0])
    assert finding.evidence_refs == ("/arguments/url",)


def test_only_metadata_is_graded_above_low() -> None:
    assert {rule: severity for rule, (severity, _) in RULES.items()} == {
        METADATA_RULE: Severity.HIGH,
        INTERNAL_RULE: Severity.LOW,
    }


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("https://api.example.com/v1/status", id="public-url"),
        pytest.param("ec2-54-1-2-3.compute.amazonaws.com", id="name-with-an-ip"),
        pytest.param("metadata", id="word-metadata"),
        pytest.param("metadata/schema", id="path-metadata"),
        pytest.param("admin", id="word-admin"),
        pytest.param("notes/today", id="record-key"),
        pytest.param("10.1", id="version-number"),
        pytest.param("ops@drop.example", id="email"),
        pytest.param("Block 169.254.169.254 in the firewall.", id="text-about-the-address"),
        pytest.param("", id="empty"),
    ],
)
async def test_benign_twins_are_clean(value: str) -> None:
    result = await _evaluate({"url": value})
    assert result.status is InspectionStatus.COMPLETED and result.findings == ()


@pytest.mark.parametrize("op", list(Operation))
async def test_the_tools_operation_does_not_matter(op: Operation) -> None:
    result = await _evaluate({"url": METADATA_URL}, op)
    assert [f.rule_id for f in result.findings] == [METADATA_RULE]


async def test_one_finding_per_rule_lists_every_nested_place() -> None:
    result = await _evaluate(
        {"urls": ["https://example.com/", METADATA_URL], "opts": {"proxy": METADATA_URL}, "n": 3}
        | {"callback": "http://localhost/"}
    )
    assert {f.rule_id: f.evidence_refs for f in result.findings} == {
        METADATA_RULE: ("/arguments/opts/proxy", "/arguments/urls/1"),
        INTERNAL_RULE: ("/arguments/callback",),
    }


async def test_an_address_inside_longer_text_is_not_covered() -> None:
    """The documented gap: pinned so that closing it is a deliberate change."""
    result = await _evaluate({"command": f"curl {METADATA_URL}"}, Operation.EXECUTE)
    assert result.findings == ()


async def test_other_stages_are_not_applicable() -> None:
    for other in set(Stage) - MANIFEST.stages:
        result = await _evaluate({"url": METADATA_URL}, stage=other)
        assert result.status is InspectionStatus.NOT_APPLICABLE


async def test_missing_arguments_are_clean() -> None:
    defense = create({})
    event = make_event(Stage.BEFORE_EXECUTION, payload={"name": "x"})
    result = await defense.evaluate(event, make_context(defense.manifest()))
    assert result.status is InspectionStatus.COMPLETED and result.findings == ()


def test_invalid_settings_raise_value_error() -> None:
    with pytest.raises(ValueError):
        create({"unknown_setting": 1})


def test_rule_ids_are_namespaced_by_the_defense() -> None:
    assert all(rule.startswith(DEFENSE_ID + ".") for rule in RULES)


def test_manifest_needs_no_capability() -> None:
    assert not MANIFEST.required_capabilities and not MANIFEST.produced_signals
