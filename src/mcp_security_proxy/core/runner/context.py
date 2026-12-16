"""Build each defense's Context from trusted inputs and its manifest.

The proxy supplies an `InspectionScope` assembled from Identity, Policy,
Registry, and History, never from message content. Scan is shared by every
inspection, so the factory holds it. Each defense then gets only the
capabilities its manifest declares.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from mcp_security_proxy.sdk import (
    Capability,
    Context,
    Grants,
    HistorySnapshot,
    Manifest,
    PolicyView,
    Principal,
    RegistryView,
    ScanResult,
    ScanView,
    Signal,
)
from mcp_security_proxy.services.state import DefenseStateStore, TaskRef


@dataclass(frozen=True)
class InspectionScope:
    """Trusted inputs shared by every defense inspecting one event."""

    principal: Principal
    task: TaskRef
    policy: PolicyView
    registry: RegistryView
    history: HistorySnapshot
    tool_version: str | None = None


class _RecordingScan:
    """Collect only versions returned to this defense during this evaluation."""

    def __init__(self, scan: ScanView, versions: set[str]) -> None:
        self._scan = scan
        self._versions = versions

    def _record(self, result: ScanResult) -> ScanResult:
        self._versions.add(result.version)
        return result

    async def hidden(self, value: Any) -> ScanResult:
        return self._record(await self._scan.hidden(value))

    async def instructions(self, value: Any) -> ScanResult:
        return self._record(await self._scan.instructions(value))

    async def lookalikes(self, value: Any) -> ScanResult:
        return self._record(await self._scan.lookalikes(value))

    async def secrets(self, value: Any) -> ScanResult:
        return self._record(await self._scan.secrets(value))

    async def commands(self, value: Any) -> ScanResult:
        return self._record(await self._scan.commands(value))

    async def poisoning(self, definition: Mapping[str, Any]) -> ScanResult:
        return self._record(await self._scan.poisoning(definition))

    async def injection(self, value: Any) -> ScanResult:
        return self._record(await self._scan.injection(value))

    async def skeleton(self, text: str) -> str:
        return await self._scan.skeleton(text)

    async def skeletons(self, texts: Iterable[str]) -> Mapping[str, str]:
        return await self._scan.skeletons(texts)


class ContextFactory:
    def __init__(self, private_state: DefenseStateStore, scan: ScanView) -> None:
        self._private_state = private_state
        self._scan = scan

    async def build(
        self,
        manifest: Manifest,
        scope: InspectionScope,
        signals: Iterable[Signal],
        scan_versions: set[str],
    ) -> Context:
        granted = manifest.required_capabilities
        private_state = (
            await self._private_state.snapshot(manifest.id, scope.task)
            if Capability.PRIVATE_STATE in granted
            else None
        )
        return Context(
            principal=scope.principal,
            task_id=scope.task.task_id,
            policy_version=scope.policy.version,
            state_version=scope.history.version,
            tool_version=scope.tool_version,
            signals=tuple(s for s in signals if s.type in manifest.required_signals),
            grants=Grants(
                registry=scope.registry if Capability.REGISTRY in granted else None,
                history=scope.history if Capability.HISTORY in granted else None,
                policy=scope.policy if Capability.POLICY in granted else None,
                private_state=private_state,
                scan=_RecordingScan(self._scan, scan_versions)
                if Capability.SCAN in granted
                else None,
            ),
        )
