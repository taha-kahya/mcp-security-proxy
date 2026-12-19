"""Startup wiring for the security half of the proxy: policy with defense
enforcement, the defense execution plan, tool semantics, Scan, state, and
the `ProxyControl` that combines them.

Everything that can be validated without upstream servers is checked in
`load_security`, before any subprocess is spawned.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from mcp_security_proxy.app.config import (
    ClassifierConfig,
    InjectionClassifierConfig,
    ProxyConfig,
    StateConfig,
    UnifiedClassifierConfig,
)
from mcp_security_proxy.app.defenses import load_defense_configs
from mcp_security_proxy.core.guard import Guard
from mcp_security_proxy.core.identity import PrincipalTaskResolver
from mcp_security_proxy.core.proxy.control import ProxyControl
from mcp_security_proxy.core.proxy.routing.table import RoutingTable
from mcp_security_proxy.core.runner import (
    ContextFactory,
    DefenseCatalog,
    DefenseSpec,
    ExecutionPlan,
    Runner,
    build_plan,
)
from mcp_security_proxy.sdk import Capability
from mcp_security_proxy.services.history import History
from mcp_security_proxy.services.policy import PolicySnapshot, load_policy
from mcp_security_proxy.services.registry import (
    ConfiguredToolAdapter,
    Registry,
    ToolSemanticsError,
    load_tool_semantics,
)
from mcp_security_proxy.services.scan import RuleScanner, Scan
from mcp_security_proxy.services.scan.classifier import (
    DefinitionClassifier,
    OperatingPoint,
    load_classifier,
)
from mcp_security_proxy.services.scan.injection.interfaces import (
    InjectionClassifier,
    ThresholdStatus,
)
from mcp_security_proxy.services.scan.injection.interfaces import (
    OperatingPoint as InjectionOperatingPoint,
)
from mcp_security_proxy.services.state import (
    DefenseStateStore,
    InMemoryStateStore,
    SqliteStateStore,
    StateStore,
)

logger = logging.getLogger(__name__)

# Every capability the SDK defines is provided by the core; the classifier
# stage only when `scan.classifier` is configured. A defense that needs it
# would otherwise hide every tool, which an evaluation could misread as
# blocking, so the plan refuses it at startup (ADR 0026).
AVAILABLE_CAPABILITIES = frozenset(Capability)


@dataclass(frozen=True)
class SecuritySetup:
    policy: PolicySnapshot
    plan: ExecutionPlan
    tool_semantics: ConfiguredToolAdapter
    defense_deadline_seconds: float
    scan: Scan


def load_security(config: ProxyConfig, catalog: DefenseCatalog) -> SecuritySetup:
    configs = load_defense_configs(config.defenses_path)
    enabled = [c for c in configs if c.enabled]
    overrides = {c.id: c.enforcement for c in enabled if c.enforcement is not None}
    enabled_ids = {c.id for c in enabled}
    known_ids = {c.id for c in configs} | set(catalog.names())
    policy = load_policy(
        config.policy_path,
        overrides,
        defense_ids=enabled_ids,
        disabled_defense_ids=known_ids - enabled_ids,
    )
    _warn_about_loosened_enforcement(policy)
    available = AVAILABLE_CAPABILITIES
    unified = config.scan.unified_classifier
    if config.scan.classifier is None and unified is None:
        available -= {Capability.SCAN_CLASSIFIER}
    if config.scan.injection_classifier is None and unified is None:
        available -= {Capability.SCAN_INJECTION}
    plan = build_plan([DefenseSpec(c.id, c.settings) for c in enabled], catalog, available)
    logger.info("enabled defenses: %s", ", ".join(plan.defense_ids()) or "none")
    semantics = (
        load_tool_semantics(config.tools_path)
        if config.tools_path is not None
        else ConfiguredToolAdapter.empty()
    )
    # Built here so its Unicode data, and the model if a defense needs it,
    # load before any upstream server starts.
    if unified is not None:
        definition, injection = _load_unified(unified, plan)
    else:
        definition = _load_classifier(config.scan.classifier, plan)
        injection = _load_injection_classifier(config.scan.injection_classifier, plan)
    scan = Scan(RuleScanner(), definition, injection)
    return SecuritySetup(policy, plan, semantics, config.defense_deadline_seconds, scan)


def _load_classifier(
    config: ClassifierConfig | None, plan: ExecutionPlan
) -> DefinitionClassifier | None:
    if config is None:
        return None
    if not plan.requires(Capability.SCAN_CLASSIFIER):
        logger.warning(
            "scan.classifier is configured but no enabled defense requires %s; "
            "the model is not loaded",
            Capability.SCAN_CLASSIFIER,
        )
        return None
    classifier = load_classifier(
        config.model_dir,
        OperatingPoint(config.operating_point),
        device=config.device,
        token_budget=config.token_budget,
        cache_entries=config.cache_entries,
        timeout=config.timeout_seconds,
    )
    logger.info("scan classifier stage: %s", classifier.version)
    return classifier


def _load_injection_classifier(
    config: InjectionClassifierConfig | None, plan: ExecutionPlan
) -> InjectionClassifier | None:
    if config is None:
        return None
    if not plan.requires(Capability.SCAN_INJECTION):
        logger.warning(
            "scan.injection_classifier is configured but no enabled defense requires %s; "
            "the model is not loaded",
            Capability.SCAN_INJECTION,
        )
        return None
    # Imported here so the proxy runs without torch when no injection
    # classifier is configured.
    from mcp_security_proxy.services.scan.injection.stage import load_injection_classifier

    classifier = load_injection_classifier(
        config.model_dir,
        name=config.model,
        operating_point=InjectionOperatingPoint(
            config.threshold, ThresholdStatus(config.threshold_status)
        ),
        device=config.device,
        threads=config.threads,
        max_windows=config.max_windows,
        max_windows_per_call=config.max_windows_per_call,
        max_chars=config.max_chars,
        cache_entries=config.cache_entries,
        timeout=config.timeout_seconds,
    )
    logger.info("scan injection classifier stage: %s", classifier.version)
    if config.threshold_status == ThresholdStatus.PROVISIONAL:
        logger.warning(
            "scan.injection_classifier threshold %s is provisional: its false-alarm rate "
            "on real tool output has not been validated",
            config.threshold,
        )
    return classifier


def _load_unified(
    config: UnifiedClassifierConfig, plan: ExecutionPlan
) -> tuple[DefinitionClassifier | None, InjectionClassifier | None]:
    """Load the shared encoder once; hand each stage only to a plan that
    needs it. Nothing is loaded when no enabled defense needs either."""
    wants_definition = plan.requires(Capability.SCAN_CLASSIFIER)
    wants_injection = plan.requires(Capability.SCAN_INJECTION)
    if not (wants_definition or wants_injection):
        logger.warning(
            "scan.unified_classifier is configured but no enabled defense requires %s or %s; "
            "the model is not loaded",
            Capability.SCAN_CLASSIFIER,
            Capability.SCAN_INJECTION,
        )
        return None, None
    # Imported here so the proxy runs without torch when it is not configured.
    from mcp_security_proxy.services.scan.unified import load_unified

    stages = load_unified(
        config.model_dir,
        config.adapter_path,
        InjectionOperatingPoint(config.threshold, ThresholdStatus(config.threshold_status)),
        manifest_path=config.manifest_path,
        manifest_sha256=config.manifest_sha256,
        device=config.device,
        threads=config.threads,
        definition_cache_entries=config.definition_cache_entries,
        definition_timeout=config.definition_timeout_seconds,
        max_windows=config.max_windows,
        max_windows_per_call=config.max_windows_per_call,
        max_chars=config.max_chars,
        injection_cache_entries=config.injection_cache_entries,
        injection_timeout=config.injection_timeout_seconds,
    )
    if wants_definition:
        logger.info("scan unified classifier: definitions %s", stages.definition.version)
    if wants_injection:
        logger.info("scan unified classifier: results %s", stages.injection.version)
    if wants_injection and config.threshold_status == ThresholdStatus.PROVISIONAL:
        logger.warning(
            "scan.unified_classifier runtime threshold %s is provisional: its false-alarm "
            "rate on real tool output has not been validated",
            config.threshold,
        )
    return (
        stages.definition if wants_definition else None,
        stages.injection if wants_injection else None,
    )


def open_state(config: StateConfig) -> StateStore:
    if config.backend == "sqlite":
        if config.path is None:
            raise RuntimeError("sqlite state backend configured without a path")
        return SqliteStateStore.open(config.path)
    return InMemoryStateStore()


def build_registry(routing_table: RoutingTable, semantics: ConfiguredToolAdapter) -> Registry:
    registry = Registry(semantics)
    for routed in routing_table.entries():
        registry.register(routed.tool_id, routed.definition())
    unmatched = semantics.unmatched(registry.tool_ids())
    if unmatched:
        names = ", ".join(str(tool_id) for tool_id in unmatched)
        raise ToolSemanticsError(f"tool semantics name no discovered tool: {names}")
    return registry


def build_control(
    setup: SecuritySetup, registry: Registry, history: History, state: StateStore
) -> ProxyControl:
    defense_state = DefenseStateStore(state)
    runner = Runner(
        setup.plan,
        ContextFactory(defense_state, setup.scan),
        deadline_seconds=setup.defense_deadline_seconds,
    )
    return ProxyControl(
        policy=setup.policy,
        tasks=PrincipalTaskResolver(),
        registry=registry,
        history=history,
        defense_state=defense_state,
        runner=runner,
        guard=Guard(),
        prescan=setup.scan,
        content_prescan=setup.scan,
    )


def _warn_about_loosened_enforcement(policy: PolicySnapshot) -> None:
    for defense_id, loosened in policy.enforcement.loosened_overrides().items():
        logger.warning("defense %r loosens enforcement: %s", defense_id, "; ".join(loosened))
