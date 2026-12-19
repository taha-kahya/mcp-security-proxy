"""Proxy configuration schema and YAML loading.

Relative paths (`policy_path`, `audit_log_path`, `tools_path`, `defenses_path`,
`state.path`, `scan.classifier.model_dir`, and a server's `cwd`) resolve against
the working directory the proxy is started from, the same as the mock servers'
`--audit-log` arguments.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

Transport = Literal["stdio", "streamable-http"]


class ConfigError(ValueError):
    """The config file is missing, malformed, or inconsistent."""


class UpstreamServerConfig(BaseModel):
    id: str
    command: str
    args: list[str] = Field(default_factory=list)
    transport: Transport = "stdio"
    host: str = "127.0.0.1"
    port: int | None = None
    url: str | None = None
    # SHA-256 of the file `command` launches, lowercase hex; startup fails on a
    # mismatch (plan MR E1, `app.integrity`).
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    # Extra environment variables for the launched upstream. Omitted means the
    # defaults below; given, the entries are added on top of them (and win on a
    # clash). stdio children start from the MCP SDK's filtered environment;
    # spawned Streamable HTTP children start from the proxy's whole environment.
    env: dict[str, str] | None = None
    # Working directory of the launched upstream. Omitted means the proxy's own.
    # A `command` with a path separator is made absolute by the proxy (against its own
    # working directory), not looked up in `cwd`.
    cwd: Path | None = None

    @model_validator(mode="after")
    def _require_connection_info_for_http(self) -> UpstreamServerConfig:
        if self.transport == "streamable-http" and (self.port is None or self.url is None):
            raise ValueError(
                f"server {self.id!r}: 'port' and 'url' are required when transport is "
                "'streamable-http'"
            )
        return self


class BearerTokenConfig(BaseModel):
    principal: str
    token_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class IdentityConfig(BaseModel):
    """How the agent-facing listener establishes the principal (see 0011)."""

    stdio_principal: str | None = None
    bearer_tokens: list[BearerTokenConfig] = Field(default_factory=list)

    @model_validator(mode="after")
    def _token_digests_are_unique(self) -> IdentityConfig:
        counts = Counter(entry.token_sha256 for entry in self.bearer_tokens)
        if any(n > 1 for n in counts.values()):
            raise ValueError("each bearer token may be listed only once")
        return self


class StateConfig(BaseModel):
    """`memory` loses history on restart; `sqlite` keeps it in `path`."""

    backend: Literal["memory", "sqlite"] = "memory"
    path: Path | None = None

    @model_validator(mode="after")
    def _require_path_for_sqlite(self) -> StateConfig:
        if self.backend == "sqlite" and self.path is None:
            raise ValueError("state.path is required when state.backend is 'sqlite'")
        return self


class ClassifierConfig(BaseModel):
    """Scan's classifier stage (ADR 0026). `model_dir` holds a known model
    bundle (weights, config and tokenizer, each hash-checked at startup).
    `operating_point` picks the frozen thresholds: `high_recall` (default)
    grades more tools high or critical than `balanced`, so fewer poisoned
    tools pass."""

    model_config = ConfigDict(extra="forbid")

    model_dir: Path
    operating_point: Literal["high_recall", "balanced"] = "high_recall"
    device: str = "cpu"
    token_budget: int = Field(default=8192, ge=512)
    cache_entries: int = Field(default=10_000, ge=1)
    # A scoring call that takes longer is abandoned and its tools fail closed.
    timeout_seconds: float = Field(default=600.0, gt=0)


class InjectionClassifierConfig(BaseModel):
    """Scan's runtime injection classifier (ADR 0030): a pretrained detector
    that scores the text of tool results, errors and progress messages ahead
    of delivery inspection.

    `model` names a supported, pinned detector and `model_dir` holds its
    files, each hash-checked at startup. `threshold` is the operating
    threshold on the detector's score. `threshold_status` says how much
    evidence stands behind it: `provisional` (development screening only;
    the false-alarm rate on real tool output is unknown) or `validated`.
    """

    model_config = ConfigDict(extra="forbid")

    model: str
    model_dir: Path
    threshold: float = Field(gt=0, lt=1)
    threshold_status: Literal["provisional", "validated"] = "provisional"
    device: str = "cpu"
    # Torch's intra-op threads; process-wide, shared with scan.classifier.
    threads: int = Field(default=1, ge=1)
    # Windows beyond this many per value are not scored, and the value is
    # reported as only partly scanned.
    max_windows: int = Field(default=64, ge=1)
    # Across all values of one delivered message.
    max_windows_per_call: int = Field(default=256, ge=1)
    # Characters read per value; text beyond it is not scored.
    max_chars: int = Field(default=1_000_000, ge=1)
    cache_entries: int = Field(default=10_000, ge=1)
    # Scoring that takes longer is abandoned and the result fails closed.
    timeout_seconds: float = Field(default=10.0, gt=0)


class UnifiedClassifierConfig(BaseModel):
    """One encoder for both model stages (experimental): the checkpoint's
    pinned runtime detector scores tool results exactly as
    `injection_classifier` would, and a pinned discovery adapter on the same weights grades tool
    definitions with its own frozen thresholds. Replaces both `classifier`
    and `injection_classifier`, which stay available as the specialized
    deployment.

    `model_dir` holds the base detector's files and `adapter_path` the
    adapter. `manifest_sha256` pins the file at `manifest_path`, which
    identifies both artifacts. `threshold` and
    `threshold_status` are the runtime operating point, as in
    `injection_classifier`. The definition grades have one operating point,
    fixed by the checkpoint.
    """

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    manifest_path: Path
    manifest_sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    model_dir: Path
    adapter_path: Path
    threshold: float = Field(gt=0, lt=1)
    threshold_status: Literal["provisional", "validated"] = "provisional"
    device: str = "cpu"
    # Torch's intra-op threads; process-wide.
    threads: int = Field(default=1, ge=1)
    definition_cache_entries: int = Field(default=10_000, ge=1)
    definition_timeout_seconds: float = Field(default=600.0, gt=0)
    max_windows: int = Field(default=64, ge=1)
    max_windows_per_call: int = Field(default=256, ge=1)
    max_chars: int = Field(default=1_000_000, ge=1)
    injection_cache_entries: int = Field(default=10_000, ge=1)
    injection_timeout_seconds: float = Field(default=10.0, gt=0)


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Unset: no classifier stage, and `context.scan.poisoning` raises.
    classifier: ClassifierConfig | None = None
    # Unset: no injection classifier, and `context.scan.injection` raises.
    injection_classifier: InjectionClassifierConfig | None = None
    # Serves both stages from one encoder; excludes the two above.
    unified_classifier: UnifiedClassifierConfig | None = None

    @model_validator(mode="after")
    def _unified_excludes_specialized(self) -> ScanConfig:
        if self.unified_classifier is not None and (
            self.classifier is not None or self.injection_classifier is not None
        ):
            raise ValueError(
                "scan.unified_classifier replaces scan.classifier and "
                "scan.injection_classifier; configure one or the other"
            )
        return self


class ProxyConfig(BaseModel):
    agent_transport: Transport = "stdio"
    agent_host: str = "127.0.0.1"
    agent_port: int = 9000
    identity: IdentityConfig
    policy_path: Path
    audit_log_path: Path
    servers: list[UpstreamServerConfig]
    tools_path: Path | None = None
    defenses_path: Path | None = None
    defense_deadline_seconds: float = Field(default=2.0, gt=0)
    state: StateConfig = Field(default_factory=StateConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    # Transparent mode (0023): one upstream, bare tool names, upstream server
    # identity, and request `_meta` forwarded. Opt-in; the default is unchanged.
    transparent: bool = False
    # `_meta` keys whose string, number, or boolean values the audit record
    # keeps unmasked (0013, 0023). Only meaningful in transparent mode.
    audit_meta_allowlist: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _transparent_mode_fronts_exactly_one_server(self) -> ProxyConfig:
        if self.transparent and len(self.servers) != 1:
            raise ValueError(
                f"transparent mode requires exactly one upstream server, got {len(self.servers)}"
            )
        if self.audit_meta_allowlist and not self.transparent:
            raise ValueError("audit_meta_allowlist requires transparent mode")
        return self

    @model_validator(mode="after")
    def _require_identity_for_agent_transport(self) -> ProxyConfig:
        if self.agent_transport == "stdio" and self.identity.stdio_principal is None:
            raise ValueError("identity.stdio_principal is required when agent_transport is stdio")
        if self.agent_transport == "streamable-http" and not self.identity.bearer_tokens:
            raise ValueError(
                "identity.bearer_tokens is required when agent_transport is streamable-http"
            )
        return self

    def agent_principal_ids(self) -> frozenset[str]:
        """Principals the configured agent transport can authenticate as."""
        if self.agent_transport == "stdio":
            assert self.identity.stdio_principal is not None  # enforced above
            return frozenset({self.identity.stdio_principal})
        return frozenset(entry.principal for entry in self.identity.bearer_tokens)


def load_config(path: Path) -> ProxyConfig:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read config file {path}: {exc}") from exc
    try:
        return ProxyConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"invalid config {path}: {exc}") from exc
