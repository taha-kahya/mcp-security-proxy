"""A hash-pinned manifest binds an adapter to a verified runtime bundle."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError, field_validator

from mcp_security_proxy.services.scan.classifier.checkpoints import (
    WEIGHTS_FILE,
    Checkpoint,
    OperatingPoint,
    Thresholds,
)
from mcp_security_proxy.services.scan.injection.bundles import BUNDLES


class UnifiedLoadError(RuntimeError):
    """The unified classifier could not be loaded safely."""


_Digest = Annotated[str, Field(pattern=r"^[0-9a-fA-F]{64}$")]
_Probability = Annotated[float, Field(gt=0, lt=1)]
_ModuleName = Annotated[str, Field(pattern=r"^[^.\s]+$")]


class _Thresholds(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    gate: _Probability
    high: _Probability
    critical: _Probability


class UnifiedCheckpoint(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True, allow_inf_nan=False)

    name: str = Field(pattern=r"^[^+\s]+$")
    base: str
    base_weights_sha256: _Digest
    adapter_sha256: _Digest
    layers: int = Field(gt=0)
    hidden: int = Field(gt=0)
    rank: int = Field(gt=0)
    alpha: float = Field(gt=0)
    adapted: tuple[tuple[_ModuleName, _ModuleName], ...] = Field(min_length=1)
    adapter_metadata: dict[str, JsonValue]
    serialization: str = Field(min_length=1)
    max_tokens: int = Field(gt=0)
    thresholds: _Thresholds

    @field_validator("base")
    @classmethod
    def known_bundle(cls, value: str) -> str:
        if value not in BUNDLES:
            raise ValueError("unknown runtime detector bundle")
        if BUNDLES[value].architecture != "ModernBertForSequenceClassification":
            raise ValueError("unsupported runtime detector architecture")
        return value

    @field_validator("base_weights_sha256", "adapter_sha256")
    @classmethod
    def normalize_digest(cls, value: str) -> str:
        return value.lower()

    @field_validator("adapted")
    @classmethod
    def unique_targets(cls, value: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
        if len(set(value)) != len(value):
            raise ValueError("duplicate adapter target")
        return value

    @property
    def scale(self) -> float:
        return self.alpha / self.rank

    @property
    def definition(self) -> Checkpoint:
        cuts = self.thresholds
        return Checkpoint(
            name=f"unified-{self.name}",
            serialization=self.serialization,
            max_tokens=self.max_tokens,
            num_labels=3,
            files={
                WEIGHTS_FILE: self.base_weights_sha256,
                "adapter.safetensors": self.adapter_sha256,
            },
            operating_points={
                OperatingPoint.CALIBRATED: Thresholds(
                    cuts.gate, cuts.high, cuts.critical, strict=True
                )
            },
        )


def read_manifest(path: Path, expected_sha256: str) -> UnifiedCheckpoint:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise UnifiedLoadError(f"cannot read the manifest: {type(exc).__name__}") from exc
    if hashlib.sha256(data).hexdigest() != expected_sha256.lower():
        raise UnifiedLoadError("the manifest does not match its pinned hash")
    try:
        return UnifiedCheckpoint.model_validate_json(data)
    except ValidationError as exc:
        fields = ", ".join(".".join(map(str, error["loc"])) for error in exc.errors())
        raise UnifiedLoadError(f"invalid unified manifest ({fields or 'JSON'})") from None
