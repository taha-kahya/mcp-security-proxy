"""The unified classifier: one encoder serving both of Scan's model stages.

The runtime injection stage uses the pinned base detector exactly as the
specialized deployment does. The definition classifier stage reads tool
definitions through a discovery adapter on the same weights, with its own
frozen thresholds. Both stages, their caches, locks and timeouts are the
ordinary ones; only the scorers share memory. See `model` for how the
adapter is kept out of the runtime path.

Importing this package never imports torch; `load_unified` does.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from mcp_security_proxy.services.scan.classifier.checkpoints import OperatingPoint
from mcp_security_proxy.services.scan.classifier.serialize import SERIALIZATION_VERSION
from mcp_security_proxy.services.scan.classifier.stage import DefinitionClassifier
from mcp_security_proxy.services.scan.injection.interfaces import (
    OperatingPoint as InjectionOperatingPoint,
)
from mcp_security_proxy.services.scan.injection.stage import InjectionStage

from .manifest import UnifiedCheckpoint, UnifiedLoadError, read_manifest


@dataclass(frozen=True)
class UnifiedStages:
    definition: DefinitionClassifier
    injection: InjectionStage


def load_unified(
    model_dir: Path,
    adapter_path: Path,
    runtime_operating_point: InjectionOperatingPoint,
    *,
    manifest_path: Path,
    manifest_sha256: str,
    device: str = "cpu",
    threads: int = 1,
    definition_cache_entries: int = 10_000,
    definition_timeout: float = 600.0,
    max_windows: int = 64,
    max_windows_per_call: int = 256,
    max_chars: int = 1_000_000,
    injection_cache_entries: int = 10_000,
    injection_timeout: float = 10.0,
) -> UnifiedStages:
    """Verify the base bundle and the adapter, load the encoder once, and
    build both stages. Raises `InjectionLoadError` for a bad base bundle and
    `UnifiedLoadError` for a bad manifest or adapter."""
    import copy

    from mcp_security_proxy.services.scan.injection.hf_scorer import HuggingFaceScorer

    from .model import UnifiedDefinitionScorer, build_discovery, read_adapter

    checkpoint = read_manifest(manifest_path, manifest_sha256)
    if checkpoint.serialization != SERIALIZATION_VERSION:
        raise UnifiedLoadError("incompatible unified manifest serialization")
    adapter = read_adapter(adapter_path, checkpoint)
    runtime = HuggingFaceScorer(model_dir, checkpoint.base, device=device, threads=threads)
    if runtime.bundle.files.get("model.safetensors") != checkpoint.base_weights_sha256:
        raise UnifiedLoadError(
            f"{checkpoint.name}: the base weights are not the ones it was trained on"
        )
    model, tokenizer = runtime.shared_parts
    encoder, head, classifier = build_discovery(model, adapter, checkpoint)
    definition_scorer = UnifiedDefinitionScorer(
        encoder,
        head,
        classifier,
        # Its own tokenizer object: the runtime stage may tokenize at the
        # same time in another thread.
        copy.deepcopy(tokenizer),
        max_tokens=checkpoint.max_tokens,
        device=device,
    )
    definition = DefinitionClassifier(
        definition_scorer,
        checkpoint.definition,
        OperatingPoint.CALIBRATED,
        cache_entries=definition_cache_entries,
        timeout=definition_timeout,
    )
    injection = InjectionStage(
        runtime,
        runtime_operating_point,
        max_windows=max_windows,
        max_windows_per_call=max_windows_per_call,
        max_chars=max_chars,
        cache_entries=injection_cache_entries,
        timeout=injection_timeout,
    )
    return UnifiedStages(definition, injection)


__all__ = [
    "UnifiedLoadError",
    "read_manifest",
    "UnifiedCheckpoint",
    "UnifiedStages",
    "load_unified",
]
