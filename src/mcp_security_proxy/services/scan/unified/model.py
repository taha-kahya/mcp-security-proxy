"""Build the discovery path of the unified classifier next to an unchanged runtime detector.

Adapter isolation is structural. The runtime detector is the loaded
`HuggingFaceScorer` model and is never modified. Discovery gets its own copy
of the encoder and prediction head: separate module objects that share the
detector's weight tensors (read-only, never copied) and carry the adapter
in the configured linear layers of every encoder layer. No flag, context variable or
global decides whether adapters apply, so discovery and runtime calls can
run in different threads at the same time without affecting each other.

Torch is imported lazily.
"""

from __future__ import annotations

import copy
import functools
import hashlib
import json
import math
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from mcp_security_proxy.services.scan.classifier.checkpoints import CutScores

from .manifest import UnifiedCheckpoint, UnifiedLoadError


def _metadata_equal(actual: Any, expected: Any) -> bool:
    """Compare JSON values without treating booleans as numbers."""
    if isinstance(expected, dict):
        return (
            isinstance(actual, dict)
            and actual.keys() == expected.keys()
            and all(_metadata_equal(actual[k], v) for k, v in expected.items())
        )
    if isinstance(expected, list):
        return (
            isinstance(actual, list)
            and len(actual) == len(expected)
            and all(_metadata_equal(a, b) for a, b in zip(actual, expected, strict=True))
        )
    return isinstance(actual, bool) == isinstance(expected, bool) and bool(actual == expected)


def read_adapter(path: Path, checkpoint: UnifiedCheckpoint) -> dict[str, Any]:
    """Hash the file and load exactly the bytes that were hashed."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise UnifiedLoadError(f"cannot read the adapter: {type(exc).__name__}") from exc
    if hashlib.sha256(data).hexdigest() != checkpoint.adapter_sha256:
        raise UnifiedLoadError(f"{checkpoint.name}: the adapter does not match its pinned hash")
    from safetensors import SafetensorError
    from safetensors.torch import load

    try:
        tensors: dict[str, Any] = load(data)
        header = json.loads(data[8 : 8 + int.from_bytes(data[:8], "little")])
    except (SafetensorError, ValueError, KeyError, TypeError, RuntimeError, OverflowError):
        # Tensor conversion can also fail on unsupported dtypes or dimensions.
        raise UnifiedLoadError("invalid adapter file") from None
    try:
        spec = json.loads(header["__metadata__"]["spec"])
    except (KeyError, TypeError, ValueError, RecursionError):
        raise UnifiedLoadError(f"{checkpoint.name}: invalid adapter metadata") from None
    if not isinstance(spec, dict) or any(
        key not in spec or not _metadata_equal(spec[key], value)
        for key, value in checkpoint.adapter_metadata.items()
    ):
        raise UnifiedLoadError(f"{checkpoint.name}: adapter metadata mismatch")
    expected = {"m.classifier.weight", "m.classifier.bias", "runtime.weight", "runtime.bias"}
    for i in range(checkpoint.layers):
        for parent, name in checkpoint.adapted:
            for part in ("A", "B"):
                expected.add(f"m.model.layers.{i}.{parent}.{name}.{part}.weight")
    if set(tensors) != expected:
        raise UnifiedLoadError(f"{checkpoint.name}: unexpected adapter tensors")
    import torch

    heads = {
        "m.classifier.weight": (3, checkpoint.hidden),
        "m.classifier.bias": (3,),
        "runtime.weight": (1, checkpoint.hidden),
        "runtime.bias": (1,),
    }
    for key, tensor in tensors.items():
        if tensor.dtype != torch.float32 or not bool(torch.isfinite(tensor).all()):
            raise UnifiedLoadError(f"{checkpoint.name}: invalid adapter tensor values")
        if key in heads and tuple(tensor.shape) != heads[key]:
            raise UnifiedLoadError(f"{checkpoint.name}: unexpected adapter head shape")
    return tensors


@functools.cache
def _adapted_linear() -> Any:
    """The module class for an adapted layer, defined once torch is imported."""
    import torch

    functional = torch.nn.functional

    class AdaptedLinear(torch.nn.Module):
        """`base(x) + scale * B(A(x))`, in the order used in training.
        `base` is the copy's own Linear object holding the detector's
        weight tensor; the adapter matrices are buffers, not parameters."""

        def __init__(self, base: Any, a: Any, b: Any, scale: float) -> None:
            super().__init__()
            self.base = base
            self.register_buffer("lora_a", a, persistent=False)
            self.register_buffer("lora_b", b, persistent=False)
            self.scale = scale

        def forward(self, x: Any) -> Any:
            y = self.base(x)
            return y + self.scale * functional.linear(
                functional.linear(x, self.lora_a), self.lora_b
            )

    return AdaptedLinear


def build_discovery(
    runtime_model: Any, adapter: dict[str, Any], checkpoint: UnifiedCheckpoint
) -> tuple[Any, Any, Any]:
    """The discovery encoder, prediction head and CORN classifier.

    The runtime model is only read. `deepcopy` is told that each of its
    parameters and buffers is already copied, as a new tensor object over
    the same storage: the discovery modules share the detector's memory but
    none of its module, parameter or buffer objects, so freezing, moving or
    casting the discovery parts cannot reach the runtime model.
    """
    import torch

    weight = runtime_model.classifier.weight.detach().cpu()
    bias = runtime_model.classifier.bias.detach().cpu()
    inj = runtime_model.config.label2id["INJECTION"]
    benign = runtime_model.config.label2id["BENIGN"]
    # The adapter file carries the runtime head it was trained next to. It
    # must equal this detector's head exactly, which ties the adapter to
    # these base weights and not just to a file name.
    if not (
        torch.equal(adapter["runtime.weight"][0], weight[inj] - weight[benign])
        and torch.equal(adapter["runtime.bias"][0], bias[inj] - bias[benign])
    ):
        raise UnifiedLoadError(f"{checkpoint.name}: the adapter was trained on another detector")
    if runtime_model.config.hidden_size != checkpoint.hidden:
        raise UnifiedLoadError(f"{checkpoint.name}: unexpected base model width")
    if runtime_model.config.classifier_pooling != "mean":
        raise UnifiedLoadError(f"{checkpoint.name}: unexpected base model pooling")

    shared: dict[int, Any] = {
        id(p): torch.nn.Parameter(p.detach(), requires_grad=False)
        for p in runtime_model.parameters()
    }
    shared |= {id(b): b.detach() for b in runtime_model.buffers()}
    encoder = copy.deepcopy(runtime_model.model, memo=dict(shared))
    head = copy.deepcopy(runtime_model.head, memo=dict(shared))
    if len(encoder.layers) != checkpoint.layers:
        raise UnifiedLoadError(f"{checkpoint.name}: unexpected number of encoder layers")
    for i, layer in enumerate(encoder.layers):
        for parent_name, name in checkpoint.adapted:
            parent = getattr(layer, parent_name, None)
            key = f"m.model.layers.{i}.{parent_name}.{name}"
            a, b = adapter[f"{key}.A.weight"], adapter[f"{key}.B.weight"]
            base = getattr(parent, name, None)
            if not isinstance(base, torch.nn.Linear):
                raise UnifiedLoadError(f"{checkpoint.name}: invalid adapter target")
            if a.shape != (checkpoint.rank, base.in_features) or b.shape != (
                base.out_features,
                checkpoint.rank,
            ):
                raise UnifiedLoadError(f"{checkpoint.name}: adapter shape mismatch")
            setattr(parent, name, _adapted_linear()(base, a, b, checkpoint.scale))
    classifier = torch.nn.Linear(checkpoint.hidden, 3)
    with torch.no_grad():
        classifier.weight.copy_(adapter["m.classifier.weight"])
        classifier.bias.copy_(adapter["m.classifier.bias"])
    for module in (encoder, head, classifier):
        module.requires_grad_(False)
        module.train(False)
    return encoder, head, classifier


class UnifiedDefinitionScorer:
    """Cut scores for serialized definitions through the adapted encoder.

    Matches the computation the thresholds were fitted on: one definition
    per forward pass with no padding, mean pooling in float32, the shared
    prediction head, the CORN head, and a float32 running product of the
    sigmoids. Special-token strings inside a definition are tokenized as
    text. A definition longer than the window gets None, never a truncated
    score. Blocking; the stage runs it in a worker thread.
    """

    def __init__(
        self,
        encoder: Any,
        head: Any,
        classifier: Any,
        tokenizer: Any,
        *,
        max_tokens: int,
        device: str,
    ) -> None:
        import torch

        self._torch: Any = torch
        self._encoder = encoder.to(device)
        self._head = head.to(device)
        self._classifier = classifier.to(device)
        self._tokenizer = tokenizer
        self._max_tokens = max_tokens
        self._device = device

    def score(self, texts: Sequence[str]) -> list[CutScores | None]:
        return [self._one(text) for text in texts]

    def _one(self, text: str) -> CutScores | None:
        torch = self._torch
        ids = self._tokenizer(
            text, split_special_tokens=True, truncation=True, max_length=self._max_tokens + 1
        )["input_ids"]
        if len(ids) > self._max_tokens:
            return None
        with torch.inference_mode():
            x = torch.tensor([ids], device=self._device)
            mask = torch.ones_like(x)
            h = self._encoder(input_ids=x, attention_mask=mask)[0]
            pooled = (h.float() * mask.unsqueeze(-1)).sum(1) / mask.sum(1, keepdim=True)
            logits = self._classifier(self._head(pooled))[0].float()
            # Checked before the sigmoid, which would turn -inf into a
            # finite (clean) zero.
            if not bool(torch.isfinite(logits).all()):
                raise ValueError("invalid model output")
            cuts = logits.sigmoid().cumprod(0).cpu().tolist()
        row = (float(cuts[0]), float(cuts[1]), float(cuts[2]))
        if not all(math.isfinite(v) for v in row):
            raise ValueError("invalid model output")
        return row
