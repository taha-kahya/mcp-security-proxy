"""Run a result checkpoint with torch. Only this module imports torch and
transformers, and only when a scorer is built (ADR 0026)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from mcp_security_proxy.services.scan.classifier.torch_scorer import verified_copy
from mcp_security_proxy.services.scan.results.checkpoints import (
    RESULT_CHECKPOINTS,
    ResultCheckpoint,
)


def load_window_scorer(
    model_dir: Path, *, device: str
) -> tuple[ResultCheckpoint, TorchWindowScorer]:
    """Verify the bundle and load it from a private copy of its pinned files."""
    with verified_copy(model_dir, RESULT_CHECKPOINTS) as (checkpoint, private):
        return checkpoint, TorchWindowScorer(private, checkpoint, device=device)


class TorchWindowScorer:
    def __init__(self, model_dir: Path, checkpoint: ResultCheckpoint, *, device: str) -> None:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self._torch: Any = torch
        self._tokenizer: Any = AutoTokenizer.from_pretrained(str(model_dir), local_files_only=True)
        model = AutoModelForSequenceClassification.from_pretrained(
            str(model_dir), local_files_only=True, use_safetensors=True, dtype=torch.float32
        )
        self._model: Any = model.eval().to(device)
        self._checkpoint = checkpoint
        self._device = device

    def windows(self, text: str) -> list[list[int]]:
        encoded = self._tokenizer(
            text,
            truncation=True,
            max_length=self._checkpoint.window,
            stride=self._checkpoint.overlap,
            return_overflowing_tokens=True,
        )
        ids: list[list[int]] = encoded["input_ids"]
        return ids

    def margins(self, windows: Sequence[Sequence[int]]) -> list[float]:
        batch = self._tokenizer.pad({"input_ids": list(windows)}, return_tensors="pt")
        with self._torch.inference_mode():
            logits = self._model(**batch.to(self._device)).logits.float().cpu()
        label = self._checkpoint.injection_label
        rest = logits.clone()
        rest[:, label] = float("-inf")
        margins: list[float] = (logits[:, label] - rest.logsumexp(-1)).tolist()
        return margins
