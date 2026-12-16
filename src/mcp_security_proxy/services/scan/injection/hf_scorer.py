"""Offline inference with explicit sequence heads and no implicit truncation."""

from __future__ import annotations

import math
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .bundles import InjectionLoadError, private_bundle
from .interfaces import Window


class HuggingFaceScorer:
    def __init__(
        self,
        model_dir: Path,
        name: str,
        *,
        device: str = "cpu",
        threads: int = 1,
        overlap: int = 64,
        batch_size: int = 4,
    ) -> None:
        if threads < 1 or batch_size < 1:
            raise ValueError("threads and batch_size must be positive")
        with private_bundle(model_dir, name) as (path, bundle):
            try:
                import torch
                from safetensors.torch import load_file
                from transformers import (
                    AutoConfig,
                    DebertaV2ForSequenceClassification,
                    ModernBertForSequenceClassification,
                    PreTrainedTokenizerFast,
                )
            except ImportError as exc:
                raise InjectionLoadError("injection scoring requires the classifier extra") from exc

            torch.set_num_threads(threads)
            config = AutoConfig.from_pretrained(
                path, local_files_only=True, trust_remote_code=False
            )
            # Wolf small declares a masked LM despite its classification head.
            loader = {
                "ModernBertForSequenceClassification": ModernBertForSequenceClassification,
                "DebertaV2ForSequenceClassification": DebertaV2ForSequenceClassification,
            }[bundle.architecture]
            model = loader(config)
            model.load_state_dict(load_file(str(path / "model.safetensors")), strict=True)
            self._model: Any = model.to(device).eval()
            tokenizer = PreTrainedTokenizerFast(tokenizer_file=str(path / "tokenizer.json"))
            tokenizer.pad_token = tokenizer.convert_ids_to_tokens(config.pad_token_id)
            self._tokenizer: Any = tokenizer
            self._capacity = bundle.max_tokens - tokenizer.num_special_tokens_to_add(pair=False)
            if not 0 <= overlap < self._capacity:
                raise ValueError("overlap must be smaller than the token window")
            self._torch: Any = torch
            self._device = device
            self._batch_size = batch_size
            self._bundle = bundle
            self._overlap = overlap
            self.version = f"{bundle.version}+window={bundle.max_tokens}+overlap={overlap}"

    def windows(self, text: str) -> list[Window]:
        if not text:
            return []
        offsets = self._tokenizer(
            text, add_special_tokens=False, truncation=False, return_offsets_mapping=True
        )["offset_mapping"]
        if len(offsets) <= self._capacity:
            return [Window(0, len(text))]
        result = []
        first = start = 0
        while first < len(offsets):
            stop = min(first + self._capacity, len(offsets))
            while True:
                end = len(text) if stop == len(offsets) else offsets[stop - 1][1]
                # A slice starting inside a word may acquire extra tokens.
                ids = self._tokenizer(text[start:end], add_special_tokens=False, truncation=False)[
                    "input_ids"
                ]
                if len(ids) <= self._capacity:
                    break
                stop -= len(ids) - self._capacity
                if stop <= first:
                    raise ValueError("cannot fit a character in the model window")
            result.append(Window(start, end))
            if end == len(text):
                break
            first = max(first + 1, stop - self._overlap)
            start = min(end, offsets[first][0])
        return result

    def score(self, texts: Sequence[str]) -> list[float]:
        scores: list[float] = []
        with self._torch.inference_mode():
            for i in range(0, len(texts), self._batch_size):
                batch = self._tokenizer(
                    list(texts[i : i + self._batch_size]),
                    padding=True,
                    truncation=False,
                    return_tensors="pt",
                )
                if batch["input_ids"].shape[1] > self._bundle.max_tokens:
                    raise ValueError("input exceeds the model window")
                logits = self._model(
                    input_ids=batch["input_ids"].to(self._device),
                    attention_mask=batch["attention_mask"].to(self._device),
                ).logits
                scores.extend(logits.softmax(-1)[:, self._bundle.injection_index].tolist())
        if len(scores) != len(texts) or not all(math.isfinite(x) for x in scores):
            raise ValueError("invalid model output")
        return scores
