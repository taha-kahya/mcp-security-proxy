"""Scan's result stage (ADR 0031): a small local model that reads tool
results and marks the ones that look like they carry an injection.

Importing this package never imports torch; `load_result_classifier` does,
and only when the operator configured `scan.result_classifier`.
"""

from __future__ import annotations

from pathlib import Path

from mcp_security_proxy.services.scan.results.checkpoints import (
    RESULT_CHECKPOINTS,
    ResultCheckpoint,
)
from mcp_security_proxy.services.scan.results.stage import (
    DEFAULT_CACHE_ENTRIES,
    DEFAULT_TIMEOUT_SECONDS,
    SUSPICIOUS,
    ResultClassifier,
    WindowScorer,
)


def load_result_classifier(
    model_dir: Path,
    *,
    device: str = "cpu",
    cache_entries: int = DEFAULT_CACHE_ENTRIES,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> ResultClassifier:
    """Raises `ClassifierLoadError` for a missing, altered or unknown bundle,
    or when the classifier extra is not installed."""
    from mcp_security_proxy.services.scan.results.torch_scorer import load_window_scorer

    checkpoint, scorer = load_window_scorer(model_dir, device=device)
    return ResultClassifier(scorer, checkpoint, cache_entries=cache_entries, timeout=timeout)


__all__ = [
    "DEFAULT_CACHE_ENTRIES",
    "DEFAULT_TIMEOUT_SECONDS",
    "RESULT_CHECKPOINTS",
    "SUSPICIOUS",
    "ResultCheckpoint",
    "ResultClassifier",
    "WindowScorer",
    "load_result_classifier",
]
