"""Runtime injection scoring. Model libraries are optional until loading."""

from .bundles import BUNDLES, Bundle, InjectionLoadError, verify_bundle
from .hf_scorer import HuggingFaceScorer
from .interfaces import (
    InjectionClassifier,
    InjectionScorer,
    OperatingPoint,
    ThresholdStatus,
    Window,
)
from .stage import InjectionStage, InjectionStats, load_injection_classifier

__all__ = [
    "BUNDLES",
    "Bundle",
    "InjectionLoadError",
    "verify_bundle",
    "HuggingFaceScorer",
    "InjectionClassifier",
    "InjectionScorer",
    "OperatingPoint",
    "ThresholdStatus",
    "Window",
    "InjectionStage",
    "InjectionStats",
    "load_injection_classifier",
]
