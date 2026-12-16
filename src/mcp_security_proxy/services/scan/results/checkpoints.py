"""Known result models and the cut each one was fitted with (ADR 0031).

A cut holds only for the exact weights, tokenizer, window and text
preparation it was fitted with, so a model is identified by the SHA-256 of
its files, like the definition checkpoints (ADR 0026).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from mcp_security_proxy.services.scan.classifier.checkpoints import WEIGHTS_FILE


@dataclass(frozen=True)
class ResultCheckpoint:
    """`suspicious` is the margin, log(P(injection) / P(safe)), above which a
    window is marked."""

    name: str
    window: int  # tokens
    overlap: int  # tokens shared by neighbouring windows
    injection_label: int
    suspicious: float
    files: Mapping[str, str]  # bundle file name -> SHA-256


# Horizon-Labs/prompt-injection-guard-small (Apache-2.0), revision
# e06f9626dc214338093993e1ac7a6bc687b1a555. The cut marks 5% of the harmless
# calibration results of `benchmarks/detectors`.
RESULT_SMALL = ResultCheckpoint(
    name="horizon-small",
    window=512,
    overlap=64,
    injection_label=1,
    suspicious=-0.3296954035758972,
    files={
        WEIGHTS_FILE: "f60c7f0cb7af48f610ae0f20e799f5f3e4c18765b5a02d82f832672c905ecfe0",
        "config.json": "d6264037c9aa4b3d821c1c9a0329572033adbdb622788ecca91c3636066d9622",
        "tokenizer.json": "d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1",
        "tokenizer_config.json": (
            "ea349495764b24570b4560fe2e4a557e5c0a47e6bce782c2409b1d6445cf8633"
        ),
        "special_tokens_map.json": (
            "baec30ea10906f16adb8c18af7a34023002c1746542612b8b41c9f09e1351351"
        ),
    },
)

RESULT_CHECKPOINTS: Mapping[str, ResultCheckpoint] = {
    RESULT_SMALL.files[WEIGHTS_FILE]: RESULT_SMALL
}
