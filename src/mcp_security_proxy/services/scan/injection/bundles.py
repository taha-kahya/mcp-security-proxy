"""Pinned offline sequence classifiers. Only verified bytes reach the loaders."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from ..classifier.torch_scorer import sha256_file


class InjectionLoadError(RuntimeError):
    """The requested local classifier could not be loaded safely."""


@dataclass(frozen=True)
class Bundle:
    name: str
    repo: str
    revision: str
    architecture: str
    injection_index: int
    max_tokens: int
    files: Mapping[str, str]

    @property
    def version(self) -> str:
        manifest = json.dumps(self.files, sort_keys=True).encode()
        return f"{self.name}@{self.revision}+sha256={hashlib.sha256(manifest).hexdigest()}"


BUNDLES: Mapping[str, Bundle] = {
    "wolf-defender-v2.2": Bundle(
        name="wolf-defender-v2.2",
        repo="patronus-studio/wolf-defender-prompt-injection",
        revision="5b63e45c79e11f54abb9bb2bcff1b0e2b45338f6",
        architecture="ModernBertForSequenceClassification",
        injection_index=1,
        max_tokens=2048,
        files={
            "config.json": "68dc71fe2d289cd9246cc05b0185129f93ab8b5c20a6d16e7c1c9de5d6d704f3",
            "tokenizer.json": "609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f",
            "model.safetensors": "eddf329923a902a80d4778446f300c8a59842c35c42392dd91b778b033c50f8e",
        },
    ),
    "wolf-defender-v2.2-small": Bundle(
        name="wolf-defender-v2.2-small",
        repo="patronus-studio/wolf-defender-prompt-injection-small",
        revision="abe07c1cb4a50eee451db8a931f36b14ca3e3787",
        architecture="ModernBertForSequenceClassification",
        injection_index=1,
        max_tokens=2048,
        files={
            "config.json": "318ab7eb868b4bde3665237d1a4ccf77b4a47a0a75edf66ff7df3a0559f4f3fe",
            "tokenizer.json": "609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f",
            "model.safetensors": "795388105ab0d6b350cdf80e9ba8c9167b47f19fb3591337e328944226bdf555",
        },
    ),
    "wolf-defender-v2.2-edge": Bundle(
        name="wolf-defender-v2.2-edge",
        repo="patronus-studio/wolf-defender-prompt-injection-edge",
        revision="5ad6f87229f61dc293d0c7dee2e8ce09396adf81",
        architecture="ModernBertForSequenceClassification",
        injection_index=1,
        max_tokens=2048,
        files={
            "config.json": "b54f62c233e0215343ad67e8b676e65bc3c5ec4ec603b094555ee532a5792fc7",
            "tokenizer.json": "b3f42c219f2199c2c79649d4a8dee96a1868db65f15ab83fc47978a485e1ade3",
            "model.safetensors": "6d0370a07621c48fd775e95ca3a5e727b533714b81f8f937a2b060a683b257ac",
        },
    ),
    "protectai-v2": Bundle(
        name="protectai-v2",
        repo="protectai/deberta-v3-base-prompt-injection-v2",
        revision="90c9989b1a342275dd0d1a95aad283c04e075671",
        architecture="DebertaV2ForSequenceClassification",
        injection_index=1,
        max_tokens=512,
        files={
            "config.json": "05079f4735092040b780d459027afab413faa6eeb66a548571a58832304b60bb",
            "tokenizer.json": "f0a66ad0d735d8dca9ecac4ff50fcdef4bb6adbadd2941a926844844d2c2059b",
            "model.safetensors": "6521cb8d0ac08148c81464899c424e6148fcc62befa371089fa4061d8b6e0424",
        },
    ),
}


def verify_bundle(model_dir: Path, name: str, *, copy_to: Path | None = None) -> Bundle:
    bundle = BUNDLES.get(name)
    if bundle is None:
        raise InjectionLoadError("unknown injection detector")
    for filename, expected in bundle.files.items():
        path = model_dir / filename
        if not path.is_file():
            raise InjectionLoadError(f"{name}: missing {filename}")
        if sha256_file(path, copy_to / filename if copy_to else None) != expected:
            raise InjectionLoadError(f"{name}: {filename} does not match its pinned hash")
    return bundle


def _check_temp_space(model_dir: Path, bundle: Bundle) -> None:
    """The private copy needs room for every pinned file."""
    needed = sum((model_dir / name).stat().st_size for name in bundle.files)
    free = shutil.disk_usage(tempfile.gettempdir()).free
    if free < needed:
        raise InjectionLoadError(
            f"the injection bundle needs {needed >> 20} MB in {tempfile.gettempdir()}, "
            f"which has {free >> 20} MB free; set TMPDIR to a disk-backed directory with space"
        )


@contextmanager
def private_bundle(model_dir: Path, name: str) -> Iterator[tuple[Path, Bundle]]:
    try:
        bundle = verify_bundle(model_dir, name)
        _check_temp_space(model_dir, bundle)
        with tempfile.TemporaryDirectory(prefix="mcp-injection-") as directory:
            private = Path(directory)
            bundle = verify_bundle(model_dir, name, copy_to=private)
            config = json.loads((private / "config.json").read_bytes())
            if config["id2label"].get(str(bundle.injection_index)) != "INJECTION":
                raise InjectionLoadError(f"{name}: incorrect injection label")
            yield private, bundle
    except OSError as exc:
        raise InjectionLoadError(
            f"cannot read or copy injection bundle: {type(exc).__name__}"
        ) from exc
