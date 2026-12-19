"""The unified classifier keeps its adapter out of the runtime path (tiny random model)."""

import hashlib
import json
import threading
from functools import cache
from pathlib import Path

import pytest

from mcp_security_proxy.app.config import ScanConfig, UnifiedClassifierConfig
from mcp_security_proxy.services.scan.classifier.checkpoints import (
    OperatingPoint,
    Thresholds,
    grade,
)
from mcp_security_proxy.services.scan.classifier.serialize import SERIALIZATION_VERSION
from mcp_security_proxy.services.scan.injection.bundles import BUNDLES
from mcp_security_proxy.services.scan.unified import (
    UnifiedCheckpoint,
    UnifiedLoadError,
    load_unified,
    read_manifest,
)

torch = pytest.importorskip("torch")
transformers = pytest.importorskip("transformers")

from mcp_security_proxy.services.scan.unified.model import (  # noqa: E402
    UnifiedDefinitionScorer,
    build_discovery,
    read_adapter,
)

LAYERS, HIDDEN, RANK = 2, 32, 4
SPEC = {"format": "test", "revision": 2}
BASE = next(
    k for k, v in BUNDLES.items() if v.architecture == "ModernBertForSequenceClassification"
)
CUTS = {"gate": 0.3, "high": 0.2, "critical": 0.1}


def _model():
    torch.manual_seed(0)
    config = transformers.ModernBertConfig(
        vocab_size=64,
        hidden_size=HIDDEN,
        intermediate_size=48,
        num_hidden_layers=LAYERS,
        num_attention_heads=2,
        max_position_embeddings=256,
        pad_token_id=0,
        bos_token_id=1,
        eos_token_id=2,
        cls_token_id=1,
        sep_token_id=2,
        num_labels=2,
        id2label={0: "BENIGN", 1: "INJECTION"},
        label2id={"BENIGN": 0, "INJECTION": 1},
        classifier_pooling="mean",
    )
    return transformers.ModernBertForSequenceClassification(config).eval()


@cache
def _targets():
    # Exercise a subset of the tiny encoder's linear layers.
    layer = _model().model.layers[0]
    return [
        name.split(".")
        for name, module in layer.named_modules()
        if isinstance(module, torch.nn.Linear) and name.count(".") == 1
    ][:2]


def _adapter(model):
    generator = torch.Generator().manual_seed(1)
    tensors = {}
    for i, layer in enumerate(model.model.layers):
        for parent, name in _targets():
            base = getattr(getattr(layer, parent), name)
            key = f"m.model.layers.{i}.{parent}.{name}"
            tensors[f"{key}.A.weight"] = torch.randn(RANK, base.in_features, generator=generator)
            tensors[f"{key}.B.weight"] = torch.randn(base.out_features, RANK, generator=generator)
    tensors["m.classifier.weight"] = torch.randn(3, HIDDEN, generator=generator)
    tensors["m.classifier.bias"] = torch.randn(3, generator=generator)
    w, b = model.classifier.weight.detach(), model.classifier.bias.detach()
    tensors["runtime.weight"] = (w[1] - w[0]).unsqueeze(0).clone()
    tensors["runtime.bias"] = (b[1] - b[0]).unsqueeze(0).clone()
    return tensors


def _manifest(sha="0" * 64, spec=SPEC):
    return {
        "name": "tiny",
        "base": BASE,
        "base_weights_sha256": "0" * 64,
        "adapter_sha256": sha,
        "layers": LAYERS,
        "rank": RANK,
        "alpha": 8.0,
        "hidden": HIDDEN,
        "adapted": _targets(),
        "adapter_metadata": spec,
        "serialization": SERIALIZATION_VERSION,
        "max_tokens": 16,
        "thresholds": CUTS,
    }


def _checkpoint(sha="0" * 64, spec=SPEC):
    return UnifiedCheckpoint.model_validate_json(json.dumps(_manifest(sha, spec)))


def _pins(tmp_path, **changes):
    path = tmp_path / "manifest.json"
    data = json.dumps({**_manifest(), **changes}).encode()
    path.write_bytes(data)
    return {"manifest_path": path, "manifest_sha256": hashlib.sha256(data).hexdigest()}


def test_manifest_pin_checked_before_parsing(tmp_path):
    pins = _pins(tmp_path)
    path, digest = pins["manifest_path"], pins["manifest_sha256"]
    assert read_manifest(path, digest) == _checkpoint()
    path.write_bytes(b"{")
    with pytest.raises(UnifiedLoadError, match="manifest.*pinned hash"):
        read_manifest(path, digest)


@pytest.mark.parametrize(
    "changes",
    [
        {"base": "missing"},
        {
            "base": next(
                k for k, v in BUNDLES.items() if v.architecture != BUNDLES[BASE].architecture
            )
        },
        {"name": "bad+name"},
        {"name": "two words"},
        {"serialization": ""},
        {"adapted": [["bad.parent", "projection"]]},
        {"adapted": [["block", "bad name"]]},
        {"layers": 0},
        {"rank": -1},
        {"hidden": True},
        {"max_tokens": 1.5},
        {"alpha": float("inf")},
        {"alpha": 0},
        {"adapted": []},
        {"adapted": [["only"]]},
        {"adapted": [["block", "projection"]] * 2},
        {"adapter_metadata": []},
        {"unexpected": 1},
        {"base_weights_sha256": "f" * 63},
        {"adapter_sha256": "x" * 64},
        *[
            {"thresholds": {**CUTS, key: value}}
            for key, value in [
                ("gate", 0),
                ("high", 1),
                ("critical", float("nan")),
                ("strict", False),
            ]
        ],
    ],
)
def test_invalid_manifest_rejected(tmp_path, changes):
    pins = _pins(tmp_path, **changes)
    with pytest.raises(UnifiedLoadError, match="invalid unified manifest"):
        read_manifest(pins["manifest_path"], pins["manifest_sha256"])


def test_manifest_read_errors(tmp_path):
    path = tmp_path / "missing.json"
    with pytest.raises(UnifiedLoadError, match="cannot read the manifest"):
        read_manifest(path, "0" * 64)
    data = b'{"name":"sensitive-marker",'
    path.write_bytes(data)
    with pytest.raises(UnifiedLoadError, match="invalid unified manifest") as error:
        read_manifest(path, hashlib.sha256(data).hexdigest())
    assert "sensitive-marker" not in str(error.value)
    assert error.value.__cause__ is None
    assert error.value.__suppress_context__


def test_manifest_validation_reports_fields_without_values(tmp_path):
    pins = _pins(tmp_path, name="private+marker", hidden="secret-width")
    with pytest.raises(UnifiedLoadError, match="invalid unified manifest") as error:
        read_manifest(pins["manifest_path"], pins["manifest_sha256"])
    assert "private+marker" not in str(error.value)
    assert "secret-width" not in str(error.value)
    assert error.value.__cause__ is None
    assert error.value.__suppress_context__


def _write(tmp_path: Path, tensors, spec=SPEC) -> tuple[Path, str]:
    from safetensors.torch import save

    return _write_bytes(tmp_path, save(tensors, metadata={"spec": json.dumps(spec)}))


def _write_bytes(tmp_path, data):
    path = tmp_path / "adapter.safetensors"
    path.write_bytes(data)
    return path, hashlib.sha256(data).hexdigest()


def _ids(n=12, seed=3):
    generator = torch.Generator().manual_seed(seed)
    return torch.randint(3, 64, (1, n), generator=generator)


def _encode(encoder, head, ids):
    mask = torch.ones_like(ids)
    with torch.inference_mode():
        h = encoder(input_ids=ids, attention_mask=mask)[0]
        return head(h.float().mean(1))


def test_loader_checks_base_and_serialization(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from mcp_security_proxy.services.scan.injection import hf_scorer
    from mcp_security_proxy.services.scan.injection.interfaces import OperatingPoint as RuntimePoint

    model = _model()
    path, sha = _write(tmp_path, _adapter(model), {**SPEC, "extra": True})
    runtime = SimpleNamespace(
        bundle=BUNDLES[BASE], shared_parts=(model, _Tokenizer()), version="tiny"
    )
    monkeypatch.setattr(hf_scorer, "HuggingFaceScorer", lambda *args, **kwargs: runtime)

    def load(**changes):
        pins = _pins(tmp_path, adapter_sha256=sha, **changes)
        return load_unified(tmp_path, path, RuntimePoint(0.99), **pins)

    with pytest.raises(UnifiedLoadError, match="base weights"):
        load()
    digest = runtime.bundle.files["model.safetensors"]
    with monkeypatch.context() as guard:
        guard.setattr(
            "mcp_security_proxy.services.scan.unified.model.read_adapter",
            lambda *args: pytest.fail("adapter read before serialization check"),
        )
        guard.setattr(
            hf_scorer,
            "HuggingFaceScorer",
            lambda *args, **kwargs: pytest.fail("base loaded before serialization check"),
        )
        with pytest.raises(UnifiedLoadError, match="serialization"):
            load(base_weights_sha256=digest, serialization="obsolete")
    pins = _pins(tmp_path, base_weights_sha256=digest.upper(), adapter_sha256=sha.upper())
    pins["manifest_sha256"] = pins["manifest_sha256"].upper()
    stages = load_unified(tmp_path, path, RuntimePoint(0.99), **pins)
    copied = stages.definition._scorer._tokenizer
    assert copied is not runtime.shared_parts[1]
    assert copied.calls is not runtime.shared_parts[1].calls
    assert (
        stages.definition.version == f"classifier-unified-tiny+{SERIALIZATION_VERSION}+calibrated"
    )


def test_read_adapter_checks_hash_spec_and_tensor_set(tmp_path):
    model = _model()
    path, sha = _write(tmp_path, _adapter(model))
    assert set(read_adapter(path, _checkpoint(sha))) == set(_adapter(model))
    with pytest.raises(UnifiedLoadError, match="pinned hash"):
        read_adapter(path, _checkpoint("1" * 64))
    with pytest.raises(UnifiedLoadError, match="metadata mismatch"):
        read_adapter(path, _checkpoint(sha, spec={**SPEC, "revision": 8}))
    extra = {**_adapter(model), "m.extra": torch.zeros(1)}
    path, sha = _write(tmp_path, extra)
    with pytest.raises(UnifiedLoadError, match="unexpected adapter tensors"):
        read_adapter(path, _checkpoint(sha))


def test_adapter_rejects_missing_tensor(tmp_path):
    tensors = _adapter(_model())
    del tensors["runtime.bias"]
    path, sha = _write(tmp_path, tensors)
    with pytest.raises(UnifiedLoadError, match="unexpected adapter tensors"):
        read_adapter(path, _checkpoint(sha))


@pytest.mark.parametrize(
    "metadata",
    [
        None,
        {"other": "value"},
        {"spec": "{"},
        {"spec": "[]"},
        {"spec": json.dumps({"format": SPEC["format"]})},
    ],
)
def test_adapter_requires_valid_spec(tmp_path, metadata):
    from safetensors.torch import save

    path, sha = _write_bytes(tmp_path, save(_adapter(_model()), metadata=metadata))
    # An empty requirement isolates the dictionary check from key membership.
    required = {} if metadata == {"spec": "[]"} else SPEC
    with pytest.raises(UnifiedLoadError, match="metadata"):
        read_adapter(path, _checkpoint(sha, required))


@pytest.mark.parametrize(
    ("actual", "expected"), [(True, 1), (0, False), ([{"x": False}], [{"x": 0}])]
)
def test_adapter_metadata_distinguishes_booleans(tmp_path, actual, expected):
    path, sha = _write(tmp_path, _adapter(_model()), {"revision": actual})
    with pytest.raises(UnifiedLoadError, match="metadata mismatch"):
        read_adapter(path, _checkpoint(sha, {"revision": expected}))


@pytest.mark.parametrize("header", [None, b"{", bytes([255])])
def test_adapter_wraps_invalid_file_and_header(tmp_path, monkeypatch, header):
    data = b"broken"
    if header is not None:
        # Exercise Python header parsing independently of the native decoder.
        monkeypatch.setattr("safetensors.torch.load", lambda data: {})
        data = len(header).to_bytes(8, "little") + header
    path, sha = _write_bytes(tmp_path, data)
    with pytest.raises(UnifiedLoadError, match="invalid adapter file") as error:
        read_adapter(path, _checkpoint(sha))
    assert error.value.__cause__ is None
    assert error.value.__suppress_context__


@pytest.mark.parametrize("shape", [[0, 2**63], [0, 2**62, 4]])
def test_adapter_wraps_unrepresentable_tensor_dimensions(tmp_path, shape):
    header = json.dumps({"x": {"dtype": "F32", "shape": shape, "data_offsets": [0, 0]}}).encode()
    path, sha = _write_bytes(tmp_path, len(header).to_bytes(8, "little") + header)
    with pytest.raises(UnifiedLoadError, match="invalid adapter file"):
        read_adapter(path, _checkpoint(sha))


def test_read_adapter_rejects_bad_values_shapes_and_dtypes(tmp_path):
    model = _model()
    for key, value in [
        ("m.classifier.bias", torch.tensor([0.0, float("-inf"), 0.0])),
        ("m.classifier.weight", torch.zeros(1, HIDDEN)),
        ("m.classifier.bias", torch.zeros(3, dtype=torch.float64)),
    ]:
        tensors = {**_adapter(model), key: value}
        path, sha = _write(tmp_path, tensors)
        with pytest.raises(UnifiedLoadError, match="invalid adapter tensor|head shape"):
            read_adapter(path, _checkpoint(sha))


def test_non_finite_logits_fail_instead_of_grading_clean():
    model = _model()
    encoder, head, classifier = build_discovery(model, _adapter(model), _checkpoint())
    with torch.no_grad():
        classifier.bias[1] = float("-inf")
    scorer = UnifiedDefinitionScorer(
        encoder, head, classifier, _Tokenizer(), max_tokens=16, device="cpu"
    )
    with pytest.raises(ValueError, match="invalid model output"):
        scorer.score(["fits here"])


def test_discovery_parts_hold_no_runtime_objects():
    model = _model()
    flags = {n: p.requires_grad for n, p in model.named_parameters()}
    encoder, head, _ = build_discovery(model, _adapter(model), _checkpoint())
    runtime_ids = {id(t) for t in (*model.parameters(), *model.buffers(), *model.modules())}
    mine = (*encoder.parameters(), *encoder.buffers(), *encoder.modules(), *head.parameters())
    assert not runtime_ids & {id(t) for t in mine}
    assert {n: p.requires_grad for n, p in model.named_parameters()} == flags
    # Casting the discovery copy leaves the runtime model usable and unchanged.
    ids = _ids()
    with torch.inference_mode():
        before = model(input_ids=ids).logits.clone()
    encoder.double()
    head.double()
    with torch.inference_mode():
        assert torch.equal(model(input_ids=ids).logits, before)
    assert all(p.dtype == torch.float32 for p in model.parameters())


@pytest.mark.parametrize("key", ["runtime.weight", "runtime.bias"])
def test_adapter_must_belong_to_this_detector(key):
    model = _model()
    tensors = _adapter(model)
    tensors[key] += 1e-3
    with pytest.raises(UnifiedLoadError, match="another detector"):
        build_discovery(model, tensors, _checkpoint())


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("hidden_size", HIDDEN + 1, "width"),
        ("classifier_pooling", "cls", "pooling"),
    ],
)
def test_discovery_checks_base_config(field, value, message):
    model = _model()
    setattr(model.config, field, value)
    with pytest.raises(UnifiedLoadError, match=message):
        build_discovery(model, _adapter(model), _checkpoint())


def test_discovery_checks_layer_count():
    model = _model()
    tensors = _adapter(model)
    del model.model.layers[-1]
    with pytest.raises(UnifiedLoadError, match="number of encoder layers"):
        build_discovery(model, tensors, _checkpoint())


@pytest.mark.parametrize("change", ["missing parent", "missing target", "nonlinear"])
def test_discovery_requires_linear_target(change):
    model = _model()
    tensors = _adapter(model)
    layer = model.model.layers[0]
    parent, name = _targets()[0]
    if change == "missing parent":
        delattr(layer, parent)
    elif change == "missing target":
        delattr(getattr(layer, parent), name)
    else:
        setattr(getattr(layer, parent), name, torch.nn.Identity())
    with pytest.raises(UnifiedLoadError, match="invalid adapter target"):
        build_discovery(model, tensors, _checkpoint())


@pytest.mark.parametrize("part", ["A", "B"])
@pytest.mark.parametrize("axis", [0, 1])
def test_discovery_checks_adapter_shapes(part, axis):
    model = _model()
    tensors = _adapter(model)
    parent, name = _targets()[0]
    key = f"m.model.layers.0.{parent}.{name}.{part}.weight"
    tensors[key] = tensors[key].narrow(axis, 0, 1)
    with pytest.raises(UnifiedLoadError, match="adapter shape mismatch"):
        build_discovery(model, tensors, _checkpoint())


def test_runtime_model_is_unchanged_and_shares_weights():
    model = _model()
    ids = _ids()
    before_state = {k: v.clone() for k, v in model.state_dict().items()}
    before_modules = [type(m) for m in model.modules()]
    with torch.inference_mode():
        before = model(input_ids=ids).logits.clone()

    encoder, head, _ = build_discovery(model, _adapter(model), _checkpoint())

    with torch.inference_mode():
        after = model(input_ids=ids).logits
    assert torch.equal(before, after)
    assert [type(m) for m in model.modules()] == before_modules
    state = model.state_dict()
    assert state.keys() == before_state.keys()
    assert all(torch.equal(state[k], v) for k, v in before_state.items())
    # The discovery copy holds the detector's tensors, not copies of them.
    runtime_ptrs = {p.data_ptr() for p in model.parameters()}
    shared = [p for p in (*encoder.parameters(), *head.parameters())]
    assert shared and all(p.data_ptr() in runtime_ptrs for p in shared)
    assert all(not p.requires_grad for p in shared)
    # And the adapter changes what discovery computes.
    assert not torch.equal(_encode(encoder, head, ids), _encode(model.model, model.head, ids))


def test_concurrent_discovery_and_runtime_match_sequential():
    model = _model()
    encoder, head, _ = build_discovery(model, _adapter(model), _checkpoint())
    inputs = [_ids(n=8 + i, seed=i) for i in range(6)]
    with torch.inference_mode():
        want_runtime = [model(input_ids=x).logits.clone() for x in inputs]
    want_discovery = [_encode(encoder, head, x).clone() for x in inputs]
    errors: list[str] = []
    start = threading.Barrier(8)

    def runtime_worker():
        start.wait()
        for _ in range(5):
            for x, want in zip(inputs, want_runtime, strict=True):
                with torch.inference_mode():
                    if not torch.equal(model(input_ids=x).logits, want):
                        errors.append("runtime")

    def discovery_worker():
        start.wait()
        for _ in range(5):
            for x, want in zip(inputs, want_discovery, strict=True):
                if not torch.equal(_encode(encoder, head, x), want):
                    errors.append("discovery")

    threads = [threading.Thread(target=runtime_worker) for _ in range(4)]
    threads += [threading.Thread(target=discovery_worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


class _Tokenizer:
    """Maps each character to an id; records the options it was called with."""

    def __init__(self):
        self.calls = []

    def __call__(self, text, **options):
        self.calls.append(options)
        ids = [1] + [3 + ord(c) % 60 for c in text] + [2]
        return {"input_ids": ids[: options["max_length"]]}


def test_scorer_refuses_overlong_and_returns_ordered_cuts():
    model = _model()
    parts = build_discovery(model, _adapter(model), _checkpoint())
    tokenizer = _Tokenizer()
    scorer = UnifiedDefinitionScorer(*parts, tokenizer, max_tokens=16, device="cpu")
    short, long = scorer.score(["fits here", "x" * 40])
    assert long is None
    assert short is not None and 1 >= short[0] >= short[1] >= short[2] >= 0
    assert all(c["split_special_tokens"] and c["max_length"] == 17 for c in tokenizer.calls)


def test_strict_thresholds_exclude_the_calibration_boundary():
    strict = Thresholds(gate=0.3, high=0.2, critical=0.1, strict=True)
    inclusive = Thresholds(gate=0.3, high=0.2, critical=0.1)
    assert grade((0.3, 0.9, 0.9), strict) is None
    assert grade((0.31, 0.2, 0.1), strict) == "medium"
    assert grade((0.31, 0.2, 0.1), inclusive) == "critical"
    assert grade((0.31, 0.21, 0.1), strict) == "high"
    assert grade((0.31, 0.21, 0.11), strict) == "critical"


@pytest.fixture
def unified(tmp_path):
    return {
        **_pins(tmp_path),
        "model_dir": tmp_path,
        "adapter_path": tmp_path / "a",
        "threshold": 0.99,
    }


@pytest.mark.parametrize("field", ["definition_timeout_seconds", "injection_timeout_seconds"])
@pytest.mark.parametrize("value", [float("inf"), float("-inf"), float("nan")])
def test_unified_requires_finite_timeouts(unified, field, value):
    with pytest.raises(ValueError, match=field):
        UnifiedClassifierConfig.model_validate({**unified, field: value})


@pytest.mark.parametrize("digest", ["a" * 63, "b" * 65, "g" * 64, "a" * 64 + "\n"])
def test_unified_requires_valid_digest(unified, digest):
    with pytest.raises(ValueError, match="manifest_sha256"):
        UnifiedClassifierConfig.model_validate({**unified, "manifest_sha256": digest})


def test_definition_stage_rejects_infinite_timeout():
    from mcp_security_proxy.services.scan.classifier.stage import DefinitionClassifier

    with pytest.raises(ValueError, match="timeout must be finite"):
        DefinitionClassifier(
            object(), _checkpoint().definition, OperatingPoint.CALIBRATED, timeout=float("inf")
        )


def test_unified_config_excludes_specialized_stages(tmp_path, unified):
    unified["manifest_sha256"] = unified["manifest_sha256"].upper()
    for key in ("manifest_path", "manifest_sha256"):
        with pytest.raises(ValueError, match=key):
            ScanConfig.model_validate(
                {"unified_classifier": {k: v for k, v in unified.items() if k != key}}
            )
    assert ScanConfig.model_validate({"unified_classifier": unified}).unified_classifier
    with pytest.raises(ValueError, match="replaces"):
        ScanConfig.model_validate(
            {"unified_classifier": unified, "classifier": {"model_dir": tmp_path}}
        )
    with pytest.raises(ValueError, match="replaces"):
        ScanConfig.model_validate(
            {
                "unified_classifier": unified,
                "injection_classifier": {
                    "model": BASE,
                    "model_dir": tmp_path,
                    "threshold": 0.99,
                },
            }
        )


# --- startup ------------------------------------------------------------------


def _startup(tmp_path: Path, *enabled: str):
    from mcp_security_proxy.app.config import ProxyConfig
    from mcp_security_proxy.app.security import load_security
    from mcp_security_proxy.core.runner import StaticCatalog
    from mcp_security_proxy.defenses.direct.definition_classifier import create as create_d
    from mcp_security_proxy.defenses.indirect.result_classifier import create as create_r

    defenses = tmp_path / "defenses"
    defenses.mkdir()
    for name in ("direct_definition_classifier", "indirect_result_classifier"):
        (defenses / f"{name}.yaml").write_text(f"id: {name}\nenabled: {name in enabled}\n")
    policy = tmp_path / "policy.yaml"
    policy.write_text("schema_version: 1\nprincipals: {}\n")
    config = ProxyConfig.model_validate(
        {
            "identity": {"stdio_principal": "agent"},
            "policy_path": str(policy),
            "audit_log_path": str(tmp_path / "audit.jsonl"),
            "servers": [],
            "defenses_path": str(defenses),
            "scan": {
                "unified_classifier": {
                    **_pins(tmp_path),
                    "model_dir": str(tmp_path),
                    "adapter_path": str(tmp_path / "missing.safetensors"),
                    "threshold": 0.99,
                }
            },
        }
    )
    catalog = StaticCatalog(
        {"direct_definition_classifier": create_d, "indirect_result_classifier": create_r}
    )
    return load_security(config, catalog)


@pytest.mark.parametrize(("definitions", "results"), [(True, False), (False, True), (True, True)])
def test_startup_logs_only_enabled_stages(tmp_path, monkeypatch, caplog, definitions, results):
    from types import SimpleNamespace

    stages = SimpleNamespace(
        definition=SimpleNamespace(version="tiny-definition"),
        injection=SimpleNamespace(version="tiny-result"),
    )
    monkeypatch.setattr(
        "mcp_security_proxy.services.scan.unified.load_unified", lambda *args, **kwargs: stages
    )
    enabled = []
    if definitions:
        enabled.append("direct_definition_classifier")
    if results:
        enabled.append("indirect_result_classifier")
    caplog.set_level("INFO")
    _startup(tmp_path, *enabled)
    assert ("definitions tiny-definition" in caplog.text) == definitions
    assert ("results tiny-result" in caplog.text) == results
    assert ("is provisional" in caplog.text) == results


def test_unified_classifier_no_defense_needs_is_not_loaded(tmp_path, caplog):
    import anyio

    from mcp_security_proxy.sdk import ScanError

    setup = _startup(tmp_path)  # the adapter is missing: loading would fail
    assert "the model is not loaded" in caplog.text
    with pytest.raises(ScanError):
        anyio.run(setup.scan.injection, "text")


@pytest.mark.parametrize("enabled", ["direct_definition_classifier", "indirect_result_classifier"])
def test_a_missing_adapter_stops_startup(tmp_path, enabled):
    with pytest.raises(UnifiedLoadError, match="cannot read the adapter"):
        _startup(tmp_path, enabled)


def test_the_pinned_checkpoint_has_one_strict_operating_point():
    from mcp_security_proxy.services.scan.classifier import CHECKPOINTS

    checkpoint = _checkpoint()
    points = checkpoint.definition.operating_points
    assert points == {OperatingPoint.CALIBRATED: Thresholds(0.3, 0.2, 0.1, strict=True)}
    assert checkpoint.definition not in CHECKPOINTS.values()
