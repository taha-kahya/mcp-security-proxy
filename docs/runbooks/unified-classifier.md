# Unified classifier (experimental)

One encoder serves both of Scan's model stages. Tool results use the pinned
runtime detector unchanged. Tool definitions use a discovery adapter on a
separate set of modules that share the detector's weights. Both stages can
run at the same time. The default policy withholds medium, high and critical
definitions from the agent.

## 1. Put the files in place

Install the classifier extra with `uv sync --extra classifier`. Obtain the
adapter, its private JSON manifest and the manifest's SHA-256 from the
maintainers. Keep the manifest beside the adapter. Install the base bundle
it names as in the [runtime detector runbook](runtime-injection-classifier.md).

The manifest pins the base weights and adapter hashes, dimensions, adapted
layers and required adapter metadata. It also sets the version label,
definition serialization, token limit and calibrated thresholds. A score
must exceed a threshold to cross it. Overlong definitions fail grading.

## 2. Configure the proxy

Replace the paths and hash below. Use the runtime detector's operating
point. Omit `scan.classifier` and `scan.injection_classifier`.

```yaml
scan:
  unified_classifier:
    model_dir: models/<base-bundle>
    adapter_path: models/<adapter>/adapter.safetensors
    manifest_path: models/<adapter>/manifest.json
    manifest_sha256: "<64 hex digits supplied by the maintainers>"
    threshold: 0.99
    threshold_status: provisional
```

Enable `direct_definition_classifier`, `indirect_result_classifier`, or
both. If neither is enabled, the proxy logs a warning and skips loading.

## 3. Check startup

The proxy verifies the manifest hash before parsing it. A mismatch in the
serialization, base files, adapter hash, metadata, tensors or runtime head
stops startup. Check the log for both stage versions. Definition grades
carry `classifier-unified-<name>+<serialization>+calibrated` in the audit log.
