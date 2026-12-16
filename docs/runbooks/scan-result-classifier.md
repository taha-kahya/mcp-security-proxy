# Scan result classifier: installing and enabling it

A small local model marks tool results that may carry instructions to the agent
([ADR 0031](../decisions/0031-scan-result-stage.md)). It only records: nothing
is withheld.

1. Install the libraries: `uv sync --extra classifier`.
2. Download the model (about 600 MB, public, Apache-2.0):

   ```sh
   uv run --extra classifier hf download Horizon-Labs/prompt-injection-guard-small \
     model.safetensors config.json tokenizer.json tokenizer_config.json \
     special_tokens_map.json \
     --revision e06f9626dc214338093993e1ac7a6bc687b1a555 \
     --local-dir models/result-classifier
   ```

   The proxy checks every file's SHA-256 and refuses to start on a mismatch.
3. Add to the proxy config:

   ```yaml
   scan:
     result_classifier:
       model_dir: models/result-classifier   # relative to the start directory
       device: cpu                           # mps was about 40% faster on an M2
       timeout_seconds: 2                    # longest a result waits for the model
   ```

4. Set `enabled: true` in `config/defenses/indirect_result_classifier.yaml`.

To check the installation:

```sh
uv run --extra classifier pytest -rs tests/contracts/test_scan_results_model.py
```

`skipped` means the model was not found at `models/result-classifier`.

In the audit log, delivery records list `indirect_result_classifier`:
`completed` with the rule `.suspicious` for a marked result, `failed` when the
model ran out of time or broke, and `unsupported` for images and other blocks.
