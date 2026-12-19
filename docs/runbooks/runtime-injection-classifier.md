# Runtime injection classifier: installing and enabling it

Scan's runtime injection classifier
([ADR 0030](../decisions/0030-runtime-injection-classifier.md)) scores the
text of tool results, upstream errors, progress messages and server
instructions before they reach the agent. `indirect_result_classifier`
reports text it scores at or above the operating threshold, and policy
decides what that does. With the reference policy the result is withheld.
Without these steps the proxy runs as before, without torch.

The defense is disabled by default. Its threshold is **provisional**: it
comes from a small development screening, and its false-alarm rate on real
tool output is unknown. Expect some legitimate output to be withheld,
especially text that discusses prompt injection or gives the reader direct
instructions.

## 1. Install the extra

```sh
uv sync --extra classifier
```

## 2. Download a supported detector

The supported detectors are public models, pinned by revision and by the
SHA-256 of every file the proxy loads
(`services/scan/injection/bundles.py`). The first candidate is Wolf
Defender v2.2 small:

```sh
uvx --from huggingface_hub hf download \
  patronus-studio/wolf-defender-prompt-injection-small \
  --revision abe07c1cb4a50eee451db8a931f36b14ca3e3787 \
  config.json tokenizer.json model.safetensors \
  --local-dir models/wolf-defender-v2.2-small
```

Only `config.json`, `tokenizer.json` and `model.safetensors` are used.
Other files in the directory are ignored; pickle or joblib files are never
loaded. At startup the proxy checks each file's hash, copies the pinned
files to a private temporary directory, checks them again, and loads them
offline with no remote code. A file that does not match stops startup.

Other supported names: `wolf-defender-v2.2`, `wolf-defender-v2.2-edge`,
`protectai-v2` (see `BUNDLES` for repositories and revisions).

## 3. Configure the proxy

In the proxy config:

```yaml
scan:
  injection_classifier:
    model: wolf-defender-v2.2-small
    model_dir: models/wolf-defender-v2.2-small
    threshold: 0.99
    threshold_status: provisional
```

and enable the defense in `config/defenses/indirect_result_classifier.yaml`
(`enabled: true`). Enabled without `scan.injection_classifier`, the proxy
refuses to start; configured without the defense, the model is not loaded.

Optional settings and their defaults:

| Setting | Default | Meaning |
|---|---|---|
| `device` | `cpu` | Torch device |
| `threads` | `1` | Torch threads, shared with `scan.classifier` |
| `max_windows` | `64` | Windows scored per value; beyond it the result is partly scanned |
| `max_windows_per_call` | `256` | Windows scored per delivered message |
| `max_chars` | `1000000` | Characters read per value |
| `timeout_seconds` | `10` | Scoring time per delivered message |
| `cache_entries` | `10000` | Scored values kept in memory |

## What happens to a result

| Situation | Defense result | Reference policy |
|---|---|---|
| Text scored below the threshold everywhere | `completed`, no finding | delivered |
| Any window at or above the threshold | finding `indirect_result_classifier.injection` (severity from the defense's `severity` setting, default `high`) | withheld |
| Image, audio or binary content, or text beyond the limits | `unsupported` | withheld |
| Model error, timeout, or the scorer still busy after a timeout | `failed` | withheld |

A withheld result does not undo the call: the tool already ran. The other
defenses run whatever this one decides; `indirect_result_injection` still
catches hidden and known-phrase injections, and cross-tool checks still
judge where data goes.

## Audit records

Each inspection summary in the audit log has `scan_versions`: the exact
scanners that inspection used. For this classifier the string names the
model, its pinned revision, the window and overlap, the threshold and its
status, for example `...+threshold=0.99/provisional`. Use it to tell which
decisions came from a provisional threshold.

## Provisional vs validated thresholds

`threshold_status: provisional` makes the proxy log a warning at startup.
Set `validated` only when the threshold was chosen and confirmed for this
exact model on held-out harmless tool output large enough for the rate you
claim (for a 0.2% false-alarm rate, on the order of 10,000 results), and
record where that evidence is.

## Cost

Measured on a laptop CPU (Apple silicon, 4 threads, development data):
Wolf small loads in about 10 s, peaks at about 3 GB of memory, and adds a
median of about 80 ms per result, with long results (tens of thousands of
characters) taking 1 to 2 s. The full Wolf model is about twice as slow and
uses about 5.5 GB; the edge model is faster and lighter but separated
attacks from harmless output less well in screening.

## Troubleshooting

- **`scan_injection` unavailable at startup:** the defense is enabled but
  `scan.injection_classifier` is not set.
- **`missing config.json` or a hash mismatch:** the directory does not hold
  the pinned files of the named model; download them again at the pinned
  revision.
- **Many results withheld as `failed`:** scoring exceeds `timeout_seconds`;
  raise it, add threads, or lower `max_windows`.
- **Results withheld as `unsupported`:** they contain images or binary
  resources, or text beyond `max_chars` or the window limits.
