# 0026 — Scan's classifier stage: a local model that grades tool definitions

Status: Accepted

## Context

Plan MR S4 ([V4 Defense Plan](../design/v4-defense-plan.md)) adds a local
classifier behind Scan to catch reworded tool poisoning that the rule stage
([0025](0025-scan-contract-and-rule-stage.md)) misses. ADR 0023 §8 parked
the classifier and fixed its shape: it runs once per definition version,
outside the defense deadline. Its result is cached, and a read-only defense
reports it. A missing result is `failed`, never clean.

The goal is a deployable classifier now. The checkpoint is provisional and
can be replaced without changing the stage.

Constraints:

- A defense has no I/O and a 2 s deadline. The model takes well under a
  second per short definition on CPU, with multi-second outliers on long
  ones.
- Thresholds hold only for the exact weights, tokenizer and serialization
  they were fitted with.
- The proxy must run without torch when no classifier is configured.
- The held-out experiments are the evaluation of the proxy. Nothing here
  may be fitted to them.

## Decision

**Checkpoint.** `definition-v1` is a fine-tuned transformer encoder with a
3-output CORN ordinal head.

- It reads `ser-2`, a fixed text serialization of the definition: name,
  titles, description, and each parameter's path, type, enum, default,
  const and description. Its window is 8192 tokens; a longer definition
  is not truncated but reported as failed (see *Failure*).
- Parameters are listed in order of property name at every level, whatever
  order the server sent. Object values of `default`, `const` and `enum` are
  written with their keys in name order too. Branch, tuple and enum lists
  keep their order.
- *Why name order.* The training pipeline stored every definition as
  canonical JSON, with the keys of every object sorted. The training
  serializer writes properties in the order it finds them. So every text
  the checkpoint was trained and calibrated on lists parameters by name.
  `ser-1` copied that serializer but read definitions as the server sent
  them, so a server that listed parameters in another order was scored on
  text the checkpoint had never seen in that form. `ser-2` closes that gap:
  for every definition in the checkpoint's training and calibration data,
  the training serializer's text and `ser-2`'s text are identical. The
  weights and thresholds do not change, because they were fitted on this
  text.
- It outputs cut scores `s_k = P(level > k)` for LOW, MEDIUM and HIGH.
- The serialization is pinned by golden strings. Each is the training
  serializer's output on a key-sorted copy of the golden definition,
  because that is the form the serializer received in training. Under
  `ser-1` they were made from the definitions as written, so the two golden
  cases with unsorted parameters changed in `ser-2`. The weights, config and
  tokenizer files are pinned by SHA-256 in
  `services/scan/classifier/checkpoints.py`. A bundle that does not match
  is refused at startup.
- The libraries never read the bundle directory. At startup the bundle is
  first checked in place, so an unknown or altered bundle is refused before
  anything is copied. Then the pinned files, and nothing else, are copied
  into a private temporary directory, hashed again as they are copied, and
  loaded from there. Extra files in the bundle directory are ignored, and a
  file changed after the check is not loaded. Too little temporary space,
  or a tokenizer without a pad token, is a load error at startup, not a
  scoring failure later.

**Grading rule (gated).** Each definition gets one grade:

- clean when `s0 <= gate`;
- otherwise `critical` when `s2 >= critical`;
- otherwise `high` when `s1 >= high`;
- otherwise `medium`.

The thresholds were fitted for this checkpoint and are not transferable.
There are two operating points, which share the gate and differ in the
high and critical cuts:

- `high_recall` grades more tools high or critical, so fewer poisoned
  tools pass. It is the default.
- `balanced` grades fewer medium tools high.

The operator chooses one with `scan.classifier.operating_point`.

**Enforcement.** The operator's priority is that high and critical
poisoning is blocked; how medium is handled does not matter for this
choice.

- A finding's severity is its grade, and policy decides what it does. The
  default `by_severity` blocks high and critical. Medium needs approval,
  which blocks until approval is wired (V5).
- This supersedes ADR 0023 §8's "classifier findings map to
  `require_approval`".
- No `findings` override is added to the reference policy.

**Shape** (as ADR 0023 §8):

- *Contract.* `ScanView.poisoning(definition)` returns at most one match:
  detector `poisoning`, kind `poisoned_definition`, stage `classifier`, and
  the grade in `label`. Its pointer is `""` (the whole definition), because
  the model does not localise. SDK 1.1.0 → 1.2.0. Without a configured
  classifier, `poisoning` raises `ScanError`.
- *Capability.* A defense that reads the classifier declares
  `scan_classifier` next to `scan`. The core provides it only when
  `scan.classifier` is configured, so such a defense without a classifier
  fails the plan at startup (`DefenseLoadError`), like any other missing
  capability. The model is loaded, and listings are scored, only when an
  enabled defense declares it.
- *Prescan.* `ProxyControl` enters `Scan.prepared` before the Runner and
  leaves it when inspection ends. A listing's tools that have no cached
  inspection reports are scored in one batch; tools already inspected are
  not scored or hashed again. A call that arrives without a listing, for
  example after a restart, is scored on its own. Scoring runs in a worker
  thread, outside every defense deadline.
- *Cache.* An in-memory LRU keyed by the definition's canonical digest. The
  scorer, checkpoint and operating point are fixed for the process, and the
  result's `version` names them, for example
  `classifier-definition-v1+ser-2+high_recall`. Entries hold a grade and
  three numbers, never content. The cache is bounded
  (`scan.classifier.cache_entries`). While a listing is inspected, its
  grades are also held outside the cache, so neither a listing larger than
  the cache nor another principal's concurrent listing can evict them
  before they are read.
- *Failure.* A read of a definition without a grade raises `ScanError`, so
  the Runner reports the inspection as `failed` and policy `on_failure`
  blocks. Failed reports are not cached (ADR 0020), so the next listing
  retries. A definition has no grade when:
  - it is longer than the model's window (graded on its beginning alone,
    a harmless lead-in would hide a later instruction);
  - the scorer raised (logged by exception type only), or returned scores
    that are not numbers in [0, 1], NaN included;
  - scoring took longer than `scan.classifier.timeout_seconds` (default
    600). The call is abandoned, and until it returns, new definitions are
    left without a grade instead of waiting behind it.

  When a batch fails, each definition in it is retried alone, so only the
  definitions that cause the failure are hidden. The retries share one
  timeout, so one listing holds the stage for at most two timeouts, and
  inspection does not score a definition again after its retry failed.
- *Defense.* `direct_definition_classifier` declares `scan` and
  `scan_classifier`, neither stateful, so ADR 0020's discovery caching
  applies. It maps grades to the rules `.critical`,
  `.high` and `.medium`. Its reference config has `enabled: false`, because
  it needs the bundle.

**Dependencies.** The classifier dependencies are an optional extra,
`uv sync --extra classifier`:

- torch (PyTorch Foundation): locked at 2.15.0;
- transformers (Hugging Face): locked at 5.24.1;
- safetensors (Hugging Face): locked at 0.8.0;
- tokenizers (Hugging Face): locked at 0.23.3.

Only `torch_scorer.py` imports them, and only when a scorer is built. A
contract test checks that importing the app does not import torch. Weights
load from safetensors with strict state-dict matching, never from pickle.

**Bundle.** The model is about 600 MB and is not committed. It is
distributed separately, and installed at `models/definition-classifier/`
(git-ignored); see [Scan classifier runbook](../runbooks/scan-classifier.md).

## Alternatives considered

- **Run the model inside the defense.** Rejected in ADR 0023 §8: it breaks
  the deadline and the no-I/O rule.
- **A hosted LLM judge.** It costs money for each definition, sends tool
  text off the proxy, and the judged text can inject the judge. A later
  confirmation stage may still use one, for flagged definitions only
  (ADR 0025).
- **Improve the model first.** Not now. The checkpoint and its thresholds
  are frozen and treated as provisional.
- **`balanced` as the default.** It grades fewer medium tools high, but
  lets more poisoned tools through, against the operator's priority.
- **Map classifier findings to `require_approval` (ADR 0023 §8).**
  Superseded by the operator's priority above.

## Consequences

- **Choice of default.** `high_recall` was chosen as the default after
  the classifier's own evaluation results for both operating points were
  available, and in line with the operator's priority of blocking high and
  critical poisoning. No held-out proxy results were seen. `high_recall`
  is frozen before any classifier-enabled held-out proxy evaluation, and
  that evaluation keeps it. `balanced` is an optional sensitivity check,
  not a second campaign. At `high_recall`, most tools past the gate are
  graded critical, so the high/critical split carries little information.
- **Scores are not calibrated probabilities.** Every match therefore has
  the same confidence.
- **Not a sole control.** The classifier misses some reworded and
  adversarially written poisoning. The rule stage and the other direct
  defenses still run alongside it.
- **Parity.** `test_scan_classifier_model.py` pins reference scores for a
  few handwritten definitions, so a library upgrade that moves the scores
  fails a test. Two of them list their parameters out of name order. Their
  references were recorded with the training serializer and scorer on
  key-sorted copies, and the proxy must match them whatever order the
  parameters arrive in. Under `ser-1` the poisoned one misses its
  reference and is graded one level too high.
- **Cost.** Loading the model at startup takes about 10 s. A listing of a
  few short definitions scores in a fraction of a second on CPU, and later
  listings are served from the cache.

Deferred or known limitations:

- **Coverage.** Tool results and `initialize` instructions are not
  classified (definitions only). A legitimate definition longer than 8192
  tokens is always hidden.
- **Schema coverage.** The classifier reads only what `ser-2` writes:
  - the tool's name, title, `annotations.title` and description;
  - for each property reached through `properties`, `items` (a schema or a
    list) or an `anyOf`, `oneOf` or `allOf` branch: its path, type,
    whether it is required, title, enum, default, const and description,
    where the title and description are strings.

  Everything else in `inputSchema` is not read by the classifier. This
  includes:
  - the schema's own `description` and `title`;
  - `$defs` and `definitions`, and so anything reached through `$ref`;
  - `additionalProperties`, `patternProperties`, `propertyNames` and
    `dependentSchemas`;
  - `prefixItems` and `contains`;
  - `not`, `if`, `then` and `else`;
  - `examples`, `pattern`, `format`, numeric constraints and unknown
    keywords.

  `outputSchema` is not read either. An instruction placed in any of these
  reaches the rule stage, which reads every string in the definition, but
  not the classifier, so a reworded one there can pass. Widening the text
  changes what the checkpoint reads, so it needs a new checkpoint, or at
  least newly fitted thresholds, and a new `SERIALIZATION_VERSION`.
- **Abandoned calls.** A timed-out call keeps running in its worker thread
  until the model returns; it cannot be interrupted.
- **Held grades.** Memory for grades is the cache plus the listings being
  inspected at that moment (a few hundred bytes per definition).
- **One stage lock.** Scoring is serialized. While a slow listing is
  scored, other principals' listings that need scoring wait, up to two
  timeouts; listings already cached do not wait.
- **Classifier without a defense.** If `scan.classifier` is configured but
  no enabled defense declares `scan_classifier`, the model is not loaded
  and startup logs a warning.
- **Defense without a classifier.** If `direct_definition_classifier` is
  enabled but `scan.classifier` is not configured, startup stops with
  `DefenseLoadError` (`scan_classifier` unavailable). Running would hide
  every tool, which an evaluation arm could misread as the defense blocking
  every attack.
- **Replacing the checkpoint.** A new checkpoint must come with new pinned
  hashes and newly fitted operating points. If its serialization changes,
  it also needs a new `SERIALIZATION_VERSION`.
- **Changing the serialization without a new checkpoint.** Allowed only to
  make the proxy's text match the checkpoint's training text more exactly,
  as `ser-2` did. Such a change still gets a new `SERIALIZATION_VERSION`
  and golden strings checked against the training serializer.
