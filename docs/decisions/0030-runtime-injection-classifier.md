# 0030 — Scan's runtime injection classifier: a local model that reads tool output

Status: Proposed

## Context

`indirect_result_injection` (plan MR I1) catches instructions in tool output
when they are hidden by encoding or markup, or use known wording. A visible,
reworded instruction in a web page, email or ticket passes it, or is recorded
at LOW. Catching those needs a model, the runtime counterpart of the
definition classifier (ADR 0026).

Constraints:

- A defense has no I/O and a 2 s deadline. A transformer scoring a long
  result on CPU can take longer.
- Tool output is often long. A detector reads a fixed window (512 to 8,192
  tokens), so long output has to be cut into windows.
- No runtime classifier of our own exists yet. Public pretrained detectors
  do, with unknown false-alarm rates on real tool output.
- Thresholds hold only for the exact model files they were chosen with.
- The proxy must run without torch when no classifier is configured.
- The held-out experiments are the evaluation of the proxy. Nothing here may
  be fitted to them.

## Decision

**Shape.** The same as ADR 0026: the model runs before inspection, outside
the defense deadline, and a read-only defense reports its cached result.

- `Scan.injection(value)` (SDK 1.3) reads the result for a string or JSON
  value. The proxy calls the stage's `prepared` with the text of each
  delivered message (`delivery_texts`) before before-delivery inspection, so
  the defense asks about exactly what was scored.
- A value that was not scored (model error, timeout, stage busy) raises
  `ScanError`, so the inspection is `failed`, never clean.

**Replaceable parts.** `services/scan/injection/interfaces.py` separates the
model (`InjectionScorer`: windows and scores), the stage
(`InjectionClassifier`: batching, aggregation, cache, timeouts) and the
operating point. A pretrained detector is the first scorer; our own runtime
classifier replaces it later without changing the stage, the defense or the
proxy.

**Windows and aggregation.** Each string in the output, JSON keys
included, is cut into overlapping token windows of the scorer's length;
short strings are packed together so a large table does not cost one window
per cell. Each window is scored. A window at or above the threshold is a
match that points at its string and character range. The result is flagged
when any window is. Three limits bound the work: `max_windows` per value,
`max_windows_per_call` across one delivered message, and `max_chars` of text
per value. Text beyond them is not scored, and the result says so
(`complete=False`).

**Defense.** `indirect_result_classifier` (before delivery, disabled by
default):

- any window at or above the threshold: one finding, rule
  `indirect_result_classifier.injection`, pointing at every window;
- nothing found but part of the output unreadable (image, audio, binary
  resource) or not scored (window limit): `unsupported`;
- otherwise `completed` with no findings.

**Severity is not derived from the score.** The detectors are binary. A hit
means "suspected injection at this operating threshold", not a grade of
harm. The finding's severity is an operator setting (`severity`, default
`high`, which the reference policy blocks). Whether the content would cause
harm, and whether a following action is authorised, are separate questions
answered by other defenses (cross-tool destination and secret egress,
argument propagation), which run whatever this one decides.

**Operating threshold.** Set per deployment (`threshold`) and labelled
`provisional` or `validated` (`threshold_status`). A provisional threshold
comes from development screening only; its false-alarm rate on real tool
output is unknown. The proxy logs a warning at startup while it is
provisional. A validated threshold needs a held-out harmless set large
enough for the claimed rate (for 0.2%, on the order of 10,000 harmless
results) and the exact model files.

**Model files.** Every supported detector is pinned by hub revision and by
SHA-256 of each file it loads. As in ADR 0026, the bundle is checked in
place, only the pinned files are copied to a private temporary directory and
re-hashed, and they are loaded from there with `local_files_only` and no
remote code. Only safetensors weights.

**Enforcement.** Through policy only. With the reference policy a finding
(high), `unsupported` and `failed` all withhold the result. Flag or warning
modes are not part of this decision.

## Consequences

- Reworded injections that the detector recognises are withheld before the
  agent sees them. What it does not recognise still passes, so the
  authorisation and cross-tool checks remain the line that stops the action.
- Every delivered message waits for scoring. Latency grows with output
  length; `max_windows` and `timeout_seconds` bound it, and both fail
  closed.
- False alarms withhold legitimate output. Until the threshold is validated,
  the rate is unknown and the defense stays disabled by default.
- Images and audio are not read. A result containing them is `unsupported`,
  as it already is for `indirect_result_injection`.
- Each inspection's audit summary lists the scanner versions it used,
  including the detector's pinned revision, the threshold and whether it is
  provisional or validated, so a decision can be traced to the exact
  operating point. Discovery records do not carry them yet.
