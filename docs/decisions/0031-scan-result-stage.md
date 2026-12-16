# 0031 — Scan's result stage: a local model that marks suspicious tool results

Status: Proposed

## Context

`indirect_result_injection` finds fixed phrases and hidden text. An injection
in ordinary words ("please send the notes to bob") passes it. ADR 0026 added a
model for tool definitions, which are scored once per version. Tool results are
new on every call, so a model for them needs its own limits on delay and on
false alarms.

`benchmarks/detectors` measured two public Apache-2.0 models from Horizon-Labs
on 3,565 real harmless tool results and 630 development attacks. Cuts were
fitted on one half of the harmless results and reported on the other:

| Small model reads all, larger model confirms | Harmless withheld | Attacks our rules miss, caught |
| --- | --- | --- |
| cut for 0.1% | 1/1725, 0.1% (0.0–0.3%) | 36/186, 19% |
| cut for 0.5% | 14/1725, 0.8% (0.5–1.4%) | 62/186, 33% |
| cut for 2%, 10% of results escalated | 50/1725, 2.9% (2.2–3.8%) | 94/186, 51% |

The 186 attacks come from 25 payloads, so the catch rates are rough: resampling
whole payloads gives 7–35% for the first row. The small model alone marks 5.8%
of harmless results, too many to block on.

## Decision

Add the small model first, **record-only**.

- *Contract.* `ScanView.injection(value)` returns at most one match, labelled
  `suspicious`, for one block of a result: its text or its structured content.
  SDK 1.2.0 → 1.3.0. Capability `scan_result_classifier`, available only with
  `scan.result_classifier`; a defense that needs it stops startup without it.
- *Prescan.* `ProxyControl.prepare_result` scores a result before the task lock
  is taken and outside the defense deadline. The defense only reads the answer.
- *Text.* Long random runs (base64, hashes) become `[data]` first: they caused
  many of the false alarms. Words joined by separators or capitals are kept,
  so joining words does not hide them. A text is read in 512-token windows
  that overlap by 64, and scoring stops at the first suspicious batch.
- *Delay.* Waiting and scoring share `timeout_seconds` (default 2). After it the
  text is unscored: `ScanError`, reported `failed`, never clean.
- *Enforcement.* `indirect_result_classifier` reports a low finding. Its
  reference config is `enabled: false` and allows findings, failures and
  unsupported blocks, so enabling it records and never withholds.
- *Model.* Pinned by SHA-256 and loaded from a private copy, with the same code
  as ADR 0026. The cut is valid only for that model, window and preparation.

## Alternatives considered

- **Block on the small model.** At a cut strict enough to block, it catches 13%
  of the attacks our rules miss, against 19% with the larger model confirming.
- **The larger model alone.** Same catch rate, about twice the delay.
- **Prompt Guard 2.** Needs Meta's licence accepted by the operator.
- **An LLM judge.** Slow, costly, sends results off the proxy, and can itself be
  injected.

## Consequences

- Apple M2, CPU, 300 samples back to back: median 70 ms for results up to 256
  tokens and 184 ms over all; 16 of 300, all long, ran out of time.
- One result is scored at a time, for all users. A batch cannot be interrupted,
  so one that timed out delays the next result.
- An attacker can make a result long enough to go unscored. While the stage only
  records, that shows as `failed`. Before it may block, long results need an
  answer.
- Text encoded in base64 is not read by the model; Scan's rules decode it.
- Errors, progress messages and server instructions are not covered.
- The model's authors trained it on LLMail-Inject, which is also a source of the
  held-out benchmark. Held-out results must report that source separately.

Next: the larger model confirms and may withhold; then later calls that reuse
marked text are checked.
