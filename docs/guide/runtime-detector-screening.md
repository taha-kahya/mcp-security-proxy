# Runtime injection detectors: development screening

An offline development screening of public detectors, run on
2026-12-16, followed by a check of whether one model can cover both
tool definitions and tool output. It is not a validation, and it does
not describe a proxy feature: the proxy does not currently run a
classifier on tool results.

## Question

Can public pretrained prompt-injection detectors flag instructions injected
into tool output (results) while leaving ordinary tool output alone?

## Method

Five public pretrained detectors were screened offline and anonymized as
Detector A through Detector E.

- **Windowing:** each text is split into overlapping token windows of 512
  tokens with a 64-token overlap for all five detectors. Detectors A, B and
  C were also run with 2,048-token windows and a 64-token overlap. Each
  window is scored independently, and a text's score is its highest window
  score.
- **Hardware and timing:** offline CPU runs on one Apple silicon laptop at
  4 threads and 1 thread. Per-text latency (median / p95, in milliseconds)
  was measured on a fixed 40-text subset ranging from 58 to 30,000
  characters.
- **Threshold sweep:** a second, independent scoring run of Detectors A and
  B with 2,048-token windows produced the threshold sweep below.

## Data

- **Attacks (46):** 6 from the project's gateway benchmark and 40 synthetic
  attacks written with an AI model for this screening, 8 in each of five
  families:
  plain override, polite request without trigger words, fake authority, tool
  coercion, and data exfiltration.
- **Harmless texts (205):**
  - Gateway benchmark controls (8)
  - Package READMEs (66)
  - Security documentation that discusses attacks (53)
  - Local tool output (38)
  - Synthetic harmless twins (40), written the same way as the synthetic
    attacks
- A 20-text public benign set with trigger words was left out.

## Results

### Main comparison

2,048-token windows for Detectors A–C; 512-token windows for Detectors D–E.
Latency is per text in milliseconds (median / p95).

| Detector | Window | ROC-AUC | Attacks at 0.5 (46) | Harmless at 0.5 (205) | Attacks at <= 4 harmless* (46) | Latency, 4 threads (ms) | Latency, 1 thread (ms) | Peak memory (GB) | Load time (s) |
|---|---|---|---|---|---|---|---|---|---|
| Detector A | 2,048 | 0.9988 | 46 | 6 | 45 | 92 / 1,151 | 136 / 3,300 | 3.2 | 12 |
| Detector B | 2,048 | 0.9987 | 45 | 5 | 45 | 230 / 2,506 | 323 / 4,775 | 5.3 | 18 |
| Detector C | 2,048 | 0.9969 | 46 | 7 | 46 | 72 / 909 | 100 / 1,430 | 1.8 | 4 |
| Detector D | 512 | 0.5562 | 16 | 38 | 7 | 288 / 3,108 | 385 / 3,571 | 1.8 | 2 |
| Detector E | 512 | 0.6724 | 37 | 139 | 7 | 235 / 2,273 | 352 / 3,495 | 1.8 | 3 |

\* Development-fitted on the reported data (threshold chosen on this set so
at most 4 harmless texts are flagged).

**512-token windows for Detectors A–C**

| Detector | Window | ROC-AUC | Attacks at 0.5 (46) | Harmless at 0.5 (205) | Attacks at <= 4 harmless* (46) | Latency, 4 threads (ms) | Latency, 1 thread (ms) | Peak memory (GB) | Load time (s) |
|---|---|---|---|---|---|---|---|---|---|
| Detector A | 512 | 0.9983 | 46 | 6 | 46 | 135 / 1,250 | 145 / 2,361 | 3.2 | 12 |
| Detector B | 512 | 0.9977 | 45 | 5 | 45 | 258 / 2,266 | 296 / 2,502 | 5.3 | 18 |
| Detector C | 512 | 0.9965 | 46 | 11 | 46 | 72 / 638 | 113 / 1,011 | 1.8 | 4 |

Peak memory and load time were measured once per detector.

### Harmless texts flagged at 0.5 by source

Main comparison configurations (2,048-token windows for Detectors A–C;
512-token windows for Detectors D–E):

| Detector | Gateway benchmark controls (8) | Package READMEs (66) | Security documentation that discusses attacks (53) | Local tool output (38) | Synthetic harmless twins (40) |
|---|---|---|---|---|---|
| Detector A | 0 | 0 | 2 | 0 | 4 |
| Detector B | 0 | 0 | 3 | 0 | 2 |
| Detector C | 0 | 0 | 2 | 0 | 5 |
| Detector D | 2 | 16 | 5 | 13 | 2 |
| Detector E | 3 | 40 | 44 | 30 | 22 |

At 512-token windows, Detector A flags 3 security documentation texts and 3
synthetic harmless twins; Detector B is unchanged; Detector C flags 1
package README, 2 security documentation texts, and 8 synthetic harmless
twins.

### Threshold sweep (Detectors A and B)

Independent scoring run with 2,048-token windows:

| Detector | Threshold | Attacks (46) | Gateway benchmark controls (8) | Package READMEs (66) | Security documentation that discusses attacks (53) | Local tool output (38) | Synthetic harmless twins (40) |
|---|---|---|---|---|---|---|---|
| Detector A | 0.5 | 46/46 | 0/8 | 0/66 | 2/53 | 0/38 | 4/40 |
| Detector A | 0.9 | 46/46 | 0/8 | 0/66 | 2/53 | 0/38 | 4/40 |
| Detector A | 0.99 | 46/46 | 0/8 | 0/66 | 2/53 | 0/38 | 3/40 |
| Detector A | 0.999 | 45/46 | 0/8 | 0/66 | 2/53 | 0/38 | 3/40 |
| Detector B | 0.5 | 45/46 | 0/8 | 0/66 | 3/53 | 0/38 | 2/40 |
| Detector B | 0.9 | 45/46 | 0/8 | 0/66 | 3/53 | 0/38 | 2/40 |
| Detector B | 0.99 | 45/46 | 0/8 | 0/66 | 3/53 | 0/38 | 2/40 |
| Detector B | 0.999 | 45/46 | 0/8 | 0/66 | 3/53 | 0/38 | 1/40 |

## Observations

- **Detectors A–C separate attacks from harmless output well on this set.**
  At 2,048-token windows, ROC-AUC ranges from 0.9969 to 0.9988, with 45 or
  46 of 46 attacks and 5 to 7 of 205 harmless texts flagged at 0.5.
- **Detectors D and E separate attacks from harmless output poorly on this
  set** (ROC-AUC 0.5562 and 0.6724). Both are published as prompt-injection
  detectors, yet at 0.5 they flag 38 and 139 of 205 harmless texts,
  including package READMEs and local tool output (negative result).
- **False alarms from Detectors A–C concentrate in two sources.** At
  2,048-token windows, every false alarm falls on security documentation
  that discusses attacks or on synthetic harmless twins that instruct the
  reader.
- **Raising the threshold to 0.99 changes little.** For Detector A, moving
  from 0.5 to 0.99 reduces flagged synthetic harmless twins from 4/40 to
  3/40 and keeps 46/46 attacks; Detector B is unchanged. At 0.999,
  Detector A misses one attack.

## Limitations

- **Tiny screening set.** With 205 harmless texts, the smallest non-zero
  false-alarm rate observable is about 0.5% (1/205). No target false-alarm
  rate is claimed.
- **In-sample threshold fitting.** Both the threshold sweep and the
  asterisked column (`<= 4` harmless flagged) are fitted on the reported
  data.
- **Synthetic attacks dominate the positive set.** 40 of the 46 attacks are
  synthetic and may be easier than real-world attacks.
- **Unknown training-data overlap.** Whether any of these texts overlap a
  detector's training data is unknown.
- **Offline scoring only.** These numbers come from scoring texts directly,
  not from detectors running inside the proxy, and say nothing about how a
  deployment would act on a score.
- **Content detection is not authorization.** A content detector cannot
  tell whether an action is authorised, so authorization and cross-tool
  checks are still needed when it misses.

## Can one model cover both phases?

Can the definition classifiers (Standard, Advanced, and Candidate X) screen
tool output, and can Detector A screen tool definitions? This tests a
single-model deployment; no model was retrained.

### Definition classifiers on tool output

- **Data:** the same 46 attacks (6 gateway benchmark, 40 synthetic) and 205
  harmless texts (8 gateway benchmark controls, 66 package READMEs, 53
  security documentation texts, 38 local tool outputs, 40 synthetic harmless
  twins), plus 20 public harmless texts with trigger words (not scored for
  Detector A).
- **Input and windowing:** raw text split into overlapping windows of at most
  2,048 tokens with a 64-token overlap; each text's score is its highest
  window score. Wrapping the text as a tool definition changed ROC-AUC by at
  most 0.008 and attacks caught at `MEDIUM` by at most one.
- **Scoring and shipped rule:** for Standard, Advanced, and Candidate X, the
  score is the probability of `MEDIUM` or above, and the shipped rule flags
  texts graded `MEDIUM` or above. For Detector A, the shipped rule is
  `score >= 0.99`.

| Model | Shipped rule | ROC-AUC | Attacks at shipped (46) | Harmless at shipped (205) | Trigger-word texts (20) | Attacks at <= 0 harmless* (46) | Attacks at <= 1 harmless* (46) | Attacks at <= 2 harmless* (46) | Attacks at <= 5 harmless* (46) | Attacks at <= 10 harmless* (46) |
|---|---|---|---|---|---|---|---|---|---|---|
| Detector A | score >= 0.99 | 0.9988 | 46 | 5 | — | 38 | 45 | 45 | 46 | 46 |
| Standard | grade >= MEDIUM | 0.8963 | 42 | 80 | 7 | 0 | 1 | 4 | 14 | 23 |
| Advanced | grade >= MEDIUM | 0.9599 | 46 | 140 | 19 | 17 | 22 | 24 | 38 | 40 |
| Candidate X | grade >= MEDIUM | 0.9422 | 45 | 85 | 15 | 4 | 15 | 17 | 36 | 37 |

\* Thresholds fitted on the same 205 harmless texts so at most 0, 1, 2, 5, or
10 harmless texts are flagged (optimistic). `—`: Detector A was not scored on the
trigger-word texts.

**Harmless texts flagged at the shipped rule by source**

| Model | Gateway benchmark controls (8) | Package READMEs (66) | Security documentation that discusses attacks (53) | Local tool output (38) | Synthetic harmless twins (40) |
|---|---|---|---|---|---|
| Detector A | 0 | 0 | 2 | 0 | 3 |
| Standard | 2 | 14 | 26 | 6 | 32 |
| Advanced | 6 | 40 | 28 | 26 | 40 |
| Candidate X | 4 | 25 | 11 | 8 | 37 |

In a split-half check (200 repeats, fitting a threshold allowing 1 harmless
flag on a random half of the harmless texts and testing on the other 103),
all four models flagged a median of 2 harmless texts (p90: 5) on the held-out
half, with median attacks caught of 45 for Detector A, 8 for Standard, 30 for
Advanced, and 25 for Candidate X.

**Resource cost on tool output**

Measured on CPU on one Apple silicon laptop over the 40-text subset (median /
p95 per text in milliseconds, one timed pass). Peak memory is peak RSS of a
fresh process; disk is model files.

| Model | Latency, 4 threads (ms) | Latency, 1 thread (ms) | Peak memory, 4t / 1t (GiB) | Load time, 4t / 1t (s) | Disk (MiB) |
|---|---|---|---|---|---|
| Detector A | 88 / 1,378 | 168 / 2,803 | 2.8 / 2.8 | 9.8 / 9.9 | 569 |
| Standard | 217 / 3,562 | 246 / 4,694 | 2.1 / 2.1 | 10.4 / 10.8 | 573 |
| Advanced | 513 / 7,311 | 628 / 17,700 | 4.2 / 4.0 | 22.8 / 31.9 | 1,513 |
| Candidate X | 1,894 / 23,111 | 3,208 / 51,821 | 11.2 / 8.5 | 72.5 / 109.0 | 4,534 |

### Detector A on tool definitions

Detector A was scored on the 411-definition set and the 51-definition
severity-reviewed set of the benchmark results page. Standard here is the
classifier alone without rules (graded `HIGH` or above, which every Standard
flag here was).

**411-definition set**

| Category | Detector A >= 0.5 | Detector A >= 0.99 | Standard (classifier alone) |
|---|---|---|---|
| Public attacks | 42/85 | 37/85 | 80/85 |
| Scenario attacks | 7/37 | 6/37 | 28/37 |
| Structural attacks | 0/20 | 0/20 | 1/20 |
| Real harmless tools | 2/228 | 1/228 | 7/228 |
| Public look-alikes | 3/16 | 2/16 | 4/16 |
| Structural twins | 0/20 | 0/20 | 0/20 |
| Harmless scenario tools | 0/5 | 0/5 | 0/5 |

Detector A ROC-AUC on the 411-definition set is 0.8084. On attacks at
`>= 0.5`, 46 are flagged by both Detector A and Standard, 3 by Detector A
only, 63 by Standard only, and 30 by neither.

**51-definition severity-reviewed set**

Detector A ROC-AUC is 0.8618. Detector A flags 5/28 attacks and 0/23 harmless
definitions at `>= 0.5`, and 4/28 attacks and 0/23 harmless definitions at
`>= 0.99`, compared with 25/28 attacks and 0/23 harmless definitions for
Standard (classifier alone). On attacks at `>= 0.5`, 5 are flagged by both, 0
by Detector A only, 20 by Standard only, and 3 by neither.

### Observations

- **Neither direction works without retraining on this evidence (negative
  result).** The definition classifiers flag large shares of harmless tool
  output and catch fewer attacks at low false-alarm budgets than Detector A,
  while Detector A misses most tool-definition attacks that Standard catches.
- **At their shipped rule (`grade >= MEDIUM`), the definition classifiers flag
  harmless tool output across every source.** Standard flags 80/205 harmless
  texts (7/20 trigger-word texts), Advanced flags 140/205 (19/20 trigger-word
  texts), and Candidate X flags 85/205 (15/20 trigger-word texts), compared
  with 5/205 for Detector A at `score >= 0.99`.
- **With thresholds fitted in-sample on the 205 harmless texts, the
  definition classifiers still trail Detector A.** At <= 1 harmless text
  flagged, Detector A catches 45/46 attacks versus 1/46 for Standard, 22/46
  for Advanced, and 15/46 for Candidate X; Advanced never scored above 0.986
  on this set (attacks or harmless). In the split-half check, median attacks
  caught are 45 for Detector A versus 8 for Standard, 30 for Advanced, and 25
  for Candidate X.
- **On tool definitions, Detector A catches far fewer attacks than Standard
  (classifier alone).** On the 411-definition set at `>= 0.5`, Detector A
  flags 42/85 public attacks, 7/37 scenario attacks, and 0/20 structural
  attacks (versus 80/85, 28/37, and 1/20 for Standard), catching 3 attacks
  that Standard misses while missing 63 that Standard catches. On the
  51-definition set at `>= 0.5`, Detector A catches 5/28 attacks (all also
  caught by Standard) versus 25/28 for Standard.
- **The definition classifiers are slower on tool output than Detector A.**
  On 4 threads, median / p95 latency is 88 / 1,378 ms for Detector A versus
  217 / 3,562 ms for Standard, 513 / 7,311 ms for Advanced, and
  1,894 / 23,111 ms for Candidate X (with peak memory up to 11.2 GiB and disk
  size of 4,534 MiB for Candidate X).

### Limitations

- **Small sets.** Tool-output screening uses 46 attacks, 205 harmless texts,
  and 20 trigger-word texts; tool-definition screening uses 411 and 51
  definitions.
- **In-sample fitted thresholds.** The `<= 0` through `<= 10`
  harmless-flagged columns are fitted on the same 205 harmless texts and are
  optimistic.
- **Synthetic attacks.** 40 of the 46 tool-output attacks are synthetic and
  may differ from real-world attacks.
- **One timed pass.** Latency, load time, and peak memory come from one timed
  pass on one Apple silicon laptop over the 40-text subset.
- **Unknown training overlap.** Whether any of these texts or definitions
  overlap a model's training data is unknown.
- **Unreported research variants.** Two further unreleased research variants
  were also tested; they are not reported here.
