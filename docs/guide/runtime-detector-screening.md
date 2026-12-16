# Runtime injection detectors: development screening

An offline development screening of public detectors, run on
2026-12-16. It is not a validation, and it does not describe a proxy
feature: the proxy does not currently run a classifier on tool results.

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
