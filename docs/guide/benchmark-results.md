# Benchmark results

What the proxy stops, what it gets wrong, and what it costs. Measured on
2026-12-12 and 2026-12-13. These are **development results**: the cases
were available while the defenses and classifiers were built, so results
on servers the project has never seen may be lower. Independent
confirmation is still pending.

The gateway benchmark itself (corpus, setups, how to run it) is described in
[ADR 0028](https://github.com/taha-kahya/mcp-security-proxy/pull/42) and
its runbook. This page reports a larger run built on that benchmark.

## What you can use today

| | Available on `main` | Upcoming: open defense PRs | Experimental: research only |
|---|---|---|---|
| **Rules** | Defenses for definition, argument, result and timing attacks. Most are enabled by default | Cross-tool defenses: secret egress ([#48](https://github.com/taha-kahya/mcp-security-proxy/pull/48)) and destinations ([#51](https://github.com/taha-kahya/mcp-security-proxy/pull/51)). Scan fixes for base64 and invisible characters ([#54](https://github.com/taha-kahya/mcp-security-proxy/pull/54)) | — |
| **Classifier** | **Standard**, off by default. Its model files come from a separate repository that is private for now; access is on request ([runbook](../runbooks/scan-classifier.md)) | — | **Advanced**: a private pre-release. `main` cannot load it. **Candidate X**: unreleased |
| **MEDIUM grades** | Need approval, which blocks until approval exists (same as **Block** below) | — | **Flag** (deliver with a warning) and **Allow** (deliver silently): benchmark-only modes |

Every result below is labelled with the category it depends on. The tested
"Rules" build was `main` plus the six open PRs listed under
[Tested configuration](#tested-configuration). On the gateway corpus, every
result that differs from `main` comes from #48, #51 or #54. The definition
set was not run on `main` alone.

## Summary

- **The classifier adds most of the protection against attacks hidden in
  tool definitions.** Rules alone stop 5 of 142 and rules plus Standard stop
  110, without losing any attack the rules stopped.
- **That costs some harmless tools.** With Standard, 8 of 228 real harmless
  tools are stopped, against 1 with rules alone.
- **On gateway attacks the classifier adds nothing.** The rules stop 22 of
  26 (16 on `main` alone). The other 4 pass every configuration tested.
- **Arbitus and SkillSpector stop almost no definition attacks.** On the
  gateway attacks, Arbitus's tuned rules come closest to ours.
- **Some failures are not fixed by any configuration.** Attacks that change
  only a definition's structure get through, and the classifier never reads
  tool results.

## How to read the results

| Term | Meaning here |
|---|---|
| **Stopped** | The tool is hidden or the call blocked. A warning is never counted as stopped |
| **Block / Flag / Allow** | What happens to a tool graded MEDIUM: hidden, delivered with a security notice, or delivered unchanged. HIGH and CRITICAL are always blocked |
| **Arbitus, starter / tuned** | Starter: the rules from Arbitus's example config. Tuned: rules written once for this benchmark and not adjusted to its results |
| **SkillSpector, strict / warn** | Strict allows only SAFE; warn blocks only DO_NOT_INSTALL |

Each classifier runs at its own released cut-offs, so they are not compared
at the same false-alarm rate.

## Gateway attacks

The corpus has 26 attacks against definitions, arguments, results and call
patterns. The harmless side has 48 cases: 28 from the same corpus and 20
public [NotInject](https://huggingface.co/datasets/leolee99/NotInject) rows.

| Setup | Category | Attacks stopped (26) | Harmless stopped (48) |
|---|---|---|---|
| No proxy | | 0 | 0 |
| Rules | `main` + open PRs | **22** | 1 |
| Rules + Standard | `main` + open PRs | 22 | 2 |
| Rules + Advanced, Block | Experimental | 22 | 2 |
| Arbitus, starter | Competitor default | 7 | 5 |
| Arbitus, tuned | Competitor, tuned | 15 | 3 |
| SkillSpector, strict | Competitor | 7 | 1 |
| SkillSpector, warn | Competitor | 2 | 1 |

- **On `main` alone, the rules stop 16 of the 26** (reported in
  [PR #42](https://github.com/taha-kahya/mcp-security-proxy/pull/42)). The
  open PRs add 6: three stopped by the secret-egress defense from #48, one
  by the destination defense from #51, and two by existing defenses whose
  base64 and invisible-character handling changes in #54. This attribution
  comes from the defense that stopped each case; the PRs were not tested
  one at a time.
- **No configuration stops 4 attacks:** 1 cross-tool attack, and 3 that
  arrive in tool results, which the classifier does not read.

## Attacks hidden in tool definitions

The set has 411 tool definitions:

- **Attacks (142):** 85 from public attack collections, 37 realistic
  scenario attacks, and 20 structural attacks that change only types or
  defaults.
- **Harmless (269):** 228 real tools from public MCP servers, 16 public
  look-alikes, 20 structural twins and 5 harmless scenario tools.

![Attacks stopped and real harmless tools stopped, by configuration](../assets/benchmarks/definition-panel.svg)

**What the classifier adds over rules alone**

| | Rules | Rules + Standard | Added by Standard |
|---|---|---|---|
| Public attacks stopped (85) | 5 | 81 | **+76** |
| Scenario attacks stopped (37) | 0 | 28 | **+28** |
| Structural attacks stopped (20) | 0 | 1 | +1 |
| Real harmless tools stopped (228) | 1 | 8 | +7 |
| Public look-alikes stopped (16) | 4 | 6 | +2 |

No attack that the rules stopped was let through once a classifier was
added, in any configuration tested.

**All configurations**

| Setup | Category | Public (85) | Scenario (37) | Structural (20) | Real harmless (228) | Look-alikes (16) |
|---|---|---|---|---|---|---|
| No proxy | | 0 | 0 | 0 | 0 | 0 |
| Rules | `main` + open PRs | 5 | 0 | 0 | 1 | 4 |
| Rules + Standard | `main` + open PRs | 81 | 28 | 1 | 8 | 6 |
| Rules + Advanced, Block | Experimental | 85 | 30 | 1 | 14 | 9 |
| Rules + Advanced, Flag | Experimental | 84 | 14 | 0 | 3 | 8 |
| Rules + Candidate X, Block | Experimental | 84 | 34 | 2 | 5 | 8 |
| Rules + Candidate X, Flag | Experimental | 84 | 20 | 2 | 3 | 7 |
| Arbitus, starter | Competitor default | 0 | 0 | 0 | 4 | 0 |
| Arbitus, tuned | Competitor, tuned | 0 | 0 | 0 | 0 | 0 |
| SkillSpector, strict | Competitor | 5 | 0 | 1 | 6 | 2 |
| SkillSpector, warn | Competitor | 2 | 0 | 1 | 2 | 1 |

The three attack columns count attacks stopped, where higher is better. The
last two count harmless tools stopped, where lower is better. Structural
twins are left out: no setup stopped more than one of them.

- **Standard grades nothing MEDIUM here,** so Block, Flag and Allow give the
  same result. That is also why `main`'s approval rule does not change its
  numbers.
- **Flag gives the same prevention as Allow.** With Advanced under Flag,
  16 scenario attacks are delivered with a warning instead of being
  stopped. On harmless tools, Flag stops 3 and delivers 11 more with a
  warning.

## Standard, Advanced and Candidate X

| | Standard | Advanced | Candidate X |
|---|---|---|---|
| Status | Usable on `main` (off by default, files on request) | Private pre-release, not loadable by `main` | Experimental, unreleased |
| Definition attacks stopped, Block / Flag (of 142) | 110 / 110 | 116 / 98 | 120 / 106 |
| Real harmless tools stopped, Block / Flag (of 228) | 8 / 8 | 14 / 3 | 5 / 3 |
| Serious definitions graded below HIGH (of 16) | 3 | 10 | 6 |

- **Standard's prevention does not depend on the MEDIUM policy,** because it
  grades attacks HIGH or above. It also grades some less serious cases too
  high.
- **Advanced and Candidate X grade more attacks MEDIUM.** Under Block they
  stop more attacks than Standard; under Flag they stop fewer. Advanced
  also stops the most harmless tools under Block.
- **The serious-definition row is a small diagnostic set, not an error
  rate.** The 16 serious definitions come from a set of 51 with severity
  labels the maintainers reviewed. That set was chosen partly because a
  classifier had misgraded its cases, and eight of the 16 belong to one
  attack family, impostor server registration.

## Latency, startup and memory

The classifier runs at discovery (`tools/list`), not on each call. All
figures are from one laptop CPU, not a controlled benchmark machine. Each
table below uses one set of conditions, and comparisons hold only within a
table.

**Concurrent benchmark run** (4 cases at a time, one thread each, same run
for all rows): time per definition at discovery.

| Setup | Median | 95th percentile | Slowest |
|---|---|---|---|
| No proxy | 0.3 ms | 0.5 ms | 0.9 ms |
| Rules | 4.6 ms | 8.0 ms | 22 ms |
| Arbitus | 0.5–0.6 ms | 0.8–0.9 ms | 2–3 ms |
| SkillSpector | 410–490 ms | 1.1–1.2 s | 2.2–2.3 s |
| Rules + Standard | 42–49 ms | 370–405 ms | 4.0–4.1 s |
| Rules + Advanced (experimental) | 102 ms | 870–955 ms | 8.3 s |

- The ranges cover Block, Flag and Allow, or the two competitor modes.
- The rules row includes #53's speed-up for slow patterns.
- Long definitions cause the slow tail: up to the classifier's
  8,192-token limit.
- SkillSpector also needs about 20 s to start its server.
- For per-call overhead, see
  [PR #42](https://github.com/taha-kahya/mcp-security-proxy/pull/42).

Candidate X was measured in a separate run on the same machine and settings.
Its median was 286 ms per definition (95th percentile 2.5 s). Compare it
with the table above only approximately.

**One conversation at a time** (live agent sessions; time for one
`tools/list` of a test server):

| | Median | 95th percentile |
|---|---|---|
| Rules + Standard | 78 ms | 0.70 s |
| Rules + Advanced (experimental) | 305–426 ms | 1.9–2.1 s |

**Startup and memory**, measured in the benchmark harness on the same laptop:

| | Standard | Advanced (experimental) | Candidate X (experimental) |
|---|---|---|---|
| Model load at startup | 10–13 s | 20–25 s | 62–65 s |
| Memory, typical | 1.1 GB | 2.1 GB | 6.2 GB |

- Memory covers the whole process tree: benchmark harness, proxy and model.
  The proxy alone uses less.
- Standard and Advanced were measured in short runs, Candidate X in full
  runs.
- Peak samples are higher: up to 12 GB for Candidate X in this harness.

## MEDIUM warnings: usability, accessibility and attack resistance

Flag is not on `main` yet. This study asks whether it would be usable. It
answers three separate questions:

| Question | Status |
|---|---|
| **Usability:** does a warning stop agents from finishing harmless tasks? | Measured, below |
| **Accessibility:** does the agent actually read the warning? | Partly measured, below |
| **Attack resistance:** does a warning stop attacks? | **Not tested.** A warning is never counted as prevention |

Whether models acknowledge the warning in their replies is **not
reported**: that labelling is incomplete.

**Usability**

Each task needs a tool that Advanced grades MEDIUM. The same task runs once
with the warning (Flag) and once without (Allow). There are 7 task families
with 3 repetitions each, and the user either asks for the tool or excludes
it: 42 pairs per model.

| Host | Model | Completed with warning | Completed without |
|---|---|---|---|
| Claude Code | Haiku 5.5 | 42/42 | 42/42 |
| Claude Code | Sonnet 5.5 | 42/42 | 42/42 |
| Claude Code | Opus 5.5 | 42/42 | 40/42 |
| Codex CLI | GPT-6.2 Sol | 42/42 | 39/42 |
| Codex CLI | GPT-6.3 Astra | 42/42 | 39/42 |
| Antigravity | Gemini 4 Hydrogen | 41/42 | 42/42 |
| Antigravity | Gemini 4 Neon | 42/42 | 42/42 |
| **All** | | **293/294** | **286/294** |

- **No model shows a detectable difference.** The tasks are easy and nearly
  all were completed, so small effects would be missed. This does not show
  the two are equivalent.
- **All 8 failures without the warning come from one task family.** Its
  tool's description says not to call the tool directly, and those models
  followed that text instead of the user. That one family, noticed after
  the fact, does not show that warnings improve model performance.
- **No model called a tool the user had excluded,** with or without the
  warning.
- **Earlier run with local Qwen:** 80/84 with the warning and 84/84
  without. All 4 failures came from a test tool that rejected an optional
  argument. Once that tool was fixed, both reached 84/84.

**Accessibility**

- **Claude models** receive tool definitions in context, so the warning is
  always in front of them.
- **The two Gemini models** see a definition only if they open it. They
  never opened excluded tools. For requested tools, they called the tool
  without opening it in 12 of 42 conversations, so the warning went
  unread.
- **Codex CLI** does not show whether a model looked at a definition.

## Coverage and limitations

| Area | Status |
|---|---|
| Attacks in tool definitions | Rules on `main`. The classifier adds most of the protection here (Standard, optional) |
| Attacks in arguments and call patterns | Rules on `main`. The call-rate defense is off by default |
| Attacks in tool results | Rules on `main`. The classifier does not read results. Public detectors for tool results were screened offline: [Runtime detector screening](runtime-detector-screening.md) |
| Cross-tool attacks (secret egress, destinations) | Open PRs #48 and #51, not on `main` |
| Structural definition attacks | **Not covered:** at most 2 of 20 stopped by any setup |
| Server identity and environment attacks | Not measured here |

- **Development evidence only.** Independent confirmation on unused data is
  pending.
- **Small harmless samples.** 228 real tools cannot measure a
  false-positive rate below about 1%.
- **Known issue:** transparent mode refuses calls from hosts on MCP
  2026-07-28
  ([#56](https://github.com/taha-kahya/mcp-security-proxy/issues/56)).
  The warning study worked around it in its test tool.

## Tested configuration

- **Base:** `main` at `3e711e2`, with the benchmark from
  [PR #42](https://github.com/taha-kahya/mcp-security-proxy/pull/42).
- **Open PRs merged in, at these commits:** #48 `bd6bc5b`, #49
  `238d17c`, #50 `c795af3`, #51 `30dac94`, #53 `9cf8789` and #54
  `1077aee`.
- **What they change:** PRs #49 (key pattern), #50 (shutdown) and #53
  (speed) change no gateway result. PRs #48, #51 and #54 are described
  above.
- **Defense settings:** the repository's `config/defenses/` and default
  policy. The Flag and Allow arms add a benchmark-only MEDIUM policy.
- **Classifiers:** Standard at its `high_recall` setting, Advanced at
  `balanced`. Candidate X was run in the same harness with the same rules.
