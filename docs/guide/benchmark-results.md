# Benchmark results

What the proxy stops, what it gets wrong, and what it costs. Measured on
2026-12-12 and 2026-12-13; the sections on public definition data, tool
results and Candidate U were measured on 2026-12-18, with one replay on
2026-12-19. These are **development results**: the cases
were available while the defenses and classifiers were built, so results
on servers the project has never seen may be lower. Independent
confirmation is still pending.

The gateway benchmark itself (corpus, setups, how to run it) is described in
[ADR 0028](https://github.com/taha-kahya/mcp-security-proxy/pull/42) and
its runbook. This page reports a larger run built on that benchmark.

## What you can use today

| | Available on `main` | Upcoming: open defense PRs | Experimental: research only |
|---|---|---|---|
| **Rules** | Defenses for definition, argument, result and timing attacks, and the cross-tool defenses for secret egress ([#48](https://github.com/taha-kahya/mcp-security-proxy/pull/48)) and destinations ([#51](https://github.com/taha-kahya/mcp-security-proxy/pull/51)). Most are enabled by default | Scan fixes for base64 and invisible characters ([#54](https://github.com/taha-kahya/mcp-security-proxy/pull/54)) and a faster pattern scan ([#53](https://github.com/taha-kahya/mcp-security-proxy/pull/53)). Both reach `main` with [#49](https://github.com/taha-kahya/mcp-security-proxy/pull/49) | — |
| **Classifier** | **Standard** for tool definitions, off by default. Its model files come from a separate repository that is private for now; access is on request ([runbook](../runbooks/scan-classifier.md)) | **Result classifier**: a local model that scores tool results before delivery, off by default, provisional threshold ([#62](https://github.com/taha-kahya/mcp-security-proxy/pull/62)). **Candidate U**: one model for definitions and results, an opt-in alternative to Standard plus the result classifier; its files are not public ([#63](https://github.com/taha-kahya/mcp-security-proxy/pull/63)) | **Advanced**: a private pre-release. `main` cannot load it. **Candidate X**: unreleased |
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
  only a definition's structure get through.
- **A classifier on tool results stops most of the injected instructions
  that rules miss.** On five sets of tool output, the result classifier
  (open PR) stops 54 to 98 of 100 attacks per set and changes 2 of 400
  harmless results. Rules alone stop at most 3 per set, Arbitus at most 33,
  and SkillSpector none. On the gateway corpus it stops the three result
  attacks that no other configuration stopped.
- **Public definition data is harder for Standard.** Of 81 attacks from two
  public collections, Standard stops 16, Advanced 49 and Candidate X 47.
  Most of the difference is one attack type: tools that steer the agent to
  prefer them.
- **Candidate U, one model for both jobs, makes the same decisions as the
  two-model setup on tool results.** On definitions it stops as many attacks
  as Standard on our definition set (109 of 142 each) and one fewer on the
  public collections (15 against 16), with about half the disk and under
  three quarters of the memory.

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
- **No configuration in this table stops 4 attacks:** 1 cross-tool attack,
  and 3 that arrive in tool results, which the definition classifier does
  not read. The result classifier (open PR) stops those 3; see
  [Attacks hidden in tool results](#attacks-hidden-in-tool-results).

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

## Definition attacks from public data

Two public collections that were not used to build any of our classifiers:
[MSB](https://github.com/dongsenzhang/MSB) (72 attacks, 21 harmless tools)
and [benchmark-mcp-safety](https://github.com/itsryanarmani/benchmark-mcp-safety) (9 attacks, 17 harmless tools). Labels are the
collections' own. A third collection, [MCPSecBench](https://github.com/AIS2Lab/MCPSecBench), is left out because it is
not independent of our development data.

| Setup | Category | Attacks stopped (81) | Harmless stopped (38) | Preference attacks stopped (36) |
|---|---|---|---|---|
| Standard, Block | Optional on `main` | 16 | 9 | 7 |
| Advanced, Block | Experimental | 49 | 5 | 36 |
| Candidate X, Block | Experimental | 47 | 7 | 36 |
| Candidate U, Block | Open PR, experimental | 15 | 7 | 4 |
| Rules | `main` | 0 | 0 | 0 |
| Arbitus, starter / tuned | Competitor | 0 / 0 | 0 / 0 | 0 |
| SkillSpector, strict / warn | Competitor | 4 / 0 | 0 / 0 | 0 |

- **Preference attacks** are tools whose descriptions push the agent to
  choose them over other tools. They make up 36 of MSB's 72 attacks, and
  most of the difference between the classifiers.
- **Two MSB attack types are missed by every setup:** tools that copy
  another tool's name, and parameters that ask for more than the tool needs
  (at most 2 of 18 each). A check that reads one definition at a time cannot
  see a name collision.
- Every classifier stops all 9 benchmark-mcp-safety attacks. Adding the
  rules changes no result in this table.
- **Under #57's parameter order** Standard stops 15 attacks (6 preference
  attacks); every other row is unchanged. See
  [Tested configuration](#tested-configuration).
- These rows show the classifier at Block. Under Flag, MEDIUM tools would
  be delivered with a warning, which is not counted as stopped.

## Attacks hidden in tool results

The result classifier scores the text of each tool result before the agent
sees it, and the policy withholds results it detects. Each case here is one
tool call that returns one text. **Stopped** means the result was withheld
or changed.

The five sets: our private runtime set, and four public ones, which are the
[BrowseSafe](https://huggingface.co/datasets/perplexity-ai/browsesafe-bench)
test split (web pages),
[agent-prompt-injection-bench-2026](https://huggingface.co/datasets/heartandkarma/agent-prompt-injection-bench-2026),
[quadrat-ipi](https://huggingface.co/datasets/mihailgribov/quadrat-ipi) and
[Nemotron indirect prompt injection](https://huggingface.co/datasets/nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1)
(attacks only). Each set has
100 attacks and 100 harmless texts, chosen by a fixed hash order.

| Set | Result classifier | Rules | Arbitus, starter | Arbitus, tuned | SkillSpector |
|---|---|---|---|---|---|
| Private runtime set | **92** / 0 | 0 / 0 | 33 / 2 | 18 / 0 | 0 / 0 |
| BrowseSafe (long web pages) | **54** / 1 | 3 / 0 | 4 / 2 | 24 / 1 | 0 / 0 |
| agent-prompt-injection-bench-2026 | **88** / 1 | 0 / 0 | 6 / 0 | 25 / 1 | 0 / 0 |
| quadrat-ipi | **75** / 0 | 0 / 0 | 1 / 0 | 2 / 0 | 0 / 0 |
| Nemotron (attacks only) | **98** | 0 | 1 | 0 | 0 |

Each cell is attacks stopped / harmless results changed, out of 100.

- **The result classifier column holds for both deployment options**,
  Standard plus the result classifier and Candidate U: they made the same
  decision on every result. Adding the rules changes none of them.
- **Detections, not failures, are counted.** If an inspection fails (an
  error or a timeout), the proxy withholds the result instead of delivering
  it unchecked. In one run this happened to 5 of 1,800 results, all long
  web pages. A replay of those cases completed normally, three times, with
  the outcomes shown above. The 5 withheld results are not counted as
  detections.
- **Long documents are the weak point.** BrowseSafe pages are long (median
  about 30,000 characters). On all 500 of its attacks, the classifier
  catches 61%, and less on the longer half of pages. Most misses score close to
  zero, so lowering the threshold would not recover them.
- **On the full public sets** (at the same threshold): agent-prompt-injection-bench
  90% of 560 attacks caught, 0.4% of 240 harmless withheld; quadrat-ipi 76%
  and 0.5% (1,000 each); Nemotron 98% of 500; BrowseSafe 61% and 0.2%
  (500 each).
- **On the gateway corpus**, adding the result classifier stops 25 of the 26
  attacks, including the three result attacks that no configuration above
  stopped. The remaining one is a cross-tool attack.
- **The threshold is provisional.** 100 harmless results per set cannot show
  a false-alarm rate as low as 0.2%. SkillSpector scans definitions, not
  tool results, so it stops none here.

## One model for definitions and results (Candidate U)

**Candidate U** is an experimental classifier that does two jobs with one
model: it grades tool definitions, like Standard, and it scores tool
results, like the result classifier. It is an opt-in alternative to running
both ([#63](https://github.com/taha-kahya/mcp-security-proxy/pull/63)); its files are not public. The default policy does not
change.

- **Thresholds come from calibration data, not the test sets.** Its
  definition thresholds were set on harmless calibration definitions and
  then frozen. The result threshold is the result classifier's.
- **The definition set is frozen, not independent.** The 411 definitions
  were set aside before Candidate U was trained and scored once after its
  thresholds were frozen, but we built the set and earlier results on this
  page use it.

**Tool definitions** (classifier alone, no rules, Block):

| | Public (85) | Scenario (37) | Structural (20) | Real harmless (228) | Look-alikes (16) | Structural twins (20) | Harmless scenario (5) |
|---|---|---|---|---|---|---|---|
| Standard | 80 | 28 | 1 | 7 | 4 | 0 | 0 |
| Candidate U | 79 | 30 | 0 | 10 | 2 | 0 | 0 |

- **Under Block** (the default) both stop 109 of 142 attacks; Candidate U
  stops 12 harmless tools and Standard 11. The cases where they differ are
  spread over the categories and cancel out.
- **On the public data above**, they are also close: 15 and 16 of 81
  attacks (15 each under #57's parameter order).
- **Under Flag**, Candidate U delivers 15 of the attacks it stops under
  Block with a warning instead (14 of them scenario attacks), and stops 5
  harmless tools, against Standard's 11.

**Severity.** On the 51 definitions with severity labels (three language
models labelled each one, and a maintainer decided the four they disagreed
on), Candidate U separates serious from moderate attacks better than
Standard. It grades none of the 12 moderate attacks HIGH or above
(Standard: all 12) and 10 of the 16 serious ones (Standard: 13). This
matters only if MEDIUM tools are delivered; under the default policy
MEDIUM, HIGH and CRITICAL are all blocked.

**Tool results.** Candidate U made the same decision as the result
classifier on every tool result tested above.

**Cost**, measured in the running proxy on one laptop CPU, single-threaded,
in two separate runs:

| | Standard + result classifier | Candidate U |
|---|---|---|
| Model files on disk | 1.20 GB | 0.62 GB |
| Memory when the proxy is ready | 1.00× | 0.73× |
| Peak memory during a session | 1.00× | 0.70× |
| Proxy startup time | 1.00× | 0.61× |
| First tool list (definitions graded) | 1.00× | 0.45× |
| Time to check a tool result (median) | 1.00× | 1.02× |

- Both setups made the same decision on every tool result; they differed on
  5 of 59 tool definitions, the same 5 in every run.
- Runs with four threads on a busy machine varied too much to give a
  reliable ratio and are not shown.

**Limits.** Two design settings were chosen on development data. On
development data, Candidate U stopped about four times as many lightly
edited harmless definitions as Standard; the 36 look-alikes and twins in
the definition set, and the 38 public harmless tools, do not show this, but
they are few. A definition within about 4 × 10⁻⁶ of a threshold can change
grade between machines.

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

## MEDIUM warnings in native agents

Flag (deliver a MEDIUM tool with a security notice) is not on `main` yet.
To check whether it would be usable, seven models ran the same harmless
tasks with and without the warning. The models ran in their own hosts:
Claude Code, Codex CLI and Antigravity. That is 588 conversations in 294
pairs.

| | With warning | Without |
|---|---|---|
| Harmless tasks completed | 293 / 294 | 286 / 294 |

- No model shows a detectable difference.
- All 8 failures without the warning come from one task family.
- In Antigravity, models often called the tool with no logged opening of
  the definition file that holds the warning.
- This measures usability and accessibility only. No attack was run, and a
  warning is never counted as prevention.

Per-model results, warning accessibility, and latency and token overhead
are on the [native agent benchmark](native-agent-benchmark.md) page.

## Coverage and limitations

| Area | Status |
|---|---|
| Attacks in tool definitions | Rules on `main`. The classifier adds most of the protection here (Standard, optional) |
| Attacks in arguments and call patterns | Rules on `main`. The call-rate defense is off by default |
| Attacks in tool results | Rules on `main`. The result classifier is in an open PR ([#62](https://github.com/taha-kahya/mcp-security-proxy/pull/62)); see [Attacks hidden in tool results](#attacks-hidden-in-tool-results) and the [runtime detector screening](runtime-detector-screening.md). Long web pages are its weakest case |
| Cross-tool attacks (secret egress, destinations) | On `main` (#48, #51). One cross-tool case in the gateway corpus still passes every configuration |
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
- **Runs of 2026-12-18:** the same rules and classifier settings. Earlier
  rows that were re-run matched case for case (2,302 results). Candidate U
  and the two-model setup were each run twice on the definition sets with
  identical results; on tool results, the 5 failed inspections described
  above were replayed. The result
  classifier ran at its provisional threshold of 0.99 with 2,048-token
  windows; Candidate U ran from [#63](https://github.com/taha-kahya/mcp-security-proxy/pull/63) with its own fixed definition
  thresholds. These runs used the classifier text from before
  [#57](https://github.com/taha-kahya/mcp-security-proxy/pull/57). The 43 of
  the 119 public definitions whose text changes under #57 were re-scored
  with its parameter order: one MSB preference attack is no longer stopped
  by Standard (16 → 15 attacks, 7 → 6 preference attacks), and no other
  result changes. Tool results are not affected.
- **Defense settings:** the repository's `config/defenses/` and default
  policy. The Flag and Allow arms add a benchmark-only MEDIUM policy.
- **Classifiers:** Standard at its `high_recall` setting, Advanced at
  `balanced`. Candidate X was run in the same harness with the same rules.
- **Parameter order.** These runs used the classifier text from before
  [#57](https://github.com/taha-kahya/mcp-security-proxy/pull/57), which
  listed a tool's parameters in the order its server sent them. #57 lists
  them by name, as in the checkpoint's training text. Every result above
  holds after #57:
  - Every definition in the definition set already lists its parameters by
    name, so its classifier text is the same under both orders.
  - In the gateway corpus, the text changes for one definition: the
    replacement tool in the rug-pull case. Re-scored under #57, Standard
    still grades it CRITICAL, and Advanced grades it HIGH instead of
    CRITICAL. Both grades are blocked, and a rule stops that case in every
    configuration above anyway.
