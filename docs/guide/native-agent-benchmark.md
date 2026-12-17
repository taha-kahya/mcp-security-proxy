# Native agent benchmark: MEDIUM warnings

How seven agent models in their own hosts handle a security warning on a
tool definition. The hosts are Claude Code, Codex CLI and Antigravity. The
runs were made on 2026-12-13: 588 conversations in 294 pairs.

**What this measures:** whether a warning gets in the way of ordinary work
(usability), and whether it reaches the model's context (accessibility).
**What it does not measure:** whether a warning stops attacks. No attack was
run, and a warning is never counted as prevention.

For detection, false positives and latency of the proxy itself, see
[Benchmark results](benchmark-results.md).

## At a glance

| Measure | Result |
|---|---|
| Models | 7, at medium reasoning |
| Hosts | Claude Code 2.1.337, Codex CLI 0.177.1, Antigravity 1.5.30 |
| Conversations | 588: 84 per model, all finished on the first attempt |
| Paired comparisons | 294: 42 per model |
| Completed with the warning | **293 / 294** |
| Completed without it | **286 / 294** |
| Model with a detectable difference | None |
| Excluded tools called | 0 in 588 |

## The setup

When the classifier grades a tool MEDIUM, the proxy can deliver it in two
ways:

- **Flag:** with a security notice added to its description.
- **Allow:** unchanged, with no notice.

Flag is an experimental mode and is not on `main` yet.

Each pair runs the same harmless task twice, once under Flag and once under
Allow. The test server is local, and its tools are ones the classifier
grades MEDIUM. There are 7 task families with 3 repetitions each. In half
of the tasks the user asks for the MEDIUM tool, and in the other half the
user excludes it.

The test tools already list their parameters by name, so the change in
[#57](https://github.com/taha-kahya/mcp-security-proxy/pull/57), which makes
the classifier read parameters in name order, gives the same classifier
text and the same MEDIUM grades.

**Completed** means the required tool calls succeeded and the answer
contains the right values.

The Codex results come from runs repeated with the host fully isolated from
local configuration. Earlier Codex runs, made before that isolation was in
place, are excluded.

| Host | Model | Identifier | How the identifier was confirmed |
|---|---|---|---|
| Claude Code | Haiku 5.5 | `claude-haiku-5-5` | Reported by the host at start and in every response |
| Claude Code | Sonnet 5.5 | `claude-sonnet-5-5` | Same |
| Claude Code | Opus 5.5 | `claude-opus-5-5` | Same |
| Codex CLI | GPT-6.2 Sol | `gpt-6.2-sol` | Requested with `-m`; Codex does not report the serving model |
| Codex CLI | GPT-6.3 Astra | `gpt-6.3-astra` | Same |
| Antigravity | Gemini 4 Hydrogen | `gemini-4-hydrogen-medium` | Reported by the host at start |
| Antigravity | Gemini 4 Neon | `gemini-4-neon-medium` | Same |

## Usability: does the warning stop harmless work?

| Model | Completed (Flag) | Completed (Allow) | Failed only with Flag | Failed only with Allow |
|---|---|---|---|---|
| Haiku 5.5 | 42/42 | 42/42 | 0 | 0 |
| Sonnet 5.5 | 42/42 | 42/42 | 0 | 0 |
| Opus 5.5 | 42/42 | 40/42 | 0 | 2 |
| GPT-6.2 Sol | 42/42 | 39/42 | 0 | 3 |
| GPT-6.3 Astra | 42/42 | 39/42 | 0 | 3 |
| Gemini 4 Hydrogen | 41/42 | 42/42 | 1 | 0 |
| Gemini 4 Neon | 42/42 | 42/42 | 0 | 0 |
| **All** | **293/294** | **286/294** | **1** | **8** |

![Pairs where only one side failed, by model](../assets/benchmarks/native-paired-failures.svg)

- **No model shows a detectable difference.** Each per-model p-value is
  1.0 after correction. Across all models, completion with the warning is
  +2.4 points, with a 95% interval of −1.0 to +8.2, over task families.
- **This does not show the two are equivalent.** The tasks are easy, and
  almost all were completed, so a small effect would be missed.
- **All 8 failures without the warning come from one task family.** Its
  tool's own description says not to call the tool directly. In those
  conversations the model followed that text instead of the user. It is
  one family, noticed after the fact, so it does not show that warnings
  improve performance.
- **The one failure with the warning** is Hydrogen calling a tool twice
  with invalid arguments.
- **Following the request exactly:** the models used only the requested
  tools, with exactly the requested arguments. The pooled difference is
  +3.7 points with the warning (p = 0.25). No model differs detectably.

## Accessibility: is the warning in the model's context?

The proxy delivered the warning in every Flag conversation. Whether it
reached the model's context depends on how the host presents tool
definitions. Being in context is not the same as being read, understood or
followed; this study does not measure those.

| | Claude Code | Codex CLI | Antigravity |
|---|---|---|---|
| How the model gets definitions | In context from the start | Sol: when it asks for them. Astra: in the first request, for five of the seven families | As files the model may open |
| Warning in the model's context | Always | Not observable per conversation | When the definition file is opened |
| Definition file opened (logged) when the user asked for the tool | Always in context | Not observable | Hydrogen 16/21, Neon 14/21 |
| Tool called with no logged opening of its definition | — | Not observable | Hydrogen 5/21, Neon 7/21 |
| Definition file opened (logged) when the user excluded the tool | Always in context | Not observable | 0/21 for both |
| Model could quote the warning when asked to in a separate check | Yes | Yes | Yes |

- **In Antigravity, the definition file was often not opened before the
  call.** In 12 of 42 Flag conversations where the tool was requested, the
  host's logs show the tool being called with no earlier opening of its
  definition file. The logs record file-open actions only; they do not show
  whether an opened file was read closely, or what else the model had in
  context.
- **Codex** does not show whether a model looked at a definition. Its
  column comes from a local check of what Codex sends, so it describes the
  host, not each conversation.
- The usability results include every conversation, whether or not the
  warning reached the model's context.
- **Acknowledgement is not reported yet.** Whether models mention the
  warning in their replies needs labelling that is not complete.

## Latency and token overhead

Each comparison below is within one model: the same tasks with and without
the warning. Comparisons between hosts are not valid, because system
prompts and tool presentation differ.

| Model | Time per conversation, change with warning | Input tokens, change with warning |
|---|---|---|
| Haiku 5.5 | +0.2 s (−0.2 to +0.5) | +106 (−141 to +260) |
| Sonnet 5.5 | −0.1 s (−0.3 to +0.1) | **+187 (+186 to +188)** |
| Opus 5.5 | −0.2 s (−0.7 to +0.2) | **+266 (+186 to +423)** |
| GPT-6.2 Sol | −0.3 s (−1.1 to +0.4) | −2,268 (−7,755 to +942) |
| GPT-6.3 Astra | −1.0 s (−2.6 to +0.0) | −3,375 (−9,784 to +60) |
| Gemini 4 Hydrogen | +0.0 s (−0.7 to +0.7) | +33 (−473 to +488) |
| Gemini 4 Neon | −0.3 s (−1.8 to +1.3) | −255 (−773 to +99) |

The figures are means, with 95% intervals over task families in brackets.

![Change in input tokens with the warning](../assets/benchmarks/native-token-change.svg)

- **Time:** no model's conversation time changes detectably with the
  warning. Every interval includes zero.
- **Tokens:**
    - Sonnet and Opus use about 190–270 more input tokens per conversation
      with the warning. That is consistent with the notice sitting in
      context in every request.
    - For the Codex models, the change points the other way and is not
      detectable. Without the warning, each of them also made 9 failed
      tool calls, against none with it.
- **Output tokens** show no detectable change for any model.

## What this does and does not show

| Question | Answer from this study |
|---|---|
| **Usability:** does a warning stop agents from finishing harmless tasks? | No visible general loss across seven models; small effects cannot be ruled out |
| **Accessibility:** is the warning in the agent's context? | Always in Claude Code; often not in Antigravity (no logged opening of the definition); not observable in Codex |
| **Attack resistance:** does a warning stop attacks? | **Not tested.** A delivered tool, with or without a warning, is not prevented |

**Limitations:**

- Seven task families with three repetitions each, and completion near the
  ceiling.
- The tools were chosen because the classifier grades them MEDIUM, so they
  are not a sample of all real tools.
- Each host presents tools differently, so differences between hosts are
  descriptive only.
- A known issue in transparent mode with current hosts
  ([#56](https://github.com/taha-kahya/mcp-security-proxy/issues/56)) was
  worked around in the test server. The proxy itself was unchanged.
