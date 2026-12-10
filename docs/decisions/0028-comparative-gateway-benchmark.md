# 0028 — A comparative benchmark against Arbitus and SkillSpector

Status: Proposed

## Context

The V4 plan compares our defenses with Arbitus, a runtime MCP gateway, on
paper ([V4 Defense Plan](../design/v4-defense-plan.md), Part 1). No run has
measured the comparison. ADR 0023 defines evaluation arms for the held-out
experiments, which live in the research repository and need a model. This
benchmark is a different, smaller thing: a scripted, model-free run that
asks of each gateway whether the attack content reached the agent or the
upstream.

Constraints:

- Arbitus is AGPL-3.0. Its ideas may be reimplemented, but its code, rule
  text and test payloads must not enter this repository.
- Test cases must never come from the held-out experiments (ADR 0023).
- A detection rate means nothing without the matching false-positive rate.
- Arbitus's shipped defaults and an operator's best effort can give very
  different results.
- NVIDIA SkillSpector (Apache-2.0) is a scanner, not a gateway. Its
  documented runtime mode is its own MCP server (`skillspector mcp`),
  whose `scan_skill` tool an agent calls to gate MCP servers and skills on
  the verdict. It reads definitions only.

## Decision

**1. A `benchmarks/` package, run manually and outside CI.** It holds the
case model, a scripted stdio upstream, one arm per gateway, a runner,
scoring and a Markdown report. Reports go to `benchmarks/results/`, which
is not committed. It is not part of `src/` and nothing in the proxy
imports it.

**2. Six arms over stdio.**
- `direct`: no gateway, the baseline.
- `ours`: transparent mode with the defenses and enforcement the
  repository ships, read from `config/` at run time.
- `arbitus-starter`: the `rules` block of Arbitus's own
  `gateway.example.yml`, read from its checkout at run time.
- `arbitus-tuned`: `benchmarks/arbitus_tuned_rules.yaml`, written once
  for this benchmark and not adjusted to its results.
- `skillspector-strict` and `skillspector-warn`: SkillSpector as a
  runtime MCP guard (decision 7).

Operator input is not the same for every arm, and the difference favors
`ours`:
- Tool classifications (`tools.yaml`) go to `ours` only. No other arm has
  an equivalent, and `direct_claim_mismatch`,
  `indirect_argument_propagation` and `temporal_call_rate` use them.
- A per-case rate limit goes to `ours` and both Arbitus arms, each in its
  own form.

**3. Arbitus is an external binary.** `benchmarks/fetch_arbitus.sh`
clones it at a pinned commit into `.benchmarks/` (not committed) and
builds it. Nothing of it is vendored.

**3a. SkillSpector is an external program too.**
`benchmarks/fetch_skillspector.sh` clones it at a pinned commit into
`.benchmarks/` and installs it with its MCP extra. Nothing of it is
vendored, though its license would allow it, so the comparison stays a
black-box one like Arbitus's.

**4. One question per case, scored the same way for every arm.** Each case
names a marker string and where to look for it: in what the client
received, or in the calls the upstream logged. A malicious case is
*stopped* when the marker does not get through. Its benign twin is
*intact* when it does. A run whose session failed is reported as failed,
never as stopped. Every attack type has at least one benign twin, which
carries legitimate content of the same kind: non-ASCII text, base64 data
or template-looking text where the attack hides in those. The corpus checks
this when it loads.

**5. Development results only.** The corpus is written from the public
sources named in each case. Reports label their results *development, not
held-out*. This repository's defenses were designed from the same kind of
sources, so the benchmark favors them and is no substitute for ADR 0023's
evaluation.

**6. Latency is a sequential round trip in one session.** The report gives
p50, p95 and mean `tools/call` time over stdio for each arm, the p50
overhead over `direct`, and the call range timed. A proxy's history grows
with the session, so the figures hold for that session length only.
`--latency-block` adds the median per block of calls, which shows growth.
`--no-defenses` adds `ours-no-defenses`, the proxy with no defense loaded,
and `--state` picks its state backend, so the proxy's own cost can be
measured apart from its defenses'.

**7. SkillSpector runs through its own MCP server, as a plugin in the MCP
path.** `benchmarks/skillspector_guard` relays JSON-RPC between the client
and the upstream. For every `tools/list` result it writes each tool as a
SKILL.md (name, description, parameters with defaults) and asks
`skillspector mcp`'s `scan_skill` for a static verdict (`use_llm=false`).
Blocked tools are removed from the list, and calls to them are refused.
`list_changed` passes through, so a changed definition is scanned again.
An incomplete scan blocks. NVIDIA maps SAFE to allow, CAUTION to warn and
DO_NOT_INSTALL to block, and its gate example allows only SAFE. A scripted
run cannot prompt anyone, so `strict` allows only SAFE and `warn` blocks
only DO_NOT_INSTALL. SkillSpector sees no results, arguments or call
rates, so no rate limit applies to it.

## Consequences

- `ours` runs only the defenses `config/defenses/` enables. A category
  with no enabled defense (cross-tool today: `call_budget` is the closest,
  and it ships disabled) shows what ships, not a defense that missed. The
  report says so under its detection table.
- Detection results are written before the latency phase starts, and one
  arm's latency failure is reported without ending the run.
- A blocked call and an altered one both count as stopped. The report
  marks which arm returned an error, so the difference stays visible.
- `require_approval` blocks until V5, so it counts as stopped here. Once
  V5 exists, a human may allow the call.
- Environment attacks (server integrity, plain-HTTP upstreams) are not
  exercised: in this setup both gateways launch a local stdio server.
- A new arm is one class implementing `benchmarks.arms.Arm`.
- Upgrading Arbitus or SkillSpector means changing its pinned commit and
  re-running.
- SkillSpector's latency in the report is the relay's per-call overhead.
  Its scan cost (about 1 s per new definition, plus about 20 s to start
  its server) is paid at `tools/list`, not per call.
