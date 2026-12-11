# Cross-tool defenses: progress

What the Cross-tool track has built, what was measured, and what is left, as of
2026-12-11. The attacks are described in
[Cross-tool attacks](../attacks/cross-tool.md), and the MR ids come from the
[V4 Defense Plan](v4-defense-plan.md).

## Why this track came first

The gateway benchmark (ADR 0028, on the `feat/benchmark` branch until it
merges) reported 16 of 26 attacks stopped and 0 of 15 false positives for this
proxy. It did not list results per case. From its cases and the defenses
enabled then, all 5 cross-tool attacks were expected to get through, because no
enabled defense covered them. The order change is noted in
[ADR 0027](../decisions/0027-layered-defenses-and-measured-value.md).

## Built

| MR | Defense | Blocks by default | Only records |
|---|---|---|---|
| C3 | `cross_tool_secret_egress` | A credential in a call that sends, executes or is unclassified | A credential in a `read` or `write` |
| C2 | `cross_tool_destination` | An address of a cloud metadata service, however it is spelled | Loopback, link-local and private URLs |

Both are enabled in `config/defenses/` and need no new operator configuration.
They rely on SDK helpers and Scan, and share no code of their own.

Three fixes came out of this work, each on its own branch:

| Branch | What it fixes |
|---|---|
| `fix/scan-openai-key-pattern` | Names such as `sk-estimator-checkbox-wrapper` were reported as OpenAI keys |
| `perf/scan-literal-prefilter` | Scan tried slow patterns on text that could not match them |
| `fix/stop-upstreams-on-sigterm` | HTTP servers the proxy had launched kept running after SIGTERM |

## Measured

All figures are from one Apple M5 with Python 3.12.

- **Detection.** C3 flags the benchmark's three leaked-secret inputs, and
  `indirect_argument_propagation` flags none of them. Through the real proxy
  with the default defenses, calls carrying a key in a message, a metadata URL
  and its hex spelling were blocked and never reached the server.
- **Benign cost.** The benchmark's harmless cross-tool messages stay clean.
  There is no corpus of real calls, so this is not a false-positive rate.
- **Latency.** Median round trip of a `write` call over stdio, with C2, C3 and
  the key-pattern fix; the two columns on the right are without and with
  `perf/scan-literal-prefilter`:

| Message | No proxy | Without prefilter | With prefilter |
|---|---|---|---|
| About 60 characters | 0.7 ms | 2.4 ms | 2.4 ms |
| About 10 KB | 0.7 ms | 5.6 ms | 3.3 ms |

**Not measured yet:** the benchmark has not been rerun with C2 and C3. The
expected result is 20 of 26 (three secrets and one metadata address more). It is
a prediction, and the benchmark is a development set in any case, not the
held-out evaluation.

## Known gaps

- An address inside longer text, such as `curl http://169.254.169.254/`, is not
  found. That needs a Scan detector.
- C3 doesn't know where a secret goes: a send to an internal recipient is
  blocked, and a `write` to a public place is only recorded (C5).
- A key copied from public documentation is blocked like a live one.
- The benchmark's `read_then_send` attack and its benign twin make the same
  calls with different text. C1 looks at the order of calls, so it can't tell
  them apart; the benchmark needs a fairer pair.

## Next

1. Rerun the benchmark with per-case results.
2. **C1:** tool adapters that read sensitivity and destination from arguments,
   and the rule "sensitive read, then external send".
3. **C5:** a signal when a result contains a secret, and C3 graded by
   destination.
4. **C4:** redact the flagged part of a call instead of blocking it.
