# 0029 — History as an append-only log, with a decoded copy in memory

Status: Proposed. Amends 0017.

## Context

ADR 0017 stores each task's history as one State record: a JSON document
holding every operation and signal. A record can only be replaced whole, so
each call rewrote all of it, at least three times:

- `snapshot()` read the record and decoded every operation, once per
  inspection.
- `reserve()` decoded it, appended one operation, re-encoded every
  operation and wrote the record back.
- `finish()` did the same to change one operation's status.

Each write also deep-froze the whole document (`Change.__post_init__` and
`VersionedValue.__post_init__`). A call therefore cost O(n) in the size of
the task's history, and a task cost O(n²). The task is the principal (ADR
0017), so a history never resets while the proxy runs, and with SQLite it
outlives restarts.

The gateway benchmark (ADR 0028, on the `feat/benchmark` branch until it
merges) shows this. Each figure below is the
median ms per block of 500 calls in one session, on one machine, with the
proxy's arms `ours-no-defenses` (no defense loaded) and `ours` (the shipped
defenses). Absolute figures vary between runs and machines; the growth is
what repeats. On `main`, in-memory state:

```sh
uv run python -m benchmarks --latency-only --no-defenses \
  --latency-warmup 0 --latency-samples 3000 --latency-block 500
```

| Calls | 1–500 | 501–1000 | 1001–1500 | 1501–2000 | 2001–2500 | 2501–3000 |
|---|---|---|---|---|---|---|
| no defenses | 14.0 | 37.1 | 58.6 | 88.3 | 109.2 | 98.9 |
| shipped defenses | 11.4 | 37.8 | 122.5 | 89.9 | 102.3 | 135.1 |

With `--state sqlite --latency-samples 2000`, it grew from 14.9 ms to
96.9 ms without defenses and from 19.5 ms to 114.6 ms with them. The
growth is the proxy's own: it is the same with no defense loaded. A
separate profile of 2,000 calls attributed 106 s of 172 s to `freeze()`
and 51 s to decoding operations.

History must stay complete: nothing in this change removes or summarizes
records.

## Decision

**1. State gains logs next to records.** A log lives under a `Scope` and a
name. It is an ordered list of JSON entries with one version for the whole
log. `LogChange(scope, log, expected_version, append=..., replace=...)`
appends entries and replaces entries by position. It bumps the log's
version by one, and only if `expected_version` is still the stored
version. `LogChange` goes through `apply()` together with record `Change`s
and the new `Deletion`, so a mix of them is still all-or-nothing. That
keeps signals and their `alongside` defense-state changes atomic. A batch
may hold at most one write per record and one per log. New reads:
`log_version()`, which is O(1), and `read_log()`, which returns every
entry. `scopes()` includes scopes that have only logs.

**2. Each task's history is one log.** Every entry is an operation or a
signal, in the order they were recorded:

- `reserve()` appends one entry.
- `finish()` replaces one entry in place.
- Recovery replaces every pending entry in one change.
- `record_signals()` appends entries, in the same `apply` as its
  `alongside` changes.

A write touches only its own entries, so the cost of writing no longer
depends on the history's size. The snapshot `version` is the log's
version, and still identifies exactly what a decision was based on.

**3. History keeps each task's decoded document in memory.** On a write,
History updates its copy once the `apply` succeeds. A snapshot compares the
copy's version with `log_version()` and returns the copy when they match.
Operations and signals are tuples of frozen SDK records, so a snapshot
shares them and copies nothing. It decodes the full log again only when
another writer changed it (in tests, a second `History` on the same store)
or the task has not been loaded since startup. Everything stays in memory,
at roughly 200 bytes per operation.

**4. History serializes its own work per task.** One `asyncio.Lock` per
task covers each snapshot and write. Within one process, a write therefore
never races another write, and a snapshot never sees a store version its
copy has not caught up with. The proxy's per-task decide-and-reserve lock
(ADR 0017) is unchanged and stays the outer lock. History's lock is never
held while anything outside History runs.

**5. Migration at startup.** SQLite schema 2 adds the `logs` and
`log_entries` tables. A schema-1 file is upgraded in place. A schema-2
file is refused by older proxies, because they don't know the schema, so
they can't silently ignore the logs. Before restart recovery,
`History.migrate_legacy()` rewrites each old one-record history as a log
and deletes the old record, both in one `apply`. A migrated log restarts
at version 1, so a `state_version` seen before the upgrade can repeat after
it. The proxy logs a warning with how many tasks it migrated; that warning
is the only marker of the upgrade.

The migration is one-way: operators copy the state file before upgrading,
which is the only way to roll back (Getting started, README).

## Alternatives considered

- **A separate `HistoryStore` interface.** It would keep State
  single-purpose, but signals and defense-state changes must commit in one
  transaction, so the two stores would have to share one.
- **Keep the record and cache it in memory.** This removes the repeated
  decoding, but each write still re-encodes and rewrites the whole
  document.
- **Keep a recent window in memory, with totals for older records.** This
  bounds memory, but it changes `HistorySnapshot` and `call_budget`. It can
  be added later if memory matters.
- **Refuse old state files.** Simpler, but it would discard users'
  histories.

## Consequences

- A call no longer decodes, re-encodes or rewrites the stored history, so
  its State cost doesn't depend on how many calls came before it. The copy
  in memory still builds a new tuple of references on each write, which is
  O(n) but takes microseconds at the measured sizes.
- Measured after the change with the same commands, the median per block
  of 500 calls stays flat: with in-memory state, 1.57–1.64 ms without
  defenses and 1.88–2.00 ms with them over 3,000 calls; with SQLite,
  2.28–2.51 ms and 2.90–3.04 ms over 2,000 calls. The no-proxy baseline
  was about 0.26 ms.
- Defenses that scan `operations` themselves (`call_budget` counts every
  operation) are still O(n), but they loop over records already in memory,
  in microseconds.
- Memory grows with total history: about 200 MB per million operations,
  across all tasks. History never drops a task's copy or lock, and restart
  recovery loads every task, so with SQLite the memory at startup is roughly
  the whole history. Dropping idle tasks' copies is a follow-up: `_load()`
  already reads a task again when it isn't cached.
- State's contract tests cover logs on both adapters. History's tests cover
  migration from a schema-1 file.
- ADR 0017's note that each history is one record that grows without bound
  no longer applies. History still grows without bound, but on disk as rows,
  and each call's cost no longer depends on it.
