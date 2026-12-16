# mcp-security-proxy

A proxy tool that stands between a client and MCP servers, providing transparency and security.

Documentation: <https://taha-kahya.github.io/mcp-security-proxy/>, built from
[`docs/`](docs/) by [`mkdocs.yml`](mkdocs.yml).

See [`docs/architecture.md`](docs/architecture.md) for the overall design and the
V1-V5 phased build plan. See [`docs/decisions/`](docs/decisions/README.md) for why
specific implementation choices were made,
[`docs/design/tool-identity-and-routing.md`](docs/design/tool-identity-and-routing.md)
for how tool routing works, and
[`docs/design/request-lifecycle-and-control.md`](docs/design/request-lifecycle-and-control.md)
for how calls are authenticated, authorized, and audited, and
[`docs/design/defense-sdk-and-runner.md`](docs/design/defense-sdk-and-runner.md)
for how defenses plug in. To write one, follow
[`docs/guides/adding-a-defense.md`](docs/guides/adding-a-defense.md).

Current scope (V1 + V2 + V3): `Agent <-> Proxy <-> Two mock MCP servers`, with
correct protocol handling, discovery, routing, and correlation over stdio and
Streamable HTTP (V1), control (V2), and the defense SDK and Runner (V3).
Control (V2):

- **Identity:** a principal fixed in config for stdio; static bearer tokens
  (stored as SHA-256 digests) for Streamable HTTP.
- **Policy:** a per-principal allowlist of server-scoped tools. Anything not
  listed is hidden from discovery and rejected on call, exactly like a tool
  that doesn't exist.
- **Guard:** one decision per call (`allow`, `block`, or `require_approval`,
  which stays blocked until Approval exists in V5).
- **Log:** every decision and upstream outcome is appended to a JSONL audit
  log with arguments masked. If a decision can't be recorded, the call is not
  dispatched. Each record carries the hash of the one before it, which makes
  the log tamper-evident against partial edits:
  `uv run python -m mcp_security_proxy.app.verify_audit proxy_audit.jsonl`
  reports an edited, inserted or deleted record that has later records after
  it. The hash is unkeyed, so an edit to the last record, a cut-off tail or
  a log rewritten from scratch is caught only if you store the last hash it
  prints somewhere the proxy can't write and compare it later. After a crash
  mid-write, `--repair` moves the partial last line aside so the proxy can
  start.

SDK and Runner (V3):

- **Defenses** are packages written against `mcp_security_proxy.sdk` only,
  registered as entry points and enabled per file in `config/defenses/`.
  They inspect tool definitions (discovery), call arguments (before
  execution), and results (before delivery). They report findings, and Guard
  decides using the policy's `enforcement` settings, where anything unset
  blocks.
- **Shared capabilities:** a versioned tool Registry with operator-written
  tool semantics (`config/tools.yaml`), task-scoped History of every
  authorized operation, and versioned State (in-memory or SQLite).
- **Concurrency:** deciding and reserving a call are serialized per task, so
  parallel calls can't slip past a history rule.
- **Sample defense:** `call_budget` caps side-effecting operations per task.

Attack detection (V4, in progress):

- **Defenses** against attacks in tool definitions, call arguments, tool
  results and changing definitions. They are enabled per file in
  `config/defenses/`, and most are on by default.
- **Scan:** shared pattern rules
  ([ADR 0025](docs/decisions/0025-scan-contract-and-rule-stage.md)) and an
  optional tool-definition classifier
  ([ADR 0026](docs/decisions/0026-scan-classifier-stage.md)). The
  classifier is off by default, and its model files are distributed
  separately ([runbook](docs/runbooks/scan-classifier.md)).
- **Results:** detection, false positives, latency and comparisons with
  Arbitus and SkillSpector are in
  [`docs/guide/benchmark-results.md`](docs/guide/benchmark-results.md).

## Setup

Requires [`uv`](https://docs.astral.sh/uv/).

```sh
uv sync --locked --all-extras --dev
```

## Running the checks

```sh
uv run ruff check .
uv run ruff format --check .
uv run mypy src fixtures/mock_servers tests/harness
uv run pytest
```

## Running the proxy manually

Two independent, self-contained configurations are supported. Each one runs
the proxy, server_a, and server_b entirely over one transport.

**Config A — stdio:**

```sh
uv run python -m mcp_security_proxy.app.main --config config/config.stdio.yaml
```

The proxy spawns both mock servers as subprocesses and speaks MCP over its
own stdin/stdout, so any stdio-capable MCP client/host can connect to it by
running the command above. The caller is the configured
`identity.stdio_principal`.

**Config B — Streamable HTTP:**

```sh
uv run python -m mcp_security_proxy.app.main --config config/config.http.yaml
```

The proxy spawns both mock servers (also over Streamable HTTP) and listens
itself on `http://127.0.0.1:9000/mcp` (per `config/config.http.yaml`).
Connect with any Streamable HTTP MCP client at that URL, sending
`Authorization: Bearer dev-token-change-me` (the reference config's
development token). Requests without a valid token get HTTP 401. For any real
use, replace it with a random token of at least 256 bits and put its digest in
`identity.bearer_tokens`. This prints a new token, then its digest:

```sh
python3 -c 'import hashlib, secrets; t = secrets.token_urlsafe(32); print(t); print(hashlib.sha256(t.encode()).hexdigest())'
```

The listener speaks plain HTTP, so keep `agent_host` on loopback
(`127.0.0.1`) or put a TLS-terminating reverse proxy in front; the proxy logs
a warning at startup otherwise. See
[`docs/decisions/0014`](docs/decisions/0014-http-listener-exposure-and-token-strength.md).

In both configs, tools are exposed to the client under disambiguated names
(`server_a__read_record`, `server_b__send_message`, etc.) — see
[`docs/design/tool-identity-and-routing.md`](docs/design/tool-identity-and-routing.md)
for why.

Both reference configs classify the mock tools in
[`config/tools.yaml`](config/tools.yaml) and keep task history in
`proxy_state.sqlite3`, which survives restarts. The sample `call_budget`
defense
([`config/defenses/call_budget.yaml`](config/defenses/call_budget.yaml)) is
disabled there by default: its quota never resets on its own, so enabling it
against that same persistent state would permanently block the principal
after 50 calls. To try it manually, set `enabled: true` in that file, first
deleting `proxy_state.sqlite3` if you've already made calls, since the quota
counts from whatever history already exists. See
[`src/mcp_security_proxy/defenses/samples/call_budget`](src/mcp_security_proxy/defenses/samples/call_budget)
for the defense itself, which the test and e2e suites exercise directly.

Before upgrading, stop the proxy and copy `proxy_state.sqlite3`: a new
version may migrate it in place, and older versions then refuse it
([ADR 0029](docs/decisions/0029-append-only-history-log.md)).

Both reference configs use the policy in
[`config/policies/default.yaml`](config/policies/default.yaml): all of
`server_a`, most of `server_b`, `server_b__send_message` visible but
requiring approval, and `server_b__slow_write` hidden. The proxy writes its
audit log to `proxy_audit.jsonl` in the working directory.

## Pinning server files

A server entry can pin the file its `command` launches with `sha256:
<64 lowercase hex>`. At startup the proxy hashes that file (the path given,
or the first match on `PATH`), refuses to start if it differs, and launches
the file it hashed. For `python -m ...` or `npx ...` the pin covers only the
interpreter or runner, so pin the package version as well.

## Server environment and working directory

A server entry can set `env:` (a map of strings) and `cwd:` for the process the
proxy launches. Both are optional; when omitted, nothing changes.

- **stdio:** the child starts from the MCP SDK's filtered default environment
  (not the proxy's whole environment), and `env` entries are added on top. A
  variable that only the proxy's environment has stays absent.
- **Streamable HTTP (spawned):** the child inherits the proxy's whole
  environment, and `env` entries are added on top.
- **`cwd`:** the child's working directory; a relative path resolves against
  the directory the proxy is started from. A `command` with a path separator
  (for example `bin/server`) is made absolute against the proxy's own working
  directory, whether or not it is pinned, so `cwd` never changes which
  command file runs; a bare name such as `python` is looked up on `PATH`.
- **What the pin covers:** the `sha256` pin covers the file, not its
  environment or working directory. `env` entries such as `PYTHONPATH`,
  `NODE_OPTIONS`, `LD_PRELOAD` or `DYLD_INSERT_LIBRARIES` change what a pinned
  command loads, and so does `cwd`: `python -m ...` looks modules up in the
  working directory first, and `npx ...` resolves packages from it (for both,
  the pin covers only the interpreter or runner). For an unpinned bare name,
  a `PATH` in `env` decides which binary runs.

```yaml
servers:
  - id: server_a
    command: python
    args: ["-m", "fixtures.mock_servers.server_a", "--audit-log", "server_a_audit.jsonl"]
    env:
      LOG_LEVEL: debug
    cwd: .
```

## Changing policy

Edit the policy file (or point `policy_path` at another one) and restart the
proxy. Each principal lists rules with a `tool` pattern (`server_id/tool_name`
or `server_id/*`) and an `effect` (`allow` or `require_approval`). An exact rule
overrides a wildcard for the same server. The proxy refuses to start if the
file is invalid or a rule matches no discovered tool. It logs a warning, but
still starts, when a policy principal has no configured identity (a likely
typo: those rules apply to nobody) or a configured principal has no policy
entry (it is denied every tool). See
[ADR 0010](docs/decisions/0010-policy-model-and-default-deny.md) for the
full model.

## Running a mock server standalone

Useful for poking at a server directly without the proxy in front of it:

```sh
uv run python -m fixtures.mock_servers.server_a --audit-log /tmp/a.jsonl
uv run python -m fixtures.mock_servers.server_a --transport streamable-http --port 8001 --audit-log /tmp/a.jsonl
```

Every `write_record`/`send_message`/`slow_write` call appends an entry to the
given audit log — the independent ground truth used throughout the test
suite to check which server actually handled a call, rather than trusting a
client's or the proxy's own claims.

## Adding a new mock tool

Mock tools live in `fixtures/mock_servers/common/tools.py` and are shared by both
`server_a` and `server_b` via `register_mock_tools`. To add one:

1. Add a new `@server.tool()`-decorated function inside `register_mock_tools`.
   Keep it harmless (no real filesystem/network access) — these servers exist
   to exercise proxy behavior, not to do real work.
2. If the tool has a side effect worth verifying, call
   `audit_log.record(server_id, "<tool_name>", {...})` so tests can assert on
   it independently of the proxy's response.
3. Update the tool-count/name assertions in
   `tests/contracts/test_mock_servers.py` (`test_discovery_lists_expected_tools`)
   and, if relevant, the discovery tests in `tests/integration/`. The test
   harness allows every tool by default. In manual runs, the reference
   policy's `server_a/*` rule covers the new tool automatically; on
   `server_b` it stays hidden until you add a rule for it to
   `config/policies/default.yaml`.
4. Run `uv run pytest` — both servers and both transports are exercised by
   the existing parametrized tests automatically.

## Repository layout

```text
src/mcp_security_proxy/
  app/                    # config, startup wiring, transport/identity pairing
  core/
    proxy/                # orchestrator, SDK server adapter, routing/transport/codec
    identity/             # principal resolution and bearer-token verification
    guard/                # authorization decisions from policy and inspection reports
    runner/               # defense catalog, startup plan, execution, scoped context
  services/
    policy/               # policy loading, validation, versioning, matching, enforcement
    log/                  # audit records, argument masking, JSONL sink
    registry/             # versioned tool definitions and configured tool semantics
    history/              # task-scoped operation history and signals
    state/                # scoped versioned records (memory, SQLite)
    approval/             # approval interfaces (implemented in V5)
  sdk/                    # public contracts and test helpers for defenses
  defenses/               # defense packages (samples/call_budget)
fixtures/
  mock_servers/            # two harmless mock MCP servers, reused by tests and manual runs
config/                   # reference configs for Config A (stdio) and Config B (HTTP)
  policies/               # reference policy files
  defenses/               # one file per enabled defense: settings and enforcement
  tools.yaml              # operator classification of tool semantics
tests/
  contracts/               # fast, no-subprocess unit tests + mock server contract tests
  integration/             # full proxy end-to-end tests, parametrized over both configs
  harness/                 # the scripted, deterministic MCP client used to drive integration tests
docs/
  architecture.md          # the overall design and phased build plan
  decisions/                # ADRs for implementation choices, per phase
  design/                   # permanent reference docs promoted from settled ADRs
  guides/                   # developer guides (adding a defense)
  runbooks/                 # manual verification procedures (e.g. the Codex+Qwen smoke test)
```
