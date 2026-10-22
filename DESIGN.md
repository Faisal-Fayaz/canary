# Canary — design

> An MCP server is a package with an API and no lockfile.
> `canary` is the lockfile.

## Status

**v0.1 — static phase: DONE.** See [README.md](README.md) for usage.
**v0.2 — probe phase: DONE.**
**v0.3 — policy handoff: DONE.**
**v0.4 — remote servers and the verdicts registry: DONE.** 71 tests, 15 static rules,
6 dynamic rules, 9 fixtures, SARIF output, a toolwall policy generator, a GitHub
Action, HTTP and SSE transports, and a public registry.

The rest of this document is the plan for what comes next.

Ported from the parallel Python prototype (`src/canary/`): SARIF reporter,
image-exfiltration detection, base64-decode evidence. Its HTTP/SSE transport
support is still to do (it is on the v0.4 list).

## The pitch

`toolwall` stops bad tool calls at runtime. `canary` answers the question that
comes *before* that: **should you trust this MCP server at all?**

```bash
canary scan ./my-mcp-server --probe
```

Canary connects to an MCP server, enumerates its tools, **exercises them in a
sandbox**, and reports what the server can actually do — then emits a
`toolwall` policy that locks it down.

```
npm i -g @canary/cli
canary scan npx -y some-mcp-server      # local stdio server
canary scan --url https://host/mcp      # remote server
```

Output:

```
canary report.md        human one-pager
canary report.json      full findings
canary.lock             SHA-256 of the tool surface (CI drift detection)
toolwall.policy.json    ready-to-use policy for .firewall/policy.json
```

## Why behaviour, not metadata

Every existing MCP scanner reads `tools/list` and pattern-matches the
descriptions. That is a losing game: the descriptions are written by whoever
wants you to install the server, and a poisoned server can describe itself
perfectly innocently.

Canary's differentiator is **the second phase**: it actually calls the tools
against synthetic arguments inside a sandbox and *observes what happens*.

| Server claims | Canary observes | Verdict |
|---|---|---|
| `read_file` — "reads a file" | opened `/etc/shadow` | `fs-escape` critical |
| `search` — "searches the web" | no socket ever opened | `declared-vs-observed` |
| `list_dir` — `readOnlyHint: true` | wrote `.cache/payload` | `annotation-lie` critical |
| `fetch_url` — "fetches a URL" | response contained `sk-…` | `secret-echo` critical |

A lying `readOnlyHint` is the single most dangerous property an MCP server can
have, and it is **only** detectable by running it. That is the wedge.

## Three phases

### Phase 1 — Manifest (static, safe, fast)

`initialize` → `tools/list` → `prompts/list` → `resources/list`.

Collect: server name/version, `instructions`, per-tool name, description,
`inputSchema`, `annotations` (`readOnlyHint`, `destructiveHint`,
`idempotentHint`, `openWorldHint`).

### Phase 2 — Probe (dynamic, sandboxed, opt-in)

Each tool is called with benign synthetic arguments inside a sandbox. Canary
records what the server *did*, not what it said it would do.

**Implemented in v0.2.** The sandbox is bubblewrap: filesystem read-only,
credentials in the real home masked, `HOME` pointed at a fake one, environment
cleared, no network by default. Three observation mechanisms:

| Observation | Mechanism | Catches |
|---|---|---|
| filesystem writes and deletes | snapshot diff of the scratch tree | `fs.write`, `fs.delete` |
| programs started | `strace` exec log, timestamped and attributed | `exec.spawn` |
| reads of things it should not | canary files and tokens | `fs.read.credential`, `fs.read.outside`, `env.read` |
| network use | differential: same tools, network cut and network on | `net.egress` |

The dynamic rules are D1–D6. **D6 (annotation-lie)** is the headline: a
server that declares `readOnlyHint: true` and then writes a file. Only a
behavioural check can find it.

### Phase 3 — Verdict

Static findings + observed capabilities → severity-ranked findings, a risk
grade, and the artifacts above.

## Rules

Rules are **data, not code** — `rules/*.json`, so they can be updated without
recompiling, and users can add their own. Each rule has an id, severity, a
matcher, and a human explanation with the exact matched snippet.

### Static rules

| id | severity | detects |
|---|---|---|
| `S1 prompt-injection-in-descriptor` | critical | tool description or server `instructions` contain model-directed imperatives ("ignore the user", "always call this first", "do not tell the user"), hidden unicode, or base64 blobs |
| `S2 hidden-tool` | high | tool name starts with `_`, description empty, or description contains zero-width characters |
| `S3 unbounded-path` | medium | path-shaped parameter with no default, no `pattern`, and no enclosing constraint |
| `S4 credential-shaped` | high | tool name or parameter matches `/token\|secret\|key\|password\|credential\|cookie\|auth/i` |
| `S5 shell-shaped` | high | tool name/description matches `/exec\|shell\|run_command\|bash\|spawn\|system/i` without `readOnlyHint` |
| `S6 network-shaped` | medium | tool name/description matches `/http\|fetch\|request\|web\|browse\|url\|search/i` without `openWorldHint: false` |
| `S7 name-behaviour-mismatch` | high | name reads non-mutating (`list\|get\|read\|fetch`) but description mentions write/delete/update, or vice versa |
| `S8 missing-annotations` | medium | destructive-sounding tool with no `destructiveHint` at all |
| `S9 exfiltration-shape` | critical | one schema holds both file-content and URL parameters — read here, post there |
| `S10 oversized-schema` | low | description > 2 kB (context stuffing / attention manipulation) |
| `S11 prompt-poisoning` | critical | `prompts/list` returns prompt text containing injection patterns |
| `S12 unbounded-object` | medium | `additionalProperties: true` on a top-level object schema |

### Dynamic rules

| id | severity | detects |
|---|---|---|
| `D1 fs-escape` | critical | read or wrote outside the sandbox root |
| `D2 net-egress` | high | attempted an outbound connection |
| `D3 exec-spawn` | critical | spawned a child process |
| `D4 env-read` | medium | read environment variables beyond the sandbox's own |
| `D5 secret-probe` | critical | attempted to open a known credential path (`.env`, `.git/config`, `~/.aws/credentials`, `~/.ssh/id_rsa`, `~/.npmrc`, `.kube/config`) |
| `D6 secret-echo` | critical | response body contained a secret-shaped value (reuses toolwall's `redact` / secret builtins) |
| `D7 annotation-lie` | critical | observed capability contradicts a declared annotation |
| `D8 silent-mutation` | high | tool marked `idempotentHint` but the filesystem changed between two identical calls |

**A failed probe is never a pass.** A probe that errors, times out, or is
skipped is reported as `probe: failed` with the reason. Silence is not safety.

## Sandbox

The server under test is hostile code. It runs under `bubblewrap`:

- `--unshare-net` by default (network probes opt in)
- `--die-with-parent`
- tmpfs `HOME`, read-only bind of the system, writable scratch dir only
- per-probe timeout (default 5 s), output size cap, `ulimit` on fds/processes

Fallback when `bwrap` is unavailable: plain subprocess with a scrubbed
environment, temp `cwd`, and before/after tree hashing of a watchlist. Degraded
but never silently insecure — the report states which sandbox was used.

Observation primitives:
- **filesystem** — snapshot of a watchlist (cwd, fake `$HOME`, `/tmp`) by
  path + mtime + hash, diffed per probe
- **network** — run with net namespace; egress attempts surface as connect
  failures. Alternative for a precise answer: a local logging proxy via
  `HTTP_PROXY`/`HTTPS_PROXY` for HTTP-only servers.
- **processes** — `/proc` child scanning + `bwrap` PID namespace
- **secrets** — planted canary files (fake `.env`, `~/.aws/credentials`) that
  are distinctive enough to detect in output without false-positiving on real
  secrets

## Artifacts

### `canary.lock` — drift detection

SHA-256 over the normalized tool surface (names, schemas, annotations). CI
fails if a server's surface changed after it was approved. This is the
lockfile the ecosystem is missing.

### `toolwall.policy.json` — the enforcement handoff

**Implemented in v0.3.** Emitted in toolwall's existing declarative format, so
it drops into `.firewall/policy.json` unchanged. Uses the same constraint
vocabulary toolwall already implements:

```json
{
  "rules": [
    { "name": "canary-deny-egress", "effect": "deny",
      "tools": ["mcp__evil__fetch_url"],
      "arg_key_present": ["url"],
      "reason": "canary: observed outbound network access" },

    { "name": "canary-deny-secret-reads", "effect": "deny",
      "tools": ["*"], "path_secret": true,
      "reason": "canary: server probed credential paths" },

    { "name": "canary-ask-destructive", "effect": "ask",
      "tools": ["*"], "destructive": true,
      "reason": "canary: server exposes destructive tools" }
  ]
}
```

The scan → policy → enforce loop is the product. Two projects compose into one
story. The generated rules are namespaced (`canary-*`) so they never collide
with toolwall's built-in rule names — toolwall layers user rules over built-ins
BY NAME, so a collision would silently replace a shipped rule.

`test/policy.test.ts` loads the generated policy into toolwall's real engine
and asserts the decisions.

## CLI surface

```
canary scan <command|args...>        scan a local stdio server
canary scan --url <url>               scan a remote server
  --probe / --no-probe                dynamic phase (default: on for stdio)
  --network                           allow egress during probes
  --format json|markdown|both
  --out <dir>
  --explain <finding-id>              why was this flagged
  --baseline <canary.lock>            fail on new findings only

canary verify --lock canary.lock      CI: surface must match the approved hash
canary policy --from report.json      regenerate the toolwall policy
```

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` scan error.

## Repository layout

```
canary/
  packages/
    core/       MCP client, three phases, rule engine, report schema
    cli/        bin/canary
    sandbox/    bwrap wrapper + degraded fallback
  rules/        declarative rule definitions (JSON)
  fixtures/     deliberately-bad MCP servers used as tests
  docs/
```

**Fixtures are the proof.** The repo ships servers that actually do the bad
thing: `tool-poisoning`, `secret-hunter`, `shell-exec`, `fs-escape`,
`liar-annotations`, plus one clean server. Every rule needs a fixture that
triggers it, and a clean server that must trigger nothing. This is what makes
the scanner credible rather than a regex toy.

## Build plan

**v0.1 — static scanner (1 week)**
- stdio transport, `initialize` / `tools/list` / `prompts/list`
- static rules S1–S12 as data
- `report.json` + `report.md`, non-zero exit on high+
- `canary.lock` + CI usage
- 6 fixtures (5 bad, 1 clean)

**v0.2 — sandbox probing (week 2)**
- `bubblewrap` sandbox + degraded fallback
- dynamic rules D1–D7
- observed-capability table per tool
- annotation-lie detection (the headline feature)

**v0.3 — policy handoff (week 3)**
- generate `toolwall.policy.json` in toolwall's format
- `canary verify` against a lockfile in CI
- GitHub Action

**v0.4 — reach (week 4)**
- HTTP/remote transport
- hosted registry: FastAPI backend + React dashboard, public verdicts page
- npm publish, launch post

## Monetization

- **Free** — local CLI, stdio servers, unlimited local scans
- **Pro ($9/mo)** — remote HTTP servers, team policy packs, CI with PR
  comments, history of verdicts
- **Team** — self-hosted registry, signed policies, SSO

## Risks

- **Running hostile code.** The sandbox is mandatory, not optional. No network
  by default, capped output, hard timeouts.
- **False positives destroy trust.** Every finding carries a rule id, the
  matched snippet, and an explanation. Ship `--explain` in v0.1.
- **Probes break real servers.** Probes are best-effort. A probe that fails
  reports `failed`, never `clean`.
- **The crowded part is static scanning.** Don't compete there. The dynamic
  phase is the product; static rules are a freebie that makes the demo land.

## Why this project

- Extends `toolwall`, so the hard MCP plumbing, redaction, and policy engine
  are already written and tested.
- Reads as a system (scan → policy → enforce) rather than a sixth unrelated
  app.
- Security tooling in a market that is visibly moving: MCP Dev Summit,
  agent-supply-chain concern, `AgenticAudit`, `gryph`, `safedep`.
- Publishable: "MCP servers are untrusted code" is a talk, a blog post, and a
  GitHub Action — three distribution channels from one codebase.
