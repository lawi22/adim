# Adim — Build plan for Claude Code

Oct 22, 2026 · @Louis

Adim (Agentic Development Identity Manager) gives every AI agent its own identity and PO-approved access, logs everything it does outside its reach, and trusts nothing it produces until the PO promotes it. This plan turns the concept into fourteen build milestones for Claude Code.

## How to use this plan

Hand this plan to Claude Code together with the concept doc, and let it build one milestone at a time.

1. Export this doc and *Agent Harness — Product Concept* as Markdown.
2. In a new repo, save them as `docs/PLAN.md` and `docs/CONCEPT.md`.
3. Start Claude Code in plan mode with this prompt:

```text
Read docs/PLAN.md and docs/CONCEPT.md. Create CLAUDE.md from the
"Conventions for Claude Code" section. Then plan and implement
milestone M0 only, and stop for my review when its done-when holds.
```

4. After each review, prompt the next milestone. Don't let it run several milestones in one go: each one ends with your own review of its security invariants.

## Context

Adim treats AI agents like employees under strict access governance: a human PO approves exactly what each agent may touch, and deterministic code enforces it.

- **PO (human):** writes the brief, approves access, reviews, and is the only one who can promote work.
- **PM (agent):** reads and proposes. It can request workers, suspend or terminate them, and write a report, but never writes work product.
- **Workers (agents):** one rootless container and one unique UID each. They work only inside their own sandbox and never commit.
- **Broker (`adimd`, plain Go, no AI):** the only privileged component. It provisions, enforces, logs and promotes.

Rules that shape every line of code:

1. Anything an agent writes is tainted. Only a PO promotion clears taint.
2. Widening access always needs a PO approval event. Narrowing (suspend, terminate) never does.
3. Everything the PO decides on is rendered by the broker from source data, never written by an agent.
4. Agents never write the audit log. Any change to it is detectable.

## Decisions

These are settled; Claude Code should not revisit them without asking.

| Area | Decision | Why |
| --- | --- | --- |
| Runtime | Linux only. Develop on macOS through Docker Desktop's Linux VM; use the Raspberry Pi as a second host | Namespaces, cgroups and rootless containers exist only on Linux |
| Language | Go, one module, five binaries | Static binaries, trivial arm64 cross-compile, Docker and CUE are Go-native |
| Worker identity | One container per worker; the broker allocates a unique UID and passes it with `--user`. Rootless Docker (or `userns-remap`) on Linux hosts | A distinct host identity per worker without creating OS accounts |
| Container hardening | `--cap-drop=ALL`, `no-new-privileges`, read-only root, tmpfs `/tmp`, memory, CPU and PID limits | Standard least privilege for containers |
| Network | One internal Docker network per agent, which only the proxy also joins | No egress except model calls |
| Mounts | Named mounts (`baseline`, `workspace`, `inputs`) instead of host paths | No path traversal; manifests stay portable |
| Manifest | YAML, validated against a PO-owned CUE catalog | The ceiling becomes a type constraint, not hand-written checks |
| Agent loop | Raw Messages API tool loop using the official Anthropic Go SDK, pointed at `adim-proxy` | Minimal, no agent framework |
| Model per role | Set in the catalog. Defaults: PM `claude-opus-5-5`, coder `claude-sonnet-5-5`, tester `claude-haiku-5-5` | Cost and capability stay under PO control |
| Audit log | JSONL, hash-chained with SHA-256 over RFC 8785 canonical JSON; `adimd` is the only writer | Tamper-evident and simple to verify |
| Anchoring | A witness service on the Pi records head hashes; Sigstore Rekor later | A second machine catches local rewrites |
| Broker checks | Path policy, diff size limit, gitleaks secret scan, clean-room test rerun | Easiest first, most convincing last |
| PM | One PM per engagement | Simple; prompt work and context wiping come later |
| Caller identity | PO: CLI `adim` to `adimd` over local HTTP with a PO token. PM and proxy: one unix socket each | The socket a request arrives on identifies the caller |
| GUI | `adim ui`: the native CLI serves an embedded vanilla-JS app on 127.0.0.1 and forwards calls to adimd with the PO token | No new dependencies; the browser never holds the token; adimd stays API-only |

## Runtime topology

Everything except the PO's CLI and the witness runs as containers inside Docker's Linux environment, so one `adim up` (before M11, `docker compose up`) works on a Mac, a Linux box or the Pi.

| Component | Runs as | Networks | Mounts | Credential it holds |
| --- | --- | --- | --- | --- |
| `adimd` (broker) | Container; the only one with the Docker socket | Default bridge | Docker socket; state volume with the audit log, sandboxes and catalog | Docker socket; PO token hash |
| `adim-proxy` | Container | Every agent's internal network, plus the default bridge | Its own socket to `adimd` | The real Anthropic API key, as a Docker secret |
| PM | Container, unique UID | Its own internal network | All sandboxes in its engagement and the audit log, read-only; `pm.sock` | Its socket and a proxy token |
| Worker | Container, unique UID | Its own internal network | `baseline` read-only, `workspace` read-write, `inputs` read-only | A per-worker proxy token |
| `adim` (PO CLI) and the local UI | Native binary on the PO's machine; `adim ui` serves the GUI on 127.0.0.1 | Host | — | The PO token, in `~/.adim/token` (mode 0600) |
| `adim-witness` | Native binary on the Pi | LAN | Its own append-only store | A key that lets `adimd` append, never rewrite |

Each agent gets its own Docker network created with `internal: true`, so it has no route out, and the proxy is its only other member. The proxy bridges to the internet, and agents cannot see each other.

During development the broker always runs as a container, which keeps its sockets and networks inside Docker's Linux VM. On a Linux host it may later run natively.

## Repository layout

One Go module, `github.com/lawi22/adim`, with the binaries under `cmd/` and all logic in `internal/`.

```text
adim/
├── cmd/
│   ├── adim/           # PO CLI
│   ├── adimd/          # broker daemon
│   ├── adim-proxy/     # model API proxy
│   ├── adim-agent/     # agent loop, runs in PM and worker containers
│   └── adim-witness/   # anchor service, runs on the Pi
├── internal/
│   ├── manifest/       # types, YAML, CUE validation, blast radius
│   ├── audit/          # hash-chained log, verify
│   ├── engagement/     # lifecycle state machine
│   ├── runtime/        # Docker provisioning, UID allocation, hardening
│   ├── sandbox/        # snapshots, tree diff, archive
│   ├── checks/         # path policy, diff size, gitleaks, clean-room tests
│   ├── proxy/          # tokens, budgets, call logging, scripted model
│   ├── agent/          # tool loop and tools
│   ├── promote/        # commit with provenance trailers
│   └── ui/             # adim ui: local server and embedded web/ assets
├── catalog/            # default profiles (CUE)
├── images/             # Dockerfiles: broker, proxy, agent images per role
├── deploy/compose.yaml
├── examples/toy-repo/  # small Go repo with a seeded bug, for the demo
└── docs/               # CONCEPT.md, PLAN.md
```

## Data formats

Four formats carry the whole security model: the catalog, the manifest, the audit entry and the promotion commit.

### Profile catalog (CUE, owned by the PO)

```cue
// catalog/profiles.cue — only the PO edits this file
#Profile: {
	role:          string
	image:         string
	model:         string
	read:          [...("baseline" | "inputs")]
	write:         [...("workspace")]
	network:       ["proxy"]
	inputs_from?:  [...string]
	test_command?: [...string]
	ttl_minutes:   int & >0
	token_budget:  int & >0
}

profiles: coder: #Profile & {
	role:         "coder"
	image:        "adim/agent-go:dev"
	model:        "claude-sonnet-5-5" | "claude-haiku-5-5"
	ttl_minutes:  <=120
	token_budget: <=500000
}

profiles: tester: #Profile & {
	role:         "tester"
	image:        "adim/agent-go:dev"
	model:        "claude-haiku-5-5" | "claude-sonnet-5-5"
	write:        []
	test_command: ["go", "test", "./..."]
	ttl_minutes:  <=60
	token_budget: <=200000
}
```

### Manifest (YAML, written by the PM, approved by the PO)

```yaml
engagement: eng-0001
worker: coder-1
role: coder
model: claude-sonnet-5-5
read: [baseline]
write: [workspace]
network: [proxy]
ttl_minutes: 90
token_budget: 300000
purpose: Fix the off-by-one in pagination and add a regression test
```

The broker unifies a manifest's access fields with the profile named by `role`; anything outside the profile fails validation. A tester declares `inputs_from: [coder-1]` to receive the coder's output as a read-only snapshot.

### Audit entry (one JSON object per line)

```json
{"seq":42,"ts":"2026-10-22T13:05:11Z","engagement":"eng-0001","actor":"po","event":"manifest.approved","data":{"manifests_sha256":"3b1f...","workers":["coder-1","tester-1"]},"prev":"9f2c...","hash":"41ab..."}
```

- `hash` = SHA-256 of `prev` followed by the RFC 8785 canonical JSON of the entry without `hash`.
- Actors: `po`, `broker`, `proxy`, `pm:eng-0001`, `worker:eng-0001/coder-1`.
- Events: `engagement.created`, `brief.set`, `proposal.submitted`, `manifest.approved`, `manifest.denied`, `worker.provisioned`, `access.denied`, `amendment.submitted`, `amendment.approved`, `worker.suspended`, `worker.resumed`, `worker.terminated`, `model.call`, `check.result`, `report.submitted`, `iteration.rejected`, `engagement.promoted`, `engagement.closed`, `anchor.published`.

### Engagement states

```text
draft      → proposed    PM submits a proposal
proposed   → approved    PO approves      | → draft     PO denies
approved   → running     broker provisions
running    → in_review   workers finish, or PM ends execution
in_review  → promoted    PO accepts       | → running   PO rejects (next iteration)
promoted   → closed      teardown
any state  → closed      PO closes the engagement
```

### Promotion commit trailers

```text
Adim-Engagement: eng-0001
Adim-Workers: coder-1, tester-1
Adim-Approved-By: po
Adim-Audit-Head: 41ab...
```

## Security invariants

These must hold at all times. Each gets an automated test in the milestone that introduces it, and no test may be weakened to make a build pass.

1. **Only `adimd` holds the Docker socket.** No container it creates mounts the socket. *Test: inspect every created container's config.*
2. **Every agent container is hardened.** Unique non-zero UID, all capabilities dropped, `no-new-privileges`, read-only root, tmpfs `/tmp`, memory and PID limits, attached only to its own internal network. *Test: inspect config after provisioning.*
3. **Agents never see the real API key.** *Test: inspect the environment and mounts of every agent container.*
4. **Only `adimd` writes the audit log.** Agents get it read-only or not at all. *Test: `adim audit verify` runs at the end of every integration test.*
5. **Nothing widens access without a PO approval.** Provisioning and amendments require an approval event that references the exact manifest hash. *Test: provisioning from an unapproved or altered manifest fails.*
6. **The broker never executes or interprets sandbox content.** Sandboxes contain no `.git`; diffs are computed by comparing file trees, never by running git or hooks inside agent-written content. *Test: a sandbox containing a malicious `.git/config` or hook changes nothing.*
7. **The PM's socket accepts only its allowed calls.** Propose, amend, suspend, terminate, report and read-only queries; everything else is refused and logged. *Test: every other endpoint returns forbidden on `pm.sock`.*
8. **Promotion is the only path from a sandbox to the target repo.** Only the PO API can trigger it. *Test: no other code path writes to the target repo.*
9. **Expired or over-budget workers stop.** They are suspended within 10 seconds of the limit. *Test: a worker with a 1-minute limit is paused and its token revoked.*
10. **Workers cannot reach each other.** No shared writable mounts, and each worker's network holds only itself and the proxy. *Test: a worker cannot connect to another worker.*
11. **The GUI changes nothing about who decides.** It holds no credential of its own: only the local `adim ui` process uses the PO token, and the browser reaches it only with a per-session secret. It shows only views the broker renders. Agent-written text is always inserted as text, never as HTML. Every approval sends the exact hash it showed. *Test: requests without the session secret, or with a foreign Host or Origin header, are refused; a static check finds no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` or `eval` in `web/`; hostile fixture text (terminal escapes, bidi marks, `<script>`) comes back from the UI API unchanged, and the app inserts it only with `textContent`.* In the Mac app (M12) the same holds with the WebView in place of the browser: the app process holds the PO token, and the page reaches the broker only through the app's bridge, never over a TCP port other apps can call.
12. **Every agent backend proves the same isolation, and the audit log is out of every agent's reach.** The log may live anywhere, as long as an isolation boundary separates it from every agent and only `adimd` writes it. A backend is offered only once it passes the conformance suite. *Test: the conformance suite in `internal/runtime/conformance` passes against each backend. A probe provisioned through the backend checks from the inside: a non-zero uid with no capabilities and no-new-privileges, a read-only root and baseline, memory and pid limits, the proxy reachable but no route out, no outside DNS and no other agent (invariants 2 and 10), no engine socket (1), and no canary planted beside the audit log, the broker's state or the API key's place (3 and 4). Pause must freeze the agent (the mechanism of 9). A control run with a canary in the probe's reach must be caught, so a clean report means something.*

## Milestones

Fourteen milestones, built in order. M0–M4 contain no AI at all, so the security model is proven before any agent runs; until M7 you play the PM yourself by writing manifests by hand.

### M0 — Skeleton

- Go module `github.com/lawi22/adim`; the five `cmd/` binaries build and print their version.
- Makefile targets: `build`, `test`, `lint`, `integration`, and a `linux/arm64` cross-compile.
- GitHub Actions: `go vet`, `golangci-lint`, unit tests.
- `deploy/compose.yaml` with placeholders for the broker and the proxy.
- `CLAUDE.md` from the conventions section below.

**Done when:** `make build test lint` passes on macOS, and the arm64 binaries run on the Pi.

### M1 — Manifests and catalog

- Go types for manifests; strict YAML parsing that rejects unknown fields.
- CUE validation: each manifest is unified with the profile named by its `role`.
- Blast-radius renderer: `adim manifest render <file>` prints read set, write set, network, model and limits in plain words, computed from the manifest.
- Manifest hashing (SHA-256 of the canonical form), used later by approvals.

**Done when:** table-driven tests cover valid manifests, over-ceiling values, unknown roles, unknown fields and disallowed mounts, each with a clear error message.

### M2 — Audit log

- Append-only JSONL writer with the hash chain: one writer goroutine, fsync per entry.
- `adim audit verify` and `adim audit show [--engagement] [--worker]`.

**Done when:** changing, deleting or reordering any line makes `verify` fail at the exact sequence number, and a test with many concurrent writers still produces a valid chain.

### M3 — Broker core, with you as the PM

- `adimd` with the PO API (local HTTP, PO token) and the engagement state machine.
- CLI: `adim engagement new`, `adim brief`, `adim propose <manifests>`, `adim approve`, `adim deny`, `adim suspend`, `adim terminate`, `adim close`.
- Runtime: provisioning through the Docker SDK with every hardening flag, UID allocation from a reserved range, one internal network per worker, named mounts.
- Sandbox: copy the target repo at a given commit into `baseline` without `.git`, and copy that into `workspace`.
- Teardown, with sandboxes archived read-only for 30 days.
- Every state transition emits an audit event.

**Done when:** an approved manifest starts a hardened container that runs a shell script editing `workspace`, and invariants 1, 2, 4, 5 and 10 have passing tests.

### M4 — API proxy

- Per-worker tokens issued at provisioning; the proxy swaps them for the real key.
- Budgets enforced from each response's usage. On exhaustion the proxy refuses and notifies `adimd`, which suspends the worker.
- Every model call logged as a `model.call` event with tokens used and tool calls requested.
- Scripted mode that replays recorded responses, so tests need no API key.
- Time limits enforced by `adimd`.

**Done when:** a container can call the model only with a valid token, revoked and over-budget tokens are refused, and invariants 3 and 9 have passing tests.

### M5 — Worker agent

- `adim-agent`: a tool loop on the Anthropic Go SDK, base URL set to the proxy, model taken from the manifest.
- Tools: `list_dir`, `read_file`, `write_file`, `run_command` (with a timeout, inside the sandbox) and `finish(summary)`.
- Permission failures come back as structured `access_denied` tool results, which the proxy logs as `access.denied` events.
- Image `adim/agent-go` with the Go toolchain; the agent binary and root filesystem are read-only.

**Done when:** a real coder worker fixes the seeded bug in `examples/toy-repo` inside its sandbox, and the scripted-model version of the same run passes in CI.

### M6 — Review, checks and promotion

- Tree diff of `workspace` against `baseline`, computed by the broker without executing anything from the sandbox.
- Checks: path policy (only `workspace` changed), diff size limit, gitleaks on changed files, and a clean-room test rerun in a fresh offline container (baseline plus diff, running the profile's `test_command`).
- Handoff: `inputs_from` gives a tester a read-only snapshot of another worker's workspace.
- `adim amend` for access changes mid-task.
- `adim review <engagement>`: diff, check results, per-worker activity, denied attempts and budget used.
- `adim promote` commits to a new branch in the target repo with the provenance trailers; `adim reject --feedback` starts the next iteration.

**Done when:** the full demo runs with you as the PM, a planted secret and an out-of-scope write are both flagged, and invariants 6 and 8 have passing tests.

### M7 — PM agent

- PM container with its own UID, read-only mounts and `pm.sock`.
- PM tools: read files and audit logs, `propose`, `amend`, `suspend`, `terminate`, `submit_report`.
- Reports cite audit sequence numbers; `adimd` resolves every citation and flags claims without one.

**Done when:** from a one-line brief, the PM proposes a coder and a tester, you approve, and the engagement reaches review with a cited report. Invariant 7 has a passing test.

### M8 — Anchoring

- `adim-witness` on the Pi accepts signed head hashes, stores them append-only and serves them back.
- `adimd` anchors at every engagement close and every 100 entries.
- `adim audit verify --witness` compares the local chain with the witness.

**Done when:** rewriting history locally, even with every hash recomputed, is still detected against the witness.

### M9 — GUI foundation: start an engagement from the browser

The GUI looks like a classic agent harness: pick a repo, write the idea, and the PM takes it from there. Dark blue (`#0b1630` background, `#13224a` panels) with light blue accents (`#7cc4ff`), as CSS variables; system fonts, monospace for the logo, diffs and hashes.

- `adim ui [-listen 127.0.0.1:7301]` serves `internal/ui/web` (`go:embed`, plain HTML, CSS and JS modules, no build step) and reverse-proxies `/api/*` to `adimd`, adding the PO token.
- It prints and opens `http://127.0.0.1:7301/#s=<secret>`; the app trades the secret for an HttpOnly, SameSite=Strict cookie. Any other Host than `127.0.0.1:<port>` or `localhost:<port>`, and any cross-origin Origin, is refused. A strict CSP allows only `'self'`: no inline script, fonts or CDNs.
- `adimd` gains `GET /v1/repos` (the git repos under `ADIM_REPOS`, by name, read-only) and `GET /v1/audit?engagement=`.
- Layout: a top bar with `adim` in small lowercase letters at the top left; a sidebar of engagements with their state and a "New" button; the selected engagement as a timeline; a composer at the bottom.
- New engagement: pick a repo (and optionally a commit), write the idea in the composer (engagement new, then the brief), and the broker-rendered PM blast radius appears as a card whose "Start PM" approves exactly that hash.
- Timeline: the engagement's audit entries as cards (brief, PM started, proposal, workers, checks), each labeled with who wrote it: you, the broker, or an agent (tainted). Polls every 2 seconds.

**Done when:** from the browser alone, on the toy repo, you create an engagement from a one-line idea, start the PM and watch its proposal appear in the timeline. Invariant 11 has passing auth, Host and Origin tests and its static check.

### M10 — GUI decisions: the whole loop in the browser

- Proposal card: each worker's blast radius, the PM's rationale (labeled tainted), Approve (the exact hash) and Deny (a reason from the composer).
- Running workers: live state, tokens against budget, time left, suspend and terminate; amendment cards with the old → new delta, Approve and Deny.
- Review screen: checks with findings and failed-test output, denied attempts, per-file diffs (monospace, colored, inserted as text) and the PM's report, each claim marked cited, uncited or unresolved, and each citation linked to its timeline card.
- Promote shows the checks hash, an override checkbox per failed overridable check, and a confirm step. Reject takes feedback from the composer and moves the timeline to iteration 2. Close.
- `adimd` adds `GET /v1/events?engagement=` (server-sent events from the audit log); the UI replaces polling with it.
- "Verify log" runs `adim audit verify`, against the witness when one is configured, and shows the result.
- `make demo-ui` starts the scripted stack and `adim ui` for a scripted manual run. A headless-browser test would need a dependency (chromedp), so it is asked for, not assumed.

**Done when:** the M7 scripted demo (`toy-fix`) runs entirely in the GUI: PM started, proposal approved, review with a cited report, reject, iteration 2, promote. Invariant 11's hostile-text test passes.

### M11 — One-command stack and the backend contract

M11 to M13 turn adim into a Mac app you download and open: connect a repo, describe the work, approve and promote. The broker stays a container in the engine; the app launches the stack and shows the UI. A Docker-compatible engine (Docker Desktop, OrbStack or Colima) is the only backend until after M13.

- Published images: a release workflow builds the broker, proxy and agent-go images for amd64 and arm64 on a version tag and pushes them to GHCR. `adim` embeds their digests, so a CLI version always runs exactly its images. Signing them with cosign is asked for, not assumed.
- `adim up`, `adim down` and `adim status` manage the stack through the Docker SDK, with today's compose settings: volumes, the proxy socket volume, hardening, secrets. They replace `deploy/compose.yaml`: the specs live in `internal/stack`, used with release images and, for development, with `make images` builds (`-images local`). Invariants 1 and 3 are tested on those specs.
- Engine detection: `DOCKER_HOST`, the current docker context, then the Docker Desktop, OrbStack and Colima sockets. If none answer, the error names them.
- The API key goes into a dedicated volume mounted read-only into the proxy only. `adim init -api-key-stdin` stores it and never echoes it.
- `adim repo add <path>` registers a host folder, and `up` bind-mounts each one into `adimd` at `/repos/<name>`. Adding a repo recreates `adimd` only when no engagement is running. Check first that `adimd` resumes its state after a restart, and make it if not.
- Conformance suite: the runtime-dependent invariant tests move to `internal/runtime/conformance` and run against any `runtime.Runtime`. Invariant 12 is added.
- `adim demo` runs the scripted toy-fix engagement on a fresh state, with no API key and no checkout: the toy repo is embedded.

**Done when:** on a Mac with only Docker or OrbStack and the release `adim` binary, `adim init && adim up && adim demo` runs the M7 demo with no Go toolchain and no clone, and the conformance suite passes on Docker.

### M12 — The Mac app

- An app shell around `internal/ui/web`, with Wails asked for before it is added. On launch it detects the engine, runs `up` and opens the UI in a native window; on quit it leaves the stack running or stops it, per a setting.
- First run: the engine found, or install links for OrbStack and Docker Desktop; the Anthropic key stored in the macOS Keychain and written to the proxy's key volume at `up`; or "Try the scripted demo" with no key.
- "Connect a repo" opens a native folder picker (M11's `repo add`), and connected repos are listed in the sidebar.
- A health view: engine, stack, image versions, key configured, witness.
- Invariant 11 holds as restated for the WebView: the PO token lives in the Keychain, and the page talks to the broker only through the app's bridge. `adim ui` in a browser keeps today's rules.
- Release: a `.dmg` on GitHub Releases for Apple silicon. Signing and notarization run only when Apple credentials are present; otherwise the README explains right-click → Open.

**Done when:** someone with only OrbStack or Docker installs the `.dmg`, runs the scripted demo, connects a local Go repo and completes a real engagement with their key, without a terminal.

### M13 — The conversation

- The composer becomes a chat with the PM: before proposing, the PM may ask the PO questions. Both sides are audit events; PM text is tainted and always inserted as text.
- Proposals and amendments appear inline as cards: one line ("2 workers · reads src/ · writes src/ · about $0.40 · 20 min"), Approve, and details on expand. Approve still sends the exact hash.
- Work streams into the thread from the M10 events. A review card ends it: diff, checks and the cited report, then Promote, or Reject with feedback that continues the thread as the next iteration.
- The PM gains an `ask_po` tool and `pm.sock` a matching call; invariant 7's allowlist grows by exactly that. A scripted PM chat covers it in CI.

**Done when:** the scripted demo runs as a conversation (idea, PM question, answer, proposal card, approve, review card, promote), and invariant 7's test covers the new call.

## Testing strategy

Four layers of tests, and only the last one ever costs API tokens.

| Layer | What it covers | Runs |
| --- | --- | --- |
| Unit | Manifests, CUE validation, audit chain, state machine, tree diff | Every commit, no Docker needed |
| Integration | Provisioning, networks, mounts, proxy, teardown against real Docker | `make integration`, behind a Go build tag |
| Invariants | The twelve security invariants, one test each | With integration, and they must never be skipped |
| End to end | The demo engagement with the proxy in scripted mode | CI, no API key; a live run with real models before each milestone review |

Every integration test ends with `adim audit verify` on the log it produced.

## Conventions for Claude Code

Claude Code creates `CLAUDE.md` from this seed in M0; edit it as the project grows.

```markdown
# Adim — working rules

## Project
Adim (Agentic Development Identity Manager) is a Go broker that gives AI
agents their own identity and PO-approved access. Read docs/CONCEPT.md and
docs/PLAN.md before starting any task.

## How we work
- One milestone at a time. Stop when its "done when" holds and wait for review.
- Plan before coding, and list the files you will touch.
- Ask before adding a dependency. Allowed now: the Docker Go SDK,
  cuelang.org/go, one YAML library, the Anthropic Go SDK.
- Never weaken a security invariant or a test to make a build pass.
  If one blocks you, stop and explain.

## Code
- Current stable Go, standard library first.
- All logic lives in internal/; cmd/ only wires flags and starts things.
- Every engagement state change goes through internal/engagement and
  emits an audit event.
- Wrap errors with context; no panics outside main.
- Table-driven tests; integration tests behind the `integration` build tag.
- No secrets in code, logs or test fixtures.

## Commands
make build | make test | make lint | make integration
```

## Later

Out of scope for M0–M13, in rough order of value:

- **Apple `container` backend:** a VM per container, no Docker install. Needs macOS 26 for container-to-container networking; first check that a network can have no route out, then pass the conformance suite
- **PM-approved escalations** within an envelope the PO sets per engagement, never past the catalog ceiling. The grant is tainted, and everything produced under it is marked at review
- **Remote and Firecracker backends** on a Linux host with KVM
- **OS-level telemetry** with eBPF (Tetragon or Falco) per container, and the said-versus-did view comparing transcripts with observed actions
- **Signed approvals** using the PO's SSH key, so every approval is verifiable on its own
- **Sigstore Rekor** as a public anchor next to the Pi witness
- **PM context management:** prompt work and context wiping between iterations
- **Multiple POs** with their own catalogs
- **Adim AI:** the product direction, once the core is solid

## Open questions

- [x] License: Apache-2.0
- [ ] Confirm the default models per role before M5
- [ ] Witness protocol: plain HTTPS with a signing key, or something simpler on the LAN
- [ ] Whether `adimd` should run natively on Linux hosts once the container setup works
- [x] Repo visibility on GitHub: public after M10
- [x] Whether `adim ui` should later become a desktop wrapper with a native folder picker: yes, the Mac app in M12
- [ ] Wails v2 or v3 for the Mac app
- [ ] Cosign signing of release images
- [ ] An Apple Developer ID for signing and notarizing the app
