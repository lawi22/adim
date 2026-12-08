# adim

**Agentic Development Identity Manager.** Gives each AI agent its own identity and only the access a human approved. Everything an agent does is logged where the agent can't touch it, and nothing it produces is trusted until a human promotes it.

Most agent tooling keeps agents in line with instructions in a prompt. adim keeps them in line with real OS identities, sandboxes, least privilege and a tamper-evident audit trail, the way an organization governs its employees.

## How it works

A human **product owner (PO)** writes a brief. A **PM agent** proposes a staffing plan: one manifest per worker, saying what it may read and write, its model, its token budget and its time limit. The PO sees each worker's blast radius, rendered by the broker from the manifest, and approves the exact manifest hash. **Worker agents** then run in hardened, isolated containers. The **broker** diffs their output, runs checks, and shows the PO a review. Only the PO can promote the change into the target repo.

```text
 PO ── adim CLI / adim ui ──► adimd (broker, no AI, the only privileged process)
                                │  provisions · enforces · logs · promotes
                                ├──► PM container      (read-only, pm.sock)
                                ├──► worker containers (one UID and one internal network each)
                                │          │
                                │          ▼
                                │     adim-proxy ──► Anthropic API (holds the only real key)
                                │
                                └──► hash-chained audit log ──► adim-witness (on a second machine)
```

| Binary | Role |
| --- | --- |
| `adimd` | Broker: engagement state machine, Docker provisioning, checks, audit log, promotion |
| `adim` | PO CLI, plus `adim ui`, a local browser GUI |
| `adim-proxy` | Swaps per-worker tokens for the real API key, enforces budgets, logs every model call |
| `adim-agent` | Tool loop on the Anthropic Go SDK, run by the PM and the workers |
| `adim-witness` | Records audit-log head hashes on another host, so local rewrites are detectable |

## Security invariants

Each one has an automated test, listed in full in [docs/PLAN.md](docs/PLAN.md#security-invariants):

- Only the broker holds the Docker socket. Every agent container runs with a unique UID, all capabilities dropped, `no-new-privileges`, a read-only root, and resource limits.
- Agents never see the real API key, and they can't reach each other or the internet beyond the proxy.
- Nothing widens access without a PO approval that references the exact manifest hash. Narrowing (suspend, terminate) needs no approval.
- Only the broker writes the audit log: JSONL, hash-chained over RFC 8785 canonical JSON, anchored to an external witness.
- The broker never executes sandbox content. Diffs are computed by comparing file trees, never by running git inside agent-written content.
- Before review, changes go through path policy, a diff size limit, a gitleaks secret scan and a clean-room test rerun.
- Agent-written text is always labeled as tainted. The GUI inserts it only as text, and it holds no credential of its own.

## Quickstart

You need a Docker-compatible engine: Docker Desktop, OrbStack or Colima. `adim` finds it by itself. The scripted demo replays recorded model responses, so it needs no API key.

### Download

Pick your build from the [releases page](https://github.com/lawi22/adim/releases): `adim_darwin_arm64` (Apple silicon), `adim_darwin_amd64` (Intel Mac), `adim_linux_arm64` or `adim_linux_amd64`. The current release is a pre-release, v0.1.0-rc.2. On an Apple silicon Mac:

```sh
curl -fsSLO https://github.com/lawi22/adim/releases/download/v0.1.0-rc.2/adim_darwin_arm64.tar.gz
tar xzf adim_darwin_arm64.tar.gz
./adim demo    # pulls adim's images, starts the scripted demo and its GUI; open the printed link
./adim down    # when you're done
```

Each release lists the exact image digests it runs, and `SHA256SUMS` lets you check the archive (`shasum -a 256 -c SHA256SUMS --ignore-missing`). The binary isn't signed yet. `curl` downloads aren't flagged by macOS, but if you download it in a browser, macOS blocks it on first run. Allow it in System Settings → Privacy & Security, or run `xattr -d com.apple.quarantine adim`.

For real work, store your Anthropic key once, connect your repos, and start the stack:

```sh
pbpaste | ./adim init -api-key-stdin   # PO token and local state in ~/.adim; the key is never echoed
./adim repo add ~/code/myrepo
./adim up
./adim ui
```

### From source

Needs Go as well. `-images local` runs the images `make images` builds instead of the released ones.

```sh
make build images
bin/adim demo -images local
bin/adim down
```

Other targets: `make demo` (you act as the PM, from the CLI), `make demo-pm` (the PM agent from the CLI), `make integration` (Docker integration tests, including the backend conformance suite), and `make witness` (a local witness).

## Status

Milestones M0–M10 from the [build plan](docs/PLAN.md) are done, from the skeleton to the full brief → proposal → review → promote loop in the GUI. M11, a downloadable `adim` that runs it all with one command, is out as a release candidate. Next are a Mac app (M12) and a chat with the PM (M13). Ideas for later include eBPF telemetry comparing what agents said with what they did, signed approvals, and Sigstore Rekor anchoring.

## How it was built

I wrote the [concept](docs/CONCEPT.md) and the [milestone plan](docs/PLAN.md) myself, then built the project milestone by milestone with Claude Code, reviewing each one against its security invariants before starting the next. [CLAUDE.md](CLAUDE.md) holds the working rules the agent followed. It's a small-scale example of the same idea adim enforces: the agent does the work, and a human keeps the decisions.

## License

[Apache-2.0](LICENSE)
