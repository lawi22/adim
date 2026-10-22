# Agent Harness — Product Concept

Oct 22, 2026 · @Louis

## Summary

The harness lets a human product owner (PO) hand work to AI agents the way an organization hands work to employees. Each agent gets its own account with access the PO approved, every action is logged by something the agent cannot touch, and nothing an agent produces is trusted until the PO promotes it.

The thesis: agents make everything they can reach non-deterministic. Instead of trusting prompts to keep agents in line, the harness bounds that non-determinism with real operating-system identities, quarantine and a deterministic audit trail.

It is a personal side project at the intersection of agentic engineering, IAM and cybersecurity. Working name not yet chosen.

## Core principles

1. **Non-determinism spreads.** Everything an agent account can write becomes non-deterministic (tainted). Everything it can read counts as exposed.
2. **Only the PO clears taint.** Agent output stays tainted until the PO promotes it, including the PM's own acceptance.
3. **Separation of duties.** The PM plans and reviews but cannot produce work. Workers produce work but cannot ship it. Only the PO ships.
4. **Least privilege, enforced by the OS.** Access is set by real accounts and sandboxes, not by instructions in a prompt. Each worker gets a fresh account per engagement and no standing access.
5. **Widening needs approval; narrowing never does.** Granting or extending access always goes through the PO. Suspending or terminating a worker can happen immediately.
6. **Deterministic oversight.** Everything the PO decides on is rendered by plain code from source data, not written by an agent.
7. **Logs are written by something the agent isn't.** No agent can change a log, and any change to a log is detectable.

## Key concepts

| Term | Meaning |
| --- | --- |
| Engagement | One unit of work, from brief to teardown. Every account, sandbox and log entry belongs to exactly one engagement. |
| Brief | The PO's statement of what should be done. |
| Proposal | The PM's staffing plan: one manifest per worker, plus a written rationale. |
| Manifest | The binding, machine-readable access spec for one worker: readable paths, writable paths, network, tools, time limit, token budget. |
| Profile catalog | PO-owned templates that manifests are built from. They set the ceiling no manifest can exceed. |
| Worker account | The OS identity created for one worker in one engagement. Never reused. |
| Sandbox | The isolated workspace a worker operates in, started from a baseline snapshot. |
| Broker | The deterministic, non-AI program that provisions, enforces, logs and promotes. The only privileged component. |
| API proxy | Holds the model API key and issues revocable per-worker tokens with budgets. |
| Audit log | Append-only, hash-chained record written by the broker, the proxy and the OS. |
| Taint | The project's name for non-determinism: the mark on anything an agent wrote or influenced. |
| Blast radius | A manifest's read set and write set, computed by the broker and shown to the PO before approval. |
| Amendment | A request to change a running worker's access. Needs PO approval. |
| Iteration | One round of execution and review inside an engagement. A PO rejection starts the next one. |
| Promotion | The PO accepting work: the broker exports the change and the taint is cleared. |

## Actors and roles

Five components take part, and the only one with OS privileges is the broker, which contains no AI.

| Actor | What it is | Can | Cannot |
| --- | --- | --- | --- |
| PO | Human (you) | Write briefs; own the profile catalog; approve or deny proposals and amendments; read every audit log; promote, reject, extend or close engagements | Delegate taint clearing to any agent |
| PM | Agent; one per engagement, with its own read-only account | Read the brief, the baseline, worker sandboxes and worker logs; submit proposals and amendments; suspend or terminate workers; write the report | Write to any workspace; provision accounts; approve its own requests; change any log; clear taint |
| Worker | Agent; one OS account each | Read and write exactly what its manifest grants, inside its own sandbox; call the model through the proxy | Commit or export anything; reach other workers; reach the network beyond the proxy; see the API key; change any log; request access directly |
| Broker | Deterministic program, no AI | Create, suspend and delete accounts and sandboxes; enforce the catalog ceiling; write the audit log; render PO views; export promoted changes | Grant anything a PO-approved manifest does not contain |
| API proxy | Deterministic program, no AI | Hold the API key; issue per-worker tokens; enforce token budgets; log every model call | Serve a revoked or expired token |

The PM's power is deliberately lopsided: it can stop work on its own, but it can only ask for work to start.

## Workflow

An engagement runs in nine steps, and three of them belong to the PO alone: the brief, the approval and the final decision.

&#91;embedded content: engagement workflow · 9 steps, 2 loops, 1 side path\]

A denied proposal goes back to the PM, rejected work goes back to the same workers, and any new access mid-task needs an amendment the PO approves.

Rules that hold at every step:

- A worker exists only between provisioning and teardown. Nothing it does outlives the engagement except its log and, if promoted, its diff.
- Every proposal, approval, amendment, suspension, rejection and promotion is a broker event in the audit log.
- The PM's report is always shown next to the broker's deterministic view, never instead of it.
- Work moves between workers only through the broker, as a read-only snapshot. Workers never touch each other directly.

## How it maps to employees and access

Every concept in the harness has a workplace counterpart, and that is the point: agents get the same access governance an organization applies to people.

| In a workplace | In the harness |
| --- | --- |
| Product owner who sets direction and signs off | PO (you) |
| Project manager who plans, staffs and reviews but doesn't ship | PM agent |
| Employees and contractors | Workers |
| IT and IAM team that provisions accounts | Broker |
| Headcount request with role descriptions | Proposal |
| Role catalog and job descriptions | Profile catalog |
| Access request approved by a manager | Manifest approved by the PO |
| Onboarding (joiner) | Provisioning |
| Role change (mover) | Amendment |
| Offboarding (leaver) | Teardown |
| Fixed-term contract with a budget | Time limit and token budget |
| Separation of duties | PM cannot write; workers cannot commit |
| Maker-checker (four eyes) | Worker makes, PO checks |
| Change approval before production | Promotion |
| Badge logs and system logs | Broker, proxy and OS audit log |
| Status report or timesheet | PM report (self-reported, tainted) |
| Access review | Blast-radius view before the PO signs |
| Personnel records kept after someone leaves | Audit log retained after teardown |

### Where the analogy breaks

- **Anything can manipulate an agent.** Every file or page it reads can carry instructions (prompt injection). It is like an employee who obeys any note left on their desk, so access limits must hold even when the agent is fooled.
- **Agents carry no accountability.** An agent cannot be held responsible, so accountability for every promoted change rests with the PO. That is why only the PO clears taint.
- **Everything read leaves the building.** An agent's read set is sent to the model provider as a matter of course, which no employee does.
- **Same task, different behavior.** Two runs with identical access can act differently, so the PO approves a blast radius, not a predicted outcome.
- **Zero standing access becomes practical.** A fresh account per task is unrealistic for people but trivial for agents. The harness can enforce the IAM ideal that organizations only approximate.
- **Speed outruns review.** Agents take hundreds of actions an hour, so the PO reviews outcomes and audit summaries rather than each action.

## Decisions on edge cases

Four lifecycle cases are settled as follows, each mirroring how a well-run organization handles the same situation with people.

### Mid-task scope creep (mover)

- The OS or broker blocks the action and logs it as a denied attempt.
- The worker pauses and reports to the PM. It cannot ask for access itself.
- The PM files an amendment: a delta against the current manifest, with a rationale and a re-rendered blast radius.
- If the PO approves, the broker applies the delta to the same account. If not, the worker continues within its existing access or is terminated.
- Denied attempts are listed in the PO view. A cluster of them signals either a poor manifest or an injection attempt.

### Rejection loop

- The PO rejects with written feedback. The engagement stays open, and the same workers continue in the same sandboxes as the next iteration.
- If the feedback needs different access, the PM files an amendment first.
- Each iteration gets its own segment in the audit log, and promotion takes the final sandbox state.
- The PO can close the engagement instead of iterating.

### Expiry

- Every manifest carries a wall-clock limit and a token budget, enforced by the broker and the proxy.
- When either runs out, the worker is suspended, not deleted: processes frozen, token revoked, sandbox kept.
- The PO either extends, which is logged as an amendment, or closes the engagement. Nothing renews automatically.

### Retention

- When an engagement closes, promoted or abandoned, all its accounts and tokens are revoked at once.
- Sandboxes are archived read-only for 30 days by default, then destroyed.
- Audit logs, manifests, approvals and reports are kept indefinitely.
- Logical identities such as `eng-0042/coder-1` are never reused. OS user IDs may be recycled, so the log records both.

## Trust and taint model

Trust follows one line: plain code is trusted, agents are not, and only the PO moves anything across.

&#91;embedded content: trust zones · 2 bands, 7 components\]

The only arrows out of the agent band are requests to the broker and model calls through the proxy; privilege flows only from the PO, through the broker.

Taint rules:

1. Anything an agent account writes is tainted, including files, proposals, reports and transcripts.
2. Taint propagates. Output from any process that reads tainted input is tainted, even if that process is deterministic, so tests a worker runs inside its sandbox are evidence, not proof.
3. Checks the broker runs on a snapshot outside the sandbox are deterministic evidence for the PO. They inform the decision but do not clear taint.
4. Taint clears only when the PO promotes. The promoted change carries its provenance: engagement, workers and the PO's approval.
5. Everything in an agent's read set counts as disclosed to the model provider, so the read set is part of the blast radius the PO approves.

## Audit design

The audit trail is trustworthy because no agent writes it: every entry comes from the broker, the API proxy or the operating system.

| Source | Records | Trust |
| --- | --- | --- |
| Broker | Proposals, approvals, provisioning, amendments, suspensions, terminations, rejections, promotions | Deterministic |
| API proxy | Every model call per worker: tokens used, tool calls requested, budget left | Deterministic |
| Operating system (auditd or eBPF) | Process launches, file reads and writes, network attempts, denied actions | Deterministic |
| Agent transcripts | What each agent said and planned | Self-reported, tainted |

**Tamper evidence.** Entries are append-only, owned by the broker's account, and each one includes the hash of the one before. The latest hash is copied periodically to a location the PO controls. The guarantee: agents cannot change the log, and any change by anyone is detectable. Root on the host could still alter it, so the log is tamper-evident rather than tamper-proof.

**Who sees what.**

- The PM reads the logs of workers in its own engagement, read-only.
- The PO reads everything, through a view the broker renders: each sandbox's diff against its snapshot, commands run, files read, network calls, denied attempts and budget used.
- The PM's report must cite a log entry ID for each claim. The broker checks that every citation resolves and flags claims without one.

**Said versus did.** Transcripts record what an agent claims it did; the OS log records what it actually did. Showing the two side by side lets the PO spot gaps between claim and action.

## Threat model

The harness assumes any agent can be fooled or wrong at any moment, and limits what follows from that.

| Threat | Mitigation | Remaining risk |
| --- | --- | --- |
| Prompt injection into a worker from code, docs or web content | OS-enforced access, proxy-only network, quarantine until promotion | Subtly bad code inside the sandbox; PO review is the backstop |
| Injection reaching the PM through worker output or logs | PM cannot write or provision; the PO decides from broker-rendered views | A misleading report, offset by citations shown next to the raw view |
| A proposal that hides broad access behind mild wording | The broker renders the blast radius from the manifest itself | A PO who approves without reading it |
| Privilege escalation by spawning workers | Only the broker provisions, within the PO's catalog ceiling | Bugs in the broker, which is why it stays small |
| Data exfiltration | No network except the proxy; per-worker egress rules | The read set reaches the model provider by design |
| Audit tampering | Logs written outside agent accounts; append-only, hash-chained, anchored | Host root can still alter them; detection only |
| API key theft | Key held only by the proxy; revocable per-worker tokens | A token can be misused until it expires or is revoked |
| Runaway cost or resource use | Time limits, token budgets, cgroup limits | Low |
| Workers colluding | No shared writable paths, no network or IPC between workers | Coordination through the PM, which has no write access |

Out of scope for now: a compromised host or root account, kernel-level escapes, a malicious PO, and compromise of the model provider.

## MVP scope and build order

The MVP runs one engagement end to end on a single Linux host: a PO brief, a PM proposal, two workers, an audit trail and a promotion.

**Demo engagement.** Fix a bug in a small repo. The PM requests two workers:

- a coder that reads the repo, writes only its own sandbox and reaches only the proxy
- a tester that receives the coder's output as a read-only snapshot from the broker, runs the tests and writes nothing

The PO then sees the diff, the taint map and a verifiable audit trail, and promotes.

**Build order.** The deterministic skeleton comes first, so the security model can be tested with no AI in the loop:

1. Manifest schema and profile catalog
2. Broker: provision, suspend, terminate, enforce the catalog ceiling
3. Audit log: append-only and hash-chained, written by the broker
4. PO command line: render a blast radius, approve, read the audit view, promote
5. API proxy: per-worker tokens and budgets
6. Worker loop: a minimal tool loop on the model API, running inside a sandbox
7. PM agent: read-only tools plus the broker's request interface
8. OS-level logging (auditd or eBPF) and the said-versus-did view

Until step 7, you play the PM yourself by writing manifests by hand.

**Non-goals for the MVP.**

- Native Windows or multiple hosts
- A web interface (command line first)
- Direct communication between workers
- Agent memory across engagements
- More than one PO
- Tamper-proof logs (tamper-evident is the target)

## Open questions

These are left for the Claude Code planning session:

- [ ] Worker identity: `systemd-run` with `DynamicUser=yes`, or one rootless Podman container per worker?
- [ ] Broker language: Python or Go?
- [ ] Manifest format, and how paths, network and tools are expressed in it
- [ ] One PM per engagement (the current default), or a long-lived PM?
- [ ] Where the hash-chain head is anchored
- [ ] Which broker-side deterministic checks (tests, lint, diff limits) belong in the MVP
- [ ] Model choice per role, such as a cheaper model for workers
- [ ] A working name
