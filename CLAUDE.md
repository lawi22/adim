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
make build | make test | make lint | make integration | make smoke-linux-arm64

`make integration` needs Docker running. It builds the agent and proxy
images and pulls the pinned gitleaks image (`make images`), and runs the
integration tests in a container that holds the Docker socket, a state
volume and the proxy socket volume, as adimd does; each test starts its
own scripted adim-proxy.

`make demo ADIM_REPOS=<dir>` runs the scripted M6 demo (you as the PM)
against the compose stack, after `adim init` and `make demo-repo
ADIM_REPOS=<dir>`; `make demo-pm` runs the M7 demo with the PM agent, on
a fresh stack.

`make witness` runs adim-witness on this machine (standing in for the
Pi); add deploy/compose.witness.yaml to the stack to anchor the audit log
to it, and check with `adim audit verify -witness http://127.0.0.1:7400`.

`adim ui` serves the GUI (internal/ui/web: plain JS modules, no build;
build every node with dom.js `el`, never from markup). `make browser`
runs it in headless Chrome against an in-process adimd; `make
demo-ui-check` clicks the scripted M7 demo through it on a fresh stack.
