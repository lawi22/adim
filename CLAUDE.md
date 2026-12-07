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

`adim up` runs the stack (adimd and adim-proxy) on whichever engine
internal/engine finds; internal/stack holds its container specs and
their security settings, so change those there, never by hand. `adim up
-images local` runs what `make images` built; `adim down` stops it and
keeps the volumes. Connected repos come from `adim repo add`.

`make integration` needs Docker running. It builds the broker, agent and
proxy images and pulls the pinned gitleaks image (`make images`), and
runs the integration tests in a container that holds the Docker socket, a
state volume and the proxy socket volume, as adimd does; each test starts
its own scripted adim-proxy. The stack tests use the demo stack's
volumes and skip if a stack is already running. The conformance suite
(internal/runtime/conformance, invariant 12) runs a probe inside agents
from any runtime.Runtime; a new backend must pass it before it is
offered.

`adim demo` starts the scripted demo on its own volumes (never the real
stack's): it removes any earlier demo, commits the toy repo (shipped in
the broker image) into $ADIM_HOME/demo, and serves the UI. `make demo`
runs the M6 demo on it from the CLI (you as the PM), `make demo-pm` the
M7 demo with the PM agent.

`make witness` runs adim-witness on this machine (standing in for the
Pi); `adim up -witness http://host.docker.internal:7400` anchors the
audit log to it, and `adim audit verify -witness http://127.0.0.1:7400`
checks it.

`adim ui` serves the GUI (internal/ui/web: plain JS modules, no build;
build every node with dom.js `el`, never from markup). `make browser`
runs it in headless Chrome against an in-process adimd; `make
demo-ui-check` clicks the scripted M7 demo through `adim demo`.
