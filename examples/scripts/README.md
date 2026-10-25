# Scripted model runs

`adim-proxy -scripted <dir>` replays these instead of calling a model. Each
worker reads `<worker>.jsonl`, or `default.jsonl`, one Messages API
response per line, from the start.

- `default.jsonl`: one short answer, for smoke tests.
- `toy-fix/`: the demo engagement on `examples/toy-repo` (`make demo`).
  - `coder-1.jsonl`: iteration 1 tries to write `/baseline` once, which the
    sandbox refuses, then fixes `pager.Pages`, adds a regression test,
    plants a fake API key in `pager/config.go` for the secret scan to
    flag, runs `go test` and finishes. Iteration 2, after the PO rejects,
    deletes `pager/config.go`, reruns the tests and finishes.
  - `tester-1.jsonl`: in each iteration, lists coder-1's snapshot under
    `/inputs`, runs `go vet` and `go test` on it, and finishes.
