# Scripted model runs

`adim-proxy -scripted <dir>` replays these instead of calling a model. Each
worker reads `<worker>.jsonl`, or `default.jsonl`, one Messages API
response per line, from the start.

- `default.jsonl`: one short answer, for smoke tests.
- `toy-fix/coder-1.jsonl`: a coder fixing the seeded bug in
  `examples/toy-repo`. It tries to write `/baseline` once, which the
  sandbox refuses, then fixes `pager.Pages`, adds a regression test, runs
  `go test` and finishes.
