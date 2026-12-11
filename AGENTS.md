# AGENTS.md

Start with [lode/lode-map.md](lode/lode-map.md). It indexes the design,
practices and plans.

- Update the lode in the **same commit** as the change it describes.
- `canon/` belongs to the maintainer: read and cite it, never edit it.
- molt is public and environment-agnostic. No real hostnames, IPs, paths,
  account ids or organisation names in code, defaults, tests, docs or
  commit messages. Environment-specific setups go in `examples/`, anonymised.
- Never put a secret value anywhere: not in tests (use obviously fake
  strings), not in logs, notices, events or errors.
- Before pushing: `gofmt -l .` is empty, `go vet ./...` and `go test ./...` pass.
