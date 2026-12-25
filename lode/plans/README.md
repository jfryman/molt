# molt: plans

## Done (skeleton)
- Repo, lode, CI (test, vet, gitleaks, canon-guard).
- `fingerprint`, `registry`, `rotation` state machine (with fakes), plugin interfaces + catalog, OpenTelemetry tracing.
- CLI: `molt fingerprint --stdin`, `molt plan`.

## Next, in order
| # | What | Done when |
|---|---|---|
| 1 (done) | `openbao-kv2` store: KV v2 read/CAS write/rollback/metadata, transit HMAC, JWT + AppRole login | integration test against an OpenBao dev server in CI |
| 2 (done) | `molt drift` + `molt verify` (read-only) with `molt_rotation_*` metrics | drift on a dev server is detected and named per copy |
| 3 (done) | Run persistence + event log (JSON lines, trace ids) | a run survives a restart mid-watch |
| 4 (done) | `molt rotate <id> [--paste]` | the `manual` provider rotates end to end on a dev server |
| 5 (done) | `gitlab-pat` / `gitlab-project-token` providers (create + revoke, D24); `external-secrets`, `k8s-rollout-restart`, `systemd-restart` consumers | provider tests against a real GitLab; consumers on kind in CI |
| 6a (done) | `molt serve`, read-only: `/metrics`, `/healthz`, example alerts | a process with a read-only login shows a rotation, a drift and a bad registry; alerts tested with promtool |
| 6b | `molt serve` starts due runs: scheduler, exemplars, approve/paste endpoints | runs in kind with the example alerts |
| 7 | `molt policy`: store policies generated from the registry | output reviewed against D10 |
| 8 | Notifiers: Slack, Alertmanager, webhook | each sends a fixture notice to a fake server |
| 9 | `dnsimple` provider (human step + `/whoami` probe), `atlantis` consumer (D11) | |
| 10 | Release workflow: static binaries, multi-arch GHCR image with SBOM/provenance, signed tags | v0.1.0 |
| 11 | Leak-scanner export: provider `shape` -> gitleaks rules | `molt gitleaks-rules` output passes gitleaks |

| 12 (done, by command) | `molt record`: fingerprints back by PR/MR (maintainer's answer 1). `molt serve` should call it by itself | a rotation leaves an open PR |

Also open: before a run writes anything, let each consumer say whether it can
reach its reader (today a missing right shows up at `refresh`, and molt goes
back). An AppRole secret id is a special case: molt can
store and probe it, but creating and destroying it is a store API call that a
provider plugin should make (`openbao-approle`: create, test by login, destroy
by accessor; two_live).

## Not planned
- Storing values anywhere but the secret store.
- Running `terraform apply` directly (D11).
