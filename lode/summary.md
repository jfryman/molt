---
owns: molt, molt registry, molt fingerprint, rotation state machine, molt plugins, molt serve, molt releases
not-owns: a deployment's own registry and store policies -> the repo that deploys molt
---
# molt: summary

molt rotates static credentials (API tokens, keys, generated passwords) that
live in a secret store such as OpenBao or Vault. A reviewed YAML registry lists
each credential's copies, consumers and fingerprints, never its value. A state
machine mints a new value, writes it with check-and-set, refreshes consumers,
probes it, and keeps it or rolls back. The old credential is disabled, watched
for a per-provider window, then deleted with approval. It is meant to run next
to OpenBao/Vault and Atlantis in any environment; nothing environment-specific
lives in code or defaults.

## Current state (2026-12, pre-release)

| Area | State |
|---|---|
| Design | [architecture.md](architecture.md), [registry.md](registry.md), [plugins.md](plugins.md), [decisions.md](decisions.md) |
| `molt fingerprint --stdin` | works: canonical form, sha256 prefix, registry shape, `--lookup` |
| `molt plan` | works: offline dry run over a registry (age, due/overdue, path per credential) |
| Registry | strict YAML load + validation (unknown keys such as `value` are errors) |
| State machine | `internal/rotation`: probes the new value before it writes, rolls back, proves the old value dead |
| Run state | `internal/runstate`: runs, locks and the staged new value in the secret store; killed at every point in tests |
| Plugin interfaces | `plugin/`: SecretStore, Provider, Consumer, Notifier + a catalog of first types (descriptors only) |
| `molt drift`, `molt verify` | work: name every copy that differs, probe the live value, write `molt_rotation_*` metrics to a file |
| Real plugins | `manual` provider (HTTP probe), `none` consumer, `openbao-kv2` store: read, check-and-set write, rollback, metadata, transit HMAC, JWT and AppRole login |
| `molt rotate`, `resume`, `approve`, `rollback`, `status` | work for the `manual` provider with `none` consumers: [rotate-one-credential.md](rotate-one-credential.md). After a leak `approve` can remove an old credential that is in use (D31). Tested only on dev servers so far |
| `molt serve` | read-only: age, drift, runs and (with `--verify`) probes as metrics, with [example alerts](../examples/prometheus/alerts.yaml). Starts no rotation yet |
| Releases | none yet; GHCR image + signed tags later, same shape as the maintainer's other public repos |

## Where it came from

A real incident: a leaked provider token that had to be found in several
store paths by hand-hashing, a value stored with a trailing newline, three
consumers that each needed a different reload, and an old token kept with no
plan to delete it. Each pain became a requirement; see
[architecture.md](architecture.md) "Requirements".
