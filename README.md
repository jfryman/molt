# molt

**Rotate static credentials, safely, next to your secret store.**

molt is a small service and CLI that rotates the API tokens and keys your
infrastructure still has to hold: provider tokens, GitLab tokens, cloud keys,
generated passwords. It runs beside OpenBao/Vault and Atlantis, and it
assumes rotations go wrong sometimes.

> Status: **early.** `molt fingerprint`, `molt plan`, `molt drift` and
> `molt verify` work. Rotating real credentials (`molt rotate`, `molt serve`) is not built
> yet. See [lode/plans/README.md](lode/plans/README.md).

## Why

Rotating one token by hand usually means:

- finding every place a copy lives (and getting one wrong);
- storing it with a trailing newline or a pasted smart quote;
- remembering that each consumer needs a different nudge to reload;
- testing it by hand, then keeping the old one "just in case" with no plan
  to delete it.

molt turns that into a reviewed registry and a state machine:

```
plan -> mint -> write (check-and-set) -> refresh consumers -> verify -> probe
     -> keep -> disable old -> watch window -> approve -> delete old
             \-> probe fails: roll back to the previous version
```

## Principles

- **Values never leave the store.** The registry holds paths and
  fingerprints only. Notices, logs and metrics carry fingerprints.
- **One canonical form.** Whitespace at the ends is stripped; anything else
  odd (smart quotes, NBSP, inner whitespace, a shape mismatch) is rejected,
  never "fixed".
- **Automatic by default, humans on failure.** Success is a log line. People
  hear about a failed probe, a rollback, a console-only provider, or a delete
  waiting for approval.
- **Deletes need approval** unless a provider explicitly opts in.
- **Least privilege.** One narrow store identity per provider, no
  mega-credential.
- **Pluggable.** Four small interfaces: SecretStore, Provider, Consumer,
  Notifier.

## Try it

```sh
go install github.com/jfryman/molt/cmd/molt@latest

# Fingerprint a value without echoing it or putting it on argv.
# Output: fp=sha256:<12 hex> len=<n> shape=<provider>:ok
pbpaste | molt fingerprint --stdin --registry examples/homelab/registry.yaml --provider dns

# What would rotate, and how (offline, reads only the registry).
molt plan --registry examples/homelab/registry.yaml
```

## Docs

| What | Where |
|---|---|
| Design overview and diagram | [lode/architecture.md](lode/architecture.md) |
| Registry format | [lode/registry.md](lode/registry.md) |
| Plugin interfaces | [lode/plugins.md](lode/plugins.md) |
| Decisions and why | [lode/decisions.md](lode/decisions.md) |
| Examples | [examples/](examples/) |

## License

MIT. Created by James Fryman and contributors.
