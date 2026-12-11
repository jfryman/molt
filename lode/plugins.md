# molt: plugin interfaces

Four small Go interfaces in `plugin/plugin.go` (public, so others can
implement them). The catalog in `plugin/catalog.go` describes each built-in
type (capabilities, required config) so `molt plan` and validation work
offline. Values cross these interfaces as `[]byte` and never go into errors.

## SecretStore

| Method | Contract |
|---|---|
| `Read(ref)` | value + version |
| `Write(ref, value, cas)` | only if current version == cas; else `ErrCASConflict` |
| `Rollback(ref, version)` | make an earlier version current (as a new version) |
| `Metadata(ref)` | version + timestamps, no value |

Keyed fingerprints use `fingerprint.Keyed` (`HMAC(data) -> hex`), implemented by the store.

| Type | Status | Notes |
|---|---|---|
| `openbao-kv2` | next | OpenBao or Vault KV v2 (`cas`), `transit/hmac/<key>` with a non-exportable key; auth: Kubernetes JWT or AppRole |

## Provider

| Method | Contract |
|---|---|
| `Capabilities()` | Mint, Probe, Disable, Delete, LastUsed, TwoLive |
| `Mint(cred)` | new value + provider id |
| `Probe(cred, value)` | side-effect free check |
| `Disable` / `Delete(cred, id)` | retire the old credential |
| `LastUsed(cred, id)` | when the provider last saw it, if known |

No `Mint` capability = **human step**: molt sends an `action` notice and waits
for a paste on stdin (`molt rotate <id> --paste`, never argv, no echo).

| Type | Mint | Probe | TwoLive | Delete | Notes |
|---|---|---|---|---|---|
| `dnsimple` | human | `/whoami` | yes | human | no token API |
| `gitlab-pat` | rotate API | `/user` | no | yes | rotate revokes the old token at once |
| `gitlab-project-token` | rotate API | yes | no | yes | same |
| `manual` | human | none | yes | human | anything else; flagged "probe: none" in `molt plan` |

## Consumer

`Refresh(ref)`: make the reader pick up the new value; return when it has.

| Type | Does |
|---|---|
| `external-secrets` | annotate the ExternalSecret to force-sync, wait for the Secret's resourceVersion to change |
| `k8s-rollout-restart` | restart a Deployment/StatefulSet/DaemonSet, wait for rollout |
| `atlantis` | Terraform consumers: re-render tfvars, or open a keeper MR and drive Atlantis plan/apply |
| `webhook` | POST; 2xx = refreshed |
| `none` | reads the store on every run |

## Notifier

`Notify(notice)`: severity, credential, provider, step, message, old/new
fingerprints, one next action. Never a value.

| Type | Use |
|---|---|
| `slack` | people: action, warning, page |
| `alertmanager` | pages, routed like any alert |
| `webhook` | anything else (JSON body) |

## Adding a plugin

1. Implement the interface in `plugin/<kind>/<type>/`.
2. Add a `Descriptor` to the catalog (capabilities, required config).
3. Tests against a fake server; no real endpoints in tests.
4. A row in the tables above, in the same commit.
