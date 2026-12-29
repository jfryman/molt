# molt: plugin interfaces

Four small Go interfaces in `plugin/plugin.go` (public, so others can
implement them). The catalog in `plugin/catalog.go` describes each built-in
type (capabilities, required config) so `molt plan` and validation work
offline. Values cross these interfaces as `[]byte` and never go into errors.

## SecretStore

| Method | Contract |
|---|---|
| `Read(ref)` | value + version |
| `ReadVersion(ref, version)` | what the field held in an earlier version |
| `Write(path, fields, value, cas)` | set these fields, keep the others; only if current version == cas (0 = must not exist) |
| `Rollback(path, fields, version, cas)` | set these fields back to an earlier version, as a new version, with the same check |
| `Metadata(path)` | versions, timestamps, `max_versions`, `cas_required`, `delete_version_after`; no value |

A path has **one** version number for all its fields, so writes are per path:
two copies on one path change in one write. A rollback restores only molt's
fields and checks the version too, so it never undoes someone else's write.

| Error | Means | A write may have happened |
|---|---|---|
| `ErrCASConflict` | someone else wrote in between | no |
| `ErrNotFound` | path, version or field missing or deleted | no |
| `ErrDenied` | the store refused | no |
| `ErrUnavailable` | network, timeout, sealed, 5xx | **maybe**: read before anything else |

Keyed fingerprints use `fingerprint.Keyed` (`HMAC(data) -> hex`), implemented by the store.

| Type | Status | Notes |
|---|---|---|
| `openbao-kv2` | works | OpenBao or Vault KV v2; code `plugin/store/openbao/`, tested against a dev server in CI |

### `openbao-kv2` config

No key here is a secret; secrets come from a file or an environment variable
that the entry names. Unknown keys are errors.

| Key | Meaning |
|---|---|
| `address` | `https://host[:port]`. Plain http only to this machine, or with `allow_plaintext: "true"` |
| `mount` | the KV v2 mount |
| `ca_file`, `namespace` | optional |
| `auth` | `kubernetes-jwt`, `jwt`, `approle` or `token` (a person's own token) |
| `auth_mount` | default `kubernetes`, `jwt`, `approle` |
| `role`, `jwt_file` | JWT logins; `jwt_file` defaults to the pod's service account token, read again at every login |
| `role_id`, `secret_id_file` or `secret_id_env` | AppRole |
| `token_file` or `token_env` | `token` |
| `transit_mount`, `hmac_key`, `hmac_key_version` | keyed fingerprints; the version is pinned (default 1), so rotating the transit key does not change every fingerprint |

Behaviour worth knowing:
- Rights needed per path: `read` + `update` on `<mount>/data/<path>`, `read` on
  `<mount>/metadata/<path>`, `update` on `<transit>/hmac/<key>`.
- A write reads the whole path first to keep the other fields, then writes with
  the version it read. KV's `PATCH` would need one more right.
- Redirects are refused: Go would send the token along. Point `address` at the
  active node or a load balancer.
- Server messages reach an error only if they are on a short list of known
  phrases; anything else says "message withheld".
- It logs in again after 2/3 of the token's life, and once when a request is
  denied (the login may have ended early). It revokes its own login token when
  it closes.
- A 4xx without the server's own JSON is "no answer": it comes from a proxy.

## Provider

| Method | Contract |
|---|---|
| `Capabilities()` | Mint, Probe, Disable, Delete, LastUsed, TwoLive |
| `Mint(cred)` | new value + provider id |
| `Probe(cred, value)` | side-effect free check; `ErrRejected` only when the provider clearly said no, anything else means "don't know" |
| `CheckProbe(cred)` | optional: prove that the probe can say no |
| `Disable` / `Delete(cred, id)` | retire the old credential |
| `LastUsed(cred, id)` | when the provider last saw it; "never" only if it says so, not knowing is an error |
| `Identify(cred, value)` | optional: the provider's id of a value. molt then checks `provider_id` before it relies on it, or finds it out |

`Disable`, `Delete` and a consumer's refresh can be asked for twice, or late by
a process that slept: they must do no harm then.

No `Mint` capability = **human step**: molt sends an `action` notice and waits
for a paste on stdin (`molt rotate <id> --paste`, never argv, no echo).

| Type | Mint | Probe | TwoLive | Delete | Notes |
|---|---|---|---|---|---|
| `dnsimple` | human | `/whoami` | yes | human | no token API |
| `gitlab-pat` | create API | `/personal_access_tokens/self` | yes | revoke | works; the issuer must be an administrator |
| `gitlab-project-token` | create API | same | yes | revoke | works; the issuer is a maintainer of the project |
| `manual` | human | optional HTTP probe | yes (`two_live: false` narrows it) | human | works; anything without its own plugin |

### `manual` config (all optional; without `probe_url` there is no probe)

| Key | Meaning |
|---|---|
| `probe_url` | asked once per probe; never put the value in it (refused) |
| `probe_header` | `"Name: text {value}"`; default `Authorization: Bearer {value}` |
| `probe_basic_user` | HTTP basic auth with this user and the value as the password |
| `probe_body`, `probe_content_type` | body with `{value}`, escaped for JSON (default) or a form |
| `probe_method` | default GET, or POST with a body |
| `probe_ok`, `probe_rejected` | status codes; default `200` and `401,403`. Any other status is "don't know" and is tried three times |
| `probe_expect` | text the answer must contain, for example `"name":"deploy-bot"`: catches a valid value of **another account** |
| `probe_ca_file`, `probe_allow_plaintext` | as for the store |

### GitLab (`plugin/provider/gitlab`)

| Provider `config` | Meaning |
|---|---|
| `url` | `https://host` |
| `issuer_token_file` or `issuer_token_env` | a token that may create and revoke the others (scope `api`). A project token cannot be one: GitLab refuses that |
| `lifetime_days` | life of a new token, 1 to 364, default 360. Must be longer than cadence + watch window |
| `ca_file`, `allow_plaintext` | as for the store |

| Credential `config` | For | Meaning |
|---|---|---|
| `name`, `scopes` | both | of the new token; scopes separated by commas |
| `user_id` | `gitlab-pat` | whose token. A token of another user is never probed as good, nor revoked |
| `project`, `access_level` | `gitlab-project-token` | path or id; 10 guest, 20 reporter, 30 developer, 40 maintainer |

**Why not GitLab's rotate call.** Measured on GitLab CE 18.6.2
(`TestWhatRotateDoes`):

| | create + revoke | `POST .../rotate` |
|---|---|---|
| old token afterwards | works until it is revoked | dead at once |
| a second call after a lost answer | makes one more token; molt finds the first by its description and revokes it | **kills the new token too**: GitLab takes the old one for stolen and revokes the family |
| default life of the new token | a year for personal tokens; a date is required for project tokens | **7 days** |
| way back | yes (`two_live`) | none |

What rotate has going for it: it needs no issuer. Without one, use `manual` with
a probe on `/api/v4/personal_access_tokens/self`, and make the token by hand.

Every project token has a bot user of its own, so the user name changes with
each rotation.

**What "last used" is worth.** Before the old token goes, molt asks GitLab when
it was last used, in the watch window and again after the approval. No usable
answer stops the run; a clear refusal (no such token, the issuer may not look)
ends it in `hold`. All answers, and what molt makes of them, are in the table
below. Two things the answer cannot show:

- **The last few minutes.** GitLab does not store each use, so a use shows up
  minutes late or, if it is the only one, with an older time. A
  `watch_window` of less than an hour proves little.
- **A reader that comes rarely.** A monthly job leaves no trace in a week. Make
  `watch_window` longer than the longest pause between two uses, and list every
  reader in `consumers`.

### What molt makes of an answer about the last use

"By force" is `--skip-watch --even-if-used` ([D31](decisions.md)). It goes on in
every row, and the run records what is said here. Only revoking can still stop
it: a GitLab that is down or refuses that keeps the token, and molt says so.

| Provider | It says | Without force | Said |
|---|---|---|---|
| GitLab | used after the rotation | `hold` | when, and when the rotation was |
| GitLab | used before it, or never | goes on | that, and that a use in the last minutes may be missing |
| GitLab | a time ahead of molt's clock | `hold` | that one of the two clocks is wrong |
| GitLab | nothing usable: down, slow, cut off, about another token, a time that is no time | stops, asks again at the next command | "last used", with the fault |
| GitLab | an answer without the time; no such token; may not look | `hold` | that it does not say, with its answer |
| `manual` | it cannot be asked | goes on: a person approves, and removes the old one | "molt cannot see whether the old one is still used" |

A clock of the provider that runs *behind* molt's cannot be seen in the answer: a
use right after the rotation then looks like one before it.

### The `manual` probe

The probe first sends a made-up value, which must be rejected: a probe that
accepts anything proves nothing. That is one failed login per probe run, so
mind providers that lock an account after a few. The answer's body is
read only for `probe_expect`, and never shown.

An AppRole secret id can be probed with a login:
`probe_url: https://<store>/v1/auth/approle/login`,
`probe_body: '{"role_id":"<id>","secret_id":"{value}"}'`, `probe_rejected: "400,403"`.

## Consumer

`Refresh(ref)`: make the reader take the value, prove it where that is
possible, and say in a few words what was done. Consumers run in the order of
the registry, so put `external-secrets` before the restart of what reads that
Secret. In a rollback they run again, for the old value.

| Type | Does | Proof |
|---|---|---|
| `external-secrets` | sets the annotation `force-sync` on the ExternalSecret, then reads the Secret | the Secret's key has the right fingerprint |
| `k8s-rollout-restart` | sets the annotation `molt-restarted-for` on the pod template of a Deployment, StatefulSet or DaemonSet | every pod is a new one and ready |
| `systemd-restart` | restarts a service on the machine molt runs on | it started after the value was in place, and stays up |
| `none` | nothing: the reader asks the store every time | none |
| `atlantis`, `webhook` | not built yet | |

After the readers, molt asks the provider about the value that the store holds
(state `probe`).

**No reader is restarted twice for the same value.** A reader that is through
is saved in the run. If molt dies between the restart and that, the next one
sees it: by the annotation, which names the run and the fingerprint, or by the
start time of the service. A rollback after the restart is one more restart,
for the old value. A service that never started with the new value is left alone.

| What a consumer finds | molt |
|---|---|
| the reader has the value | goes on |
| the reader did not take it, or does not get up with it | goes back to the old value |
| no answer (API server down) | stays where it is; `molt resume` |

| Config | For | Meaning |
|---|---|---|
| `namespace`, `name`, `key` | external-secrets | the ExternalSecret, and the key of the Secret that holds the value and nothing else |
| `secret` | external-secrets | the Secret's name, default from the ExternalSecret |
| `namespace`, `kind`, `name` | k8s-rollout-restart | the workload |
| `api_server`, `token_file`, `ca_file` | both | default: the pod's service account |
| `unit`, `scope` | systemd-restart | a `.service`; `user` (default) or `system` |
| `settle` | systemd-restart | how long it must stay up, default 5s |
| `timeout` | all | default 2m, 5m, 1m |
| `probe_url`, `probe_ca_file` | both restarts | the reader's own health address: must answer 2xx afterwards |

Rights in Kubernetes: [examples/kubernetes/rbac.yaml](../examples/kubernetes/rbac.yaml),
each object by name.

Tests: a stand-in API server (`internal/kubetest`) for kills, pauses and
outages; a real kind cluster with External Secrets in CI
(`scripts/kind-test.sh`); real user services of systemd.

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
