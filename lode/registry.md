# molt: registry format

One YAML file, `version: 1`, reviewed in git. It holds **paths and
fingerprints, never values**. Decoding is strict: an unknown key (for example
`value:`) is an error. Code: `internal/registry`. Examples:
[examples/minimal](../examples/minimal/registry.yaml),
[examples/manual](../examples/manual/registry.yaml) (a person makes the new value),
[examples/homelab](../examples/homelab/registry.yaml).

## Top level

| Key | What |
|---|---|
| `version` | `1` |
| `stores.<name>` | `type` (a SecretStore plugin) + `config` |
| `state` | `store` + `path`: where molt keeps runs, locks and the staged new value. Required by `rotate`; nobody else uses that path, and no copy may be inside it |
| `providers.<name>` | a provider instance: `type`, `shape`, `watch_window`, `two_live`, `auto_delete`, `config` |
| `notifiers.<name>` | `type`, `severities` (info, action, warning, page), `config` |
| `credentials.<id>` | one rotated secret (below) |

## Provider

| Key | Meaning |
|---|---|
| `type` | plugin: `dnsimple`, `gitlab-pat`, `gitlab-project-token`, `manual` |
| `shape` | regex for the whole value (anchored). Validation + leak-scanner rules |
| `watch_window` | disable -> delete gap, e.g. `30d` (required, per provider) |
| `two_live` | may only be set to `false` (narrows the plugin) |
| `auto_delete` | opt-in: delete after the window without approval. Needs a two_live provider |

## Credential

| Key | Meaning |
|---|---|
| `provider` | a provider name |
| `owner` | who fixes it at the source (required) |
| `cadence` | rotate every, e.g. `90d` (required) |
| `auto` | `false` = report only (age, drift) |
| `restricted` | never automatic; `auto: true` is refused |
| `entropy` | `high` (default) or `low`; low requires `hmac` fingerprints |
| `provider_id` | provider's non-secret id for the current credential. Where the provider can tell (GitLab), molt checks it, and finds it out when it is missing |
| `last_rotated` | RFC 3339; molt updates it with the fingerprints |
| `fingerprint` | `kind` (sha256, hmac, pubkey), `len`, `current`, `previous`; `keyed_by`: the store whose transit key computes an hmac (needed only when several stores have an `hmac_key`) |
| `copies[]` | `{store, path, field}`: every place the value lives |
| `consumers[]` | `{type, config}`: every reader and how it refreshes |
| `config` | provider-specific, non-secret; some providers require keys ([plugins.md](plugins.md)) |

`current`/`previous` may be `unknown` or `unreadable` until the drift check fills them.

## Validation (fails the load, all problems listed at once)

- references: provider, store and plugin types exist; required plugin config set;
- durations parse (`30d`, `36h`, `90m`); ids are lowercase `[a-z0-9._-]`;
- fingerprints are lowercase hex of `len` characters; `len` 8 to 64;
- `sha256` refused on `entropy: low`; `restricted` + `auto` refused;
- `two_live: true` refused where the plugin can't; `auto_delete` needs two_live.

## Editing during a run

An open run stops when its `copies`, their `stores` (address, mount, transit
key), its provider entry (except `watch_window` and `auto_delete`), its
`config`, or the kind or length of its fingerprint change. End the run first.
Everything else may change.

## Who edits it

People add and change entries by PR. molt itself only updates
`fingerprint.current`, `fingerprint.previous`, `provider_id` and
`last_rotated` after a rotation (`molt record`), and changes no other byte:

| Command | Does |
|---|---|
| `molt record <id>` | shows the change as a diff |
| `... --write` | makes it in the file |
| `... --push origin` | pushes one commit on a branch `molt/<id>-<run>`, on top of the remote's default branch. The working copy stays as it is |
| `... --push origin --merge-request` | the same, and GitLab opens the merge request. On GitHub, open it with the link that the push prints |

It takes the last run from molt's state. After a rollback it changes the
fingerprint back if that was recorded already. It refuses a file where the
entry shares an anchor. Until it is recorded, `molt drift` says
`registry-behind`, and the next rotation holds.
