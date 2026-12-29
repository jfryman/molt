# molt: architecture

## Requirements (each from a real rotation that went badly)

| Pain | Requirement |
|---|---|
| An hour of hashing to find which store paths held a leaked token | Registry of every copy + fingerprints; `molt fingerprint --lookup` |
| A value stored with a trailing newline broke auth | One canonicaliser; validated, check-and-set writes |
| A pasted smart quote broke a comparison | Reject non-ASCII and inner whitespace; never "fix" |
| Each consumer needed a different reload | Per-consumer refresh plugins |
| "Does it work?" was a hand-made test | Per-provider probe; no probe = flagged in `molt plan` |
| Old token kept with a hand-made reminder | Disable -> per-provider watch window -> approval -> delete |
| Provider console is the only way to mint | Human step: notice + one stdin paste, rest automatic |
| Leak scanners didn't know the token shape | Provider `shape` feeds scanner rules |
| Status lived in chat | Event log + registry history as the audit trail |

## Components

```mermaid
flowchart LR
  subgraph repo[Git repo]
    REG[registry.yaml<br/>paths + fingerprints]
  end
  subgraph molt[molt serve / molt CLI]
    SCHED[scheduler] --> ENG[rotation engine<br/>state machine]
    ENG --> FP[fingerprint<br/>canonicaliser]
    ENG --> EVT[event log]
    MET[/metrics + /healthz/]
  end
  REG -->|read| SCHED
  ENG -->|registry update MR| REG
  ENG -->|SecretStore| STORE[(OpenBao / Vault<br/>KV v2 + transit)]
  FP -->|hmac via transit| STORE
  ENG -->|Provider| PROV[provider APIs<br/>or human step]
  ENG -->|Consumer| CONS[External Secrets<br/>rollout restart<br/>Atlantis / webhook]
  ENG -->|Notifier| NOTE[Slack / Alertmanager<br/>webhook]
  MET --> PROM[(Prometheus)]
  EVT --> LOGS[(log store)]
```

## State machine

The legal moves are the `transitions` table in `internal/rotation/states.go`;
the engine refuses anything else.

```mermaid
stateDiagram-v2
  [*] --> due
  due --> plan
  plan --> mint: fingerprints agree
  plan --> hold: drift / report-only / no consumers / no way back
  plan --> failed: read error, or the probe accepts anything
  mint --> test: provider minted
  mint --> await_human: no mint API
  await_human --> test: good value pasted
  await_human --> failed: called off
  test --> write: new value works
  test --> failed: rejected, nothing written
  write --> refresh: CAS write to every path
  write --> hold: CAS conflict, nothing written
  write --> rollback: later path failed
  write --> failed: refused, nothing written
  refresh --> verify
  refresh --> rollback
  verify --> probe: every copy has new fp
  verify --> rollback
  probe --> keep: ok
  probe --> rollback: rejected
  rollback --> rolled_back: old restored + probes ok
  rollback --> hold: someone else wrote a copy
  rollback --> broken: restore or probe failed
  keep --> disable_old
  disable_old --> watch
  watch --> hold: old used, or a copy changed
  watch --> rollback: a person asks
  watch --> await_approval: window passed
  watch --> delete_old: window passed, auto_delete opt-in
  await_approval --> rollback: a person asks
  await_approval --> delete_old: approved
  await_approval --> hold: old used since
  watch --> delete_old: by force, new value works
  hold --> delete_old: by force, new value works, only the old one is left
  delete_old --> done: old value is rejected
  delete_old --> hold: delete refused, or a copy changed
```

**By force** is `molt approve <id> --skip-watch --even-if-used --reason "WHY"`,
for a leak: the old credential goes although somebody uses it
([D31](decisions.md)). It needs a new credential that works at that moment, and
works from `watch`, `await_approval`, and a `hold` that came after them. The same
command again carries on after a stop, however far it got.

`molt rollback` works in every state from `plan` to `await_approval`. Before
the first write there is nothing to put back: the run is called off and ends
`failed`. A credential that molt made in a run that did not keep it is deleted
again at the provider, once no copy has it.

A provider that is not `two_live` has no way back: where the diagram says
`rollback`, `hold` or `failed` after the mint, the run ends `broken` and pages.

| Step | What happens | On failure |
|---|---|---|
| plan | read every copy, canonicalise, fingerprint; all equal and equal to the registry; each path keeps old versions; the probe can say no | hold or failed, nothing written |
| mint | provider API, or a human-step notice and wait | failed |
| await_human | a pasted value that is malformed or equal to the old one is not taken; the run keeps waiting | waits |
| test | the **new value is probed before anything is written** | failed, nothing written |
| write | CAS write each path at the version read in plan | nothing written: hold/failed; later path: rollback |
| refresh | each consumer's refresh | rollback |
| verify | read back every copy; fingerprint must be the new one | rollback |
| probe | probe what the store now holds | rollback |
| rollback | molt's fields back to the plan-time version (CAS: someone else's later write is kept), refresh, probe every path | broken (page) |
| disable_old | provider disable, if it has one | warning, continue |
| watch | until `watch_window`; copies still have the new value; the provider shows no use of the old one since the rotation, where it can tell | hold; no answer: waits |
| await_approval | a person runs `molt approve <id>`; then the last use is asked once more | hold; no answer: waits |
| delete_old | copies checked again (by force: the new value probed again too), provider delete or a human-step notice; then the **old value must be rejected** | hold, or waits |

"Don't know" decides nothing. When the store or the provider gives no usable
answer, or molt is interrupted, the step ends with an error, the run stays in
its state, and the next `molt resume` does that step again.

## Runs survive a restart

Run state lives in the secret store, under a path molt owns (`internal/runstate`):

| Path | Holds |
|---|---|
| `<base>/runs/<credential>` | the run: state, fingerprints, versions, events; totals by outcome. Never a value |
| `<base>/locks/<credential>` | who drives the run, until when (1 minute, renewed) |
| `<base>/staged/<credential>` | **the new value**, from the paste or mint until every copy has it |

- After each step the run is saved with check-and-set. A process killed in a
  step leaves the state it was in, and the next one does that step again. Every
  step copes with work that was already done: a write that is there is adopted,
  a rollback skips paths that are back.
- The new value is staged before the run moves on, and read back. The old one
  stays in the copies' version history (plan refuses paths that would lose it).
  So at every moment a working value can be had from the store.
- One process per credential: the lock is taken with check-and-set. When it is
  lost, the work's context ends, and a late save fails.
- Staged values are destroyed with all versions once every copy has the new
  value, or once the run ended with the old one in place. After `broken` they
  stay, and a new run needs `--discard-staged`. A failed removal is reported
  and tried again at every later step.

**A process that sleeps for longer than its lock** (stopped, or the whole
machine) wakes up while another one has the run, or has finished it. What it
does then is stopped in three ways:

| It is about to | Stopped by |
|---|---|
| write a copy, or put one back | the version check: whoever took over has written that path, so its version moved on. A rollback writes *every* path of the run for this reason, also one that never got the new value |
| save the run, take or renew the lock, stage a value | the version check |
| stage a value it already had | molt asks for the lock before and after, and takes the value away again, unless the run may still need it ([D28](decisions.md)) |
| destroy the staged value | it names versions, and version numbers are never used twice |
| ask the provider for something, or refresh a reader | molt asks "do I still hold the lock?" right before, by the clock on the wall (Go's monotonic clock stands still while a machine sleeps) |

The last row is a check and not a guarantee: a process stopped between the
check and the call still makes that one call. So such calls must be harmless
when they come late or twice ([plugins.md](plugins.md)).

**Answers that go wrong.** A write whose answer is lost, or that something on
the way delivers twice, looks like a failure or like someone else's write. molt
reads back before it believes either. A 4xx that is not in the store's own
format comes from a proxy and counts as "no answer". On "denied" molt logs in
once more before it believes that.

**A registry edited during a run.** A run remembers short hashes of the entries
it relies on (`Pins`): copies, stores, provider, fingerprint kind. When one
changed, every command on that run stops and names it. Put it back, end the
run, then edit. Owner, cadence, watch window, consumers, recorded fingerprints
and logins may change at any time.

**The one gap.** With a mint API that revokes the old value at once, molt can be
killed after the provider did it and before the answer is staged. Then both are
gone, and no client can prevent that. The next run sees it (the old value is
rejected) and pages. The GitLab providers create and revoke, so they do not
have it.

Tests (`internal/runstate/kill_test.go`) stop a run at every point of every
state, against a real dev server, and check each time that a working value is
reachable, that the lock holds, and that the next process finishes.
`internal/cli/attack_test.go` stops real processes with SIGSTOP (once for over
a minute, with a write on its way), and breaks, doubles, loses or seals each of
the 38 requests of a rotation in turn.

## Fingerprints

- Canonical form: strip leading/trailing ` \t\r\n`; reject empty, non-ASCII,
  inner whitespace, control bytes, or a shape mismatch. Reject, never fix.
- `sha256` (12 hex = 48 bits) for high-entropy values. Anyone can compute it offline.
- `hmac` (16 hex) for low-entropy values (passwords, PINs), computed by the
  store's transit/HMAC with a non-exportable key: no process holds the key, and
  each comparison is an audited call. The registry refuses `sha256` on `entropy: low`.
- `pubkey` for key pairs: the public key's SSH SHA256 fingerprint. Private keys
  are never hashed.
- A fingerprint proves equality, not validity: copies can match and both be
  revoked. The probe decides validity. A 12-hex prefix is for "which of our
  copies", not proof to a third party.

## Scheduler and cadence

- Due at `last_rotated + cadence`; overdue at due + 7 days (`molt plan` today).
- `molt serve` ticks (`--every`, 5 min). It reads the registry file and the
  stored runs, and **starts nothing** ([D29](decisions.md)).
- It checks the copies of every credential, `auto` or not, once a day
  (`--check-every`), and also when the registry changed or a run started or
  moved on. After a problem it looks again on the next tick; with `--verify`
  after an hour, because asking a provider about a dead value over and over can
  lock an account.
- Planned: starting due runs, at most one per provider at a time, with jitter,
  inside an optional per-provider `window` (working hours, so failures get eyes).

## Drift and verify

`molt drift` reads every copy and compares fingerprints. `molt verify` does
that, then probes the live value and looks at each path's metadata. Both only
read, and both name a copy as `store:path#field` with its version.

| Status | Means |
|---|---|
| `ok` | has the fingerprint the registry records |
| `registry-behind` | molt rotated it; the registry still has the old fingerprint |
| `unrecorded` | copies agree, the registry has no fingerprint yet |
| `drift` | another value; the note says if it is the previous one, or if every copy has it and the registry is behind |
| `missing`, `malformed` | no such path or field; or not canonical, or the wrong shape |
| `unreadable` | molt could not look (says why); not the same as drift |

Without a recorded fingerprint the majority decides; without a majority every
copy is `drift`. `verify` calls these problems too: the provider rejects a live
value, the probe accepts a made-up one, or a path would lose the old version
(`max_versions: 1`, `delete_version_after`).

## Metrics

`molt drift` and `molt verify` write them with `--metrics-file FILE` (one
rename, so a scraper never sees half a file), for node_exporter's textfile
collector; `molt status --metrics-file` writes the ones about runs without
reading a copy. `molt serve` offers them all on `/metrics`.

| Metric | Labels | Meaning |
|---|---|---|
| `molt_rotation_age_seconds` | credential, provider | now - last rotation |
| `molt_rotation_cadence_seconds` | credential, provider | configured cadence |
| `molt_rotation_due_timestamp_seconds` | credential, provider | when it is due |
| `molt_rotation_drift` | credential, copy | 1 if this copy is drift, missing or malformed |
| `molt_rotation_copy_checked` | credential, copy | 0 if molt could not look; then there is no drift sample |
| `molt_rotation_probe_ok` | credential | 0 if the provider rejects the live value (`verify` only) |
| `molt_rotation_checked_timestamp_seconds` | credential | last check; alert when it gets old |
| `molt_rotation_state` | credential, state | 1 for the run's current state |
| `molt_rotation_runs_total` | credential, outcome | done, rolled_back, hold, broken, failed |
| `molt_rotation_last_success_timestamp_seconds` | credential | last `done` |
| `molt_rotation_runs_readable` | credential | `serve`: 0 if the stored run could not be read on the last tick |
| `molt_registry_ok` | | `serve`: 0 if the registry file cannot be used; the last good one stays in force |
| `molt_build_info` | version | `serve`: always 1 |

`molt serve` is long-running, so these are scraped, not pushed: no
pushgateway and no `last_over_time` workarounds. Ages are worked out at each
scrape. What molt does not know has no sample: no age or drift before the stored
run was read once, because without it a credential that molt rotated looks old
and wrong. `/healthz` fails only when the loop stands still: a restart does not
bring back a store.

## Tracing (OpenTelemetry, from day one)

| Span | Parent | Attributes |
|---|---|---|
| `molt.rotation` (root, one per run) | caller / none | `molt.credential`, `molt.provider`, `molt.provider.type`; at the end `molt.outcome`, `molt.old_fp`, `molt.new_fp` |
| `molt.<state>` (`molt.plan`, `molt.mint`, `molt.test`, `molt.write`, `molt.refresh`, `molt.verify`, `molt.probe`, `molt.rollback`, `molt.disable_old`, `molt.watch`, `molt.await_*`, `molt.delete_old`) | root | `molt.next_state`; span events `molt.rollback`, `molt.hold`, `molt.broken`, `molt.failed` with `molt.reason` |
| `molt.consumer.refresh` (one per consumer) | `molt.refresh` or `molt.rollback` | `molt.consumer.type`, `molt.consumer.index` |

- Plugins receive the state span's context, so their HTTP/store calls nest under it.
- Every event-log record carries `trace_id` and `span_id`, so an audit line opens
  its trace in one click.
- `broken` and `failed` set the root span status to Error.
- Runs last days (watch windows). A run resumed in another process gets a new
  root span **linked** to the original trace id (`Engine.Resume`), and a process that stops while a run waits ends its root span (`molt.waiting_in`).
- Configuration is the standard `OTEL_*` environment (`OTEL_EXPORTER_OTLP_ENDPOINT`,
  `OTEL_SERVICE_NAME`, headers, `OTEL_SDK_DISABLED`). With no endpoint set, molt
  uses the global no-op provider and exports nothing.
- Planned: `molt_rotation_step_duration_seconds{step}` and
  `molt_rotation_duration_seconds` histograms with **exemplars** carrying the
  trace id, so a slow probe on a dashboard links to its trace.
- Values never go into span names, attributes or events (tested).

## Alerts
[examples/prometheus/alerts.yaml](../examples/prometheus/alerts.yaml), tested
with `promtool` in CI (`alerts.test.yaml` beside it).

| Alert | Fires when | Severity |
|---|---|---|
| `SecretRotationDue` | age > cadence, or no rotation on record | info |
| `SecretRotationOverdue` | age > cadence + 7d | warning |
| `SecretFingerprintDrift` | any `molt_rotation_drift == 1` for 30m | warning |
| `SecretRejected` | the provider rejects the live value (`--verify`) | page |
| `SecretRotationBroken` | a run ended `broken` | page |
| `SecretRotationApprovalPending` | `await_approval` for > 3d | info |
| `SecretUnchecked` | molt could not look for 2h, or has not for 2 days | warning |
| `MoltRegistryBad` | `molt_registry_ok == 0` for 15m | warning |
| `MoltDown` | `up{job="molt"}` is 0 or gone for 15m | warning |

## Audit trail

1. **Registry history.** Each rotation updates `fingerprint.current`,
   `previous` and `last_rotated` for that credential, so `git log -p` shows who
   rotated what, when, from which fingerprint to which.
2. **Event log.** Every transition is a JSON line (credential, run id, from,
   to, note, fingerprints, trace id); no values. `--event-log FILE`, or `-` for
   stderr. The stored run keeps the events of the last run only, so ship the log.
3. **Store audit.** Every read and write is attributable to molt's narrow
   store identity in the store's audit device.

## Run modes

| Mode | Use |
|---|---|
| `molt fingerprint --stdin` | compare, triage leaks; no store access needed |
| `molt plan` | offline dry run from the registry |
| `molt drift` / `verify` | read-only: fingerprints of every copy vs the registry; `verify` also probes |
| `molt rotate <id> [--paste]` | start a run and take it as far as it goes alone |
| `molt resume [<id>...]` | carry on: after a crash, when a watch window ends, after a person removed the old credential. Without ids: every open run, so a timer can call it |
| `molt approve <id> [--skip-watch]` | allow removing the old credential, after the window or at once; refused while it is in use |
| `molt approve <id> --skip-watch --even-if-used --reason "WHY"` | after a leak: remove it although it is in use |
| `molt rollback <id>` | a person goes back to the old value, until the approval |
| `molt record <id> [--write \| --push <remote>]` | bring the registry up to date after a rotation: a diff, the file, or a branch with a merge request |
| `molt status [<id>...]` | runs, events, next step, metrics |
| `molt serve` | stays up and only reads: `/metrics` + `/healthz` on `--listen` (this machine only by default). Starting runs and approve/paste endpoints: planned |

## Least privilege

- molt logs in with its workload identity (Kubernetes JWT, or AppRole off-cluster).
  No static bootstrap token where JWT works.
- **One store role per provider.** Each role can read/update only the registered
  paths of that provider's credentials, read their metadata, and call
  `transit/hmac/<key>`. No `list` on the mount, no `sys/`, no policy writes.
- `molt serve` needs only `read`: on `data` of every copy and of
  `<state path>/runs/*`, with `--verify` also on `metadata` of every copy (and
  `update` on `transit/hmac/<key>` for hmac fingerprints). Give it a login of
  its own, not the one that rotates.
- `molt policy` (planned) prints those policies from the registry, so the
  access a credential grants is reviewed in the same change that adds it.
- For real isolation run one `molt serve --providers <set>` per trust domain,
  each with its own service account. One process holding every role is the
  mega-credential this design avoids.
- `cas_required` on every registered path, so a blind overwrite fails.
- Minting credentials (e.g. an admin token that may rotate other tokens) live
  at a path only that provider's role can read.
- `restricted` credentials (unseal, break-glass) are never automatic.
