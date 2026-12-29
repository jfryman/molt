# Changelog

All notable changes to molt are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and molt uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Design (lode/): registry format, state machine, plugin interfaces, run modes.
- `molt fingerprint --stdin`: canonical form + sha256 prefix, registry shape and lookup.
- `molt plan`: offline dry run over a registry.
- `openbao-kv2` store: OpenBao or Vault KV v2 with check-and-set, per-field rollback, transit HMAC, JWT, AppRole or token login.
- `molt drift` and `molt verify`, with `molt_rotation_*` metrics in the Prometheus text format.
- `manual` provider with an optional HTTP probe, which can check whose value it is; `none` consumer.
- `molt rotate`, `resume`, `approve`, `rollback` and `status`, end to end for the `manual` provider; JSON event log.
- Runs survive a restart: state, lock and staged value in the secret store.
- The new value is probed before anything is written, and the old one must be rejected before a run is done.
- `molt record`: the new fingerprint, date and provider id go into the registry, as a diff, in the file, or as a branch with a merge request.
- `external-secrets`, `k8s-rollout-restart` and `systemd-restart` consumers. No reader is restarted twice for the same value.
- `gitlab-pat` and `gitlab-project-token` providers: create, probe, revoke, last used.
- molt checks `provider_id` against the stored value where the provider can tell, and finds it out when it is missing.
- A credential that molt made in a run that was rolled back or called off is deleted again.
- `molt rollback` also calls off a run that has not written anything yet, or that stopped half way.
- Rotation state machine (pure logic, tested with fakes); plugin interfaces and catalog.
- `molt approve ID --skip-watch --even-if-used --reason "WHY"`: after a leak, removes the old credential also when it is in use, once the new one is proven to work. It takes up a run that ended in `hold` for that. The run records who, why, and the last use before it.
- `molt serve`, read-only: age, drift and the state of runs as Prometheus metrics on `/metrics`, `/healthz`, and tested example alerts.

### Changed
- Policy: the staged value needs `update` on `<mount>/destroy/<base>/staged/<id>`, no longer `delete` on its metadata.
- A `hold` with the old credential left over says so, and names the command for a leak. So does `approve` when the run has ended that way.
- molt says that a use in the last minutes may be missing, and when the provider's time is ahead of its own clock.
- A run stops when the registry entries it relies on change before it ends.

### Fixed
- After a leak, whoever went on using the old credential kept it alive, because molt does not remove one that is in use.
- A GitLab answer whose `last_used_at` is not a time made it impossible to revoke the token.
- The old credential was removed also when the provider gave no answer to "when was it last used". Now the run stops and says so, and it asks again after the approval.
- A molt that lost its lock, or was interrupted, right while it staged the new value could leave it in the state path, or remove one that the run still needed.
- A molt that slept for longer than its lock could remove the next run's staged value, or leave one behind.
- A lost or doubled answer of the store was taken for another molt, and could lock a credential for a minute.
- A 404 or 403 from a proxy in front of the store was taken for the store's answer; a login that ended early for a refusal.
- A store renamed in the registry during a run crashed molt.
