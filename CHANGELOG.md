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
- Rotation state machine (pure logic, tested with fakes); plugin interfaces and catalog.
