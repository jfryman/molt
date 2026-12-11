# Changelog

All notable changes to molt are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and molt uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Design (lode/): registry format, state machine, plugin interfaces, run modes.
- `molt fingerprint --stdin`: canonical form + sha256 prefix, registry shape and lookup.
- `molt plan`: offline dry run over a registry.
- Rotation state machine (pure logic, tested with fakes); plugin interfaces and catalog.
