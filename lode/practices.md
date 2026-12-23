# molt: practices

## Changing code

- Go, module `github.com/jfryman/molt`. Standard library first; each new
  dependency needs a line in [decisions.md](decisions.md).
- Layout: `cmd/molt` (main), `internal/cli`, `internal/fingerprint`,
  `internal/registry`, `internal/rotation` (state machine), `internal/baotest`
  (test server), `plugin/` (public interfaces, so third parties can implement
  them) with the built-in ones below it (`plugin/store/openbao`).
- The state machine's legal moves are the `transitions` table in
  `internal/rotation/states.go`. A new state or edge changes that table, its
  test, and the diagram in [architecture.md](architecture.md) in one commit.
- Secret values are `[]byte`, never formatted into errors, events, notices or
  logs. Arguments are never repeated in an error either (someone may have typed
  a value there): commands parse flags with `cli.parse`. Tests use obviously fake values and assert they don't leak.
- Update the lode in the same commit as the change.

## Testing

- `gofmt -l .` prints nothing; `go vet ./...`; `go test -race ./...`.
- GitHub Actions `ci` runs the same on every PR and push to `main`;
  `gitleaks` scans history; `canon-guard` protects `canon/`.
- Integration tests start their own OpenBao dev server (`internal/baotest`: in
  memory, this machine only, clean environment, never the person's token file).
  Run them with `export MOLT_TEST_BAO="$(scripts/get-openbao.sh)"`; without it
  they are skipped. In CI a skip is a failure (`MOLT_TEST_REQUIRE_BAO=1`).
  The version and its checksum are pinned in the script and in `baotest.Version`.
- `internal/cli/rotate_test.go` runs molt as a real process with the policy from
  the how-to page, and searches output, event log, traces, stored runs, metrics
  and probe URLs for the test values (plain and base64). Change the page and
  the test together.
- The Kubernetes consumers also run on a kind cluster: `scripts/kind-test.sh`
  (docker, kind, kubectl, helm). The systemd tests need a systemd for the user.
- A new side effect in the engine needs an `e.at("<state>:<what>")` kill point
  behind it; the kill test finds it by itself.
- State-machine changes need a test that walks the full path and checks
  every recorded transition is in the table (see `engine_test.go`).

## Public repo rules

- No environment-specific hostnames, IPs, paths, account ids or organisation
  names in code, defaults, tests, docs or commit messages. Real setups go in
  `examples/` with made-up names (`*.example`, `lab.example`).
- Check before pushing:
  `grep -rniE "<your org and host patterns>" --exclude-dir=.git .`

## Merging

- PRs to `main` on GitHub; CI green; the maintainer reviews `canon/` changes
  (CODEOWNERS).

## Releasing (not yet: no tags until the OpenBao store plugin works)

Same shape as the maintainer's other public tools:

1. A PR bumps `CHANGELOG.md` (`## [X.Y.Z] - date`). Merge it.
2. Annotated, signed tag on the merge commit: `git tag -s vX.Y.Z -m "molt X.Y.Z"`, push it to GitHub.
3. A release workflow (to add) builds static binaries and a multi-arch image
   `ghcr.io/jfryman/molt:vX.Y.Z` with SBOM and provenance.
4. `gh release create vX.Y.Z --notes-file <changelog section>`.
5. Nothing to push elsewhere: the internal copy follows on its own (below).

## Internal read-only copy
The maintainer keeps a read-only copy of this repo on his internal GitLab. It pulls the default branch
and tags from here on a schedule, so his lode reader (lode-runner) can read this lode without leaving his
network. GitHub is the source of truth. Never push to the copy: a diverged copy is reset to GitHub.

## Canon
- `canon/` holds the maintainer's design docs, requirements and decisions; code + lode derive from it.
  Agents read and cite it, never edit it. enforced-by: CI `canon-guard` + CODEOWNERS `/canon/ @jfryman`.
  Conflict with canon: quote it in an issue/PR comment, the maintainer edits.
