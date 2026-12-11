# molt: practices

## Changing code

- Go, module `github.com/jfryman/molt`. Standard library first; each new
  dependency needs a line in [decisions.md](decisions.md).
- Layout: `cmd/molt` (main), `internal/cli`, `internal/fingerprint`,
  `internal/registry`, `internal/rotation` (state machine), `plugin/`
  (public interfaces, so third parties can implement them).
- The state machine's legal moves are the `transitions` table in
  `internal/rotation/states.go`. A new state or edge changes that table, its
  test, and the diagram in [architecture.md](architecture.md) in one commit.
- Secret values are `[]byte`, never formatted into errors, events, notices or
  logs. Tests use obviously fake values and assert they don't leak.
- Update the lode in the same commit as the change.

## Testing

- `gofmt -l .` prints nothing; `go vet ./...`; `go test -race ./...`.
- GitHub Actions `ci` runs the same on every PR and push to `main`;
  `gitleaks` scans history; `canon-guard` protects `canon/`.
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
5. The internal GitLab copy follows `main` automatically: `.github/workflows/gitlab-mirror.yml`
   pushes it on every push to `main` (main only, no tags, no PRs). It never force-pushes, so a red
   run means the copy diverged: fix it by hand, then re-run. URL and token (repo variable
   `GITLAB_MIRROR_URL`, secret `GITLAB_MIRROR_TOKEN`) are managed in the maintainer's infra
   Terraform (`gitlab-projects` root). Never push to the copy directly.

## Canon
- `canon/` holds the maintainer's design docs, requirements and decisions; code + lode derive from it.
  Agents read and cite it, never edit it. enforced-by: CI `canon-guard` + CODEOWNERS `/canon/ @jfryman`.
  Conflict with canon: quote it in an issue/PR comment, the maintainer edits.
