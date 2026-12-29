# molt: decisions

Each entry: the decision, why, and what would change it. Newest last.

## D1. A standalone, environment-agnostic service (2026-12-11)
molt is its own public repo, not a script inside one environment's tooling.
The same problem exists in more than one organisation, so the core knows no
hostnames, paths or providers; environments plug in through the registry and
plugins, and real setups live in `examples/` anonymised.

## D2. Go (2026-12-11)
The maintainer's other public tool is Python. molt is Go because it sits in
the OpenBao/Vault/Atlantis/Kubernetes ecosystem (all Go, with mature client
libraries), and a single static binary is easy to run as a CLI, a CronJob or
a service. *Push back if* one language across the maintainer's tools matters
more than that.

## D3. Registry is a file in git (2026-12-11)
Auditable by default: `git log -p` shows who changed what. Fingerprints and
paths only, never values. Strict decoding refuses unknown keys, so a `value:`
can't sneak in.

## D4. Watch window is per provider (2026-12-11)
Different providers have different "is the old one still used?" signals and
risk. `watch_window` is required on every provider; no global default.

## D5. Automatic by default; people only on failure (2026-12-11)
Success is an event-log line. Notices go out for human steps, rollbacks,
holds, pages and pending approvals.

## D6. Deleting old credentials needs approval (2026-12-11)
The default is `await_approval`. A provider can opt in to `auto_delete` once
rotation has proven itself there, and only if it is two_live.

## D7. Reject, never fix (2026-12-11)
The canonicaliser strips ASCII whitespace at the ends and rejects anything
else odd. A value that needs fixing was copied wrong, and a silent fix hides it.

## D8. Fingerprint kinds by entropy (2026-12-11)
sha256 prefix (12 hex) for high-entropy tokens; keyed HMAC via the store's
transit for low-entropy values (a plain hash of a password can be brute-forced
from the fingerprint); SSH public key fingerprints for key pairs.

## D9. Rollback only when two_live (2026-12-11)
If the provider revokes the old credential when minting a new one, restoring
the old value is pointless: a failed probe is `broken` and pages.

## D10. Store-side least privilege (2026-12-11)
One store role per provider, generated from the registry; `cas_required` on
every registered path; restricted credentials are never automatic. For real
isolation, run one molt instance per trust domain with its own identity.

## D11. Terraform stays the applier for Terraform-minted credentials (2026-12-11)
molt doesn't run `terraform apply`. For credentials Terraform mints it opens a
keeper-bump MR, checks the plan only replaces the registered resources, and
lets Atlantis apply (the `atlantis` consumer/provider mode). Anything else in
the plan is a hold.

## D12. OpenTelemetry from day one (2026-12-11)
A root span per run, a child span per state, a span per consumer refresh, and
trace/span ids on every event-log record. Standard `OTEL_*` configuration;
no-op unless an endpoint is set. Tests assert the span sequence with an
in-memory exporter. Requested by the maintainer.

## D13. Dependencies (2026-12-11)
`gopkg.in/yaml.v3` (strict decoding), `golang.org/x/term` (no-echo paste),
OpenTelemetry API/SDK + OTLP/HTTP exporter. Everything else is the standard library.

## D14. Metric names (2026-12-11)
The earlier design's names (`rotation_age_seconds`, `rotation_drift`, ...) with a
`molt_` prefix, per Prometheus naming practice. Alert names stay generic
(`SecretRotationDue`, `SecretFingerprintDrift`).

## D15. The OpenBao client is the standard library (2026-12-23)
molt needs seven API calls. A small `net/http` client keeps the binary small,
and it gives control over three things that matter here: no redirect ever gets
the token, no request body or unknown server message ends up in an error, and
"refused" is separate from "no answer". *Push back if* molt needs response
wrapping, or many more endpoints.

## D16. Test the new value before writing it (2026-12-23)
The design probed only after the write. A bad value then reached consumers for
as long as a rollback takes. The new `test` state probes first, so a value that
never worked is never written. The probe after the switch stays: it reads the
value back from the store.

## D17. The new value is staged in the secret store (2026-12-23)
Refines answer 2 below. Keeping it only in memory loses it with the process,
and a rotate API has already killed the old one by then. It is one more copy of
a secret, for minutes, in a path only molt can read, destroyed with all its
versions afterwards. The state store must be trusted at least as much as the
stores of the copies, which one molt per trust domain (D10) gives.

## D18. "Don't know" never decides (2026-12-23)
A timeout is not a rejection. Rolling back on one would undo good rotations
during a network fault, and going on would hide a bad one. The run stops where
it is and is picked up again.

## D19. The old credential must be seen dead (2026-12-23)
`done` means that the provider rejects the old value, where a probe exists.
For a console-only provider molt waits after the approval until that is so.

## D20. Going back by hand, and skipping the watch (2026-12-23)
A probe sees one request, people see the rest: `molt rollback` works until the
old credential is approved for removal. After a leak the watch window protects
the wrong side, so `molt approve --skip-watch` ends it. Both are recorded in
the run's events. It ends only the wait: a credential that is in use needs one
word more (D31).

## D21. Staged values are destroyed by version (2026-12-23)
Deleting the whole path (metadata) resets the version count. A delete that
arrived late then took the next run's value, and a late write left a value
behind. KV's `destroy` names versions, and the count goes on. The policy line
is `update` on `<mount>/destroy/<base>/staged/<id>`, a smaller right than
deleting metadata.

## D22. A run is tied to the registry entries it began with (2026-12-23)
Before this, a renamed store crashed molt, and another provider or copy list
made it check or delete the wrong thing. Refusing is dull and safe: the way out
is `git`. *Push back if* a run has to survive a move of its paths.

## D23. The lock is a clock plus check-and-set, no fencing token (2026-12-23)
KV v2 cannot check a lock's number in a write to another path. It is not needed
there: the version check does that work, because a run never ends with a path at
the version that a sleeping process expects. For calls to a provider or a
reader nothing can check it, so those have to be harmless when repeated.

## D24. GitLab: create and revoke, never rotate (2026-12-23)
Rotate kills the old token at once, and a retry after a lost answer kills the
new one as well (measured, see [plugins.md](plugins.md)). The price is an issuer
token with more rights than the token it makes. *Push back if* that is worse
for you than a rotation with no way back; the scope `self_rotate` would then
need its own provider type, `two_live: false`.

## D25. molt deletes what it made and nobody uses (2026-12-23)
D6 is about old credentials. A new one from a run that was rolled back or called
off is molt's own, no copy has it, and no registry lists it. It goes at once.

## D26. A restart is recorded where the reader is (2026-12-23)
molt's own state cannot say whether a restart happened in the moment it was
killed. The pod template and systemd can, so molt asks them. For a service that
means one clock: molt must run on that machine. *Push back if* you need
services on other machines; that would be an agent or SSH, and a bigger right.

## D27. The registry is edited as text (2026-12-23)
Writing the YAML out again would lose comments and layout, and a review would
have to read the whole file. molt replaces the four values where they stand,
then reads the result: anything else that changed is a refusal. The push goes
through `git`, with the rights of who runs it: no forge token, no API client.

## D28. A write of the new value is never cut off (2026-12-24)
Losing the lock ends the work's context, and that used to end a staging write
too, after the store had taken it. molt then saw "no answer" and left the new
value in its own path. So the write and its read-back get 10 seconds of their
own. Afterwards molt takes the value away only when the lock went to someone
else *and* the stored run no longer needs it (`State.StagedDone`): the new
holder may have found the value and rely on it. After Ctrl-C it stays, because
`molt resume` uses it, and it may be the only one that works.

## D29. `molt serve` begins read-only (2026-12-25)
Seeing age and drift is useful from the first day, and harmless. Starting
rotations by itself needs providers that have proven themselves, and more
rights. So the first `serve` has a login that can only read, and its code gets
only `Peek` of the run store, no way to open or change a run. The test runs it
with exactly such a login. No authentication on the port: it offers paths,
fingerprint states and dates, never values, and listens on this machine only
unless told otherwise. *Push back if* the names of paths are sensitive too.

## D30. Not knowing who uses the old one stops the run (2026-12-27)
molt asked for the last use before it removed the old credential, and went on
when no answer came. That broke D18 in the one step without a way back. Now it
stops and asks again at the next `molt resume`. It also asks after the approval,
because that can come days after the window. *Push back if* a leaked credential
must go although the provider cannot say who uses it: `--skip-watch` waits for
the answer too. (It was pushed back: D31.)

## D31. After a leak the old one goes even if it is in use (2026-12-29)
The block on a credential that is in use protects a forgotten reader. After a
leak the use can be the thief's, and then the block works for him: as long as he
goes on, the token lives. molt cannot tell the two apart, a person can. So
`--skip-watch` refuses as before, says when the old one was last used, and
names the command that removes it all the same:
`molt approve <id> --skip-watch --even-if-used --reason "WHY"`.

- **Why a second flag** and not `--skip-watch` alone: molt itself names
  `--skip-watch` when somebody approves too early, so it gets typed out of habit,
  and would then cut off a reader that nobody thought of. The second flag alone,
  or without a reason, does nothing.
- **The new one first.** Right before the old one goes, every copy must hold the
  new value and the provider must accept it. If not, nothing is removed and
  nothing is stored: a run in its watch window can still go back.
- **The answer about the last use does not decide here**, so a missing or
  impossible one does not stop it (this narrows D30). It is asked for and
  recorded, and "not known" is written as that, never as "not used".
- **A `hold` is taken up** when the old credential is what it left over. Another
  rotation would leave the leaked one alive, out of molt's sight. This is the
  only way out of an ended run. `molt_rotation_runs_total` then counts both ends.
- **Who** is the login and the machine molt ran under. That is what the machine
  says, no proof. The reason is recorded, so one that holds the value itself is
  refused.

*Push back if* `molt serve` gets an endpoint for approvals: this word should then
need a login of its own.

## Open questions for the maintainer (A/B)
1. **Who writes fingerprints back after a rotation?** A) molt opens a PR/MR
   to the registry repo (needs a narrow git identity; recommended: keeps git
   the single record) / B) molt keeps them in its own run state and the
   registry stays hand-edited.
2. **Where does `molt serve` keep run state** (watch windows last days)?
   A) in the secret store, under a molt-owned KV path (recommended: no new
   stateful dependency) / B) a local volume (SQLite).
3. **Terraform-minted credentials:** A) molt drives Atlantis (keeper MR, plan
   check, comment apply), opt-in per provider (recommended) / B) molt only
   reports them as due, and people rotate through Terraform.
4. **Plugin model:** A) compiled in, one static binary (recommended for now) /
   B) external executables over a JSON stdin/stdout protocol, so plugins can
   be written in any language.
5. **Default deployment:** A) one `molt serve` per trust domain (recommended
   by D10) / B) one CronJob per provider running `molt rotate`.

### Answers (maintainer, 2026-12-11)
All five: **A**. Fingerprints are written back by molt via a PR/MR to the registry repo; run state lives in a
molt-owned KV path in the secret store; Terraform-minted credentials are driven through Atlantis, opt-in per
provider; plugins are compiled in (one static binary); the default deployment is one `molt serve` per trust domain.
