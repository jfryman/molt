# How to rotate one credential

For a credential that lives in OpenBao or Vault KV v2. This page is about one
that a person makes at the provider (a console, or an API without a plugin).
With a provider that has an API (GitLab), molt makes and removes it itself:
leave out the paste in section 2 and the removal in section 3. molt tests the new
value, writes it, checks it in place, watches, and goes back if it does not
work. You make the new one, remove the old one, and approve that.

You need the `molt` binary, a registry file, and a login for molt with the
policy below. Start from [examples/manual/registry.yaml](../examples/manual/registry.yaml).
Tests run exactly these steps with exactly this policy
(`internal/cli/rotate_test.go`).

## 1. Before the first time

**Find every copy and every reader.** A copy that is not in the registry keeps
the old value, and breaks when the old credential goes. This is the step that
goes wrong in practice; the store's audit log shows who reads a path.

**Write the registry entry.** `copies`: every `store`, `path`, `field`.
`consumers`: every reader, in the order in which the value reaches them.

| The reader | Consumer |
|---|---|
| asks the store every time | `none` |
| gets it through External Secrets | `external-secrets` |
| is a Deployment that takes it at its start | `k8s-rollout-restart`, after `external-secrets` |
| is a systemd service on molt's machine that takes it at its start | `systemd-restart` |

Their settings are in [plugins.md](plugins.md). Set `auto: true`.

**Not for these yet:**
- a credential of two parts that change together (key id + key): molt writes one
  value to all its copies;
- a value that Terraform or another tool writes: that tool would put its own
  back. Rotate it there.

**Give it a probe** (`probe_url`, see [plugins.md](plugins.md)): a harmless
request that works only with a valid value. Without one, molt cannot tell a good
value from a bad one and cannot roll back by itself. If the provider can say
whose value it is, set `probe_expect` too.

**Can two values work at once?** If making a new one kills the old one (one
token per user), set `two_live: false` on the provider. Then there is no way
back: readers fail from the moment you make the new one until they have it, and
a new value that fails ends `broken`.

**Give molt a narrow policy.** One `data` and one `metadata` line per path of
this credential, and the four state paths:

```hcl
path "secret/data/status-page/api"     { capabilities = ["read", "update"] }
path "secret/metadata/status-page/api" { capabilities = ["read"] }

path "secret/data/molt/runs/status-page-token"       { capabilities = ["create", "read", "update"] }
path "secret/data/molt/locks/status-page-token"      { capabilities = ["create", "read", "update"] }
path "secret/data/molt/staged/status-page-token"     { capabilities = ["create", "read", "update"] }
path "secret/destroy/molt/staged/status-page-token"  { capabilities = ["update"] }
```

Nobody else should be able to read `molt/staged/*`: during a rotation it holds
the new value. An hmac fingerprint also needs `update` on
`transit/hmac/<key>`.

**Check it all**, which changes nothing:

```sh
export MOLT_REGISTRY=registry.yaml
molt verify status-page-token
```

Go on when it says `probe ok` and lists no problem. Put the fingerprint it shows
into the registry as `current`.

## 2. Rotate

1. At the provider, create a new credential with the same rights. **Keep the old one**
   (with `two_live: false` it stops now, so go on at once).
2. Hand it to molt. It asks for the value and does not show it:

   ```sh
   molt rotate status-page-token --paste
   ```

   From a file or another program, pipe it in. Never type it as an argument.
3. Read the last lines:

| It ends with | Meaning | Do |
|---|---|---|
| `watch` | the new value is in every copy and works; the old one works too | go to section 3 |
| `value not taken` | not pasted cleanly, or it is the old one; nothing changed | paste again, same command |
| `failed` | the provider rejects the new value, or molt could not read something; nothing was written | fix it, start again |
| `hold` | copies disagree, or someone else wrote one; their write is kept | look at the reason, fix, start again. In section 3 it means that the old one is still there: do what `next:` says |
| `rolled_back` | the new value stopped working in place; the old one is back and works | find out why before you try again |
| `broken` | neither value is known to work | act now, see below |
| `stopped: ...` | the store or provider gave no answer, or you interrupted it | what it says after `next:`, mostly `molt resume status-page-token`; an approval that stopped has to be given again |

4. `molt record status-page-token --push origin --merge-request` records the new
   fingerprint in the registry ([registry.md](registry.md), "Who edits it").
   The next rotation holds until you do.

## 3. Watch, approve, remove the old one

- During the watch window both work. If something breaks that the probe did not
  see: `molt rollback status-page-token` puts the old value back.
  If you had recorded the new fingerprint already, `molt record` changes it back.
- After the window: `molt resume status-page-token`, then
  `molt approve status-page-token`. There is no way back from here.
  Where the provider can tell, the notice says when the old one was last used.
  Think of readers that come rarely before you approve
  ([plugins.md](plugins.md), "What last used is worth").
- Remove the old credential at the provider, then run `molt resume
  status-page-token` once more. It ends `done` only when the provider rejects
  the old value.

`molt status` shows where every credential is and what comes next.

**After a leak**, do not wait for the window. Right after step 2:

```sh
molt approve status-page-token --skip-watch --even-if-used --reason "it was in a public log"
```

- It proves once more that the new one works. If not, nothing is removed.
- It removes the old one although somebody still uses it: that may be the thief.
  A reader you forgot is cut off too. The output says when the old one was last
  used, as far as the provider knows; look there for who it was.
- It says `done` when the provider rejects the old one. Where molt cannot remove
  it by itself, it waits: remove it at the provider, `molt resume`.
- With `--skip-watch` alone molt refuses when the old one was used after the
  rotation, and the run ends in `hold`. The command above takes that run up. Do
  not rotate again first: molt then no longer knows the leaked one.
- The run keeps who gave the word, the reason and the last use. Leave the value
  itself out of the reason.

## When it goes wrong

- **You want to stop, wherever it is.** `molt rollback status-page-token`. It
  puts the old value back where the new one was written, and ends the run.
- **`the registry changed since this run began`.** Put back what it names
  (`git diff`), end the run, then make the change.
- **molt or the machine died.** Wait a minute for its lock to end, then
  `molt resume`. It carries on or rolls back.
- **`another molt is working on this credential`.** It says who and until when.
- **`broken`.** The new value is still in `molt/staged/<id>` and the old one in
  the version history of the copy. Test both at the provider, put the one that
  works into every copy, set `current` in the registry to its fingerprint
  (`molt fingerprint --stdin`), then rotate again with `--discard-staged`.
- **The old value is wanted after `done`.** It is in the version history but
  dead at the provider. Rotate again.
