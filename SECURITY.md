# Security policy

molt handles credentials and holds write access to your secret store, so
security bugs here matter. Thanks for reporting them responsibly.

## Reporting a vulnerability

**Please don't open a public issue for a security problem.**

Use GitHub's private reporting: the repository's **Security** tab, then
**Report a vulnerability**. Only the maintainers can see it.

Please include:

- what you found and why it matters (a value in a log or notice, a write
  without check-and-set, a delete without approval, a policy broader than
  documented);
- the molt version and which plugins you use;
- steps to reproduce against a lab setup.

Never include real secrets, tokens or hostnames from your environment.

## What to expect

- An acknowledgement within a few days.
- A fix and an advisory for confirmed issues, crediting you unless you
  prefer otherwise.

## Supported versions

molt has no release yet. Until 1.0, only the latest release gets fixes.
