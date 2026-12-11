# molt: terminology

- **credential** - one secret molt rotates (a token, key or password), identified by a registry id.
- **copy** - one place a credential's value is stored: store + path + field.
- **consumer** - something that reads the credential and may need a refresh to pick up a new value.
- **registry** - the YAML file listing credentials, copies, consumers and fingerprints. Never values.
- **fingerprint** - a short hash of the canonical value (`sha256:<12 hex>`, `hmac:<16 hex>` or `pubkey:<base64>`), used to compare copies without seeing them.
- **canonical form** - the value with leading/trailing ASCII whitespace stripped; rejected if anything else is odd.
- **shape** - the provider's regex for a whole valid value; used for validation and for leak scanners.
- **provider** - the system that issues the credential (an API or a console). Plugin type + registry instance.
- **human step** - a provider with no mint API: molt asks a person to create the value and paste it on stdin.
- **two_live** - old and new credential can both be valid at once. Needed for rollback.
- **probe** - a cheap, side-effect-free check that a value works at the provider.
- **watch window** - per-provider time between disabling and deleting the old credential.
- **drift** - copies of one credential whose fingerprints disagree, or disagree with the registry.
- **run** - one rotation of one credential through the state machine, with its event log.
- **restricted** - a credential molt must never rotate automatically (unseal, break-glass).
- **report-only** - `auto: false`: molt tracks age and drift but does not rotate.
- **CAS** - check-and-set: a write that succeeds only if the stored version is the expected one.
