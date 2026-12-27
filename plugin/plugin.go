// Package plugin defines the four small interfaces molt is built from:
// SecretStore, Provider, Consumer and Notifier. Each environment wires its own
// implementations; molt's core knows nothing about any particular one.
//
// Secret values cross these interfaces as []byte and must never be logged,
// put in errors, or returned in a Notice.
package plugin

import (
	"context"
	"errors"
	"time"
)

// Errors a SecretStore reports. Implementations wrap them, so callers use
// errors.Is. The engine's choice between "roll back" and "stop here and let a
// resume carry on" depends on them.
var (
	// ErrCASConflict: the stored version is not the one the caller expected
	// (someone else wrote in between). Nothing was written.
	ErrCASConflict = errors.New("check-and-set conflict")
	// ErrNotFound: the path, version or field does not exist (or is deleted).
	ErrNotFound = errors.New("not found")
	// ErrDenied: the store refused the request. Nothing was written.
	ErrDenied = errors.New("refused by the store")
	// ErrUnavailable: no usable answer (network, timeout, sealed, 5xx). A write
	// may or may not have happened: read before doing anything else.
	ErrUnavailable = errors.New("no usable answer")
)

// ErrRejected is returned by Provider.Probe when the provider clearly refused
// the value (for example HTTP 401). Any other probe error means "don't know".
var ErrRejected = errors.New("the provider rejected the value")

// ErrUnsupported is returned by an operation a plugin does not offer. The
// engine checks Capabilities first, so seeing it is a bug in the plugin.
var ErrUnsupported = errors.New("operation not supported by this plugin")

// CopyRef names one stored copy of a credential: a path and a field in a store.
type CopyRef struct {
	Store string // store name from the registry
	Path  string
	Field string
}

func (c CopyRef) String() string { return c.Store + ":" + c.Path + "#" + c.Field }

// Secret is a value read from a store, with the store's version number.
type Secret struct {
	Value   []byte
	Version int
}

// Metadata is what a store knows about a path without reading its value.
type Metadata struct {
	CurrentVersion int
	OldestVersion  int
	UpdatedAt      time.Time
	// MaxVersions is how many versions the path keeps; 0 = the store's default.
	MaxVersions int
	// CASRequired is true when the store refuses writes without check-and-set.
	CASRequired bool
	// DeleteVersionAfter is non-zero when the store deletes versions by age.
	DeleteVersionAfter time.Duration
}

// NoWayBack says why this path could lose the old version before a rollback
// needs it, or "" when it keeps it.
func (m Metadata) NoWayBack() string {
	switch {
	case m.MaxVersions == 1:
		return "max_versions is 1, so a write destroys the old value and there is no way back"
	case m.DeleteVersionAfter != 0:
		return "delete_version_after is set, so the old value can vanish before a rollback needs it"
	}
	return ""
}

// SecretStore holds credential copies. First implementation: OpenBao/Vault KV v2.
//
// A path holds one or more fields and has one version number that grows with
// every write. Writes are per path, so two fields on one path change together.
// Fields the caller does not name are always kept as they are.
type SecretStore interface {
	// Read returns the current value and version of one field.
	Read(ctx context.Context, ref CopyRef) (Secret, error)
	// ReadVersion returns what the field held in an earlier version.
	ReadVersion(ctx context.Context, ref CopyRef, version int) (Secret, error)
	// Write sets fields of path to value, only if the current version equals
	// cas (0 = path must not exist). It returns the new version.
	Write(ctx context.Context, path string, fields []string, value []byte, cas int) (int, error)
	// Rollback sets fields of path back to what they held in version, as a new
	// version and only if the current version equals cas. It returns the new version.
	Rollback(ctx context.Context, path string, fields []string, version, cas int) (int, error)
	// Metadata describes the path without reading a value.
	Metadata(ctx context.Context, path string) (Metadata, error)
}

// CredentialRef is what a Provider gets to identify a credential. ProviderID is
// the provider's own non-secret identifier (token id, key name), if any.
type CredentialRef struct {
	ID         string
	ProviderID string
	Config     map[string]string
	// RunID names the rotation, for Mint: it is called again with the same
	// RunID when the first answer got lost.
	RunID string
}

// Minted is a newly issued credential.
type Minted struct {
	Value      []byte
	ProviderID string
}

// Capabilities says which Provider operations work. A provider that cannot
// Mint is a human step: molt asks a person to create the credential and paste it.
type Capabilities struct {
	Mint     bool
	Probe    bool
	Disable  bool
	Delete   bool
	LastUsed bool
	// TwoLive is true when the old and new credential are valid at the same
	// time. Rollback is only possible when it is true.
	TwoLive bool
}

// Provider issues, checks and retires credentials at their source.
// First implementations: DNSimple (human step + probe), GitLab personal and
// project access tokens, and "manual".
type Provider interface {
	Capabilities() Capabilities
	// Mint makes a new credential. When it is called again for the same run,
	// it removes what the first call left behind, if it can tell.
	Mint(ctx context.Context, cred CredentialRef) (Minted, error)
	// Probe checks the value works, with no side effects. It returns
	// ErrRejected only when the provider clearly refused the value.
	Probe(ctx context.Context, cred CredentialRef, value []byte) error
	// Disable and Delete may be called twice for the same id.
	Disable(ctx context.Context, cred CredentialRef, providerID string) error
	Delete(ctx context.Context, cred CredentialRef, providerID string) error
	// LastUsed reports when the provider last saw the credential; false means
	// that it never did. Not knowing is an error (ErrUnavailable if asking again
	// may help), because molt deletes the old credential on this answer.
	LastUsed(ctx context.Context, cred CredentialRef, providerID string) (time.Time, bool, error)
}

// ProbeChecker is optional: a provider whose probe is set up in the registry
// proves that the probe can say no.
type ProbeChecker interface {
	CheckProbe(ctx context.Context, cred CredentialRef) error
}

// Identifier is optional: a provider that can tell which credential a value is.
// molt then never deletes by an id that somebody mistyped.
type Identifier interface {
	Identify(ctx context.Context, cred CredentialRef, value []byte) (providerID string, err error)
}

// ConsumerRef names one consumer, its plugin configuration, and the value its
// reader must have in the end.
type ConsumerRef struct {
	Type   string
	Config map[string]string
	RunID  string
	// Fingerprint of the value: the new one, or in a rollback the old one.
	Fingerprint string
	// Matches reports whether a value has that fingerprint. It is nil when
	// someone else wrote a copy, so nobody knows what the reader should have.
	Matches func(value []byte) bool
	// Since is when that value was in place: a reader that started later has it.
	Since time.Time
	// OtherSince is set in a rollback: when the new value was first in place. A
	// reader that has not started since then never had it.
	OtherSince time.Time
}

// Consumer makes a reader of the credential pick up the new value.
// First implementations: External Secrets force-sync, Kubernetes rollout
// restart, systemd restart.
type Consumer interface {
	// Refresh returns once the reader has the value, and says what it did in a
	// few words without a value. Called again for the same run and fingerprint
	// (molt was killed, or slept) it must not restart the reader again.
	// ErrUnavailable means "don't know", any other error that the reader
	// did not take the value.
	Refresh(ctx context.Context, ref ConsumerRef) (did string, err error)
}

// ConfigChecker is optional: a consumer that finds mistakes in its config
// before a run begins.
type ConfigChecker interface {
	CheckConfig(cfg map[string]string) error
}

// Severity of a Notice.
type Severity string

const (
	Info    Severity = "info"    // recorded, nobody is pinged
	Action  Severity = "action"  // a person has a step to do (paste, approve)
	Warning Severity = "warning" // rolled back or held; nothing is down
	Page    Severity = "page"    // a consumer may be down
)

// Notice is what a Notifier sends. It carries fingerprints, never values.
type Notice struct {
	Severity     Severity
	CredentialID string
	Provider     string
	Step         string
	Message      string
	OldFP        string
	NewFP        string
	NextAction   string
}

// Notifier tells people about failures and human steps.
// First implementations: Slack, Alertmanager, webhook.
type Notifier interface {
	Notify(ctx context.Context, n Notice) error
}
