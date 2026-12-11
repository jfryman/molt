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

// ErrCASConflict is returned by SecretStore.Write when the stored version is
// not the one the caller expected (someone else wrote in between).
var ErrCASConflict = errors.New("check-and-set conflict")

// ErrUnsupported is returned by an operation a plugin does not offer. The
// engine checks Capabilities first, so seeing it is a bug in the plugin.
var ErrUnsupported = errors.New("operation not supported by this plugin")

// CopyRef names one stored copy of a credential: a path and a field in a store.
type CopyRef struct {
	Store string // store name from the registry
	Path  string
	Field string
}

// Secret is a value read from a store, with the store's version number.
type Secret struct {
	Value   []byte
	Version int
}

// Metadata is what a store knows about a path without reading its value.
type Metadata struct {
	CurrentVersion int
	UpdatedAt      time.Time
}

// SecretStore holds credential copies. First implementation: OpenBao/Vault KV v2.
type SecretStore interface {
	// Read returns the current value and version.
	Read(ctx context.Context, ref CopyRef) (Secret, error)
	// Write stores value only if the current version equals cas (0 = path must
	// not exist). It returns the new version or ErrCASConflict.
	Write(ctx context.Context, ref CopyRef, value []byte, cas int) (int, error)
	// Rollback makes the given earlier version current again (as a new version).
	Rollback(ctx context.Context, ref CopyRef, version int) error
	// Metadata returns version and timestamps without reading the value.
	Metadata(ctx context.Context, ref CopyRef) (Metadata, error)
}

// CredentialRef is what a Provider gets to identify a credential. ProviderID is
// the provider's own non-secret identifier (token id, key name), if any.
type CredentialRef struct {
	ID         string
	ProviderID string
	Config     map[string]string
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
	Mint(ctx context.Context, cred CredentialRef) (Minted, error)
	// Probe checks the value works, with no side effects.
	Probe(ctx context.Context, cred CredentialRef, value []byte) error
	Disable(ctx context.Context, cred CredentialRef, providerID string) error
	Delete(ctx context.Context, cred CredentialRef, providerID string) error
	// LastUsed reports when the provider last saw the credential, if it knows.
	LastUsed(ctx context.Context, cred CredentialRef, providerID string) (time.Time, bool, error)
}

// ConsumerRef names one consumer and its plugin configuration.
type ConsumerRef struct {
	Type   string
	Config map[string]string
}

// Consumer makes a reader of the credential pick up the new value.
// First implementations: External Secrets force-sync, Kubernetes rollout
// restart, Atlantis/Terraform, webhook.
type Consumer interface {
	Refresh(ctx context.Context, ref ConsumerRef) error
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
