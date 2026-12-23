package plugin

import "sort"

// Kind of plugin.
type Kind string

const (
	KindStore    Kind = "store"
	KindProvider Kind = "provider"
	KindConsumer Kind = "consumer"
	KindNotifier Kind = "notifier"
)

// Descriptor describes a plugin type without instantiating it, so the registry
// can be validated and planned offline. Required lists config keys the
// registry entry must set.
type Descriptor struct {
	Kind     Kind
	Type     string
	Summary  string
	Caps     Capabilities // providers only
	Required []string
	// CredRequired lists config keys that each credential of the provider must set.
	CredRequired []string
	// ProbeKey is a config key that turns the probe on (Caps.Probe is false without it).
	ProbeKey string
	// Implemented is false while only the descriptor exists (skeleton).
	Implemented bool
}

var builtin = []Descriptor{
	{Kind: KindStore, Type: "openbao-kv2", Summary: "OpenBao or Vault KV v2 (check-and-set writes), transit/hmac for keyed fingerprints", Required: []string{"address", "mount", "auth"}, Implemented: true},

	{Kind: KindProvider, Type: "dnsimple", Summary: "DNSimple account token: minted in the console (human step), probed via /whoami",
		Caps: Capabilities{Probe: true, TwoLive: true}},
	{Kind: KindProvider, Type: "gitlab-pat", Summary: "GitLab personal access token: create a new one, revoke the old one later (needs an administrator's token)",
		Caps:     Capabilities{Mint: true, Probe: true, Delete: true, LastUsed: true, TwoLive: true},
		Required: []string{"url"}, CredRequired: []string{"user_id", "name", "scopes"}, Implemented: true},
	{Kind: KindProvider, Type: "gitlab-project-token", Summary: "GitLab project access token: create a new one, revoke the old one later (needs a maintainer's token)",
		Caps:     Capabilities{Mint: true, Probe: true, Delete: true, LastUsed: true, TwoLive: true},
		Required: []string{"url"}, CredRequired: []string{"project", "name", "scopes", "access_level"}, Implemented: true},
	{Kind: KindProvider, Type: "manual", Summary: "anything else: a person mints, disables and deletes; molt writes, refreshes and tracks",
		Caps: Capabilities{TwoLive: true}, ProbeKey: "probe_url", Implemented: true},

	{Kind: KindConsumer, Type: "external-secrets", Summary: "External Secrets Operator: ask for a sync, wait until the Secret has the value", Required: []string{"namespace", "name", "key"}, Implemented: true},
	{Kind: KindConsumer, Type: "k8s-rollout-restart", Summary: "restart a Deployment/StatefulSet/DaemonSet and wait until it is ready", Required: []string{"namespace", "kind", "name"}, Implemented: true},
	{Kind: KindConsumer, Type: "systemd-restart", Summary: "restart a systemd service on this machine and see it stay up", Required: []string{"unit"}, Implemented: true},
	{Kind: KindConsumer, Type: "atlantis", Summary: "Atlantis/Terraform: re-render tfvars or drive a keeper MR through Atlantis", Required: []string{"repo"}},
	{Kind: KindConsumer, Type: "webhook", Summary: "POST to a URL; 2xx = refreshed", Required: []string{"url"}},
	{Kind: KindConsumer, Type: "none", Summary: "reads the store on every run; nothing to do", Implemented: true},

	{Kind: KindNotifier, Type: "slack", Summary: "Slack incoming webhook or bot message", Required: []string{"webhook_url_from"}},
	{Kind: KindNotifier, Type: "alertmanager", Summary: "post alerts to Alertmanager's API", Required: []string{"url"}},
	{Kind: KindNotifier, Type: "webhook", Summary: "POST the Notice as JSON", Required: []string{"url"}},
}

// Lookup returns the descriptor for a kind and type.
func Lookup(k Kind, typ string) (Descriptor, bool) {
	for _, d := range builtin {
		if d.Kind == k && d.Type == typ {
			return d, true
		}
	}
	return Descriptor{}, false
}

// Types lists the known types of a kind, sorted.
func Types(k Kind) []string {
	var out []string
	for _, d := range builtin {
		if d.Kind == k {
			out = append(out, d.Type)
		}
	}
	sort.Strings(out)
	return out
}
