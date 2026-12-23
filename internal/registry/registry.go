// Package registry loads and validates molt's registry: one YAML file that
// lists every credential, where its copies live, who consumes it, and its
// fingerprints. It never holds a secret value; unknown keys (such as "value")
// are rejected.
package registry

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/jfryman/molt/internal/fingerprint"
	"github.com/jfryman/molt/plugin"
)

// Version is the only registry schema version this build reads.
const Version = 1

// Registry is the parsed file.
type Registry struct {
	Version     int                    `yaml:"version"`
	Stores      map[string]*Store      `yaml:"stores"`
	Providers   map[string]*Provider   `yaml:"providers"`
	Notifiers   map[string]*Notifier   `yaml:"notifiers"`
	State       *State                 `yaml:"state"`
	Credentials map[string]*Credential `yaml:"credentials"`
}

// State says where molt keeps its runs: a path in one of the stores that only
// molt uses. Rotating needs it, reading does not.
type State struct {
	Store string `yaml:"store"`
	Path  string `yaml:"path"`
}

// Store is a named secret store instance.
type Store struct {
	Type   string            `yaml:"type"`
	Config map[string]string `yaml:"config"`
}

// Provider is a named provider instance (one account / one API endpoint).
type Provider struct {
	Type        string            `yaml:"type"`
	Shape       string            `yaml:"shape"`        // regex for the whole value; also feeds leak scanners
	WatchWindow Duration          `yaml:"watch_window"` // disable -> delete gap
	TwoLive     *bool             `yaml:"two_live"`     // may only narrow the plugin's capability
	AutoDelete  bool              `yaml:"auto_delete"`  // opt-in: delete after the watch window without approval
	Config      map[string]string `yaml:"config"`

	shape *regexp.Regexp
}

// Notifier is a named notifier instance; Severities filters what it receives.
type Notifier struct {
	Type       string            `yaml:"type"`
	Severities []string          `yaml:"severities"`
	Config     map[string]string `yaml:"config"`
}

// Credential is one rotated secret.
type Credential struct {
	Provider    string            `yaml:"provider"`
	Owner       string            `yaml:"owner"`
	Description string            `yaml:"description"`
	Cadence     Duration          `yaml:"cadence"`
	Auto        bool              `yaml:"auto"`       // false = report only
	Restricted  bool              `yaml:"restricted"` // break-glass/unseal class: never automatic
	Entropy     string            `yaml:"entropy"`    // high (default) | low
	ProviderID  string            `yaml:"provider_id"`
	LastRotated *time.Time        `yaml:"last_rotated"`
	Fingerprint FingerprintSpec   `yaml:"fingerprint"`
	Copies      []Copy            `yaml:"copies"`
	Consumers   []Consumer        `yaml:"consumers"`
	Config      map[string]string `yaml:"config"`
}

// FingerprintSpec records how and what to compare.
type FingerprintSpec struct {
	Kind     fingerprint.Kind `yaml:"kind"`
	Len      int              `yaml:"len"`
	Current  string           `yaml:"current"`
	Previous string           `yaml:"previous"`
	// KeyedBy names the store whose transit key computes hmac fingerprints.
	KeyedBy string `yaml:"keyed_by"`
}

// Copy is one place the value is stored.
type Copy struct {
	Store string `yaml:"store"`
	Path  string `yaml:"path"`
	Field string `yaml:"field"`
}

// Consumer is one reader of the value and how to refresh it.
type Consumer struct {
	Type   string            `yaml:"type"`
	Config map[string]string `yaml:"config"`
}

// Key names the reader: the type and the config keys the type requires.
func (c *Consumer) Key() string {
	d, _ := plugin.Lookup(plugin.KindConsumer, c.Type)
	key := c.Type
	for _, k := range d.Required {
		key += "|" + c.Config[k]
	}
	return key
}

// ShapeRegexp returns the compiled, anchored shape (nil if none).
func (p *Provider) ShapeRegexp() *regexp.Regexp { return p.shape }

// Caps returns the provider's effective capabilities: the plugin's, narrowed
// by the registry (two_live may only be turned off).
func (p *Provider) Caps() plugin.Capabilities {
	d, _ := plugin.Lookup(plugin.KindProvider, p.Type)
	c := d.Caps
	if d.ProbeKey != "" && p.Config[d.ProbeKey] != "" {
		c.Probe = true
	}
	if p.TwoLive != nil && !*p.TwoLive {
		c.TwoLive = false
	}
	return c
}

// Load reads and validates a registry file.
func Load(path string) (*Registry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes strictly (unknown keys are errors) and validates.
func Parse(b []byte) (*Registry, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var r Registry
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// ValidationError collects every problem found, so one run shows them all.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return "registry invalid:\n  - " + strings.Join(e.Problems, "\n  - ")
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// Validate checks references, types, durations and fingerprints.
func (r *Registry) Validate() error {
	var p []string
	add := func(f string, a ...any) { p = append(p, fmt.Sprintf(f, a...)) }

	if r.Version != Version {
		add("version: got %d, this molt reads %d", r.Version, Version)
	}
	for _, name := range sortedKeys(r.Stores) {
		s := r.Stores[name]
		if !idRe.MatchString(name) {
			add("stores.%s: bad name", name)
		}
		checkPlugin(add, "stores."+name, plugin.KindStore, s.Type, s.Config)
	}
	for _, name := range sortedKeys(r.Providers) {
		pr := r.Providers[name]
		where := "providers." + name
		if !idRe.MatchString(name) {
			add("%s: bad name", where)
		}
		checkPlugin(add, where, plugin.KindProvider, pr.Type, pr.Config)
		if pr.WatchWindow <= 0 {
			add("%s.watch_window: required (for example 7d)", where)
		}
		if re, err := fingerprint.CompileShape(pr.Shape); err != nil {
			add("%s.shape: %v", where, err)
		} else {
			pr.shape = re
		}
		if pr.TwoLive != nil && *pr.TwoLive {
			if d, ok := plugin.Lookup(plugin.KindProvider, pr.Type); ok && !d.Caps.TwoLive {
				add("%s.two_live: %s cannot keep two credentials live; only false is allowed", where, pr.Type)
			}
		}
		if pr.AutoDelete && !pr.Caps().TwoLive {
			add("%s.auto_delete: needs a two_live provider", where)
		}
	}
	for _, name := range sortedKeys(r.Notifiers) {
		n := r.Notifiers[name]
		checkPlugin(add, "notifiers."+name, plugin.KindNotifier, n.Type, n.Config)
		for _, s := range n.Severities {
			switch plugin.Severity(s) {
			case plugin.Info, plugin.Action, plugin.Warning, plugin.Page:
			default:
				add("notifiers.%s.severities: unknown %q", name, s)
			}
		}
	}
	if len(r.Credentials) == 0 {
		add("credentials: empty")
	}
	if st := r.State; st != nil {
		if _, ok := r.Stores[st.Store]; !ok {
			add("state.store: %q is not defined under stores", st.Store)
		}
		if st.Path == "" || strings.Trim(st.Path, "/") != st.Path {
			add("state.path: required, without a slash at either end")
		}
	}
	for _, id := range sortedKeys(r.Credentials) {
		r.validateCredential(add, id, r.Credentials[id])
	}
	if len(p) > 0 {
		return &ValidationError{Problems: p}
	}
	return nil
}

func (r *Registry) validateCredential(add func(string, ...any), id string, c *Credential) {
	w := "credentials." + id
	if !idRe.MatchString(id) {
		add("%s: bad id (lowercase, digits, . _ -)", w)
	}
	if _, ok := r.Providers[c.Provider]; !ok {
		add("%s.provider: %q is not defined under providers", w, c.Provider)
	}
	if c.Owner == "" {
		add("%s.owner: required", w)
	}
	if pr := r.Providers[c.Provider]; pr != nil {
		d, _ := plugin.Lookup(plugin.KindProvider, pr.Type)
		for _, k := range d.CredRequired {
			if c.Config[k] == "" {
				add("%s.config.%s: required by %s", w, k, pr.Type)
			}
		}
		if days, err := strconv.Atoi(pr.Config["lifetime_days"]); err == nil && c.Cadence > 0 &&
			time.Duration(days)*24*time.Hour <= time.Duration(c.Cadence)+time.Duration(pr.WatchWindow) {
			add("%s.cadence: a new credential lives %d days (lifetime_days), so it would end before the next rotation is through", w, days)
		}
	}
	if c.Cadence <= 0 {
		add("%s.cadence: required (for example 90d)", w)
	}
	if c.Restricted && c.Auto {
		add("%s: restricted credentials are never auto", w)
	}
	switch c.Entropy {
	case "", "high", "low":
	default:
		add("%s.entropy: high or low", w)
	}
	f := &c.Fingerprint
	switch f.Kind {
	case fingerprint.SHA256:
		if c.Entropy == "low" {
			add("%s.fingerprint.kind: low-entropy values need hmac (a plain hash can be brute-forced)", w)
		}
		if f.Len == 0 {
			f.Len = fingerprint.DefaultSHA256Len
		}
	case fingerprint.HMAC:
		if f.Len == 0 {
			f.Len = fingerprint.DefaultHMACLen
		}
		if err := r.resolveKeyedBy(c); err != nil {
			add("%s.fingerprint.keyed_by: %v", w, err)
		}
	case fingerprint.PubKey:
	case "":
		add("%s.fingerprint.kind: required (sha256, hmac or pubkey)", w)
	default:
		add("%s.fingerprint.kind: unknown %q", w, f.Kind)
	}
	if f.Kind != fingerprint.PubKey && f.Kind != "" && (f.Len < fingerprint.MinLen || f.Len > fingerprint.MaxLen) {
		add("%s.fingerprint.len: %d out of range", w, f.Len)
	}
	for _, slot := range []struct{ name, v string }{{"current", f.Current}, {"previous", f.Previous}} {
		if slot.v == "" || slot.v == "unknown" || slot.v == "unreadable" {
			continue
		}
		if f.Kind == fingerprint.PubKey {
			continue
		}
		if len(slot.v) != f.Len || !isHex(slot.v) {
			add("%s.fingerprint.%s: want %d lowercase hex chars", w, slot.name, f.Len)
		}
	}
	if len(c.Copies) == 0 {
		add("%s.copies: at least one", w)
	}
	seen := map[Copy]bool{}
	for i, cp := range c.Copies {
		if _, ok := r.Stores[cp.Store]; !ok {
			add("%s.copies[%d].store: %q is not defined under stores", w, i, cp.Store)
		}
		if cp.Path == "" || cp.Field == "" {
			add("%s.copies[%d]: path and field are required", w, i)
		}
		if seen[cp] {
			add("%s.copies[%d]: duplicate", w, i)
		}
		seen[cp] = true
		if st := r.State; st != nil && cp.Store == st.Store && strings.HasPrefix(cp.Path+"/", st.Path+"/") {
			add("%s.copies[%d]: inside state.path, which is molt's own", w, i)
		}
	}
	readers := map[string]bool{}
	for i, cs := range c.Consumers {
		checkPlugin(add, fmt.Sprintf("%s.consumers[%d]", w, i), plugin.KindConsumer, cs.Type, cs.Config)
		if k := cs.Key(); len(cs.Config) > 0 && readers[k] {
			add("%s.consumers[%d]: the same reader twice, so it would be restarted twice", w, i)
		} else {
			readers[k] = true
		}
	}
}

// resolveKeyedBy fills in which store computes hmac fingerprints when only one
// can. All copies use the same key, or their fingerprints could not be compared.
func (r *Registry) resolveKeyedBy(c *Credential) error {
	f := &c.Fingerprint
	if f.KeyedBy != "" {
		if s, ok := r.Stores[f.KeyedBy]; !ok || s.Config["hmac_key"] == "" {
			return fmt.Errorf("%q is not a store with an hmac_key", f.KeyedBy)
		}
		return nil
	}
	var have []string
	for _, name := range sortedKeys(r.Stores) {
		if r.Stores[name].Config["hmac_key"] != "" {
			have = append(have, name)
		}
	}
	if len(have) != 1 {
		return fmt.Errorf("name the store that computes the hmac (stores with an hmac_key: %d)", len(have))
	}
	f.KeyedBy = have[0]
	return nil
}

func checkPlugin(add func(string, ...any), where string, k plugin.Kind, typ string, cfg map[string]string) {
	d, ok := plugin.Lookup(k, typ)
	if !ok {
		add("%s.type: unknown %s %q (known: %s)", where, k, typ, strings.Join(plugin.Types(k), ", "))
		return
	}
	for _, req := range d.Required {
		if cfg[req] == "" {
			add("%s.config.%s: required by %s", where, req, typ)
		}
	}
}

func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// IDs returns credential ids in a stable order.
func (r *Registry) IDs() []string { return sortedKeys(r.Credentials) }

// Duration accepts Go durations plus a "d" (days) suffix: "30d", "36h", "90m".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

// ParseDuration parses "30d" or any time.ParseDuration string.
func ParseDuration(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n < 0 {
			return 0, fmt.Errorf("bad duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return 0, errors.New("bad duration " + strconv.Quote(s))
	}
	return v, nil
}

func (d Duration) String() string {
	t := time.Duration(d)
	if t%(24*time.Hour) == 0 {
		return strconv.Itoa(int(t/(24*time.Hour))) + "d"
	}
	return t.String()
}
