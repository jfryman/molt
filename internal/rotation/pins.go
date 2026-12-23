package rotation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/jfryman/molt/internal/registry"
)

// Pins are short hashes of the registry entries that a run relies on. A run
// can last for weeks and the registry is edited in between. With another list
// of copies, another provider or another way to compute fingerprints, the rest
// of the run would check, restore or delete the wrong thing.
type Pins map[string]string

// pinsOf leaves out what may change at any time: owner, cadence, descriptions,
// recorded fingerprints, provider_id, consumers, watch_window, auto_delete,
// and how molt logs in to a store.
func pinsOf(reg *registry.Registry, c *registry.Credential) Pins {
	pin := func(v any) string {
		b, _ := json.Marshal(v) // maps are sorted
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:6])
	}
	pr := reg.Providers[c.Provider]
	stores := map[string]map[string]string{}
	addStore := func(name string) {
		if s := reg.Stores[name]; s != nil {
			at := map[string]string{"type": s.Type}
			for _, k := range []string{"address", "namespace", "mount", "transit_mount", "hmac_key", "hmac_key_version"} {
				at[k] = s.Config[k]
			}
			stores[name] = at
		}
	}
	for _, cp := range c.Copies {
		addStore(cp.Store)
	}
	addStore(c.Fingerprint.KeyedBy)
	return Pins{
		"copies":      pin(c.Copies),
		"stores":      pin(stores),
		"provider":    pin([]any{c.Provider, pr.Type, pr.Shape, pr.Caps(), pr.Config}),
		"config":      pin(c.Config),
		"fingerprint": pin([]any{c.Fingerprint.Kind, c.Fingerprint.Len, c.Fingerprint.KeyedBy}),
	}
}

func (p Pins) check(reg *registry.Registry, c *registry.Credential) error {
	if len(p) == 0 {
		return nil
	}
	var changed []string
	for k, now := range pinsOf(reg, c) {
		if was, ok := p[k]; ok && was != now {
			changed = append(changed, k)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(changed)
	return fmt.Errorf("the registry changed since this run began (%s): put that back until the run has ended, by \"molt resume\" or \"molt rollback\"", strings.Join(changed, ", "))
}
