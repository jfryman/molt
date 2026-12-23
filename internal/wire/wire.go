// Package wire builds the plugins a set of registry credentials needs.
package wire

import (
	"context"
	"errors"
	"fmt"

	"github.com/jfryman/molt/internal/fingerprint"
	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/plugin"
	"github.com/jfryman/molt/plugin/consumer/externalsecrets"
	"github.com/jfryman/molt/plugin/consumer/k8srollout"
	"github.com/jfryman/molt/plugin/consumer/none"
	"github.com/jfryman/molt/plugin/consumer/systemd"
	"github.com/jfryman/molt/plugin/provider/gitlab"
	"github.com/jfryman/molt/plugin/provider/manual"
	"github.com/jfryman/molt/plugin/store/openbao"
)

// Plugins holds ready instances, keyed the way the engine wants them.
type Plugins struct {
	Stores    map[string]plugin.SecretStore // by store name
	Keyed     map[string]fingerprint.Keyed  // by store name, stores with an hmac key
	Providers map[string]plugin.Provider    // by provider name
	Consumers map[string]plugin.Consumer    // by consumer type
	// Skipped says why a provider or consumer type could not be built. Reading
	// copies works without them; rotating does not.
	Skipped map[string]error

	open []*openbao.Store
}

// Build creates what the given credentials need, and nothing else, so a run
// logs in only where it has to. Nothing connects yet.
func Build(reg *registry.Registry, ids []string) (*Plugins, error) {
	p := &Plugins{Stores: map[string]plugin.SecretStore{}, Keyed: map[string]fingerprint.Keyed{},
		Providers: map[string]plugin.Provider{}, Consumers: map[string]plugin.Consumer{}, Skipped: map[string]error{}}
	for _, id := range ids {
		c, ok := reg.Credentials[id]
		if !ok {
			return nil, fmt.Errorf("no credential %q in the registry", id)
		}
		names := []string{}
		for _, cp := range c.Copies {
			names = append(names, cp.Store)
		}
		if c.Fingerprint.Kind == fingerprint.HMAC {
			names = append(names, c.Fingerprint.KeyedBy)
		}
		for _, n := range names {
			if err := p.store(reg, n); err != nil {
				return nil, err
			}
		}
		if err := p.provider(reg, c.Provider); err != nil {
			return nil, err
		}
		for _, cs := range c.Consumers {
			switch cs.Type {
			case none.Type:
				p.Consumers[cs.Type] = none.Consumer{}
			case externalsecrets.Type:
				p.Consumers[cs.Type] = externalsecrets.Consumer{}
			case k8srollout.Type:
				p.Consumers[cs.Type] = k8srollout.Consumer{}
			case systemd.Type:
				p.Consumers[cs.Type] = systemd.Consumer{}
			default:
				p.Skipped["consumer "+cs.Type] = errors.New("this consumer type is not built yet")
				continue
			}
			if x, ok := p.Consumers[cs.Type].(plugin.ConfigChecker); ok {
				if err := x.CheckConfig(cs.Config); err != nil { // checks need no consumer, rotations do
					p.Skipped["consumer "+cs.Type] = err
				}
			}
		}
	}
	return p, nil
}

func (p *Plugins) store(reg *registry.Registry, name string) error {
	if _, done := p.Stores[name]; done {
		return nil
	}
	cfg := reg.Stores[name]
	if cfg.Type != openbao.Type {
		return fmt.Errorf("stores.%s: type %q is not built yet", name, cfg.Type)
	}
	s, err := openbao.New(cfg.Config)
	if err != nil {
		return fmt.Errorf("stores.%s: %w", name, err)
	}
	p.Stores[name] = s
	if cfg.Config["hmac_key"] != "" {
		p.Keyed[name] = s
	}
	p.open = append(p.open, s)
	return nil
}

func (p *Plugins) provider(reg *registry.Registry, name string) error {
	if _, done := p.Providers[name]; done {
		return nil
	}
	cfg := reg.Providers[name]
	var m plugin.Provider
	var err error
	switch cfg.Type {
	case manual.Type:
		m, err = manual.New(cfg.Config)
	case gitlab.TypePAT, gitlab.TypeProject:
		m, err = gitlab.New(cfg.Type, cfg.Config)
	default:
		p.Skipped["provider "+name] = fmt.Errorf("provider type %q is not built yet", cfg.Type)
		return nil
	}
	if err != nil {
		return fmt.Errorf("providers.%s: %w", name, err)
	}
	p.Providers[name] = m
	return nil
}

// AddStore builds one more store, for molt's own state.
func (p *Plugins) AddStore(reg *registry.Registry, name string) (*openbao.Store, error) {
	if err := p.store(reg, name); err != nil {
		return nil, err
	}
	return p.Stores[name].(*openbao.Store), nil
}

// Close gives back every login.
func (p *Plugins) Close(ctx context.Context) error {
	var errs []error
	for _, s := range p.open {
		errs = append(errs, s.Close(ctx))
	}
	return errors.Join(errs...)
}
