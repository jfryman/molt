// Package check compares every stored copy of a credential with the others and
// with the registry. It only reads, and results carry fingerprints, not values.
package check

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jfryman/molt/internal/fingerprint"
	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/internal/wire"
	"github.com/jfryman/molt/plugin"
)

// Status of one copy.
type Status string

// Statuses. Drift, Missing and Malformed are problems with the copy;
// Unreadable means molt could not look.
const (
	OK         Status = "ok"
	Unrecorded Status = "unrecorded" // copies agree, the registry has no fingerprint yet
	Drift      Status = "drift"
	Missing    Status = "missing"
	Malformed  Status = "malformed"
	Unreadable Status = "unreadable"
)

// Bad reports whether the copy itself is wrong.
func (s Status) Bad() bool { return s == Drift || s == Missing || s == Malformed }

// Copy is the result for one stored copy.
type Copy struct {
	Ref     plugin.CopyRef
	Version int
	FP      string
	Status  Status
	Note    string
}

// Result is the outcome for one credential.
type Result struct {
	ID       string
	Provider string
	Copies   []Copy
	// Set by Verify only.
	Verified bool
	Probe    string // ok, rejected, unknown, none
	Problems []string
	Notes    []string
}

// Bad reports whether anything is wrong with the credential.
func (r Result) Bad() bool {
	for _, c := range r.Copies {
		if c.Status.Bad() {
			return true
		}
	}
	return len(r.Problems) > 0
}

// Unknown reports whether something could not be checked.
func (r Result) Unknown() bool {
	for _, c := range r.Copies {
		if c.Status == Unreadable {
			return true
		}
	}
	return r.Probe == "unknown"
}

// DriftOf reads every copy of a credential and compares fingerprints.
func DriftOf(ctx context.Context, reg *registry.Registry, p *wire.Plugins, id string) Result {
	r, vals := read(ctx, reg, p, id)
	wipe(vals)
	return r
}

func wipe(vals [][]byte) {
	for _, v := range vals {
		clear(v)
	}
}

func read(ctx context.Context, reg *registry.Registry, p *wire.Plugins, id string) (Result, [][]byte) {
	c := reg.Credentials[id]
	res := Result{ID: id, Provider: c.Provider}
	vals := make([][]byte, len(c.Copies))
	count := map[string]int{}
	readable := 0
	for i, cp := range c.Copies {
		out := Copy{Ref: plugin.CopyRef{Store: cp.Store, Path: cp.Path, Field: cp.Field}}
		s, err := p.Stores[cp.Store].Read(ctx, out.Ref)
		var canon []byte
		if err == nil {
			out.Version = s.Version
			canon, err = fingerprint.Canonicalize(s.Value, reg.Providers[c.Provider].ShapeRegexp())
			clear(s.Value)
		}
		var fp fingerprint.Fingerprint
		if err == nil {
			fp, err = fingerprint.Compute(ctx, c.Fingerprint.Kind, c.Fingerprint.Len, p.Keyed[c.Fingerprint.KeyedBy], canon)
		}
		switch {
		case errors.Is(err, plugin.ErrNotFound) && out.Version == 0:
			out.Status, out.Note = Missing, err.Error()
		case fingerprint.IsReject(err):
			out.Status, out.Note = Malformed, err.Error()
		case err != nil:
			out.Status, out.Note = Unreadable, err.Error()
		default:
			out.FP, vals[i] = fp.Hex, canon
			count[fp.Hex]++
			readable++
		}
		res.Copies = append(res.Copies, out)
	}
	judge(res.Copies, c.Fingerprint, count, readable)
	return res, vals
}

// judge decides what each readable copy should have been.
func judge(copies []Copy, f registry.FingerprintSpec, count map[string]int, readable int) {
	want, why := f.Current, "the registry says "+f.Current
	recorded := want != "" && want != "unknown" && want != "unreadable"
	if !recorded {
		want, why = "", "copies disagree and there is no majority"
		for fp, n := range count {
			if n*2 > readable {
				want, why = fp, fmt.Sprintf("%d of %d copies have %s", n, readable, fp)
			}
		}
	}
	for i := range copies {
		c := &copies[i]
		if c.FP == "" {
			continue
		}
		switch {
		case c.FP == want && recorded:
			c.Status = OK
		case c.FP == want && len(count) == 1:
			c.Status, c.Note = Unrecorded, "record this fingerprint in the registry"
		case c.FP == want:
			c.Status = OK
		case c.FP == f.Previous:
			c.Status, c.Note = Drift, "still has the previous value; "+why
		case recorded && len(count) == 1 && readable > 1:
			c.Status, c.Note = Drift, "every copy has this value, but "+why
		default:
			c.Status, c.Note = Drift, why
		}
	}
}

// Verify is DriftOf plus: does the provider accept the live value, can the
// probe say no, and does each path keep what a rollback needs.
func Verify(ctx context.Context, reg *registry.Registry, p *wire.Plugins, id string) Result {
	r, vals := read(ctx, reg, p, id)
	defer wipe(vals)
	r.Verified, r.Probe = true, "none"
	c := reg.Credentials[id]

	seen := map[string]bool{}
	for _, cp := range c.Copies {
		key := cp.Store + ":" + cp.Path
		if seen[key] {
			continue
		}
		seen[key] = true
		m, err := p.Stores[cp.Store].Metadata(ctx, cp.Path)
		if err != nil {
			r.Notes = append(r.Notes, key+": metadata not readable ("+err.Error()+"); a rotation needs it")
			continue
		}
		if why := m.NoWayBack(); why != "" {
			r.Problems = append(r.Problems, key+": "+why)
		}
		if !m.CASRequired {
			r.Notes = append(r.Notes, key+": cas_required is off, so other writers can overwrite blindly")
		}
	}

	prov, ok := p.Providers[c.Provider]
	if !ok {
		r.Notes = append(r.Notes, p.Skipped["provider "+c.Provider].Error())
		return r
	}
	if !reg.Providers[c.Provider].Caps().Probe {
		r.Notes = append(r.Notes, "the provider has no probe: nothing tells whether the value works")
		return r
	}
	cred := plugin.CredentialRef{ID: id, ProviderID: c.ProviderID, Config: c.Config}
	if pc, ok := prov.(plugin.ProbeChecker); ok {
		if err := pc.CheckProbe(ctx, cred); err != nil {
			r.Probe = "unknown"
			if !errors.Is(err, plugin.ErrUnavailable) {
				r.Problems = append(r.Problems, "probe: "+err.Error())
			} else {
				r.Notes = append(r.Notes, "probe: "+err.Error())
			}
			return r
		}
	}
	tried := map[string]bool{}
	for i, v := range vals {
		if v == nil || tried[r.Copies[i].FP] {
			continue
		}
		tried[r.Copies[i].FP] = true
		err := prov.Probe(ctx, cred, v)
		switch {
		case err == nil:
			if r.Probe == "none" {
				r.Probe = "ok"
			}
		case errors.Is(err, plugin.ErrRejected):
			r.Probe = "rejected"
			r.Problems = append(r.Problems, fmt.Sprintf("the provider rejects the value in %s (%s)", r.Copies[i].Ref, r.Copies[i].FP))
		default:
			if r.Probe != "rejected" {
				r.Probe = "unknown"
			}
			r.Notes = append(r.Notes, "probe: "+err.Error())
		}
	}
	return r
}

// Age returns the time since the last recorded rotation.
func Age(c *registry.Credential, now time.Time) (time.Duration, bool) {
	if c.LastRotated == nil {
		return 0, false
	}
	return now.Sub(*c.LastRotated), true
}
