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
	"github.com/jfryman/molt/internal/rotation"
	"github.com/jfryman/molt/internal/wire"
	"github.com/jfryman/molt/plugin"
)

// Status of one copy.
type Status string

// Statuses. Drift, Missing and Malformed are problems with the copy;
// Unreadable means molt could not look.
const (
	OK         Status = "ok"
	Unrecorded Status = "unrecorded"      // copies agree, the registry has no fingerprint yet
	Behind     Status = "registry-behind" // molt rotated it, the registry still has the old fingerprint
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
// last is the credential's last run, or nil.
func DriftOf(ctx context.Context, reg *registry.Registry, p *wire.Plugins, id string, last *rotation.Run) Result {
	r, vals := read(ctx, reg, p, id, last)
	wipe(vals)
	return r
}

func wipe(vals [][]byte) {
	for _, v := range vals {
		clear(v)
	}
}

func read(ctx context.Context, reg *registry.Registry, p *wire.Plugins, id string, last *rotation.Run) (Result, [][]byte) {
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
	judge(res.Copies, c.Fingerprint, count, readable, last)
	return res, vals
}

// judge decides what each readable copy should have been.
func judge(copies []Copy, f registry.FingerprintSpec, count map[string]int, readable int, last *rotation.Run) {
	want, why := f.Current, "the registry says "+f.Current
	recorded := want != "" && want != "unknown" && want != "unreadable"
	behind := false
	if last != nil && last.NewFP != "" && last.State != rotation.RolledBack && !last.KeptAt.IsZero() && want != last.NewFP &&
		(!recorded || want == last.OldFP) {
		want, recorded, behind = last.NewFP, true, true
		why = "molt rotated it to " + want + " on " + last.KeptAt.UTC().Format("2006-01-02")
	}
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
		case c.FP == want && behind:
			c.Status, c.Note = Behind, why+"; record that in the registry"
		case c.FP == want && recorded:
			c.Status = OK
		case c.FP == want && len(count) == 1:
			c.Status, c.Note = Unrecorded, "record this fingerprint in the registry"
		case c.FP == want:
			c.Status = OK
		case c.FP == f.Previous || behind && c.FP == last.OldFP:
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
func Verify(ctx context.Context, reg *registry.Registry, p *wire.Plugins, id string, last *rotation.Run) Result {
	r, vals := read(ctx, reg, p, id, last)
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
	if who, ok := prov.(plugin.Identifier); ok {
		for i, v := range vals {
			if v == nil {
				continue
			}
			id, err := who.Identify(ctx, cred, v)
			if err == nil && c.ProviderID == "" {
				r.Notes = append(r.Notes, fmt.Sprintf("the value in %s is credential %s at the provider: record it as provider_id", r.Copies[i].Ref, id))
			} else if err == nil && id != c.ProviderID && r.Copies[i].Status != Behind {
				r.Problems = append(r.Problems, fmt.Sprintf("the value in %s is credential %s at the provider, the registry says provider_id %s", r.Copies[i].Ref, id, c.ProviderID))
			}
			break // the copies are compared with each other above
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

// LastRotated is the later of what the registry and the last run say. The zero
// time means never.
func LastRotated(c *registry.Credential, last *rotation.Run) time.Time {
	var t time.Time
	if c.LastRotated != nil {
		t = *c.LastRotated
	}
	if last != nil && last.State != rotation.RolledBack && last.KeptAt.After(t) {
		t = last.KeptAt
	}
	return t
}
