package rotation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/jfryman/molt/internal/fingerprint"
	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/internal/telemetry"
	"github.com/jfryman/molt/plugin"
)

// Engine wires the registry to plugin instances.
type Engine struct {
	Registry  *registry.Registry
	Stores    map[string]plugin.SecretStore // by store name
	Providers map[string]plugin.Provider    // by provider name
	Consumers map[string]plugin.Consumer    // by consumer type
	Notifier  plugin.Notifier               // optional
	Keyed     fingerprint.Keyed             // needed for hmac fingerprints
	Now       func() time.Time
	// Tracer defaults to the global OpenTelemetry provider (a no-op unless
	// telemetry.Setup enabled export).
	Tracer trace.Tracer
}

// Span names. A run is one root span; each state's work is a child span.
const (
	SpanRotation = "molt.rotation"
	SpanConsumer = "molt.consumer.refresh"
)

// SpanName returns the child span name for a state, e.g. "molt.probe".
func SpanName(s State) string { return "molt." + string(s) }

func (e *Engine) tracer() trace.Tracer {
	if e.Tracer != nil {
		return e.Tracer
	}
	return otel.Tracer(telemetry.TracerName)
}

// Event is one audit-log line. It holds fingerprints and versions, never values.
type Event struct {
	At   time.Time `json:"at"`
	From State     `json:"from"`
	To   State     `json:"to"`
	Note string    `json:"note,omitempty"`
	// TraceID/SpanID tie the audit record to the trace of the step that wrote it.
	TraceID string `json:"trace_id,omitempty"`
	SpanID  string `json:"span_id,omitempty"`
}

// PathRun is one store path this run writes. Copies on the same path are
// written together: the path has one version number.
type PathRun struct {
	Store      string   `json:"store"`
	Path       string   `json:"path"`
	Fields     []string `json:"fields"`
	OldVersion int      `json:"old_version"`           // read in plan
	NewVersion int      `json:"new_version,omitempty"` // written by this run
}

// Run is one rotation of one credential. It is JSON-serialisable for the
// event log; the new value is held only in memory.
type Run struct {
	CredentialID  string    `json:"credential"`
	State         State     `json:"state"`
	StartedAt     time.Time `json:"started_at"`
	OldFP         string    `json:"old_fp,omitempty"`
	NewFP         string    `json:"new_fp,omitempty"`
	Paths         []PathRun `json:"paths,omitempty"`
	OldProviderID string    `json:"old_provider_id,omitempty"`
	NewProviderID string    `json:"new_provider_id,omitempty"`
	KeptAt        time.Time `json:"kept_at,omitempty"`
	WatchUntil    time.Time `json:"watch_until,omitempty"`
	Approved      bool      `json:"approved,omitempty"`
	AskedHuman    bool      `json:"asked_human,omitempty"`
	AskedApproval bool      `json:"asked_approval,omitempty"`
	HoldOnRestore bool      `json:"hold_on_restore,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	Events        []Event   `json:"events"`
	// TraceID of the run's root span. A run resumed in another process starts
	// a new root span linked to this one.
	TraceID string `json:"trace_id,omitempty"`

	newValue []byte
	pasted   []byte
	rootCtx  context.Context
	root     trace.Span
	cur      trace.Span
}

// Paste supplies the value for a human step. Whitespace at the ends is
// stripped later by the canonicaliser; anything else wrong is rejected.
func (r *Run) Paste(v []byte) { r.pasted = append([]byte(nil), v...) }

// Approve grants the delete of the old credential after the watch window.
func (r *Run) Approve() { r.Approved = true }

// Start creates a run for a credential after checking every plugin it needs
// is wired, and opens the run's root span.
func (e *Engine) Start(ctx context.Context, id string) (*Run, error) {
	c, ok := e.Registry.Credentials[id]
	if !ok {
		return nil, fmt.Errorf("unknown credential %q", id)
	}
	if _, ok := e.Providers[c.Provider]; !ok {
		return nil, fmt.Errorf("%s: provider %q not wired", id, c.Provider)
	}
	for _, cp := range c.Copies {
		if _, ok := e.Stores[cp.Store]; !ok {
			return nil, fmt.Errorf("%s: store %q not wired", id, cp.Store)
		}
	}
	for _, cs := range c.Consumers {
		if _, ok := e.Consumers[cs.Type]; !ok {
			return nil, fmt.Errorf("%s: consumer type %q not wired", id, cs.Type)
		}
	}
	r := &Run{CredentialID: id, State: Due, StartedAt: e.now(), OldProviderID: c.ProviderID}
	r.rootCtx, r.root = e.tracer().Start(ctx, SpanRotation, trace.WithAttributes(
		attribute.String("molt.credential", id),
		attribute.String("molt.provider", c.Provider),
		attribute.String("molt.provider.type", e.Registry.Providers[c.Provider].Type),
	))
	if sc := r.root.SpanContext(); sc.HasTraceID() {
		r.TraceID = sc.TraceID().String()
	}
	return r, nil
}

// Resume reattaches a run loaded from the event log in a new process: a new
// root span linked to the original trace.
func (e *Engine) Resume(ctx context.Context, r *Run) {
	var opts []trace.SpanStartOption
	if tid, err := trace.TraceIDFromHex(r.TraceID); err == nil {
		opts = append(opts, trace.WithLinks(trace.Link{SpanContext: trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid})}))
	}
	opts = append(opts, trace.WithAttributes(attribute.String("molt.credential", r.CredentialID), attribute.Bool("molt.resumed", true)))
	r.rootCtx, r.root = e.tracer().Start(ctx, SpanRotation, opts...)
}

// Waiting reports whether the run needs time or a person before it can move.
func (r *Run) Waiting() bool {
	return r.State == AwaitHuman && r.pasted == nil ||
		r.State == AwaitApproval && !r.Approved ||
		r.State == Watch
}

// Advance steps until the run is terminal or waiting.
func (e *Engine) Advance(ctx context.Context, r *Run) error {
	for i := 0; i < 100; i++ {
		before := r.State
		if err := e.Step(ctx, r); err != nil {
			return err
		}
		if r.State.Terminal() || r.State == before && r.Waiting() {
			return nil
		}
	}
	return errors.New("rotation: step limit reached")
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) move(r *Run, to State, note string) error {
	if err := checkMove(r.State, to); err != nil {
		return err
	}
	if to == r.State && note == "" {
		return nil
	}
	ev := Event{At: e.now(), From: r.State, To: to, Note: note, TraceID: r.TraceID}
	if r.cur != nil {
		if sc := r.cur.SpanContext(); sc.IsValid() {
			ev.TraceID, ev.SpanID = sc.TraceID().String(), sc.SpanID().String()
		}
		r.cur.SetAttributes(attribute.String("molt.next_state", string(to)))
		if to == Rollback || to == Broken || to == Failed || to == Hold {
			r.cur.AddEvent("molt."+string(to), trace.WithAttributes(attribute.String("molt.reason", note)))
		}
	}
	r.Events = append(r.Events, ev)
	r.State = to
	if to.Terminal() {
		r.newValue, r.pasted = nil, nil
		if r.root != nil {
			r.root.SetAttributes(attribute.String("molt.outcome", string(to)),
				attribute.String("molt.old_fp", r.OldFP), attribute.String("molt.new_fp", r.NewFP))
			if to == Broken || to == Failed {
				r.root.SetStatus(codes.Error, string(to))
			}
		}
	}
	return nil
}

func (e *Engine) notify(ctx context.Context, r *Run, sev plugin.Severity, msg, next string) {
	if e.Notifier == nil {
		return
	}
	c := e.Registry.Credentials[r.CredentialID]
	// Notifier errors must not change the rotation outcome; they are recorded.
	if err := e.Notifier.Notify(ctx, plugin.Notice{
		Severity: sev, CredentialID: r.CredentialID, Provider: c.Provider, Step: string(r.State),
		Message: msg, OldFP: r.OldFP, NewFP: r.NewFP, NextAction: next,
	}); err != nil {
		r.Events = append(r.Events, Event{At: e.now(), From: r.State, To: r.State, Note: "notify failed: " + err.Error()})
	}
}

func (e *Engine) fp(ctx context.Context, c *registry.Credential, canonical []byte) (string, error) {
	switch c.Fingerprint.Kind {
	case fingerprint.SHA256:
		f, err := fingerprint.SHA256Prefix(canonical, c.Fingerprint.Len)
		return f.Hex, err
	case fingerprint.HMAC:
		f, err := fingerprint.HMACPrefix(ctx, e.Keyed, canonical, c.Fingerprint.Len)
		return f.Hex, err
	default:
		return "", fmt.Errorf("fingerprint kind %q cannot be rotated automatically yet", c.Fingerprint.Kind)
	}
}

func ref(cp registry.Copy) plugin.CopyRef {
	return plugin.CopyRef{Store: cp.Store, Path: cp.Path, Field: cp.Field}
}

func (p *PathRun) String() string { return p.Store + ":" + p.Path }

// groupPaths lists the paths a credential's copies live on, in registry order.
func groupPaths(c *registry.Credential) []PathRun {
	var out []PathRun
next:
	for _, cp := range c.Copies {
		for i := range out {
			if out[i].Store == cp.Store && out[i].Path == cp.Path {
				out[i].Fields = append(out[i].Fields, cp.Field)
				continue next
			}
		}
		out = append(out, PathRun{Store: cp.Store, Path: cp.Path, Fields: []string{cp.Field}})
	}
	return out
}

func (r *Run) pathOf(cp registry.Copy) *PathRun {
	for i := range r.Paths {
		if r.Paths[i].Store == cp.Store && r.Paths[i].Path == cp.Path {
			return &r.Paths[i]
		}
	}
	return nil
}

func credRef(id string, c *registry.Credential, providerID string) plugin.CredentialRef {
	return plugin.CredentialRef{ID: id, ProviderID: providerID, Config: c.Config}
}

// Step performs exactly one state's work, inside a child span of the run's
// root span, and moves the run. The root span ends when the run is terminal.
func (e *Engine) Step(ctx context.Context, r *Run) error {
	if r.State.Terminal() {
		return fmt.Errorf("rotation: state %s is terminal", r.State)
	}
	parent := ctx
	if r.rootCtx != nil {
		parent = r.rootCtx
	}
	sctx, span := e.tracer().Start(parent, SpanName(r.State), trace.WithAttributes(
		attribute.String("molt.credential", r.CredentialID)))
	r.cur = span
	err := e.step(sctx, r)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	if r.State == Broken || r.State == Failed {
		span.SetStatus(codes.Error, r.Reason)
	}
	span.End()
	r.cur = nil
	if r.State.Terminal() && r.root != nil {
		r.root.End()
		r.root = nil
	}
	return err
}

func (e *Engine) step(ctx context.Context, r *Run) error {
	c := e.Registry.Credentials[r.CredentialID]
	pr := e.Registry.Providers[c.Provider]
	prov := e.Providers[c.Provider]
	caps := pr.Caps()

	switch r.State {
	case Due:
		return e.move(r, Plan, "")

	case Plan:
		if c.Restricted || !c.Auto {
			return e.move(r, Hold, "report-only credential (auto: false or restricted)")
		}
		r.Paths = groupPaths(c)
		for i, cp := range c.Copies {
			s, err := e.Stores[cp.Store].Read(ctx, ref(cp))
			if err != nil {
				return e.fail(ctx, r, fmt.Sprintf("read copy %d: %v", i, err))
			}
			canon, err := fingerprint.Canonicalize(s.Value, pr.ShapeRegexp())
			if err != nil {
				return e.hold(ctx, r, fmt.Sprintf("copy %d is not canonical (%v); fix it before rotating", i, err))
			}
			f, err := e.fp(ctx, c, canon)
			if err != nil {
				return e.fail(ctx, r, err.Error())
			}
			if r.OldFP == "" {
				r.OldFP = f
			} else if f != r.OldFP {
				return e.hold(ctx, r, fmt.Sprintf("drift: copy %d has %s, copy 0 has %s", i, f, r.OldFP))
			}
			if cur := c.Fingerprint.Current; isRecorded(cur) && f != cur {
				return e.hold(ctx, r, fmt.Sprintf("drift: copy %d has %s, registry says %s", i, f, cur))
			}
			p := r.pathOf(cp)
			if p.OldVersion != 0 && p.OldVersion != s.Version {
				return e.hold(ctx, r, fmt.Sprintf("%s changed while it was read", ref(cp)))
			}
			p.OldVersion = s.Version
		}
		return e.move(r, Mint, "fingerprints agree: "+r.OldFP)

	case Mint:
		if caps.Mint {
			m, err := prov.Mint(ctx, credRef(r.CredentialID, c, r.OldProviderID))
			if err != nil {
				return e.fail(ctx, r, "mint: "+err.Error())
			}
			r.newValue, r.NewProviderID = m.Value, m.ProviderID
			return e.move(r, Write, "minted by provider")
		}
		return e.awaitHuman(ctx, r)

	case AwaitHuman:
		return e.awaitHuman(ctx, r)

	case Write:
		canon, err := fingerprint.Canonicalize(r.newValue, pr.ShapeRegexp())
		if err != nil {
			return e.fail(ctx, r, "new value "+err.Error())
		}
		r.newValue = canon
		if r.NewFP, err = e.fp(ctx, c, canon); err != nil {
			return e.fail(ctx, r, err.Error())
		}
		if r.NewFP == r.OldFP {
			return e.fail(ctx, r, "new value has the same fingerprint as the old one")
		}
		for i := range r.Paths {
			p := &r.Paths[i]
			v, err := e.Stores[p.Store].Write(ctx, p.Path, p.Fields, canon, p.OldVersion)
			if err != nil {
				if i == 0 && errors.Is(err, plugin.ErrCASConflict) {
					return e.hold(ctx, r, fmt.Sprintf("check-and-set conflict on %s: someone else wrote it", p))
				}
				if i == 0 {
					return e.fail(ctx, r, fmt.Sprintf("write %s: %v", p, err))
				}
				r.HoldOnRestore = errors.Is(err, plugin.ErrCASConflict)
				return e.move(r, Rollback, fmt.Sprintf("write %s: %v", p, err))
			}
			p.NewVersion = v
		}
		return e.move(r, Refresh, fmt.Sprintf("wrote %d copies on %d paths with check-and-set", len(c.Copies), len(r.Paths)))

	case Refresh:
		if err := e.refreshAll(ctx, c); err != nil {
			return e.move(r, Rollback, err.Error())
		}
		return e.move(r, Verify, "")

	case Verify:
		for i, cp := range c.Copies {
			s, err := e.Stores[cp.Store].Read(ctx, ref(cp))
			if err != nil {
				return e.move(r, Rollback, fmt.Sprintf("verify copy %d: %v", i, err))
			}
			canon, err := fingerprint.Canonicalize(s.Value, pr.ShapeRegexp())
			if err != nil {
				return e.move(r, Rollback, fmt.Sprintf("verify copy %d: %v", i, err))
			}
			if f, err := e.fp(ctx, c, canon); err != nil || f != r.NewFP {
				return e.move(r, Rollback, fmt.Sprintf("verify copy %d: fingerprint %s, want %s", i, f, r.NewFP))
			}
		}
		return e.move(r, Probe, "every copy has "+r.NewFP)

	case Probe:
		if !caps.Probe {
			e.notify(ctx, r, plugin.Info, "provider has no probe; the new value was written and refreshed but not tested", "")
			return e.move(r, Keep, "unprobed")
		}
		if err := prov.Probe(ctx, credRef(r.CredentialID, c, r.NewProviderID), r.newValue); err != nil {
			if !caps.TwoLive {
				e.notify(ctx, r, plugin.Page, "probe failed and the old credential cannot be restored: "+err.Error(),
					"mint a new credential by hand and run molt rotate again")
				return e.move(r, Broken, "probe failed, provider is not two_live: "+err.Error())
			}
			return e.move(r, Rollback, "probe failed: "+err.Error())
		}
		return e.move(r, Keep, "probe ok")

	case Keep:
		r.KeptAt = e.now()
		r.newValue = nil
		return e.move(r, DisableOld, fmt.Sprintf("kept %s (was %s)", r.NewFP, r.OldFP))

	case DisableOld:
		note := "provider has no disable"
		if caps.Disable && r.OldProviderID != "" {
			if err := prov.Disable(ctx, credRef(r.CredentialID, c, r.OldProviderID), r.OldProviderID); err != nil {
				e.notify(ctx, r, plugin.Warning, "disabling the old credential failed: "+err.Error(), "disable it at the provider")
				note = "disable failed: " + err.Error()
			} else {
				note = "old credential disabled"
			}
		}
		r.WatchUntil = e.now().Add(time.Duration(pr.WatchWindow))
		return e.move(r, Watch, note+"; watching until "+r.WatchUntil.UTC().Format(time.RFC3339))

	case Watch:
		if caps.LastUsed && r.OldProviderID != "" {
			at, known, err := prov.LastUsed(ctx, credRef(r.CredentialID, c, r.OldProviderID), r.OldProviderID)
			if err == nil && known && at.After(r.KeptAt) {
				return e.hold(ctx, r, "old credential used at "+at.UTC().Format(time.RFC3339)+" after the rotation; delete blocked")
			}
		}
		if e.now().Before(r.WatchUntil) {
			return e.move(r, Watch, "")
		}
		if pr.AutoDelete {
			return e.move(r, DeleteOld, "watch window passed; provider opted in to auto_delete")
		}
		e.notify(ctx, r, plugin.Action, "watch window passed with no use of the old credential; approve deleting it",
			"molt approve "+r.CredentialID)
		r.AskedApproval = true
		return e.move(r, AwaitApproval, "approval requested")

	case AwaitApproval:
		if !r.Approved {
			return e.move(r, AwaitApproval, "")
		}
		return e.move(r, DeleteOld, "approved")

	case DeleteOld:
		if !caps.Delete {
			e.notify(ctx, r, plugin.Action, "delete the old credential at the provider by hand", "")
			return e.move(r, Done, "delete is a human step")
		}
		if err := prov.Delete(ctx, credRef(r.CredentialID, c, r.OldProviderID), r.OldProviderID); err != nil {
			return e.hold(ctx, r, "delete old: "+err.Error())
		}
		return e.move(r, Done, "old credential deleted")

	case Rollback:
		return e.rollback(ctx, r, c, pr, prov)
	}
	return fmt.Errorf("rotation: state %s is terminal", r.State)
}

func (e *Engine) awaitHuman(ctx context.Context, r *Run) error {
	if r.pasted != nil {
		r.newValue, r.pasted = r.pasted, nil
		return e.move(r, Write, "value supplied by a person")
	}
	if !r.AskedHuman {
		r.AskedHuman = true
		e.notify(ctx, r, plugin.Action, "this provider has no mint API: create a new credential in its console and paste it",
			"molt rotate "+r.CredentialID+" --paste")
		return e.move(r, AwaitHuman, "human step requested")
	}
	return e.move(r, AwaitHuman, "")
}

func (e *Engine) refreshAll(ctx context.Context, c *registry.Credential) error {
	for i, cs := range c.Consumers {
		cctx, span := e.tracer().Start(ctx, SpanConsumer, trace.WithAttributes(
			attribute.String("molt.consumer.type", cs.Type), attribute.Int("molt.consumer.index", i)))
		err := e.Consumers[cs.Type].Refresh(cctx, plugin.ConsumerRef{Type: cs.Type, Config: cs.Config})
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
		if err != nil {
			return fmt.Errorf("refresh consumer %d (%s): %v", i, cs.Type, err)
		}
	}
	return nil
}

func (e *Engine) rollback(ctx context.Context, r *Run, c *registry.Credential, pr *registry.Provider, prov plugin.Provider) error {
	r.newValue = nil
	for i := range r.Paths {
		p := &r.Paths[i]
		if p.NewVersion == 0 {
			continue // never written
		}
		if _, err := e.Stores[p.Store].Rollback(ctx, p.Path, p.Fields, p.OldVersion, p.NewVersion); err != nil {
			e.notify(ctx, r, plugin.Page, fmt.Sprintf("rollback of %s failed: %v", p, err), "restore the previous version by hand")
			return e.move(r, Broken, fmt.Sprintf("rollback %s: %v", p, err))
		}
	}
	if err := e.refreshAll(ctx, c); err != nil {
		e.notify(ctx, r, plugin.Page, "rolled back, but a consumer refresh failed: "+err.Error(), "refresh it by hand")
		return e.move(r, Broken, err.Error())
	}
	if r.HoldOnRestore {
		e.notify(ctx, r, plugin.Warning, "a concurrent write was detected; previous version restored", "")
		return e.move(r, Hold, "restored after check-and-set conflict")
	}
	if pr.Caps().Probe {
		s, err := e.Stores[c.Copies[0].Store].Read(ctx, ref(c.Copies[0]))
		if err == nil {
			var canon []byte
			if canon, err = fingerprint.Canonicalize(s.Value, pr.ShapeRegexp()); err == nil {
				err = prov.Probe(ctx, credRef(r.CredentialID, c, r.OldProviderID), canon)
			}
		}
		if err != nil {
			e.notify(ctx, r, plugin.Page, "rolled back, but the old credential also fails its probe: "+err.Error(), "check the provider now")
			return e.move(r, Broken, "old value probe failed: "+err.Error())
		}
	}
	e.notify(ctx, r, plugin.Warning, "new credential failed; previous version restored and working", "review before the next rotation")
	return e.move(r, RolledBack, "previous version restored")
}

func (e *Engine) hold(ctx context.Context, r *Run, why string) error {
	r.Reason = why
	e.notify(ctx, r, plugin.Warning, "held: "+why, "")
	return e.move(r, Hold, why)
}

func (e *Engine) fail(ctx context.Context, r *Run, why string) error {
	r.Reason = why
	e.notify(ctx, r, plugin.Warning, "failed before anything changed: "+why, "")
	return e.move(r, Failed, why)
}

func isRecorded(fp string) bool { return fp != "" && fp != "unknown" && fp != "unreadable" }
