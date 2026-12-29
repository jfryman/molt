package rotation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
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

// Persister keeps a run between steps, so another process can carry on. The
// new value is staged before the run relies on it: from then until every copy
// has it, it exists somewhere else than in this process's memory.
type Persister interface {
	// Save stores the run, only if nobody else saved it in between.
	Save(ctx context.Context, r *Run) error
	// Held is nil while this process may drive the run. It is asked before
	// anything that check-and-set does not protect.
	Held() error
	// Stage stores the new value of a run with the provider's id for it;
	// Staged returns them (or plugin.ErrNotFound); Unstage removes them for good.
	Stage(ctx context.Context, runID string, value []byte, providerID string) error
	Staged(ctx context.Context, runID string) (value []byte, providerID string, err error)
	Unstage(ctx context.Context, runID string) error
}

// Engine wires the registry to plugin instances.
type Engine struct {
	Registry  *registry.Registry
	Stores    map[string]plugin.SecretStore // by store name
	Providers map[string]plugin.Provider    // by provider name
	Consumers map[string]plugin.Consumer    // by consumer type
	Notifier  plugin.Notifier               // optional
	Keyed     map[string]fingerprint.Keyed  // by store name, for hmac fingerprints
	Now       func() time.Time
	Persist   Persister // nil = in memory only
	// Hook, when set, is called at every point where being killed must be
	// survivable. Tests use it.
	Hook func(point string)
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

// RefreshedReader records a reader that has the value with this fingerprint.
type RefreshedReader struct {
	Reader string    `json:"reader"`
	FP     string    `json:"fp"`
	At     time.Time `json:"at"`
}

// Forced is the record of a person's word that the old credential goes even if
// somebody still uses it.
type Forced struct {
	At       time.Time `json:"at"`
	By       string    `json:"by"` // the login and machine molt ran under
	Reason   string    `json:"reason"`
	LastUsed time.Time `json:"last_used,omitzero"` // by the provider's clock; zero: see LastUse
	LastUse  string    `json:"last_use"`           // what the provider knew, or why that is not known
}

// NotRemoved says why an old credential that was to go by force is still
// there. The run is where it was.
type NotRemoved string

func (n NotRemoved) Error() string { return string(n) + "; nothing was removed" }

// Run is one rotation of one credential. It is what gets stored between
// steps, so it holds fingerprints and versions, never a value.
type Run struct {
	ID            string            `json:"id"`
	CredentialID  string            `json:"credential"`
	State         State             `json:"state"`
	StartedAt     time.Time         `json:"started_at"`
	Pins          Pins              `json:"pins,omitempty"` // the registry entries this run relies on
	OldFP         string            `json:"old_fp,omitempty"`
	NewFP         string            `json:"new_fp,omitempty"`
	Paths         []PathRun         `json:"paths,omitempty"`
	OldProviderID string            `json:"old_provider_id,omitempty"`
	PrevRotated   time.Time         `json:"prev_rotated,omitzero"` // the registry said this when the run began
	NewProviderID string            `json:"new_provider_id,omitempty"`
	WroteFrom     time.Time         `json:"wrote_from,omitzero"`  // right before the first write
	WrittenAt     time.Time         `json:"written_at,omitzero"`  // every copy has the new value
	RestoredAt    time.Time         `json:"restored_at,omitzero"` // every copy has the old value again
	Refreshed     []RefreshedReader `json:"refreshed,omitempty"`
	KeptAt        time.Time         `json:"kept_at,omitzero"`
	WatchUntil    time.Time         `json:"watch_until,omitzero"`
	EndedAt       time.Time         `json:"ended_at,omitzero"`
	MintStarted   bool              `json:"mint_started,omitempty"` // the provider was asked; the answer may be lost
	AskedHuman    bool              `json:"asked_human,omitempty"`
	AskedApproval bool              `json:"asked_approval,omitempty"`
	Approved      bool              `json:"approved,omitempty"`
	AskedDelete   bool              `json:"asked_delete,omitempty"`
	OldDisabled   bool              `json:"old_disabled,omitempty"`
	SkipWatch     bool              `json:"skip_watch,omitempty"`    // a person approved before the window ended
	WantRollback  bool              `json:"want_rollback,omitempty"` // a person asked for it
	Forced        *Forced           `json:"forced,omitempty"`        // the old one goes even if it is in use
	Conflict      bool              `json:"conflict,omitempty"`      // someone else wrote a copy during the run
	Reason        string            `json:"reason,omitempty"`
	Events        []Event           `json:"events"`
	// TraceID of the run's root span. A run resumed in another process starts
	// a new root span linked to this one.
	TraceID string `json:"trace_id,omitempty"`

	newValue []byte // cache of the staged value
	pasted   []byte
	rejected string  // why the last pasted value was not taken
	force    *Forced // a person's word that the next step has to act on
	stepCtx  context.Context
	rootCtx  context.Context
	root     trace.Span
	cur      trace.Span
}

// Paste supplies the value for a human step. Whitespace at the ends is
// stripped by the canonicaliser; anything else wrong is rejected.
func (r *Run) Paste(v []byte) { r.pasted, r.rejected = append([]byte(nil), v...), "" }

// PasteRejected says why the last pasted value was not taken ("" if it was).
// The run is still waiting for a good one.
func (r *Run) PasteRejected() string { return r.rejected }

// Approve grants removing the old credential after the watch window.
func (r *Run) Approve() { r.Approved = true }

// ApproveNow is Approve without waiting for the watch window, for a credential
// that leaked.
func (r *Run) ApproveNow() { r.Approved, r.SkipWatch = true, true }

// ApproveEvenIfUsed makes the next step remove the old credential whether or not
// somebody uses it: after a leak that may be the thief. It also takes up a run
// that ended in hold with the old credential left over. The word is stored only
// together with the step it allows, once the new credential is proven to work.
func (r *Run) ApproveEvenIfUsed(by, reason string) error {
	switch {
	case by == "" || reason == "":
		return errors.New("removing a credential that may be in use needs a name and a reason")
	case r.State == DeleteOld && r.Forced != nil:
		return nil // given already; carry on
	case r.State == Watch, r.State == AwaitApproval, r.State == DeleteOld, r.OldRemains():
		r.force = &Forced{By: by, Reason: reason}
		return nil
	}
	return fmt.Errorf("a run in state %s has no old credential to remove", r.State)
}

// OldRemains reports whether the run ended in hold after the switch: the new
// value was in place, and the old credential was left at the provider.
func (r *Run) OldRemains() bool {
	if r.State != Hold {
		return false
	}
	for i := len(r.Events) - 1; i >= 0; i-- {
		if ev := r.Events[i]; ev.To == Hold {
			return ev.From == Watch || ev.From == AwaitApproval || ev.From == DeleteOld
		}
	}
	return false
}

// AskRollback makes the next step go back to the old value. It is possible
// until the old credential is approved for removal. Before the first write
// there is nothing to put back, and the run just ends.
func (r *Run) AskRollback() error {
	switch r.State {
	case Plan, Mint, AwaitHuman, Test, Write, Refresh, Verify, Probe, Watch, AwaitApproval, Rollback:
	default:
		return fmt.Errorf("a run in state %s cannot be rolled back", r.State)
	}
	if r.OldDisabled {
		return errors.New("the old credential is already disabled at the provider; enable it there first, or rotate again")
	}
	r.WantRollback = true
	return nil
}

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
	rid := make([]byte, 8)
	if _, err := rand.Read(rid); err != nil {
		return nil, err
	}
	r := &Run{ID: hex.EncodeToString(rid), CredentialID: id, State: Due, StartedAt: e.now(),
		OldProviderID: c.ProviderID, Pins: pinsOf(e.Registry, c)}
	if c.LastRotated != nil {
		r.PrevRotated = *c.LastRotated
	}
	r.rootCtx, r.root = e.tracer().Start(ctx, SpanRotation, trace.WithAttributes(
		attribute.String("molt.credential", id),
		attribute.String("molt.provider", c.Provider),
		attribute.String("molt.provider.type", e.Registry.Providers[c.Provider].Type),
	))
	if sc := r.root.SpanContext(); sc.HasTraceID() {
		r.TraceID = sc.TraceID().String()
	}
	if err := e.save(ctx, r); err != nil {
		r.root.End()
		return nil, err
	}
	return r, nil
}

// Resume reattaches a stored run in a new process: a new root span linked to
// the original trace. For a run that has ended it only cleans up.
func (e *Engine) Resume(ctx context.Context, r *Run) {
	e.unstage(ctx, r) // in case the last process stopped right before it
	if r.State.Terminal() && r.force == nil {
		return
	}
	var opts []trace.SpanStartOption
	if tid, err := trace.TraceIDFromHex(r.TraceID); err == nil {
		opts = append(opts, trace.WithLinks(trace.Link{SpanContext: trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid})}))
	}
	opts = append(opts, trace.WithAttributes(attribute.String("molt.credential", r.CredentialID), attribute.Bool("molt.resumed", true)))
	r.rootCtx, r.root = e.tracer().Start(ctx, SpanRotation, opts...)
}

// Waiting reports whether the run needs time or a person before it can move.
func (r *Run) Waiting() bool {
	switch r.State {
	case AwaitHuman:
		return r.pasted == nil
	case AwaitApproval:
		return !r.Approved && !r.WantRollback
	case Watch:
		return !r.WantRollback && !r.SkipWatch
	case DeleteOld:
		return true
	}
	return false
}

// Advance steps until the run is terminal or waiting. On an error the run
// stays in the state it was in, and a later Advance (here, or after loading
// the stored run in another process) does that state again.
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

func (e *Engine) save(ctx context.Context, r *Run) error {
	if e.Persist == nil {
		return nil
	}
	if err := e.Persist.Save(ctx, r); err != nil {
		return fmt.Errorf("saving the run: %w", err)
	}
	return nil
}

func (e *Engine) at(point string) {
	if e.Hook != nil {
		e.Hook(point)
	}
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now().Round(0) // no monotonic reading: watch windows outlast a machine's sleep
}

// held refuses to go on when another process may be driving this run.
func (e *Engine) held() error {
	if e.Persist == nil {
		return nil
	}
	return e.Persist.Held()
}

func (e *Engine) move(r *Run, to State, note string) error {
	if err := checkMove(r.State, to); err != nil {
		return err
	}
	// An interrupted step proves nothing about what it was doing, so it must
	// not decide where the run goes.
	if r.stepCtx != nil && r.stepCtx.Err() != nil {
		return fmt.Errorf("interrupted in %s: %w", r.State, context.Cause(r.stepCtx))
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
		r.EndedAt = ev.At
		if r.Reason == "" && to != Done {
			r.Reason = note
		}
		clear(r.newValue)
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
	f, err := fingerprint.Compute(ctx, c.Fingerprint.Kind, c.Fingerprint.Len, e.Keyed[c.Fingerprint.KeyedBy], canonical)
	return f.Hex, err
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

// retireNew removes the credential this run made, once nobody has it: a live
// credential that no registry knows is worse than none. It never decides how
// the run ends.
func (e *Engine) retireNew(ctx context.Context, r *Run, c *registry.Credential, caps plugin.Capabilities, prov plugin.Provider) string {
	if !caps.Mint || !caps.TwoLive || r.NewProviderID == "" {
		return ""
	}
	err := errors.New("the provider has no way to delete it")
	if caps.Delete {
		if err = e.held(); err == nil {
			err = prov.Delete(ctx, credRef(r.CredentialID, c, r.NewProviderID), r.NewProviderID)
		}
	}
	if err != nil {
		e.notify(ctx, r, plugin.Warning, fmt.Sprintf("the new credential (%s) is not in use, but still exists: %v", r.NewProviderID, err), "delete it at the provider")
		return "; the new one still exists as " + r.NewProviderID
	}
	return "; the new one is deleted again"
}

func credRef(id string, c *registry.Credential, providerID string) plugin.CredentialRef {
	return plugin.CredentialRef{ID: id, ProviderID: providerID, Config: c.Config}
}

// Step performs exactly one state's work, inside a child span of the run's
// root span, moves the run and saves it. The root span ends when the run is
// terminal. After an error from saving, drop the run and load it again.
func (e *Engine) Step(ctx context.Context, r *Run) error {
	if r.State.Terminal() && r.force == nil {
		return fmt.Errorf("rotation: state %s is terminal", r.State)
	}
	parent := ctx
	if r.rootCtx != nil {
		parent = trace.ContextWithSpan(ctx, trace.SpanFromContext(r.rootCtx))
	}
	sctx, span := e.tracer().Start(parent, SpanName(r.State), trace.WithAttributes(
		attribute.String("molt.credential", r.CredentialID)))
	r.cur, r.stepCtx = span, sctx
	state, before := r.State, snapshot(r)
	e.at(string(state) + ":start")
	err := e.step(sctx, r)
	if err == nil && snapshot(r) != before {
		e.at(string(state) + ":worked")
		if err = e.save(sctx, r); err == nil {
			e.at(string(state) + ":saved")
			e.unstage(sctx, r)
		}
	}
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
	}
	if r.State == Broken || r.State == Failed {
		span.SetStatus(codes.Error, r.Reason)
	}
	span.End()
	r.cur, r.stepCtx = nil, nil
	if r.State.Terminal() && r.root != nil {
		r.root.End()
		r.root = nil
	}
	return err
}

// Suspend ends the root span of a run this process is done with for now.
func (e *Engine) Suspend(r *Run) {
	if r.root != nil {
		r.root.SetAttributes(attribute.String("molt.waiting_in", string(r.State)))
		r.root.End()
		r.root = nil
	}
}

func snapshot(r *Run) string { b, _ := json.Marshal(r); return string(b) }

// unstage removes the staged value once the run no longer needs it.
func (e *Engine) unstage(ctx context.Context, r *Run) {
	if e.Persist == nil || !r.State.StagedDone() {
		return
	}
	// Not worth stopping for: every later step, "molt resume" and the next run
	// of this credential try again.
	if err := e.Persist.Unstage(ctx, r.ID); err != nil {
		e.notify(ctx, r, plugin.Warning, "molt's own staged copy of the new value is not removed yet: "+err.Error(), "molt resume "+r.CredentialID)
	}
}

// what a path holds now, compared with what the run knows.
type content int

const (
	holdsOther content = iota // someone else's value, or fields that disagree
	holdsOld
	holdsNew
)

// look reads every field of a path this run writes.
func (e *Engine) look(ctx context.Context, r *Run, p *PathRun) (content, int, error) {
	c := e.Registry.Credentials[r.CredentialID]
	shape := e.Registry.Providers[c.Provider].ShapeRegexp()
	version, seen := 0, map[string]bool{}
	for _, f := range p.Fields {
		s, err := e.Stores[p.Store].Read(ctx, plugin.CopyRef{Store: p.Store, Path: p.Path, Field: f})
		if err != nil {
			return holdsOther, 0, err
		}
		if version != 0 && version != s.Version {
			return holdsOther, 0, fmt.Errorf("%w: %s changed while it was read", plugin.ErrUnavailable, p)
		}
		version = s.Version
		canon, err := fingerprint.Canonicalize(s.Value, shape)
		if err != nil {
			seen["malformed"] = true
			continue
		}
		fp, err := e.fp(ctx, c, canon)
		if err != nil {
			return holdsOther, 0, err
		}
		seen[fp] = true
	}
	switch {
	case len(seen) == 1 && seen[r.NewFP]:
		return holdsNew, version, nil
	case len(seen) == 1 && seen[r.OldFP]:
		return holdsOld, version, nil
	}
	return holdsOther, version, nil
}

func noAnswer(err error) bool {
	return errors.Is(err, plugin.ErrUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// value returns the new value: from memory, or from where it was staged.
func (e *Engine) value(ctx context.Context, r *Run) ([]byte, error) {
	if r.newValue == nil {
		if e.Persist == nil {
			return nil, plugin.ErrNotFound
		}
		v, pid, err := e.Persist.Staged(ctx, r.ID)
		if err != nil {
			return nil, err
		}
		r.newValue = v
		if r.NewProviderID == "" {
			r.NewProviderID = pid
		}
	}
	return r.newValue, nil
}

// accept takes a new value into the run: staged first, then checked.
func (e *Engine) accept(ctx context.Context, r *Run, v []byte) (reject string, err error) {
	c := e.Registry.Credentials[r.CredentialID]
	canon, err := fingerprint.Canonicalize(v, e.Registry.Providers[c.Provider].ShapeRegexp())
	if err != nil {
		return err.Error(), nil
	}
	fp, err := e.fp(ctx, c, canon)
	if err != nil {
		return "", err
	}
	if fp == r.OldFP {
		return "the new value is the same as the old one", nil
	}
	if e.Persist != nil {
		if err := e.Persist.Stage(ctx, r.ID, canon, r.NewProviderID); err != nil {
			return "", fmt.Errorf("staging the new value: %w", err)
		}
	}
	r.newValue, r.NewFP = canon, fp
	return "", nil
}

func (e *Engine) step(ctx context.Context, r *Run) error {
	c := e.Registry.Credentials[r.CredentialID]
	if c == nil {
		return fmt.Errorf("credential %q is no longer in the registry", r.CredentialID)
	}
	if err := r.Pins.check(e.Registry, c); err != nil {
		return err
	}
	if err := e.held(); err != nil {
		return err
	}
	pr := e.Registry.Providers[c.Provider]
	prov := e.Providers[c.Provider]
	caps := pr.Caps()

	if r.WantRollback {
		switch r.State {
		case Plan, Mint, AwaitHuman, Test:
			return e.calledOff(ctx, r, c, prov, caps)
		case Rollback:
		default:
			r.Reason = "a person asked to go back"
			return e.move(r, Rollback, r.Reason)
		}
	}

	if r.force != nil {
		return e.force(ctx, r, c, prov, caps)
	}

	switch r.State {
	case Due:
		return e.move(r, Plan, "")
	case Plan:
		return e.plan(ctx, r, c, pr, prov, caps)
	case Mint:
		if caps.Mint {
			return e.mint(ctx, r, c, prov, caps)
		}
		return e.awaitHuman(ctx, r)
	case AwaitHuman:
		return e.awaitHuman(ctx, r)

	case Test:
		v, err := e.value(ctx, r)
		if errors.Is(err, plugin.ErrNotFound) {
			return e.giveUp(ctx, r, caps, Failed, "the staged new value is gone")
		}
		if err != nil {
			return fmt.Errorf("reading the staged new value: %w", err)
		}
		if !caps.Probe {
			return e.move(r, Write, "provider has no probe; the new value is not tested")
		}
		err = prov.Probe(ctx, credRef(r.CredentialID, c, r.NewProviderID), v)
		switch {
		case errors.Is(err, plugin.ErrRejected):
			return e.giveUp(ctx, r, caps, Failed, "the new value does not work: "+err.Error())
		case err != nil:
			return fmt.Errorf("probing the new value: %w", err)
		}
		return e.move(r, Write, "the new value works; nothing written yet")

	case Write:
		return e.write(ctx, r, caps)

	case Refresh:
		did, err := e.refreshAll(ctx, r, c, r.NewFP, false)
		if err != nil && noAnswer(err) {
			return err
		} else if err != nil {
			return e.goBack(ctx, r, caps, err.Error())
		}
		return e.move(r, Verify, did)

	case Verify:
		for i := range r.Paths {
			p := &r.Paths[i]
			has, v, err := e.look(ctx, r, p)
			switch {
			case err != nil && noAnswer(err):
				return fmt.Errorf("verify %s: %w", p, err)
			case err != nil:
				return e.goBack(ctx, r, caps, fmt.Sprintf("verify %s: %v", p, err))
			case has != holdsNew:
				r.Conflict = true
				return e.goBack(ctx, r, caps, fmt.Sprintf("%s no longer has the new value (version %d): someone else wrote it", p, v))
			}
		}
		return e.move(r, Probe, "every copy has "+r.NewFP)

	case Probe:
		if !caps.Probe {
			e.notify(ctx, r, plugin.Info, "provider has no probe; the new value was written and refreshed but not tested", "")
			return e.move(r, Keep, "unprobed")
		}
		// Read it back: this tests what consumers get, not what molt remembers.
		err := e.probeStored(ctx, r, c, prov, r.NewProviderID)
		switch {
		case errors.Is(err, plugin.ErrRejected):
			return e.goBack(ctx, r, caps, "probe failed: "+err.Error())
		case err != nil:
			return fmt.Errorf("probing the new value: %w", err)
		}
		return e.move(r, Keep, "probe ok")

	case Keep:
		r.KeptAt = e.now()
		return e.move(r, DisableOld, fmt.Sprintf("kept %s (was %s)", r.NewFP, r.OldFP))

	case DisableOld:
		note := "provider has no disable"
		if caps.Disable && r.OldProviderID != "" {
			if err := e.held(); err != nil {
				return err
			}
			if err := prov.Disable(ctx, credRef(r.CredentialID, c, r.OldProviderID), r.OldProviderID); err != nil {
				e.notify(ctx, r, plugin.Warning, "disabling the old credential failed: "+err.Error(), "disable it at the provider")
				note = "disable failed: " + err.Error()
			} else {
				note, r.OldDisabled = "old credential disabled", true
			}
		}
		r.WatchUntil = e.now().Add(time.Duration(pr.WatchWindow))
		return e.move(r, Watch, note+"; watching until "+r.WatchUntil.UTC().Format(time.RFC3339))

	case Watch:
		if why, err := e.changed(ctx, r, c); err != nil {
			return err
		} else if why != "" {
			return e.hold(ctx, r, why)
		}
		seen, why, err := e.oldUse(ctx, r, c, prov, caps)
		if err != nil {
			return err
		} else if why != "" {
			return e.hold(ctx, r, why)
		}
		if r.SkipWatch {
			return e.move(r, AwaitApproval, "a person approved removing the old credential before the watch window ended")
		}
		if e.now().Before(r.WatchUntil) {
			return e.move(r, Watch, "")
		}
		if pr.AutoDelete {
			return e.move(r, DeleteOld, "watch window passed; provider opted in to auto_delete; "+seen)
		}
		e.notify(ctx, r, plugin.Action, "watch window passed; "+seen+"; approve removing the old credential", "molt approve "+r.CredentialID)
		r.AskedApproval = true
		return e.move(r, AwaitApproval, "approval requested")

	case AwaitApproval:
		if !r.Approved {
			return e.move(r, AwaitApproval, "")
		}
		// The approval can come days after the window.
		seen, why, err := e.oldUse(ctx, r, c, prov, caps)
		if err != nil {
			return err
		} else if why != "" {
			return e.hold(ctx, r, why)
		}
		return e.move(r, DeleteOld, "approved; "+seen)

	case DeleteOld:
		return e.deleteOld(ctx, r, c, prov, caps)

	case Rollback:
		return e.rollback(ctx, r, c, caps, prov)
	}
	return fmt.Errorf("rotation: state %s is terminal", r.State)
}

func (e *Engine) plan(ctx context.Context, r *Run, c *registry.Credential, pr *registry.Provider, prov plugin.Provider, caps plugin.Capabilities) error {
	if c.Restricted || !c.Auto {
		return e.move(r, Hold, "report-only credential (auto: false or restricted)")
	}
	if len(c.Consumers) == 0 {
		return e.hold(ctx, r, `no consumers registered: list who reads this credential, or "none" if they read the store every time`)
	}
	r.OldFP, r.Paths = "", groupPaths(c)
	var old []byte
	defer func() { clear(old) }()
	for _, cp := range c.Copies {
		s, err := e.Stores[cp.Store].Read(ctx, ref(cp))
		if err != nil {
			return e.fail(ctx, r, fmt.Sprintf("read %s: %v", ref(cp), err))
		}
		canon, err := fingerprint.Canonicalize(s.Value, pr.ShapeRegexp())
		if err != nil {
			return e.hold(ctx, r, fmt.Sprintf("%s is not canonical (%v); fix it before rotating", ref(cp), err))
		}
		f, err := e.fp(ctx, c, canon)
		if err != nil {
			return e.fail(ctx, r, err.Error())
		}
		if r.OldFP == "" {
			r.OldFP, old = f, canon
		} else if f != r.OldFP {
			return e.hold(ctx, r, fmt.Sprintf("drift: %s has %s, %s has %s", ref(cp), f, ref(c.Copies[0]), r.OldFP))
		}
		if cur := c.Fingerprint.Current; isRecorded(cur) && f != cur {
			return e.hold(ctx, r, fmt.Sprintf("drift: %s has %s, registry says %s", ref(cp), f, cur))
		}
		p := r.pathOf(cp)
		if p.OldVersion != 0 && p.OldVersion != s.Version {
			return e.hold(ctx, r, fmt.Sprintf("%s changed while it was read", ref(cp)))
		}
		p.OldVersion = s.Version
	}
	for i := range r.Paths {
		p := &r.Paths[i]
		m, err := e.Stores[p.Store].Metadata(ctx, p.Path)
		if err != nil {
			return e.fail(ctx, r, fmt.Sprintf("metadata of %s: %v", p, err))
		}
		if why := m.NoWayBack(); why != "" {
			return e.hold(ctx, r, p.String()+": "+why)
		}
	}
	if pc, ok := prov.(plugin.ProbeChecker); ok && caps.Probe {
		if err := pc.CheckProbe(ctx, credRef(r.CredentialID, c, r.OldProviderID)); err != nil {
			return e.fail(ctx, r, "probe check: "+err.Error())
		}
	}
	note := "fingerprints agree: " + r.OldFP
	if who, ok := prov.(plugin.Identifier); ok {
		id, err := who.Identify(ctx, credRef(r.CredentialID, c, c.ProviderID), old)
		switch {
		case errors.Is(err, plugin.ErrRejected):
			note += "; the provider already rejects the old value"
			id = "" // nothing left to delete, and an unchecked id could be another one's
		case err != nil && noAnswer(err):
			return e.fail(ctx, r, "asking the provider which credential this is: "+err.Error())
		case err != nil:
			return e.fail(ctx, r, "the provider cannot say which credential this is: "+err.Error())
		case c.ProviderID != "" && c.ProviderID != id:
			return e.hold(ctx, r, fmt.Sprintf("the stored value is credential %s at the provider, the registry says provider_id %s", id, c.ProviderID))
		}
		r.OldProviderID = id
	}
	return e.move(r, Mint, note)
}

func (e *Engine) mint(ctx context.Context, r *Run, c *registry.Credential, prov plugin.Provider, caps plugin.Capabilities) error {
	if r.MintStarted {
		// Stopped somewhere after asking the provider. Is the answer staged?
		v, err := e.value(ctx, r)
		if err == nil {
			if why, err := e.accept(ctx, r, v); err != nil || why == "" {
				if err == nil {
					err = e.move(r, Test, "carrying on with the value minted before the restart")
				}
				return err
			}
		} else if !errors.Is(err, plugin.ErrNotFound) {
			return fmt.Errorf("reading the staged new value: %w", err)
		}
		if !caps.TwoLive {
			// Minting may have revoked the old one.
			if !caps.Probe {
				return e.broken(ctx, r, "the provider's answer to the mint was lost, and without a probe molt cannot tell if the old credential still works")
			}
			err := e.probeStored(ctx, r, c, prov, r.OldProviderID)
			if errors.Is(err, plugin.ErrRejected) {
				return e.broken(ctx, r, "the provider's answer to the mint was lost and the old credential no longer works")
			}
			if err != nil {
				return fmt.Errorf("probing the old value: %w", err)
			}
		}
		e.notify(ctx, r, plugin.Warning, "minting again; an unused credential from the first try may be left at the provider", "look for it there and delete it")
	}
	r.MintStarted = true
	if err := e.save(ctx, r); err != nil {
		return err
	}
	if err := e.held(); err != nil {
		return err
	}
	cr := credRef(r.CredentialID, c, r.OldProviderID)
	cr.RunID = r.ID
	m, err := prov.Mint(ctx, cr)
	if err != nil {
		if noAnswer(err) {
			return fmt.Errorf("mint: %w", err)
		}
		return e.fail(ctx, r, "mint: "+err.Error())
	}
	e.at("mint:answered")
	r.NewProviderID = m.ProviderID
	why, err := e.accept(ctx, r, m.Value)
	if err != nil {
		return err
	}
	if why != "" {
		if !caps.TwoLive && e.Persist != nil {
			// It may be the only working value, whatever its shape: keep it.
			if err := e.Persist.Stage(ctx, r.ID, m.Value, m.ProviderID); err != nil {
				return fmt.Errorf("staging the new value: %w", err)
			}
		}
		return e.giveUp(ctx, r, caps, Failed, "minted value "+why)
	}
	e.at("mint:staged")
	return e.move(r, Test, "minted by provider")
}

func (e *Engine) awaitHuman(ctx context.Context, r *Run) error {
	if r.pasted == nil && r.AskedHuman && e.Persist != nil {
		// Stopped right after a paste was staged?
		v, _, err := e.Persist.Staged(ctx, r.ID)
		if err == nil {
			r.pasted = v
		} else if !errors.Is(err, plugin.ErrNotFound) {
			return fmt.Errorf("reading the staged new value: %w", err)
		}
	}
	if r.pasted != nil {
		why, err := e.accept(ctx, r, r.pasted)
		clear(r.pasted)
		r.pasted = nil
		if err != nil {
			return err
		}
		if why == "" {
			e.at("await_human:staged")
			return e.move(r, Test, "value supplied by a person")
		}
		r.rejected = why
	}
	note := ""
	if r.rejected != "" {
		note = "pasted value not taken: " + r.rejected
	}
	if !r.AskedHuman {
		r.AskedHuman = true
		e.notify(ctx, r, plugin.Action, "this provider has no mint API: create a new credential in its console, keep the old one, and paste the new one",
			"molt rotate "+r.CredentialID+" --paste")
		if note == "" {
			note = "human step requested"
		}
	}
	return e.move(r, AwaitHuman, note)
}

func (e *Engine) write(ctx context.Context, r *Run, caps plugin.Capabilities) error {
	v, err := e.value(ctx, r)
	if err != nil && !errors.Is(err, plugin.ErrNotFound) {
		return fmt.Errorf("reading the staged new value: %w", err)
	}
	gone := err != nil
	if r.WroteFrom.IsZero() {
		r.WroteFrom = e.now()
		if err := e.save(ctx, r); err != nil {
			return err
		}
	}
	wrote := func() bool {
		for i := range r.Paths {
			if r.Paths[i].NewVersion != 0 {
				return true
			}
		}
		return false
	}
	// stop ends the write: nothing written yet means nothing to undo.
	stop := func(to State, why string) error {
		if wrote() {
			return e.goBack(ctx, r, caps, why)
		}
		for i := range r.Paths {
			has, _, err := e.settle(ctx, r, &r.Paths[i])
			if err != nil && noAnswer(err) {
				return fmt.Errorf("%s; and looking at %s: %w", why, &r.Paths[i], err)
			}
			if err == nil && has == holdsNew {
				return e.goBack(ctx, r, caps, why)
			}
		}
		return e.giveUp(ctx, r, caps, to, why)
	}
	for i := range r.Paths {
		p := &r.Paths[i]
		if p.NewVersion != 0 {
			continue
		}
		if err := e.held(); err != nil {
			return err
		}
		var werr error
		if gone {
			werr = errors.New("the staged new value is gone")
		} else {
			var nv int
			if nv, werr = e.Stores[p.Store].Write(ctx, p.Path, p.Fields, v, p.OldVersion); werr == nil {
				p.NewVersion = nv
			}
		}
		if werr != nil {
			// Refused, lost, or done by this run before a restart: look.
			has, version, err := e.look(ctx, r, p)
			switch {
			case err != nil && noAnswer(err):
				return fmt.Errorf("write %s: %v; and reading it back: %w", p, werr, err)
			case err != nil:
				return stop(Failed, fmt.Sprintf("write %s: %v", p, err))
			case has == holdsNew:
				p.NewVersion = version
			case has != holdsOld || version != p.OldVersion:
				r.Conflict = true
				return stop(Hold, fmt.Sprintf("check-and-set conflict on %s: someone else wrote version %d; left as it is", p, version))
			case noAnswer(werr):
				return fmt.Errorf("write %s: %w", p, werr)
			default:
				return stop(Failed, fmt.Sprintf("write %s: %v", p, werr))
			}
		}
		e.at(fmt.Sprintf("write:path%d", i))
		if err := e.save(ctx, r); err != nil {
			return err
		}
	}
	r.WrittenAt = e.now()
	return e.move(r, Refresh, fmt.Sprintf("wrote %d paths with check-and-set", len(r.Paths)))
}

// probeStored probes what the first copy holds now.
func (e *Engine) probeStored(ctx context.Context, r *Run, c *registry.Credential, prov plugin.Provider, providerID string) error {
	s, err := e.Stores[c.Copies[0].Store].Read(ctx, ref(c.Copies[0]))
	if err != nil {
		return err
	}
	return e.probeRaw(ctx, r, c, prov, providerID, s.Value)
}

func (e *Engine) probeRaw(ctx context.Context, r *Run, c *registry.Credential, prov plugin.Provider, providerID string, raw []byte) error {
	canon, err := fingerprint.Canonicalize(raw, e.Registry.Providers[c.Provider].ShapeRegexp())
	if err != nil {
		return err
	}
	defer clear(canon)
	return prov.Probe(ctx, credRef(r.CredentialID, c, providerID), canon)
}

// changed says if any registered copy no longer has the new value.
func (e *Engine) changed(ctx context.Context, r *Run, c *registry.Credential) (string, error) {
	for _, g := range groupPaths(c) {
		has, v, err := e.look(ctx, r, &g)
		if err != nil {
			return "", fmt.Errorf("checking %s: %w", &g, err)
		}
		if has != holdsNew {
			return fmt.Sprintf("%s no longer has the new value (version %d), so the old credential stays", &g, v), nil
		}
	}
	return "", nil
}

// oldUse asks the provider when the old credential was last used. No answer is
// an error and not "unused": the run stays where it is. why is set when the old
// credential has to stay. seen says what is known, for the person who approves.
func (e *Engine) oldUse(ctx context.Context, r *Run, c *registry.Credential, prov plugin.Provider, caps plugin.Capabilities) (seen, why string, err error) {
	at, said, err := e.lastUse(ctx, r, c, prov, caps)
	switch {
	case err != nil && noAnswer(err):
		return "", "", fmt.Errorf("asking the provider when the old credential was last used: %w", err)
	case err != nil:
		return "", "the provider does not say when the old credential was last used (" + err.Error() + "), so it stays", nil
	case at.After(r.KeptAt):
		return "", said + "; delete blocked", nil
	}
	return said, "", nil
}

// lastUse is what the provider knows about the last use of the old credential,
// and the same in words. An answer that is late or impossible is named as such.
func (e *Engine) lastUse(ctx context.Context, r *Run, c *registry.Credential, prov plugin.Provider, caps plugin.Capabilities) (at time.Time, said string, err error) {
	const blind = "molt cannot see whether the old one is still used: "
	if !caps.LastUsed {
		return at, blind + "this provider does not tell", nil
	}
	if r.OldProviderID == "" {
		return at, blind + "it does not know the old one's id at the provider", nil
	}
	at, known, err := prov.LastUsed(ctx, credRef(r.CredentialID, c, r.OldProviderID), r.OldProviderID)
	switch {
	case err != nil:
		return time.Time{}, "", err
	case !known:
		return time.Time{}, "the provider shows no use of the old one at all (a use in the last minutes may be missing)", nil
	}
	said = at.UTC().Format(time.RFC3339)
	if now := e.now(); at.After(now) {
		said += " (ahead of molt's clock, " + now.UTC().Format(time.RFC3339) + ": one of the two is wrong)"
	}
	if at.After(r.KeptAt) {
		return at, "the provider shows the old credential used at " + said + ", after the rotation at " + r.KeptAt.UTC().Format(time.RFC3339), nil
	}
	return at, "the provider shows no use of the old one since the rotation (last: " + said + "; a use in the last minutes may be missing)", nil
}

// force lets the old credential go although somebody may use it. The new one
// has to work right now. Until then nothing is stored, so the run stays where it
// was and can still go back.
func (e *Engine) force(ctx context.Context, r *Run, c *registry.Credential, prov plugin.Provider, caps plugin.Capabilities) error {
	f := *r.force
	if has, err := e.holdsValue(ctx, r, c, f.Reason); err != nil {
		return fmt.Errorf("checking the reason for a secret value: %w", err)
	} else if has {
		return NotRemoved("the reason holds the credential's value, and it would be recorded; say it without")
	}
	if err := e.newWorks(ctx, r, c, prov, caps); err != nil {
		return err
	}
	at, said, err := e.lastUse(ctx, r, c, prov, caps)
	if err != nil {
		// The answer would not change what the person decided. It is not "unused" either.
		said = "it is not known when the old one was last used: " + err.Error()
	}
	f.At, f.LastUsed, f.LastUse = e.now(), at, said
	proof := "the new one works"
	if !caps.Probe {
		proof = "the new one is in place, not tested"
	}
	r.Approved, r.SkipWatch, r.Forced, r.force = true, true, &f, nil
	r.Reason, r.EndedAt = "", time.Time{} // of the hold, whose event stays
	return e.move(r, DeleteOld, fmt.Sprintf("by force: the old credential goes even if it is in use, says %s, reason: %q; %s; %s", f.By, f.Reason, proof, said))
}

// newWorks proves that every copy has the new credential and that it works.
func (e *Engine) newWorks(ctx context.Context, r *Run, c *registry.Credential, prov plugin.Provider, caps plugin.Capabilities) error {
	if why, err := e.changed(ctx, r, c); err != nil {
		return err
	} else if why != "" {
		return NotRemoved(why)
	}
	if !caps.Probe {
		if !caps.Delete {
			return nil // a person removes it, and molt has said that it tests nothing here
		}
		return NotRemoved("molt has no probe here, so it cannot prove that the new credential works")
	}
	err := e.probeStored(ctx, r, c, prov, r.NewProviderID)
	switch {
	case errors.Is(err, plugin.ErrRejected):
		return NotRemoved("the new credential does not work (" + err.Error() + ")")
	case err != nil:
		return fmt.Errorf("probing the new credential: %w", err)
	}
	return nil
}

// holdsValue reports whether a text names the old or the new value.
func (e *Engine) holdsValue(ctx context.Context, r *Run, c *registry.Credential, text string) (bool, error) {
	shape := e.Registry.Providers[c.Provider].ShapeRegexp()
	for _, w := range strings.Fields(text) {
		words := append(strings.FieldsFunc(w, func(c rune) bool { return strings.ContainsRune("\"'`()<>[]{},;:=", c) }), w)
		for _, w := range words {
			for _, w := range []string{w, strings.TrimRight(w, ".!?")} {
				canon, err := fingerprint.Canonicalize([]byte(w), shape)
				if err != nil {
					continue
				}
				got, err := e.fp(ctx, c, canon)
				if err != nil {
					return false, err
				}
				if got == r.OldFP || got == r.NewFP {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func (e *Engine) deleteOld(ctx context.Context, r *Run, c *registry.Credential, prov plugin.Provider, caps plugin.Capabilities) error {
	// Someone may have put the old value back since the watch ended.
	if why, err := e.changed(ctx, r, c); err != nil {
		return err
	} else if why != "" {
		return e.hold(ctx, r, why)
	}
	if r.Forced != nil {
		// Days may have passed since the word was given.
		var no NotRemoved
		if err := e.newWorks(ctx, r, c, prov, caps); errors.As(err, &no) {
			return e.hold(ctx, r, string(no)+", so molt leaves the old one alone")
		} else if err != nil {
			return err
		}
	}
	did := "removing the old credential is a human step"
	if caps.Delete && r.OldProviderID == "" {
		did = "molt does not know the old credential's id, so it did not delete it"
	} else if caps.Delete {
		if err := e.held(); err != nil {
			return err
		}
		if err := prov.Delete(ctx, credRef(r.CredentialID, c, r.OldProviderID), r.OldProviderID); err != nil {
			if noAnswer(err) {
				return fmt.Errorf("delete old: %w", err)
			}
			return e.hold(ctx, r, "delete old: "+err.Error())
		}
		did = "old credential deleted"
	}
	e.at("delete_old:deleted")
	if !caps.Probe {
		if !caps.Delete {
			e.notify(ctx, r, plugin.Action, "remove the old credential at the provider by hand; molt has no probe to check it", "")
		}
		return e.move(r, Done, did+"; not checked, the provider has no probe")
	}
	// Proof: the old value, from the store's history, must be refused.
	p := r.Paths[0]
	old, err := e.Stores[p.Store].ReadVersion(ctx, plugin.CopyRef{Store: p.Store, Path: p.Path, Field: p.Fields[0]}, p.OldVersion)
	if errors.Is(err, plugin.ErrNotFound) {
		return e.move(r, Done, did+"; not checked, the store no longer has the old version")
	}
	if err != nil {
		return fmt.Errorf("reading the old value: %w", err)
	}
	err = e.probeRaw(ctx, r, c, prov, r.OldProviderID, old.Value)
	switch {
	case errors.Is(err, plugin.ErrRejected):
		return e.move(r, Done, "the old credential is dead: the provider rejects it")
	case err != nil:
		return fmt.Errorf("probing the old value: %w", err)
	}
	note := ""
	if !r.AskedDelete {
		r.AskedDelete = true
		note = "the old credential still works"
		e.notify(ctx, r, plugin.Action, "the old credential still works: remove it at the provider", "molt resume "+r.CredentialID)
	}
	return e.move(r, DeleteOld, note)
}

// refreshAll makes every reader take the value with fingerprint fp. A reader
// that is through is saved at once, and left alone when this step is done again.
func (e *Engine) refreshAll(ctx context.Context, r *Run, c *registry.Credential, fp string, foreign bool) (string, error) {
	shape := e.Registry.Providers[c.Provider].ShapeRegexp()
	since, other := r.WrittenAt, time.Time{}
	if fp == r.OldFP {
		since = r.RestoredAt
		// Someone may have started a reader in the middle of the writes.
		if other = r.WroteFrom; other.IsZero() {
			other = r.StartedAt
		}
	}
	var did []string
next:
	for i, cs := range c.Consumers {
		for _, d := range r.Refreshed {
			if d.Reader == cs.Key() && d.FP == fp {
				if d.At.After(since) {
					since = d.At
				}
				continue next
			}
		}
		if err := e.held(); err != nil {
			return "", fmt.Errorf("%w: %w", plugin.ErrUnavailable, err)
		}
		cctx, span := e.tracer().Start(ctx, SpanConsumer, trace.WithAttributes(
			attribute.String("molt.consumer.type", cs.Type), attribute.Int("molt.consumer.index", i)))
		cr := plugin.ConsumerRef{Type: cs.Type, Config: cs.Config, RunID: r.ID, Fingerprint: fp, Since: since, OtherSince: other}
		if !foreign {
			cr.Matches = func(v []byte) bool {
				canon, err := fingerprint.Canonicalize(v, shape)
				if err != nil {
					return false
				}
				got, err := e.fp(cctx, c, canon)
				return err == nil && got == fp
			}
		}
		say, err := e.Consumers[cs.Type].Refresh(cctx, cr)
		if err != nil {
			span.RecordError(err)
			span.SetStatus(codes.Error, err.Error())
		}
		span.End()
		if err != nil {
			return "", fmt.Errorf("refresh consumer %d (%s): %w", i, cs.Type, err)
		}
		if say != "" {
			did = append(did, say)
		}
		e.at(fmt.Sprintf("%s:reader%d", r.State, i))
		since = e.now() // the next one may read what this one made
		r.Refreshed = append(r.Refreshed, RefreshedReader{Reader: cs.Key(), FP: fp, At: since})
		if err := e.save(ctx, r); err != nil {
			return "", err
		}
	}
	return strings.Join(did, "; "), nil
}

// settle is look, once no write of this run can still arrive. A path that was
// never written, as far as we know, may be the target of a write that got no
// answer and is still on its way. Writing the old value once more moves the
// version on, and then such a write is refused.
func (e *Engine) settle(ctx context.Context, r *Run, p *PathRun) (content, int, error) {
	has, version, err := e.look(ctx, r, p)
	if err != nil || has != holdsOld || version != p.OldVersion {
		return has, version, err
	}
	_, err = e.Stores[p.Store].Rollback(ctx, p.Path, p.Fields, p.OldVersion, version)
	switch {
	case errors.Is(err, plugin.ErrDenied):
		return has, version, nil // the other one would be refused as well
	case errors.Is(err, plugin.ErrCASConflict):
		return e.look(ctx, r, p) // it just arrived
	}
	e.at("settle:" + p.Path)
	return has, version, err
}

// rollback puts the old value back wherever this run's value is. A path that
// holds something else was written by someone else and is left alone.
func (e *Engine) rollback(ctx context.Context, r *Run, c *registry.Credential, caps plugin.Capabilities, prov plugin.Provider) error {
	var foreign, failed []string
	for i := range r.Paths {
		p := &r.Paths[i]
		if err := e.held(); err != nil {
			return err
		}
		has, version, err := e.settle(ctx, r, p)
		if err == nil && has == holdsNew {
			_, err = e.Stores[p.Store].Rollback(ctx, p.Path, p.Fields, p.OldVersion, version)
			if errors.Is(err, plugin.ErrCASConflict) {
				has, _, err = e.look(ctx, r, p) // written between our read and write
				if err == nil && has == holdsNew {
					err = fmt.Errorf("%w: %s keeps changing", plugin.ErrUnavailable, p)
				}
			}
			e.at(fmt.Sprintf("rollback:path%d", i))
		}
		switch {
		case err != nil && noAnswer(err):
			e.notify(ctx, r, plugin.Page, fmt.Sprintf("rolling back, but no answer for %s: %v", p, err), "molt resume "+r.CredentialID)
			return fmt.Errorf("rollback %s: %w", p, err)
		case err != nil:
			failed = append(failed, fmt.Sprintf("%s: %v", p, err))
		case has == holdsOther:
			foreign = append(foreign, p.String())
		}
	}
	if len(failed) > 0 {
		return e.broken(ctx, r, "rollback failed: "+strings.Join(failed, "; ")+" (started because: "+r.Reason+")")
	}
	if r.RestoredAt.IsZero() {
		r.RestoredAt = e.now()
		if err := e.save(ctx, r); err != nil {
			return err
		}
	}
	did, err := e.refreshAll(ctx, r, c, r.OldFP, len(foreign) > 0)
	if err != nil && noAnswer(err) {
		e.notify(ctx, r, plugin.Page, "the old value is back in the store, but a reader may still have the new one: "+err.Error(), "molt resume "+r.CredentialID)
		return err
	} else if err != nil {
		return e.broken(ctx, r, "rolled back, but "+err.Error()+" (started because: "+r.Reason+")")
	}
	if caps.Probe {
		for _, p := range r.Paths {
			s, err := e.Stores[p.Store].Read(ctx, plugin.CopyRef{Store: p.Store, Path: p.Path, Field: p.Fields[0]})
			if err == nil {
				err = e.probeRaw(ctx, r, c, prov, r.OldProviderID, s.Value)
			}
			if err != nil && noAnswer(err) {
				return fmt.Errorf("probing %s after the rollback: %w", &p, err)
			}
			if err != nil {
				return e.broken(ctx, r, fmt.Sprintf("after the rollback %s does not hold a working value: %v (started because: %s)", &p, err, r.Reason))
			}
		}
	}
	gone := e.retireNew(ctx, r, c, caps, prov)
	if len(foreign) > 0 {
		return e.hold(ctx, r, "someone else wrote "+strings.Join(foreign, ", ")+" during the run: left as it is; the other copies have the old value again")
	}
	if r.Conflict {
		e.notify(ctx, r, plugin.Warning, "someone else wrote a copy during the run; the old value is back everywhere", "")
		return e.move(r, Hold, "restored after check-and-set conflict"+gone)
	}
	works := "and works"
	if !caps.Probe {
		works = "(not tested: no probe)"
	}
	if did != "" {
		works += "; " + did
	}
	e.notify(ctx, r, plugin.Warning, "the old value is back in every copy "+works+". Reason: "+r.Reason, "review before the next rotation")
	return e.move(r, RolledBack, "previous version restored "+works+gone)
}

// calledOff ends a run on request, before anything was written.
func (e *Engine) calledOff(ctx context.Context, r *Run, c *registry.Credential, prov plugin.Provider, caps plugin.Capabilities) error {
	why := "called off by a person; nothing was written"
	if !caps.TwoLive && (r.MintStarted || r.State == AwaitHuman || r.State == Test) {
		// Making the new one may have ended the old one.
		if !caps.Probe {
			return e.giveUp(ctx, r, caps, Failed, why)
		}
		err := e.probeStored(ctx, r, c, prov, r.OldProviderID)
		if errors.Is(err, plugin.ErrRejected) {
			return e.broken(ctx, r, why+", but the old credential no longer works")
		}
		if err != nil {
			return fmt.Errorf("probing the old value: %w", err)
		}
	}
	r.Reason = why + e.retireNew(ctx, r, c, caps, prov)
	return e.move(r, Failed, r.Reason)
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

func (e *Engine) broken(ctx context.Context, r *Run, why string) error {
	r.Reason = why
	e.notify(ctx, r, plugin.Page, why, "check the provider now; a new value that molt still has is kept in its state path")
	return e.move(r, Broken, why)
}

// giveUp ends a run that has a new value but wrote nothing. If the old
// credential died when the new one was made, that is an outage.
func (e *Engine) giveUp(ctx context.Context, r *Run, caps plugin.Capabilities, to State, why string) error {
	switch {
	case !caps.TwoLive:
		return e.broken(ctx, r, why+"; the old credential is probably revoked already (not two_live)")
	}
	c := e.Registry.Credentials[r.CredentialID]
	why += e.retireNew(ctx, r, c, caps, e.Providers[c.Provider])
	if to == Hold {
		return e.hold(ctx, r, why)
	}
	return e.fail(ctx, r, why)
}

// goBack starts a rollback, if the old value can still work.
func (e *Engine) goBack(ctx context.Context, r *Run, caps plugin.Capabilities, why string) error {
	if !caps.TwoLive {
		return e.broken(ctx, r, why+"; no way back, the provider is not two_live")
	}
	r.Reason = why
	return e.move(r, Rollback, why)
}

func isRecorded(fp string) bool { return fp != "" && fp != "unknown" && fp != "unreadable" }
