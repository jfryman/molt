package rotation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/plugin"
)

// Values here are made up for the tests.
const (
	oldVal = "demo_t_OLDOLDOLDOLDOLDOLDOLDOLDOLDOLDOLDO"
	newVal = "demo_t_NEWNEWNEWNEWNEWNEWNEWNEWNEWNEWNEWN"
)

func fp12(v string) string { s := sha256.Sum256([]byte(v)); return hex.EncodeToString(s[:])[:12] }

// ---- fakes ----

type fakeStore struct {
	hist     map[string][]string // path -> versions (index 0 = version 1)
	casFail  map[string]bool
	writeErr map[string]error
}

func newStore() *fakeStore {
	return &fakeStore{hist: map[string][]string{}, casFail: map[string]bool{}, writeErr: map[string]error{}}
}

func (s *fakeStore) put(path, v string) { s.hist[path] = append(s.hist[path], v) }
func (s *fakeStore) current(path string) string {
	h := s.hist[path]
	return h[len(h)-1]
}

func (s *fakeStore) Read(ctx context.Context, r plugin.CopyRef) (plugin.Secret, error) {
	return s.ReadVersion(ctx, r, len(s.hist[r.Path]))
}

func (s *fakeStore) ReadVersion(_ context.Context, r plugin.CopyRef, v int) (plugin.Secret, error) {
	h := s.hist[r.Path]
	if v < 1 || v > len(h) {
		return plugin.Secret{}, plugin.ErrNotFound
	}
	return plugin.Secret{Value: []byte(h[v-1]), Version: v}, nil
}

func (s *fakeStore) Write(_ context.Context, path string, _ []string, v []byte, cas int) (int, error) {
	if err := s.writeErr[path]; err != nil {
		return 0, err
	}
	if s.casFail[path] || cas != len(s.hist[path]) {
		return 0, plugin.ErrCASConflict
	}
	s.put(path, string(v))
	return len(s.hist[path]), nil
}

func (s *fakeStore) Rollback(_ context.Context, path string, _ []string, version, cas int) (int, error) {
	h := s.hist[path]
	if version < 1 || version > len(h) {
		return 0, plugin.ErrNotFound
	}
	if cas != len(h) {
		return 0, plugin.ErrCASConflict
	}
	s.put(path, h[version-1])
	return len(h) + 1, nil
}

func (s *fakeStore) Metadata(_ context.Context, path string) (plugin.Metadata, error) {
	return plugin.Metadata{CurrentVersion: len(s.hist[path])}, nil
}

type fakeProvider struct {
	mintValue string
	bad       map[string]bool // values whose probe fails
	lastUsed  time.Time
	usedErr   error // LastUsed gives this instead of an answer
	disabled  []string
	deleted   []string
	probed    []string
	onProbe   func() // runs once, at the first probe
	onMint    func()
	down      bool
	badNext   string // rejected from the second probe on
}

func (p *fakeProvider) badAfter(v string) { p.badNext = v }

func (p *fakeProvider) Capabilities() plugin.Capabilities { return plugin.Capabilities{} }
func (p *fakeProvider) Mint(context.Context, plugin.CredentialRef) (plugin.Minted, error) {
	if p.onMint != nil {
		p.onMint()
	}
	return plugin.Minted{Value: []byte(p.mintValue), ProviderID: "id-new"}, nil
}
func (p *fakeProvider) Probe(_ context.Context, _ plugin.CredentialRef, v []byte) error {
	if p.down {
		return plugin.ErrUnavailable
	}
	if p.badNext != "" {
		p.bad[p.badNext] = true
	}
	if f := p.onProbe; f != nil {
		p.onProbe = nil
		f()
	}
	p.probed = append(p.probed, string(v))
	if p.bad[string(v)] {
		return plugin.ErrRejected
	}
	for _, id := range p.deleted {
		if id == "id-old" && string(v) == oldVal {
			return plugin.ErrRejected
		}
	}
	return nil
}
func (p *fakeProvider) Disable(_ context.Context, _ plugin.CredentialRef, id string) error {
	p.disabled = append(p.disabled, id)
	return nil
}
func (p *fakeProvider) Delete(_ context.Context, _ plugin.CredentialRef, id string) error {
	p.deleted = append(p.deleted, id)
	return nil
}
func (p *fakeProvider) LastUsed(context.Context, plugin.CredentialRef, string) (time.Time, bool, error) {
	if p.usedErr != nil {
		return time.Time{}, false, p.usedErr
	}
	return p.lastUsed, !p.lastUsed.IsZero(), nil
}

type fakeConsumer struct {
	n         int
	onRefresh func()
}

func (c *fakeConsumer) Refresh(_ context.Context, _ plugin.ConsumerRef) (string, error) {
	c.n++
	if c.onRefresh != nil {
		c.onRefresh()
	}
	return "", nil
}

type fakeNotifier struct{ got []plugin.Notice }

func (n *fakeNotifier) Notify(_ context.Context, x plugin.Notice) error {
	n.got = append(n.got, x)
	return nil
}

func (n *fakeNotifier) has(sev plugin.Severity) bool {
	for _, x := range n.got {
		if x.Severity == sev {
			return true
		}
	}
	return false
}

// ---- harness ----

const regTmpl = `
version: 1
stores:
  primary: {type: openbao-kv2, config: {address: "https://store.example.test", mount: secret, auth: token, token_env: T}}
providers:
  api:
    type: gitlab-pat
    shape: 'demo_t_[A-Z]{20,40}'
    watch_window: 7d
    auto_delete: %v
    two_live: %v
    config: {url: "https://git.example.test"}
  console:
    type: dnsimple
    shape: 'demo_t_[A-Z]{20,40}'
    watch_window: 30d
credentials:
  tok:
    provider: %s
    owner: team-a
    cadence: 90d
    auto: true
    provider_id: id-old
    config: {user_id: "7", name: bot, scopes: api}
    fingerprint: {kind: sha256, current: %s}
    copies:
      - {store: primary, path: app/a, field: token}
      - {store: primary, path: app/b, field: token}
    consumers:
      - {type: none}
`

type harness struct {
	t     *testing.T
	eng   *Engine
	store *fakeStore
	prov  *fakeProvider
	cons  *fakeConsumer
	note  *fakeNotifier
	now   time.Time
	spans *tracetest.InMemoryExporter
}

// capsProvider overrides the capabilities the engine sees via the registry's
// plugin catalog; the fake only implements behaviour.
func newHarness(t *testing.T, providerName string, twoLive, autoDelete bool) *harness {
	t.Helper()
	tl := "null"
	if !twoLive {
		tl = "false"
	}
	reg, err := registry.Parse([]byte(fmt.Sprintf(regTmpl, autoDelete, tl, providerName, fp12(oldVal))))
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, store: newStore(), prov: &fakeProvider{mintValue: newVal, bad: map[string]bool{}},
		cons: &fakeConsumer{}, note: &fakeNotifier{}, now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	h.spans = tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(h.spans))
	h.store.put("app/a", oldVal+"\n") // stored with a trailing newline: canonicalisation must cope
	h.store.put("app/b", oldVal)
	h.eng = &Engine{
		Registry:  reg,
		Stores:    map[string]plugin.SecretStore{"primary": h.store},
		Providers: map[string]plugin.Provider{providerName: h.prov},
		Consumers: map[string]plugin.Consumer{"none": h.cons},
		Notifier:  h.note,
		Now:       func() time.Time { return h.now },
		Tracer:    tp.Tracer("test"),
	}
	return h
}

func (h *harness) run() *Run {
	h.t.Helper()
	r, err := h.eng.Start(context.Background(), "tok")
	if err != nil {
		h.t.Fatal(err)
	}
	h.advance(r)
	return r
}

func (h *harness) advance(r *Run) {
	h.t.Helper()
	if err := h.eng.Advance(context.Background(), r); err != nil {
		h.t.Fatal(err)
	}
	for _, ev := range r.Events {
		if !Allowed(ev.From, ev.To) {
			h.t.Fatalf("illegal transition recorded: %s -> %s", ev.From, ev.To)
		}
	}
}

func (h *harness) noValueLeaks(r *Run) {
	h.t.Helper()
	for _, n := range h.note.got {
		s := fmt.Sprintf("%+v", n)
		if strings.Contains(s, "OLDOLD") || strings.Contains(s, "NEWNEW") {
			h.t.Fatalf("notice leaks a value: %s", s)
		}
	}
	for _, ev := range r.Events {
		if strings.Contains(ev.Note, "OLDOLD") || strings.Contains(ev.Note, "NEWNEW") {
			h.t.Fatalf("event leaks a value: %s", ev.Note)
		}
	}
}

func path(r *Run) string {
	var s []string
	for _, ev := range r.Events {
		if ev.From != ev.To {
			s = append(s, string(ev.To))
		}
	}
	return strings.Join(s, ">")
}

// ---- tests ----

func TestHappyPathWatchApproveDelete(t *testing.T) {
	h := newHarness(t, "api", true, false)
	r := h.run()
	if r.State != Watch {
		t.Fatalf("want watch, got %s (%s)", r.State, path(r))
	}
	if h.store.current("app/a") != newVal || h.store.current("app/b") != newVal {
		t.Fatal("new value not written to every copy")
	}
	if r.OldFP != fp12(oldVal) || r.NewFP != fp12(newVal) {
		t.Fatalf("fingerprints %s -> %s", r.OldFP, r.NewFP)
	}
	h.now = h.now.Add(6 * 24 * time.Hour)
	h.advance(r)
	if r.State != Watch {
		t.Fatalf("left watch early: %s", r.State)
	}
	h.now = h.now.Add(2 * 24 * time.Hour)
	h.advance(r)
	if r.State != AwaitApproval || !h.note.has(plugin.Action) {
		t.Fatalf("want await_approval with an action notice, got %s", r.State)
	}
	if len(h.prov.deleted) != 0 {
		t.Fatal("deleted without approval")
	}
	h.advance(r) // still waiting
	if r.State != AwaitApproval {
		t.Fatalf("moved without approval: %s", r.State)
	}
	r.Approve()
	h.advance(r)
	if r.State != Done || len(h.prov.deleted) != 1 || h.prov.deleted[0] != "id-old" {
		t.Fatalf("want done with id-old deleted, got %s %v", r.State, h.prov.deleted)
	}
	want := "plan>mint>test>write>refresh>verify>probe>keep>disable_old>watch>await_approval>delete_old>done"
	if got := path(r); got != want {
		t.Fatalf("path\n got %s\nwant %s", got, want)
	}
	h.noValueLeaks(r)
}

func TestAutoDeleteOptIn(t *testing.T) {
	h := newHarness(t, "console", true, false)
	h.eng.Registry.Providers["console"].AutoDelete = true
	r := h.run()
	r.Paste([]byte(newVal))
	h.advance(r)
	h.now = h.now.Add(31 * 24 * time.Hour)
	h.advance(r)
	if r.State != DeleteOld || !h.note.has(plugin.Action) {
		t.Fatalf("the old credential still works, want to wait in delete_old, got %s", r.State)
	}
	h.prov.bad[oldVal] = true // a person removes it at the provider
	h.advance(r)
	if r.State != Done || strings.Contains(path(r), "await_approval") {
		t.Fatalf("want done without approval, got %s (%s)", r.State, path(r))
	}
	// Without a way back, deleting always takes a person.
	if _, err := registry.Parse([]byte(fmt.Sprintf(regTmpl, true, "false", "api", fp12(oldVal)))); err == nil {
		t.Fatal("auto_delete accepted on a provider that is not two_live")
	}
}

// The new value works when it is tested first, and stops working once it is
// in use: molt goes back.
func TestProbeFailRollsBack(t *testing.T) {
	h := newHarness(t, "console", true, false) // dnsimple: two_live, human step
	h.prov.onProbe = func() { h.prov.badAfter(newVal) }
	r := h.run()
	if r.State != AwaitHuman || !h.note.has(plugin.Action) {
		t.Fatalf("want await_human with an action notice, got %s", r.State)
	}
	r.Paste([]byte(newVal + "\n"))
	h.advance(r)
	if r.State != RolledBack {
		t.Fatalf("want rolled_back, got %s (%s)", r.State, path(r))
	}
	if h.store.current("app/a") != oldVal+"\n" || h.store.current("app/b") != oldVal {
		t.Fatal("old value not restored on every copy")
	}
	if !h.note.has(plugin.Warning) || h.note.has(plugin.Page) {
		t.Fatal("want a warning notice and no page")
	}
	if last := h.prov.probed[len(h.prov.probed)-1]; last != oldVal {
		t.Fatal("old value was not re-probed after rollback")
	}
	if !strings.Contains(path(r), "probe>rollback>rolled_back") {
		t.Fatalf("path %s", path(r))
	}
	h.noValueLeaks(r)
}

// A value that never worked is caught before anything is written.
func TestBadNewValueIsNeverWritten(t *testing.T) {
	h := newHarness(t, "console", true, false)
	h.prov.bad[newVal] = true
	r := h.run()
	r.Paste([]byte(newVal))
	h.advance(r)
	if r.State != Failed || !strings.Contains(r.Reason, "does not work") {
		t.Fatalf("want failed, got %s (%s)", r.State, path(r))
	}
	if len(h.store.hist["app/a"]) != 1 || len(h.store.hist["app/b"]) != 1 {
		t.Fatal("wrote a value the provider rejects")
	}
	h.noValueLeaks(r)
}

// "Don't know" is not "no": the run stays where it is and can go on later.
func TestNoAnswerFromTheProviderDecidesNothing(t *testing.T) {
	h := newHarness(t, "console", true, false)
	r := h.run()
	h.prov.down = true
	r.Paste([]byte(newVal))
	if err := h.eng.Advance(context.Background(), r); err == nil || r.State != Test {
		t.Fatalf("want an error in test, got %v in %s", err, r.State)
	}
	h.prov.down = false
	h.advance(r)
	if r.State != Watch {
		t.Fatalf("want watch, got %s", r.State)
	}
}

func TestPersonGoesBackDuringWatch(t *testing.T) {
	h := newHarness(t, "console", true, false)
	r := h.run()
	r.Paste([]byte(newVal))
	h.advance(r)
	if err := r.AskRollback(); err != nil {
		t.Fatal(err)
	}
	h.advance(r)
	if r.State != RolledBack || h.store.current("app/b") != oldVal {
		t.Fatalf("want rolled_back, got %s (%s)", r.State, path(r))
	}
}

// Someone puts the old value back while molt watches: the old credential must stay.
func TestOldValueBackInUseBlocksDelete(t *testing.T) {
	h := newHarness(t, "api", true, false)
	r := h.run()
	h.now = h.now.Add(8 * 24 * time.Hour)
	h.advance(r)
	h.store.put("app/b", oldVal)
	r.Approve()
	h.advance(r)
	if r.State != Hold || len(h.prov.deleted) != 0 {
		t.Fatalf("want hold and no delete, got %s", r.State)
	}
}

func TestNoConsumersHolds(t *testing.T) {
	h := newHarness(t, "api", true, false)
	h.eng.Registry.Credentials["tok"].Consumers = nil
	if r := h.run(); r.State != Hold || !strings.Contains(r.Reason, "no consumers") {
		t.Fatalf("got %s %q", r.State, r.Reason)
	}
}

func TestRollbackOldAlsoFailsPages(t *testing.T) {
	h := newHarness(t, "console", true, false)
	h.prov.onProbe = func() { h.prov.badAfter(newVal); h.prov.bad[oldVal] = true }
	r := h.run()
	r.Paste([]byte(newVal))
	h.advance(r)
	if r.State != Broken || !h.note.has(plugin.Page) {
		t.Fatalf("want broken + page, got %s", r.State)
	}
}

func TestProbeFailNotTwoLiveIsBroken(t *testing.T) {
	h := newHarness(t, "api", false, false)
	h.prov.bad[newVal] = true
	r := h.run()
	if r.State != Broken || !h.note.has(plugin.Page) {
		t.Fatalf("want broken + page, got %s (%s)", r.State, path(r))
	}
	if strings.Contains(path(r), "rollback") {
		t.Fatal("rolled back on a provider that cannot keep two credentials live")
	}
}

func TestDriftHolds(t *testing.T) {
	h := newHarness(t, "api", true, false)
	h.store.put("app/b", "demo_t_DRIFTDRIFTDRIFTDRIFTDRIFTDRIFTDR")
	r := h.run()
	if r.State != Hold || !strings.Contains(r.Reason, "drift") {
		t.Fatalf("want hold on drift, got %s %q", r.State, r.Reason)
	}
	if len(h.store.hist["app/a"]) != 1 {
		t.Fatal("wrote despite drift")
	}
}

func TestPasteRejectedSmartQuote(t *testing.T) {
	h := newHarness(t, "console", true, false)
	r := h.run()
	r.Paste([]byte(newVal + "’"))
	h.advance(r)
	if r.State != AwaitHuman || !strings.Contains(r.PasteRejected(), "non-ASCII") {
		t.Fatalf("want to wait for a better paste, got %s %q", r.State, r.PasteRejected())
	}
	if len(h.store.hist["app/a"]) != 1 || len(h.store.hist["app/b"]) != 1 {
		t.Fatal("wrote a rejected value")
	}
	r.Paste([]byte(oldVal))
	h.advance(r)
	if r.State != AwaitHuman || !strings.Contains(r.PasteRejected(), "same as the old") {
		t.Fatalf("took the old value as the new one: %s %q", r.State, r.PasteRejected())
	}
	r.Paste([]byte(newVal))
	h.advance(r)
	if r.State != Watch || r.PasteRejected() != "" {
		t.Fatalf("want watch after a good paste, got %s", r.State)
	}
}

func TestCASConflictFirstCopyHolds(t *testing.T) {
	h := newHarness(t, "console", true, false)
	r := h.run()
	const theirs = "demo_t_THEIRSTHEIRSTHEIRSTHEIRS"
	h.store.put("app/a", theirs) // between plan and write
	r.Paste([]byte(newVal))
	h.advance(r)
	if r.State != Hold || h.store.current("app/a") != theirs || h.store.current("app/b") != oldVal {
		t.Fatalf("want hold with their write kept, got %s", r.State)
	}
}

func TestCASConflictSecondCopyRestoresAndHolds(t *testing.T) {
	h := newHarness(t, "console", true, false)
	r := h.run()
	const theirs = "demo_t_THEIRSTHEIRSTHEIRSTHEIRS"
	h.store.put("app/b", theirs)
	r.Paste([]byte(newVal))
	h.advance(r)
	if r.State != Hold || h.store.current("app/a") != oldVal+"\n" || h.store.current("app/b") != theirs {
		t.Fatalf("want hold, copy 0 restored, their write kept, got %s (%s)", r.State, path(r))
	}
	h.noValueLeaks(r)
}

// Not two_live: the old value died when the new one was minted, so a conflict is an outage.
func TestConflictWithoutTwoLiveIsBroken(t *testing.T) {
	h := newHarness(t, "api", false, false)
	h.prov.onMint = func() { h.store.put("app/a", "demo_t_THEIRSTHEIRSTHEIRSTHEIRS") }
	if r := h.run(); r.State != Broken || !h.note.has(plugin.Page) {
		t.Fatalf("want broken + page, got %s (%s)", r.State, path(r))
	}
}

func TestOldStillUsedBlocksDelete(t *testing.T) {
	h := newHarness(t, "api", true, false)
	r := h.run()
	h.prov.lastUsed = h.now.Add(time.Hour)
	h.now = h.now.Add(2 * time.Hour)
	h.advance(r)
	if r.State != Hold || len(h.prov.deleted) != 0 {
		t.Fatalf("want hold, got %s", r.State)
	}
}

// The provider does not say when the old credential was last used. That is not
// "nobody used it": nothing is deleted, and the run can go on later.
func TestNoAnswerAboutLastUseStops(t *testing.T) {
	down := fmt.Errorf("%w: HTTP 502", plugin.ErrUnavailable)
	cases := map[string]struct {
		auto  bool
		reach func(h *harness, r *Run) // up to the step that must stop
		in    State
	}{
		"window over":             {false, func(h *harness, r *Run) { h.now = h.now.Add(8 * 24 * time.Hour) }, Watch},
		"window over, automatic":  {true, func(h *harness, r *Run) { h.now = h.now.Add(8 * 24 * time.Hour) }, Watch},
		"in the window":           {false, func(h *harness, r *Run) { h.now = h.now.Add(time.Hour) }, Watch},
		"approved without a wait": {false, func(h *harness, r *Run) { r.ApproveNow() }, Watch},
		"approved": {false, func(h *harness, r *Run) {
			h.now = h.now.Add(8 * 24 * time.Hour)
			h.advance(r)
			r.Approve()
		}, AwaitApproval},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, "api", true, c.auto)
			r := h.run()
			c.reach(h, r)
			h.prov.usedErr = down
			for i := 0; i < 2; i++ { // asking again does not wear it down
				err := h.eng.Advance(context.Background(), r)
				if err == nil || !strings.Contains(err.Error(), "last used") || r.State != c.in {
					t.Fatalf("want an error in %s that names the question, got %v in %s", c.in, err, r.State)
				}
			}
			if len(h.prov.deleted) != 0 {
				t.Fatal("deleted without knowing")
			}
			h.prov.usedErr = nil
			h.now = h.now.Add(8 * 24 * time.Hour)
			r.Approve()
			h.advance(r)
			if r.State != Done || len(h.prov.deleted) != 1 {
				t.Fatalf("want done once the provider answers, got %s (%s)", r.State, path(r))
			}
		})
	}
}

// A clear no (no such credential, no right to look) will not change by asking
// again: the run ends and the old credential stays.
func TestRefusedAnswerAboutLastUseHolds(t *testing.T) {
	h := newHarness(t, "api", true, true)
	r := h.run()
	h.prov.usedErr = plugin.ErrDenied
	h.now = h.now.Add(8 * 24 * time.Hour)
	h.advance(r)
	if r.State != Hold || len(h.prov.deleted) != 0 || !strings.Contains(r.Reason, "last used") {
		t.Fatalf("want hold with the reason, got %s %q", r.State, r.Reason)
	}
}

// Days can pass between the end of the window and the approval.
func TestUseBeforeTheApprovalBlocksDelete(t *testing.T) {
	h := newHarness(t, "api", true, false)
	r := h.run()
	h.now = h.now.Add(8 * 24 * time.Hour)
	h.advance(r)
	h.prov.lastUsed = h.now.Add(time.Hour)
	h.now = h.now.Add(48 * time.Hour)
	r.Approve()
	h.advance(r)
	if r.State != Hold || len(h.prov.deleted) != 0 {
		t.Fatalf("want hold and no delete, got %s", r.State)
	}
}

func TestReportOnlyHolds(t *testing.T) {
	h := newHarness(t, "api", true, false)
	h.eng.Registry.Credentials["tok"].Auto = false
	if r := h.run(); r.State != Hold {
		t.Fatalf("auto:false rotated: %s", r.State)
	}
}

// A write by someone else after ours must survive a rollback.
func TestRollbackNeverOverwritesSomeoneElse(t *testing.T) {
	const theirs = "demo_t_THEIRSTHEIRSTHEIRSTHEIRS"
	h := newHarness(t, "console", true, false)
	h.prov.onProbe = func() { h.prov.badAfter(newVal) }
	h.cons.onRefresh = func() { h.cons.onRefresh = nil; h.store.put("app/b", theirs) }
	r := h.run()
	r.Paste([]byte(newVal))
	h.advance(r)
	if h.store.current("app/b") != theirs || h.store.current("app/a") != oldVal+"\n" {
		t.Fatal("rollback overwrote someone else's write, or did not restore ours")
	}
	if r.State != Hold || !strings.Contains(r.Reason, "someone else wrote primary:app/b") {
		t.Fatalf("want hold naming the path, got %s %q", r.State, r.Reason)
	}
}

// Force takes up a hold only when the old credential is what is left over.
func TestForceTakesUpOnlyAHoldWithTheOldOneLeft(t *testing.T) {
	used := func(h *harness, r *Run) { h.prov.lastUsed = h.now.Add(time.Hour); h.advance(r) }
	for name, c := range map[string]struct {
		before func(h *harness)
		then   func(h *harness, r *Run)
		in     State
		ok     bool
	}{
		"old one used":  {nil, used, Hold, true},
		"watching":      {nil, func(*harness, *Run) {}, Watch, true},
		"never began":   {func(h *harness) { h.store.put("app/b", newVal) }, func(*harness, *Run) {}, Hold, false},
		"gone back":     {nil, func(h *harness, r *Run) { _ = r.AskRollback(); h.advance(r) }, RolledBack, false},
		"done":          {nil, func(h *harness, r *Run) { r.ApproveNow(); h.advance(r) }, Done, false},
		"copy replaced": {nil, func(h *harness, r *Run) { h.store.put("app/b", oldVal); h.advance(r) }, Hold, true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, "api", true, false)
			if c.before != nil {
				c.before(h)
			}
			r := h.run()
			c.then(h, r)
			if r.State != c.in {
				t.Fatalf("test is about %s, got %s (%s)", c.in, r.State, r.Reason)
			}
			deleted := len(h.prov.deleted)
			if err := r.ApproveEvenIfUsed("me", ""); err == nil {
				t.Fatal("took it without a reason")
			}
			err := r.ApproveEvenIfUsed("me", "leaked")
			if (err == nil) != c.ok {
				t.Fatalf("allowed: %v, want %v", err == nil, c.ok)
			}
			if !c.ok {
				return
			}
			h.eng.Resume(context.Background(), r)
			if name == "copy replaced" { // looked at again, not trusted
				var no NotRemoved
				if err := h.eng.Advance(context.Background(), r); !errors.As(err, &no) || r.State != Hold || len(h.prov.deleted) != deleted {
					t.Fatalf("want it refused and still held, got %v in %s", err, r.State)
				}
				h.store.put("app/b", newVal)
			}
			h.advance(r)
			if r.State != Done || r.Forced == nil || len(h.prov.deleted) != deleted+1 {
				t.Fatalf("got %s (%s)", r.State, path(r))
			}
			h.noValueLeaks(r)
		})
	}
}

// The word was given, the delete got no answer, and days later the new one is dead.
func TestForceChecksTheNewOneAgainBeforeALateDelete(t *testing.T) {
	h := newHarness(t, "api", true, false)
	r := h.run()
	if err := r.ApproveEvenIfUsed("me", "leaked"); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Step(context.Background(), r); err != nil || r.State != DeleteOld {
		t.Fatalf("want delete_old, got %s: %v", r.State, err)
	}
	h.prov.bad[newVal] = true
	h.advance(r)
	if r.State != Hold || len(h.prov.deleted) != 0 || !strings.Contains(r.Reason, "the new credential does not work") {
		t.Fatalf("want hold and nothing deleted, got %s %q", r.State, r.Reason)
	}
	h.prov.bad[newVal] = false
	if err := r.ApproveEvenIfUsed("me", "leaked"); err != nil {
		t.Fatal(err)
	}
	h.advance(r)
	if r.State != Done {
		t.Fatalf("got %s %q", r.State, r.Reason)
	}
}

// A provider plugin that deletes but cannot probe proves nothing.
func TestForceWithoutAProbe(t *testing.T) {
	h := newHarness(t, "api", true, false)
	r := h.run()
	c := h.eng.Registry.Credentials["tok"]
	var no NotRemoved
	if err := h.eng.newWorks(context.Background(), r, c, h.prov, plugin.Capabilities{Delete: true, TwoLive: true}); !errors.As(err, &no) {
		t.Fatalf("went on without a proof: %v", err)
	}
	if err := h.eng.newWorks(context.Background(), r, c, h.prov, plugin.Capabilities{TwoLive: true}); err != nil {
		t.Fatalf("a person removes it here: %v", err)
	}
}

func TestTransitionTable(t *testing.T) {
	if Allowed(Probe, DeleteOld) || Allowed(Watch, Done) || Allowed(Plan, Write) {
		t.Fatal("table allows a shortcut past a safety step")
	}
	for from, tos := range transitions {
		if from == Hold && len(tos) == 1 && tos[0] == DeleteOld {
			continue // only by force: TestForceTakesUpOnlyAHoldWithTheOldOneLeft
		}
		if from.Terminal() {
			t.Fatalf("terminal state %s has transitions", from)
		}
		for _, to := range tos {
			if _, ok := transitions[to]; !ok && !to.Terminal() {
				t.Fatalf("%s -> %s: target has no way out", from, to)
			}
		}
	}
}
