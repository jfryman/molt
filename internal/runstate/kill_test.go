package runstate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/molt/internal/baotest"
	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/internal/rotation"
	"github.com/jfryman/molt/plugin"
	"github.com/jfryman/molt/plugin/store/openbao"
)

// Made-up values.
const (
	oldVal = "demo_t_OLDOLDOLDOLDOLDOLDOLDOLD"
	newVal = "demo_t_NEWNEWNEWNEWNEWNEWNEWNEW"
)

func fp12(v string) string { s := sha256.Sum256([]byte(v)); return hex.EncodeToString(s[:])[:12] }

// issuer is a pretend provider that knows which values are live.
type issuer struct {
	live      map[string]bool
	mints     int
	revokeOld bool // minting kills the old value at once (not two_live)
	dieInUse  bool // the new value stops working once the consumer has it
}

func (p *issuer) Capabilities() plugin.Capabilities { return plugin.Capabilities{} }
func (p *issuer) Mint(context.Context, plugin.CredentialRef) (plugin.Minted, error) {
	p.mints++
	v := newVal + strings.Repeat("X", p.mints)
	p.live[v] = true
	if p.revokeOld {
		p.live[oldVal] = false
	}
	return plugin.Minted{Value: []byte(v), ProviderID: fmt.Sprint("id-", p.mints)}, nil
}
func (p *issuer) Probe(_ context.Context, _ plugin.CredentialRef, v []byte) error {
	if !p.live[string(v)] {
		return plugin.ErrRejected
	}
	return nil
}
func (p *issuer) Disable(context.Context, plugin.CredentialRef, string) error { return nil }
func (p *issuer) Delete(context.Context, plugin.CredentialRef, string) error {
	p.live[oldVal] = false
	return nil
}
func (p *issuer) LastUsed(context.Context, plugin.CredentialRef, string) (time.Time, bool, error) {
	return time.Time{}, false, nil
}

// reader is a consumer that takes what the store holds when it is refreshed.
type reader struct {
	srv  *baotest.Server
	path string
	has  string
	prov *issuer
}

func (c *reader) Refresh(context.Context, plugin.ConsumerRef) (string, error) {
	f, _ := c.srv.GetKV(c.path)
	c.has, _ = f["token"].(string)
	if c.prov.dieInUse && c.has == newVal {
		c.prov.live[newVal] = false
	}
	return "", nil
}

type killed struct{ point string }

type world struct {
	t      *testing.T
	srv    *baotest.Server
	reg    *registry.Registry
	kv     *openbao.Store
	prov   *issuer
	cons   *reader
	state  *Store
	now    time.Time
	clock  time.Time // for locks: jumps only when a dead process's lock should end
	name   string
	points []string
	killAt int // kill at this point (index), -1 = never
}

func newWorld(t *testing.T, srv *baotest.Server, kv *openbao.Store, name, provider string, prov *issuer) *world {
	t.Helper()
	prov.live = map[string]bool{oldVal: true}
	src := fmt.Sprintf(`
version: 1
stores:
  main: {type: openbao-kv2, config: {address: %q, mount: secret, auth: token, token_env: T}}
providers:
  p: {type: %s, two_live: %v, shape: 'demo_t_[A-Z]{20,40}', watch_window: 1d, config: {url: "https://x.example"}}
credentials:
  tok:
    provider: p
    owner: me
    cadence: 30d
    auto: true
    provider_id: id-old
    config: {user_id: "7", name: bot, scopes: api}
    fingerprint: {kind: sha256, current: %s}
    copies:
      - {store: main, path: %[5]s/a, field: token}
      - {store: main, path: %[5]s/a, field: again}
      - {store: main, path: %[5]s/b, field: token}
    consumers: [{type: none}]
`, srv.Addr, provider, !prov.revokeOld, fp12(oldVal), name)
	reg, err := registry.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	srv.PutKV(name+"/a", map[string]any{"token": oldVal, "again": oldVal, "note": "keep me"})
	srv.PutKV(name+"/b", map[string]any{"token": oldVal})
	w := &world{t: t, srv: srv, reg: reg, kv: kv, prov: prov, cons: &reader{srv: srv, path: name + "/b", has: oldVal, prov: prov},
		now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), clock: time.Now(), name: name, killAt: -1}
	w.state = &Store{Docs: kv, Base: name + "/molt", Now: func() time.Time { return w.clock }}
	return w
}

func (w *world) engine(x *Session) *rotation.Engine {
	return &rotation.Engine{
		Registry: w.reg, Persist: x, Now: func() time.Time { return w.now },
		Stores:    map[string]plugin.SecretStore{"main": w.kv},
		Providers: map[string]plugin.Provider{"p": w.prov},
		Consumers: map[string]plugin.Consumer{"none": w.cons},
		Hook: func(point string) {
			w.points = append(w.points, point)
			if len(w.points)-1 == w.killAt {
				panic(killed{point})
			}
		},
	}
}

// session is one process: it opens the run, takes it as far as it can, playing
// the person where one is needed. It reports where it was killed, if it was.
func (w *world) session() (end rotation.State, died string) {
	w.t.Helper()
	x, err := w.state.Open(context.Background(), "tok")
	if err != nil {
		w.t.Fatalf("open: %v", err)
	}
	defer func() {
		if k, ok := recover().(killed); ok {
			// A killed process stops renewing its lock and does not give it back.
			x.cancel(errors.New("killed"))
			<-x.done
			died = k.point
			return
		}
		x.Close()
	}()
	eng := w.engine(x)
	r := x.Run()
	if r == nil {
		if err := x.Prepare(x.Context(), false); err != nil {
			w.t.Fatal(err)
		}
		if r, err = eng.Start(x.Context(), "tok"); err != nil {
			w.t.Fatal(err)
		}
	} else {
		eng.Resume(x.Context(), r)
	}
	for i := 0; i < 20 && !r.State.Terminal(); i++ {
		if err := eng.Advance(x.Context(), r); err != nil {
			w.t.Fatalf("advance in %s: %v", r.State, err)
		}
		switch r.State {
		case rotation.AwaitHuman:
			w.prov.live[newVal] = true
			r.Paste([]byte(newVal + "\n"))
		case rotation.Watch:
			w.now = w.now.Add(25 * time.Hour)
		case rotation.AwaitApproval:
			r.Approve()
		case rotation.DeleteOld:
			w.prov.live[oldVal] = false
		}
	}
	return r.State, ""
}

// reachable reports whether a value that works at the provider can still be
// had from the store: in a copy, staged, or as a copy's earlier version.
func (w *world) reachable() bool {
	var found []string
	for _, p := range []string{"/a", "/b"} {
		_, v := w.srv.GetKV(w.name + p)
		for ; v > 0; v-- {
			if s, err := w.kv.ReadVersion(context.Background(), plugin.CopyRef{Path: w.name + p, Field: "token"}, v); err == nil {
				found = append(found, string(s.Value))
			}
		}
	}
	var d stagedDoc
	if _, err := w.kv.GetDoc(context.Background(), w.name+"/molt/staged/tok", &d); err == nil {
		found = append(found, d.Value)
	}
	for _, v := range found {
		if w.prov.live[v] {
			return true
		}
	}
	return false
}

func (w *world) checkEnd(end, want rotation.State) {
	w.t.Helper()
	if end != want {
		rec, _ := w.state.Peek(context.Background(), "tok")
		w.t.Fatalf("ended %s, want %s (%s)", end, want, rec.Run.Reason)
	}
	a, _ := w.srv.GetKV(w.name + "/a")
	b, _ := w.srv.GetKV(w.name + "/b")
	cur, _ := b["token"].(string)
	if a["token"] != cur || a["again"] != cur || a["note"] != "keep me" {
		w.t.Fatal("copies disagree, or another field was lost")
	}
	if !w.prov.live[cur] || w.cons.has != cur {
		w.t.Fatalf("live at the provider: %v; consumer has it: %v", w.prov.live[cur], w.cons.has == cur)
	}
	if (want == rotation.RolledBack) != (cur == oldVal) {
		w.t.Fatal("wrong value in place")
	}
	if !w.srv.Gone(w.name + "/molt/staged/tok") {
		w.t.Fatal("the staged value was not removed")
	}
	if code, body := w.srv.Try("GET", "secret/data/"+w.name+"/molt/runs/tok", nil); code != 200 ||
		strings.Contains(string(body), "OLDOLD") || strings.Contains(string(body), "NEWNEW") {
		w.t.Fatal("the stored run is missing or holds a value")
	}
}

// Kill molt at every point of every state, start it again, and see it finish.
func TestKilledAtEveryPoint(t *testing.T) {
	srv := baotest.Start(t)
	t.Setenv("T", srv.Token)
	kv, err := openbao.New(map[string]string{"address": srv.Addr, "mount": "secret", "auth": "token", "token_env": "T"})
	if err != nil {
		t.Fatal(err)
	}
	covered := map[string]bool{}
	for _, sc := range []struct {
		name, provider string
		prov           func() *issuer
		want           rotation.State
		// points where the provider's only answer is lost with the process
		lost map[string]bool
	}{
		{"pasted", "dnsimple", func() *issuer { return &issuer{} }, rotation.Done, nil},
		{"stops-working", "dnsimple", func() *issuer { return &issuer{dieInUse: true} }, rotation.RolledBack, nil},
		{"minted", "gitlab-pat", func() *issuer { return &issuer{} }, rotation.Done, nil},
		{"minted-old-dies", "gitlab-pat", func() *issuer { return &issuer{revokeOld: true} }, rotation.Done, map[string]bool{"mint:answered": true}},
	} {
		dry := newWorld(t, srv, kv, "dry/"+sc.name, sc.provider, sc.prov())
		end, _ := dry.session()
		dry.checkEnd(end, sc.want)
		if len(dry.points) < 25 {
			t.Fatalf("only %d kill points", len(dry.points))
		}
		for i, point := range dry.points {
			t.Run(fmt.Sprintf("%s/%02d-%s", sc.name, i, point), func(t *testing.T) {
				w := newWorld(t, srv, kv, fmt.Sprintf("k%d/%s", i, sc.name), sc.provider, sc.prov())
				w.killAt = i
				if _, died := w.session(); died != point {
					t.Fatalf("killed at %q, want %q", died, point)
				}
				if sc.lost[point] {
					// The provider revoked the old value and told only the dead
					// process the new one. Nobody can save that; molt has to say so.
					w.clock = w.clock.Add(2 * DefaultTTL)
					if end, _ := w.session(); end != rotation.Broken {
						t.Fatalf("want broken, got %s", end)
					}
					return
				}
				if !w.reachable() {
					t.Fatal("no working value is left anywhere")
				}
				if _, err := w.state.Open(context.Background(), "tok"); !errors.Is(err, ErrBusy) {
					t.Fatalf("the dead process's lock did not hold: %v", err)
				}
				w.clock = w.clock.Add(2 * DefaultTTL)
				end, _ := w.session()
				w.checkEnd(end, sc.want)
				covered[strings.SplitN(point, ":", 2)[0]] = true
			})
		}
	}
	for _, s := range []rotation.State{rotation.Due, rotation.Plan, rotation.Mint, rotation.AwaitHuman, rotation.Test, rotation.Write,
		rotation.Refresh, rotation.Verify, rotation.Probe, rotation.Keep, rotation.DisableOld, rotation.Watch,
		rotation.AwaitApproval, rotation.DeleteOld, rotation.Rollback} {
		if !covered[string(s)] {
			t.Errorf("no kill in state %s", s)
		}
	}
}
