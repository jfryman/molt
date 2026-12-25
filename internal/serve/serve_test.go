package serve

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/molt/internal/baotest"
	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/internal/rotation"
	"github.com/jfryman/molt/internal/runstate"
	"github.com/jfryman/molt/internal/wire"
)

const val = "demo_t_LIVELIVELIVELIVELIVELIVE" // made up

// bench is a server with a clock that the test turns, a store, a provider and
// a run store that can fail.
type bench struct {
	t      *testing.T
	bao    *baotest.Server
	now    time.Time
	probes int
	accept bool
	rec    runstate.Record
	recErr error
	reg    string
	log    strings.Builder
	*Server
}

func (b *bench) Peek(context.Context, string) (runstate.Record, error) { return b.rec, b.recErr }

func newBench(t *testing.T, verify bool) *bench {
	b := &bench{t: t, bao: baotest.Start(t), now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), accept: true}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+val {
			w.WriteHeader(http.StatusUnauthorized) // molt first asks with a made-up value
			return
		}
		b.probes++
		if !b.accept {
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(api.Close)
	t.Setenv("MOLT_TEST_TOKEN", b.bao.Token)
	b.reg = filepath.Join(t.TempDir(), "registry.yaml")
	src := fmt.Sprintf(`
version: 1
state: {store: main, path: molt}
stores:
  main: {type: openbao-kv2, config: {address: %q, mount: secret, auth: token, token_env: MOLT_TEST_TOKEN}}
providers:
  console: {type: manual, watch_window: 1d, config: {probe_url: %q}}
credentials:
  bot:
    provider: console
    owner: team-a
    cadence: 90d
    last_rotated: 2026-12-01T00:00:00Z
    fingerprint: {kind: sha256, current: unknown}
    copies: [{store: main, path: app/one, field: token}]
    consumers: [{type: none}]
`, b.bao.Addr, api.URL)
	if err := os.WriteFile(b.reg, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	b.bao.PutKV("app/one", map[string]any{"token": val})
	b.Server = New(Config{RegistryPath: b.reg, Every: 5 * time.Minute, CheckEvery: 24 * time.Hour, Verify: verify,
		Now: func() time.Time { return b.now }, Log: &b.log,
		OpenRuns: func(*registry.Registry, *wire.Plugins) (Runs, error) { return b, nil }})
	return b
}

func (b *bench) after(d time.Duration) { b.now = b.now.Add(d); b.Tick(context.Background()) }

func (b *bench) get(path string) (int, string) {
	w := httptest.NewRecorder()
	b.Handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	if strings.Contains(w.Body.String()+b.log.String(), "LIVELIVE") {
		b.t.Fatal("a value got out")
	}
	return w.Code, w.Body.String()
}

func (b *bench) want(what string, lines ...string) {
	b.t.Helper()
	_, m := b.get("/metrics")
	for _, l := range lines {
		if want, no := strings.CutPrefix(l, "!"); strings.Contains(m, want) == no {
			b.t.Fatalf("%s: %q\n%s", what, l, m)
		}
	}
}

func TestAgeGrowsBetweenTicks(t *testing.T) {
	b := newBench(t, false)
	b.want("before the first look", "molt_registry_ok 0\n", "!molt_rotation")
	b.after(0)
	b.want("now", `molt_rotation_age_seconds{credential="bot",provider="console"} 2678400`+"\n")
	b.now = b.now.Add(time.Minute)
	b.want("a minute later", `molt_rotation_age_seconds{credential="bot",provider="console"} 2678460`+"\n",
		`molt_rotation_checked_timestamp_seconds{credential="bot"} 1798761600`+"\n")
}

func TestCopiesAreCheckedOnceADayButFaultsSooner(t *testing.T) {
	b := newBench(t, true)
	steps := []struct {
		what   string
		wait   time.Duration
		accept bool
		probes int // in all, afterwards
	}{
		{"the first look", 0, true, 1},
		{"nothing for a day", 23 * time.Hour, true, 1},
		{"a day later", time.Hour, true, 2},
		{"the next day it is dead", 24 * time.Hour, false, 3},
		{"no hammering", 5 * time.Minute, false, 3},
		{"an hour later", 55 * time.Minute, true, 4},
		{"fine again, so nothing", time.Hour, true, 4},
	}
	for _, s := range steps {
		b.accept = s.accept
		b.after(s.wait)
		if b.probes != s.probes {
			t.Fatalf("%s: %d probes, want %d", s.what, b.probes, s.probes)
		}
	}
	// A run that starts or moves on is looked at right away.
	b.rec.Run = &rotation.Run{ID: "r1", CredentialID: "bot", State: rotation.Write}
	b.after(5 * time.Minute)
	b.after(5 * time.Minute)
	b.rec.Run = &rotation.Run{ID: "r1", CredentialID: "bot", State: rotation.Watch}
	b.after(5 * time.Minute)
	if b.probes != 6 {
		t.Fatalf("%d probes, want 6", b.probes)
	}
}

func TestStoreAwayIsNotDrift(t *testing.T) {
	b := newBench(t, false)
	b.after(0)
	copy1 := `{credential="bot",copy="main:app/one#token"} `
	b.want("at first", "molt_rotation_drift"+copy1+"0\n", "molt_rotation_copy_checked"+copy1+"1\n")
	b.bao.Seal()
	b.after(24 * time.Hour)
	b.after(5 * time.Minute)
	b.want("sealed", "!molt_rotation_drift", "molt_rotation_copy_checked"+copy1+"0\n")
	if code, _ := b.get("/healthz"); code != 200 {
		t.Fatalf("healthz %d: a restart would not open the store", code)
	}
	b.bao.Unseal()
	b.after(5 * time.Minute)
	b.want("open again", "molt_rotation_drift"+copy1+"0\n", "molt_rotation_copy_checked"+copy1+"1\n")
	if n := strings.Count(b.log.String(), "\n"); n != 2 {
		t.Fatalf("want one line for the fault and one for its end:\n%s", b.log.String())
	}
}

// Without the last run, a credential that molt rotated looks old, and its
// copies look wrong. So serve says that it does not know.
func TestUnreadableRuns(t *testing.T) {
	b := newBench(t, false)
	b.recErr = errors.New("no answer")
	b.after(0)
	b.want("never read", `molt_rotation_runs_readable{credential="bot"} 0`+"\n", "!molt_rotation_age_seconds", "!molt_rotation_drift")
	if !b.creds["bot"].checked.IsZero() {
		t.Fatal("copies were judged without the last run")
	}
	b.recErr = nil
	b.rec.Run = &rotation.Run{ID: "r1", CredentialID: "bot", State: rotation.Watch, KeptAt: b.now}
	b.after(5 * time.Minute)
	age := `molt_rotation_age_seconds{credential="bot",provider="console"} `
	b.want("read", `molt_rotation_runs_readable{credential="bot"} 1`+"\n", age+"300\n")
	b.recErr = errors.New("no answer")
	b.after(5 * time.Minute)
	b.want("lost again: what was known stays", `molt_rotation_runs_readable{credential="bot"} 0`+"\n", age+"600\n")
}

func TestBadRegistryKeepsTheLastGoodOne(t *testing.T) {
	b := newBench(t, false)
	b.after(0)
	good, err := os.ReadFile(b.reg)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "version: 1\nvalue: x\n", strings.Replace(string(good), "openbao-kv2", "keychain", 1)} {
		if err := os.WriteFile(b.reg, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		b.after(5 * time.Minute)
		b.want("bad", "molt_registry_ok 0\n", `molt_rotation_drift{credential="bot"`)
	}
	if err := os.Remove(b.reg); err != nil {
		t.Fatal(err)
	}
	b.after(5 * time.Minute)
	b.want("gone", "molt_registry_ok 0\n", `molt_rotation_drift{credential="bot"`)
	if err := os.WriteFile(b.reg, []byte(strings.Replace(string(good), "current: unknown", "current: 000000000000", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	b.after(5 * time.Minute)
	b.want("another fingerprint", "molt_registry_ok 1\n", `molt_rotation_drift{credential="bot",copy="main:app/one#token"} 1`+"\n")
	if err := os.WriteFile(b.reg, []byte(strings.Replace(string(good), "  bot:", "  robot:", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	b.after(5 * time.Minute)
	b.want("another credential", "molt_registry_ok 1\n", `molt_rotation_drift{credential="robot"`, `!credential="bot"`)
}

func TestHealthzSeesAStandstill(t *testing.T) {
	b := newBench(t, false)
	b.after(0)
	b.now = b.now.Add(9 * time.Minute)
	if code, _ := b.get("/healthz"); code != 200 {
		t.Fatalf("after 9 minutes: %d", code)
	}
	b.now = b.now.Add(2 * time.Minute)
	if code, _ := b.get("/healthz"); code != 503 {
		t.Fatalf("after 11 minutes: %d", code)
	}
}

// A tick that was interrupted knows nothing new, and must not say so.
func TestInterruptedTick(t *testing.T) {
	b := newBench(t, false)
	b.after(0)
	b.now = b.now.Add(24 * time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b.Tick(ctx)
	b.want("afterwards", `molt_rotation_drift{credential="bot",copy="main:app/one#token"} 0`+"\n",
		`molt_rotation_checked_timestamp_seconds{credential="bot"} 1798761600`+"\n")
}
