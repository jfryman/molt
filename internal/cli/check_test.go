package cli

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/jfryman/molt/internal/baotest"
)

// Made-up values. Tests search every output for the words in the middle.
const (
	liveVal  = "demo_t_LIVELIVELIVELIVELIVELIVE"
	otherVal = "demo_t_OTHEROTHEROTHEROTHEROTHER"
)

// api is a pretend provider: it accepts the tokens in live.
type api struct {
	*httptest.Server
	mu   sync.Mutex
	live map[string]bool
	seen []string       // request lines and URLs, which must never hold a value
	uses map[string]int // value -> accepted uses left before it dies
}

// dieAfter makes the provider accept a value n more times, then never again.
func (a *api) dieAfter(v string, n int) { a.mu.Lock(); a.uses[v] = n; a.mu.Unlock() }
func (a *api) isLive(v string) bool     { a.mu.Lock(); defer a.mu.Unlock(); return a.live[v] }

func newAPI(t *testing.T, live ...string) *api {
	a := &api{live: map[string]bool{}, uses: map[string]int{}}
	for _, v := range live {
		a.live[v] = true
	}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.seen = append(a.seen, r.Method+" "+r.URL.String())
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch {
		case !a.live[tok]:
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, "no such token: %s", tok) // rude servers do this
		default:
			if n, ok := a.uses[tok]; ok {
				a.uses[tok] = n - 1
				a.live[tok] = n > 1
			}
		}
	}))
	t.Cleanup(a.Close)
	return a
}

func (a *api) set(v string, live bool) { a.mu.Lock(); a.live[v] = live; a.mu.Unlock() }

func noLeak(t *testing.T, where, s string) {
	t.Helper()
	for _, w := range []string{"LIVELIVE", "OTHEROTHER"} {
		if strings.Contains(s, w) {
			t.Fatalf("%s carries a value:\n%s", where, s)
		}
	}
}

func writeRegistry(t *testing.T, srv *baotest.Server, a *api, current string) string {
	t.Helper()
	t.Setenv("MOLT_TEST_TOKEN", srv.Token)
	f := filepath.Join(t.TempDir(), "registry.yaml")
	src := fmt.Sprintf(`
version: 1
stores:
  main: {type: openbao-kv2, config: {address: %q, mount: secret, auth: token, token_env: MOLT_TEST_TOKEN, hmac_key: molt-fp}}
providers:
  console:
    type: manual
    shape: 'demo_t_[A-Z]{20,40}'
    watch_window: 1d
    config: {probe_url: %q}
credentials:
  bot:
    provider: console
    owner: team-a
    cadence: 90d
    auto: true
    last_rotated: 2026-12-01T00:00:00Z
    fingerprint: {kind: sha256, current: %s, previous: %s}
    copies:
      - {store: main, path: app/one, field: token}
      - {store: main, path: app/two, field: token}
      - {store: main, path: app/two, field: spare}
    consumers: [{type: none}]
  pin:
    provider: console
    owner: team-a
    cadence: 365d
    entropy: low
    fingerprint: {kind: hmac, current: unknown}
    copies: [{store: main, path: app/pin, field: token}]
`, srv.Addr, a.URL+"/whoami", current, want12(otherVal))
	if err := os.WriteFile(f, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestDriftNamesTheCopy(t *testing.T) {
	srv, a := baotest.Start(t), newAPI(t, liveVal)
	srv.API("POST", "sys/mounts/transit", map[string]any{"type": "transit"})
	srv.API("POST", "transit/keys/molt-fp", map[string]any{})
	reg := writeRegistry(t, srv, a, want12(liveVal))
	srv.PutKV("app/one", map[string]any{"token": liveVal + "\n"})
	srv.PutKV("app/two", map[string]any{"token": liveVal, "spare": liveVal})
	srv.PutKV("app/pin", map[string]any{"token": liveVal})

	code, out, errs := run(t, "", "drift", "--registry", reg)
	if code != ExitOK || strings.Count(out, " ok ") != 3 || !strings.Contains(out, "unrecorded") {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	noLeak(t, "drift", out+errs)

	// One copy still has the previous value.
	srv.PutKV("app/two", map[string]any{"token": liveVal, "spare": otherVal})
	mf := filepath.Join(t.TempDir(), "molt.prom")
	code, out, errs = run(t, "", "drift", "--registry", reg, "--metrics-file", mf, "bot")
	line := regexp.MustCompile(`(?m)^bot +main:app/two#spare +2 +` + want12(otherVal) + ` +drift +still has the previous value`)
	if code != ExitProblem || !line.MatchString(out) || strings.Count(out, " drift ") != 1 {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	prom, err := os.ReadFile(mf)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		`molt_rotation_drift{credential="bot",copy="main:app/one#token"} 0`,
		`molt_rotation_drift{credential="bot",copy="main:app/two#spare"} 1`,
		`molt_rotation_age_seconds{credential="bot",provider="console"} 2678400`,
		`molt_rotation_cadence_seconds{credential="bot",provider="console"} 7776000`,
		"# TYPE molt_rotation_drift gauge",
	} {
		if !strings.Contains(string(prom), w+"\n") {
			t.Errorf("metrics lack %s\n%s", w, prom)
		}
	}
	noLeak(t, "drift output and metrics", out+errs+string(prom))
}

func TestDriftWithoutARecordedFingerprint(t *testing.T) {
	srv, a := baotest.Start(t), newAPI(t)
	reg := writeRegistry(t, srv, a, "unknown")
	srv.PutKV("app/one", map[string]any{"token": otherVal + "x"}) // wrong shape
	srv.PutKV("app/two", map[string]any{"token": liveVal})        // no "spare" field
	code, out, _ := run(t, "", "drift", "--registry", reg, "bot")
	if code != ExitProblem || !strings.Contains(out, "malformed") || !strings.Contains(out, "missing") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	noLeak(t, "drift", out)

	srv.PutKV("app/one", map[string]any{"token": strings.Replace(liveVal, "LIVE", "ODDO", 1)})
	srv.PutKV("app/two", map[string]any{"token": liveVal, "spare": liveVal})
	code, out, _ = run(t, "", "drift", "--registry", reg, "bot")
	if code != ExitProblem || !regexp.MustCompile(`app/one#token .* drift +2 of 3 copies have `+want12(liveVal)).MatchString(out) {
		t.Fatalf("exit %d\n%s", code, out)
	}
	noLeak(t, "drift", out)
}

func TestVerify(t *testing.T) {
	srv, a := baotest.Start(t), newAPI(t, liveVal)
	reg := writeRegistry(t, srv, a, want12(liveVal))
	srv.PutKV("app/one", map[string]any{"token": liveVal})
	srv.PutKV("app/two", map[string]any{"token": liveVal, "spare": liveVal})
	step := func(name string, wantCode int, want string) {
		t.Helper()
		code, out, errs := run(t, "", "verify", "--registry", reg, "bot")
		if code != wantCode || !strings.Contains(out, want) {
			t.Fatalf("%s: exit %d, want %d and %q\n%s%s", name, code, wantCode, want, out, errs)
		}
		noLeak(t, name, out+errs)
	}
	step("works", ExitOK, "bot: probe ok")

	a.set(liveVal, false)
	step("revoked everywhere", ExitProblem, "the provider rejects the value in main:app/one#token")
	a.set(liveVal, true)

	srv.API("POST", "secret/metadata/app/one", map[string]any{"max_versions": 1})
	step("no way back", ExitProblem, "main:app/one: max_versions is 1")
	srv.API("POST", "secret/metadata/app/one", map[string]any{"max_versions": 0})

	for _, r := range a.seen {
		noLeak(t, "probe URL", r)
	}
}

func TestArgumentsAreNeverRepeated(t *testing.T) {
	reg := "../../examples/homelab/registry.yaml"
	for _, args := range [][]string{
		{liveVal},
		{"drift", "--registry", reg, liveVal},
		{"drift", "--registry", reg, "--metrics-file"},
		{"drift", "--" + liveVal},
		{"plan", "--registry=" + reg, "--" + liveVal + "=x"},
		{"fingerprint", "--stdin=" + liveVal},
		{"fingerprint", liveVal},
	} {
		code, out, errs := run(t, "", args...)
		if code != ExitUsage {
			t.Errorf("exit %d for %d arguments", code, len(args))
		}
		noLeak(t, "usage error", out+errs)
	}
}
