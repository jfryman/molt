package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jfryman/molt/internal/baotest"
	"github.com/jfryman/molt/internal/gitlabtest"
)

// These tests run molt as a real process against a real OpenBao dev server and
// a pretend provider. Values are made up; every byte molt puts out is searched
// for them.
const (
	oldVal    = "demo_t_OLDOLDOLDOLDOLDOLDOLDOLD"
	newVal    = "demo_t_NEWNEWNEWNEWNEWNEWNEWNEW"
	theirsVal = "demo_t_THEIRSTHEIRSTHEIRSTHEIRS"
)

const (
	testLockTTL = 1200 * time.Millisecond
	sigcont     = syscall.SIGCONT
)

// TestMain lets the test binary be molt itself, with a hook that kills it.
func TestMain(m *testing.M) {
	if os.Getenv("MOLT_TEST_BE_MOLT") == "" {
		os.Exit(m.Run())
	}
	killAt := os.Getenv("MOLT_TEST_KILL_AT")
	ttl, _ := time.ParseDuration(os.Getenv("MOLT_TEST_LOCK_TTL"))
	os.Exit(processMain(Env{lockTTL: ttl, hook: func(point string) {
		if point == killAt {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			select {}
		}
		if point == os.Getenv("MOLT_TEST_STOP_AT") {
			_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
		}
	}}))
}

// lab is one credential on one dev server with one provider.
type lab struct {
	t        *testing.T
	srv      *baotest.Server
	api      *api
	gl       *gitlabtest.Server // instead of api, in gitlab_test.go
	reg      string
	log      string
	ttl      time.Duration
	otel     *httptest.Server
	mu       sync.Mutex
	traces   bytes.Buffer
	everyOut strings.Builder
}

func newLab(t *testing.T, watch string) *lab {
	l := &lab{t: t, srv: baotest.Start(t), api: newAPI(t, oldVal), ttl: testLockTTL}
	l.otel = httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		_, _ = io.Copy(&l.traces, r.Body)
	}))
	t.Cleanup(l.otel.Close)
	// molt gets the narrow login a deployment would have, not root.
	l.srv.API("POST", "sys/auth/approle", map[string]any{"type": "approle"})
	l.srv.Policy("molt", moltPolicy)
	l.srv.API("POST", "auth/approle/role/molt", map[string]any{"token_policies": "molt", "token_ttl": "10m"})
	roleID := l.srv.API("GET", "auth/approle/role/molt/role-id", nil)["role_id"].(string)
	secretID := l.srv.API("POST", "auth/approle/role/molt/secret-id", nil)["secret_id"].(string)
	dir := t.TempDir()
	l.reg, l.log = filepath.Join(dir, "registry.yaml"), filepath.Join(dir, "events.jsonl")
	sid := filepath.Join(dir, "secret-id")
	src := fmt.Sprintf(`
version: 1
state: {store: main, path: molt}
stores:
  main: {type: openbao-kv2, config: {address: %q, mount: secret, auth: approle, role_id: %q, secret_id_file: %q}}
providers:
  console:
    type: manual
    shape: 'demo_t_[A-Z]{20,40}'
    watch_window: %s
    config: {probe_url: %q}
credentials:
  bot:
    provider: console
    owner: team-a
    cadence: 90d
    auto: true
    fingerprint: {kind: sha256, current: %s}
    copies:
      - {store: main, path: app/one, field: token}
      - {store: main, path: app/two, field: token}
    consumers: [{type: none}]
`, l.srv.Addr, roleID, sid, watch, l.api.URL+"/whoami", want12(oldVal))
	if err := errors.Join(os.WriteFile(l.reg, []byte(src), 0o600), os.WriteFile(sid, []byte(secretID), 0o600)); err != nil {
		t.Fatal(err)
	}
	l.srv.PutKV("app/one", map[string]any{"token": oldVal, "user": "bot"})
	l.srv.PutKV("app/two", map[string]any{"token": oldVal + "\n"})
	t.Cleanup(l.checkNoLeaks)
	return l
}

// The policy of the how-to page: exactly what a rotation of app/* needs.
const moltPolicy = `
path "secret/data/app/one"        { capabilities = ["read", "update"] }
path "secret/data/app/two"        { capabilities = ["read", "update"] }
path "secret/metadata/app/one"    { capabilities = ["read"] }
path "secret/metadata/app/two"    { capabilities = ["read"] }
path "secret/data/molt/runs/bot"       { capabilities = ["create", "read", "update"] }
path "secret/data/molt/locks/bot"      { capabilities = ["create", "read", "update"] }
path "secret/data/molt/staged/bot"     { capabilities = ["create", "read", "update"] }
path "secret/destroy/molt/staged/bot"  { capabilities = ["update"] }
`

func (l *lab) command(stdin, killAt string, args ...string) (*exec.Cmd, *bytes.Buffer) {
	self, err := os.Executable()
	if err != nil {
		l.t.Fatal(err)
	}
	args = append(args, "--registry", l.reg)
	if args[0] != "drift" && args[0] != "verify" && args[0] != "status" && args[0] != "record" && args[0] != "serve" {
		args = append(args, "--event-log", l.log)
	}
	for _, a := range args {
		l.noValue("process arguments", a)
	}
	cmd := exec.Command(self, args...)
	cmd.Env = []string{"MOLT_TEST_BE_MOLT=1", "MOLT_TEST_KILL_AT=" + killAt, "MOLT_TEST_LOCK_TTL=" + l.ttl.String(), "ISSUER=" + l.issuer(),
		"OTEL_EXPORTER_OTLP_ENDPOINT=" + l.otel.URL, "HOME=" + l.t.TempDir(),
		"PATH=" + os.Getenv("PATH"), "XDG_RUNTIME_DIR=" + os.Getenv("XDG_RUNTIME_DIR"), "DBUS_SESSION_BUS_ADDRESS=" + os.Getenv("DBUS_SESSION_BUS_ADDRESS")}
	cmd.Stdin = strings.NewReader(stdin)
	out := &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = out, out
	return cmd, out
}

// molt runs a command and checks its exit code and, optionally, its output.
func (l *lab) molt(stdin string, wantCode int, want string, args ...string) string {
	l.t.Helper()
	cmd, out := l.command(stdin, "", args...)
	_ = cmd.Run()
	l.everyOut.WriteString(out.String())
	if cmd.ProcessState.ExitCode() != wantCode || !strings.Contains(out.String(), want) {
		l.t.Fatalf("molt %s: exit %d, want %d and %q\n%s", args[0], cmd.ProcessState.ExitCode(), wantCode, want, out)
	}
	return out.String()
}

func (l *lab) noValue(where, s string) {
	l.t.Helper()
	values := []string{oldVal, newVal, theirsVal}
	if l.gl != nil {
		values = append(values, l.gl.Values()...)
	}
	for _, v := range values {
		// the middle of the value, and the middle of its base64 at any offset
		words := []string{v[8:20]}
		for off := 0; off < 3; off++ {
			b := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", off) + v))
			words = append(words, b[8:len(b)-8])
		}
		for _, w := range words {
			if strings.Contains(s, w) {
				l.t.Errorf("%s holds a secret value", where)
			}
		}
	}
}

func (l *lab) checkNoLeaks() {
	l.noValue("stdout or stderr", l.everyOut.String())
	log, err := os.ReadFile(l.log)
	if err != nil && !os.IsNotExist(err) {
		l.t.Error(err)
	}
	l.noValue("the event log", string(log))
	for i, line := range strings.Split(strings.TrimSpace(string(log)), "\n") {
		if line != "" && !json.Valid([]byte(line)) {
			l.t.Errorf("event log line %d is not JSON", i+1)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !bytes.Contains(l.traces.Bytes(), []byte("molt.rotation")) {
		l.t.Error("no traces arrived, so the search of them proves nothing")
	}
	l.noValue("a trace", l.traces.String())
	for _, doc := range []string{"runs", "locks"} {
		_, b := l.srv.Try("GET", "secret/data/molt/"+doc+"/bot", nil)
		l.noValue("the stored "+doc, string(b))
	}
	for _, r := range l.api.requests() {
		l.noValue("a probe URL", r)
	}
	if l.gl != nil {
		for _, r := range l.gl.Requests() {
			l.noValue("a GitLab URL", r)
		}
	}
}

func (l *lab) issuer() string {
	if l.gl == nil {
		return ""
	}
	return l.gl.Admin
}

func (a *api) requests() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.seen...)
}

// use does what a consumer does: take the value from the store and call the provider.
func (l *lab) use(path string) (value string, status int) {
	l.t.Helper()
	f, _ := l.srv.GetKV(path)
	value, _ = f["token"].(string)
	req, _ := http.NewRequest("GET", l.api.URL+"/use", nil)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(value))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	resp.Body.Close()
	return strings.TrimSpace(value), resp.StatusCode
}

func (l *lab) wantInUse(v string) {
	l.t.Helper()
	for _, p := range []string{"app/one", "app/two"} {
		if got, code := l.use(p); got != v || code != 200 {
			l.t.Fatalf("%s: right value %v, provider answers %d", p, got == v, code)
		}
	}
	if f, _ := l.srv.GetKV("app/one"); f["user"] != "bot" {
		l.t.Fatal("another field was lost")
	}
}

func (l *lab) stagedGone() {
	l.t.Helper()
	if !l.srv.Gone("molt/staged/bot") {
		l.t.Fatal("the staged value is still there")
	}
}

func TestRotateEndToEnd(t *testing.T) {
	l := newLab(t, "2s")
	l.molt("", ExitOK, "never run", "status")
	l.molt("", ExitOK, "next: create a new credential at the provider", "rotate", "bot")
	l.wantInUse(oldVal)
	l.molt("", ExitBusy, "already open in state await_human", "rotate", "bot")

	l.molt(newVal+"’\n", ExitRejected, "non-ASCII", "rotate", "bot", "--paste")
	l.molt(oldVal+"\n", ExitRejected, "same as the old one", "rotate", "bot", "--paste")
	l.wantInUse(oldVal)

	l.api.set(newVal, true)
	out := l.molt(newVal+"\n", ExitOK, "bot: watch", "rotate", "bot", "--paste")
	for _, w := range []string{"the new value works; nothing written yet", "every copy has " + want12(newVal), "probe ok", `current: "` + want12(newVal) + `", previous: "` + want12(oldVal) + `"`} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q\n%s", w, out)
		}
	}
	l.wantInUse(newVal)
	l.stagedGone()
	if !l.api.isLive(oldVal) {
		t.Fatal("the old value should still work during the watch")
	}
	l.molt("", ExitProblem, "the watch window ends", "approve", "bot")
	l.molt("", ExitOK, "registry-behind", "drift", "bot")

	time.Sleep(2100 * time.Millisecond)
	l.molt("", ExitOK, "next: molt approve bot", "resume")
	l.molt("", ExitOK, "the old credential still works: remove it at the provider", "approve", "bot")
	l.molt("", ExitOK, "bot: delete_old", "resume", "bot")
	l.api.set(oldVal, false) // the person removes it
	l.molt("", ExitOK, "the old credential is dead", "resume", "bot")
	l.molt("", ExitOK, "no open run", "resume", "bot")
	l.wantInUse(newVal)

	mf := filepath.Join(t.TempDir(), "molt.prom")
	l.molt("", ExitOK, "delete_old     -> done", "status", "bot", "--metrics-file", mf)
	prom, _ := os.ReadFile(mf)
	l.noValue("the metrics", string(prom))
	for _, w := range []string{`molt_rotation_state{credential="bot",state="done"} 1`, `molt_rotation_runs_total{credential="bot",outcome="done"} 1`,
		`molt_rotation_runs_total{credential="bot",outcome="broken"} 0`, "molt_rotation_last_success_timestamp_seconds{", "molt_rotation_age_seconds{"} {
		if !strings.Contains(string(prom), w) {
			t.Errorf("metrics lack %s\n%s", w, prom)
		}
	}
	log, _ := os.ReadFile(l.log)
	if !regexp.MustCompile(`"from":"write","to":"refresh".*"trace_id":"[0-9a-f]{32}"`).Match(log) {
		t.Error("event log lacks the write, or its trace id")
	}

	// A second rotation, once the registry has the first one: back to a fresh value.
	l.molt("", ExitOK, "+    fingerprint: {kind: sha256, current: \""+want12(newVal), "record", "bot", "--write")
	l.molt("", ExitOK, "nothing to record", "record", "bot")
	l.api.set(theirsVal, true)
	l.molt(theirsVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
	l.wantInUse(theirsVal)
}

func TestFailedProbeRollsBackAndTheOldValueWorks(t *testing.T) {
	l := newLab(t, "1d")
	l.api.set(newVal, true)
	l.api.dieAfter(newVal, 1) // works when tested, not when in use
	out := l.molt(newVal, ExitProblem, "bot: rolled_back", "rotate", "bot", "--paste")
	if !strings.Contains(out, "probe          -> rollback") || !strings.Contains(out, "restored and works") {
		t.Fatalf("not the path this test is about:\n%s", out)
	}
	if _, v := l.srv.GetKV("app/one"); v != 3 {
		t.Fatalf("app/one is at version %d; old, new, old again makes 3", v)
	}
	l.wantInUse(oldVal)
	l.stagedGone()

	// A value that never worked does not get as far as the store.
	l.molt(theirsVal, ExitProblem, "bot: failed: the new value does not work", "rotate", "bot", "--paste")
	if _, v := l.srv.GetKV("app/one"); v != 3 {
		t.Fatal("a bad value was written")
	}
	l.wantInUse(oldVal)
}

func TestGoBackByHandDuringTheWatch(t *testing.T) {
	l := newLab(t, "1d")
	l.api.set(newVal, true)
	l.molt(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
	l.wantInUse(newVal)
	l.molt("", ExitOK, "", "record", "bot", "--write") // recorded too early
	l.molt("", ExitOK, `current: "`+want12(oldVal)+`", previous: "`+want12(newVal)+`"`, "rollback", "bot")
	l.molt("", ExitOK, "", "record", "bot", "--write")
	l.molt("", ExitOK, "nothing to record", "record", "bot")
	l.wantInUse(oldVal)
	l.molt("", ExitProblem, "no open run", "rollback", "bot")
}

func TestLeakedCredentialSkipsTheWatch(t *testing.T) {
	l := newLab(t, "30d")
	l.api.set(newVal, true)
	l.molt(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
	l.molt("", ExitOK, "still works: remove it", "approve", "bot", "--skip-watch")
	l.api.set(oldVal, false)
	l.molt("", ExitOK, "bot: done", "resume", "bot")
}

// A console-only provider tells nothing about the last use and removes nothing by
// itself. By force molt says both, and still waits until the old one is dead.
func TestForceWithAProviderThatTellsNothing(t *testing.T) {
	l := newLab(t, "30d")
	l.api.set(newVal, true)
	l.molt(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
	out := l.molt("", ExitOK, "bot: delete_old", force...)
	l.wantIn(out, "molt cannot see whether the old one is still used: this provider does not tell", "still works: remove it at the provider")
	l.molt("", ExitOK, "approved by force already", force...)
	l.api.set(oldVal, false)
	l.molt("", ExitOK, "the old credential is dead", force...)
}

// Some providers allow one value at a time: making the new one kills the old.
func TestOldDiesWhenTheNewOneIsMade(t *testing.T) {
	l := newLab(t, "1d")
	b, _ := os.ReadFile(l.reg)
	b = bytes.Replace(b, []byte("    watch_window: 1d\n"), []byte("    watch_window: 1d\n    two_live: false\n"), 1)
	if err := os.WriteFile(l.reg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	l.molt("", ExitOK, "await_human", "rotate", "bot")
	l.api.set(oldVal, false)
	l.api.set(newVal, true)
	l.molt(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
	l.molt("", ExitOK, "the old credential is dead", "approve", "bot", "--skip-watch")
	l.wantInUse(newVal)

	// And when the new one fails in use, there is no way back: say so loudly.
	b = bytes.Replace(b, []byte("current: "+want12(oldVal)), []byte("current: "+want12(newVal)), 1)
	if err := os.WriteFile(l.reg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	l.api.set(theirsVal, true)
	l.api.dieAfter(theirsVal, 1)
	l.molt(theirsVal, ExitBroken, "no way back", "rotate", "bot", "--paste")
	l.molt("", ExitProblem, "--discard-staged", "rotate", "bot")
}

func TestTwoAtOnceOneIsRefused(t *testing.T) {
	l := newLab(t, "1d")
	l.api.set(newVal, true)
	for round := 0; round < 5; round++ {
		a, outA := l.command(newVal, "", "rotate", "bot", "--paste")
		b, outB := l.command(newVal, "", "rotate", "bot", "--paste")
		if err := errors.Join(a.Start(), b.Start()); err != nil {
			t.Fatal(err)
		}
		_, _ = a.Wait(), b.Wait()
		l.everyOut.WriteString(outA.String() + outB.String())
		codes := []int{a.ProcessState.ExitCode(), b.ProcessState.ExitCode()}
		if codes[0]+codes[1] != ExitBusy || codes[0]*codes[1] != 0 {
			t.Fatalf("round %d: exit codes %v, want one %d and one %d\n%s\n%s", round, codes, ExitOK, ExitBusy, outA, outB)
		}
		l.wantInUse(newVal)
		if _, v := l.srv.GetKV("app/one"); v != 2+2*round {
			t.Fatalf("round %d: app/one at version %d: written twice", round, v)
		}
		l.molt("", ExitOK, "rolled_back", "rollback", "bot")
	}
}

func TestSomeoneElsesWriteIsKept(t *testing.T) {
	for _, path := range []string{"app/one", "app/two"} {
		t.Run(path, func(t *testing.T) {
			l := newLab(t, "1d")
			l.molt("", ExitOK, "await_human", "rotate", "bot")
			l.api.set(theirsVal, true)
			l.srv.PutKV(path, map[string]any{"token": theirsVal, "user": "bot"})
			l.api.set(newVal, true)
			out := l.molt(newVal, ExitProblem, "bot: hold", "rotate", "bot", "--paste")
			if !strings.Contains(out, "main:"+path) || !strings.Contains(out, "someone else wrote") {
				t.Fatalf("does not name the path\n%s", out)
			}
			if v, code := l.use(path); v != theirsVal || code != 200 {
				t.Fatal("overwrote someone else's value")
			}
			other := map[string]string{"app/one": "app/two", "app/two": "app/one"}[path]
			if v, code := l.use(other); v != oldVal || code != 200 {
				t.Fatal("the other copy does not have the old value")
			}
		})
	}
}

// SIGKILL a real process in the middle of each state, then start molt again.
func TestSIGKILLInEachState(t *testing.T) {
	for _, c := range []struct {
		state, killAt string
		back          bool // the new value stops working once in use
	}{
		{"due", "due:worked", false},
		{"plan", "plan:worked", false},
		{"mint", "mint:worked", false},
		{"await_human", "await_human:staged", false},
		{"test", "test:worked", false},
		{"write", "write:path0", false}, // one copy new, one old, and not saved
		{"refresh", "refresh:worked", false},
		{"verify", "verify:worked", false},
		{"probe", "probe:worked", false},
		{"keep", "keep:worked", false},
		{"disable_old", "disable_old:worked", false},
		{"watch", "watch:worked", false},
		{"await_approval", "await_approval:worked", false},
		{"delete_old", "delete_old:worked", false},
		{"rollback", "rollback:path0", true}, // one copy back, one not
	} {
		t.Run(c.state, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, "1s")
			l.api.set(newVal, true)
			if c.back {
				l.api.dieAfter(newVal, 1)
			}
			killed := false
			// step runs a command; the one that dies is followed by a resume.
			step := func(stdin string, args ...string) string {
				t.Helper()
				killAt := c.killAt
				if killed {
					killAt = ""
				}
				cmd, out := l.command(stdin, killAt, args...)
				_ = cmd.Run()
				l.everyOut.WriteString(out.String())
				ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
				if !ws.Signaled() {
					return out.String()
				}
				if ws.Signal() != syscall.SIGKILL || killed {
					t.Fatalf("died of %v", ws.Signal())
				}
				killed = true
				if !l.oldOrNewWorks() {
					t.Fatal("after the kill no working value is left")
				}
				l.molt("", ExitBusy, "another molt is working on this", "resume", "bot")
				time.Sleep(testLockTTL + 100*time.Millisecond)
				cmd, out = l.command("", "", "resume", "bot")
				_ = cmd.Run()
				l.everyOut.WriteString(out.String())
				return out.String()
			}
			out := step(newVal, "rotate", "bot", "--paste")
			if strings.Contains(out, "bot: await_human") { // killed before the paste was taken
				out = step(newVal, "rotate", "bot", "--paste")
			}
			if c.back {
				if !killed || !strings.Contains(out, "bot: rolled_back") {
					t.Fatalf("killed %v, want rolled_back\n%s", killed, out)
				}
				l.wantInUse(oldVal)
				l.stagedGone()
				return
			}
			if !strings.Contains(out, "bot: watch") && !strings.Contains(out, "bot: await_approval") {
				t.Fatalf("did not carry on\n%s", out)
			}
			l.wantInUse(newVal)
			time.Sleep(1100 * time.Millisecond)
			step("", "resume", "bot")
			step("", "approve", "bot")
			if out := l.molt("", ExitOK, "", "status", "bot"); strings.Contains(out, "bot         await_approval") {
				step("", "approve", "bot") // the approval died with the process
			}
			l.api.set(oldVal, false)
			step("", "resume", "bot")
			l.molt("", ExitOK, "delete_old     -> done", "status", "bot")
			if !killed {
				t.Fatalf("never reached %s", c.killAt)
			}
			l.wantInUse(newVal)
			l.stagedGone()
		})
	}
}

// oldOrNewWorks looks everywhere a value could be had from after a crash.
func (l *lab) oldOrNewWorks() bool {
	for _, p := range []string{"app/one", "app/two"} {
		if _, code := l.use(p); code == 200 {
			return true
		}
	}
	code, b := l.srv.Try("GET", "secret/data/molt/staged/bot", nil)
	return code == 200 && bytes.Contains(b, []byte(newVal)) && l.api.isLive(newVal)
}

// Ctrl-C while the person is asked for the value: nothing is stuck.
func TestInterrupt(t *testing.T) {
	l := newLab(t, "1d")
	cmd, out := l.command("", "", "rotate", "bot", "--paste")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	cmd.Stdin = r
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.Close()
	for i := 0; i < 100; i++ {
		if code, b := l.srv.Try("GET", "secret/data/molt/runs/bot", nil); code == 200 && bytes.Contains(b, []byte(`"state":"await_human"`)) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-done
		t.Fatalf("did not stop on SIGTERM\n%s", out)
	}
	l.everyOut.WriteString(out.String())
	l.api.set(newVal, true)
	l.molt(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
}
