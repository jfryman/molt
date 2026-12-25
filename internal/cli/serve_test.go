package cli

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// What serve gets: it can read, and nothing else.
const servePolicy = `
path "secret/data/app/one"        { capabilities = ["read"] }
path "secret/data/app/two"        { capabilities = ["read"] }
path "secret/metadata/app/one"    { capabilities = ["read"] }
path "secret/metadata/app/two"    { capabilities = ["read"] }
path "secret/data/molt/runs/bot"  { capabilities = ["read"] }
`

type serving struct {
	l   *lab
	cmd *exec.Cmd
	out *lockedBuffer
	url string
	reg string // a registry file of its own, so that it can change under it
}

type lockedBuffer struct {
	ch chan struct{}
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.ch <- struct{}{}
	defer func() { <-b.ch }()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.ch <- struct{}{}
	defer func() { <-b.ch }()
	return b.b.String()
}

// serve starts "molt serve" as a process with a read-only login.
func (l *lab) serve(args ...string) *serving {
	l.t.Helper()
	l.srv.Policy("molt-serve", servePolicy)
	l.srv.API("POST", "auth/approle/role/molt-serve", map[string]any{"token_policies": "molt-serve", "token_ttl": "10m"})
	roleID := l.srv.API("GET", "auth/approle/role/molt-serve/role-id", nil)["role_id"].(string)
	secretID := l.srv.API("POST", "auth/approle/role/molt-serve/secret-id", nil)["secret_id"].(string)
	src, err := os.ReadFile(l.reg)
	if err != nil {
		l.t.Fatal(err)
	}
	dir := l.t.TempDir()
	sid := filepath.Join(dir, "secret-id")
	text := regexp.MustCompile(`role_id: "[^"]+", secret_id_file: "[^"]+"`).
		ReplaceAllString(string(src), `role_id: "`+roleID+`", secret_id_file: "`+sid+`"`)
	s := &serving{l: l, reg: filepath.Join(dir, "registry.yaml"), out: &lockedBuffer{ch: make(chan struct{}, 1)}}
	if err := os.WriteFile(sid, []byte(secretID), 0o600); err != nil {
		l.t.Fatal(err)
	}
	s.write(text)
	s.cmd, _ = l.command("", "", append([]string{"serve", "--listen", "127.0.0.1:0", "--every", "1s"}, args...)...)
	s.cmd.Args[len(s.cmd.Args)-1] = s.reg // command() ends with --registry FILE
	s.cmd.Stdout, s.cmd.Stderr = s.out, s.out
	if err := s.cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = s.cmd.Process.Kill() })
	addr := regexp.MustCompile(`http://\S+/metrics`)
	for end := time.Now().Add(20 * time.Second); s.url == ""; time.Sleep(20 * time.Millisecond) {
		if s.url = addr.FindString(s.out.String()); s.url == "" && time.Now().After(end) {
			l.t.Fatalf("molt serve does not listen:\n%s", s.out)
		}
	}
	return s
}

func (s *serving) read() string {
	s.l.t.Helper()
	b, err := os.ReadFile(s.reg)
	if err != nil {
		s.l.t.Fatal(err)
	}
	return string(b)
}

func (s *serving) write(text string) {
	s.l.t.Helper()
	if err := os.WriteFile(s.reg, []byte(text), 0o600); err != nil {
		s.l.t.Fatal(err)
	}
}

func (s *serving) scrape() string {
	resp, err := http.Get(s.url)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// shows waits until every line is in one scrape.
func (s *serving) shows(what string, lines ...string) string {
	s.l.t.Helper()
	var m string
next:
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		m = s.scrape()
		s.l.noValue("a scrape", m)
		for _, w := range lines {
			if !strings.Contains(m, w+"\n") {
				continue next
			}
		}
		return m
	}
	s.l.t.Fatalf("%s: not all of %q in\n%s\n%s", what, lines, m, s.out)
	return ""
}

const (
	oneOK    = `molt_rotation_drift{credential="bot",copy="main:app/one#token"} 0`
	twoOK    = `molt_rotation_drift{credential="bot",copy="main:app/two#token"} 0`
	twoDrift = `molt_rotation_drift{credential="bot",copy="main:app/two#token"} 1`
	probeOK  = `molt_rotation_probe_ok{credential="bot"} 1`
	regOK    = `molt_registry_ok 1`
	regBad   = `molt_registry_ok 0`
)

// serve watches a rotation, a copy that somebody changes and a registry that
// somebody breaks, with a login that can only read.
func TestServeWatchesAndOnlyReads(t *testing.T) {
	l := newLab(t, "1d")
	s := l.serve("--check-every", "1s", "--verify")
	m := s.shows("at the start", oneOK, twoOK, probeOK, regOK, `molt_rotation_runs_readable{credential="bot"} 1`)
	if strings.Contains(m, "molt_rotation_age_seconds") || strings.Contains(m, "molt_rotation_state") {
		t.Fatalf("an age or a run out of nowhere:\n%s", m)
	}

	// Another molt rotates. The registry of serve still has the old fingerprint,
	// and that is not drift.
	l.api.set(newVal, true)
	l.molt(newVal, ExitOK, "watch", "rotate", "bot", "--paste")
	m = s.shows("after the rotation", `molt_rotation_state{credential="bot",state="watch"} 1`, oneOK, twoOK, probeOK)
	if !strings.Contains(m, `molt_rotation_age_seconds{credential="bot",provider="console"} `) {
		t.Fatalf("no age after a rotation:\n%s", m)
	}

	before := [2]int{l.version("app/one"), l.version("molt/runs/bot")}
	l.srv.PutKV("app/two", map[string]any{"token": oldVal})
	s.shows("one copy is put back by hand", oneOK, twoDrift)
	l.srv.PutKV("app/two", map[string]any{"token": newVal})
	s.shows("and mended", oneOK, twoOK)

	good := s.read()
	s.write(good + "\nsurprise: true\n")
	s.shows("a registry that cannot be used", regBad, oneOK, twoOK)
	s.write(strings.Replace(good, "cadence: 90d", "cadence: 30d", 1))
	s.shows("a new registry", regOK, `molt_rotation_cadence_seconds{credential="bot",provider="console"} 2592000`)

	if now := [2]int{l.version("app/one"), l.version("molt/runs/bot")}; now != before {
		t.Fatalf("versions went from %v to %v", before, now)
	}

	// It ends at once on SIGTERM and gives its login back.
	if err := s.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("exit: %v\n%s", err, s.out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still there 10 s after SIGTERM")
	}
	l.everyOut.WriteString(s.out.String())
	if strings.Count(s.out.String(), "app/two#token is drift") != 1 {
		t.Errorf("the log should name the drift once:\n%s", s.out)
	}
	for _, a := range l.srv.API("LIST", "auth/token/accessors", nil)["keys"].([]any) {
		if code, b := l.srv.Try("POST", "auth/token/lookup-accessor", map[string]any{"accessor": a}); code == 200 && bytes.Contains(b, []byte(`"molt-serve"`)) {
			t.Error("a login of serve is still valid")
		}
	}
}

func TestServeUsage(t *testing.T) {
	reg := "../../examples/minimal/registry.yaml"
	for _, args := range [][]string{
		{"serve"},
		{"serve", "--registry", reg, liveVal},
		{"serve", "--registry", reg, "--every", "10ms"},
		{"serve", "--registry", reg, "--check-every", "1m"},
	} {
		code, out, errs := run(t, "", args...)
		if code != ExitUsage {
			t.Errorf("%d arguments: exit %d", len(args), code)
		}
		noLeak(t, "usage error", out+errs)
	}
	if code, _, errs := run(t, "", "serve", "--registry", filepath.Join(t.TempDir(), "none.yaml")); code != ExitError || errs == "" {
		t.Errorf("no registry: exit %d, %q", code, errs)
	}
}

// Every metric that an example alert uses is one that serve really writes.
func TestExampleAlertsUseRealMetrics(t *testing.T) {
	rules, err := os.ReadFile("../../examples/prometheus/alerts.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var src []byte
	for _, f := range []string{"../metrics/metrics.go", "../serve/serve.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, b...)
	}
	for _, name := range regexp.MustCompile(`molt_[a-z_]+`).FindAllString(string(rules), -1) {
		if !bytes.Contains(src, []byte(`"`+name+`"`)) {
			t.Errorf("no code writes %s", name)
		}
	}
}
