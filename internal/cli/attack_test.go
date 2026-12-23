package cli

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// These tests put a proxy between molt and OpenBao that holds, loses, doubles
// or fakes answers, and pause molt itself. molt must never lose a value, undo
// another process's work, or say that something is wrong when nothing is.

// tap is the proxy. rule decides what happens to one request.
type tap struct {
	*httptest.Server
	mu   sync.Mutex
	n    int // requests seen since reset
	rule func(n int, r *http.Request) fault
	held chan string   // names a request that is being held
	free chan struct{} // closed: held requests go on to the server
}

type fault int

const (
	pass    fault = iota
	hold          // reaches the server only when free is closed
	lose          // reaches the server; the answer does not come back
	twice         // reaches the server two times; the second answer comes back
	html404       // a load balancer in front answers, the server never sees it
	html403
)

func newTap(t *testing.T, l *lab) *tap {
	p := &tap{held: make(chan string, 10), free: make(chan struct{})}
	target := l.srv.Addr
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		f := pass
		if p.rule != nil {
			f = p.rule(p.n, r)
		}
		p.n++
		free := p.free
		p.mu.Unlock()
		forward := func() (*http.Response, []byte) {
			req, _ := http.NewRequest(r.Method, target+r.URL.String(), bytes.NewReader(body))
			req.Header = r.Header.Clone()
			resp, err := http.DefaultTransport.RoundTrip(req)
			if err != nil {
				return nil, nil
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp, b
		}
		switch f {
		case html404, html403:
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(map[fault]int{html404: 404, html403: 403}[f])
			fmt.Fprint(w, "<html>default backend</html>")
			return
		case hold:
			p.held <- r.Method + " " + r.URL.Path
			<-free
		case twice:
			forward()
		}
		resp, b := forward()
		if resp == nil || f == lose {
			panic(http.ErrAbortHandler) // the connection just closes
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(b)
	}))
	t.Cleanup(func() { p.release(); p.Close() })
	b, _ := os.ReadFile(l.reg)
	if err := os.WriteFile(l.reg, bytes.Replace(b, []byte(target), []byte(p.URL), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *tap) set(rule func(n int, r *http.Request) fault) {
	p.mu.Lock()
	p.n, p.rule = 0, rule
	p.mu.Unlock()
}

func (p *tap) count() int { p.mu.Lock(); defer p.mu.Unlock(); return p.n }

func (p *tap) release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.free:
	default:
		close(p.free)
	}
}

// holdFirst holds the first request with this method and path end.
func (p *tap) holdFirst(method, path string) {
	done := false
	p.set(func(_ int, r *http.Request) fault {
		if !done && r.Method == method && strings.HasSuffix(r.URL.Path, path) {
			done = true
			return hold
		}
		return pass
	})
}

// paused starts molt, waits until its request is held, and stops the process.
func (l *lab) paused(p *tap, stdin string, args ...string) (*exec.Cmd, *bytes.Buffer) {
	l.t.Helper()
	cmd, out := l.command(stdin, "", args...)
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = cmd.Process.Kill() })
	select {
	case <-p.held:
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		l.t.Fatalf("the request to hold never came\n%s", out)
	}
	_ = cmd.Process.Signal(syscall.SIGSTOP)
	return cmd, out
}

// wake lets the held request through, wakes the process and waits for its end.
func (l *lab) wake(p *tap, cmd *exec.Cmd, out *bytes.Buffer) string {
	l.t.Helper()
	p.release()
	time.Sleep(200 * time.Millisecond) // the server handles it while molt still sleeps
	_ = cmd.Process.Signal(syscall.SIGCONT)
	_ = cmd.Wait()
	l.everyOut.WriteString(out.String())
	if c := cmd.ProcessState.ExitCode(); c != ExitError || !strings.Contains(out.String(), "another molt took over this run") {
		l.t.Fatalf("the process that slept: exit %d, want %d and that another molt took over\n%s", c, ExitError, out)
	}
	return out.String()
}

// inProcess is a molt command without a process of its own: faster, for the
// tests that run hundreds.
func (l *lab) inProcess(stdin string, args ...string) (int, string) {
	out := &bytes.Buffer{}
	code := Run(append(args, "--registry", l.reg), Env{Stdin: strings.NewReader(stdin), Stdout: out, Stderr: out, lockTTL: l.ttl})
	l.everyOut.WriteString(out.String())
	return code, out.String()
}

func (l *lab) must(stdin string, wantCode int, want string, args ...string) {
	l.t.Helper()
	if code, out := l.inProcess(stdin, args...); code != wantCode || !strings.Contains(out, want) {
		l.t.Fatalf("molt %s: exit %d, want %d and %q\n%s", args[0], code, wantCode, want, out)
	}
}

func (l *lab) version(path string) int { _, v := l.srv.GetKV(path); return v }

// The write to the store is on its way when the process stops. Another process
// takes over after the lock ends, finishes, and a person goes back to the old
// value. Then the write arrives and the first process wakes up.
func testPausedInTheMiddleOfAWrite(t *testing.T, ttl, sleep time.Duration) {
	for _, path := range []string{"app/one", "app/two"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, "1d")
			l.ttl = ttl
			p := newTap(t, l)
			l.api.set(newVal, true)
			p.holdFirst("POST", "/data/"+path)
			cmd, out := l.paused(p, newVal, "rotate", "bot", "--paste")
			start := time.Now()
			if ttl > time.Second*10 {
				l.molt("", ExitBusy, "another molt is working on this", "resume", "bot")
			}
			time.Sleep(sleep - time.Since(start))
			l.molt("", ExitOK, "bot: watch", "resume", "bot")
			l.wantInUse(newVal)
			l.molt("", ExitOK, "rolled_back", "rollback", "bot")
			l.wantInUse(oldVal)
			one, two := l.version("app/one"), l.version("app/two")
			l.wake(p, cmd, out)
			l.wantInUse(oldVal)
			if l.version("app/one") != one || l.version("app/two") != two {
				t.Fatal("the late write got in")
			}
			l.stagedGone()
			l.molt("", ExitOK, "bot         rolled_back", "status", "bot")
		})
	}
}

func TestPausedInTheMiddleOfAWrite(t *testing.T) {
	testPausedInTheMiddleOfAWrite(t, testLockTTL, testLockTTL+100*time.Millisecond)
}

// The same with the real lock time: stopped for more than a minute.
func TestPausedForOverAMinute(t *testing.T) {
	if testing.Short() {
		t.Skip("takes over a minute")
	}
	t.Parallel()
	testPausedInTheMiddleOfAWrite(t, time.Minute, 65*time.Second)
}

func waitStopped(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(cmd.Process.Pid, &ws, syscall.WUNTRACED, nil); err != nil || !ws.Stopped() {
		t.Fatalf("did not stop: %v %v", err, ws)
	}
}

// Stopped between two actions, at every kind of point. The one that slept must
// not do anything after it wakes up.
func TestStoppedAtEachPoint(t *testing.T) {
	for _, point := range []string{"plan:worked", "mint:saved", "await_human:staged", "test:saved", "write:start", "write:path0", "write:path1",
		"write:saved", "refresh:start", "verify:worked", "probe:saved", "keep:saved", "disable_old:start", "disable_old:saved", "watch:start"} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, "1d")
			l.api.set(newVal, true)
			cmd, out := l.command(newVal, "", "rotate", "bot", "--paste")
			cmd.Env = append(cmd.Env, "MOLT_TEST_STOP_AT="+point)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill() })
			waitStopped(t, cmd)
			time.Sleep(testLockTTL + 50*time.Millisecond)
			if _, o := l.inProcess("", "resume", "bot"); !strings.Contains(o, "bot: watch") {
				l.must(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
			}
			l.wantInUse(newVal)
			l.must("", ExitOK, "rolled_back", "rollback", "bot")
			one, two := l.version("app/one"), l.version("app/two")
			_ = cmd.Process.Signal(syscall.SIGCONT)
			_ = cmd.Wait()
			l.everyOut.WriteString(out.String())
			if c := cmd.ProcessState.ExitCode(); c != ExitError || !strings.Contains(out.String(), "another molt took over") {
				t.Fatalf("exit %d\n%s", c, out)
			}
			if l.version("app/one") != one || l.version("app/two") != two {
				t.Fatal("it wrote after it woke up")
			}
			l.wantInUse(oldVal)
			l.stagedGone()
		})
	}
}

// Stopped while it removes the staged value: the late delete must not hit the
// value of the next run, which may be the only working one.
func TestLateUnstageLeavesTheNextRunAlone(t *testing.T) {
	l := newLab(t, "1d")
	p := newTap(t, l)
	l.api.set(newVal, true)
	isUnstage := func(r *http.Request) bool {
		return strings.Contains(r.URL.Path, "/staged/") && (r.Method == "DELETE" || strings.Contains(r.URL.Path, "/destroy/"))
	}
	done := false
	p.set(func(_ int, r *http.Request) fault {
		if !done && isUnstage(r) {
			done = true
			return hold
		}
		return pass
	})
	cmd, out := l.paused(p, newVal, "rotate", "bot", "--paste")
	time.Sleep(testLockTTL + 100*time.Millisecond)
	l.molt("", ExitOK, "bot: watch", "resume", "bot")
	l.molt("", ExitOK, "rolled_back", "rollback", "bot")
	// The next run dies with its value staged and nothing written.
	l.api.set(theirsVal, true)
	next, nextOut := l.command(theirsVal, "test:worked", "rotate", "bot", "--paste")
	_ = next.Run()
	l.everyOut.WriteString(nextOut.String())
	l.wake(p, cmd, out)
	time.Sleep(testLockTTL)
	l.molt("", ExitOK, "bot: watch", "resume", "bot")
	l.wantInUse(theirsVal)
}

// Stopped while it stages a value. When that write arrives after the run is
// over, the value must not stay in the store.
func TestLateStageLeavesNoValueBehind(t *testing.T) {
	l := newLab(t, "1d")
	p := newTap(t, l)
	l.api.set(newVal, true)
	l.api.set(theirsVal, true)
	p.holdFirst("POST", "/data/molt/staged/bot")
	cmd, out := l.paused(p, newVal, "rotate", "bot", "--paste")
	time.Sleep(testLockTTL + 100*time.Millisecond)
	l.molt(theirsVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
	l.wake(p, cmd, out)
	l.wantInUse(theirsVal)
	l.stagedGone()
}

// Every request in turn is lost on the way back, delivered twice, or answered
// by something that is not OpenBao.
func TestEveryAnswerGoesWrongOnce(t *testing.T) {
	for _, c := range []struct {
		name  string
		f     fault
		clean bool // molt gets through without help
	}{{"lost", lose, false}, {"twice", twice, true}, {"404 from a proxy", html404, false}, {"403 from a proxy", html403, false}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, "1d")
			p := newTap(t, l)
			l.api.set(newVal, true)
			for n := 0; ; n++ {
				var what string
				p.set(func(i int, r *http.Request) fault {
					if i != n {
						return pass
					}
					what = r.Method + " " + r.URL.Path
					return c.f
				})
				code, out := l.inProcess(newVal, "rotate", "bot", "--paste")
				total := p.count()
				p.set(nil)
				if c.clean && code != ExitOK || code != ExitOK && code != ExitError {
					// Failing before anything was read or written is fine too.
					if c.clean || !strings.Contains(out, "bot: failed: ") || l.version("app/one") != l.version("app/two") {
						t.Fatalf("request %d (%s): exit %d\n%s", n, what, code, out)
					}
				}
				if strings.Contains(out, "another molt") || strings.Contains(out, "someone else") {
					t.Fatalf("request %d (%s): blames somebody else\n%s", n, what, out)
				}
				// Whatever happened: one more command, at once, and the value is in use.
				if !strings.Contains(out, "bot: watch") {
					_, nextOut := l.inProcess("", "resume", "bot")
					if !strings.Contains(nextOut, "bot: watch") {
						l.must(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
					}
				}
				l.wantInUse(newVal)
				if !l.srv.Gone("molt/staged/bot") {
					t.Fatalf("request %d (%s): the staged value is still there\n%s", n, what, out)
				}
				l.must("", ExitOK, "rolled_back", "rollback", "bot")
				l.wantInUse(oldVal)
				if n >= total {
					if n < 20 {
						t.Fatalf("only %d requests seen", n)
					}
					l.molt(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste") // as a process: the search for values wants a trace
					return
				}
			}
		})
	}
}

// The server is sealed at every request in turn, and unsealed later.
func TestSealedAtEveryRequest(t *testing.T) {
	t.Parallel()
	l := newLab(t, "1d")
	l.ttl = 400 * time.Millisecond
	p := newTap(t, l)
	l.api.set(newVal, true)
	for n := 0; ; n++ {
		p.set(func(i int, _ *http.Request) fault {
			if i == n {
				l.srv.Seal()
			}
			return pass
		})
		code, out := l.inProcess(newVal, "rotate", "bot", "--paste")
		total := p.count()
		p.set(nil)
		if n < total && code == ExitOK && !strings.Contains(out, "bot: watch") {
			t.Fatalf("request %d: says all is well on a sealed server\n%s", n, out)
		}
		if code == ExitBroken || strings.Contains(out, "-> rollback") {
			t.Fatalf("request %d: a sealed server is no reason to go back (exit %d)\n%s", n, code, out)
		}
		if n < total {
			l.must("", ExitError, "sealed", "status", "bot")
			l.srv.Unseal()
			if !l.oldOrNewWorks() {
				t.Fatalf("request %d: no working value left", n)
			}
		}
		if !strings.Contains(out, "bot: watch") {
			time.Sleep(l.ttl) // it could not give the lock back
			_, nextOut := l.inProcess("", "resume", "bot")
			if !strings.Contains(nextOut, "bot: watch") {
				l.must(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
			}
		} else if n < total {
			time.Sleep(l.ttl)
			l.must("", ExitOK, "", "resume", "bot")
		}
		l.wantInUse(newVal)
		l.stagedGone()
		l.must("", ExitOK, "rolled_back", "rollback", "bot")
		l.wantInUse(oldVal)
		if n >= total {
			if n < 20 {
				t.Fatalf("only %d requests seen", n)
			}
			l.molt(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste") // as a process: the search for values wants a trace
			return
		}
	}
}

// molt's own login is taken away in the middle. The server's "denied" is then
// about molt, not about the credential.
func TestLoginRevokedAtEveryRequest(t *testing.T) {
	t.Parallel()
	l := newLab(t, "1d")
	p := newTap(t, l)
	l.api.set(newVal, true)
	for n := 0; ; n++ {
		p.set(func(i int, r *http.Request) fault {
			if tok := r.Header.Get("X-Vault-Token"); i == n && tok != "" {
				l.srv.API("POST", "auth/token/revoke", map[string]any{"token": tok})
			}
			return pass
		})
		_, out := l.inProcess(newVal, "rotate", "bot", "--paste")
		total := p.count()
		p.set(nil)
		if !strings.Contains(out, "bot: watch") {
			t.Fatalf("request %d: did not log in again\n%s", n, out)
		}
		l.wantInUse(newVal)
		l.stagedGone()
		l.must("", ExitOK, "rolled_back", "rollback", "bot")
		if n >= total {
			l.molt(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste") // as a process: the search for values wants a trace
			return
		}
	}
}

// The registry is edited while a run is open.
func TestRegistryChangedDuringARun(t *testing.T) {
	type edit struct{ name, from, to, want string }
	const refuse = "the registry changed since this run began"
	for _, e := range []edit{
		{"copy removed", "      - {store: main, path: app/two, field: token}\n", "", refuse},
		{"copy added", "      - {store: main, path: app/two, field: token}\n", "      - {store: main, path: app/two, field: token}\n      - {store: main, path: app/new, field: token}\n", refuse},
		{"copies moved", "path: app/one, field: token", "path: app/new, field: token", refuse},
		{"another field", "path: app/one, field: token", "path: app/one, field: user", refuse},
		{"another store name", "main", "vault", refuse},
		{"another mount", "mount: secret", "mount: other", ""},
		{"another provider", "    provider: console\n", "    provider: elsewhere\n", refuse},
		{"another probe", "/whoami", "/other", refuse},
		{"longer fingerprints", "{kind: sha256,", "{kind: sha256, len: 16,", refuse},
		{"two_live off", "    watch_window: 1d\n", "    watch_window: 1d\n    two_live: false\n", refuse},
		{"owner and cadence", "    owner: team-a\n    cadence: 90d\n", "    owner: team-b\n    cadence: 30d\n", "bot: watch"},
	} {
		t.Run(e.name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, "1d")
			l.api.set(newVal, true)
			l.srv.PutKV("app/new", map[string]any{"token": oldVal})
			orig, _ := os.ReadFile(l.reg)
			extra := "  elsewhere:\n    type: manual\n    watch_window: 1d\n    config: {probe_url: \"http://127.0.0.1:1/\"}\ncredentials:\n"
			orig = bytes.Replace(orig, []byte("credentials:\n"), []byte(extra), 1)
			cur := "current: " + want12(oldVal)
			write := func(b []byte) {
				t.Helper()
				if err := os.WriteFile(l.reg, b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(orig)
			changed := bytes.ReplaceAll(orig, []byte(e.from), []byte(e.to))
			if bytes.Equal(changed, orig) {
				t.Fatal("the edit changes nothing")
			}
			if e.name == "longer fingerprints" {
				changed = bytes.Replace(changed, []byte(cur), []byte("current: unknown"), 1)
			}

			check := func(where string) {
				t.Helper()
				one, two := l.version("app/one"), l.version("app/two")
				write(changed)
				for _, c := range []string{"resume", "rollback"} {
					if e.want == "bot: watch" && c == "rollback" {
						continue
					}
					cmd, out := l.command("", "", c, "bot")
					_ = cmd.Run()
					l.everyOut.WriteString(out.String())
					if strings.Contains(out.String(), "panic") || !strings.Contains(out.String(), e.want) {
						t.Fatalf("%s, %s: want %q\n%s", where, c, e.want, out)
					}
				}
				if l.version("app/one") != one || l.version("app/two") != two || l.version("app/new") != 1 {
					t.Fatalf("%s: something was written", where)
				}
				write(orig)
			}
			// One copy written, one not.
			cmd, out := l.command(newVal, "write:path0", "rotate", "bot", "--paste")
			_ = cmd.Run()
			l.everyOut.WriteString(out.String())
			time.Sleep(testLockTTL + 50*time.Millisecond)
			if e.want == "bot: watch" {
				write(changed)
				l.molt("", ExitOK, "bot: watch", "resume", "bot")
			} else {
				check("in the middle of the writes")
				l.molt("", ExitOK, "bot: watch", "resume", "bot")
			}
			check("in the watch")
			l.wantInUse(newVal)
			l.molt("", ExitOK, "rolled_back", "rollback", "bot")
			l.wantInUse(oldVal)
		})
	}
}

// A run can be called off at any time before the approval, also when it got
// stuck half way, and also while a write is still on its way.
func TestGoBackFromHalfWay(t *testing.T) {
	for _, c := range []struct{ killAt, want string }{
		{"await_human:saved", "failed: called off by a person"},
		{"test:start", "failed: called off by a person"},
		{"write:start", "rolled_back"},
		{"write:path0", "rolled_back"},
		{"refresh:start", "rolled_back"},
	} {
		t.Run(c.killAt, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, "1d")
			l.api.set(newVal, true)
			cmd, out := l.command(newVal, c.killAt, "rotate", "bot", "--paste")
			_ = cmd.Run()
			l.everyOut.WriteString(out.String())
			time.Sleep(testLockTTL + 50*time.Millisecond)
			l.molt("", ExitOK, c.want, "rollback", "bot")
			l.wantInUse(oldVal)
			l.stagedGone()
			l.molt(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
		})
	}
	t.Run("a write on its way", func(t *testing.T) {
		t.Parallel()
		l := newLab(t, "1d")
		p := newTap(t, l)
		l.api.set(newVal, true)
		p.holdFirst("POST", "/data/app/two")
		cmd, out := l.paused(p, newVal, "rotate", "bot", "--paste")
		time.Sleep(testLockTTL + 50*time.Millisecond)
		l.molt("", ExitOK, "rolled_back", "rollback", "bot")
		l.wake(p, cmd, out)
		l.wantInUse(oldVal)
		l.stagedGone()
	})
}
