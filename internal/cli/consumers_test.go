package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/molt/internal/kubetest"
)

func (l *lab) consumers(yaml string) {
	l.t.Helper()
	b, _ := os.ReadFile(l.reg)
	if err := os.WriteFile(l.reg, bytes.Replace(b, []byte("    consumers: [{type: none}]\n"), []byte("    consumers:\n"+yaml), 1), 0o600); err != nil {
		l.t.Fatal(err)
	}
}

// newKubeLab: an operator copies app/two into a Secret, and pods start with it.
func newKubeLab(t *testing.T) (*lab, *kubetest.Server) {
	l := newLab(t, "1d")
	k := kubetest.New(t, func() string {
		f, _ := l.srv.GetKV("app/two")
		return strings.TrimSpace(fmt.Sprint(f["token"]))
	})
	at := fmt.Sprintf("api_server: %q, token_file: %q", k.URL, k.TokenFile)
	l.consumers(`      - {type: external-secrets, config: {` + at + `, namespace: app, name: web-token, key: token}}
      - {type: k8s-rollout-restart, config: {` + at + `, namespace: app, kind: Deployment, name: web}}
`)
	t.Cleanup(func() {
		for _, r := range k.Requests {
			l.noValue("a Kubernetes URL", r)
		}
	})
	return l, k
}

func wantPods(t *testing.T, k *kubetest.Server, value string, restarts int) {
	t.Helper()
	v, ready := k.Pods()
	_, n := k.Count()
	if v != value || !ready || n != restarts {
		t.Fatalf("pods have the right value: %v, ready: %v; %d restarts, want %d", v == value, ready, n, restarts)
	}
}

func TestReadersGetTheNewValue(t *testing.T) {
	l, k := newKubeLab(t)
	l.api.set(newVal, true)
	out := l.molt(newVal, ExitOK, "bot: watch", "rotate", "bot", "--paste")
	for _, w := range []string{"Secret app/web-secret#token has " + want12(newVal), "restarted Deployment app/web; every pod is new and ready"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q\n%s", w, out)
		}
	}
	wantPods(t, k, newVal, 1)
	l.molt("", ExitOK, "bot: watch", "resume", "bot")
	wantPods(t, k, newVal, 1)
	l.molt("", ExitOK, "rolled_back", "rollback", "bot")
	wantPods(t, k, oldVal, 2) // once there, once back
}

func TestReaderThatCannotUseTheNewValue(t *testing.T) {
	l, k := newKubeLab(t)
	l.api.set(newVal, true)
	k.Broken = newVal
	l.molt(newVal, ExitProblem, "ProgressDeadlineExceeded", "rotate", "bot", "--paste")
	l.wantInUse(oldVal)
	wantPods(t, k, oldVal, 2)
}

// The API server does not answer: that is no reason to go back, and nobody is
// told that all is well.
func TestKubernetesDownDecidesNothing(t *testing.T) {
	l, k := newKubeLab(t)
	l.api.set(newVal, true)
	k.SetDown(1000000)
	l.molt(newVal, ExitError, "stopped: refresh consumer 0", "rotate", "bot", "--paste")
	l.wantInUse(newVal)
	k.SetDown(0)
	l.molt("", ExitOK, "bot: watch", "resume", "bot")
	wantPods(t, k, newVal, 1)
	k.SetDown(1000000)
	l.molt("", ExitError, "a reader may still have the new one", "rollback", "bot")
	k.SetDown(0)
	l.molt("", ExitOK, "", "status", "bot")
	l.molt("", ExitProblem, "rolled_back", "resume", "bot")
	wantPods(t, k, oldVal, 2)
}

// Killed or stopped around the restart: still one restart for each direction.
func TestNoReaderIsRestartedTwice(t *testing.T) {
	for _, point := range []string{"refresh:start", "refresh:reader0", "refresh:reader1", "refresh:worked", "rollback:path0", "rollback:reader0", "rollback:reader1", "rollback:worked"} {
		for _, how := range []string{"kill", "stop"} {
			t.Run(how+" "+point, func(t *testing.T) {
				t.Parallel()
				l, k := newKubeLab(t)
				l.api.set(newVal, true)
				args, stdin, back := []string{"rotate", "bot", "--paste"}, newVal, false
				if strings.HasPrefix(point, "rollback") {
					l.must(newVal, ExitOK, "bot: watch", args...)
					args, stdin, back = []string{"rollback", "bot"}, "", true
				}
				killAt := point
				if how == "stop" {
					killAt = ""
				}
				cmd, out := l.command(stdin, killAt, args...)
				if how == "stop" {
					cmd.Env = append(cmd.Env, "MOLT_TEST_STOP_AT="+point)
				}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = cmd.Process.Kill() })
				if how == "kill" {
					_ = cmd.Wait()
				} else {
					waitStopped(t, cmd)
				}
				time.Sleep(testLockTTL + 50*time.Millisecond)
				if back {
					l.molt("", ExitProblem, "bot: rolled_back", "resume", "bot")
				} else {
					l.molt("", ExitOK, "bot: watch", "resume", "bot")
				}
				if how == "stop" {
					_ = cmd.Process.Signal(sigcont)
					_ = cmd.Wait()
				}
				l.everyOut.WriteString(out.String())
				if back {
					l.wantInUse(oldVal)
					wantPods(t, k, oldVal, 2)
				} else {
					l.wantInUse(newVal)
					wantPods(t, k, newVal, 1)
				}
			})
		}
	}
}

func TestConsumerMistakesAreFoundBeforeTheRun(t *testing.T) {
	for want, yaml := range map[string]string{
		"kind: want Deployment": `{type: k8s-rollout-restart, config: {api_server: "https://k.example", namespace: a, kind: Pod, name: b}}`,
		"ends in .service":      `{type: systemd-restart, config: {unit: "--force"}}`,
		"unknown config: nmae":  `{type: external-secrets, config: {namespace: a, name: b, key: c, nmae: d}}`,
		"restarted twice":       `{type: systemd-restart, config: {unit: a.service}}` + "\n      - " + `{type: systemd-restart, config: {unit: a.service, settle: 2s}}`,
	} {
		l := newLab(t, "1d")
		l.consumers("      - " + yaml + "\n")
		if code, out := l.inProcess("", "rotate", "bot"); code != ExitError || !strings.Contains(out, want) {
			t.Errorf("want %q, got exit %d\n%s", want, code, out)
		}
		_, _ = l.traces.WriteString("molt.rotation") // no run, no trace
	}
}

// A service of this machine's systemd that reads the value when it starts.
func TestSystemdService(t *testing.T) {
	if err := exec.Command("systemctl", "--user", "show-environment").Run(); err != nil {
		if os.Getenv("MOLT_TEST_REQUIRE_SYSTEMD") != "" {
			t.Fatal("MOLT_TEST_REQUIRE_SYSTEMD is set, but there is no systemd for this user")
		}
		t.Skip("no systemd for this user")
	}
	t.Parallel()
	start := func(t *testing.T, script string, props ...string) (l *lab, unit, seen string) {
		l = newLab(t, "1d")
		l.api.set(newVal, true)
		dir := t.TempDir()
		seen = filepath.Join(dir, "seen")
		sh := filepath.Join(dir, "reader.sh")
		src := fmt.Sprintf("#!/bin/sh\nv=$(curl -s -H 'X-Vault-Token: %s' %s/v1/secret/data/app/one)\necho \"$v\" >> %s\n%s\n", l.srv.Token, l.srv.Addr, seen, script)
		if err := os.WriteFile(sh, []byte(src), 0o700); err != nil {
			t.Fatal(err)
		}
		unit = fmt.Sprintf("molt-test-%d.service", time.Now().UnixNano())
		// In the runtime directory: gone with the test, or at the latest with the session.
		file := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "systemd", "user", unit)
		ini := "[Service]\nExecStart=/bin/sh " + sh + "\n" + strings.Join(props, "\n") + "\n"
		if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte(ini), 0o644)); err != nil {
			t.Fatal(err)
		}
		ctl := func(args ...string) error {
			return exec.Command("systemctl", append([]string{"--user"}, args...)...).Run()
		}
		t.Cleanup(func() {
			_, _ = ctl("stop", unit), ctl("reset-failed", unit)
			_, _ = os.Remove(file), ctl("daemon-reload")
		})
		if err := errors.Join(ctl("daemon-reload"), ctl("start", unit)); err != nil {
			t.Fatal(err)
		}
		l.consumers("      - {type: systemd-restart, config: {unit: " + unit + ", settle: 1s, timeout: 20s}}\n")
		time.Sleep(500 * time.Millisecond)
		return l, unit, seen
	}
	starts := func(t *testing.T, seen string) []string {
		b, _ := os.ReadFile(seen)
		var out []string
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			switch {
			case strings.Contains(line, oldVal):
				out = append(out, "old")
			case strings.Contains(line, newVal):
				out = append(out, "new")
			default:
				out = append(out, "?")
			}
		}
		return out
	}
	want := func(t *testing.T, seen, w string) {
		t.Helper()
		if got := strings.Join(starts(t, seen), " "); got != w {
			t.Fatalf("the reader started with %q, want %q", got, w)
		}
	}
	t.Run("there and back", func(t *testing.T) {
		l, unit, seen := start(t, "exec sleep 600")
		l.molt(newVal, ExitOK, "restarted "+unit+"; it is up", "rotate", "bot", "--paste")
		want(t, seen, "old new")
		l.molt("", ExitOK, "restarted "+unit+"; it is up", "rollback", "bot")
		want(t, seen, "old new old")
	})
	t.Run("killed after the restart", func(t *testing.T) {
		l, unit, seen := start(t, "exec sleep 600")
		cmd, out := l.command(newVal, "refresh:reader0", "rotate", "bot", "--paste")
		_ = cmd.Run()
		l.everyOut.WriteString(out.String())
		time.Sleep(testLockTTL + 50*time.Millisecond)
		l.molt("", ExitOK, unit+" started after the value was in place", "resume", "bot")
		want(t, seen, "old new")
	})
	t.Run("called off before any write", func(t *testing.T) {
		l, _, seen := start(t, "exec sleep 600")
		cmd, out := l.command(newVal, "write:start", "rotate", "bot", "--paste")
		_ = cmd.Run()
		l.everyOut.WriteString(out.String())
		time.Sleep(testLockTTL + 50*time.Millisecond)
		l.molt("", ExitOK, "never had the other value", "rollback", "bot")
		want(t, seen, "old")
	})
	t.Run("dies with the new value", func(t *testing.T) {
		l, _, seen := start(t, "case \"$v\" in *NEWNEW*) sleep 0.5; exit 1;; esac\nexec sleep 600")
		l.molt(newVal, ExitProblem, "rolled_back", "rotate", "bot", "--paste")
		l.wantInUse(oldVal)
		want(t, seen, "old new old")
	})
	t.Run("dies again and again with the new value", func(t *testing.T) {
		l, unit, seen := start(t, "case \"$v\" in *NEWNEW*) exit 1;; esac\nexec sleep 600", "Restart=always", "RestartSec=50ms")
		l.molt(newVal, ExitProblem, "rolled_back", "rotate", "bot", "--paste")
		l.wantInUse(oldVal)
		if got := starts(t, seen); got[len(got)-1] != "old" || len(got) < 4 {
			t.Fatalf("starts: %v", got)
		}
		if out, _ := exec.Command("systemctl", "--user", "is-active", unit).Output(); strings.TrimSpace(string(out)) != "active" {
			t.Fatalf("the reader is %s", out)
		}
	})
	t.Run("not running", func(t *testing.T) {
		l, unit, seen := start(t, "exec sleep 600", "RemainAfterExit=yes")
		_ = exec.Command("systemctl", "--user", "kill", "-s", "KILL", unit).Run()
		time.Sleep(300 * time.Millisecond)
		l.molt(newVal, ExitOK, "is failed; it reads the value when it starts", "rotate", "bot", "--paste")
		want(t, seen, "old")
		l.molt("", ExitOK, "is failed; it reads the value when it starts", "rollback", "bot")
		want(t, seen, "old")
	})
}
