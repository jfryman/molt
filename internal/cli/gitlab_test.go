package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/molt/internal/gitlabtest"
)

// newGitLabLab is newLab with a GitLab project token as the credential.
func newGitLabLab(t *testing.T, watch string) (*lab, *gitlabtest.Server) {
	l := newLab(t, watch)
	gl := gitlabtest.New()
	t.Cleanup(gl.Close)
	l.gl = gl
	var old struct {
		ID    int64
		Token string
	}
	body := `{"name":"first","scopes":["read_api"],"expires_at":"` + time.Now().AddDate(0, 0, 20).Format("2006-01-02") + `"}`
	req, _ := http.NewRequest("POST", gl.URL+"/api/v4/projects/team%2Ftrial/access_tokens", strings.NewReader(body))
	req.Header.Set("PRIVATE-TOKEN", gl.Admin)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(&old); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(l.reg)
	s := string(b)
	a, z := strings.Index(s, "providers:"), strings.Index(s, "    owner: team-a")
	s = s[:a] + fmt.Sprintf(`providers:
  gitlab:
    type: gitlab-project-token
    shape: 'glpat-[A-Za-z0-9_-]{20,}'
    watch_window: %s
    config: {url: %q, issuer_token_env: ISSUER, lifetime_days: "200"}
credentials:
  bot:
    provider: gitlab
    config: {project: team/trial, name: molt-bot, scopes: read_api, access_level: "10"}
    provider_id: "%d"
`, watch, gl.URL, old.ID) + s[z:]
	s = strings.Replace(s, want12(oldVal), want12(old.Token), 1)
	if err := os.WriteFile(l.reg, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"app/one", "app/two"} {
		l.srv.PutKV(p, map[string]any{"token": old.Token, "user": "bot"})
	}
	return l, gl
}

// inUse is the token both copies hold.
func (l *lab) inUse() gitlabtest.Tok {
	l.t.Helper()
	one, _ := l.srv.GetKV("app/one")
	two, _ := l.srv.GetKV("app/two")
	if one["token"] != two["token"] || one["user"] != "bot" {
		l.t.Fatal("copies disagree, or another field was lost")
	}
	tok := l.gl.Token(one["token"].(string))
	if tok.ID == 0 || tok.Revoked {
		l.t.Fatalf("the token in use does not work (id %d)", tok.ID)
	}
	return tok
}

// molt makes, tests, switches and revokes without a person's hand on a value.
func TestGitLabEndToEnd(t *testing.T) {
	l, gl := newGitLabLab(t, "1s")
	old := l.inUse()
	l.molt("", ExitOK, "bot: watch", "rotate", "bot")
	fresh := l.inUse()
	if fresh.ID == old.ID || fresh.Name != "molt-bot" || gl.Token(old.Value).Revoked {
		t.Fatalf("want a new token next to the old one: %d %q", fresh.ID, fresh.Name)
	}
	l.stagedGone()
	time.Sleep(1100 * time.Millisecond)
	l.molt("", ExitOK, "bot: await_approval", "resume", "bot")
	if gl.Token(old.Value).Revoked {
		t.Fatal("revoked before the approval")
	}
	out := l.molt("", ExitOK, "the old credential is dead", "approve", "bot")
	if !strings.Contains(out, fmt.Sprintf(`provider_id: "%d"`, fresh.ID)) {
		t.Errorf("does not say which id to record\n%s", out)
	}
	if !gl.Token(old.Value).Revoked || len(gl.Active()) != 1 {
		t.Fatalf("active tokens: %d", len(gl.Active()))
	}
	l.inUse()
}

// The drill: the new token dies while both are live, and a person goes back.
func TestGitLabForcedFailure(t *testing.T) {
	l, gl := newGitLabLab(t, "1d")
	old := l.inUse()
	l.molt("", ExitOK, "bot: watch", "rotate", "bot")
	fresh := l.inUse()
	gl.Revoke(fresh.ID)
	l.molt("", ExitProblem, "the provider rejects the value", "verify", "bot")
	l.molt("", ExitOK, "restored and works", "rollback", "bot")
	if got := l.inUse(); got.ID != old.ID {
		t.Fatalf("token %d in use, want %d", got.ID, old.ID)
	}
	l.molt("", ExitOK, "probe ok", "verify", "bot")
}

// Going back also removes the token that nobody uses now.
func TestGitLabRollbackRevokesTheNewOne(t *testing.T) {
	l, gl := newGitLabLab(t, "1d")
	old := l.inUse()
	l.molt("", ExitOK, "bot: watch", "rotate", "bot")
	l.molt("", ExitOK, "the new one is deleted again", "rollback", "bot")
	if got := gl.Active(); len(got) != 1 || got[0].ID != old.ID {
		t.Fatalf("%d tokens left", len(got))
	}
}

func TestGitLabOldTokenStillInUse(t *testing.T) {
	l, gl := newGitLabLab(t, "1d")
	old := l.inUse()
	l.molt("", ExitOK, "bot: watch", "rotate", "bot")
	gl.Use(old.ID, time.Now().Add(time.Minute))
	l.molt("", ExitProblem, "old credential used at", "resume", "bot")
	if gl.Token(old.Value).Revoked {
		t.Fatal("revoked a token that is in use")
	}
}

// GitLab is away when molt asks who still uses the old token.
func TestGitLabNoAnswerAboutLastUse(t *testing.T) {
	l, gl := newGitLabLab(t, "1s")
	old := l.inUse()
	l.molt("", ExitOK, "bot: watch", "rotate", "bot")
	time.Sleep(1100 * time.Millisecond)
	away := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, fmt.Sprintf("/access_tokens/%d", old.ID)) {
			return false
		}
		fmt.Fprint(w, "{}")
		return true
	}
	gl.Answer(away)
	l.molt("", ExitError, "last used", "resume", "bot")
	gl.Answer(nil)
	l.molt("", ExitOK, "bot: await_approval", "resume", "bot")
	gl.Answer(away)
	if out := l.molt("", ExitError, "last used", "approve", "bot"); !strings.Contains(out, "next: molt approve bot") {
		t.Errorf("does not say that the approval has to be given again\n%s", out)
	}
	if gl.Token(old.Value).Revoked {
		t.Fatal("revoked without knowing who uses it")
	}
	gl.Answer(nil)
	l.molt("", ExitOK, "the old credential is dead", "approve", "bot")
}

// After a leak the same, and the way on names --skip-watch.
func TestGitLabNoAnswerAfterALeak(t *testing.T) {
	l, gl := newGitLabLab(t, "30d")
	old := l.inUse()
	l.molt("", ExitOK, "bot: watch", "rotate", "bot")
	gl.Answer(func(w http.ResponseWriter, r *http.Request) bool { w.WriteHeader(502); return true })
	l.molt("", ExitError, "next: molt approve bot --skip-watch", "approve", "bot", "--skip-watch")
	if gl.Token(old.Value).Revoked {
		t.Fatal("revoked without an answer")
	}
	gl.Answer(nil)
	l.molt("", ExitOK, "the old credential is dead", "approve", "bot", "--skip-watch")
}

// A wrong provider_id would make molt revoke somebody else's token.
func TestGitLabWrongID(t *testing.T) {
	l, gl := newGitLabLab(t, "1d")
	old := l.inUse()
	b, _ := os.ReadFile(l.reg)
	id := fmt.Sprintf(`provider_id: "%d"`, old.ID)
	if err := os.WriteFile(l.reg, bytes.Replace(b, []byte(id), []byte(`provider_id: "1"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	l.molt("", ExitProblem, "the registry says provider_id 1", "verify", "bot")
	l.molt("", ExitProblem, "bot: hold", "rotate", "bot")
	if len(gl.Active()) != 1 {
		t.Fatal("made a token")
	}
	// Without an id molt finds it out.
	if err := os.WriteFile(l.reg, bytes.Replace(b, []byte("    "+id+"\n"), nil, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	l.molt("", ExitOK, "record it as provider_id", "verify", "bot")
	l.molt("", ExitOK, "bot: watch", "rotate", "bot")
	l.molt("", ExitOK, "bot: done", "approve", "bot", "--skip-watch")
	if !gl.Token(old.Value).Revoked {
		t.Fatal("the old one still lives")
	}
}

// Killed, or the answer lost, right when GitLab made the token.
func TestGitLabLostMint(t *testing.T) {
	for _, how := range []string{"killed", "answer lost", "stopped"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			l, gl := newGitLabLab(t, "1d")
			killAt := ""
			switch how {
			case "killed":
				killAt = "mint:answered"
			case "answer lost":
				gl.LoseNextAnswer("POST")
			}
			cmd, out := l.command("", killAt, "rotate", "bot")
			if how == "stopped" {
				cmd.Env = append(cmd.Env, "MOLT_TEST_STOP_AT=mint:answered")
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill() })
			if how != "stopped" {
				_ = cmd.Wait()
			}
			time.Sleep(testLockTTL + 200*time.Millisecond)
			if n := len(gl.Active()); n != 2 {
				t.Fatalf("%d tokens; this test wants the old one and an orphan", n)
			}
			l.molt("", ExitOK, "bot: watch", "resume", "bot")
			if how == "stopped" {
				_ = cmd.Process.Signal(sigcont)
				_ = cmd.Wait()
			}
			l.everyOut.WriteString(out.String())
			l.inUse()
			if n := len(gl.Active()); n != 2 {
				t.Fatalf("%d tokens live, want the old and the new one: an orphan is left", n)
			}
			l.stagedGone()
		})
	}
}

const leakCmd = `molt approve bot --skip-watch --even-if-used --reason "WHY"`

// force is the one command for a leak.
var force = []string{"approve", "bot", "--skip-watch", "--even-if-used", "--reason", "it was in a public log"}

func (l *lab) wantIn(out string, words ...string) {
	l.t.Helper()
	for _, w := range words {
		if !strings.Contains(out, w) {
			l.t.Errorf("output lacks %q\n%s", w, out)
		}
	}
}

// storedRun is the run as the store has it.
func (l *lab) storedRun() string {
	l.t.Helper()
	f, _ := l.srv.GetKV("molt/runs/bot")
	doc, _ := f["doc"].(map[string]any)
	b, err := json.Marshal(doc["run"])
	if err != nil || doc["run"] == nil {
		l.t.Fatalf("no stored run: %v", err)
	}
	return string(b)
}

// A token leaked, and whoever took it goes on using it. That use must not keep
// it alive, and must not cut off a forgotten reader without a person's word.
func TestGitLabThiefKeepsUsingTheOldToken(t *testing.T) {
	l, gl := newGitLabLab(t, "30d")
	old := l.inUse()
	l.molt("", ExitOK, "bot: watch", "rotate", "bot")
	fresh := l.inUse()
	stolen := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	gl.Use(old.ID, stolen)

	// Without the second flag: refused, with the last use and the way on.
	out := l.molt("", ExitProblem, "bot: hold", "approve", "bot", "--skip-watch")
	l.wantIn(out, "used at "+stolen.Format(time.RFC3339), "delete blocked", leakCmd)
	out = l.molt("", ExitProblem, "no open run", "approve", "bot", "--skip-watch")
	l.wantIn(out, "used at "+stolen.Format(time.RFC3339), leakCmd)
	l.wantIn(l.molt("", ExitOK, "", "status", "bot"), leakCmd)

	// Half of the word is no word.
	before := l.storedRun()
	for _, args := range [][]string{
		{"approve", "bot", "--even-if-used"},
		{"approve", "bot", "--even-if-used", "--reason", "leaked"},
		{"approve", "bot", "--skip-watch", "--even-if-used"},
		{"approve", "bot", "--skip-watch", "--even-if-used", "--reason", "  "},
		{"approve", "bot", "--skip-watch", "--reason", "leaked"},
	} {
		l.molt("", ExitUsage, "nothing was done", args...)
	}
	if l.storedRun() != before || gl.Token(old.Value).Revoked {
		t.Fatal("half of the command did something")
	}

	// The thief is still there, a bit later.
	stolen = stolen.Add(time.Minute)
	gl.Use(old.ID, stolen)
	out = l.molt("", ExitOK, "bot: done", force...)
	l.wantIn(out, "hold           -> delete_old", "by force", "it was in a public log", whoami(), "the new one works",
		"used at "+stolen.Format(time.RFC3339), "the old credential is dead: the provider rejects it")
	if !gl.Token(old.Value).Revoked || len(gl.Active()) != 1 || l.inUse().ID != fresh.ID {
		t.Fatalf("want the old token gone and the same new one in use, %d are live", len(gl.Active()))
	}

	// The record: who, why, the last use before it, and the provider's word.
	var run struct {
		Reason string
		Forced struct {
			By, Reason string
			At         time.Time
			LastUsed   time.Time `json:"last_used"`
		}
	}
	if err := json.Unmarshal([]byte(l.storedRun()), &run); err != nil {
		t.Fatal(err)
	}
	if f := run.Forced; f.By != whoami() || f.Reason != "it was in a public log" || !f.LastUsed.Equal(stolen) || f.At.IsZero() || run.Reason != "" {
		t.Errorf("the record of the run: %+v", run)
	}
	l.wantIn(l.molt("", ExitOK, "", "status", "bot"), "by force", "it was in a public log", "delete blocked", "the provider rejects it")
	log, _ := os.ReadFile(l.log)
	l.wantIn(string(log), `"from":"hold","to":"delete_old","note":"by force`)
	l.molt("", ExitProblem, "no old credential to remove", force...)
}

// The same without a hold in between: from the watch, and after the window.
func TestGitLabForceFromWatchAndAfterIt(t *testing.T) {
	for _, watch := range []string{"30d", "1s"} {
		l, gl := newGitLabLab(t, watch)
		old := l.inUse()
		l.molt("", ExitOK, "bot: watch", "rotate", "bot")
		if watch == "1s" {
			time.Sleep(1100 * time.Millisecond)
			l.molt("", ExitOK, "bot: await_approval", "resume", "bot")
		}
		gl.Use(old.ID, time.Now().Add(time.Minute))
		l.wantIn(l.molt("", ExitOK, "the old credential is dead", force...), "by force", "after the rotation")
		if !gl.Token(old.Value).Revoked {
			t.Fatal("the old one still lives")
		}
	}
}

// The new token has to work before the old one goes, however the run stands.
func TestGitLabForceNeedsAWorkingNewToken(t *testing.T) {
	refuseSelf := func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/personal_access_tokens/self") {
			return false
		}
		w.WriteHeader(401)
		fmt.Fprint(w, `{"message":"401 Unauthorized"}`)
		return true
	}
	for _, state := range []string{"watch", "hold"} {
		t.Run(state, func(t *testing.T) {
			l, gl := newGitLabLab(t, "30d")
			old := l.inUse()
			l.molt("", ExitOK, "bot: watch", "rotate", "bot")
			fresh := l.inUse()
			gl.Use(old.ID, time.Now().Add(time.Minute))
			if state == "hold" {
				l.molt("", ExitProblem, "bot: hold", "resume", "bot")
			}
			before := l.storedRun()
			stays := func(want string, code int) {
				t.Helper()
				l.wantIn(l.molt("", code, want, force...), leakCmd)
				if gl.Token(old.Value).Revoked || l.storedRun() != before {
					t.Fatal("removed the old token, or moved the run")
				}
			}
			gl.Answer(refuseSelf)
			stays("the new credential does not work", ExitProblem)
			gl.Answer(func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(502); return true })
			stays("probing the new credential", ExitError)
			gl.Answer(nil)

			// Somebody put the old value back into a copy.
			l.srv.PutKV("app/two", map[string]any{"token": old.Value, "user": "bot"})
			stays("app/two no longer has the new value", ExitProblem)
			l.srv.PutKV("app/two", map[string]any{"token": fresh.Value, "user": "bot"})

			// The value in the reason would stay in the record.
			cmd, out := l.command("", "", force...)
			cmd.Args[len(force)] = "found token=" + old.Value + ". in a log" // behind the program's name
			_ = cmd.Run()
			l.everyOut.WriteString(out.String())
			if cmd.ProcessState.ExitCode() != ExitProblem || !strings.Contains(out.String(), "say it without") || l.storedRun() != before {
				t.Fatalf("took a value as the reason: exit %d", cmd.ProcessState.ExitCode())
			}

			if state == "watch" { // still open, so there is a way back
				gl.Revoke(fresh.ID)
				stays("molt rollback bot", ExitProblem)
				l.molt("", ExitOK, "restored and works", "rollback", "bot")
				return
			}
			l.molt("", ExitOK, "the old credential is dead", force...)
		})
	}
}

// What GitLab can say about the last use, and what molt makes of it. "Not used"
// is never made out of an answer that does not say so.
func TestGitLabEveryAnswerAboutLastUse(t *testing.T) {
	body := func(field string) func(old gitlabtest.Tok) (int, string) {
		return func(old gitlabtest.Tok) (int, string) {
			return 200, fmt.Sprintf(`{"id":%d,"active":true%s}`, old.ID, field)
		}
	}
	at := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339) }
	for name, c := range map[string]struct {
		answer     func(old gitlabtest.Tok) (int, string)
		code       int // of approve --skip-watch
		says       string
		forcedCode int
		forcedSays string
	}{
		"never used":     {body(`,"last_used_at":null`), ExitOK, "no use of the old one at all (a use in the last minutes may be missing)", ExitOK, "no use of the old one at all (a use in the last minutes"},
		"before":         {body(`,"last_used_at":"` + at(-time.Hour) + `"`), ExitOK, "no use of the old one since the rotation (last: ", ExitOK, "may be missing"},
		"in the future":  {body(`,"last_used_at":"` + at(time.Hour) + `"`), ExitProblem, "one of the two is wrong", ExitOK, "one of the two is wrong"},
		"field missing":  {body(``), ExitProblem, "does not say when the old credential was last used", ExitOK, "it is not known when the old one was last used"},
		"not a time":     {body(`,"last_used_at":"lately"`), ExitError, "is not a time", ExitOK, "it is not known when the old one was last used"},
		"another token":  {func(gitlabtest.Tok) (int, string) { return 200, `{"id":1,"last_used_at":null}` }, ExitError, "about something else", ExitError, "it is not known when the old one was last used"},
		"no answer":      {func(gitlabtest.Tok) (int, string) { return 502, `` }, ExitError, "last used", ExitError, "it is not known when the old one was last used"},
		"may not look":   {func(gitlabtest.Tok) (int, string) { return 403, `{"message":"403 Forbidden"}` }, ExitProblem, "403 Forbidden", ExitProblem, "it is not known when the old one was last used"},
		"no such token?": {func(gitlabtest.Tok) (int, string) { return 404, `{"message":"404 Not Found"}` }, ExitProblem, "404 Not Found", ExitProblem, "it is not known when the old one was last used"},
	} {
		for _, forced := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/forced=%v", name, forced), func(t *testing.T) {
				t.Parallel()
				l, gl := newGitLabLab(t, "30d")
				old := l.inUse()
				l.molt("", ExitOK, "bot: watch", "rotate", "bot")
				gl.Answer(func(w http.ResponseWriter, r *http.Request) bool {
					if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, fmt.Sprintf("/access_tokens/%d", old.ID)) {
						return false
					}
					code, b := c.answer(old)
					w.WriteHeader(code)
					fmt.Fprint(w, b)
					return true
				})
				args, code, says := []string{"approve", "bot", "--skip-watch"}, c.code, c.says
				if forced {
					args, code, says = force, c.forcedCode, c.forcedSays
				}
				l.molt("", code, says, args...)
				if gl.Token(old.Value).Revoked != (code == ExitOK) {
					t.Fatalf("exit %d, revoked: %v", code, gl.Token(old.Value).Revoked)
				}
				// Once GitLab answers again, the one command ends it.
				gl.Answer(nil)
				if code != ExitOK {
					l.molt("", ExitOK, "the old credential is dead", force...)
				}
				if !gl.Token(old.Value).Revoked {
					t.Fatal("the old one still lives")
				}
			})
		}
	}
}

// Killed at any point of the command: the same command again ends it.
func TestGitLabForceKilledAtEveryPoint(t *testing.T) {
	for _, point := range []string{"hold:start", "hold:worked", "hold:saved", "delete_old:start", "delete_old:deleted", "delete_old:worked"} {
		t.Run(point, func(t *testing.T) {
			t.Parallel()
			l, gl := newGitLabLab(t, "30d")
			old := l.inUse()
			l.molt("", ExitOK, "bot: watch", "rotate", "bot")
			gl.Use(old.ID, time.Now().Add(time.Minute))
			l.molt("", ExitProblem, "bot: hold", "approve", "bot", "--skip-watch")
			cmd, out := l.command("", point, force...)
			_ = cmd.Run()
			l.everyOut.WriteString(out.String())
			if cmd.ProcessState.ExitCode() != -1 {
				t.Fatalf("not killed at %s\n%s", point, out)
			}
			l.inUse()
			time.Sleep(testLockTTL + 200*time.Millisecond)
			l.molt("", ExitOK, "the old credential is dead", force...)
			l.inUse()
			if !gl.Token(old.Value).Revoked || len(gl.Active()) != 1 {
				t.Fatal("the old one still lives")
			}
		})
	}
}
