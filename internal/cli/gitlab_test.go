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
