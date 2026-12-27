package gitlab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/molt/internal/gitlabtest"
	"github.com/jfryman/molt/plugin"
)

// target is what the tests run against: the stand-in, or a real GitLab that
// nobody needs (MOLT_TEST_GITLAB_URL, and an administrator's token in
// MOLT_TEST_GITLAB_ADMIN).
type target struct {
	url, admin    string
	project, user string
	fake          *gitlabtest.Server
}

func each(t *testing.T, f func(t *testing.T, g target)) {
	t.Run("stand-in", func(t *testing.T) {
		s := gitlabtest.New()
		t.Cleanup(s.Close)
		f(t, target{url: s.URL, admin: s.Admin, project: "team/trial", user: "7", fake: s})
	})
	t.Run("real", func(t *testing.T) {
		g := target{url: os.Getenv("MOLT_TEST_GITLAB_URL"), admin: os.Getenv("MOLT_TEST_GITLAB_ADMIN")}
		if g.url == "" {
			t.Skip("set MOLT_TEST_GITLAB_URL and MOLT_TEST_GITLAB_ADMIN to a throwaway GitLab")
		}
		name := fmt.Sprintf("molt-%d", time.Now().UnixNano())
		var made struct {
			ID   int64  `json:"id"`
			Path string `json:"path_with_namespace"`
		}
		g.do(t, "POST", "users", g.admin, map[string]any{"username": name, "name": "Demo", "email": name + "@lab.example", "force_random_password": true, "skip_confirmation": true}, &made, 201)
		g.user = strconv.FormatInt(made.ID, 10)
		g.do(t, "POST", "projects", g.admin, map[string]any{"name": name}, &made, 201)
		g.project = made.Path
		f(t, g)
	})
}

func (g target) do(t *testing.T, method, path, tok string, in, out any, want int) {
	t.Helper()
	b, _ := json.Marshal(in)
	req, _ := http.NewRequest(method, g.url+"/api/v4/"+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("PRIVATE-TOKEN", tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s: HTTP %d, want %d", method, path, resp.StatusCode, want)
	}
	if out != nil {
		_ = json.Unmarshal(b, out)
	}
}

func (g target) provider(t *testing.T, typ string) (*Provider, plugin.CredentialRef) {
	t.Helper()
	t.Setenv("ISSUER", g.admin)
	p, err := New(typ, map[string]string{"url": g.url, "issuer_token_env": "ISSUER", "lifetime_days": "30"})
	if err != nil {
		t.Fatal(err)
	}
	p.Wait = time.Millisecond
	cfg := map[string]string{"user_id": g.user, "name": "bot", "scopes": "read_api"}
	if typ == TypeProject {
		cfg = map[string]string{"project": g.project, "name": "bot", "scopes": "read_api", "access_level": "10"}
	}
	return p, plugin.CredentialRef{ID: "c", Config: cfg, RunID: "run-1"}
}

// The life of two tokens: both live, the old one revoked, the new one stays.
func TestTwoLive(t *testing.T) {
	ctx := context.Background()
	for _, typ := range []string{TypePAT, TypeProject} {
		t.Run(typ, func(t *testing.T) {
			each(t, func(t *testing.T, g target) {
				p, cred := g.provider(t, typ)
				old, err := p.Mint(ctx, cred)
				if err != nil {
					t.Fatal(err)
				}
				cred.RunID = "run-2"
				fresh, err := p.Mint(ctx, cred)
				if err != nil {
					t.Fatal(err)
				}
				if string(old.Value) == string(fresh.Value) || old.ProviderID == fresh.ProviderID {
					t.Fatal("the same token twice")
				}
				for _, m := range []plugin.Minted{old, fresh} {
					if err := p.Probe(ctx, cred, m.Value); err != nil {
						t.Fatalf("both must work: %v", err)
					}
					if id, err := p.Identify(ctx, cred, m.Value); err != nil || id != m.ProviderID {
						t.Fatalf("id %q %v, want %q", id, err, m.ProviderID)
					}
				}
				if err := p.CheckProbe(ctx, cred); err != nil {
					t.Fatal(err)
				}
				if at, known, err := p.LastUsed(ctx, cred, old.ProviderID); err != nil || !known || time.Since(at) > time.Minute {
					t.Fatalf("last used: %v %v %v", at, known, err)
				}
				for i := 0; i < 2; i++ { // the second time changes nothing
					if err := p.Delete(ctx, cred, old.ProviderID); err != nil {
						t.Fatal(err)
					}
				}
				if err := p.Probe(ctx, cred, old.Value); !errors.Is(err, plugin.ErrRejected) {
					t.Fatalf("revoked: %v", err)
				}
				if err := p.Probe(ctx, cred, fresh.Value); err != nil {
					t.Fatalf("the new one: %v", err)
				}
				if err := p.Delete(ctx, cred, "99999999"); !errors.Is(err, plugin.ErrNotFound) {
					t.Fatalf("unknown id: %v", err)
				}
			})
		})
	}
}

// Why molt does not use the rotate API.
func TestWhatRotateDoes(t *testing.T) {
	ctx := context.Background()
	each(t, func(t *testing.T, g target) {
		p, cred := g.provider(t, TypePAT)
		cred.Config["scopes"] = "api"
		old, err := p.Mint(ctx, cred)
		if err != nil {
			t.Fatal(err)
		}
		var next struct {
			Token   string `json:"token"`
			Expires string `json:"expires_at"`
		}
		g.do(t, "POST", "personal_access_tokens/self/rotate", string(old.Value), nil, &next, 200)
		if err := p.Probe(ctx, cred, old.Value); !errors.Is(err, plugin.ErrRejected) {
			t.Fatalf("not two_live: the old token must be dead at once, got %v", err)
		}
		if err := p.Probe(ctx, cred, []byte(next.Token)); err != nil {
			t.Fatal(err)
		}
		if end, _ := time.Parse("2006-01-02", next.Expires); time.Until(end) > 8*24*time.Hour {
			t.Fatalf("without a date the new token lives a week, got %s", next.Expires)
		}
		g.do(t, "POST", "personal_access_tokens/self/rotate", string(old.Value), nil, nil, 401)
		if err := p.Probe(ctx, cred, []byte(next.Token)); !errors.Is(err, plugin.ErrRejected) {
			t.Fatalf("a retry with the old token kills the new one too, got %v", err)
		}
	})
}

// The answer to a mint got lost: the next try of the same run removes that token.
func TestMintAgain(t *testing.T) {
	ctx := context.Background()
	for _, typ := range []string{TypePAT, TypeProject} {
		t.Run(typ, func(t *testing.T) {
			each(t, func(t *testing.T, g target) {
				p, cred := g.provider(t, typ)
				inUse, err := p.Mint(ctx, cred)
				if err != nil {
					t.Fatal(err)
				}
				cred.RunID = "run-2"
				lost, err := p.Mint(ctx, cred)
				if err != nil {
					t.Fatal(err)
				}
				got, err := p.Mint(ctx, cred)
				if err != nil {
					t.Fatal(err)
				}
				if err := p.Probe(ctx, cred, lost.Value); !errors.Is(err, plugin.ErrRejected) {
					t.Fatalf("the lost token is still live: %v", err)
				}
				for _, m := range []plugin.Minted{inUse, got} {
					if err := p.Probe(ctx, cred, m.Value); err != nil {
						t.Fatalf("hit another token: %v", err)
					}
				}
			})
		})
	}
}

// Personal token ids are global: an id of another user must not work.
func TestTokensOfOthersAreLeftAlone(t *testing.T) {
	ctx := context.Background()
	each(t, func(t *testing.T, g target) {
		p, cred := g.provider(t, TypePAT)
		theirs, err := p.Mint(ctx, cred)
		if err != nil {
			t.Fatal(err)
		}
		cred.Config = map[string]string{"user_id": "1", "name": "bot", "scopes": "read_api"}
		if err := p.Delete(ctx, cred, theirs.ProviderID); err == nil || !strings.Contains(err.Error(), "belongs to user") {
			t.Fatalf("delete: %v", err)
		}
		if err := p.Probe(ctx, cred, theirs.Value); !errors.Is(err, plugin.ErrRejected) || !strings.Contains(err.Error(), "belongs to user") {
			t.Fatalf("probe: %v", err)
		}
		cred.Config["user_id"] = g.user
		if err := p.Probe(ctx, cred, theirs.Value); err != nil {
			t.Fatal(err)
		}
	})
}

// "Don't know" and "no" are different, and no error carries a token.
func TestErrors(t *testing.T) {
	ctx := context.Background()
	each(t, func(t *testing.T, g target) {
		p, cred := g.provider(t, TypeProject)
		small, err := p.Mint(ctx, cred)
		if err != nil {
			t.Fatal(err)
		}
		cred.Config = map[string]string{"project": g.project + "-nope", "name": "x", "scopes": "read_api", "access_level": "10"}
		if g.fake == nil {
			if _, err := p.Mint(ctx, cred); err == nil || errors.Is(err, plugin.ErrUnavailable) {
				t.Fatalf("no such project: %v", err)
			}
		}
		cred.Config["project"] = g.project
		for what, tok := range map[string]string{"rejected": "glpat-madeupmadeupmadeup", "without rights": string(small.Value)} {
			t.Setenv("ISSUER", tok)
			_, err := p.Mint(ctx, cred)
			if err == nil || errors.Is(err, plugin.ErrRejected) || errors.Is(err, plugin.ErrUnavailable) || strings.Contains(err.Error(), tok) {
				t.Fatalf("issuer %s: %v", what, err)
			}
		}
	})

	s := gitlabtest.New()
	defer s.Close()
	p, cred := target{url: s.URL, admin: s.Admin, project: "p", user: "7"}.provider(t, TypePAT)
	for name, h := range map[string]func(w http.ResponseWriter, r *http.Request){
		"login page of a proxy": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401); fmt.Fprint(w, "<html>sign in") },
		"redirect":              func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Location", "/x"); w.WriteHeader(302) },
		"down":                  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) },
		"rate limit":            func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429); fmt.Fprint(w, `{"message":"slow"}`) },
		"html with 200":         func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") },
		"another service":       func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "{}") },
	} {
		s.Before = func(w http.ResponseWriter, r *http.Request) bool { h(w, r); return true }
		if err := p.Probe(ctx, cred, []byte("glpat-x")); !errors.Is(err, plugin.ErrUnavailable) || errors.Is(err, plugin.ErrRejected) {
			t.Errorf("%s: %v", name, err)
		}
	}
	s.Before = func(w http.ResponseWriter, r *http.Request) bool {
		w.WriteHeader(400)
		fmt.Fprintf(w, `{"message":"bad token %s"}`, r.Header.Get("PRIVATE-TOKEN"))
		return true
	}
	if err := p.Probe(ctx, cred, []byte("glpat-x")); err == nil || strings.Contains(err.Error(), "glpat-x") {
		t.Errorf("echo: %v", err)
	}
}

// Only a clear answer counts as "last used at" or "never used".
func TestLastUsed(t *testing.T) {
	ctx := context.Background()
	for _, typ := range []string{TypePAT, TypeProject} {
		s := gitlabtest.New()
		defer s.Close()
		p, cred := target{url: s.URL, admin: s.Admin, project: "p", user: "7"}.provider(t, typ)
		m, err := p.Mint(ctx, cred)
		if err != nil {
			t.Fatal(err)
		}
		if at, known, err := p.LastUsed(ctx, cred, m.ProviderID); err != nil || known {
			t.Fatalf("never used: %v %v %v", at, known, err)
		}
		id, _ := strconv.ParseInt(m.ProviderID, 10, 64)
		used := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
		s.Use(id, used)
		if at, known, err := p.LastUsed(ctx, cred, m.ProviderID); err != nil || !known || !at.Equal(used) {
			t.Fatalf("used: %v %v %v", at, known, err)
		}

		p.hc.Timeout = 50 * time.Millisecond
		say := func(code int, body string) func(http.ResponseWriter, *http.Request) {
			return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code); fmt.Fprint(w, body) }
		}
		for name, c := range map[string]struct {
			h     func(http.ResponseWriter, *http.Request)
			later bool // worth asking again
		}{
			"down":                {say(502, ""), true},
			"slow":                {func(_ http.ResponseWriter, r *http.Request) { time.Sleep(150 * time.Millisecond) }, true},
			"cut off":             {func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, true},
			"html with 200":       {say(200, "<html>"), true},
			"empty object":        {say(200, "{}"), true},
			"null":                {say(200, "null"), true},
			"another token":       {say(200, `{"id":999,"user_id":7,"last_used_at":null}`), true},
			"time is not a time":  {say(200, `{"id":`+m.ProviderID+`,"user_id":7,"last_used_at":"yesterday"}`), true},
			"time is not there":   {say(200, `{"id":`+m.ProviderID+`,"user_id":7}`), false},
			"no such token":       {say(404, `{"message":"404 Not Found"}`), false},
			"issuer has no right": {say(403, `{"message":"403 Forbidden"}`), false},
			"issuer is rejected":  {say(401, `{"message":"401 Unauthorized"}`), false},
		} {
			s.Answer(func(w http.ResponseWriter, r *http.Request) bool { c.h(w, r); return true })
			_, known, err := p.LastUsed(ctx, cred, m.ProviderID)
			if err == nil || known || errors.Is(err, plugin.ErrUnavailable) != c.later {
				t.Errorf("%s, %s: known %v, error %v", typ, name, known, err)
			}
		}
	}
}

func TestConfig(t *testing.T) {
	good := map[string]string{"url": "https://git.example.test", "issuer_token_env": "X"}
	if _, err := New(TypePAT, good); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"url": "http://git.example.test", "issuer_token": "glpat-x", "issuer_token_file": "/x", "lifetime_days": "365"} {
		cfg := map[string]string{k: v}
		for k2, v2 := range good {
			if _, ok := cfg[k2]; !ok {
				cfg[k2] = v2
			}
		}
		if _, err := New(TypePAT, cfg); err == nil || strings.Contains(err.Error(), "glpat-x") {
			t.Errorf("%s=%s: %v", k, v, err)
		}
	}
}
