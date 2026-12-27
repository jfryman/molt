// Package gitlabtest is a small stand-in for GitLab's access token API. Its
// answers were recorded from GitLab CE 18.6.2 in a container, and the same
// tests run against both (plugin/provider/gitlab: MOLT_TEST_GITLAB_URL).
package gitlabtest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tok is a token on the server.
type Tok struct {
	ID       int64
	Name     string
	Descr    string
	Scopes   []string
	User     int64
	Project  string // set for project tokens
	Expires  string
	Value    string
	Revoked  bool
	LastUsed *time.Time
	family   int64 // tokens rotated from each other
}

// Server is the stand-in. User 1 is the administrator, who also owns every project.
type Server struct {
	*httptest.Server
	Admin string // the administrator's token

	mu     sync.Mutex
	tokens []*Tok
	users  int64
	// Before, when set, sees each request first; true means that it answered.
	Before func(w http.ResponseWriter, r *http.Request) bool
	seen   []string // methods and URLs
}

// New starts a server.
func New() *Server {
	s := &Server{users: 100}
	s.Admin = s.add(&Tok{Name: "admin", Scopes: []string{"api"}, User: 1}).Value
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

func (s *Server) add(t *Tok) *Tok {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	t.ID = int64(len(s.tokens) + 1)
	t.Value = "glpat-" + hex.EncodeToString(b)
	if t.family == 0 {
		t.family = t.ID
	}
	s.tokens = append(s.tokens, t)
	return t
}

// Token returns a copy of the token with this value or id.
func (s *Server) Token(valueOrID string) Tok {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		if t.Value == valueOrID || strconv.FormatInt(t.ID, 10) == valueOrID {
			return *t
		}
	}
	return Tok{}
}

// Active lists the live tokens except the administrator's.
func (s *Server) Active() []Tok {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Tok
	for _, t := range s.tokens[1:] {
		if !t.Revoked {
			out = append(out, *t)
		}
	}
	return out
}

// Values returns every token's value, for searches in logs and output.
func (s *Server) Values() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, t := range s.tokens {
		out = append(out, t.Value)
	}
	return out
}

// Requests returns the method and URL of every request.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

// Revoke does what a person does in the web interface.
func (s *Server) Revoke(id int64) { s.mu.Lock(); s.tokens[id-1].Revoked = true; s.mu.Unlock() }

// Use pretends that a token was used at a time.
func (s *Server) Use(id int64, at time.Time) {
	s.mu.Lock()
	s.tokens[id-1].LastUsed = &at
	s.mu.Unlock()
}

// Answer sets Before while requests may still be under way.
func (s *Server) Answer(f func(w http.ResponseWriter, r *http.Request) bool) {
	s.mu.Lock()
	s.Before = f
	s.mu.Unlock()
}

// LoseNextAnswer closes the connection after the next request with this
// method has done its work.
func (s *Server) LoseNextAnswer(method string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Before = func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method != method {
			return false
		}
		s.mu.Lock()
		s.Before = nil
		s.mu.Unlock()
		s.serve(httptest.NewRecorder(), r)
		panic(http.ErrAbortHandler)
	}
}

func (t *Tok) show(withValue bool) map[string]any {
	m := map[string]any{"id": t.ID, "name": t.Name, "description": t.Descr, "scopes": t.Scopes, "user_id": t.User,
		"revoked": t.Revoked, "active": !t.Revoked, "expires_at": t.Expires, "last_used_at": t.LastUsed}
	if withValue {
		m["token"] = t.Value
	}
	return m
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.seen = append(s.seen, r.Method+" "+r.URL.String())
	before := s.Before
	s.mu.Unlock()
	if before != nil && before(w, r) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		if v != nil {
			_ = json.NewEncoder(w).Encode(v)
		}
	}
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v4/")
	var me *Tok
	for _, t := range s.tokens {
		if t.Value == r.Header.Get("PRIVATE-TOKEN") {
			me = t
		}
	}
	if me == nil {
		reply(401, map[string]any{"message": "401 Unauthorized"})
		return
	}
	if me.Revoked {
		if path == "personal_access_tokens/self/rotate" {
			for _, t := range s.tokens { // reuse of a rotated token: the whole family goes
				if t.family == me.family {
					t.Revoked = true
				}
			}
		}
		reply(401, map[string]any{"error": "invalid_token", "error_description": "Token was revoked. You have to re-authorize from the user."})
		return
	}
	now := time.Now().UTC()
	if me.LastUsed == nil || now.Sub(*me.LastUsed) > time.Minute {
		me.LastUsed = &now
	}
	switch path {
	case "personal_access_tokens/self":
		reply(200, me.show(false))
		return
	case "personal_access_tokens/self/rotate":
		me.Revoked = true
		reply(200, s.add(&Tok{Name: me.Name, Scopes: me.Scopes, User: me.User, Project: me.Project, family: me.family,
			Expires: now.AddDate(0, 0, 7).Format("2006-01-02")}).show(true))
		return
	}
	if me.User != 1 {
		reply(403, map[string]any{"error": "insufficient_scope", "error_description": "The request requires higher privileges than provided by the access token.", "scope": "api read_api"})
		return
	}
	part := strings.Split(path, "/")
	project, user := "", int64(0)
	switch {
	case part[0] == "projects" && len(part) >= 3 && part[2] == "access_tokens":
		project, part = part[1], part[3:]
	case part[0] == "users" && len(part) == 3 && part[2] == "personal_access_tokens":
		user, _ = strconv.ParseInt(part[1], 10, 64)
		part = nil
	case part[0] == "personal_access_tokens":
		user, _ = strconv.ParseInt(r.URL.Query().Get("user_id"), 10, 64)
		part = part[1:]
	default:
		reply(404, map[string]any{"error": "404 Not Found"})
		return
	}
	switch {
	case len(part) == 1: // one token
		for _, t := range s.tokens {
			if strconv.FormatInt(t.ID, 10) != part[0] || t.Project != project {
				continue
			}
			if r.Method == http.MethodDelete {
				t.Revoked = true
				reply(204, nil)
			} else {
				reply(200, t.show(false))
			}
			return
		}
		reply(404, map[string]any{"message": "404 Access Token Not Found"})
	case r.Method == http.MethodGet:
		out := []any{}
		for _, t := range s.tokens {
			if t.Project == project && !t.Revoked && (user == 0 || t.User == user) {
				out = append(out, t.show(false))
			}
		}
		reply(200, out)
	case r.Method == http.MethodPost:
		var in struct {
			Name        string   `json:"name"`
			Description string   `json:"description"`
			Scopes      []string `json:"scopes"`
			Expires     string   `json:"expires_at"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Name == "" || len(in.Scopes) == 0 {
			reply(400, map[string]any{"error": "name is missing"})
			return
		}
		if end, err := time.Parse("2006-01-02", in.Expires); err != nil || !end.Before(now.AddDate(1, 0, -1)) {
			reply(400, map[string]any{"message": fmt.Sprintf("400 Bad request - Expiration date must be before %s", now.AddDate(1, 0, 0).Format("2006-01-02"))})
			return
		}
		if project != "" { // every project token gets a bot user of its own
			s.users++
			user = s.users
		}
		reply(201, s.add(&Tok{Name: in.Name, Descr: in.Description, Scopes: in.Scopes, User: user, Project: project, Expires: in.Expires}).show(true))
	}
}
