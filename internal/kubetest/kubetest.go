// Package kubetest is a small stand-in for a Kubernetes API server with
// External Secrets: one ExternalSecret and its Secret, one Deployment. The same
// consumers run against a real cluster in CI (scripts/kind-test.sh).
package kubetest

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Server holds ExternalSecret app/web-token -> Secret app/web-secret (key
// "token") and Deployment app/web, whose pods take the Secret at their start.
type Server struct {
	*httptest.Server
	TokenFile string

	mu sync.Mutex
	// Source is what the operator reads in a sync ("" = it fails).
	Source func() string
	// Broken: pods with this value do not get ready.
	Broken   string
	Down     int // answer this many requests with 503
	secret   string
	pods     string // value the pods started with
	ready    bool
	annot    map[string]string
	gen, obs int
	lag      int // looks until the pending change is through
	Syncs    int
	Restarts int
	Requests []string
}

// New starts a server on which everything has the value that source gives now.
func New(t testing.TB, source func() string) *Server {
	s := &Server{Source: source, annot: map[string]string{}, gen: 1, obs: 1, ready: true}
	s.secret = source()
	s.pods = s.secret
	s.TokenFile = filepath.Join(t.TempDir(), "kube-token")
	if err := os.WriteFile(s.TokenFile, []byte("demo-kube-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// Pods is the value the running pods started with, and if they are ready.
func (s *Server) Pods() (string, bool) { s.mu.Lock(); defer s.mu.Unlock(); return s.pods, s.ready }

// Count returns how many syncs and restarts were asked for.
func (s *Server) Count() (syncs, restarts int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Syncs, s.Restarts
}

// SetDown makes the next n requests fail with 503.
func (s *Server) SetDown(n int) { s.mu.Lock(); s.Down = n; s.mu.Unlock() }

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Requests = append(s.Requests, r.Method+" "+r.URL.String())
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	status := func(code int, reason string) {
		reply(code, map[string]any{"kind": "Status", "reason": reason, "code": code})
	}
	if s.Down > 0 {
		s.Down--
		status(503, "ServiceUnavailable")
		return
	}
	if r.Header.Get("Authorization") != "Bearer demo-kube-token" {
		status(401, "Unauthorized")
		return
	}
	var patch struct {
		Metadata struct{ Annotations map[string]string }
		Spec     struct {
			Template struct {
				Metadata struct{ Annotations map[string]string }
			}
		}
	}
	if r.Method == http.MethodPatch {
		if r.Header.Get("Content-Type") != "application/merge-patch+json" || json.NewDecoder(r.Body).Decode(&patch) != nil {
			status(415, "UnsupportedMediaType")
			return
		}
	}
	if s.lag > 0 {
		if s.lag--; s.lag == 0 && s.obs < s.gen { // the new pods take over
			s.obs, s.pods, s.ready = s.gen, s.secret, s.secret != s.Broken
		}
	}
	switch path := r.URL.Path; {
	case strings.HasSuffix(path, "/namespaces/app/externalsecrets/web-token"):
		if patch.Metadata.Annotations["force-sync"] != "" {
			s.Syncs++
			if v := s.Source(); v != "" {
				s.secret = v
			}
		}
		reply(200, map[string]any{"spec": map[string]any{"target": map[string]any{"name": "web-secret"}},
			"status": map[string]any{"conditions": []any{map[string]string{"type": "Ready", "status": "False", "reason": "SecretSyncedError"}}}})
	case path == "/api/v1/namespaces/app/secrets/web-secret":
		reply(200, map[string]any{"data": map[string]string{"token": base64.StdEncoding.EncodeToString([]byte(s.secret))}})
	case path == "/apis/apps/v1/namespaces/app/deployments/web":
		changed := false
		for k, v := range patch.Spec.Template.Metadata.Annotations {
			changed = changed || s.annot[k] != v
			s.annot[k] = v
		}
		if changed {
			s.gen++
			s.lag = 3
			s.Restarts++
		}
		avail := 2
		var cond []any
		if s.obs == s.gen && !s.ready {
			avail = 1
			cond = append(cond, map[string]string{"type": "Progressing", "status": "False", "reason": "ProgressDeadlineExceeded"})
		}
		reply(200, map[string]any{"metadata": map[string]any{"generation": s.gen},
			"spec":   map[string]any{"replicas": 2, "template": map[string]any{"metadata": map[string]any{"annotations": s.annot}}},
			"status": map[string]any{"observedGeneration": s.obs, "replicas": 2, "updatedReplicas": 2, "availableReplicas": avail, "conditions": cond}})
	case strings.Contains(path, "/namespaces/other/"):
		status(403, "Forbidden")
	default:
		status(404, "NotFound")
	}
}
