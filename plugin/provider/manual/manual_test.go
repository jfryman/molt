package manual

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/molt/plugin"
)

const good, bad = `demo_"\&=_GOODGOODGOOD`, "demo_BADBADBAD"

func probe(t *testing.T, cfg map[string]string, v string) error {
	t.Helper()
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.Wait = time.Millisecond
	return p.Probe(context.Background(), plugin.CredentialRef{}, []byte(v))
}

func TestProbeKinds(t *testing.T) {
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:"+good))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ok := false
		switch r.URL.Path {
		case "/bearer":
			ok = r.Header.Get("Authorization") == "Bearer "+good
		case "/header":
			ok = r.Header.Get("X-Key") == "k="+good
		case "/basic":
			ok = r.Header.Get("Authorization") == basic
		case "/json":
			var in map[string]string
			ok = r.Method == "POST" && json.Unmarshal(b, &in) == nil && in["id"] == "x" && in["secret"] == good
		case "/form":
			r.Body = io.NopCloser(strings.NewReader(string(b)))
			ok = r.FormValue("p") == good
		}
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	for name, cfg := range map[string]map[string]string{
		"/bearer": {},
		"/header": {"probe_header": "X-Key: k={value}"},
		"/basic":  {"probe_basic_user": "admin"},
		"/json":   {"probe_body": `{"id":"x","secret":"{value}"}`},
		"/form":   {"probe_body": "p={value}", "probe_content_type": "application/x-www-form-urlencoded"},
	} {
		cfg["probe_url"], cfg["probe_rejected"] = srv.URL+name, "400"
		if err := probe(t, cfg, good); err != nil {
			t.Errorf("%s: good value: %v", name, err)
		}
		if err := probe(t, cfg, bad); !errors.Is(err, plugin.ErrRejected) || strings.Contains(err.Error(), "BADBAD") {
			t.Errorf("%s: bad value: %v", name, err)
		}
	}
}

func TestProbeDontKnowIsNotRejected(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n++; n < 3 {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()
	if err := probe(t, map[string]string{"probe_url": srv.URL}, good); err != nil || n != 3 {
		t.Fatalf("want success on attempt 3, got %v after %d", err, n)
	}
	n = -100
	err := probe(t, map[string]string{"probe_url": srv.URL}, good)
	if !errors.Is(err, plugin.ErrUnavailable) || errors.Is(err, plugin.ErrRejected) {
		t.Fatalf("a broken endpoint: %v", err)
	}
}

func TestCheckProbe(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer srv.Close()
	p, err := New(map[string]string{"probe_url": srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckProbe(context.Background(), plugin.CredentialRef{}); err == nil || !strings.Contains(err.Error(), "proves nothing") {
		t.Fatalf("a probe that accepts anything passed: %v", err)
	}
	status = http.StatusUnauthorized
	if err := p.CheckProbe(context.Background(), plugin.CredentialRef{}); err != nil {
		t.Fatal(err)
	}
}

// A valid value of another account is not this credential.
func TestProbeExpect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who := map[string]string{"Bearer " + good: "deploy-bot", "Bearer " + bad: "someone-else"}[r.Header.Get("Authorization")]
		_, _ = io.WriteString(w, `{"name":"`+who+`","you_sent":"`+r.Header.Get("Authorization")+`"}`)
	}))
	defer srv.Close()
	cfg := map[string]string{"probe_url": srv.URL, "probe_expect": `"name":"deploy-bot"`}
	if err := probe(t, cfg, good); err != nil {
		t.Fatal(err)
	}
	if err := probe(t, cfg, bad); !errors.Is(err, plugin.ErrRejected) || !strings.Contains(err.Error(), "another account") || strings.Contains(err.Error(), "BADBAD") {
		t.Fatalf("another account's value: %v", err)
	}
}

func TestConfigErrors(t *testing.T) {
	const u = "https://api.example.test/me"
	for name, c := range map[string]struct {
		cfg  map[string]string
		want string
	}{
		"value in the URL": {map[string]string{"probe_url": u + "?t={value}"}, "never put the value in a URL"},
		"plain http":       {map[string]string{"probe_url": "http://api.example.test"}, "plain http"},
		"value never sent": {map[string]string{"probe_url": u, "probe_header": "X-Key: abc"}, "never sends the value"},
		"no url":           {map[string]string{"probe_method": "GET"}, "without probe_url"},
		"unknown key":      {map[string]string{"prob_url": u}, "unknown config: prob_url"},
		"bad code":         {map[string]string{"probe_url": u, "probe_ok": "yes"}, "status codes"},
		"same code twice":  {map[string]string{"probe_url": u, "probe_ok": "200,401"}, "both"},
	} {
		if _, err := New(c.cfg); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, err)
		}
	}
	p, err := New(nil)
	if err != nil || p.Capabilities().Probe {
		t.Fatalf("no config: %v", err)
	}
}
