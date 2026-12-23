package openbao

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jfryman/molt/plugin"
)

func TestConfigErrors(t *testing.T) {
	good := map[string]string{"address": "https://store.example.test", "mount": "secret", "auth": "token", "token_env": "X"}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		k, v, want string
	}{
		"plain http to a remote host": {"address", "http://store.example.test", "plain http"},
		"no scheme":                   {"address", "store.example.test", "want https"},
		"credentials in the address":  {"address", "https://u:p@store.example.test", "want https"},
		"dot path":                    {"mount", "../sys", "bad path"},
		"unknown key":                 {"token", "x", "unknown config: token"},
		"unknown auth":                {"auth", "ldap", "auth: want"},
		"no auth":                     {"auth", "", "auth: want"},
		"approle without role_id":     {"auth", "approle", "needs role_id"},
		"both sources":                {"token_file", "/x", "one of token_file or token_env"},
		"key version":                 {"hmac_key_version", "0", "hmac_key_version"},
	} {
		cfg := map[string]string{}
		for k, v := range good {
			cfg[k] = v
		}
		cfg[c.k] = c.v
		if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want %q, got %v", name, c.want, err)
		}
	}
	good["address"], good["allow_plaintext"] = "http://store.example.test", "true"
	if _, err := New(good); err != nil {
		t.Error(err)
	}
}

// A server that misbehaves: it echoes the request, redirects, or breaks.
func TestErrorsNeverCarryValues(t *testing.T) {
	const secret = "demo_t_SECRETSECRETSECRETSECRET"
	t.Setenv("TEST_STORE_TOKEN", secret)
	var elsewhere bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere = true }))
	defer other.Close()
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		want error
	}{
		"echo": {func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"errors":["bad token ` + r.Header.Get("X-Vault-Token") + `"]}`))
		}, plugin.ErrDenied},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		}, plugin.ErrUnavailable},
		"sealed": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(503)
			_, _ = w.Write([]byte(`{"errors":["Vault is sealed"]}`))
		}, plugin.ErrUnavailable},
		"garbage": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(secret)) }, plugin.ErrUnavailable},
		"hangup":  {func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, plugin.ErrUnavailable},
	} {
		srv := httptest.NewServer(c.h)
		s, err := New(map[string]string{"address": srv.URL, "mount": "secret", "auth": "token", "token_env": "TEST_STORE_TOKEN"})
		if err != nil {
			t.Fatal(err)
		}
		for _, err := range []error{
			func() error { _, err := s.Read(context.Background(), ref("a", "b")); return err }(),
			func() error {
				_, err := s.put(context.Background(), "a", map[string]string{"b": secret}, 1)
				return err
			}(),
			func() error { _, err := s.HMAC(context.Background(), []byte(secret)); return err }(),
		} {
			if err == nil || strings.Contains(err.Error(), "SECRETSECRET") {
				t.Errorf("%s: %v", name, err)
			}
		}
		if _, err := s.Read(context.Background(), ref("a", "b")); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", name, c.want, err)
		}
		srv.Close()
	}
	if elsewhere {
		t.Error("followed a redirect with the token")
	}
}
