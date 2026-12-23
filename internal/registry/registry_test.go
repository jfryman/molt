package registry

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExamplesValidate(t *testing.T) {
	files, _ := filepath.Glob("../../examples/*/registry.yaml")
	if len(files) < 2 {
		t.Fatalf("expected example registries, found %v", files)
	}
	for _, f := range files {
		if _, err := Load(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

const base = `
version: 1
stores:
  s: {type: openbao-kv2, config: {address: "https://x.example", mount: secret, auth: token, token_env: T}}
providers:
  p: {type: manual, watch_window: 7d, shape: 'x_[a-z]+'}
credentials:
  c:
    provider: p
    owner: me
    cadence: 30d
    fingerprint: {kind: sha256}
    copies: [{store: s, path: a, field: f}]
`

func TestDefaults(t *testing.T) {
	r, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	c := r.Credentials["c"]
	if c.Fingerprint.Len != 12 || time.Duration(c.Cadence) != 30*24*time.Hour {
		t.Fatalf("defaults: %+v", c)
	}
	if r.Providers["p"].ShapeRegexp().MatchString("x_abc!") {
		t.Fatal("shape not anchored")
	}
}

func TestRejects(t *testing.T) {
	cases := []struct{ name, old, new, want string }{
		{"value field", "owner: me", "owner: me\n    value: hunter2", "field value not found"},
		{"unknown provider", "provider: p", "provider: q", `"q" is not defined`},
		{"unknown store", "{store: s,", "{store: t,", `"t" is not defined`},
		{"sha256 on low entropy", "owner: me", "owner: me\n    entropy: low", "need hmac"},
		{"restricted auto", "owner: me", "owner: me\n    restricted: true\n    auto: true", "never auto"},
		{"bad fingerprint", "{kind: sha256}", "{kind: sha256, current: XYZ}", "lowercase hex"},
		{"md5", "{kind: sha256}", "{kind: md5}", "unknown"},
		{"no watch window", "watch_window: 7d, ", "", "watch_window: required"},
		{"unknown plugin", "type: manual", "type: nope", "unknown provider"},
		{"missing plugin config", "mount: secret, ", "", "config.mount: required"},
		{"bad duration", "cadence: 30d", "cadence: soon", "bad duration"},
		{"bad version", "version: 1", "version: 2", "version"},
		{"state in no store", "version: 1", "version: 1\nstate: {store: t, path: molt}", `state.store: "t"`},
		{"copy inside state", "version: 1", "version: 1\nstate: {store: s, path: a}", "molt's own"},
		{"provider needs config in the credential", "type: manual,", "type: gitlab-pat, config: {url: u},", "credentials.c.config.user_id: required by gitlab-pat"},
		{"ends before the next rotation", "type: manual,", `type: gitlab-pat, config: {url: u, lifetime_days: "35"},`, "end before the next rotation"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := strings.Replace(base, c.old, c.new, 1)
			if src == base {
				t.Fatalf("replacement %q did not apply", c.old)
			}
			_, err := Parse([]byte(src))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"7d": 7 * 24 * time.Hour, "36h": 36 * time.Hour, "90m": 90 * time.Minute} {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("%s: got %v %v", in, got, err)
		}
	}
	if _, err := ParseDuration("-3d"); err == nil {
		t.Error("negative days accepted")
	}
}
