package regedit

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/molt/internal/registry"
)

const head = `# who owns what
version: 1
stores:
  s: {type: openbao-kv2, config: {address: "https://x.example", mount: m, auth: token, token_env: T}}
providers:
  p: {type: manual, watch_window: 7d}   # by hand
credentials:
  other:
    provider: p
    owner: me
    cadence: 30d
    fingerprint: {kind: sha256, current: 0a1b2c3d4e5f}
    copies: [{store: s, path: b, field: f}]
`

var change = Change{Current: "123456789012", Previous: "aaaabbbbcccc", ProviderID: "77", LastRotated: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}

func TestApply(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"flow": {`  c:
    provider: p
    owner: me   # she knows
    cadence: 30d
    provider_id: '5'
    last_rotated: 2026-01-01T00:00:00Z  # by hand
    fingerprint: {kind: sha256, current: aaaabbbbcccc, previous: unknown} # 12 hex
    copies: [{store: s, path: a, field: f}]
`, `-    provider_id: '5'
-    last_rotated: 2026-01-01T00:00:00Z  # by hand
-    fingerprint: {kind: sha256, current: aaaabbbbcccc, previous: unknown} # 12 hex
+    provider_id: '77'
+    last_rotated: 2027-01-02T03:04:05Z  # by hand
+    fingerprint: {kind: sha256, current: "123456789012", previous: "aaaabbbbcccc"} # 12 hex
`},
		"flow, nothing there yet": {`  c:
    provider: p
    owner: me
    cadence: 30d
    fingerprint: {kind: sha256}
    copies: [{store: s, path: a, field: f}]
`, `-    fingerprint: {kind: sha256}
+    last_rotated: 2027-01-02T03:04:05Z
+    provider_id: "77"
+    fingerprint: {kind: sha256, current: "123456789012", previous: "aaaabbbbcccc"}
`},
		"block": {`  c:
    provider: p
    owner: me
    cadence: 30d
    fingerprint:
      kind: sha256
      # the live one
      current: "aaaabbbbcccc"
    copies:
      - {store: s, path: a, field: f}
`, `-    fingerprint:
-      kind: sha256
-      # the live one
-      current: "aaaabbbbcccc"
+    last_rotated: 2027-01-02T03:04:05Z
+    provider_id: "77"
+    fingerprint:
+      previous: "aaaabbbbcccc"
+      kind: sha256
+      # the live one
+      current: "123456789012"
`},
	} {
		t.Run(name, func(t *testing.T) {
			src := []byte(head + c.in)
			out, err := Apply(src, "c", change)
			if err != nil {
				t.Fatal(err)
			}
			var got strings.Builder
			d := Diff("registry.yaml", src, out)
			for _, l := range strings.SplitAfter(d, "\n") {
				if (l != "" && (l[0] == '-' || l[0] == '+')) && !strings.HasPrefix(l, "---") && !strings.HasPrefix(l, "+++") {
					got.WriteString(l)
				}
			}
			if got.String() != c.want {
				t.Fatalf("got\n%s\nwant\n%s", got.String(), c.want)
			}
			applies(t, src, out, d)
			reg, err := registry.Parse(out)
			if err != nil || reg.Credentials["other"].Fingerprint.Current != "0a1b2c3d4e5f" || reg.Credentials["c"].Fingerprint.Current != change.Current {
				t.Fatalf("%v", err)
			}
		})
	}
}

// applies lets git check the diff.
func applies(t *testing.T, a, b []byte, diff string) {
	t.Helper()
	dir := t.TempDir()
	f := filepath.Join(dir, "registry.yaml")
	if err := os.WriteFile(f, a, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "apply", "-")
	cmd.Dir, cmd.Stdin = dir, strings.NewReader(diff)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git apply: %s\n%s", out, diff)
	}
	if got, _ := os.ReadFile(f); string(got) != string(b) {
		t.Fatal("the diff does not say what changed")
	}
}

// Two credentials share an anchor: changing one would change both.
func TestRefusesWhatItCannotDoSafely(t *testing.T) {
	for name, in := range map[string]string{
		"anchor": `  c:
    provider: p
    owner: me
    cadence: 30d
    fingerprint: &f {kind: sha256, current: aaaabbbbcccc}
    copies: [{store: s, path: a, field: f}]
  d:
    provider: p
    owner: me
    cadence: 30d
    fingerprint: *f
    copies: [{store: s, path: d, field: f}]
`,
		"alias": `  d:
    provider: p
    owner: me
    cadence: 30d
    fingerprint: &f {kind: sha256, current: aaaabbbbcccc}
    copies: [{store: s, path: d, field: f}]
  c:
    provider: p
    owner: me
    cadence: 30d
    fingerprint: *f
    copies: [{store: s, path: a, field: f}]
`,
		"escapes": `  c:
    provider: p
    owner: me
    cadence: 30d
    provider_id: "\x35"
    fingerprint: {kind: sha256, current: aaaabbbbcccc}
    copies: [{store: s, path: a, field: f}]
`,
	} {
		if out, err := Apply([]byte(head+in), "c", change); err == nil {
			t.Errorf("%s: changed it:\n%s", name, out)
		}
	}
	if _, err := Apply([]byte(head), "nope", change); err == nil {
		t.Error("unknown id accepted")
	}
}

func TestExamplesCanBeRecorded(t *testing.T) {
	files, _ := filepath.Glob("../../examples/*/registry.yaml")
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		reg, err := registry.Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range reg.IDs() {
			ch := change
			ch.Current, ch.Previous = strings.Repeat("1", max(8, reg.Credentials[id].Fingerprint.Len)), strings.Repeat("e", max(8, reg.Credentials[id].Fingerprint.Len))
			out, err := Apply(src, id, ch)
			if err != nil {
				t.Errorf("%s %s: %v", f, id, err)
				continue
			}
			applies(t, src, out, Diff("registry.yaml", src, out))
		}
	}
}
