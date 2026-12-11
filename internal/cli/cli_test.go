package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

// Made-up value for tests.
const tok = "dnsimple_u_0123456789abcdefABCDEF0123456789"

func run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Run(args, Env{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb,
		Now: func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }})
	return code, out.String(), errb.String()
}

func want12(v string) string { s := sha256.Sum256([]byte(v)); return hex.EncodeToString(s[:])[:12] }

func TestFingerprintStripsTrailingNewline(t *testing.T) {
	code, out, errs := run(t, tok+"\n", "fingerprint", "--stdin")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if want := "fp=sha256:" + want12(tok) + " len=43 shape=none:unchecked\n"; out != want {
		t.Fatalf("got %q want %q", out, want)
	}
	_, out2, _ := run(t, tok, "fingerprint", "--stdin")
	if out2 != out {
		t.Fatalf("newline changed the result: %q vs %q", out, out2)
	}
}

func TestFingerprintRejectsTrailingSmartQuote(t *testing.T) {
	code, out, errs := run(t, tok+"\u2019\n", "fingerprint", "--stdin")
	if code != ExitRejected {
		t.Fatalf("exit %d, want %d", code, ExitRejected)
	}
	if out != "" || !strings.HasPrefix(errs, "rejected: non-ASCII") {
		t.Fatalf("stdout %q stderr %q", out, errs)
	}
	if strings.Contains(errs, "0123456789") {
		t.Fatal("rejection printed part of the value")
	}
}

func TestFingerprintShapeFromRegistry(t *testing.T) {
	reg := "../../examples/homelab/registry.yaml"
	code, out, errs := run(t, tok, "fingerprint", "--stdin", "--registry", reg, "--provider", "dns")
	if code != ExitOK || !strings.Contains(out, "shape=dns:ok") {
		t.Fatalf("exit %d out %q err %q", code, out, errs)
	}
	code, _, errs = run(t, "other_value_that_is_not_dns_shaped", "fingerprint", "--stdin", "--registry", reg, "--provider", "dns")
	if code != ExitRejected || !strings.Contains(errs, "shape") {
		t.Fatalf("exit %d err %q", code, errs)
	}
}

func TestFingerprintNeverFromArgv(t *testing.T) {
	if code, _, _ := run(t, "", "fingerprint", tok); code != ExitUsage {
		t.Fatalf("accepted a value on argv: exit %d", code)
	}
	if code, _, _ := run(t, tok, "fingerprint"); code != ExitUsage {
		t.Fatalf("ran without --stdin: exit %d", code)
	}
}

func TestFingerprintLookup(t *testing.T) {
	code, out, _ := run(t, tok, "fingerprint", "--stdin", "--registry", "../../examples/homelab/registry.yaml", "--lookup")
	if code != ExitOK || !strings.Contains(out, "match=none") {
		t.Fatalf("exit %d out %q", code, out)
	}
}

func TestPlan(t *testing.T) {
	code, out, errs := run(t, "", "plan", "--registry", "../../examples/homelab/registry.yaml")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	lines := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			lines[f[0]] = l
		}
	}
	checks := map[string][]string{
		"dns-account-token":   {"ok", "auto", "human", "yes", "human"},
		"renovate-token":      {"overdue", "api", "no"},
		"deploy-bot-token":    {"ok", "api"},
		"backup-readonly-key": {"due", "report-only"},
		"break-glass-admin":   {"restricted"},
	}
	for id, wants := range checks {
		l, ok := lines[id]
		if !ok {
			t.Fatalf("no plan line for %s:\n%s", id, out)
		}
		for _, w := range wants {
			if !strings.Contains(l, w) {
				t.Errorf("%s: missing %q in %q", id, w, l)
			}
		}
	}
	if !strings.Contains(out, "Dry run") {
		t.Fatal("plan does not say it is a dry run")
	}
}

func TestPlanBadRegistry(t *testing.T) {
	if code, _, _ := run(t, "", "plan", "--registry", "does-not-exist.yaml"); code != ExitError {
		t.Fatalf("exit %d", code)
	}
}

func TestNotYet(t *testing.T) {
	for _, c := range []string{"rotate", "drift", "verify", "serve"} {
		if code, _, _ := run(t, "", c); code != ExitNotYet {
			t.Errorf("%s: exit %d", c, code)
		}
	}
}
