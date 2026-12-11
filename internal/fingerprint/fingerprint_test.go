package fingerprint

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// The test values below are made up and carry no meaning anywhere.
const tok = "demo_t_0123456789abcdefABCDEF0123456789"

func TestCanonicalize(t *testing.T) {
	shape, err := CompileShape(`demo_[a-z]_[A-Za-z0-9]{32}`)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		in     string
		want   string
		reject string // substring of the reason, "" = accept
	}{
		{"plain", tok, tok, ""},
		{"trailing newline", tok + "\n", tok, ""},
		{"crlf and spaces", "  \t" + tok + "\r\n", tok, ""},
		{"trailing smart quote", tok + "’", "", "non-ASCII"},
		{"leading smart quote", "“" + tok, "", "non-ASCII"},
		{"nbsp inside", tok[:5] + " " + tok[5:], "", "non-ASCII"},
		{"inner space", tok[:5] + " " + tok[5:], "", "whitespace inside"},
		{"inner newline", tok[:5] + "\n" + tok[5:], "", "whitespace inside"},
		{"control byte", tok + "\x00", "", "control byte"},
		{"empty", " \n", "", "empty"},
		{"shape mismatch", "nope_" + tok, "", "shape"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Canonicalize([]byte(c.in), shape)
			if c.reject != "" {
				if !IsReject(err) || !strings.Contains(err.Error(), c.reject) {
					t.Fatalf("want rejection containing %q, got %v", c.reject, err)
				}
				if strings.Contains(err.Error(), "0123456789") {
					t.Fatalf("rejection leaks the value: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != c.want {
				t.Fatalf("got %q want %q", got, c.want)
			}
		})
	}
}

func TestShapeIsAnchored(t *testing.T) {
	shape, _ := CompileShape(`[a-z]{3}`)
	if _, err := Canonicalize([]byte("abcd"), shape); !IsReject(err) {
		t.Fatalf("unanchored match accepted: %v", err)
	}
}

func TestSHA256Prefix(t *testing.T) {
	a, _ := Canonicalize([]byte(tok+"\n"), nil)
	b, _ := Canonicalize([]byte(tok), nil)
	fa, err := SHA256Prefix(a, 12)
	if err != nil {
		t.Fatal(err)
	}
	fb, _ := SHA256Prefix(b, 12)
	if fa != fb {
		t.Fatalf("newline changed the fingerprint: %s vs %s", fa, fb)
	}
	sum := sha256.Sum256([]byte(tok))
	if want := "sha256:" + hex.EncodeToString(sum[:])[:12]; fa.String() != want {
		t.Fatalf("got %s want %s", fa, want)
	}
	if _, err := SHA256Prefix(a, 4); err == nil {
		t.Fatal("length 4 accepted")
	}
}

type fakeKeyed struct{ key []byte }

func (f fakeKeyed) HMAC(_ context.Context, data []byte) (string, error) {
	m := hmac.New(sha256.New, f.key)
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil)), nil
}

func TestHMACPrefix(t *testing.T) {
	ctx := context.Background()
	f1, err := HMACPrefix(ctx, fakeKeyed{[]byte("k1")}, []byte("hunter2"), 16)
	if err != nil {
		t.Fatal(err)
	}
	f2, _ := HMACPrefix(ctx, fakeKeyed{[]byte("k2")}, []byte("hunter2"), 16)
	if f1 == f2 || f1.Kind != HMAC || len(f1.Hex) != 16 {
		t.Fatalf("bad hmac fingerprints %s %s", f1, f2)
	}
	if _, err := HMACPrefix(ctx, nil, []byte("x"), 16); err == nil {
		t.Fatal("nil backend accepted")
	}
}

func TestSSHPublicKey(t *testing.T) {
	// Public key material only; generated for this test.
	line := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl demo"
	fp, err := SSHPublicKey(line)
	if err != nil {
		t.Fatal(err)
	}
	if fp.Kind != PubKey || len(fp.Hex) != 43 {
		t.Fatalf("unexpected %s", fp)
	}
	if _, err := SSHPublicKey("-----BEGIN OPENSSH PRIVATE KEY-----"); !IsReject(err) {
		t.Fatal("private key text accepted")
	}
}

func TestParse(t *testing.T) {
	f, err := Parse("hmac:0011")
	if err != nil || f.Kind != HMAC || f.Hex != "0011" {
		t.Fatalf("%v %v", f, err)
	}
	if _, err := Parse("md5:00"); err == nil {
		t.Fatal("md5 accepted")
	}
}
