// Package fingerprint computes short, comparable fingerprints of secret values
// without ever returning or logging the value itself.
//
// Every value goes through Canonicalize first. There is exactly one
// canonicaliser: the CLI, the rotation engine and the drift checker all call it,
// so two copies of the same secret always produce the same fingerprint.
package fingerprint

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Kind is the fingerprint algorithm recorded per credential in the registry.
type Kind string

const (
	// SHA256 is a plain, unkeyed sha256 prefix. Only for high-entropy values.
	SHA256 Kind = "sha256"
	// HMAC is a keyed HMAC computed by the secret store (for example a
	// non-exportable transit key). Required for low-entropy values.
	HMAC Kind = "hmac"
	// PubKey is the standard SHA256 fingerprint of an SSH public key.
	PubKey Kind = "pubkey"
)

// Default and allowed prefix lengths, in hex characters.
const (
	DefaultSHA256Len = 12
	DefaultHMACLen   = 16
	MinLen           = 8
	MaxLen           = 64
)

// RejectError explains why a value was not canonicalised. It never contains
// the value or any part of it.
type RejectError struct{ Reason string }

func (e *RejectError) Error() string { return "rejected: " + e.Reason }

// IsReject reports whether err is a canonicalisation rejection.
func IsReject(err error) bool {
	var r *RejectError
	return errors.As(err, &r)
}

func reject(format string, a ...any) error { return &RejectError{Reason: fmt.Sprintf(format, a...)} }

// Canonicalize returns the canonical form of a secret value:
//
//  1. leading and trailing ASCII whitespace (space, tab, CR, LF) is stripped;
//  2. the value must then be non-empty, pure printable ASCII, and contain no
//     whitespace (this rejects smart quotes, NBSP and pasted line breaks);
//  3. if shape is non-nil, the whole value must match it.
//
// Rejections are errors, never silent fixes: a secret that needs fixing is a
// secret that was copied wrong.
func Canonicalize(raw []byte, shape *regexp.Regexp) ([]byte, error) {
	v := trimASCIISpace(raw)
	if len(v) == 0 {
		return nil, reject("empty value")
	}
	for i, b := range v {
		switch {
		case b >= 0x80:
			return nil, reject("non-ASCII byte at offset %d (smart quote, NBSP or similar?)", i)
		case b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f':
			return nil, reject("whitespace inside the value at offset %d", i)
		case b < 0x20 || b == 0x7f:
			return nil, reject("control byte at offset %d", i)
		}
	}
	if shape != nil && !shape.Match(v) {
		return nil, reject("does not match the provider shape")
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

func trimASCIISpace(b []byte) []byte {
	isSpace := func(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }
	start, end := 0, len(b)
	for start < end && isSpace(b[start]) {
		start++
	}
	for end > start && isSpace(b[end-1]) {
		end--
	}
	return b[start:end]
}

// CompileShape compiles a provider shape and anchors it so that it must match
// the whole value.
func CompileShape(expr string) (*regexp.Regexp, error) {
	if expr == "" {
		return nil, nil
	}
	return regexp.Compile(`^(?:` + expr + `)$`)
}

// Fingerprint is a rendered fingerprint, for example "sha256:3f9a0c1d2e4b".
type Fingerprint struct {
	Kind Kind
	Hex  string
}

func (f Fingerprint) String() string { return string(f.Kind) + ":" + f.Hex }

// Parse reads "kind:hex".
func Parse(s string) (Fingerprint, error) {
	k, h, ok := strings.Cut(s, ":")
	if !ok {
		return Fingerprint{}, fmt.Errorf("fingerprint %q: want kind:hex", s)
	}
	switch Kind(k) {
	case SHA256, HMAC, PubKey:
	default:
		return Fingerprint{}, fmt.Errorf("fingerprint %q: unknown kind %q", s, k)
	}
	return Fingerprint{Kind: Kind(k), Hex: h}, nil
}

// SHA256Prefix fingerprints an already canonical value with the first n hex
// characters of its sha256.
func SHA256Prefix(canonical []byte, n int) (Fingerprint, error) {
	if err := checkLen(n); err != nil {
		return Fingerprint{}, err
	}
	sum := sha256.Sum256(canonical)
	return Fingerprint{Kind: SHA256, Hex: hex.EncodeToString(sum[:])[:n]}, nil
}

// Keyed computes a keyed HMAC. Implementations call the secret store (for
// example OpenBao/Vault transit/hmac with a non-exportable key) so that no
// process holds the key. The returned digest is lowercase hex.
type Keyed interface {
	HMAC(ctx context.Context, data []byte) (string, error)
}

// HMACPrefix fingerprints an already canonical value through a Keyed backend.
func HMACPrefix(ctx context.Context, k Keyed, canonical []byte, n int) (Fingerprint, error) {
	if err := checkLen(n); err != nil {
		return Fingerprint{}, err
	}
	if k == nil {
		return Fingerprint{}, errors.New("hmac fingerprint needs a keyed backend (secret store transit)")
	}
	h, err := k.HMAC(ctx, canonical)
	if err != nil {
		return Fingerprint{}, fmt.Errorf("hmac: %w", err)
	}
	h = strings.ToLower(h)
	if len(h) < n {
		return Fingerprint{}, fmt.Errorf("hmac: backend returned %d hex chars, need %d", len(h), n)
	}
	for _, c := range h[:n] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return Fingerprint{}, errors.New("hmac: backend did not return hex")
		}
	}
	return Fingerprint{Kind: HMAC, Hex: h[:n]}, nil
}

// Compute fingerprints a canonical value with the given kind.
func Compute(ctx context.Context, kind Kind, n int, k Keyed, canonical []byte) (Fingerprint, error) {
	switch kind {
	case SHA256:
		return SHA256Prefix(canonical, n)
	case HMAC:
		return HMACPrefix(ctx, k, canonical, n)
	}
	return Fingerprint{}, fmt.Errorf("molt cannot compute %q fingerprints from a stored value yet", kind)
}

// SSHPublicKey returns the OpenSSH SHA256 fingerprint of an authorized_keys
// style line ("ssh-ed25519 AAAA... comment"), as printed by ssh-keygen -lf.
// Key pairs are fingerprinted by their public half; private keys are never hashed.
func SSHPublicKey(line string) (Fingerprint, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "ssh-") && !strings.HasPrefix(fields[0], "ecdsa-") {
		return Fingerprint{}, reject("not an SSH public key line")
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return Fingerprint{}, reject("SSH public key is not base64")
	}
	sum := sha256.Sum256(blob)
	return Fingerprint{Kind: PubKey, Hex: base64.RawStdEncoding.EncodeToString(sum[:])}, nil
}

func checkLen(n int) error {
	if n < MinLen || n > MaxLen {
		return fmt.Errorf("fingerprint length %d out of range [%d,%d]", n, MinLen, MaxLen)
	}
	return nil
}
