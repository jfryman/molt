package openbao

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfryman/molt/internal/baotest"
	"github.com/jfryman/molt/plugin"
)

// Made-up values.
const (
	oldVal = "demo_t_OLDOLDOLDOLDOLDOLDOLDOLDOLDOLDOL"
	newVal = "demo_t_NEWNEWNEWNEWNEWNEWNEWNEWNEWNEWNE"
)

func tokenStore(t *testing.T, srv *baotest.Server, extra map[string]string) *Store {
	t.Helper()
	t.Setenv("TEST_STORE_TOKEN", srv.Token)
	cfg := map[string]string{"address": srv.Addr, "mount": "secret", "auth": "token", "token_env": "TEST_STORE_TOKEN"}
	for k, v := range extra {
		cfg[k] = v
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ref(path, field string) plugin.CopyRef {
	return plugin.CopyRef{Store: "s", Path: path, Field: field}
}

func TestKVReadWriteRollback(t *testing.T) {
	srv := baotest.Start(t)
	s := tokenStore(t, srv, nil)
	ctx := context.Background()
	srv.PutKV("app/a", map[string]any{"token": oldVal + "\n", "user": "bot", "port": 8443, "nested": map[string]any{"x": []any{1, "y"}}})

	got, err := s.Read(ctx, ref("app/a", "token"))
	if err != nil || string(got.Value) != oldVal+"\n" || got.Version != 1 {
		t.Fatalf("read: version %d, err %v", got.Version, err)
	}

	v, err := s.Write(ctx, "app/a", []string{"token"}, []byte(newVal), 1)
	if err != nil || v != 2 {
		t.Fatalf("write: version %d, err %v", v, err)
	}
	f, _ := srv.GetKV("app/a")
	if f["token"] != newVal || f["user"] != "bot" || f["port"] != float64(8443) || fmt.Sprint(f["nested"]) != "map[x:[1 y]]" {
		t.Fatal("write did not keep the other fields as they were")
	}

	// Someone else changes another field; a rollback must keep that change.
	f["user"] = "bot2"
	srv.PutKV("app/a", f)
	if _, err := s.Rollback(ctx, "app/a", []string{"token"}, 1, 2); !errors.Is(err, plugin.ErrCASConflict) {
		t.Fatalf("rollback over someone else's write: %v", err)
	}
	if v, err = s.Rollback(ctx, "app/a", []string{"token"}, 1, 3); err != nil || v != 4 {
		t.Fatalf("rollback: version %d, err %v", v, err)
	}
	f, _ = srv.GetKV("app/a")
	if f["token"] != oldVal+"\n" || f["user"] != "bot2" {
		t.Fatal("rollback did not restore exactly the named field")
	}
	if old, err := s.ReadVersion(ctx, ref("app/a", "token"), 2); err != nil || string(old.Value) != newVal || old.Version != 2 {
		t.Fatalf("read version 2: %v", err)
	}
}

func TestKVCheckAndSet(t *testing.T) {
	srv := baotest.Start(t)
	s := tokenStore(t, srv, nil)
	ctx := context.Background()

	if v, err := s.Write(ctx, "new/path", []string{"a", "b"}, []byte(oldVal), 0); err != nil || v != 1 {
		t.Fatalf("create: version %d, err %v", v, err)
	}
	if _, err := s.Write(ctx, "new/path", []string{"a"}, []byte(newVal), 0); !errors.Is(err, plugin.ErrCASConflict) {
		t.Fatalf("create over an existing path: %v", err)
	}
	if _, err := s.Write(ctx, "new/path", []string{"a"}, []byte(newVal), 7); !errors.Is(err, plugin.ErrCASConflict) {
		t.Fatalf("stale write: %v", err)
	}
	// The server's own check, for a write that lands between our read and write.
	if _, err := s.put(ctx, "new/path", map[string]string{"a": newVal}, 7); !errors.Is(err, plugin.ErrCASConflict) {
		t.Fatalf("server-side check-and-set: %v", err)
	}
	if f, v := srv.GetKV("new/path"); v != 1 || f["a"] != oldVal || f["b"] != oldVal {
		t.Fatal("a refused write changed something")
	}

	if _, err := s.Read(ctx, ref("nope", "a")); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("missing path: %v", err)
	}
	if _, err := s.Read(ctx, ref("new/path", "nope")); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("missing field: %v", err)
	}
	srv.API("DELETE", "secret/data/new/path", nil)
	if _, err := s.Read(ctx, ref("new/path", "a")); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("deleted version: %v", err)
	}
	if _, err := s.Write(ctx, "new/path", []string{"a"}, []byte(newVal), 1); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("write over a deleted version: %v", err)
	}
}

func TestKVMetadata(t *testing.T) {
	srv := baotest.Start(t)
	s := tokenStore(t, srv, nil)
	srv.API("POST", "secret/metadata/app/m", map[string]any{"max_versions": 5, "cas_required": true, "delete_version_after": "48h"})
	srv.API("POST", "secret/data/app/m", map[string]any{"options": map[string]any{"cas": 0}, "data": map[string]any{"a": oldVal}})
	m, err := s.Metadata(context.Background(), "app/m")
	if err != nil {
		t.Fatal(err)
	}
	if m.CurrentVersion != 1 || m.MaxVersions != 5 || !m.CASRequired || m.DeleteVersionAfter != 48*time.Hour || time.Since(m.UpdatedAt) > time.Minute {
		t.Fatalf("metadata %+v", m)
	}
	if v, err := s.Write(context.Background(), "app/m", []string{"a"}, []byte(newVal), 1); err != nil || v != 2 {
		t.Fatalf("write with cas_required: %d %v", v, err)
	}
	if _, err := s.Metadata(context.Background(), "nope"); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("missing path: %v", err)
	}
}

func TestTransitHMAC(t *testing.T) {
	srv := baotest.Start(t)
	srv.API("POST", "sys/mounts/transit", map[string]any{"type": "transit"})
	srv.API("POST", "transit/keys/molt-fp", map[string]any{})
	s := tokenStore(t, srv, map[string]string{"hmac_key": "molt-fp"})
	ctx := context.Background()
	a, err := s.HMAC(ctx, []byte("1234"))
	if err != nil || len(a) != 64 {
		t.Fatalf("hmac: %d chars, %v", len(a), err)
	}
	if plain := sha256.Sum256([]byte("1234")); a == fmt.Sprintf("%x", plain) {
		t.Fatal("hmac is not keyed")
	}
	srv.API("POST", "transit/keys/molt-fp/rotate", nil)
	if b, err := s.HMAC(ctx, []byte("1234")); err != nil || b != a {
		t.Fatalf("rotating the transit key changed the fingerprint (%v)", err)
	}
	if b, _ := s.HMAC(ctx, []byte("1235")); b == a {
		t.Fatal("different values, same hmac")
	}
	if _, err := tokenStore(t, srv, nil).HMAC(ctx, []byte("x")); err == nil {
		t.Fatal("hmac without a key")
	}
}

// The narrow policy a login gets in these tests: exactly what the store needs.
const narrow = `
path "secret/data/app/*"     { capabilities = ["read", "update"] }
path "secret/metadata/app/*" { capabilities = ["read"] }
`

func checkNarrow(t *testing.T, srv *baotest.Server, s *Store) {
	t.Helper()
	ctx := context.Background()
	srv.PutKV("app/a", map[string]any{"token": oldVal})
	srv.PutKV("other/a", map[string]any{"token": oldVal})
	if _, err := s.Write(ctx, "app/a", []string{"token"}, []byte(newVal), 1); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := s.Metadata(ctx, "app/a"); err != nil {
		t.Fatalf("metadata: %v", err)
	}
	_, err := s.Read(ctx, ref("other/a", "token"))
	if !errors.Is(err, plugin.ErrDenied) || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("read outside the policy: %v", err)
	}
	tok := s.c.token
	if err := s.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
	if code, _ := srv.Try("POST", "auth/token/lookup", map[string]any{"token": tok}); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("login token still works after Close: HTTP %d", code)
	}
}

func TestAppRoleLogin(t *testing.T) {
	srv := baotest.Start(t)
	srv.Policy("molt", narrow)
	srv.API("POST", "sys/auth/approle", map[string]any{"type": "approle"})
	srv.API("POST", "auth/approle/role/molt", map[string]any{"token_policies": "molt", "token_ttl": "60s"})
	roleID := srv.API("GET", "auth/approle/role/molt/role-id", nil)["role_id"].(string)
	secretID := srv.API("POST", "auth/approle/role/molt/secret-id", nil)["secret_id"].(string)
	file := filepath.Join(t.TempDir(), "secret-id")
	if err := os.WriteFile(file, []byte(secretID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]string{"address": srv.Addr, "mount": "secret", "auth": "approle", "role_id": roleID, "secret_id_file": file}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	checkNarrow(t, srv, s)

	// A token close to its end is replaced before it runs out.
	s, _ = New(cfg)
	now := time.Now()
	s.c.now = func() time.Time { return now }
	first, err := s.c.getToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(45 * time.Second)
	if second, err := s.c.getToken(context.Background()); err != nil || second == first {
		t.Fatalf("token not replaced after 2/3 of its life (%v)", err)
	}

	bad := "made-up-secret-id"
	if err := os.WriteFile(file, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _ = New(cfg)
	_, err = s.Read(context.Background(), ref("app/a", "token"))
	if err == nil || strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), "login (approle)") {
		t.Fatalf("bad secret_id: %v", err)
	}
}

func signJWT(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding
	c, _ := json.Marshal(claims)
	msg := enc.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + enc.EncodeToString(c)
	sum := sha256.Sum256([]byte(msg))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return msg + "." + enc.EncodeToString(sig)
}

func TestJWTLogin(t *testing.T) {
	srv := baotest.Start(t)
	srv.Policy("molt", narrow)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pub := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	srv.API("POST", "sys/auth/jwt", map[string]any{"type": "jwt"})
	srv.API("POST", "auth/jwt/config", map[string]any{"jwt_validation_pubkeys": []string{pub}})
	srv.API("POST", "auth/jwt/role/molt", map[string]any{"role_type": "jwt", "user_claim": "sub",
		"bound_audiences": []string{"openbao"}, "bound_subject": "system:serviceaccount:molt:molt", "token_policies": "molt", "token_ttl": "60s"})
	claims := map[string]any{"sub": "system:serviceaccount:molt:molt", "aud": "openbao", "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix()}
	file := filepath.Join(t.TempDir(), "jwt")
	if err := os.WriteFile(file, []byte(signJWT(t, key, claims)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]string{"address": srv.Addr, "mount": "secret", "auth": "jwt", "role": "molt", "jwt_file": file}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	checkNarrow(t, srv, s)

	claims["sub"] = "system:serviceaccount:molt:someone-else"
	bad := signJWT(t, key, claims)
	if err := os.WriteFile(file, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _ = New(cfg)
	if _, err := s.Read(context.Background(), ref("app/a", "token")); err == nil || strings.Contains(err.Error(), bad) {
		t.Fatalf("a JWT for another service account logged in, or leaked: %v", err)
	}
}

func TestDocs(t *testing.T) {
	srv := baotest.Start(t)
	s := tokenStore(t, srv, nil)
	ctx := context.Background()
	type doc struct{ N int }
	var d doc
	if v, err := s.GetDoc(ctx, "molt/x", &d); !errors.Is(err, plugin.ErrNotFound) || v != 0 {
		t.Fatalf("missing doc: %d %v", v, err)
	}
	if v, err := s.PutDoc(ctx, "molt/x", doc{1}, 0); err != nil || v != 1 {
		t.Fatalf("put: %d %v", v, err)
	}
	if _, err := s.PutDoc(ctx, "molt/x", doc{2}, 0); !errors.Is(err, plugin.ErrCASConflict) {
		t.Fatalf("second create: %v", err)
	}
	if v, err := s.GetDoc(ctx, "molt/x", &d); err != nil || v != 1 || d.N != 1 {
		t.Fatalf("get: %d %+v %v", v, d, err)
	}
	if err := s.DestroyDoc(ctx, "molt/x", 1); err != nil {
		t.Fatal(err)
	}
	if v, err := s.GetDoc(ctx, "molt/x", &d); !errors.Is(err, plugin.ErrNotFound) || v != 1 {
		t.Fatalf("after destroy: %d %v", v, err)
	}
	// A write and a delete from before the destroy that arrive late.
	if _, err := s.PutDoc(ctx, "molt/x", doc{3}, 0); !errors.Is(err, plugin.ErrCASConflict) {
		t.Fatalf("late write: %v", err)
	}
	if v, err := s.PutDoc(ctx, "molt/x", doc{4}, 1); err != nil || v != 2 {
		t.Fatalf("next: %d %v", v, err)
	}
	if err := s.DestroyDoc(ctx, "molt/x", 1); err != nil {
		t.Fatal(err)
	}
	if v, err := s.GetDoc(ctx, "molt/x", &d); err != nil || v != 2 || d.N != 4 {
		t.Fatalf("the late destroy hit the next document: %d %+v %v", v, d, err)
	}
}
