// Package baotest starts a throwaway OpenBao dev server for integration tests.
// The server listens on this machine only, keeps everything in memory and dies
// with the test. Get the binary with scripts/get-openbao.sh.
package baotest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// Version is the OpenBao release the tests run against.
const Version = "2.7.4"

// Server is a running dev server.
type Server struct {
	t     testing.TB
	Addr  string
	Token string // root token of this throwaway server
	out   *syncBuffer
}

// Start runs a dev server, or skips the test when MOLT_TEST_BAO is not set.
// With MOLT_TEST_REQUIRE_BAO=1 (CI) a missing server is a failure instead.
func Start(t testing.TB) *Server {
	t.Helper()
	bin := os.Getenv("MOLT_TEST_BAO")
	if bin == "" {
		if os.Getenv("MOLT_TEST_REQUIRE_BAO") != "" {
			t.Fatal("MOLT_TEST_REQUIRE_BAO is set but MOLT_TEST_BAO is not")
		}
		t.Skip("set MOLT_TEST_BAO to a bao binary (scripts/get-openbao.sh) to run this test")
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	s := &Server{t: t, Token: "root-" + hex.EncodeToString(b)}
	for try := 0; try < 5; try++ {
		if s.start(bin) {
			return s
		}
	}
	t.Fatal("the OpenBao dev server did not start")
	return nil
}

func (s *Server) start(bin string) bool {
	port := FreePort(s.t)
	s.Addr = fmt.Sprintf("http://127.0.0.1:%d", port)
	home := s.t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "server", "-dev", "-dev-no-store-token",
		fmt.Sprintf("-dev-listen-address=127.0.0.1:%d", port))
	// A clean environment: no BAO_* or VAULT_* of the person running the tests.
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "BAO_DEV_ROOT_TOKEN_ID=" + s.Token}
	cmd.Dir = home
	var out syncBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	s.out = &out
	if err := cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	stop := func() { cancel(); <-exited }
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		select {
		case <-exited:
			cancel()
			return false // most likely the port was taken in between
		default:
		}
		if code, body := s.Try("GET", "sys/health", nil); code == 200 {
			var h struct{ Version string }
			_ = json.Unmarshal(body, &h)
			if h.Version != Version {
				stop()
				s.t.Fatalf("OpenBao is %s, the tests want %s", h.Version, Version)
			}
			// dev mode mounts secret/ as KV v2 a moment after it is healthy
			if code, _ := s.Try("GET", "secret/config", nil); code == 200 {
				s.t.Cleanup(stop)
				return true
			}
		}
	}
	stop()
	return false
}

// FreePort returns a port in 12000-29999 that was free a moment ago.
func FreePort(t testing.TB) int {
	for i := 0; i < 100; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(18000))
		if err != nil {
			t.Fatal(err)
		}
		port := 12000 + int(n.Int64())
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			l.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// Try makes a request as root and returns the status and body (0 = no answer).
func (s *Server) Try(method, path string, in any) (int, []byte) {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, s.Addr+"/v1/"+path, body)
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", s.Token)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return 0, nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// API makes a request as root and fails the test on an error. It returns the
// answer's "data" (or "auth" for logins).
func (s *Server) API(method, path string, in any) map[string]any {
	s.t.Helper()
	code, b := s.Try(method, path, in)
	if code < 200 || code > 299 {
		s.t.Fatalf("%s %s: HTTP %d: %s", method, path, code, b)
	}
	var r struct{ Data, Auth map[string]any }
	_ = json.Unmarshal(b, &r)
	if r.Auth != nil {
		return r.Auth
	}
	return r.Data
}

// PutKV writes fields to secret/<path> as someone else would (no check-and-set).
func (s *Server) PutKV(path string, fields map[string]any) {
	s.t.Helper()
	s.API("POST", "secret/data/"+path, map[string]any{"data": fields})
}

// GetKV returns the current fields and version of secret/<path>.
func (s *Server) GetKV(path string) (map[string]any, int) {
	s.t.Helper()
	d := s.API("GET", "secret/data/"+path, nil)
	f, _ := d["data"].(map[string]any)
	m, _ := d["metadata"].(map[string]any)
	v, _ := m["version"].(float64)
	return f, int(v)
}

// Gone reports whether no version of secret/<path> can be read any more.
func (s *Server) Gone(path string) bool {
	s.t.Helper()
	code, b := s.Try("GET", "secret/metadata/"+path, nil)
	var m struct {
		Data struct {
			Versions map[string]struct{ Destroyed bool }
		}
	}
	if code != 404 && (code != 200 || json.Unmarshal(b, &m) != nil) {
		s.t.Fatalf("metadata of %s: HTTP %d", path, code)
	}
	for _, v := range m.Data.Versions {
		if !v.Destroyed {
			return false
		}
	}
	return true
}

// Seal seals the server: every request then answers 503 until Unseal.
func (s *Server) Seal() {
	s.t.Helper()
	s.API("PUT", "sys/seal", nil)
}

// Unseal undoes Seal and waits until the secrets engines answer.
func (s *Server) Unseal() {
	s.t.Helper()
	_, rest, _ := strings.Cut(s.out.String(), "Unseal Key: ")
	key, _, _ := strings.Cut(rest, "\n")
	s.API("PUT", "sys/unseal", map[string]any{"key": strings.TrimSpace(key)})
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if code, _ := s.Try("GET", "secret/config", nil); code == 200 {
			return
		}
	}
	s.t.Fatal("still not answering after the unseal")
}

// syncBuffer collects the server's output while the test reads it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// Policy writes an ACL policy.
func (s *Server) Policy(name, hcl string) {
	s.t.Helper()
	s.API("PUT", "sys/policies/acl/"+name, map[string]any{"policy": hcl})
}
