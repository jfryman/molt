package openbao

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jfryman/molt/plugin"
)

const (
	defaultTimeout = 30 * time.Second
	maxResponse    = 4 << 20
	k8sTokenFile   = "/var/run/secrets/kubernetes.io/serviceaccount/token"
)

// client is a small HTTP client for the few API calls molt makes. Request
// bodies and tokens never reach an error; server messages do only when they
// are one of the known phrases below.
type client struct {
	base      string
	namespace string
	hc        *http.Client
	auth      auth
	now       func() time.Time

	mu       sync.Mutex
	token    string
	loggedIn bool      // token came from a login, so Close revokes it
	renewAt  time.Time // log in again from here on
	expireAt time.Time
}

// auth describes how to get a token.
type auth struct {
	method string // kubernetes-jwt, jwt, approle, token
	mount  string
	role   string
	roleID string
	secret func() ([]byte, error) // jwt, secret_id or token
}

func newHTTPClient(caFile string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_file: no certificate found")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{
		Transport: tr,
		Timeout:   defaultTimeout,
		// Go would send the token header to wherever a redirect points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// checkAddress refuses plain HTTP to anything but this machine.
func checkAddress(addr string, plaintextOK bool) (string, error) {
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return "", errors.New("address: want https://host[:port]")
	}
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(u.Hostname())
		if !plaintextOK && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New(`address: plain http is only allowed to this machine (or set allow_plaintext: "true")`)
		}
	default:
		return "", errors.New("address: want https://host[:port]")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// apiPath joins and escapes path parts; parts may contain slashes.
func apiPath(parts ...string) (string, error) {
	var out []string
	for _, p := range parts {
		for _, seg := range strings.Split(p, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return "", fmt.Errorf("bad path %q", p)
			}
			out = append(out, url.PathEscape(seg))
		}
	}
	return strings.Join(out, "/"), nil
}

// known server messages that are safe and useful to repeat.
var known = []string{
	"check-and-set parameter did not match the current version",
	"check-and-set parameter required for this call",
	"permission denied",
	"no handler for route",
	"Vault is sealed",
	"OpenBao is sealed",
	"invalid role or secret ID",
	"invalid role ID",
	"invalid secret id",
	"role could not be found",
	"encryption key not found",
	"signing key not found",
	"error validating token",
	"claim does not match any associated bound claim values",
	"invalid audience",
	"source address",
}

type apiError struct {
	status int
	msg    string
	kind   error
}

func (e *apiError) Error() string {
	if e.msg == "" {
		return fmt.Sprintf("HTTP %d", e.status)
	}
	return fmt.Sprintf("HTTP %d: %s", e.status, e.msg)
}
func (e *apiError) Unwrap() error { return e.kind }

func classify(status int, body []byte) *apiError {
	e := &apiError{status: status}
	var r struct {
		Errors []string        `json:"errors"`
		Data   json.RawMessage `json:"data"`
	}
	// The server answers every error with one of these two. Anything else is a
	// load balancer or a proxy, and its "404" or "403" says nothing about a secret.
	ours := json.Unmarshal(body, &r) == nil && (r.Errors != nil || r.Data != nil)
	all := strings.Join(r.Errors, "; ")
	for _, k := range known {
		if strings.Contains(strings.ToLower(all), strings.ToLower(k)) {
			e.msg = k
			break
		}
	}
	if e.msg == "" && all != "" {
		e.msg = "message withheld"
	}
	switch {
	case !ours && status >= 400 && status < 500:
		e.kind, e.msg = plugin.ErrUnavailable, "not an answer of the secret store (a proxy in front of it?)"
	case status == http.StatusNotFound:
		e.kind = plugin.ErrNotFound
	case status == http.StatusBadRequest && e.msg == known[0]:
		e.kind = plugin.ErrCASConflict
	case status >= 300 && status < 400:
		e.kind, e.msg = plugin.ErrUnavailable, "redirect refused; set address to the active node"
	// 412: a performance standby is behind. 429: rate limit. 472/473: standby.
	case status >= 500 || status == 412 || status == 429 || status == 472 || status == 473 || status == http.StatusRequestTimeout:
		e.kind = plugin.ErrUnavailable
	default:
		e.kind = plugin.ErrDenied
	}
	return e
}

// raw makes one request. On an HTTP error it still returns the body, for the
// one caller (reading a deleted version) that needs it.
func (c *client) raw(ctx context.Context, method, path, token string, in any) ([]byte, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, errors.New("encode request")
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/v1/"+path, body)
	if err != nil {
		return nil, errors.New("build request")
	}
	req.Header.Set("X-Vault-Request", "true")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, fmt.Errorf("%w: %w", plugin.ErrUnavailable, cerr)
		}
		return nil, fmt.Errorf("%w: %v", plugin.ErrUnavailable, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("%w: reading the answer failed", plugin.ErrUnavailable)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return b, classify(resp.StatusCode, b)
	}
	return b, nil
}

// do makes an authenticated request and decodes the answer into out.
func (c *client) do(ctx context.Context, method, path string, in, out any) ([]byte, error) {
	tok, err := c.getToken(ctx)
	if err != nil {
		return nil, err
	}
	b, err := c.raw(ctx, method, path, tok, in)
	if errors.Is(err, plugin.ErrDenied) && c.forget(tok) {
		// Refused, so nothing happened. The login may have ended early (revoked,
		// or this machine slept): with a new one, the answer is about the request.
		if tok, err = c.getToken(ctx); err != nil {
			return nil, err
		}
		b, err = c.raw(ctx, method, path, tok, in)
	}
	if err != nil {
		return b, err
	}
	if out != nil {
		if json.Unmarshal(b, out) != nil {
			return nil, fmt.Errorf("%w: answer is not the expected JSON", plugin.ErrUnavailable)
		}
	}
	return b, nil
}

// forget drops a token this client logged in for, and reports if it did.
func (c *client) forget(tok string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loggedIn {
		return false
	}
	if c.token == tok {
		c.token = ""
	}
	return true
}

func (c *client) getToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.token != "" && (c.renewAt.IsZero() || now.Before(c.renewAt)) {
		return c.token, nil
	}
	err := c.login(ctx)
	if err != nil && c.token != "" && now.Before(c.expireAt) {
		return c.token, nil // the old token still works; try again next call
	}
	if err != nil {
		return "", fmt.Errorf("login (%s): %w", c.auth.method, err)
	}
	return c.token, nil
}

func (c *client) login(ctx context.Context) error {
	secret, err := c.auth.secret()
	if err != nil {
		return err
	}
	if c.auth.method == "token" {
		c.token = string(secret)
		return nil
	}
	in := map[string]string{"role": c.auth.role, "jwt": string(secret)}
	if c.auth.method == "approle" {
		in = map[string]string{"role_id": c.auth.roleID, "secret_id": string(secret)}
	}
	p, err := apiPath("auth", c.auth.mount, "login")
	if err != nil {
		return err
	}
	b, err := c.raw(ctx, http.MethodPost, p, "", in)
	if err != nil {
		return err
	}
	var r struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if json.Unmarshal(b, &r) != nil || r.Auth.ClientToken == "" {
		return errors.New("login answer holds no token")
	}
	c.token, c.loggedIn = r.Auth.ClientToken, true
	c.renewAt, c.expireAt = time.Time{}, time.Time{}
	if r.Auth.LeaseDuration > 0 {
		ttl := time.Duration(r.Auth.LeaseDuration) * time.Second
		c.renewAt, c.expireAt = c.now().Add(ttl*2/3), c.now().Add(ttl)
	}
	return nil
}

// close revokes a token this client logged in for.
func (c *client) close(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loggedIn || c.token == "" {
		return nil
	}
	_, err := c.raw(ctx, http.MethodPost, "auth/token/revoke-self", c.token, nil)
	c.token, c.loggedIn = "", false
	return err
}
