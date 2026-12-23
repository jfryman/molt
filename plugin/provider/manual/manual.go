// Package manual is the provider for anything without a plugin of its own: a
// person makes the new credential and removes the old one, molt does the rest.
// An optional HTTP probe tells whether a value works.
package manual

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jfryman/molt/plugin"
)

// Type is the registry's name for this provider.
const Type = "manual"

const placeholder = "{value}"

var configKeys = map[string]bool{
	"probe_url": true, "probe_method": true, "probe_header": true, "probe_basic_user": true,
	"probe_body": true, "probe_content_type": true, "probe_ok": true, "probe_rejected": true, "probe_expect": true,
	"probe_ca_file": true, "probe_allow_plaintext": true,
}

// Provider implements plugin.Provider and plugin.ProbeChecker.
type Provider struct {
	probe *httpProbe // nil = no probe
	// Wait between attempts when the endpoint gives no usable answer.
	Wait time.Duration
}

var (
	_ plugin.Provider     = (*Provider)(nil)
	_ plugin.ProbeChecker = (*Provider)(nil)
)

type httpProbe struct {
	hc           *http.Client
	url, method  string
	header, tmpl string // header name and its value with {value}
	basicUser    string
	body, ctype  string
	ok, rejected map[int]bool
	expect       string // the answer must hold this text
}

// New builds the provider from a registry entry's config.
func New(cfg map[string]string) (*Provider, error) {
	var unknown []string
	for k := range cfg {
		if !configKeys[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("%s: unknown config: %s", Type, strings.Join(unknown, ", "))
	}
	p := &Provider{Wait: 2 * time.Second}
	if cfg["probe_url"] == "" {
		if len(cfg) > 0 {
			return nil, fmt.Errorf("%s: probe settings without probe_url", Type)
		}
		return p, nil
	}
	h, err := newProbe(cfg)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Type, err)
	}
	p.probe = h
	return p, nil
}

func newProbe(cfg map[string]string) (*httpProbe, error) {
	u, err := url.Parse(cfg["probe_url"])
	if err != nil || u.Host == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("probe_url: want https://host/path")
	}
	if strings.Contains(cfg["probe_url"], placeholder) {
		return nil, errors.New("probe_url: never put the value in a URL, URLs end up in logs")
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme == "http" && cfg["probe_allow_plaintext"] != "true" &&
		u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, errors.New(`probe_url: plain http is only allowed to this machine (or set probe_allow_plaintext: "true")`)
	}
	h := &httpProbe{url: u.String(), method: strings.ToUpper(cfg["probe_method"]), basicUser: cfg["probe_basic_user"],
		expect: cfg["probe_expect"], body: cfg["probe_body"], ctype: cfg["probe_content_type"]}
	if h.method == "" {
		h.method = http.MethodGet
		if h.body != "" {
			h.method = http.MethodPost
		}
	}
	if h.body != "" && h.ctype == "" {
		h.ctype = "application/json"
	}
	head := cfg["probe_header"]
	if head == "" && h.basicUser == "" && h.body == "" {
		head = "Authorization: Bearer " + placeholder
	}
	if head != "" {
		name, tmpl, ok := strings.Cut(head, ":")
		if !ok {
			return nil, errors.New(`probe_header: want "Name: text {value}"`)
		}
		h.header, h.tmpl = strings.TrimSpace(name), strings.TrimSpace(tmpl)
	}
	if h.basicUser == "" && !strings.Contains(h.tmpl, placeholder) && !strings.Contains(h.body, placeholder) {
		return nil, errors.New("the probe never sends the value: put {value} in probe_header or probe_body, or set probe_basic_user")
	}
	if h.ok, err = codes(cfg["probe_ok"], "200"); err != nil {
		return nil, fmt.Errorf("probe_ok: %w", err)
	}
	if h.rejected, err = codes(cfg["probe_rejected"], "401,403"); err != nil {
		return nil, fmt.Errorf("probe_rejected: %w", err)
	}
	for c := range h.ok {
		if h.rejected[c] {
			return nil, fmt.Errorf("status %d is in both probe_ok and probe_rejected", c)
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if f := cfg["probe_ca_file"]; f != "" {
		pem, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("probe_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("probe_ca_file: no certificate found")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	h.hc = &http.Client{Transport: tr, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return h, nil
}

func codes(s, def string) (map[int]bool, error) {
	if s == "" {
		s = def
	}
	out := map[int]bool{}
	for _, f := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 100 || n > 599 {
			return nil, errors.New("want HTTP status codes, for example 200,204")
		}
		out[n] = true
	}
	return out, nil
}

func (h *httpProbe) try(ctx context.Context, value string) error {
	var body io.Reader
	if h.body != "" {
		v := value
		switch {
		case strings.Contains(h.ctype, "json"):
			b, _ := json.Marshal(value)
			v = string(b[1 : len(b)-1])
		case strings.Contains(h.ctype, "x-www-form-urlencoded"):
			v = url.QueryEscape(value)
		}
		body = strings.NewReader(strings.ReplaceAll(h.body, placeholder, v))
	}
	req, err := http.NewRequestWithContext(ctx, h.method, h.url, body)
	if err != nil {
		return errors.New("build probe request")
	}
	if h.ctype != "" {
		req.Header.Set("Content-Type", h.ctype)
	}
	if h.basicUser != "" {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(h.basicUser+":"+value)))
	}
	if h.header != "" {
		req.Header.Set(h.header, strings.ReplaceAll(h.tmpl, placeholder, value))
	}
	resp, err := h.hc.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", plugin.ErrUnavailable, err) // names the URL, which never holds the value
	}
	defer resp.Body.Close()
	switch {
	case h.ok[resp.StatusCode] && h.expect == "":
		return nil
	case h.ok[resp.StatusCode]:
		// The body is only compared, never shown: some servers repeat what they were sent.
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return fmt.Errorf("%w: reading the answer failed", plugin.ErrUnavailable)
		}
		if !strings.Contains(string(b), h.expect) {
			return fmt.Errorf("the value works, but the answer lacks probe_expect (does it belong to another account?): %w", plugin.ErrRejected)
		}
		return nil
	case h.rejected[resp.StatusCode]:
		return fmt.Errorf("HTTP %d: %w", resp.StatusCode, plugin.ErrRejected)
	}
	return fmt.Errorf("%w: HTTP %d is neither in probe_ok nor in probe_rejected", plugin.ErrUnavailable, resp.StatusCode)
}

// Capabilities implements plugin.Provider.
func (p *Provider) Capabilities() plugin.Capabilities {
	return plugin.Capabilities{Probe: p.probe != nil, TwoLive: true}
}

// Probe sends the value to the probe endpoint. An endpoint that gives no usable
// answer gets three attempts.
func (p *Provider) Probe(ctx context.Context, _ plugin.CredentialRef, value []byte) error {
	if p.probe == nil {
		return plugin.ErrUnsupported
	}
	var err error
	for i := 0; i < 3; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return fmt.Errorf("%w: %w", plugin.ErrUnavailable, ctx.Err())
			case <-time.After(p.Wait):
			}
		}
		if err = p.probe.try(ctx, string(value)); err == nil || !errors.Is(err, plugin.ErrUnavailable) {
			return err
		}
	}
	return err
}

// CheckProbe sends a made-up value, which must be rejected. A probe that
// accepts anything proves nothing.
func (p *Provider) CheckProbe(ctx context.Context, cred plugin.CredentialRef) error {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	err := p.Probe(ctx, cred, []byte("molt-made-up-"+hex.EncodeToString(b)))
	switch {
	case err == nil:
		return errors.New("the probe accepts a made-up value, so it proves nothing")
	case errors.Is(err, plugin.ErrRejected):
		return nil
	}
	return err
}

// Mint, Disable, Delete and LastUsed are a person's job here.
func (p *Provider) Mint(context.Context, plugin.CredentialRef) (plugin.Minted, error) {
	return plugin.Minted{}, plugin.ErrUnsupported
}

// Disable implements plugin.Provider.
func (p *Provider) Disable(context.Context, plugin.CredentialRef, string) error {
	return plugin.ErrUnsupported
}

// Delete implements plugin.Provider.
func (p *Provider) Delete(context.Context, plugin.CredentialRef, string) error {
	return plugin.ErrUnsupported
}

// LastUsed implements plugin.Provider.
func (p *Provider) LastUsed(context.Context, plugin.CredentialRef, string) (time.Time, bool, error) {
	return time.Time{}, false, nil
}
