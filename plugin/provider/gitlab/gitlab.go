// Package gitlab is the provider for GitLab access tokens: "gitlab-pat" (a
// user's personal access tokens) and "gitlab-project-token".
//
// It creates a new token next to the old one and revokes the old one later. It
// never calls GitLab's rotate API: that revokes the old token in the same
// moment, and calling it again with the old one (a retry after a lost answer)
// revokes the new one too, as GitLab takes it for a stolen token.
package gitlab

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jfryman/molt/internal/httpclient"
	"github.com/jfryman/molt/plugin"
)

// The registry's names for these providers.
const (
	TypePAT     = "gitlab-pat"
	TypeProject = "gitlab-project-token"
)

// DefaultLifetime is how long a new token is valid. GitLab refuses a year.
const DefaultLifetime = 360 * 24 * time.Hour

var configKeys = map[string]bool{
	"url": true, "ca_file": true, "allow_plaintext": true, "lifetime_days": true,
	"issuer_token_file": true, "issuer_token_env": true,
}

// Provider talks to one GitLab with one issuer token.
type Provider struct {
	typ, base string
	hc        *http.Client
	issuer    func() ([]byte, error)
	lifetime  time.Duration
	now       func() time.Time
	// Wait between attempts when GitLab gives no usable answer to a read.
	Wait time.Duration
}

var (
	_ plugin.Provider     = (*Provider)(nil)
	_ plugin.ProbeChecker = (*Provider)(nil)
	_ plugin.Identifier   = (*Provider)(nil)
)

// New builds the provider from a registry entry's config. It does not connect.
func New(typ string, cfg map[string]string) (*Provider, error) {
	var unknown []string
	for k := range cfg {
		if !configKeys[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("%s: unknown config: %s", typ, strings.Join(unknown, ", "))
	}
	p := &Provider{typ: typ, lifetime: DefaultLifetime, now: time.Now, Wait: 2 * time.Second}
	var err error
	if p.base, err = httpclient.CheckAddress("url", cfg["url"], cfg["allow_plaintext"] == "true"); err != nil {
		return nil, fmt.Errorf("%s: %w", typ, err)
	}
	if p.hc, err = httpclient.New(cfg["ca_file"], 30*time.Second); err != nil {
		return nil, fmt.Errorf("%s: %w", typ, err)
	}
	if p.issuer, err = httpclient.SecretFrom(cfg, "issuer_token"); err != nil {
		return nil, fmt.Errorf("%s: %w", typ, err)
	}
	if v := cfg["lifetime_days"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 364 {
			return nil, fmt.Errorf("%s: lifetime_days: want 1 to 364", typ)
		}
		p.lifetime = time.Duration(n) * 24 * time.Hour
	}
	return p, nil
}

// Capabilities implements plugin.Provider.
func (p *Provider) Capabilities() plugin.Capabilities {
	return plugin.Capabilities{Mint: true, Probe: true, Delete: true, LastUsed: true, TwoLive: true}
}

// token is what GitLab says about a token.
type token struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	UserID      int64   `json:"user_id"`
	Active      bool    `json:"active"`
	Revoked     bool    `json:"revoked"`
	ExpiresAt   string  `json:"expires_at"`
	LastUsedAt  lastUse `json:"last_used_at"`
	Value       string  `json:"token"`
}

// lastUse tells "never used" (null) from an answer that leaves the field out or
// fills it with something else. That is no reason to refuse the whole answer:
// the token can be revoked all the same.
type lastUse struct {
	said bool
	bad  bool
	at   *time.Time
}

// UnmarshalJSON implements json.Unmarshaler.
func (l *lastUse) UnmarshalJSON(b []byte) error {
	l.said = true
	l.bad = json.Unmarshal(b, &l.at) != nil
	return nil
}

type apiError struct {
	status int
	msg    string
	kind   error // nil: GitLab refused the request, nothing happened
}

func (e *apiError) Error() string {
	return strings.TrimSpace(fmt.Sprintf("HTTP %d %s", e.status, e.msg))
}
func (e *apiError) Unwrap() error { return e.kind }

// call makes one request with a token and decodes the answer.
func (p *Provider) call(ctx context.Context, method, path string, tok []byte, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return errors.New("encode request")
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+"/api/v4/"+path, body)
	if err != nil {
		return errors.New("build request")
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("PRIVATE-TOKEN", string(tok))
	resp, err := p.hc.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", plugin.ErrUnavailable, err) // names the URL, which never holds a token
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("%w: reading the answer failed", plugin.ErrUnavailable)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if out != nil && json.Unmarshal(b, out) != nil {
			return fmt.Errorf("%w: answer is not the expected JSON", plugin.ErrUnavailable)
		}
		return nil
	}
	e := &apiError{status: resp.StatusCode}
	var said struct {
		Message any    `json:"message"`
		Error   string `json:"error"`
		Descr   string `json:"error_description"`
	}
	ours := json.Unmarshal(b, &said) == nil && (said.Message != nil || said.Error != "")
	if ours {
		e.msg = said.Error + " " + said.Descr
		if said.Message != nil {
			e.msg = fmt.Sprint(said.Message)
		}
		if len(e.msg) > 200 || strings.Contains(e.msg, string(tok)) || strings.Contains(e.msg, "glpat-") {
			e.msg = "message withheld"
		}
	}
	switch {
	case !ours || e.status >= 500 || e.status == http.StatusTooManyRequests || e.status == http.StatusRequestTimeout || e.status < 400:
		// Also a proxy or a login page in front of GitLab.
		e.kind = plugin.ErrUnavailable
	case e.status == http.StatusUnauthorized:
		e.kind = plugin.ErrRejected
	case e.status == http.StatusNotFound:
		e.kind = plugin.ErrNotFound
	}
	return e
}

// ask is call for requests without side effects: three attempts.
func (p *Provider) ask(ctx context.Context, path string, tok []byte, out any) error {
	var err error
	for i := 0; i < 3; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return fmt.Errorf("%w: %w", plugin.ErrUnavailable, ctx.Err())
			case <-time.After(p.Wait):
			}
		}
		if err = p.call(ctx, http.MethodGet, path, tok, nil, out); !errors.Is(err, plugin.ErrUnavailable) {
			return err
		}
	}
	return err
}

// asIssuer runs f with the issuer token. A rejected issuer token says nothing
// about the credential, so it is not ErrRejected.
func (p *Provider) asIssuer(f func(tok []byte) error) error {
	tok, err := p.issuer()
	if err != nil {
		return fmt.Errorf("issuer token: %w", err)
	}
	defer clear(tok)
	if err := f(tok); errors.Is(err, plugin.ErrRejected) {
		return fmt.Errorf("GitLab does not accept the issuer token: %v", err)
	} else if err != nil {
		return err
	}
	return nil
}

// self is what GitLab says about the token that asks. Any scope will do.
func (p *Provider) self(ctx context.Context, value []byte) (token, error) {
	var t token
	err := p.ask(ctx, "personal_access_tokens/self", value, &t)
	if err == nil && t.ID == 0 {
		err = fmt.Errorf("%w: answer without a token id", plugin.ErrUnavailable)
	}
	return t, err
}

// Probe implements plugin.Provider.
func (p *Provider) Probe(ctx context.Context, cred plugin.CredentialRef, value []byte) error {
	t, err := p.self(ctx, value)
	if err != nil {
		return err
	}
	if !t.Active {
		return fmt.Errorf("GitLab says the token is not active: %w", plugin.ErrRejected)
	}
	if want := cred.Config["user_id"]; p.typ == TypePAT && want != strconv.FormatInt(t.UserID, 10) {
		return fmt.Errorf("the token works, but belongs to user %d and not %s: %w", t.UserID, want, plugin.ErrRejected)
	}
	return nil
}

// CheckProbe sends a made-up token, which must be rejected.
func (p *Provider) CheckProbe(ctx context.Context, _ plugin.CredentialRef) error {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	_, err := p.self(ctx, []byte("glpat-"+hex.EncodeToString(b)))
	switch {
	case err == nil:
		return errors.New("GitLab accepts a made-up token, so the probe proves nothing")
	case errors.Is(err, plugin.ErrRejected):
		return nil
	}
	return err
}

// Identify implements plugin.Identifier.
func (p *Provider) Identify(ctx context.Context, _ plugin.CredentialRef, value []byte) (string, error) {
	t, err := p.self(ctx, value)
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(t.ID, 10), nil
}

func (p *Provider) project(cred plugin.CredentialRef) string {
	return "projects/" + url.PathEscape(cred.Config["project"]) + "/access_tokens"
}

// one is the path of one token, for the issuer.
func (p *Provider) one(cred plugin.CredentialRef, id string) (string, error) {
	if _, err := strconv.ParseUint(id, 10, 63); err != nil {
		return "", fmt.Errorf("provider_id %q is not a GitLab token id", id)
	}
	if p.typ == TypeProject {
		return p.project(cred) + "/" + id, nil
	}
	return "personal_access_tokens/" + id, nil
}

// get looks a token up as the issuer. A token of another user is refused: for
// personal tokens the id alone would reach any user's token.
func (p *Provider) get(ctx context.Context, cred plugin.CredentialRef, id string) (token, error) {
	var t token
	path, err := p.one(cred, id)
	if err != nil {
		return t, err
	}
	err = p.asIssuer(func(tok []byte) error { return p.ask(ctx, path, tok, &t) })
	if err == nil && strconv.FormatInt(t.ID, 10) != id {
		err = fmt.Errorf("%w: asked about token %s, the answer is about something else", plugin.ErrUnavailable, id)
	}
	if err == nil && p.typ == TypePAT && strconv.FormatInt(t.UserID, 10) != cred.Config["user_id"] {
		err = fmt.Errorf("token %s belongs to user %d and not %s", id, t.UserID, cred.Config["user_id"])
	}
	return t, err
}

func marker(cred plugin.CredentialRef) string { return "molt run " + cred.RunID }

// Mint creates a token. Its description names the run, so when an answer got
// lost, the next try finds that token (nobody has its value) and revokes it.
func (p *Provider) Mint(ctx context.Context, cred plugin.CredentialRef) (plugin.Minted, error) {
	in := map[string]any{
		"name":        cred.Config["name"],
		"scopes":      strings.FieldsFunc(cred.Config["scopes"], func(r rune) bool { return r == ',' || r == ' ' }),
		"expires_at":  p.now().Add(p.lifetime).UTC().Format("2006-01-02"),
		"description": marker(cred),
	}
	path, list := p.project(cred), p.project(cred)+"?state=active&per_page=100"
	if p.typ == TypePAT {
		user := url.PathEscape(cred.Config["user_id"])
		path = "users/" + user + "/personal_access_tokens"
		list = "personal_access_tokens?state=active&per_page=100&user_id=" + user
	} else {
		level, err := strconv.Atoi(cred.Config["access_level"])
		if err != nil {
			return plugin.Minted{}, errors.New("access_level: want a number, for example 10 (guest) or 30 (developer)")
		}
		in["access_level"] = level
	}
	var t token
	err := p.asIssuer(func(tok []byte) error {
		var have []token
		if err := p.ask(ctx, list, tok, &have); err != nil {
			return fmt.Errorf("listing tokens: %w", err)
		}
		for _, old := range have {
			if cred.RunID != "" && old.Description == marker(cred) {
				one, err := p.one(cred, strconv.FormatInt(old.ID, 10))
				if err == nil {
					err = p.call(ctx, http.MethodDelete, one, tok, nil, nil)
				}
				if err != nil {
					return fmt.Errorf("revoking token %d of the first try: %w", old.ID, err)
				}
			}
		}
		return p.call(ctx, http.MethodPost, path, tok, in, &t)
	})
	if err != nil {
		return plugin.Minted{}, err
	}
	if t.Value == "" || t.ID == 0 {
		return plugin.Minted{}, fmt.Errorf("%w: GitLab's answer holds no token", plugin.ErrUnavailable)
	}
	return plugin.Minted{Value: []byte(t.Value), ProviderID: strconv.FormatInt(t.ID, 10)}, nil
}

// Delete revokes a token. Revoking it again changes nothing.
func (p *Provider) Delete(ctx context.Context, cred plugin.CredentialRef, id string) error {
	t, err := p.get(ctx, cred, id)
	if err != nil {
		return err
	}
	if t.Revoked {
		return nil
	}
	path, err := p.one(cred, id)
	if err != nil {
		return err
	}
	return p.asIssuer(func(tok []byte) error { return p.call(ctx, http.MethodDelete, path, tok, nil, nil) })
}

// Disable implements plugin.Provider. GitLab can only revoke.
func (p *Provider) Disable(context.Context, plugin.CredentialRef, string) error {
	return plugin.ErrUnsupported
}

// LastUsed implements plugin.Provider. GitLab updates the time only every few
// minutes, so a use right after the rotation shows up late.
func (p *Provider) LastUsed(ctx context.Context, cred plugin.CredentialRef, id string) (time.Time, bool, error) {
	t, err := p.get(ctx, cred, id)
	switch {
	case err != nil:
		return time.Time{}, false, err
	case !t.LastUsedAt.said:
		return time.Time{}, false, errors.New("GitLab's answer has no last_used_at")
	case t.LastUsedAt.bad:
		return time.Time{}, false, fmt.Errorf("%w: last_used_at in GitLab's answer is not a time", plugin.ErrUnavailable)
	case t.LastUsedAt.at == nil: // never used
		return time.Time{}, false, nil
	}
	return *t.LastUsedAt.at, true, nil
}
