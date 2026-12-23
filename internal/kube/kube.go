// Package kube is a small Kubernetes API client for the few calls molt's
// consumers make. Object contents never reach an error.
package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/jfryman/molt/internal/httpclient"
	"github.com/jfryman/molt/plugin"
)

const podDir = "/var/run/secrets/kubernetes.io/serviceaccount/"

// ConfigKeys are the connection settings a consumer entry may have. Without
// them molt uses its pod's service account.
var ConfigKeys = []string{"api_server", "token_file", "ca_file"}

// Client talks to one API server.
type Client struct {
	base  string
	token func() ([]byte, error)
	hc    *http.Client
}

// New builds a client from a consumer's config. It does not connect.
func New(cfg map[string]string) (*Client, error) {
	base, tokenFile, ca := cfg["api_server"], cfg["token_file"], cfg["ca_file"]
	if base == "" {
		host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if host == "" {
			return nil, errors.New("not in a pod: set api_server, token_file and ca_file")
		}
		base = "https://" + net.JoinHostPort(host, port)
		if ca == "" {
			ca = podDir + "ca.crt"
		}
	}
	if tokenFile == "" {
		tokenFile = podDir + "token"
	}
	base, err := httpclient.CheckAddress("api_server", base, false)
	if err != nil {
		return nil, err
	}
	hc, err := httpclient.New(ca, 30*time.Second)
	if err != nil {
		return nil, err
	}
	return &Client{base: base, token: httpclient.FromFile(tokenFile), hc: hc}, nil
}

var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

// Path joins an API path, for example Path("/apis/apps/v1", "ns", "deployments", "web").
func Path(group, namespace, resource, name string) (string, error) {
	if !nameRe.MatchString(namespace) || !nameRe.MatchString(name) || strings.Contains(namespace+name, "..") {
		return "", fmt.Errorf("bad name %q in namespace %q", name, namespace)
	}
	return group + "/namespaces/" + namespace + "/" + resource + "/" + name, nil
}

// Get reads an object into out.
func (c *Client) Get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

// MergePatch changes the fields in patch and nothing else.
func (c *Client) MergePatch(ctx context.Context, path string, patch, out any) error {
	return c.do(ctx, http.MethodPatch, path, patch, out)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	what := method + " " + path[strings.Index(path, "/namespaces/")+len("/namespaces/"):]
	tok, err := c.token()
	if err != nil {
		return fmt.Errorf("kubernetes token: %w", err)
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return errors.New("encode request")
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return errors.New("build request")
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/merge-patch+json")
	}
	req.Header.Set("Authorization", "Bearer "+string(tok))
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", plugin.ErrUnavailable, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return fmt.Errorf("%w: reading the answer failed", plugin.ErrUnavailable)
	}
	if resp.StatusCode == http.StatusOK {
		if json.Unmarshal(b, out) != nil {
			return fmt.Errorf("%w: %s: answer is not the expected JSON", plugin.ErrUnavailable, what)
		}
		return nil
	}
	var st struct{ Kind, Reason string }
	ours := json.Unmarshal(b, &st) == nil && st.Kind == "Status"
	switch code := resp.StatusCode; {
	case !ours, code >= 500, code == http.StatusTooManyRequests, code == http.StatusConflict:
		return fmt.Errorf("%w: %s: HTTP %d", plugin.ErrUnavailable, what, code)
	case code == http.StatusNotFound:
		return fmt.Errorf("%s: %w", what, plugin.ErrNotFound)
	default:
		return fmt.Errorf("%s: HTTP %d %s", what, code, st.Reason)
	}
}
