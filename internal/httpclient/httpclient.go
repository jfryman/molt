// Package httpclient holds what molt's HTTP plugins share: a client that never
// sends a credential to where a redirect points, and a check of addresses.
package httpclient

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// New returns a client. caFile may be empty: the system's CAs.
func New(caFile string, timeout time.Duration) (*http.Client, error) {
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
		Timeout:   timeout,
		// Go would send custom token headers to wherever a redirect points.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// CheckAddress refuses plain HTTP to anything but this machine, and returns
// the address without a slash at the end. what names the setting in errors.
func CheckAddress(what, addr string, plaintextOK bool) (string, error) {
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return "", errors.New(what + ": want https://host[:port]")
	}
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(u.Hostname())
		if !plaintextOK && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New(what + `: plain http is only allowed to this machine (or set allow_plaintext: "true")`)
		}
	default:
		return "", errors.New(what + ": want https://host[:port]")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// SecretFrom returns a reader for a secret that the config names as
// <what>_file or <what>_env. It reads again at every call, because files are
// replaced when a secret changes.
func SecretFrom(cfg map[string]string, what string) (func() ([]byte, error), error) {
	file, env := cfg[what+"_file"], cfg[what+"_env"]
	switch {
	case (file == "") == (env == ""):
		return nil, fmt.Errorf("needs one of %s_file or %s_env", what, what)
	case file != "":
		return FromFile(file), nil
	}
	return func() ([]byte, error) {
		v := strings.TrimSpace(os.Getenv(env))
		if v == "" {
			return nil, fmt.Errorf("environment variable %s is empty", env)
		}
		return []byte(v), nil
	}, nil
}

// FromFile reads a secret from a file, without whitespace around it.
func FromFile(path string) func() ([]byte, error) {
	return func() ([]byte, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if b = []byte(strings.TrimSpace(string(b))); len(b) == 0 {
			return nil, fmt.Errorf("%s is empty", path)
		}
		return b, nil
	}
}
