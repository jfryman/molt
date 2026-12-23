// Package refresh holds what molt's consumers share: waiting, config checks and
// the probe of a reader's own health address.
package refresh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/jfryman/molt/internal/httpclient"
	"github.com/jfryman/molt/plugin"
)

// Wait calls check until it says done, fails for good, or time is up. While
// check gets no answer it goes on; if that is still so at the end, the result
// is plugin.ErrUnavailable. what completes "after 2m0s ...".
func Wait(ctx context.Context, timeout, every time.Duration, what string, check func() (done bool, err error)) error {
	end := time.Now().Add(timeout)
	for {
		done, err := check()
		if done || err != nil && !errors.Is(err, plugin.ErrUnavailable) {
			return err
		}
		if time.Now().After(end) {
			if err != nil {
				return err
			}
			return fmt.Errorf("after %s %s", timeout, what)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", plugin.ErrUnavailable, ctx.Err())
		case <-time.After(every):
		}
	}
}

// Duration reads a duration from a config, with a default.
func Duration(cfg map[string]string, key string, def time.Duration) (time.Duration, error) {
	if cfg[key] == "" {
		return def, nil
	}
	d, err := time.ParseDuration(cfg[key])
	if err != nil || d <= 0 || d > time.Hour {
		return 0, fmt.Errorf("%s: want a duration up to 1h, for example 90s", key)
	}
	return d, nil
}

// CheckKeys refuses config keys that a consumer does not know.
func CheckKeys(cfg map[string]string, known ...string) error {
	var unknown []string
next:
	for k := range cfg {
		for _, w := range known {
			if k == w {
				continue next
			}
		}
		unknown = append(unknown, k)
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("unknown config: %s", strings.Join(unknown, ", "))
	}
	return nil
}

// ReaderProbe asks a reader's own health address (config probe_url) until it
// answers 2xx. No probe_url, no probe.
func ReaderProbe(ctx context.Context, cfg map[string]string, timeout, every time.Duration) error {
	if cfg["probe_url"] == "" {
		return nil
	}
	hc, err := httpclient.New(cfg["probe_ca_file"], 10*time.Second)
	if err != nil {
		return fmt.Errorf("probe_%w", err)
	}
	last := "no answer"
	err = Wait(ctx, timeout, every, "", func() (bool, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg["probe_url"], nil)
		if err != nil {
			return false, errors.New("probe_url: not a URL")
		}
		resp, err := hc.Do(req)
		if err != nil {
			last = "no answer"
			return false, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		last = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return resp.StatusCode/100 == 2, nil
	})
	if err != nil && ctx.Err() == nil && !strings.HasPrefix(err.Error(), "probe_url") {
		return fmt.Errorf("the reader's probe_url does not answer 2xx after %s (%s)", timeout, last)
	}
	return err
}
