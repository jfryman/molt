// Package serve keeps an eye on every credential of a registry: it looks at the
// stored runs on every tick, checks every copy once a day, and offers what it
// knows as Prometheus metrics. It only reads. It starts no rotation, and it has
// no way to: all it gets of the run store is Peek.
package serve

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/jfryman/molt/internal/check"
	"github.com/jfryman/molt/internal/metrics"
	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/internal/rotation"
	"github.com/jfryman/molt/internal/runstate"
	"github.com/jfryman/molt/internal/wire"
)

const (
	// ProbeRetry is the pause after a check with probes found a problem. Asking
	// a provider about a dead value every few minutes can lock an account.
	ProbeRetry = time.Hour
	// checkLimit bounds one credential, so a store that hangs cannot hold up
	// the others for long.
	checkLimit = 2 * time.Minute
	// stuckAfter is how long the loop may be silent beyond a tick.
	stuckAfter = 2*checkLimit + time.Minute
)

// Runs is the part of the run store that serve may use.
type Runs interface {
	Peek(ctx context.Context, id string) (runstate.Record, error)
}

// Config of a Server. Every field but Verify is required.
type Config struct {
	RegistryPath string
	Every        time.Duration // look at the registry and the runs
	CheckEvery   time.Duration // read every copy
	Verify       bool          // also probe the live value at the provider
	Version      string
	Now          func() time.Time
	Log          io.Writer
	// OpenRuns returns the run store, or nil when the registry has none.
	OpenRuns func(*registry.Registry, *wire.Plugins) (Runs, error)
}

// Server watches one registry file. One goroutine calls Tick; Handler may be
// used by any number.
type Server struct {
	cfg Config

	// Only Tick and Close touch these.
	raw     []byte
	plugins *wire.Plugins
	runs    Runs
	said    map[string]string // last line logged per subject, so that a fault is logged once

	mu         sync.Mutex // guards what Handler reads
	reg        *registry.Registry
	registryOK bool
	creds      map[string]cred
	beat       time.Time // last sign of life of the loop
}

// cred is what is known about one credential. It is replaced, never changed.
type cred struct {
	rec      runstate.Record
	known    bool // rec was read at least once, or there is no run store
	readable bool // the last read of rec worked
	checked  time.Time
	result   check.Result
	next     time.Time // of the next check
	seen     string    // the run that the last check knew about
}

// New returns a server that has not looked at anything yet.
func New(cfg Config) *Server {
	return &Server{cfg: cfg, said: map[string]string{}, creds: map[string]cred{}, beat: cfg.Now()}
}

// Load reads the registry if the file changed. When the new one cannot be used,
// the last good one stays in force and molt_registry_ok is 0.
func (s *Server) Load(ctx context.Context) error {
	err := s.load(ctx)
	s.mu.Lock()
	s.registryOK = err == nil
	s.mu.Unlock()
	s.say("registry", err)
	return err
}

func (s *Server) load(ctx context.Context) error {
	raw, err := os.ReadFile(s.cfg.RegistryPath)
	if err != nil {
		return err
	}
	if s.plugins != nil && bytes.Equal(raw, s.raw) {
		return nil
	}
	reg, err := registry.Parse(raw)
	if err != nil {
		return err
	}
	p, err := wire.Build(reg, reg.IDs())
	if err != nil {
		return err
	}
	runs, err := s.cfg.OpenRuns(reg, p)
	if err != nil {
		return err // p has not logged in anywhere yet
	}
	s.Close(ctx)
	s.raw, s.plugins, s.runs = raw, p, runs

	// Every copy is looked at again, because anything may have changed. Until
	// then the old results stand, so that an alert does not blink.
	creds := map[string]cred{}
	for _, id := range reg.IDs() {
		c := s.creds[id]
		c.next = time.Time{}
		creds[id] = c
	}
	s.mu.Lock()
	s.reg, s.creds = reg, creds
	s.mu.Unlock()
	return nil
}

// Close gives back every login.
func (s *Server) Close(ctx context.Context) {
	if s.plugins == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_ = s.plugins.Close(ctx) // the tokens also end by themselves
}

// Tick looks at everything once and checks the copies that are due.
func (s *Server) Tick(ctx context.Context) {
	_ = s.Load(ctx) // logged, and visible in the metrics
	if s.reg == nil {
		return
	}
	for _, id := range s.reg.IDs() {
		c := s.look(ctx, id, s.creds[id])
		if ctx.Err() != nil {
			return // stopped on the way: what came back says nothing
		}
		s.mu.Lock()
		s.creds[id], s.beat = c, s.cfg.Now()
		s.mu.Unlock()
	}
	s.mu.Lock()
	s.beat = s.cfg.Now()
	s.mu.Unlock()
}

func (s *Server) look(ctx context.Context, id string, c cred) cred {
	ctx, cancel := context.WithTimeout(ctx, checkLimit)
	defer cancel()
	if s.runs == nil {
		c.rec, c.known, c.readable = runstate.Record{}, true, true
	} else {
		rec, err := s.runs.Peek(ctx, id)
		if c.readable = err == nil; c.readable {
			c.rec, c.known = rec, true
		}
		s.say(id+": the last run", err)
	}
	// Without the last run a rotated credential looks like drift.
	now, run := s.cfg.Now(), runKey(c.rec.Run)
	if !c.known || now.Before(c.next) && run == c.seen {
		return c
	}
	look := check.DriftOf
	if s.cfg.Verify {
		look = check.Verify
	}
	c.result = look(ctx, s.reg, s.plugins, id, c.rec.Run)
	c.checked, c.seen = s.cfg.Now(), run
	switch {
	case c.result.Bad() && s.cfg.Verify:
		c.next = now.Add(min(ProbeRetry, s.cfg.CheckEvery))
	case c.result.Bad() || c.result.Unknown():
		c.next = now // on the next tick
	default:
		c.next = now.Add(s.cfg.CheckEvery)
	}
	s.say(id, verdict(c.result))
	return c
}

// runKey changes whenever a run starts or moves on.
func runKey(r *rotation.Run) string {
	if r == nil {
		return ""
	}
	return r.ID + " " + string(r.State)
}

// verdict sums up a check for the log. It names copies, never values.
func verdict(r check.Result) error {
	var errs []error
	for _, c := range r.Copies {
		if c.Status.Bad() || c.Status == check.Unreadable {
			errs = append(errs, fmt.Errorf("%s is %s: %s", c.Ref, c.Status, c.Note))
		}
	}
	for _, p := range r.Problems {
		errs = append(errs, errors.New(p))
	}
	return errors.Join(errs...)
}

// say logs a fault when it is new or different, and when it is over.
func (s *Server) say(subject string, err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if s.said[subject] == msg {
		return
	}
	s.said[subject] = msg
	if msg == "" {
		msg = "fine again"
	}
	fmt.Fprintf(s.cfg.Log, "%s %s: %s\n", s.cfg.Now().UTC().Format(time.RFC3339), subject, msg)
}

// Run ticks until ctx ends.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(s.cfg.Every)
	defer t.Stop()
	for {
		s.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Handler serves /metrics and /healthz.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		var b bytes.Buffer
		_, _ = s.metrics().WriteTo(&b)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write(b.Bytes())
	})
	// Only a loop that stands still is unhealthy. A store that is away or a bad
	// registry is not cured by a restart, and the metrics tell about it.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		silent := s.cfg.Now().Sub(s.beat)
		s.mu.Unlock()
		if silent > s.cfg.Every+stuckAfter {
			http.Error(w, "the loop stands still", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	return mux
}

// metrics is made anew for each scrape, so that ages keep growing between ticks.
func (s *Server) metrics() *metrics.Set {
	s.mu.Lock()
	defer s.mu.Unlock()
	var m metrics.Set
	now := s.cfg.Now()
	m.Add("molt_build_info", "gauge", "Always 1; the version is in the label.", 1, metrics.Label{Name: "version", Value: s.cfg.Version})
	m.Add("molt_registry_ok", "gauge", "1 if the registry file in place is the one in force, 0 if it cannot be used.", b2f(s.registryOK))
	if s.reg == nil {
		return &m
	}
	for _, id := range s.reg.IDs() {
		c := s.creds[id]
		if s.reg.State != nil {
			m.Add("molt_rotation_runs_readable", "gauge", "1 if molt could read the stored run on the last tick.", b2f(c.readable), metrics.Label{Name: "credential", Value: id})
		}
		if !c.known {
			continue // the registry alone may give a rotated credential a wrong age
		}
		m.AddCredential(id, s.reg.Credentials[id], c.rec, now)
		if !c.checked.IsZero() {
			m.AddCheck(c.result, c.checked)
		}
	}
	return &m
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
