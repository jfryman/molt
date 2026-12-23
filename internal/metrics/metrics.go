// Package metrics renders molt's metrics in the Prometheus text format, for
// node_exporter's textfile collector or any other scraper of files.
package metrics

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jfryman/molt/internal/check"
	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/internal/rotation"
	"github.com/jfryman/molt/internal/runstate"
)

type family struct {
	help, typ string
	samples   []string
}

// Set collects samples by metric name.
type Set struct{ m map[string]*family }

// Label is one name and value.
type Label struct{ Name, Value string }

var escaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// Add records one sample.
func (s *Set) Add(name, typ, help string, v float64, labels ...Label) {
	if s.m == nil {
		s.m = map[string]*family{}
	}
	f := s.m[name]
	if f == nil {
		f = &family{help: help, typ: typ}
		s.m[name] = f
	}
	var ls []string
	for _, l := range labels {
		ls = append(ls, l.Name+`="`+escaper.Replace(l.Value)+`"`)
	}
	line := name
	if len(ls) > 0 {
		line += "{" + strings.Join(ls, ",") + "}"
	}
	f.samples = append(f.samples, line+" "+strconv.FormatFloat(v, 'f', -1, 64))
}

// WriteTo renders every family, sorted by name.
func (s *Set) WriteTo(w io.Writer) (int64, error) {
	var names []string
	for n := range s.m {
		names = append(names, n)
	}
	sort.Strings(names)
	var total int64
	for _, n := range names {
		f := s.m[n]
		k, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s\n", n, f.help, n, f.typ, strings.Join(f.samples, "\n"))
		total += int64(k)
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// WriteFile replaces path in one step, so a scraper never sees half a file.
func (s *Set) WriteFile(path string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".molt-metrics-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	if _, err = s.WriteTo(tmp); err == nil {
		err = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// AddCredential adds age, cadence and due time, and what the stored runs say.
func (s *Set) AddCredential(id string, c *registry.Credential, rec runstate.Record, now time.Time) {
	l := []Label{{"credential", id}, {"provider", c.Provider}}
	s.Add("molt_rotation_cadence_seconds", "gauge", "Configured time between rotations.", time.Duration(c.Cadence).Seconds(), l...)
	if t := check.LastRotated(c, rec.Run); !t.IsZero() {
		s.Add("molt_rotation_age_seconds", "gauge", "Time since the last rotation.", now.Sub(t).Seconds(), l...)
		s.Add("molt_rotation_due_timestamp_seconds", "gauge", "When the next rotation is due.",
			float64(t.Add(time.Duration(c.Cadence)).Unix()), l...)
	}
	cred := Label{"credential", id}
	if rec.Run != nil {
		s.Add("molt_rotation_state", "gauge", "1 for the state of the last run.", 1, cred, Label{"state", string(rec.Run.State)})
	}
	for _, o := range []rotation.State{rotation.Done, rotation.RolledBack, rotation.Hold, rotation.Broken, rotation.Failed} {
		if rec.Run != nil {
			s.Add("molt_rotation_runs_total", "counter", "Finished runs by outcome.", float64(rec.Totals[o]), cred, Label{"outcome", string(o)})
		}
	}
	if !rec.LastSuccess.IsZero() {
		s.Add("molt_rotation_last_success_timestamp_seconds", "gauge", "When a run last ended done.", float64(rec.LastSuccess.Unix()), cred)
	}
}

// AddCheck adds the outcome of a drift check or a verify.
func (s *Set) AddCheck(r check.Result, now time.Time) {
	for _, c := range r.Copies {
		l := []Label{{"credential", r.ID}, {"copy", c.Ref.String()}}
		read := c.Status != check.Unreadable
		s.Add("molt_rotation_copy_checked", "gauge", "1 if molt could look at this copy, 0 if not (then there is no drift sample).", b2f(read), l...)
		if read {
			s.Add("molt_rotation_drift", "gauge", "1 if this copy is missing, malformed or has another value than expected.", b2f(c.Status.Bad()), l...)
		}
	}
	if r.Probe == "ok" || r.Probe == "rejected" {
		s.Add("molt_rotation_probe_ok", "gauge", "1 if the provider accepts the live value, 0 if it rejects it.", b2f(r.Probe == "ok"), Label{"credential", r.ID})
	}
	s.Add("molt_rotation_checked_timestamp_seconds", "gauge", "When this credential was last checked.", float64(now.Unix()), Label{"credential", r.ID})
}
