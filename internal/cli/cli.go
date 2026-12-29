// Package cli implements the molt command line. Run is the whole program, so
// tests drive it with in-memory stdin/stdout.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/jfryman/molt/internal/fingerprint"
	"github.com/jfryman/molt/internal/registry"
)

// Version is set at build time with -ldflags.
var Version = "dev"

// Exit codes.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitRejected = 2
	// 3 was "not implemented yet"
	ExitProblem = 4
	ExitBusy    = 5
	ExitBroken  = 6
	ExitUsage   = 64
)

// OverdueGrace is how long after its due date a credential counts as overdue.
const OverdueGrace = 7 * 24 * time.Hour

// maxSecret bounds what fingerprint reads from stdin.
const maxSecret = 64 * 1024

const usage = `molt: rotate static credentials next to your secret store.

Usage:
  molt fingerprint --stdin [--shape REGEX | --registry FILE --provider NAME] [--len N] [--lookup]
  molt plan --registry FILE [--now RFC3339]
  molt drift --registry FILE [--metrics-file FILE] [ID...]
  molt verify --registry FILE [--metrics-file FILE] [ID...]
  molt rotate ID --registry FILE [--paste] [--discard-staged]
  molt resume --registry FILE [ID...]
  molt approve ID --registry FILE [--skip-watch [--even-if-used --reason "WHY"]]
  molt rollback ID --registry FILE
  molt status --registry FILE [--metrics-file FILE] [ID...]
  molt record ID --registry FILE [--write | --push REMOTE [--base BRANCH] [--merge-request]]
  molt serve --registry FILE [--listen ADDR] [--every 5m] [--check-every 24h] [--verify]
  molt version

fingerprint reads the value from stdin only (never argv), prints its
fingerprint, length and shape verdict, and never prints the value.

drift reads every stored copy and names the ones that differ. verify does the
same and also asks the provider whether the live value works. Both only read.

rotate starts a run and takes it as far as it can go alone. When a person has to
make the new credential, --paste reads it from stdin (hidden on a terminal).
resume carries on: after a crash, when a watch window ends, or when you removed
an old credential. approve allows removing the old credential after the watch
window (--skip-watch: now, after a leak). It refuses while the provider shows
that somebody still uses the old one. After a leak that may be the thief: with
--even-if-used and a --reason it goes all the same, once the new one is proven to
work, also when the run has already ended in hold. The run records who and why.
rollback goes back to the old value while that is possible. status shows runs
and the next step. These commands write one JSON line per step to
--event-log FILE ("-" for stderr).

record brings the registry up to date after a rotation: fingerprints, date and
the provider's id, nothing else. It shows the change, makes it (--write), or
pushes it to a git remote as a branch, with a merge request on GitLab.

serve stays up and only reads: ages and runs every few minutes, every copy once
a day (--verify: the provider too). It offers them as Prometheus metrics on
/metrics and starts no rotation.

MOLT_REGISTRY can name the registry file instead of --registry.

Exit codes: 0 ok or waiting, 1 error or could not check, 2 value rejected, 4 a
problem was found or the run did not succeed, 5 busy: another molt or an open
run, 6 broken: a consumer may be down, 64 usage.
`

// Env is the process environment Run works against.
type Env struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	Now    func() time.Time
	Ctx    context.Context // cancelled on SIGINT/SIGTERM; default Background

	// For tests: called at the engine's kill points, and the lock's lifetime.
	hook    func(point string)
	lockTTL time.Duration
}

// Run executes molt with args (without the program name) and returns the exit code.
func Run(args []string, env Env) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.Ctx == nil {
		env.Ctx = context.Background()
	}
	if len(args) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return ExitUsage
	}
	switch args[0] {
	case "fingerprint", "fp":
		return cmdFingerprint(args[1:], env)
	case "plan":
		return cmdPlan(args[1:], env)
	case "drift", "verify":
		return cmdCheck(args[0], args[1:], env)
	case "rotate", "resume", "approve", "rollback":
		return cmdRun(args[0], args[1:], env)
	case "status":
		return cmdStatus(args[1:], env)
	case "record":
		return cmdRecord(args[1:], env)
	case "serve":
		return cmdServe(args[1:], env)
	case "version", "--version":
		fmt.Fprintln(env.Stdout, "molt", Version)
		return ExitOK
	case "help", "-h", "--help":
		fmt.Fprint(env.Stdout, usage)
		return ExitOK
	}
	fmt.Fprintf(env.Stderr, "molt: unknown command\n\n%s", usage)
	return ExitUsage
}

// parse parses flags without ever repeating an argument: package flag would
// print a value someone typed after the wrong flag.
func parse(fs *flag.FlagSet, args []string, env Env) bool {
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(env.Stdout, usage)
		return false
	}
	if f := fs.Lookup("registry"); f != nil && f.Value.String() == "" {
		_ = f.Value.Set(os.Getenv("MOLT_REGISTRY"))
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "molt %s: bad arguments (not repeated here in case one is a secret); see molt help\n", fs.Name())
		return false
	}
	return true
}

func cmdFingerprint(args []string, env Env) int {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	stdin := fs.Bool("stdin", false, "read the value from stdin (required)")
	shapeExpr := fs.String("shape", "", "regex the whole value must match")
	regPath := fs.String("registry", "", "registry file (for --provider and --lookup)")
	provName := fs.String("provider", "", "take the shape from this registry provider")
	n := fs.Int("len", fingerprint.DefaultSHA256Len, "hex characters to keep")
	lookup := fs.Bool("lookup", false, "look the fingerprint up in the registry (current and previous)")
	if !parse(fs, args, env) {
		return ExitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(env.Stderr, "molt fingerprint: values are never taken from arguments; use --stdin")
		return ExitUsage
	}
	if !*stdin {
		fmt.Fprintln(env.Stderr, "molt fingerprint: --stdin is required")
		return ExitUsage
	}

	var reg *registry.Registry
	if *regPath != "" {
		r, err := registry.Load(*regPath)
		if err != nil {
			fmt.Fprintln(env.Stderr, err)
			return ExitError
		}
		reg = r
	}
	if (*provName != "" || *lookup) && reg == nil {
		fmt.Fprintln(env.Stderr, "molt fingerprint: --provider and --lookup need --registry")
		return ExitUsage
	}

	var shape *regexp.Regexp
	shapeName := "none"
	switch {
	case *provName != "" && *shapeExpr != "":
		fmt.Fprintln(env.Stderr, "molt fingerprint: use --shape or --provider, not both")
		return ExitUsage
	case *provName != "":
		p, ok := reg.Providers[*provName]
		if !ok {
			fmt.Fprintf(env.Stderr, "molt fingerprint: no provider %q in the registry\n", *provName)
			return ExitUsage
		}
		shape, shapeName = p.ShapeRegexp(), *provName
		if shape == nil {
			shapeName = "none"
		}
	case *shapeExpr != "":
		re, err := fingerprint.CompileShape(*shapeExpr)
		if err != nil {
			fmt.Fprintln(env.Stderr, "molt fingerprint: bad --shape:", err)
			return ExitUsage
		}
		shape, shapeName = re, "custom"
	}

	raw, err := readSecret(env)
	if err != nil {
		fmt.Fprintln(env.Stderr, "molt fingerprint:", err)
		return ExitError
	}
	canon, err := fingerprint.Canonicalize(raw, shape)
	clear(raw)
	if err != nil {
		fmt.Fprintln(env.Stderr, err) // "rejected: <reason>", never the value
		return ExitRejected
	}
	fp, err := fingerprint.SHA256Prefix(canon, *n)
	length := len(canon)
	clear(canon)
	if err != nil {
		fmt.Fprintln(env.Stderr, "molt fingerprint:", err)
		return ExitUsage
	}
	verdict := "ok"
	if shape == nil {
		verdict = "unchecked"
	}
	fmt.Fprintf(env.Stdout, "fp=%s len=%d shape=%s:%s\n", fp, length, shapeName, verdict)
	if *lookup {
		fmt.Fprintln(env.Stdout, "match="+lookupFP(reg, fp))
	}
	return ExitOK
}

// readSecret reads from stdin. On a terminal it turns echo off and reads one
// line; otherwise it reads everything (bounded).
// A signal ends the wait, with the terminal as it was.
func readSecret(env Env) ([]byte, error) {
	type result struct {
		b   []byte
		err error
	}
	restore := func() {}
	if f, ok := env.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		if st, err := term.GetState(int(f.Fd())); err == nil {
			restore = func() { _ = term.Restore(int(f.Fd()), st) }
		}
	}
	got := make(chan result, 1)
	go func() { b, err := readStdin(env); got <- result{b, err} }()
	select {
	case r := <-got:
		return r.b, r.err
	case <-env.Ctx.Done():
		restore()
		return nil, errors.New("interrupted while waiting for the value")
	}
}

func readStdin(env Env) ([]byte, error) {
	if f, ok := env.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(env.Stderr, "paste the value, then Enter (not echoed): ")
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(env.Stderr)
		return b, err
	}
	b, err := io.ReadAll(io.LimitReader(env.Stdin, maxSecret+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSecret {
		return nil, errors.New("input larger than 64 KiB; not a credential")
	}
	return b, nil
}

// lookupFP compares against sha256 fingerprints recorded in the registry,
// shortening the computed one to each entry's length.
func lookupFP(reg *registry.Registry, fp fingerprint.Fingerprint) string {
	var hits []string
	for _, id := range reg.IDs() {
		c := reg.Credentials[id]
		if c.Fingerprint.Kind != fingerprint.SHA256 {
			continue
		}
		for _, slot := range []struct{ name, v string }{{"current", c.Fingerprint.Current}, {"previous", c.Fingerprint.Previous}} {
			if slot.v != "" && len(slot.v) <= len(fp.Hex) && fp.Hex[:len(slot.v)] == slot.v {
				hits = append(hits, id+"("+slot.name+")")
			} else if slot.v != "" && len(slot.v) > len(fp.Hex) && strings.HasPrefix(slot.v, fp.Hex) {
				hits = append(hits, id+"("+slot.name+", prefix only: rerun with a longer --len)")
			}
		}
	}
	if len(hits) == 0 {
		return "none"
	}
	return strings.Join(hits, ",")
}

// PlanRow is one line of `molt plan`.
type PlanRow struct {
	ID, Provider, Type, Age, Cadence, Status, Mode, Mint, Probe, Rollback, Delete string
}

func cmdPlan(args []string, env Env) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	regPath := fs.String("registry", "", "registry file (required)")
	nowStr := fs.String("now", "", "evaluate as of this RFC3339 time (default: now)")
	if !parse(fs, args, env) {
		return ExitUsage
	}
	if *regPath == "" {
		fmt.Fprintln(env.Stderr, "molt plan: --registry is required")
		return ExitUsage
	}
	now := env.Now()
	if *nowStr != "" {
		t, err := time.Parse(time.RFC3339, *nowStr)
		if err != nil {
			fmt.Fprintln(env.Stderr, "molt plan: bad --now:", err)
			return ExitUsage
		}
		now = t
	}
	reg, err := registry.Load(*regPath)
	if err != nil {
		fmt.Fprintln(env.Stderr, err)
		return ExitError
	}
	rows := Plan(reg, now)
	tw := tabwriter.NewWriter(env.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CREDENTIAL\tPROVIDER\tAGE\tCADENCE\tSTATUS\tMODE\tMINT\tPROBE\tROLLBACK\tDELETE")
	counts := map[string]int{}
	for _, r := range rows {
		counts[r.Status]++
		fmt.Fprintf(tw, "%s\t%s(%s)\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.ID, r.Provider, r.Type, r.Age, r.Cadence, r.Status, r.Mode, r.Mint, r.Probe, r.Rollback, r.Delete)
	}
	tw.Flush()
	var keys []string
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
	}
	fmt.Fprintf(env.Stdout, "\n%d credentials: %s. Dry run: nothing was read from a store or changed.\n", len(rows), strings.Join(parts, ", "))
	return ExitOK
}

// Plan evaluates every credential at time now, from the registry alone.
func Plan(reg *registry.Registry, now time.Time) []PlanRow {
	var rows []PlanRow
	for _, id := range reg.IDs() {
		c := reg.Credentials[id]
		p := reg.Providers[c.Provider]
		caps := p.Caps()
		row := PlanRow{ID: id, Provider: c.Provider, Type: p.Type, Cadence: c.Cadence.String(), Age: "never", Status: "due"}
		if c.LastRotated != nil {
			age := now.Sub(*c.LastRotated)
			row.Age = registry.Duration(age.Truncate(24 * time.Hour)).String()
			cad := time.Duration(c.Cadence)
			switch {
			case age >= cad+OverdueGrace:
				row.Status = "overdue"
			case age >= cad:
				row.Status = "due"
			default:
				row.Status = "ok"
			}
		}
		switch {
		case c.Restricted:
			row.Mode = "restricted"
		case !c.Auto:
			row.Mode = "report-only"
		default:
			row.Mode = "auto"
		}
		row.Mint = pick(caps.Mint, "api", "human")
		row.Probe = pick(caps.Probe, "yes", "none")
		row.Rollback = pick(caps.TwoLive, "yes", "no")
		switch {
		case !caps.Delete:
			row.Delete = "human"
		case p.AutoDelete:
			row.Delete = "auto@" + p.WatchWindow.String()
		default:
			row.Delete = "approve@" + p.WatchWindow.String()
		}
		rows = append(rows, row)
	}
	return rows
}

func pick(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}
