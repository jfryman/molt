package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/jfryman/molt/internal/metrics"
	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/internal/rotation"
	"github.com/jfryman/molt/internal/runstate"
	"github.com/jfryman/molt/internal/wire"
	"github.com/jfryman/molt/plugin"
)

// parseMixed is parse with flags allowed after the arguments too
// ("molt rotate ID --paste").
func parseMixed(fs *flag.FlagSet, args []string, env Env) ([]string, bool) {
	var ids []string
	for {
		if !parse(fs, args, env) {
			return nil, false
		}
		if fs.NArg() == 0 {
			return ids, true
		}
		ids = append(ids, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// openState returns the run store, or nil when the registry has no state.
func openState(reg *registry.Registry, p *wire.Plugins, env Env) (*runstate.Store, error) {
	if reg.State == nil {
		return nil, nil
	}
	docs, err := p.AddStore(reg, reg.State.Store)
	if err != nil {
		return nil, err
	}
	return &runstate.Store{Docs: docs, Base: reg.State.Path, TTL: env.lockTTL}, nil
}

// stderrNotifier shows notices to the person at the terminal.
type stderrNotifier struct{ w io.Writer }

func (n stderrNotifier) Notify(_ context.Context, x plugin.Notice) error {
	fmt.Fprintf(n.w, "[%s] %s: %s\n", x.Severity, x.CredentialID, x.Message)
	if x.NextAction != "" {
		fmt.Fprintf(n.w, "    next: %s\n", x.NextAction)
	}
	return nil
}

// eventLine is one line of the event log.
type eventLine struct {
	Credential string `json:"credential"`
	RunID      string `json:"run_id"`
	rotation.Event
	OldFP string `json:"old_fp,omitempty"`
	NewFP string `json:"new_fp,omitempty"`
}

// journal shows and logs a run's events once they are saved.
type journal struct {
	*runstate.Session
	out  io.Writer
	log  io.Writer // nil = none
	seen int
}

func (j *journal) Save(ctx context.Context, r *rotation.Run) error {
	if err := j.Session.Save(ctx, r); err != nil {
		return err
	}
	for ; j.seen < len(r.Events); j.seen++ {
		ev := r.Events[j.seen]
		fmt.Fprintf(j.out, "%s  %-14s -> %-14s %s\n", ev.At.UTC().Format("15:04:05Z"), ev.From, ev.To, ev.Note)
		if j.log != nil {
			b, err := json.Marshal(eventLine{r.CredentialID, r.ID, ev, r.OldFP, r.NewFP})
			if err == nil {
				_, err = j.log.Write(append(b, '\n'))
			}
			if err != nil {
				// The event is in the stored run; the rotation goes on.
				fmt.Fprintln(j.out, "warning: could not write the event log")
			}
		}
	}
	return nil
}

// runOpts are the flags of the commands that drive a run.
type runOpts struct {
	paste, discard        bool
	skipWatch, evenIfUsed bool
	reason                string
}

// check refuses half of a word to remove a credential that may be in use.
func (o runOpts) check() error {
	switch {
	case o.evenIfUsed && (!o.skipWatch || o.reason == ""), !o.evenIfUsed && o.reason != "":
		return errors.New(`--even-if-used works only as: --skip-watch --even-if-used --reason "WHY"; nothing was done`)
	case len(o.reason) > 300 || strings.ContainsFunc(o.reason, unicode.IsControl):
		return errors.New("--reason: one line of at most 300 bytes; nothing was done")
	}
	return nil
}

// forceCmd removes an old credential even if it is in use.
func forceCmd(id string) string {
	return "molt approve " + id + ` --skip-watch --even-if-used --reason "WHY"`
}

// whoami is the login and the machine this process runs under: what the machine
// says, not a proof of who sat there.
func whoami() string {
	name := fmt.Sprint("uid ", os.Getuid())
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
	}
	if s := os.Getenv("SUDO_USER"); s != "" && s != name {
		name = s + " as " + name
	}
	if host, err := os.Hostname(); err == nil {
		name += " on " + host
	}
	return name
}

func cmdRun(name string, args []string, env Env) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	regPath := fs.String("registry", "", "registry file")
	logPath := fs.String("event-log", "", "append JSON lines to this file (- = stderr)")
	var o runOpts
	switch name {
	case "rotate":
		fs.BoolVar(&o.paste, "paste", false, "read the new value from stdin")
		fs.BoolVar(&o.discard, "discard-staged", false, "drop the value a broken run left behind")
	case "approve":
		fs.BoolVar(&o.skipWatch, "skip-watch", false, "do not wait for the watch window")
		fs.BoolVar(&o.evenIfUsed, "even-if-used", false, "with --skip-watch and --reason: remove the old credential although somebody uses it")
		fs.StringVar(&o.reason, "reason", "", "why, for the record of the run")
	}
	ids, ok := parseMixed(fs, args, env)
	if !ok {
		return ExitUsage
	}
	say := func(code int, format string, a ...any) int {
		fmt.Fprintf(env.Stderr, "molt "+name+": "+format+"\n", a...)
		return code
	}
	o.reason = strings.TrimSpace(o.reason)
	if err := o.check(); err != nil {
		return say(ExitUsage, "%v", err)
	}
	if *regPath == "" {
		return say(ExitUsage, "--registry is required")
	}
	reg, err := registry.Load(*regPath)
	if err != nil {
		return say(ExitError, "%v", err)
	}
	if name != "resume" && len(ids) != 1 {
		return say(ExitUsage, "want one credential id (values are never taken from arguments)")
	}
	if ids, err = knownIDs(reg, ids); err != nil {
		return say(ExitUsage, "%v", err)
	}
	if reg.State == nil {
		return say(ExitError, "the registry has no state: block, so a run could not survive a restart; add one (lode/registry.md)")
	}
	var log io.Writer
	switch *logPath {
	case "":
	case "-":
		log = env.Stderr
	default:
		f, err := os.OpenFile(*logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
		if err != nil {
			return say(ExitError, "event log: %v", err)
		}
		defer f.Close()
		log = f
	}
	worst := ExitOK
	for _, id := range ids {
		code := runOne(name, id, reg, log, o, len(ids) > 1, env)
		if code > worst {
			worst = code
		}
	}
	return worst
}

// runOne drives one credential's run as far as it goes.
func runOne(name, id string, reg *registry.Registry, log io.Writer, o runOpts, many bool, env Env) int {
	say := func(code int, format string, a ...any) int {
		fmt.Fprintf(env.Stderr, "molt "+name+": "+id+": "+format+"\n", a...)
		return code
	}
	p, err := wire.Build(reg, []string{id})
	if err != nil {
		return say(ExitError, "%v", err)
	}
	defer closeWithin(env.Ctx, p)
	runs, err := openState(reg, p, env)
	if err != nil {
		return say(ExitError, "%v", err)
	}
	if many {
		// resume without ids: leave credentials without an open run alone.
		rec, err := runs.Peek(env.Ctx, id)
		if err != nil {
			return say(ExitError, "reading the run: %v", err)
		}
		if rec.Run == nil || rec.Run.State.Terminal() {
			return ExitOK
		}
	}
	if len(p.Skipped) > 0 {
		return say(ExitError, "%s", sortedReasons(p.Skipped))
	}
	x, err := runs.Open(env.Ctx, id)
	if errors.Is(err, runstate.ErrBusy) {
		return say(ExitBusy, "%v", err)
	}
	if err != nil {
		return say(ExitError, "%v", err)
	}
	defer x.Close()
	ctx := x.Context()
	j := &journal{Session: x, out: env.Stdout, log: log}
	eng := &rotation.Engine{Registry: reg, Stores: p.Stores, Keyed: p.Keyed, Providers: p.Providers, Consumers: p.Consumers,
		Notifier: stderrNotifier{env.Stderr}, Now: env.Now, Persist: j, Hook: env.hook}

	r := x.Run()
	open := r != nil && !r.State.Terminal()
	if r != nil {
		j.seen = len(r.Events)
	}
	switch name {
	case "rotate":
		if open && !(o.paste && r.State == rotation.AwaitHuman) {
			return say(ExitBusy, "a run is already open in state %s; next: %s", r.State, nextStep(r, env.Now()))
		}
		if !open {
			if err := x.Prepare(ctx, o.discard); errors.Is(err, plugin.ErrUnavailable) {
				return say(ExitError, "%v; nothing was started", err)
			} else if err != nil {
				return say(ExitProblem, "%v", err)
			}
			j.seen = 0
			if r, err = eng.Start(ctx, id); err != nil {
				return say(ExitError, "%v", err)
			}
			open = true
		} else {
			eng.Resume(ctx, r)
		}
	case "resume":
		if r != nil {
			eng.Resume(ctx, r)
		}
		if !open {
			fmt.Fprintf(env.Stdout, "%s: no open run\n", id)
			return ExitOK
		}
	case "approve":
		switch {
		case r != nil && o.evenIfUsed:
			if err := r.ApproveEvenIfUsed(whoami(), o.reason); err != nil {
				return say(ExitProblem, "%v", err)
			}
			if f := r.Forced; f != nil && r.State == rotation.DeleteOld {
				fmt.Fprintf(env.Stdout, "%s: approved by force already, %s by %s; carrying on\n", id, f.At.UTC().Format(time.RFC3339), f.By)
			}
		case r != nil && r.OldRemains():
			return say(ExitProblem, "no open run; the last one ended in hold: %s\n    next: %s", r.Reason, nextStep(r, env.Now()))
		case !open:
			return say(ExitProblem, "no open run")
		case r.State == rotation.Watch && o.skipWatch:
			r.ApproveNow()
		case r.State == rotation.Watch && env.Now().Before(r.WatchUntil):
			return say(ExitProblem, "the watch window ends %s; approve after that, or use --skip-watch", r.WatchUntil.UTC().Format(time.RFC3339))
		case r.State == rotation.Watch, r.State == rotation.AwaitApproval:
			r.Approve()
		default:
			return say(ExitProblem, "nothing to approve in state %s", r.State)
		}
		eng.Resume(ctx, r)
	case "rollback":
		if !open {
			return say(ExitProblem, "no open run; to go back after a finished run, rotate again")
		}
		if err := r.AskRollback(); err != nil {
			return say(ExitProblem, "%v", err)
		}
		eng.Resume(ctx, r)
	}
	defer eng.Suspend(r)

	err = eng.Advance(ctx, r)
	if err == nil && o.paste && r.State == rotation.AwaitHuman {
		// Ask only now: the copies are fine, so the value will not be wasted.
		var v []byte
		if v, err = readSecret(env); err == nil {
			r.Paste(v)
			clear(v)
			err = eng.Advance(ctx, r)
		}
	}
	var no rotation.NotRemoved
	if errors.As(err, &no) {
		back := ""
		if !r.State.Terminal() {
			back = " (to go back to the old value: molt rollback " + id + ")"
		}
		return say(ExitProblem, "%v\n    next: put that right, then: %s%s", no, forceCmd(id), back)
	}
	if err != nil {
		if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
			err = cause
		}
		return say(ExitError, "stopped: %v\n    nothing is lost; next: %s", err, again(name, o, r))
	}
	code := report(env, reg, r)
	if name == "rollback" && (r.State == rotation.RolledBack || r.State == rotation.Failed) {
		return ExitOK // this is what was asked for
	}
	return code
}

// again is what to type after a stop. A person's word (approve, rollback) is
// stored with the step it belongs to, so when that step stopped, resume alone
// would go on without it.
func again(name string, o runOpts, r *rotation.Run) string {
	switch {
	case o.evenIfUsed:
		return forceCmd(r.CredentialID) // the same again, however far it got
	case name == "approve" && r.State == rotation.Watch && o.skipWatch:
		return "molt approve " + r.CredentialID + " --skip-watch"
	case name == "approve" && (r.State == rotation.Watch || r.State == rotation.AwaitApproval),
		name == "rollback" && r.State != rotation.Rollback:
		return "molt " + name + " " + r.CredentialID
	}
	return "molt resume " + r.CredentialID
}

// report says where the run stands and picks the exit code.
func report(env Env, reg *registry.Registry, r *rotation.Run) int {
	fmt.Fprintf(env.Stdout, "\n%s: %s", r.CredentialID, r.State)
	if r.State.Terminal() && r.State != rotation.Done {
		fmt.Fprintf(env.Stdout, ": %s", r.Reason)
	}
	fmt.Fprintln(env.Stdout)
	if n := nextStep(r, env.Now()); n != "" {
		fmt.Fprintln(env.Stdout, "next:", n)
	}
	if e := registryEdit(reg, r); e != "" {
		fmt.Fprint(env.Stdout, e)
	}
	switch {
	case r.PasteRejected() != "":
		fmt.Fprintf(env.Stderr, "value not taken: %s\n", r.PasteRejected())
		return ExitRejected
	case r.State == rotation.Broken:
		return ExitBroken
	case r.State == rotation.RolledBack, r.State == rotation.Hold, r.State == rotation.Failed:
		return ExitProblem
	}
	return ExitOK
}

// nextStep is what a person (or a timer) does next.
func nextStep(r *rotation.Run, now time.Time) string {
	id := r.CredentialID
	switch r.State {
	case rotation.AwaitHuman:
		return "create a new credential at the provider, keep the old one, then: molt rotate " + id + " --paste"
	case rotation.Watch:
		if now.Before(r.WatchUntil) {
			return "watching until " + r.WatchUntil.UTC().Format(time.RFC3339) + ", then: molt resume " + id + " (to go back: molt rollback " + id + ")"
		}
		return "molt resume " + id
	case rotation.AwaitApproval:
		return "molt approve " + id + " (to go back: molt rollback " + id + ")"
	case rotation.DeleteOld:
		return "remove the old credential at the provider, then: molt resume " + id
	case rotation.Done, rotation.RolledBack, rotation.Failed:
		return ""
	case rotation.Hold:
		if r.OldRemains() {
			return "find out why; the old credential still exists, and the next rotation will not come back to it." +
				" After a leak, to remove it even if somebody uses it: " + forceCmd(id)
		}
		return "look at the reason, then rotate again"
	case rotation.Broken:
		return "check the provider and the consumers now"
	}
	return "molt resume " + id
}

// registryEdit tells how to record what a rotation changed, while the registry
// does not have it yet.
func registryEdit(reg *registry.Registry, r *rotation.Run) string {
	ch, any := recordChange(reg.Credentials[r.CredentialID], r)
	if !any {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "record it in the registry: molt record %s --write (or --push), which sets\n", r.CredentialID)
	if !ch.LastRotated.IsZero() {
		fmt.Fprintf(&b, "    last_rotated: %s\n", ch.LastRotated.UTC().Format(time.RFC3339))
	}
	if ch.ProviderID != "" {
		fmt.Fprintf(&b, "    provider_id: %q\n", ch.ProviderID)
	}
	fmt.Fprintf(&b, "    fingerprint: current: %q, previous: %q\n", ch.Current, ch.Previous)
	return b.String()
}

func cmdStatus(args []string, env Env) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	regPath := fs.String("registry", "", "registry file")
	metricsFile := fs.String("metrics-file", "", "also write Prometheus metrics to this file")
	ids, ok := parseMixed(fs, args, env)
	if !ok {
		return ExitUsage
	}
	fail := func(code int, err any) int { fmt.Fprintln(env.Stderr, "molt status:", err); return code }
	if *regPath == "" {
		return fail(ExitUsage, "--registry is required")
	}
	reg, err := registry.Load(*regPath)
	if err != nil {
		return fail(ExitError, err)
	}
	one := len(ids) == 1
	if ids, err = knownIDs(reg, ids); err != nil {
		return fail(ExitUsage, err)
	}
	p, err := wire.Build(reg, nil)
	if err != nil {
		return fail(ExitError, err)
	}
	defer closeWithin(env.Ctx, p)
	runs, err := openState(reg, p, env)
	if err == nil && runs == nil {
		err = errors.New("the registry has no state: block")
	}
	if err != nil {
		return fail(ExitError, err)
	}
	var ms metrics.Set
	var detail *rotation.Run
	tw := tabwriter.NewWriter(env.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CREDENTIAL\tSTATE\tSTARTED\tOLD\tNEW\tNEXT")
	for _, id := range ids {
		rec, err := runs.Peek(env.Ctx, id)
		if err != nil {
			return fail(ExitError, fmt.Sprintf("%s: %v", id, err))
		}
		ms.AddCredential(id, reg.Credentials[id], rec, env.Now())
		r := rec.Run
		if r == nil {
			fmt.Fprintf(tw, "%s\tnever run\t-\t-\t-\t\n", id)
			continue
		}
		detail = r
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", id, r.State, r.StartedAt.UTC().Format("2006-01-02 15:04Z"), dash(r.OldFP), dash(r.NewFP), nextStep(r, env.Now()))
	}
	tw.Flush()
	if one && detail != nil {
		fmt.Fprintln(env.Stdout)
		for _, ev := range detail.Events {
			fmt.Fprintf(env.Stdout, "%s  %-14s -> %-14s %s\n", ev.At.UTC().Format(time.RFC3339), ev.From, ev.To, ev.Note)
		}
		if detail.Reason != "" {
			fmt.Fprintln(env.Stdout, "reason:", detail.Reason)
		}
		fmt.Fprint(env.Stdout, registryEdit(reg, detail))
	}
	if *metricsFile != "" {
		if err := ms.WriteFile(*metricsFile); err != nil {
			return fail(ExitError, err)
		}
	}
	return ExitOK
}

// sortedReasons keeps messages stable when several plugins are missing.
func sortedReasons(m map[string]error) string {
	var out []string
	for k, v := range m {
		out = append(out, k+": "+v.Error())
	}
	sort.Strings(out)
	return strings.Join(out, "; ")
}
