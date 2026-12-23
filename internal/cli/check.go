package cli

import (
	"context"
	"flag"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/jfryman/molt/internal/check"
	"github.com/jfryman/molt/internal/metrics"
	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/internal/runstate"
	"github.com/jfryman/molt/internal/wire"
)

// closeWithin gives back logins even when the command was interrupted.
func closeWithin(ctx context.Context, p *wire.Plugins) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_ = p.Close(ctx) // the token also ends by itself
}

// knownIDs returns ids, or every credential when there are none. It does not
// repeat an unknown id: it could be a value typed in the wrong place.
func knownIDs(reg *registry.Registry, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return reg.IDs(), nil
	}
	for i, id := range ids {
		if _, ok := reg.Credentials[id]; !ok {
			return nil, fmt.Errorf("argument %d is not a credential id in the registry", i+1)
		}
	}
	return ids, nil
}

func cmdCheck(name string, args []string, env Env) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	regPath := fs.String("registry", "", "registry file (required)")
	metricsFile := fs.String("metrics-file", "", "also write Prometheus metrics to this file")
	ids, ok := parseMixed(fs, args, env)
	if !ok {
		return ExitUsage
	}
	if *regPath == "" {
		fmt.Fprintf(env.Stderr, "molt %s: --registry is required\n", name)
		return ExitUsage
	}
	reg, err := registry.Load(*regPath)
	if err != nil {
		fmt.Fprintln(env.Stderr, err)
		return ExitError
	}
	if ids, err = knownIDs(reg, ids); err != nil {
		fmt.Fprintf(env.Stderr, "molt %s: %v\n", name, err)
		return ExitUsage
	}
	p, err := wire.Build(reg, ids)
	if err != nil {
		fmt.Fprintf(env.Stderr, "molt %s: %v\n", name, err)
		return ExitError
	}
	defer closeWithin(env.Ctx, p)
	runs, err := openState(reg, p, env)
	if err != nil {
		fmt.Fprintf(env.Stderr, "molt %s: %v\n", name, err)
		return ExitError
	}

	var ms metrics.Set
	tw := tabwriter.NewWriter(env.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CREDENTIAL\tCOPY\tVERSION\tFINGERPRINT\tSTATUS\tNOTE")
	var problems, unknown int
	var tail []string
	for _, id := range ids {
		var r check.Result
		var rec runstate.Record
		if runs != nil {
			if rec, err = runs.Peek(env.Ctx, id); err != nil {
				fmt.Fprintf(env.Stderr, "molt %s: %s: reading the last run: %v\n", name, id, err)
				unknown++
			}
		}
		if name == "verify" {
			r = check.Verify(env.Ctx, reg, p, id, rec.Run)
			tail = append(tail, fmt.Sprintf("%s: probe %s", id, r.Probe))
			for _, x := range r.Problems {
				tail = append(tail, "  problem: "+x)
			}
			for _, x := range r.Notes {
				tail = append(tail, "  note: "+x)
			}
		} else {
			r = check.DriftOf(env.Ctx, reg, p, id, rec.Run)
		}
		if r.Bad() {
			problems++
		}
		if r.Unknown() {
			unknown++
		}
		for _, c := range r.Copies {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n", id, c.Ref, c.Version, dash(c.FP), c.Status, c.Note)
		}
		ms.AddCredential(id, reg.Credentials[id], rec, env.Now())
		ms.AddCheck(r, env.Now())
	}
	tw.Flush()
	fmt.Fprintln(env.Stdout)
	for _, l := range tail {
		fmt.Fprintln(env.Stdout, l)
	}
	fmt.Fprintf(env.Stdout, "%d credentials checked: %d with a problem, %d could not be checked completely.\n", len(ids), problems, unknown)
	if *metricsFile != "" {
		if err := ms.WriteFile(*metricsFile); err != nil {
			fmt.Fprintf(env.Stderr, "molt %s: metrics: %v\n", name, err)
			return ExitError
		}
	}
	switch {
	case problems > 0:
		return ExitProblem
	case unknown > 0:
		return ExitError
	}
	return ExitOK
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
