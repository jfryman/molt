package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/jfryman/molt/internal/registry"
	"github.com/jfryman/molt/internal/serve"
	"github.com/jfryman/molt/internal/wire"
)

func cmdServe(args []string, env Env) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	regPath := fs.String("registry", "", "registry file (required)")
	listen := fs.String("listen", "127.0.0.1:9476", "address for /metrics and /healthz")
	every := fs.Duration("every", 5*time.Minute, "how often to look at the registry and the runs")
	checkEvery := fs.Duration("check-every", 24*time.Hour, "how often to read every copy")
	verify := fs.Bool("verify", false, "also probe the live values at their providers")
	if !parse(fs, args, env) {
		return ExitUsage
	}
	switch {
	case fs.NArg() > 0:
		fmt.Fprintln(env.Stderr, "molt serve: takes no arguments, only flags")
		return ExitUsage
	case *regPath == "":
		fmt.Fprintln(env.Stderr, "molt serve: --registry is required")
		return ExitUsage
	case *every < time.Second || *checkEvery < *every:
		fmt.Fprintln(env.Stderr, "molt serve: --every must be at least 1s, and --check-every no shorter than --every")
		return ExitUsage
	}
	s := serve.New(serve.Config{RegistryPath: *regPath, Every: *every, CheckEvery: *checkEvery, Verify: *verify,
		Version: Version, Now: env.Now, Log: env.Stderr,
		OpenRuns: func(reg *registry.Registry, p *wire.Plugins) (serve.Runs, error) {
			st, err := openState(reg, p, env)
			if st == nil {
				return nil, err // not a nil *Store in an interface
			}
			return st, err
		}})
	// Later a bad registry is only reported. At the start it is most likely a
	// wrong path, and somebody is looking.
	if err := s.Load(env.Ctx); err != nil {
		return ExitError
	}
	defer s.Close(env.Ctx)
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(env.Stderr, "molt serve:", err)
		return ExitError
	}
	fmt.Fprintf(env.Stderr, "molt serve: read-only, metrics on http://%s/metrics\n", ln.Addr())

	ctx, stop := context.WithCancel(env.Ctx)
	defer stop()
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	failed := make(chan error, 1)
	go func() {
		failed <- srv.Serve(ln)
		stop() // without its port nobody hears it
	}()
	s.Run(ctx)
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	if err := <-failed; !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(env.Stderr, "molt serve:", err)
		return ExitError
	}
	return ExitOK
}
