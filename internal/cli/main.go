package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jfryman/molt/internal/telemetry"
)

// Main runs molt as a process: signals, tracing, the real stdin and stdout.
func Main() int { return processMain(Env{}) }

func processMain(env Env) int {
	// SIGINT and SIGTERM stop a run where it is; "molt resume" carries on.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Off unless OTEL_EXPORTER_OTLP_(TRACES_)ENDPOINT is set.
	shutdown, err := telemetry.Setup(ctx, Version)
	if err != nil {
		fmt.Fprintln(os.Stderr, "molt: telemetry disabled:", err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = shutdown(sctx)
	}()
	env.Stdin, env.Stdout, env.Stderr, env.Ctx = os.Stdin, os.Stdout, os.Stderr, ctx
	return Run(os.Args[1:], env)
}
