// Command molt rotates static credentials next to a secret store.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jfryman/molt/internal/cli"
	"github.com/jfryman/molt/internal/telemetry"
)

func main() { os.Exit(run()) }

func run() int {
	// SIGINT and SIGTERM stop a run where it is; "molt resume" carries on.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Off unless OTEL_EXPORTER_OTLP_(TRACES_)ENDPOINT is set.
	shutdown, err := telemetry.Setup(ctx, cli.Version)
	if err != nil {
		fmt.Fprintln(os.Stderr, "molt: telemetry disabled:", err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = shutdown(sctx)
	}()
	return cli.Run(os.Args[1:], cli.Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Ctx: ctx})
}
