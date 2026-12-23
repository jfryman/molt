// Package systemd is the consumer that restarts a systemd service on the
// machine molt runs on, for readers that take a value only when they start.
package systemd

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/jfryman/molt/internal/refresh"
	"github.com/jfryman/molt/plugin"
)

// Type is the registry's name for this consumer.
const Type = "systemd-restart"

var unitRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@\\-]*\.service$`)

// Consumer implements plugin.Consumer.
type Consumer struct {
	Every time.Duration // between looks; default 500ms
}

// CheckConfig implements plugin.ConfigChecker.
func (c Consumer) CheckConfig(cfg map[string]string) error {
	if err := refresh.CheckKeys(cfg, "unit", "scope", "settle", "timeout", "probe_url", "probe_ca_file"); err != nil {
		return err
	}
	if !unitRe.MatchString(cfg["unit"]) {
		return errors.New("unit: want a name that ends in .service")
	}
	if s := cfg["scope"]; s != "" && s != "user" && s != "system" {
		return errors.New("scope: want user (default) or system")
	}
	_, err := refresh.Duration(cfg, "settle", time.Second)
	_, err2 := refresh.Duration(cfg, "timeout", time.Second)
	return errors.Join(err, err2)
}

func systemctl(ctx context.Context, cfg map[string]string, args ...string) (string, error) {
	scope := "--user"
	if cfg["scope"] == "system" {
		scope = "--system"
	}
	cmd := exec.CommandContext(ctx, "systemctl", append([]string{scope, "--no-ask-password"}, args...)...)
	out, err := cmd.Output() // stderr is not repeated: a unit's name is enough to look
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("%w: %w", plugin.ErrUnavailable, ctx.Err())
		}
		return "", fmt.Errorf("systemctl %s %s: %v", args[0], cfg["unit"], err)
	}
	return string(out), nil
}

type state struct {
	load, active, result, invocation, restarts string
	started                                    time.Time // of the main process
}

func (s state) down() bool { return s.active == "inactive" || s.active == "failed" }

func show(ctx context.Context, cfg map[string]string) (state, error) {
	out, err := systemctl(ctx, cfg, "show", "--timestamp=us+utc",
		"--property=LoadState,ActiveState,Result,InvocationID,NRestarts,ExecMainStartTimestamp", "--", cfg["unit"])
	if err != nil {
		return state{}, err
	}
	kv := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			kv[k] = v
		}
	}
	s := state{load: kv["LoadState"], active: kv["ActiveState"], result: kv["Result"], invocation: kv["InvocationID"], restarts: kv["NRestarts"]}
	if v := kv["ExecMainStartTimestamp"]; v != "" && v != "n/a" {
		if s.started, err = time.Parse("Mon 2006-01-02 15:04:05.999999 MST", v); err != nil {
			return s, errors.New("cannot read systemd's start time")
		}
	}
	return s, nil
}

// Refresh implements plugin.Consumer. The unit's start time decides: a unit
// that started after the value was in place has read it, whoever started it.
func (c Consumer) Refresh(ctx context.Context, ref plugin.ConsumerRef) (string, error) {
	cfg := ref.Config
	if err := c.CheckConfig(cfg); err != nil {
		return "", err
	}
	unit := cfg["unit"]
	settle, _ := refresh.Duration(cfg, "settle", 5*time.Second)
	timeout, _ := refresh.Duration(cfg, "timeout", time.Minute)
	every := c.Every
	if every == 0 {
		every = 500 * time.Millisecond
	}
	s, err := show(ctx, cfg)
	if err != nil {
		return "", err
	}
	did := "restarted " + unit
	hadOther := !ref.OtherSince.IsZero() && !s.started.Before(ref.OtherSince)
	switch {
	case s.load != "loaded":
		return "", fmt.Errorf("unit %s: %s", unit, s.load)
	case s.started.After(ref.Since) && s.active == "inactive" && s.result == "success":
		return unit + " ran after the value was in place", nil // a job, not a service
	case s.started.After(ref.Since):
		did = unit + " started after the value was in place"
	case s.down() && !hadOther:
		return unit + " is " + s.active + "; it reads the value when it starts", nil
	case !ref.OtherSince.IsZero() && !hadOther:
		return unit + " never had the other value", nil
	default: // also one that died of the other value
		rctx, stop := context.WithTimeout(ctx, timeout)
		_, err := systemctl(rctx, cfg, "restart", "--", unit)
		if err != nil && rctx.Err() == nil {
			// systemd refuses a service that crashed a few times in a row.
			_, _ = systemctl(rctx, cfg, "reset-failed", "--", unit)
			_, err = systemctl(rctx, cfg, "restart", "--", unit)
		}
		timedOut := rctx.Err() != nil && ctx.Err() == nil
		stop()
		if timedOut {
			return "", fmt.Errorf("%s: the restart takes longer than %s", unit, timeout)
		}
		if err != nil {
			return "", err
		}
	}
	// It must be up, and stay up: a service that cannot use the new value often
	// dies a moment later, and systemd starts it again and again.
	var first state
	err = refresh.Wait(ctx, timeout, every, unit+" is not active", func() (bool, error) {
		first, err = show(ctx, cfg)
		if err == nil && first.active == "failed" {
			return false, errors.New(unit + " failed after the restart")
		}
		return first.active == "active", err
	})
	if err != nil {
		return "", err
	}
	select {
	case <-ctx.Done():
		return "", fmt.Errorf("%w: %w", plugin.ErrUnavailable, ctx.Err())
	case <-time.After(settle):
	}
	last, err := show(ctx, cfg)
	if err != nil {
		return "", err
	}
	if last.active != "active" || last.invocation != first.invocation || last.restarts != first.restarts {
		return "", fmt.Errorf("%s does not stay up (%s, %s)", unit, last.active, last.result)
	}
	if err := refresh.ReaderProbe(ctx, cfg, timeout, every); err != nil {
		return "", fmt.Errorf("%s: %w", unit, err)
	}
	return did + "; it is up", nil
}
