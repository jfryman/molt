// Package externalsecrets is the consumer for the External Secrets Operator.
// It asks for a sync and reads the Kubernetes Secret until that holds the value.
package externalsecrets

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"time"

	"github.com/jfryman/molt/internal/kube"
	"github.com/jfryman/molt/internal/refresh"
	"github.com/jfryman/molt/plugin"
)

// Type is the registry's name for this consumer.
const Type = "external-secrets"

// Consumer implements plugin.Consumer.
type Consumer struct {
	Every time.Duration // between looks; default 2s
}

type object struct {
	Spec struct {
		Target struct {
			Name string `json:"name"`
		} `json:"target"`
	} `json:"spec"`
	Status struct {
		Conditions []struct{ Type, Status, Reason string } `json:"conditions"`
	} `json:"status"`
}

// CheckConfig implements plugin.ConfigChecker.
func (c Consumer) CheckConfig(cfg map[string]string) error {
	_, _, err := setup(cfg)
	return err
}

func setup(cfg map[string]string) (*kube.Client, time.Duration, error) {
	if err := refresh.CheckKeys(cfg, append(kube.ConfigKeys, "namespace", "name", "key", "secret", "timeout", "api_version")...); err != nil {
		return nil, 0, err
	}
	timeout, err := refresh.Duration(cfg, "timeout", 2*time.Minute)
	if err != nil {
		return nil, 0, err
	}
	k, err := kube.New(cfg)
	return k, timeout, err
}

// Refresh implements plugin.Consumer.
func (c Consumer) Refresh(ctx context.Context, ref plugin.ConsumerRef) (string, error) {
	cfg := ref.Config
	k, timeout, err := setup(cfg)
	if err != nil {
		return "", err
	}
	version := cfg["api_version"]
	if version == "" {
		version = "v1"
	}
	esPath, err := kube.Path("/apis/external-secrets.io/"+version, cfg["namespace"], "externalsecrets", cfg["name"])
	if err != nil {
		return "", err
	}
	name := cfg["secret"]
	if name == "" {
		var es object
		if err := k.Get(ctx, esPath, &es); err != nil {
			return "", err
		}
		if name = es.Spec.Target.Name; name == "" {
			name = cfg["name"]
		}
	}
	secPath, err := kube.Path("/api/v1", cfg["namespace"], "secrets", name)
	if err != nil {
		return "", err
	}
	where := fmt.Sprintf("Secret %s/%s#%s", cfg["namespace"], name, cfg["key"])
	has := func() (bool, error) {
		var s struct{ Data map[string]string }
		if err := k.Get(ctx, secPath, &s); err != nil {
			return false, err
		}
		raw, ok := s.Data[cfg["key"]]
		if !ok {
			return false, fmt.Errorf("%s: %w", where, plugin.ErrNotFound)
		}
		v, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return false, fmt.Errorf("%s is not base64", where)
		}
		defer clear(v)
		return ref.Matches != nil && ref.Matches(v), nil
	}
	if done, err := has(); err != nil || done {
		return where + " has " + ref.Fingerprint + " already", err
	}
	patch := map[string]any{"metadata": map[string]any{"annotations": map[string]string{
		"force-sync": strconv.FormatInt(time.Now().UnixNano(), 10)}}}
	if err := k.MergePatch(ctx, esPath, patch, &struct{}{}); err != nil {
		return "", err
	}
	if ref.Matches == nil {
		return "asked for a sync of " + where + "; not checked", nil
	}
	err = refresh.Wait(ctx, timeout, or(c.Every, 2*time.Second), where+" still has another value", has)
	if err != nil {
		var es object
		if k.Get(ctx, esPath, &es) == nil {
			for _, x := range es.Status.Conditions {
				if x.Type == "Ready" && x.Status != "True" {
					err = fmt.Errorf("%w (ExternalSecret: %s)", err, x.Reason)
				}
			}
		}
		return "", err
	}
	return where + " has " + ref.Fingerprint, nil
}

func or(d, def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return d
}
