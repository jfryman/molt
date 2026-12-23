// Package k8srollout is the consumer that restarts a Deployment, StatefulSet or
// DaemonSet, for readers that take a value only when they start.
package k8srollout

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jfryman/molt/internal/kube"
	"github.com/jfryman/molt/internal/refresh"
	"github.com/jfryman/molt/plugin"
)

// Type is the registry's name for this consumer.
const Type = "k8s-rollout-restart"

// Annotation on the pod template says for which value of which rotation the
// pods were restarted, so a molt that is started again does not do it twice.
const Annotation = "molt-restarted-for"

var resources = map[string]string{"Deployment": "deployments", "StatefulSet": "statefulsets", "DaemonSet": "daemonsets"}

// Consumer implements plugin.Consumer.
type Consumer struct {
	Every time.Duration // between looks; default 2s
}

type workload struct {
	Metadata struct {
		Generation int64 `json:"generation"`
	} `json:"metadata"`
	Spec struct {
		Replicas *int `json:"replicas"`
		Paused   bool `json:"paused"`
		Template struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		} `json:"template"`
	} `json:"spec"`
	Status struct {
		ObservedGeneration int64  `json:"observedGeneration"`
		Replicas           int    `json:"replicas"`
		UpdatedReplicas    int    `json:"updatedReplicas"`
		ReadyReplicas      int    `json:"readyReplicas"`
		AvailableReplicas  int    `json:"availableReplicas"`
		CurrentRevision    string `json:"currentRevision"`
		UpdateRevision     string `json:"updateRevision"`
		DesiredNumber      int    `json:"desiredNumberScheduled"`
		UpdatedNumber      int    `json:"updatedNumberScheduled"`
		NumberAvailable    int    `json:"numberAvailable"`
		Conditions         []struct{ Type, Status, Reason string }
	} `json:"status"`
}

// done reports whether every pod is a new one, and works.
func (w *workload) done(kind string) (bool, error) {
	s := &w.Status
	if s.ObservedGeneration < w.Metadata.Generation {
		return false, nil
	}
	want := 1
	if w.Spec.Replicas != nil {
		want = *w.Spec.Replicas
	}
	switch kind {
	case "DaemonSet":
		return s.UpdatedNumber >= s.DesiredNumber && s.NumberAvailable >= s.DesiredNumber, nil
	case "StatefulSet":
		return s.UpdatedReplicas >= want && s.ReadyReplicas >= want && s.CurrentRevision == s.UpdateRevision || want == 0, nil
	}
	for _, c := range s.Conditions {
		if c.Type == "Progressing" && c.Reason == "ProgressDeadlineExceeded" {
			return false, errors.New("the new pods do not get ready (ProgressDeadlineExceeded)")
		}
	}
	return s.UpdatedReplicas >= want && s.Replicas <= s.UpdatedReplicas && s.AvailableReplicas >= want, nil
}

// CheckConfig implements plugin.ConfigChecker.
func (c Consumer) CheckConfig(cfg map[string]string) error {
	_, _, err := setup(cfg)
	return err
}

func setup(cfg map[string]string) (*kube.Client, time.Duration, error) {
	if err := refresh.CheckKeys(cfg, append(kube.ConfigKeys, "namespace", "kind", "name", "timeout", "probe_url", "probe_ca_file")...); err != nil {
		return nil, 0, err
	}
	if resources[cfg["kind"]] == "" {
		return nil, 0, errors.New("kind: want Deployment, StatefulSet or DaemonSet")
	}
	timeout, err := refresh.Duration(cfg, "timeout", 5*time.Minute)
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
	path, err := kube.Path("/apis/apps/v1", cfg["namespace"], resources[cfg["kind"]], cfg["name"])
	if err != nil {
		return "", err
	}
	what := fmt.Sprintf("%s %s/%s", cfg["kind"], cfg["namespace"], cfg["name"])
	var w workload
	if err := k.Get(ctx, path, &w); err != nil {
		return "", err
	}
	if w.Spec.Paused {
		return "", errors.New(what + " is paused, so a restart would not happen")
	}
	want, did := ref.RunID+"-"+ref.Fingerprint, "restarted "+what
	if w.Spec.Template.Metadata.Annotations[Annotation] == want {
		did = what + " was restarted before molt was"
	} else {
		patch := map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{
			"annotations": map[string]string{Annotation: want}}}}}
		if err := k.MergePatch(ctx, path, patch, &w); err != nil {
			return "", err
		}
	}
	every := c.Every
	if every == 0 {
		every = 2 * time.Second
	}
	err = refresh.Wait(ctx, timeout, every, what+" is not through its restart", func() (bool, error) {
		w = workload{}
		if err := k.Get(ctx, path, &w); err != nil {
			return false, err
		}
		return w.done(cfg["kind"])
	})
	if err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	if err := refresh.ReaderProbe(ctx, cfg, timeout, every); err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	return did + "; every pod is new and ready", nil
}
