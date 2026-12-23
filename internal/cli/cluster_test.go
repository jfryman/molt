package cli

import (
	"fmt"
	"net"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestRealCluster runs the two Kubernetes consumers against kind with External
// Secrets. scripts/kind-test.sh sets it up; CI runs that.
func TestRealCluster(t *testing.T) {
	api := os.Getenv("MOLT_TEST_KUBE_API")
	if api == "" {
		t.Skip("run scripts/kind-test.sh")
	}
	l := newLab(t, "1d")
	l.api.set(newVal, true)
	kubectl := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("kubectl", args...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("kubectl %s: %v\n%s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}

	// The dev server listens on loopback; the cluster reaches it through the
	// bridge that kind made.
	target, _ := url.Parse(l.srv.Addr)
	ln, err := net.Listen("tcp", net.JoinHostPort(os.Getenv("MOLT_TEST_KUBE_GATEWAY"), "0"))
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(target))
	front.Listener.Close()
	front.Listener = ln
	front.Start()
	t.Cleanup(front.Close)
	l.srv.Policy("operator", `path "secret/data/app/two" { capabilities = ["read"] }`)
	tok := l.srv.API("POST", "auth/token/create", map[string]any{"policies": []string{"operator"}})["client_token"]

	kubectl(fmt.Sprintf(`
apiVersion: v1
kind: Secret
metadata: {name: store-token, namespace: app}
stringData: {token: %q}
---
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: {name: bao, namespace: app}
spec: {provider: {vault: {server: %q, path: secret, version: v2, auth: {tokenSecretRef: {name: store-token, key: token}}}}}
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {name: web-token, namespace: app}
spec:
  refreshInterval: 24h   # so it is molt that makes it sync
  secretStoreRef: {name: bao}
  target: {name: web-secret}
  data: [{secretKey: token, remoteRef: {key: app/two, property: token}}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: app}
spec:
  replicas: 2
  progressDeadlineSeconds: 60
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      terminationGracePeriodSeconds: 1
      containers:
        - name: web
          image: busybox:1.37@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028
          command: [sleep, "3600"]
          env: [{name: TOKEN, valueFrom: {secretKeyRef: {name: web-secret, key: token}}}]
          readinessProbe: {exec: {command: [sh, -c, 'case "$TOKEN" in *THEIRS*) exit 1;; esac']}, periodSeconds: 1}
`, tok, front.URL), "apply", "-f", "-")
	kubectl("", "-n", "app", "wait", "--for=condition=Ready", "externalsecret/web-token", "--timeout=120s")
	kubectl("", "-n", "app", "rollout", "status", "deployment/web", "--timeout=180s")

	at := fmt.Sprintf("api_server: %q, token_file: %q, ca_file: %q", api, os.Getenv("MOLT_TEST_KUBE_TOKEN_FILE"), os.Getenv("MOLT_TEST_KUBE_CA_FILE"))
	l.consumers(`      - {type: external-secrets, config: {` + at + `, namespace: app, name: web-token, key: token}}
      - {type: k8s-rollout-restart, config: {` + at + `, namespace: app, kind: Deployment, name: web}}
`)
	// Every pod that runs has this value, and the Deployment has had n templates.
	want := func(value string, revision int) {
		t.Helper()
		pods := strings.Fields(kubectl("", "-n", "app", "get", "pods", "-l", "app=web", "--field-selector=status.phase=Running",
			"-o", `go-template={{range .items}}{{if not .metadata.deletionTimestamp}}{{.metadata.name}} {{end}}{{end}}`))
		if len(pods) != 2 {
			t.Fatalf("%d pods", len(pods))
		}
		for _, p := range pods {
			if got := kubectl("", "-n", "app", "exec", p, "--", "printenv", "TOKEN"); strings.TrimSpace(got) != value {
				t.Fatalf("pod %s does not have the right value", p)
			}
		}
		if got := kubectl("", "-n", "app", "get", "deployment", "web", "-o", `jsonpath={.metadata.annotations.deployment\.kubernetes\.io/revision}`); got != fmt.Sprint(revision) {
			t.Fatalf("revision %s, want %d", got, revision)
		}
	}
	want(oldVal, 1)

	// Killed right after the restart; the next one must not do it again.
	cmd, out := l.command(newVal, "refresh:reader1", "rotate", "bot", "--paste")
	_ = cmd.Run()
	l.everyOut.WriteString(out.String())
	time.Sleep(testLockTTL + 50*time.Millisecond)
	l.molt("", ExitOK, "was restarted before molt was", "resume", "bot")
	want(newVal, 2)
	l.molt("", ExitOK, "Secret app/web-secret#token has "+want12(oldVal), "rollback", "bot")
	want(oldVal, 3)

	// Pods that do not get ready with the new value: back by itself.
	l.api.set(theirsVal, true)
	l.molt(theirsVal, ExitProblem, "ProgressDeadlineExceeded", "rotate", "bot", "--paste")
	want(oldVal, 5)
	l.wantInUse(oldVal)
}
