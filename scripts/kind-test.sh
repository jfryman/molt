#!/usr/bin/env bash
# Runs molt's Kubernetes consumers against a real cluster: kind, External
# Secrets, and an OpenBao dev server on this machine that the cluster reads.
# Needs docker, kind, kubectl, helm and MOLT_TEST_BAO. Makes and removes its own cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
eso_version="${ESO_VERSION:-2.15.0}"
name=molt-test
tmp="$(mktemp -d)"
trap 'kind delete cluster --name "$name" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
export KUBECONFIG="$tmp/kubeconfig"

kind create cluster --name "$name" --wait 120s
helm install external-secrets external-secrets --repo https://charts.external-secrets.io \
  --version "$eso_version" --namespace external-secrets --create-namespace --wait --timeout 5m \
  --set webhook.create=false --set certController.create=false

# molt gets a service account that may do what the consumers' page says, and no more.
kubectl create namespace app
kubectl apply -f examples/kubernetes/rbac.yaml
umask 077
kubectl -n app create token molt --duration=1h > "$tmp/token"
kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$tmp/ca.crt"

export MOLT_TEST_KUBE_API MOLT_TEST_KUBE_TOKEN_FILE="$tmp/token" MOLT_TEST_KUBE_CA_FILE="$tmp/ca.crt" MOLT_TEST_KUBE_GATEWAY
MOLT_TEST_KUBE_API="$(kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.server}')"
MOLT_TEST_KUBE_GATEWAY="$(docker network inspect kind -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' | tr ' ' '\n' | grep -m1 -E '^[0-9.]+$')"
go test -count=1 -v -run TestRealCluster ./internal/cli
