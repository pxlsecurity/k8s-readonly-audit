#!/bin/sh
# Create a read-only account for k8s-readonly-audit and a kubeconfig file that uses it.
#
#   rbac/make-kubeconfig.sh <admin-context> [hours]      create the account, write auditor.kubeconfig
#   rbac/make-kubeconfig.sh <admin-context> --remove     delete the account again
#
# This script is the only part of the project that changes the cluster: it creates one ServiceAccount,
# one ClusterRole and one ClusterRoleBinding (see readonly-auditor.yaml). The audit itself never writes.
# Set KUBECONFIG first if your administrator context lives in another file.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
CONTEXT="${1:-}"
if [ -z "$CONTEXT" ]; then
  echo "usage: $0 <admin-context> [hours | --remove]" >&2
  echo "contexts: $(kubectl config get-contexts -o name | tr '\n' ' ')" >&2
  exit 2
fi
K="kubectl --context $CONTEXT"

if [ "${2:-}" = "--remove" ]; then
  $K delete -f "$HERE/readonly-auditor.yaml" --ignore-not-found
  rm -f auditor.kubeconfig
  echo "read-only account removed from '$CONTEXT'"
  exit 0
fi

HOURS="${2:-4}"
OUT="auditor.kubeconfig"
CLUSTER="$(kubectl config view --raw -o jsonpath="{.contexts[?(@.name==\"$CONTEXT\")].context.cluster}")"
SERVER="$(kubectl config view --raw -o jsonpath="{.clusters[?(@.name==\"$CLUSTER\")].cluster.server}")"
CA_DATA="$(kubectl config view --raw -o jsonpath="{.clusters[?(@.name==\"$CLUSTER\")].cluster.certificate-authority-data}")"
CA_FILE="$(kubectl config view --raw -o jsonpath="{.clusters[?(@.name==\"$CLUSTER\")].cluster.certificate-authority}")"
if [ -z "$SERVER" ]; then
  echo "error: context '$CONTEXT' was not found in your kubeconfig" >&2
  exit 2
fi
if [ -z "$CA_DATA" ] && [ -n "$CA_FILE" ]; then
  CA_DATA="$(base64 < "$CA_FILE" | tr -d '\n')"
fi

$K apply -f "$HERE/readonly-auditor.yaml" >/dev/null
TOKEN="$($K -n kube-system create token readonly-auditor --duration="${HOURS}h")"

umask 077
{
  echo "apiVersion: v1"
  echo "kind: Config"
  echo "current-context: readonly-audit"
  echo "clusters:"
  echo "  - name: audited-cluster"
  echo "    cluster:"
  echo "      server: $SERVER"
  if [ -n "$CA_DATA" ]; then echo "      certificate-authority-data: $CA_DATA"; fi
  echo "users:"
  echo "  - name: readonly-auditor"
  echo "    user:"
  echo "      token: $TOKEN"
  echo "contexts:"
  echo "  - name: readonly-audit"
  echo "    context:"
  echo "      cluster: audited-cluster"
  echo "      user: readonly-auditor"
} > "$OUT"

echo "written: $OUT (private; the token stops working after ${HOURS} hours)"
echo "run:     k8s-readonly-audit audit --kubeconfig $OUT --context readonly-audit"
echo "remove:  $0 $CONTEXT --remove"
