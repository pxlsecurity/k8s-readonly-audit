#!/bin/sh
# Start a throwaway single-node Kubernetes (k3s in Docker) on 127.0.0.1:16443 and load the insecure examples.
# Needs Docker and kubectl. Remove everything with lab/down.sh.
set -eu
cd "$(dirname "$0")"
docker rm -f k8s-audit-lab >/dev/null 2>&1 || true
docker run -d --name k8s-audit-lab --privileged -p 127.0.0.1:16443:6443 ${K3S_IMAGE:-rancher/k3s:v1.30.4-k3s1} \
  server --disable traefik --disable metrics-server --tls-san 127.0.0.1 >/dev/null
echo "waiting for the cluster..."
until docker exec k8s-audit-lab kubectl get nodes 2>/dev/null | grep -q ' Ready'; do sleep 3; done
docker exec k8s-audit-lab cat /etc/rancher/k3s/k3s.yaml \
  | sed -e 's#https://127.0.0.1:6443#https://127.0.0.1:16443#' -e 's/: default$/: k8s-audit-lab/' > kubeconfig
chmod 600 kubeconfig
kubectl --kubeconfig kubeconfig --context k8s-audit-lab apply -f insecure.yaml >/dev/null
echo "waiting for the example pods..."
kubectl --kubeconfig kubeconfig --context k8s-audit-lab -n shop rollout status deployment/web --timeout=180s >/dev/null
kubectl --kubeconfig kubeconfig --context k8s-audit-lab -n shop rollout status daemonset/node-agent --timeout=180s >/dev/null
echo "ready. Try:"
echo "  python3 -m k8s_readonly_audit audit --kubeconfig lab/kubeconfig --context k8s-audit-lab --logs"
