#!/bin/sh
# Remove the lab cluster and its kubeconfig.
cd "$(dirname "$0")"
docker rm -f k8s-audit-lab >/dev/null 2>&1 && echo "lab cluster removed"
rm -f kubeconfig
