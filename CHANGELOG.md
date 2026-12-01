# Changelog

## 1.0.0

First release.

- `audit`: reads a cluster with read-only `kubectl` commands and writes an HTML, Markdown and JSON report.
  27 checks across access rights (RBAC), pod settings, stored credentials, network exposure and namespaces, with
  the matching CIS Kubernetes Benchmark recommendations.
- Secret values are never requested; credentials found in ConfigMaps, pod definitions and logs are masked.
- `analyze`: rebuilds the report from a saved snapshot, without cluster access.
- `rbac/make-kubeconfig.sh`: creates and removes a read-only account and its kubeconfig file.
- Lab: a throwaway k3s cluster with deliberately insecure examples.
