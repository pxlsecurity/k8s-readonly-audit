# k8s-readonly-audit

A Kubernetes security review that only reads, and never stores secret values.

It answers the questions a penetration tester or a platform owner asks first: who is administrator, what can an
anonymous caller do, which pods can take over a node, where are credentials lying around, and what is exposed. It is
built to be safe to run on production:

- **Read-only by construction.** Every `kubectl` command passes one gate that allows `get`, `logs`, `version` and
  `auth can-i`, and refuses everything else. Nothing is created, changed or deleted.
- **Secret values are never requested.** Secrets are listed as a table (name, type, number of keys), which the API
  server renders itself. The tool refuses to ask for a Secret in JSON or YAML.
- **Credentials it finds are masked before they are written.** A password in a ConfigMap, an environment variable
  or a log line appears as `*** (20 characters, fingerprint 3f9c21d0)`: enough to find and rotate it, never enough to
  use or guess it. The fingerprint uses a random key made for each run and never saved, so the same value
  matches within one report but a reader cannot test guesses against it. The snapshot file is sanitised the same way, so the output folder can be shared.
- **The cluster is always named.** `--context` is required, so a review can never run against whichever cluster
  happens to be current.
- **Polite and accountable.** A pause between commands, about 20 commands for a whole cluster, and a log of every
  command that was run.

No dependencies beyond `kubectl`: Python 3.8 or newer, standard library only.

![The report: severity counts and a summary table with a CIS Kubernetes Benchmark reference for each finding](docs/report.png)

> Use it only on clusters you own or are authorised in writing to review.

## Quick start

```sh
pip install git+https://github.com/pxlsecurity/k8s-readonly-audit     # or run from a clone: python3 -m k8s_readonly_audit
kubectl config get-contexts                                            # pick the cluster
k8s-readonly-audit audit --context my-cluster
```

```
connected: Kubernetes v1.30.4
  pods: 5
  ...
  secrets: 3 (names and types only)
22 kubectl command(s) run; every one is listed in k8s-audit-out/commands.log
findings: 3 critical, 8 high, 7 medium, 4 low, 3 info
  [critical] POD-01 Privileged containers (1)
  [critical] POD-02 Sensitive host folders mounted into pods (1)
  [critical] RBAC-01 Permissions granted to callers who have not signed in (1)
  [high] DATA-01 Credentials stored in ConfigMaps (3)
  ...
reports: k8s-audit-out/report.html (open in a browser), report.md and report.json next to it
```

| File | Content |
|---|---|
| `report.html` | One page for people: severity counts, summary table, each finding with why it matters, what to do and what is affected. Works offline, light and dark |
| `report.md` | The same content as Markdown, for pasting into a report or a ticket |
| `report.json` | The same, for scripts |
| `snapshot.json` | The sanitised data the report was built from. `analyze` can rebuild the report from it without cluster access |
| `commands.log` | Every `kubectl` command that was run, with time |

## What it checks

| ID | Severity | Finding | CIS |
|---|---|---|---|
| RBAC-01 | Critical | Permissions granted to callers who have not signed in | - |
| RBAC-02 | High | Permissions granted to every signed-in account or every service account (in the cluster, or all of one namespace through `system:serviceaccounts:<ns>`) | - |
| RBAC-03 | High | Accounts with full administrator rights (cluster-admin) | 5.1.1 |
| RBAC-04 | High | Roles that allow every action on every resource | 5.1.3 |
| RBAC-05 | High | Permissions that allow taking over other accounts (escalate, bind, impersonate, token creation, exec, node proxy) | 5.1.8, 5.1.10, 5.1.13 |
| RBAC-06 | Medium | Accounts that can read all secrets in their scope | 5.1.2 |
| RBAC-07 | Medium | Permissions given to the default service account | 5.1.5 |
| POD-01 | Critical | Privileged containers | 5.2.2 |
| POD-02 | Critical | Sensitive host folders mounted into pods, directly or through a host-backed PersistentVolume (runtime socket, `/`, `/etc`, `/usr`, kubelet and k3s folders and similar) | 5.2.12 |
| POD-03 | High | Pods sharing the node's network, process or IPC namespace | 5.2.3, 5.2.4, 5.2.5 |
| POD-04 | High | Containers with powerful Linux capabilities added | 5.2.9 |
| POD-05 | High | Credentials written directly into pod definitions | - |
| POD-06 | Medium | Other host folders mounted into pods | 5.2.12 |
| POD-07 | Medium | Containers bound to a port on the node | 5.2.13 |
| POD-08 | Medium | Containers that may run as root | 5.2.7 |
| POD-09 | Medium | Containers that may gain more privileges | 5.2.6 |
| POD-10 | Low | Pods using the default service account with its token mounted | 5.1.5, 5.1.6 |
| POD-11 | Low | Containers without resource limits | - |
| POD-12 | Low | Images without a fixed version | - |
| DATA-01 | High | Credentials stored in ConfigMaps | - |
| DATA-02 | High | Credentials printed in container logs (with `--logs`) | - |
| NET-01 | Medium | Namespaces without any network policy | 5.3.2 |
| NET-02 | Info | Services reachable from outside the cluster | - |
| NET-03 | Low | Ingresses without TLS | - |
| NS-01 | Medium | Namespaces where risky pod settings are not blocked (Pod Security Standards) | 5.2.1 |
| ADM-01 | Critical | Mutating webhooks that send pods, secrets, token or access reviews or certificate requests outside the cluster (URL, ExternalName Service, or a Service with a ready endpoint that is not a matching pod in its own namespace) | - |
| ADM-02 | High | Validating webhooks that send the same outside the cluster | - |
| ADM-03 | High | Webhooks and API extensions with weak TLS checks (no caBundle on a URL webhook, `insecureSkipTLSVerify`) | - |
| ADM-04 | Medium | Validating webhooks that let requests through when they fail (`failurePolicy: Ignore`) | - |
| ADM-05 | Low | Admission policies that only warn or audit | - |
| ADM-06 | High | Webhooks on pods or secrets that other accounts can take over (write access to the workloads, Service or endpoints in the webhook's namespace) | - |
| ADM-07 | High | API extensions (APIService) served from outside the cluster | - |
| INFO-01 | Info | The review ran with full administrator rights | - |
| INFO-02 | Info | Versions in use (API server, kubelet, operating system, kernel, container runtime) | - |

The CIS column gives the matching recommendations of the CIS Kubernetes Benchmark v1.10 (section 5, Policies). The tool covers the part of the benchmark that can be read through the API. It does
not check the node and control-plane settings of sections 1 to 4, which need access to the machines.

`kube-system` and built-in system accounts are left out unless you pass `--include-system` or name the namespace
with `-n kube-system`: system components legitimately run privileged, and listing them hides the findings you can
act on. `kube-public` and `kube-node-lease` are reviewed like any other namespace.

Pod checks cover running pods and the pod templates of Deployments, DaemonSets, StatefulSets, ReplicaSets, Jobs and
CronJobs, so a CronJob between runs, a Deployment scaled to 0 or paused, or an old ReplicaSet is checked too. What a
running pod already shows is reported once, under the workload's name; a template that differs from its running pods
is reported separately, with the reason when known (paused, suspended, OnDelete, old revision). StatefulSet claim
templates are matched to host-backed PersistentVolumes they can bind.

## Options

| Option | Meaning |
|---|---|
| `--context NAME` | Cluster to review. Required. |
| `-n NAMESPACE` | Limit the review to a namespace. Repeatable. Cluster-wide roles and bindings are still read. |
| `--logs` | Also check the latest lines of container logs for credentials. Reads 200 lines (at most 256 KB) per container, from at most 200 containers; change with `--log-tail`, `--log-bytes`, `--log-max`. Log text is never stored, only masked hits. |
| `--include-system` | Also report on `kube-system` and system accounts (also done for a namespace named with `-n`). |
| `--pause SECONDS` | Wait between commands. Default 0.3. |
| `--kubeconfig FILE`, `--kubectl CMD` | Another kubeconfig file; another kubectl-compatible command. |
| `--allow-exec-credentials` | Allow a kubeconfig whose user runs a credential command (`exec`, `auth-provider`). Only for your own kubeconfig: the command runs on your machine. |
| `--fail-on SEVERITY` | Exit with 1 when a finding of this severity or higher exists. For pipelines. |
| `-o FOLDER` | Output folder. Default `k8s-audit-out`. |

Rebuild a report later, without touching the cluster:

```sh
k8s-readonly-audit analyze k8s-audit-out/snapshot.json --include-system -o again
```

## Run it with an account that can only read

The tool never writes, but the safest review uses an account that could not write even by mistake. One script
creates that account and a kubeconfig file for it:

```sh
rbac/make-kubeconfig.sh my-admin-context 4          # the token expires by itself after 4 hours
k8s-readonly-audit audit --kubeconfig auditor.kubeconfig --context readonly-audit
rbac/make-kubeconfig.sh my-admin-context --remove   # delete the account when the review is over
```

The script is the only part of this project that changes the cluster. It creates one ServiceAccount, one
ClusterRole and one ClusterRoleBinding, all named `readonly-auditor` and listed in `rbac/readonly-auditor.yaml`.
The role can read the reviewed resources and has no access to Secrets at all, so the report lists secrets under
"Not reviewed"; everything else is checked. When any resource cannot be read, the tool says so in the report and
continues.

If you are the reviewer and not the cluster owner, send the owner the YAML file and these three lines: they run the
script and hand you `auditor.kubeconfig`.

Treat a kubeconfig you receive like a script: a `users[].user.exec` or `auth-provider` entry runs a program on your
machine as you, `proxy-url` sends your traffic elsewhere and `as`/`as-groups` act as another identity. Before any
command that talks to the cluster, the tool reads the selected entry with `kubectl config view --minify` (credentials
redacted, nothing run) and refuses all of these. The file written by `make-kubeconfig.sh` holds only a server, its
CA and a token. If you review with your own kubeconfig and its cloud login plugin, pass `--allow-exec-credentials`;
never use that flag with a kubeconfig someone else gave you.

## Try it on a throwaway cluster

`lab/up.sh` starts a single-node cluster (k3s in Docker, reachable only from your machine) and loads deliberately
insecure examples: a privileged pod with the host file system mounted, passwords in a ConfigMap and in logs, an
anonymous role binding, a service account with administrator rights. Needs Docker and `kubectl`.

```sh
lab/up.sh
python3 -m k8s_readonly_audit audit --kubeconfig lab/kubeconfig --context k8s-audit-lab --logs
lab/down.sh
```

## Limits

- It has been run on small test clusters (Kubernetes 1.26, 1.30 and 1.34, with the same result on each) and, with generated data, at the size of a 4,000-pod cluster. It has not
  yet been run on every managed platform; a resource that a platform does not offer is reported as not reviewed.
- It reviews configuration through the API. It does not test the nodes, the cloud account, the container images or
  the network from inside a pod.
- Credential detection uses names and known formats. It will miss an unusual secret and may flag a harmless value;
  every hit is a prompt to look.
- RBAC is read from roles and bindings. Access granted outside RBAC (cloud identity mappings, webhooks, static
  tokens) is not visible.
- Pod Security is read from namespace labels. If a policy engine enforces the rules instead, NS-01 does not apply.
- Listing Secrets as a table needs the `list` permission on Secrets, which in Kubernetes also allows reading them.
  The tool never does; if you do not want the reviewing account to have that permission, use the supplied role.

## Tests

```sh
python3 -m unittest discover -s tests      # offline: uses a stand-in for kubectl
```

---

Published by [PXLSec](https://pxlsec.com/) (PXLSecurity LTD., Sofia, Bulgaria): independent penetration testing and
offensive security since 2014. Code is licensed under the [MIT licence](LICENSE). Questions: hello@pxlsec.com.
