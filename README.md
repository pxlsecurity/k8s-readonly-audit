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
  or a log line appears as `la*** (20 characters, sha256 a9f46528)`: enough to find and rotate it, never enough to
  use it. The snapshot file is sanitised the same way, so the output folder can be shared.
- **The cluster is always named.** `--context` is required, so a review can never run against whichever cluster
  happens to be current.
- **Polite and accountable.** A pause between commands, about 20 commands for a whole cluster, and a log of every
  command that was run.

No dependencies beyond `kubectl`: Python 3.8 or newer, standard library only.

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

| ID | Severity | Finding |
|---|---|---|
| RBAC-01 | Critical | Permissions granted to callers who have not signed in |
| RBAC-02 | High | Permissions granted to every signed-in account or every service account |
| RBAC-03 | High | Accounts with full cluster administrator rights |
| RBAC-04 | High | Roles that allow every action on every resource |
| RBAC-05 | High | Permissions that allow taking over other accounts (escalate, bind, impersonate, token creation, exec, node proxy) |
| RBAC-06 | Medium | Accounts that can read all secrets in their scope |
| RBAC-07 | Medium | Permissions given to the default service account |
| POD-01 | Critical | Privileged containers |
| POD-02 | Critical | Sensitive host folders mounted into pods (runtime socket, `/`, `/etc`, kubelet folder and similar) |
| POD-03 | High | Pods sharing the node's network, process or IPC namespace |
| POD-04 | High | Containers with powerful Linux capabilities added |
| POD-05 | High | Credentials written directly into pod definitions |
| POD-06 | Medium | Other host folders mounted into pods |
| POD-07 | Medium | Containers bound to a port on the node |
| POD-08 | Medium | Containers that may run as root |
| POD-09 | Medium | Containers that may gain more privileges |
| POD-10 | Low | Pods using the default service account with its token mounted |
| POD-11 | Low | Containers without resource limits |
| POD-12 | Low | Images without a fixed version |
| DATA-01 | High | Credentials stored in ConfigMaps |
| DATA-02 | High | Credentials printed in container logs (with `--logs`) |
| NET-01 | Medium | Namespaces without any network policy |
| NET-02 | Info | Services reachable from outside the cluster |
| NET-03 | Low | Ingresses without TLS |
| NS-01 | Medium | Namespaces where risky pod settings are not blocked (Pod Security Standards) |
| INFO-01 | Info | The review ran with full administrator rights |
| INFO-02 | Info | Versions in use (API server, kubelet, operating system, kernel, container runtime) |

`kube-system` and built-in system accounts are left out unless you pass `--include-system`: system components
legitimately run privileged, and listing them hides the findings you can act on.

## Options

| Option | Meaning |
|---|---|
| `--context NAME` | Cluster to review. Required. |
| `-n NAMESPACE` | Limit the review to a namespace. Repeatable. Cluster-wide roles and bindings are still read. |
| `--logs` | Also check the latest lines of container logs for credentials. Reads 200 lines (at most 256 KB) per container, from at most 200 containers; change with `--log-tail`, `--log-bytes`, `--log-max`. Log text is never stored, only masked hits. |
| `--include-system` | Also report on `kube-system` and system accounts. |
| `--pause SECONDS` | Wait between commands. Default 0.3. |
| `--kubeconfig FILE`, `--kubectl CMD` | Another kubeconfig file; another kubectl command (for example `oc`). |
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

- It has been run on small test clusters and, with generated data, at the size of a 4,000-pod cluster. It has not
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
