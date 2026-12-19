"""The checks. Each one reads the sanitised snapshot and returns findings."""

import re
from collections import defaultdict

SEVERITIES = ["critical", "high", "medium", "low", "info"]
# Left out unless --include-system or named with -n. kube-public and kube-node-lease are reviewed like any namespace
# (report, 19 Dec 2026).
SYSTEM_NAMESPACES = {"kube-system"}
DEFAULT_PUBLIC_ROLES = {"system:public-info-viewer", "system:discovery", "system:basic-user",
                        "system:service-account-issuer-discovery", "system:openshift:public-info-viewer"}
DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "DAC_OVERRIDE", "SYS_RAWIO",
                  "NET_RAW", "SYS_CHROOT", "BPF", "ALL"}
# Host folders that give control of the node or other workloads' credentials. A hostPath is sensitive when it is one
# of these, lies inside one, or is a parent that contains one (/, /var, /run). /var/run is the same as /run.
SENSITIVE_HOST_DIRS = ("/etc", "/root", "/proc", "/sys", "/dev", "/home", "/boot",
                       # binaries and libraries the node runs as root (report, 19 Dec 2026)
                       "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/opt/cni",
                       # kubelet, runtime and distribution state: credentials, certificates, join tokens
                       "/var/lib/kubelet", "/var/lib/docker", "/var/lib/containerd", "/var/lib/etcd",
                       "/var/lib/rancher", "/var/lib/k0s", "/var/lib/cni", "/var/snap/microk8s",
                       # crontabs and at jobs: writing one runs code as root on the node
                       "/var/spool/cron", "/var/spool/at",
                       "/run/docker", "/run/containerd", "/run/crio", "/run/podman", "/run/cri-dockerd", "/run/k3s",
                       # init-system and build-daemon control, systemd credentials and their host key (report, 19 Dec 2026)
                       "/run/systemd", "/run/buildkit", "/run/credentials", "/var/lib/systemd", "/run/snapd.socket",
                       "/run/snapd-snap.socket", "/run/dbus/system_bus_socket")
# Per-volume folders of the k3s local-path provisioner: each pod only sees its own volume there.
ORDINARY_HOST_DIRS = ("/var/lib/rancher/k3s/storage",)
# Container runtime sockets are matched by file name wherever they sit (report, 19 Dec 2026).
RUNTIME_SOCKETS = {"docker.sock", "containerd.sock", "crio.sock", "podman.sock", "cri-dockerd.sock",
                   "dockershim.sock", "buildkitd.sock", "snapd.socket", "system_bus_socket"}


def normalise_host_path(path):
    """Collapse //, resolve . and .. textually, drop a trailing / and map /var/run to /run."""
    parts = []
    for part in str(path).split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    if parts[:2] == ["var", "run"]:
        parts = parts[1:]
    return "/" + "/".join(parts)


def is_sensitive_host_path(path):
    norm = normalise_host_path(path)
    if norm.rsplit("/", 1)[-1] in RUNTIME_SOCKETS:
        return True
    if any(norm.startswith(d + "/") for d in ORDINARY_HOST_DIRS):
        return False
    prefix = norm.rstrip("/") + "/"
    return any(norm == d or norm.startswith(d + "/") or d.startswith(prefix) for d in SENSITIVE_HOST_DIRS)


# The matching recommendations of the CIS Kubernetes Benchmark (section 5, Policies; numbering of v1.9 and v1.10).
# A finding without an entry has no direct counterpart in the benchmark.
CIS_BENCHMARK = "CIS Kubernetes Benchmark v1.10"
CIS = {
    "RBAC-03": ["5.1.1"], "RBAC-04": ["5.1.3"], "RBAC-05": ["5.1.8", "5.1.10", "5.1.13"], "RBAC-06": ["5.1.2"],
    "RBAC-07": ["5.1.5"],
    "POD-01": ["5.2.2"], "POD-02": ["5.2.12"], "POD-03": ["5.2.3", "5.2.4", "5.2.5"], "POD-04": ["5.2.9"],
    "POD-06": ["5.2.12"], "POD-07": ["5.2.13"], "POD-08": ["5.2.7"], "POD-09": ["5.2.6"],
    "POD-10": ["5.1.5", "5.1.6"],
    "NET-01": ["5.3.2"], "NS-01": ["5.2.1"],
}


def finding(check, severity, title, why, fix, items):
    return {"id": check, "severity": severity, "title": title, "why": why, "fix": fix, "cis": CIS.get(check, []),
            "items": sorted(set(items))}


def _controller(obj):
    """The owner that controls an object. Other owner references do not make it part of a workload. Snapshots
    written before the controller flag was kept count their first owner (report, 19 Dec 2026)."""
    return next((o for o in obj.get("owner") or [] if o.get("controller", True)), None)


def workload(pod):
    """deployment/ns/name style label for the thing that owns a pod."""
    owner = _controller(pod)
    if not owner:
        return f"{pod['namespace']}/Pod/{pod['name']}"
    kind, name = owner["kind"], owner["name"]
    if kind == "ReplicaSet":
        kind, name = "Deployment", re.sub(r"-[a-z0-9]{6,10}$", "", name)
    elif kind == "Job":
        name = re.sub(r"-\d{6,}$", "", name)
    return f"{pod['namespace']}/{kind}/{name}"


def _service_account_identity(subject):
    """(namespace, name) for a service account subject, name None for all service accounts of a namespace.

    Service accounts can also be named as User system:serviceaccount:<ns>:<name> and Group
    system:serviceaccounts:<ns> (report, 19 Dec 2026)."""
    kind, name = subject["kind"], subject["name"]
    if kind == "ServiceAccount":
        return subject.get("namespace") or "", name
    parts = name.split(":")
    if kind == "User" and len(parts) == 4 and parts[:2] == ["system", "serviceaccount"] and parts[2] and parts[3]:
        return parts[2], parts[3]
    if kind == "Group" and len(parts) == 3 and parts[:2] == ["system", "serviceaccounts"] and parts[2]:
        return parts[2], None
    return None


def _subject(subject):
    identity = _service_account_identity(subject)
    if identity and subject["kind"] == "ServiceAccount":
        return f"ServiceAccount {identity[0] or '?'}/{identity[1]}"
    if identity and identity[1]:
        return f"ServiceAccount {identity[0]}/{identity[1]} (as User {subject['name']})"
    if identity:
        return f"every ServiceAccount in namespace {identity[0]} (Group {subject['name']})"
    return f"{subject['kind']} {subject['name']}"


def _skip_namespace(snap, namespace, include_system):
    """System namespaces are left out by default, unless the review was limited to them with -n."""
    return namespace in SYSTEM_NAMESPACES and not include_system \
        and namespace not in (snap.get("namespaces_filter") or [])


def _is_system_subject(subject, requested=()):
    name = subject["name"]
    identity = _service_account_identity(subject)
    if identity:
        return identity[0] in SYSTEM_NAMESPACES and identity[0] not in requested
    return name.startswith("system:") and name not in ("system:anonymous", "system:unauthenticated",
                                                       "system:authenticated", "system:serviceaccounts")


IMPERSONATE_RESOURCES = ("users", "groups", "serviceaccounts", "uids", "userextras", "userextras/scopes",
                         "userextras/remote-client-ip", "userextras/reason")


def _resource_matches(pattern, resource):
    """RBAC matching: "*" is every resource, "*/exec" is the exec subresource of every resource."""
    if pattern in ("*", resource):
        return True
    return pattern.startswith("*/") and "/" in resource and resource.split("/", 1)[1] == pattern[2:]


def _grants(rule, verbs, resources):
    verb_ok = "*" in rule["verbs"] or any(v in rule["verbs"] for v in verbs)
    res_ok = any(_resource_matches(p, r) for p in rule["resources"] for r in resources)
    return verb_ok and res_ok


# What the built-in public roles hold, and nothing more: the self-review checks and the discovery, health and
# service-account-issuer paths. A role named like a built-in passes only if all its rules fit (reports, 19 Dec 2026).
SELF_REVIEW_RESOURCES = {"selfsubjectaccessreviews", "selfsubjectrulesreviews", "selfsubjectreviews"}
SELF_REVIEW_GROUPS = {"authorization.k8s.io", "authentication.k8s.io"}
PUBLIC_URLS = {"/api", "/api/*", "/apis", "/apis/*", "/version", "/healthz", "/livez", "/readyz", "/openapi",
               "/openapi/*", "/.well-known/openid-configuration", "/openid/v1/jwks"}


def _is_harmless_public_role(role):
    """True when a role holds only what the built-in discovery roles hold."""
    if role is None:
        return True       # dangling reference: it grants nothing
    for rule in role["rules"]:
        verbs = set(rule.get("verbs") or [])
        resources, urls = set(rule.get("resources") or []), set(rule.get("nonResourceURLs") or [])
        if resources and not (verbs <= {"create"} and resources <= SELF_REVIEW_RESOURCES
                              and set(rule.get("apiGroups") or []) <= SELF_REVIEW_GROUPS):
            return False
        if urls and not (verbs <= {"get"} and {u.rstrip("/") or "/" for u in urls} <= PUBLIC_URLS):
            return False
    return True


def check_rbac(snap, include_system):
    res = snap["resources"]
    roles = {("ClusterRole", "", r["name"]): r for r in res.get("clusterroles", [])}
    roles.update({("Role", r["namespace"], r["name"]): r for r in res.get("roles", [])})
    bindings = [dict(b, scope="cluster") for b in res.get("clusterrolebindings", [])] + \
               [dict(b, scope=b["namespace"]) for b in res.get("rolebindings", [])]
    out = []
    admins, anonymous, everyone, wildcard, secret_readers, escalators, default_sa = [], [], [], [], [], [], []
    for binding in bindings:
        ref = binding["roleRef"]
        role = roles.get((ref["kind"], "" if ref["kind"] == "ClusterRole" else binding["namespace"], ref["name"]))
        where = "the whole cluster" if binding["scope"] == "cluster" else f"namespace {binding['scope']}"
        for subject in binding["subjects"]:
            label = f"{_subject(subject)} -> {ref['kind']} {ref['name']} in {where} (binding {binding['name']})"
            # Only the built-in ClusterRole is exempt below; a namespaced Role that happens to be named
            # cluster-admin is checked like any other role.
            builtin_admin = ref["kind"] == "ClusterRole" and ref["name"] == "cluster-admin"
            builtin_system = ref["kind"] == "ClusterRole" and ref["name"].startswith("system:")
            # The public-role exemption needs the real ClusterRole with harmless rules, not just the name
            # (report, 19 Dec 2026).
            public_ok = ref["kind"] == "ClusterRole" and ref["name"] in DEFAULT_PUBLIC_ROLES \
                and _is_harmless_public_role(role)
            to_everyone = subject["name"] in ("system:authenticated", "system:serviceaccounts")
            system = _is_system_subject(subject, snap.get("namespaces_filter") or ())
            identity = _service_account_identity(subject)
            namespace_group = bool(identity) and identity[1] is None
            if subject["name"] in ("system:anonymous", "system:unauthenticated") and not public_ok:
                anonymous.append(label)
                continue
            if to_everyone and not public_ok:
                everyone.append(label)
            # cluster-admin is reported here only. A RoleBinding to it gives every right in that namespace, and the
            # RBAC-04/05/06 legs below skip cluster-admin, so it must not be limited to cluster scope (report,
            # 19 Dec 2026).
            if builtin_admin and (include_system or not system) \
                    and subject["name"] != "system:masters":
                admins.append(label if binding["scope"] == "cluster"
                              else f"{label}: full administrator rights in this namespace")
            if identity and identity[1] == "default" and (include_system or not system):
                default_sa.append(label)
            # A namespace's service-account group shares the grant with every workload identity there: reported under
            # RBAC-02 when the grant is one of the dangerous ones below.
            if namespace_group and builtin_admin and (include_system or not system) and not public_ok:
                everyone.append(label)
            if role is None or (system and not include_system) or \
                    builtin_system and not include_system and not (to_everyone or namespace_group):
                continue
            before = len(wildcard) + len(secret_readers) + len(escalators)
            for rule in role["rules"]:
                if "*" in rule["verbs"] and "*" in rule["resources"] and not builtin_admin:
                    wildcard.append(label)
                if _grants(rule, ("get", "list", "watch"), ("secrets",)) and not rule["resourceNames"] \
                        and not builtin_admin:
                    secret_readers.append(label)
                # "*" in verbs includes escalate, bind and impersonate (report, 19 Dec 2026). Scoped to the resources
                # those verbs act on, so a stray verb on an unrelated resource is not flagged.
                if _grants(rule, ("escalate", "bind"), ("roles", "clusterroles")) or \
                        _grants(rule, ("impersonate",), IMPERSONATE_RESOURCES) or \
                        _grants(rule, ("create",), ("serviceaccounts/token", "pods/exec", "pods/attach")) or \
                        _grants(rule, ("get", "create"), ("nodes/proxy",)):
                    if not builtin_admin and ref["name"] not in ("admin", "edit"):
                        escalators.append(label)
            if namespace_group and len(wildcard) + len(secret_readers) + len(escalators) > before and not public_ok:
                everyone.append(label)
    if anonymous:
        out.append(finding("RBAC-01", "critical", "Permissions granted to callers who have not signed in",
                           "Anyone who can reach the API server gets these permissions without any credentials.",
                           "Delete these bindings. Nothing outside the default discovery roles should be bound to "
                           "system:anonymous or system:unauthenticated.", anonymous))
    if everyone:
        out.append(finding("RBAC-02", "high", "Permissions granted to every signed-in account or every service account",
                           "Every user and every workload in the cluster, or every workload identity in the named "
                           "namespace, inherits these permissions, including workloads that were compromised.",
                           "Bind the role to the specific users, groups or service accounts that need it.", everyone))
    if admins:
        out.append(finding("RBAC-03", "high", "Accounts with full administrator rights (cluster-admin)",
                           "Bound for the whole cluster, cluster-admin can read every secret and run anything on every "
                           "node. Bound in a namespace, it can do anything in that namespace, including reading its "
                           "secrets and changing who has access there. Each extra holder is one more way in.",
                           "Keep cluster-admin for a small break-glass group. Give people and automation a role that "
                           "matches their task, limited to their namespaces.", admins))
    if wildcard:
        out.append(finding("RBAC-04", "high", "Roles that allow every action on every resource",
                           "A role with * on * is administrator access under another name.",
                           "List the verbs and resources the workload really uses.", wildcard))
    if escalators:
        out.append(finding("RBAC-05", "high", "Permissions that allow taking over other accounts",
                           "escalate, bind, impersonate, token creation, exec into pods and node proxy access each let "
                           "the holder act with someone else's permissions.",
                           "Remove these verbs unless the component is an operator that needs them, and limit them "
                           "to named resources.", escalators))
    if secret_readers:
        out.append(finding("RBAC-06", "medium", "Accounts that can read all secrets in their scope",
                           "Reading secrets gives database passwords, API keys and other service accounts' tokens.",
                           "Limit get on secrets to named secrets with resourceNames, and do not grant list or watch.",
                           secret_readers))
    if default_sa:
        out.append(finding("RBAC-07", "medium", "Permissions given to the default service account",
                           "Every pod that does not name a service account runs as 'default' and receives these "
                           "permissions.",
                           "Create a dedicated service account per workload and leave 'default' without bindings.",
                           default_sa))
    return out


def _effective(container, pod, key):
    value = container["securityContext"].get(key)
    return pod["securityContext"].get(key) if value is None else value


def _storage_index(snap):
    res = snap["resources"]
    return ({(c["namespace"], c["name"]): c for c in res.get("persistentvolumeclaims", [])},
            {v["name"]: v for v in res.get("persistentvolumes", [])})


def _claimed_volume(volumes, namespace, claim_name):
    """The PersistentVolume bound to a claim, by the claim's volumeName or the volume's claimRef."""
    claims, pvs = volumes
    claim = claims.get((namespace, claim_name))
    if claim and claim.get("volumeName") in pvs:
        return pvs[claim["volumeName"]]
    return next((v for v in pvs.values()
                 if v.get("claimRef") == {"namespace": namespace, "name": claim_name}), None)


WORKLOAD_KINDS = {"deployments": "Deployment", "daemonsets": "DaemonSet", "statefulsets": "StatefulSet",
                  "replicasets": "ReplicaSet", "jobs": "Job", "cronjobs": "CronJob"}


def _workload_index(snap):
    res = snap["resources"]
    return {(kind, w["namespace"], w["name"]): w for key, kind in WORKLOAD_KINDS.items() for w in res.get(key, [])}


def _top(objects, kind, namespace, name):
    """Follow controllers (ReplicaSet -> Deployment, Job -> CronJob) through the objects that were read."""
    for _ in range(5):
        owner = _controller(objects.get((kind, namespace, name), {}))
        if not owner or (owner["kind"], namespace, owner["name"]) not in objects:
            break
        kind, name = owner["kind"], owner["name"]
    return kind, namespace, name


def _top_owner(objects, pod):
    """The workload that controls a pod, or None when it was not read."""
    owner = _controller(pod)
    if not owner or (owner["kind"], pod["namespace"], owner["name"]) not in objects:
        return None
    return _top(objects, owner["kind"], pod["namespace"], owner["name"])


def _template_note(objects, key, obj, has_running):
    """Why a template may differ from what runs, when the objects say so."""
    kind = key[0]
    if kind == "CronJob":
        return f"schedule {obj.get('schedule')}" + (", suspended" if obj.get("suspend") else "")
    owner = _controller(obj)
    owned = owner and (owner["kind"], key[1], owner["name"]) in objects
    reasons = []
    if kind == "Deployment" and obj.get("paused"):
        reasons.append("paused")
    if kind == "StatefulSet" and obj.get("updateStrategy") == "OnDelete":
        reasons.append("updateStrategy OnDelete")
    if kind == "Job" and obj.get("suspend"):
        reasons.append("suspended")
    if kind == "ReplicaSet" and owned:
        reasons.append("old revision of Deployment " + owner["name"] if obj.get("replicas") == 0
                       else "ReplicaSet of Deployment " + owner["name"])
    elif kind == "Job" and owned:
        reasons.append(f"Job of {owner['kind']} {owner['name']}")
    if not reasons:
        reasons.append("template differs from the running pods" if has_running else "no running pod")
    return ", ".join(reasons)


def _selector_matches(selector, labels):
    for key, value in (selector.get("matchLabels") or {}).items():
        if labels.get(key) != value:
            return False
    for expr in selector.get("matchExpressions") or []:
        key, op, values = expr["key"], expr["operator"], expr.get("values") or []
        if op == "In" and labels.get(key) not in values or op == "NotIn" and key in labels and labels[key] in values \
                or op == "Exists" and key not in labels or op == "DoesNotExist" and key in labels \
                or op not in ("In", "NotIn", "Exists", "DoesNotExist"):
            return False
    return True


def _bindable_volumes(template, pvs, namespace, bound_pattern=None, skip_claims=()):
    """Sensitive host-backed PersistentVolumes a claim template can bind (available, same class, selector or
    volumeName match), or has bound under a claim name matching bound_pattern. Yields (pv, state)."""
    for pv in pvs.values():
        source = pv["source"]
        if source["kind"] not in ("hostPath", "local") or not is_sensitive_host_path(source["path"]):
            continue
        claim = pv.get("claimRef") or {}
        bound_here = bool(bound_pattern) and claim.get("namespace") == namespace \
            and bool(bound_pattern.match(claim.get("name") or ""))
        if bound_here and claim["name"] in skip_claims:
            continue          # reported through the running pod
        available = pv.get("phase") == "Available" or (not pv.get("phase") and not claim.get("name"))
        if not bound_here:
            wanted, have = template.get("storageClassName"), pv.get("storageClassName") or ""
            if not available or not (wanted == have or (wanted is None and have == "")):
                continue
            if template.get("volumeName") and template["volumeName"] != pv["name"]:
                continue
            if template.get("selector") and not _selector_matches(template["selector"], pv.get("labels") or {}):
                continue
        yield pv, (f"bound to claim {claim['name']}" if bound_here else "available")


def _claim_template_volumes(sts, pvs, running_claims):
    """Sensitive host-backed volumes a StatefulSet's claim templates can bind or have bound (report, 19 Dec 2026)."""
    out = []
    for template in sts.get("claimTemplates") or []:
        pattern = re.compile(rf"^{re.escape(template['name'])}-{re.escape(sts['name'])}-\d+$")
        for pv, state in _bindable_volumes(template, pvs, sts["namespace"], pattern, running_claims):
            out.append(f"{sts['namespace']}/StatefulSet/{sts['name']} (claim template {template['name']}): "
                       f"{pv['source']['path']} through PersistentVolume {pv['name']} ({pv['source']['kind']}, "
                       f"{state})")
    return out


def _review_pod(pod, name, buckets, volumes, template=False):
    if pod["hostNetwork"]:
        buckets["host-ns"].append(f"{name}: hostNetwork")
    if pod["hostPID"]:
        buckets["host-ns"].append(f"{name}: hostPID")
    if pod["hostIPC"]:
        buckets["host-ns"].append(f"{name}: hostIPC")
    mounts = defaultdict(list)
    for container in pod["containers"] + pod["initContainers"]:
        for mount in container.get("volumeMounts") or []:
            mounts[mount.get("name")].append(bool(mount.get("readOnly")))
    for volume in pod["hostPaths"]:
        # Read-only does not lower the severity: reading /etc/kubernetes or kubelet credentials is enough.
        note = " (read-only)" if mounts.get(volume.get("name")) and all(mounts[volume.get("name")]) else ""
        key = "hostpath-sensitive" if is_sensitive_host_path(volume["path"]) else "hostpath"
        buckets[key].append(f"{name}: {volume['path']}{note}")
    for claim in pod.get("claims", []):
        pv = _claimed_volume(volumes, pod["namespace"], claim["claimName"])
        if pv and pv["source"]["kind"] in ("hostPath", "local") and is_sensitive_host_path(pv["source"]["path"]):
            # Ordinary node folders behind a volume are normal local storage and are not reported.
            ro = claim.get("readOnly") or (mounts.get(claim.get("name")) and all(mounts[claim.get("name")]))
            buckets["hostpath-sensitive"].append(
                f"{name}: {pv['source']['path']} through PersistentVolumeClaim {claim['claimName']} -> "
                f"PersistentVolume {pv['name']} ({pv['source']['kind']})" + (" (read-only)" if ro else ""))
    # Generic ephemeral volumes (report, 19 Dec 2026): a running pod's claim is <pod>-<volume>; a template can bind
    # any available volume its claim template matches.
    for volume in pod.get("ephemeral", []):
        if template:
            for pv, state in _bindable_volumes(volume, volumes[1], pod["namespace"]):
                buckets["hostpath-sensitive"].append(
                    f"{name}: {pv['source']['path']} through ephemeral volume {volume['name']} -> "
                    f"PersistentVolume {pv['name']} ({pv['source']['kind']}, {state})")
            continue
        claim_name = f"{pod['name']}-{volume['name']}"
        pv = _claimed_volume(volumes, pod["namespace"], claim_name)
        if pv and pv["source"]["kind"] in ("hostPath", "local") and is_sensitive_host_path(pv["source"]["path"]):
            buckets["hostpath-sensitive"].append(
                f"{name}: {pv['source']['path']} through ephemeral volume {volume['name']} (claim {claim_name}) -> "
                f"PersistentVolume {pv['name']} ({pv['source']['kind']})")
    if pod["serviceAccount"] == "default" and pod["automount"] is not False:
        buckets["default-token"].append(name)
    for container in pod["containers"] + pod["initContainers"]:
        label = f"{name} (container {container['name']})"
        ctx = container["securityContext"]
        if ctx.get("privileged"):
            buckets["privileged"].append(label)
        added = [c.upper().replace("CAP_", "") for c in (ctx.get("capabilities") or {}).get("add") or []]
        risky = sorted(set(added) & DANGEROUS_CAPS)
        if risky:
            buckets["caps"].append(f"{label}: {', '.join(risky)}")
        if ctx.get("allowPrivilegeEscalation") is not False and not ctx.get("privileged"):
            buckets["escalation"].append(label)
        run_as_user = _effective(container, pod, "runAsUser")
        if run_as_user == 0 or (run_as_user is None and _effective(container, pod, "runAsNonRoot") is not True):
            buckets["root"].append(label + (": runAsUser 0" if run_as_user == 0 else ""))
        if not container["limits"]:
            buckets["limits"].append(label)
        image = container["image"]
        tag = image.rsplit("/", 1)[-1]
        if "@sha256:" not in image and (":" not in tag or tag.endswith(":latest")):
            buckets["latest"].append(f"{label}: {image}")
        for port in container["ports"]:
            if port.get("hostPort"):
                buckets["hostport"].append(f"{label}: host port {port['hostPort']}")
        for env in container["env"]:
            if env.get("finding"):
                buckets["env"].append(f"{label}: {env['name']} = {env['finding']['masked']} ({env['finding']['reason']})")


def check_pods(snap, include_system):
    buckets = defaultdict(list)
    volumes = _storage_index(snap)
    objects = _workload_index(snap)
    running = defaultdict(list)
    seen = set()          # (bucket, item) already reported, with the workload's own label

    def add(found, rename=None):
        for key, items in found.items():
            for item in items:
                if (key, item) not in seen:
                    seen.add((key, item))
                    buckets[key].append(rename(item) if rename else item)

    for pod in snap["resources"].get("pods", []):
        if _skip_namespace(snap, pod["namespace"], include_system):
            continue
        if pod.get("phase") in ("Succeeded", "Failed"):
            continue
        owner = _top_owner(objects, pod)
        if owner:
            running[owner].append(pod)
        found = defaultdict(list)
        _review_pod(pod, f"{pod['namespace']}/{owner[0]}/{owner[2]}" if owner else workload(pod), found, volumes)
        add(found)
    # Every workload template is checked, so a CronJob between runs, a Deployment scaled to 0 or paused, or an old
    # ReplicaSet is covered. Findings the running pods already show are not repeated (reports, 19 Dec 2026).
    templates = [(key, obj, _top(objects, *key)) for key, obj in objects.items()
                 if not _skip_namespace(snap, key[1], include_system) and not (key[0] == "Job" and obj.get("finished"))]
    for key, obj, top in sorted(templates, key=lambda t: (t[0] != t[2], t[0])):
        top_label = f"{top[1]}/{top[0]}/{top[2]}"
        label = f"{key[1]}/{key[0]}/{key[2]} ({_template_note(objects, key, obj, top in running)})"
        found = defaultdict(list)
        _review_pod(obj["template"], top_label, found, volumes, template=True)
        add(found, lambda item: label + item[len(top_label):])
        if key[0] == "StatefulSet":
            claims = {c["claimName"] for p in running.get(key, []) for c in p.get("claims", [])}
            buckets["hostpath-sensitive"] += _claim_template_volumes(obj, volumes[1], claims)
    spec = [
        ("POD-01", "privileged", "critical", "Privileged containers",
         "A privileged container has full access to the node: it can read every other pod's data and take over the host.",
         "Remove privileged: true. Grant single capabilities where a real need exists."),
        ("POD-02", "hostpath-sensitive", "critical", "Sensitive host folders mounted into pods",
         "Mounts such as the container runtime socket, /etc, /usr or the kubelet folder let the pod control the node or "
         "read other workloads' credentials, whether mounted directly or through a host-backed PersistentVolume. "
         "Read-only mounts are included: reading node credentials is enough.",
         "Remove the hostPath volume. Use the Kubernetes API, a CSI driver or a projected volume for what the pod needs."),
        ("POD-03", "host-ns", "high", "Pods sharing the node's network, process or IPC namespace",
         "The pod can see or reach what the node sees: local-only services, other pods' processes, node traffic.",
         "Remove hostNetwork, hostPID and hostIPC unless the workload is a node agent that cannot work without them."),
        ("POD-04", "caps", "high", "Containers with powerful Linux capabilities added",
         "Capabilities such as SYS_ADMIN, NET_ADMIN or SYS_PTRACE are common steps in container escapes.",
         "Drop ALL capabilities and add back only the specific one the process needs."),
        ("POD-05", "env", "high", "Credentials written directly into pod definitions",
         "A literal value in env is readable by anyone who can view the pod or its deployment, and ends up in backups "
         "and version control. Values are shown masked.",
         "Move the value to a Secret (or an external secret store) and reference it with secretKeyRef. Rotate it."),
        ("POD-06", "hostpath", "medium", "Other host folders mounted into pods",
         "Any hostPath ties the pod to the node's file system and can expose node data.",
         "Prefer persistent volumes. If the mount must stay, make it read-only and as narrow as possible."),
        ("POD-07", "hostport", "medium", "Containers bound to a port on the node",
         "A hostPort exposes the container on every node address, outside Service and NetworkPolicy control in many setups.",
         "Expose the workload through a Service."),
        ("POD-08", "root", "medium", "Containers that may run as root",
         "A process running as root inside the container makes any escape or file system mistake far more serious.",
         "Set runAsNonRoot: true and a numeric runAsUser in the pod security context."),
        ("POD-09", "escalation", "medium", "Containers that may gain more privileges",
         "Without allowPrivilegeEscalation: false, a process can gain privileges through setuid binaries.",
         "Set allowPrivilegeEscalation: false on every container."),
        ("POD-10", "default-token", "low", "Pods using the default service account with its token mounted",
         "The token gives the pod an identity towards the API server that it usually does not need.",
         "Set automountServiceAccountToken: false, or use a dedicated service account."),
        ("POD-11", "limits", "low", "Containers without resource limits",
         "One container can exhaust the node's memory or CPU and take neighbours down with it.",
         "Set memory and CPU limits."),
        ("POD-12", "latest", "low", "Images without a fixed version",
         "With :latest or no tag, what runs can change without a deployment and cannot be traced to a build.",
         "Pin images to a version tag, or better to a digest."),
    ]
    return [finding(cid, sev, title, why, fix, buckets[key]) for cid, key, sev, title, why, fix in spec if buckets[key]]


def check_network(snap, include_system):
    res, out = snap["resources"], []
    policies = {p["namespace"] for p in res.get("networkpolicies", [])}
    with_pods = {p["namespace"] for p in res.get("pods", []) if p.get("phase") not in ("Succeeded", "Failed")}
    open_ns = sorted(ns for ns in with_pods - policies if not _skip_namespace(snap, ns, include_system))
    if open_ns and "networkpolicies" not in snap["unreadable"]:
        out.append(finding("NET-01", "medium", "Namespaces without any network policy",
                           "Without a NetworkPolicy every pod in the cluster can connect to these pods, so one "
                           "compromised workload can reach all of them.",
                           "Add a default-deny policy per namespace and allow the connections that are needed.", open_ns))
    exposed = []
    for svc in res.get("services", []):
        if _skip_namespace(snap, svc["namespace"], include_system):
            continue
        ports = ", ".join(str(p.get("nodePort") or p.get("port")) for p in svc["ports"])
        if svc["type"] == "LoadBalancer":
            exposed.append(f"{svc['namespace']}/{svc['name']}: LoadBalancer {', '.join(a for a in svc['loadBalancer'] if a) or '(no address yet)'} ports {ports}")
        elif svc["type"] == "NodePort":
            exposed.append(f"{svc['namespace']}/{svc['name']}: NodePort {ports} on every node")
        elif svc["externalIPs"]:
            exposed.append(f"{svc['namespace']}/{svc['name']}: external IP {', '.join(svc['externalIPs'])}")
    if exposed:
        out.append(finding("NET-02", "info", "Services reachable from outside the cluster",
                           "Each of these is part of the attack surface. Confirm that every one is meant to be exposed "
                           "and to whom.",
                           "Remove what is not needed; put the rest behind an ingress with authentication, or restrict "
                           "source addresses.", exposed))
    plain = [f"{i['namespace']}/{i['name']}: {', '.join(h or '*' for h in i['hosts']) or '*'}"
             for i in res.get("ingresses", []) if not i["tlsHosts"]]
    if plain:
        out.append(finding("NET-03", "low", "Ingresses without TLS",
                           "Traffic to these hosts is not encrypted by the ingress (it may be encrypted by a load "
                           "balancer in front: check).",
                           "Add a tls section with a certificate for each host.", plain))
    return out


def check_namespaces(snap, include_system):
    with_pods = {p["namespace"] for p in snap["resources"].get("pods", [])}
    missing = sorted(ns["name"] for ns in snap["resources"].get("namespaces", [])
                     if ns["name"] in with_pods and ns["name"] not in SYSTEM_NAMESPACES
                     and ns["podSecurity"].get("enforce") not in ("baseline", "restricted"))
    if not missing:
        return []
    return [finding("NS-01", "medium", "Namespaces where risky pod settings are not blocked",
                    "These namespaces do not enforce the baseline or restricted Pod Security Standard, so anyone "
                    "allowed to create pods there can create a privileged one. (If a policy engine such as Kyverno or "
                    "Gatekeeper enforces this instead, this finding does not apply.)",
                    "Label the namespace: pod-security.kubernetes.io/enforce=baseline (or restricted).", missing)]


def check_data(snap, include_system):
    out, in_configmaps = [], []
    for cm in snap["resources"].get("configmaps", []):
        if _skip_namespace(snap, cm["namespace"], include_system):
            continue
        for hit in cm["findings"]:
            in_configmaps.append(f"{cm['namespace']}/{cm['name']} key {hit['key']}: {hit['masked']} ({hit['reason']})")
    if in_configmaps:
        out.append(finding("DATA-01", "high", "Credentials stored in ConfigMaps",
                           "ConfigMaps are not meant for secrets: they are readable by far more accounts than Secrets "
                           "and are not covered by secret encryption. Values are shown masked.",
                           "Move each value to a Secret or an external secret store, then rotate it.", in_configmaps))
    logs = snap.get("logs") or {}
    in_logs = [f"{h['namespace']}/{h['pod']} (container {h['container']}), line {h['line']} of the sample: {h['masked']} ({h['reason']})"
               for h in logs.get("findings", [])]
    if in_logs:
        out.append(finding("DATA-02", "high", "Credentials printed in container logs",
                           "Logs are copied to log platforms and read by many people. A credential in a log line is "
                           "exposed to all of them. Values are shown masked.",
                           "Stop logging the value at its source, rotate it, and purge it from the log store.", in_logs))
    return out


def check_access(snap, include_system):
    out = []
    if snap.get("is_admin"):
        out.append(finding("INFO-01", "info", "The review ran with full administrator rights",
                           "The account used for this review can do anything in the cluster. The tool only reads, but "
                           "a read-only account is the safer choice for reviews.",
                           "Use the ClusterRole in rbac/readonly-auditor.yaml for future runs.",
                           [f"context {snap['context']}"]))
    nodes = [f"{n['name']}: kubelet {n['kubeletVersion']}, {n['osImage']}, kernel {n['kernelVersion']}, "
             f"{n['containerRuntimeVersion']}" for n in snap["resources"].get("nodes", [])]
    out.append(finding("INFO-02", "info", "Versions in use",
                       "Compare with the versions your provider still supports; clusters on unsupported versions do "
                       "not receive security fixes.",
                       "Plan upgrades before a version leaves support.",
                       [f"API server: {snap.get('server_version', 'unknown')}"] + nodes))
    return out


# Resources whose admission requests carry credentials or decide what runs, by API group (reports, 19 Dec 2026).
ADMISSION_SENSITIVE = {("", "secrets"), ("", "pods"), ("", "configmaps"), ("", "serviceaccounts"),
                       ("authentication.k8s.io", "tokenreviews"),
                       ("authorization.k8s.io", "subjectaccessreviews"),
                       ("authorization.k8s.io", "localsubjectaccessreviews"),
                       ("certificates.k8s.io", "certificatesigningrequests")}
REVIEW_RESOURCES = {"tokenreviews", "subjectaccessreviews", "localsubjectaccessreviews"}
# Rights in a webhook's namespace that let someone put their own code behind its Service.
TAKEOVER_RIGHTS = [("apps", ("deployments", "daemonsets", "statefulsets", "replicasets"), ("create", "update", "patch")),
                   ("", ("pods",), ("create",)),
                   ("", ("pods/exec", "pods/attach"), ("create",)),
                   ("", ("services",), ("update", "patch")),
                   ("", ("endpoints",), ("create", "update", "patch")),
                   ("discovery.k8s.io", ("endpointslices",), ("create", "update", "patch"))]


def _webhook_sensitive_resources(webhook):
    found = set()
    for rule in webhook["rules"]:
        groups = set(rule["apiGroups"])
        for resource in rule["resources"]:
            base = resource.split("/", 1)[0]
            found |= {name for group, name in ADMISSION_SENSITIVE
                      if (group in groups or "*" in groups) and base in (name, "*")}
    return found


def _webhooks(res):
    for kind, key in (("mutating", "mutatingwebhookconfigurations"), ("validating", "validatingwebhookconfigurations")):
        for config in res.get(key, []):
            for webhook in config.get("webhooks", []):
                label = f"{kind.capitalize()}WebhookConfiguration {config['name']} / webhook {webhook['name']}"
                yield kind, label, webhook


def service_backed_sensitive_webhooks(res):
    """Labels of webhooks that receive sensitive resources through an in-cluster Service reference."""
    return [label for _, label, hook in _webhooks(res)
            if hook["clientConfig"].get("service") and _webhook_sensitive_resources(hook)]


def _service_outside(snap, ref):
    """A description when a Service used by a webhook or APIService leads outside the cluster, else None.

    The API server spreads calls over every ready endpoint of the Service, whether or not a selector created it. An
    endpoint counts as in the cluster only when it is a pod in the Service's namespace that matches its selector
    (any pod there for a Service without a selector). Reports, 19 Dec 2026."""
    res = snap["resources"]
    svc = next((s for s in res.get("services", [])
                if (s["namespace"], s["name"]) == (ref.get("namespace"), ref.get("name"))), None)
    if svc is None:
        return None
    where = f"Service {svc['namespace']}/{svc['name']}"
    if svc["type"] == "ExternalName":
        return f"{where} of type ExternalName pointing at {svc.get('externalName') or '?'}"
    if svc.get("emptySelector"):
        # An empty selector matches every pod in the namespace (report, 19 Dec 2026).
        return f"{where}: selector {{}} makes every pod in namespace {svc['namespace']} an endpoint"
    if "pods" in snap.get("unreadable", {}):
        return None
    pods = [p for p in res.get("pods", []) if p.get("phase") not in ("Succeeded", "Failed")]
    selector = svc.get("selector")
    selector = selector if isinstance(selector, dict) else {}     # older snapshots only kept whether there was one
    local = [p for p in pods if p["namespace"] == svc["namespace"]]
    trusted = [p for p in local if all((p.get("labels") or {}).get(k) == v for k, v in selector.items())]
    ready, fallback = set(), set()
    for piece in res.get("endpointslices", []):
        if (piece["namespace"], piece["service"]) != (svc["namespace"], svc["name"]):
            continue
        # Snapshots written before conditions were kept list ready addresses only.
        for endpoint in piece.get("endpoints") or [{"addresses": piece.get("addresses") or [], "ready": True}]:
            if endpoint.get("ready", True):
                ready |= set(endpoint["addresses"])
            elif endpoint.get("serving") and endpoint.get("terminating"):
                # kube-proxy sends traffic to serving, terminating endpoints when no endpoint is ready.
                fallback |= set(endpoint["addresses"])
    trusted_ips = {ip for p in trusted for ip in p.get("podIPs") or []}
    owners = {ip: f"{p['namespace']}/{p['name']}" for p in pods for ip in p.get("podIPs") or []}

    def describe(addresses):
        return ", ".join(f"{a} (pod {owners[a]})" if a in owners else a for a in sorted(addresses))

    outside, late = ready - trusted_ips, fallback - trusted_ips - ready
    if not outside and not late:
        return None
    parts = [describe(outside)] if outside else []
    if late:
        # Flagged even while a ready pod exists: the endpoint takes the traffic as soon as no ready one is left.
        when = "once the ready endpoints go away" if ready else "now, as no endpoint is ready"
        parts.append(f"{describe(late)} (serving while terminating; receives traffic {when})")
    targets = "; ".join(parts)
    if not selector:
        note = "has no pod selector"
    elif not trusted:
        note = "has a selector that matches no pod"
    else:
        note = "has a selector and an extra EndpointSlice"
    return f"{where} {note} and sends to {targets}"


def _takeover_holders(snap, namespace, include_system):
    """Accounts outside the webhook's own namespace that can replace what runs behind a Service in namespace."""
    res = snap["resources"]
    roles = {("ClusterRole", "", r["name"]): r for r in res.get("clusterroles", [])}
    roles.update({("Role", r["namespace"], r["name"]): r for r in res.get("roles", [])})
    holders = defaultdict(set)
    bindings = [dict(b, namespace="") for b in res.get("clusterrolebindings", [])] + \
        [b for b in res.get("rolebindings", []) if b["namespace"] == namespace]
    for binding in bindings:
        ref = binding["roleRef"]
        if ref["kind"] == "ClusterRole" and ref["name"] == "cluster-admin":
            continue          # reported under RBAC-03
        role = roles.get((ref["kind"], "" if ref["kind"] == "ClusterRole" else binding["namespace"], ref["name"]))
        if role is None:
            continue
        for subject in binding["subjects"]:
            identity = _service_account_identity(subject)
            if identity and identity[0] == namespace:
                continue      # the webhook's own components
            if _is_system_subject(subject, snap.get("namespaces_filter") or ()) and not include_system:
                continue
            for rule in role["rules"]:
                if not rule.get("resources"):
                    continue
                for group, resources, verbs in TAKEOVER_RIGHTS:
                    if group not in rule["apiGroups"] and "*" not in rule["apiGroups"]:
                        continue
                    for resource in resources:
                        if any(_resource_matches(p, resource) for p in rule["resources"]):
                            holders[_subject(subject)] |= {f"{v} {resource}" for v in verbs
                                                           if v in rule["verbs"] or "*" in rule["verbs"]}
    return {who: rights for who, rights in holders.items() if rights}


def check_admission(snap, include_system):
    """Look at how admission webhooks and API extensions are wired, not at whether they exist."""
    res = snap["resources"]
    external = {"mutating": [], "validating": []}
    weak_tls, fail_open, warn_only, takeover, outside_api = [], [], [], [], []
    for kind, label, webhook in _webhooks(res):
        client = webhook["clientConfig"]
        sensitive = _webhook_sensitive_resources(webhook)
        # Kubernetes 1.37 and later leave these review requests out of admission by default; older clusters send them.
        note = " (token and access reviews; sent to webhooks on clusters before Kubernetes 1.37 or when re-enabled)" \
            if sensitive and sensitive <= REVIEW_RESOURCES else ""
        if client.get("url"):
            if sensitive:
                external[kind].append(f"{label}: sends {', '.join(sorted(sensitive))} to {client['url']}{note}")
            if not client.get("caBundle"):
                weak_tls.append(f"{label}: {client['url']} with no caBundle (any certificate the API server "
                                "trusts is accepted)")
        elif client.get("service") and sensitive:
            outside = _service_outside(snap, client["service"])
            if outside:
                external[kind].append(f"{label}: sends {', '.join(sorted(sensitive))} to {outside}{note}")
            else:
                namespace = client["service"]["namespace"]
                for who, rights in sorted(_takeover_holders(snap, namespace, include_system).items()):
                    takeover.append(f"{who} can {', '.join(sorted(rights))} in namespace {namespace}, where "
                                    f"Service {namespace}/{client['service']['name']} serves {label}")
        if kind == "validating" and sensitive and webhook.get("failurePolicy") == "Ignore":
            fail_open.append(f"{label}: failurePolicy Ignore")
    for service in res.get("apiservices", []):
        if service.get("insecureSkipTLSVerify"):
            target = f"service {service['service']['namespace']}/{service['service']['name']}" \
                if service.get("service") else "local"
            weak_tls.append(f"APIService {service['name']} ({target}): insecureSkipTLSVerify true")
        outside = _service_outside(snap, service["service"]) if service.get("service") else None
        if outside:
            outside_api.append(f"APIService {service['name']}: {outside}")
    for binding in res.get("validatingadmissionpolicybindings", []):
        actions = binding.get("validationActions") or []
        if "Deny" not in actions:
            warn_only.append(f"ValidatingAdmissionPolicyBinding {binding['name']} (policy {binding['policyName']}): "
                             f"{', '.join(actions) or 'no actions'}")
    out = []
    if external["mutating"]:
        out.append(finding("ADM-01", "critical", "Mutating webhooks that send pods or secrets outside the cluster",
                           "The API server sends every matching object, including secret values, pod specs and "
                           "token reviews, to this address and applies the changes it returns. Whoever controls the "
                           "address can read credentials and change what runs in the cluster. A Service counts as "
                           "outside when it is of type ExternalName or has a ready endpoint that is not a matching "
                           "pod in its own namespace.",
                           "Run the webhook as pods in the cluster behind a Service with a selector, or narrow its "
                           "rules so it does not receive secrets, pods, ConfigMaps, service accounts, token or "
                           "access reviews or certificate requests.", external["mutating"]))
    if external["validating"]:
        out.append(finding("ADM-02", "high", "Validating webhooks that send pods or secrets outside the cluster",
                           "The API server sends every matching object, including secret values and token reviews, "
                           "to this address. Whoever controls it can read them and block or allow changes. A Service "
                           "counts as outside when it is of type ExternalName or has a ready endpoint that is not a "
                           "matching pod in its own namespace.",
                           "Run the webhook as pods in the cluster behind a Service with a selector, or narrow its "
                           "rules so it does not receive secrets, pods, ConfigMaps, service accounts, token or "
                           "access reviews or certificate requests.", external["validating"]))
    if weak_tls:
        out.append(finding("ADM-03", "high", "Webhooks and API extensions with weak TLS checks",
                           "Without a pinned caBundle, or with insecureSkipTLSVerify, someone who can intercept the "
                           "traffic can pose as the webhook or API extension.",
                           "Set caBundle to the CA that issued the endpoint's certificate and remove "
                           "insecureSkipTLSVerify.", weak_tls))
    if fail_open:
        out.append(finding("ADM-04", "medium", "Validating webhooks that let requests through when they fail",
                           "With failurePolicy Ignore, a webhook that is down or slow lets every request in, so the "
                           "check it enforces can be skipped by overloading or breaking it.",
                           "Use failurePolicy Fail for webhooks that enforce security rules, and run them with more "
                           "than one replica.", fail_open))
    if warn_only:
        out.append(finding("ADM-05", "low", "Admission policies that only warn or audit",
                           "These ValidatingAdmissionPolicy bindings record or warn about violations but do not "
                           "block them.",
                           "Add Deny to validationActions once the policy has been checked against existing "
                           "workloads.", warn_only))
    if takeover:
        out.append(finding("ADM-06", "high", "Webhooks on pods or secrets that other accounts can take over",
                           "These accounts can change the workloads, Service or endpoints behind a webhook that "
                           "receives secrets or pods. With that they can read the requests and, for a mutating "
                           "webhook, change what runs in the cluster.",
                           "Run webhooks in a namespace of their own and give no one outside the operator team "
                           "write access there.", takeover))
    if outside_api:
        out.append(finding("ADM-07", "high", "API extensions served from outside the cluster",
                           "Requests for this API group, with the caller's identity, are forwarded to an address "
                           "outside the cluster.",
                           "Serve the API extension from pods in the cluster behind a Service with a selector.",
                           outside_api))
    return out


ALL_CHECKS = [check_rbac, check_pods, check_data, check_network, check_namespaces, check_admission, check_access]


def run_checks(snapshot, include_system=False):
    findings = []
    for check in ALL_CHECKS:
        findings += check(snapshot, include_system)
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["id"]))
    return findings
