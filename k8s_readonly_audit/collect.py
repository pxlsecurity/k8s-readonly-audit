"""Read the cluster once and keep a sanitised snapshot: structure and names, never secret values."""

import json
import re
import time

from . import __version__
from .checks import service_backed_sensitive_webhooks
from .masking import classify_named_value, mask, scan_text

RESOURCES = ["namespaces", "nodes", "pods", "services", "ingresses.networking.k8s.io",
             "networkpolicies.networking.k8s.io", "serviceaccounts", "roles.rbac.authorization.k8s.io",
             "rolebindings.rbac.authorization.k8s.io", "configmaps", "persistentvolumeclaims",
             "deployments.apps", "daemonsets.apps", "statefulsets.apps", "replicasets.apps", "jobs.batch",
             "cronjobs.batch", "endpointslices.discovery.k8s.io"]
CLUSTER_RESOURCES = ["clusterroles.rbac.authorization.k8s.io", "clusterrolebindings.rbac.authorization.k8s.io",
                     "persistentvolumes",
                     "mutatingwebhookconfigurations.admissionregistration.k8s.io",
                     "validatingwebhookconfigurations.admissionregistration.k8s.io",
                     "validatingadmissionpolicies.admissionregistration.k8s.io",
                     "validatingadmissionpolicybindings.admissionregistration.k8s.io",
                     "apiservices.apiregistration.k8s.io"]
SHORT = {"ingresses.networking.k8s.io": "ingresses", "networkpolicies.networking.k8s.io": "networkpolicies",
         "roles.rbac.authorization.k8s.io": "roles", "rolebindings.rbac.authorization.k8s.io": "rolebindings",
         "clusterroles.rbac.authorization.k8s.io": "clusterroles",
         "clusterrolebindings.rbac.authorization.k8s.io": "clusterrolebindings",
         "mutatingwebhookconfigurations.admissionregistration.k8s.io": "mutatingwebhookconfigurations",
         "validatingwebhookconfigurations.admissionregistration.k8s.io": "validatingwebhookconfigurations",
         "validatingadmissionpolicies.admissionregistration.k8s.io": "validatingadmissionpolicies",
         "validatingadmissionpolicybindings.admissionregistration.k8s.io": "validatingadmissionpolicybindings",
         "apiservices.apiregistration.k8s.io": "apiservices",
         "deployments.apps": "deployments", "daemonsets.apps": "daemonsets", "statefulsets.apps": "statefulsets",
         "replicasets.apps": "replicasets", "jobs.batch": "jobs", "cronjobs.batch": "cronjobs",
         "endpointslices.discovery.k8s.io": "endpointslices"}
NOISY_CONFIGMAPS = re.compile(r"^(kube-root-ca\.crt|extension-apiserver-authentication|istio-ca-root-cert|"
                              r"openshift-service-ca\.crt)$")


def _meta(item):
    meta = item.get("metadata", {})
    return {"name": meta.get("name", ""), "namespace": meta.get("namespace", ""), "labels": meta.get("labels") or {},
            "owner": [{"kind": o.get("kind"), "name": o.get("name"), "controller": bool(o.get("controller"))}
                      for o in meta.get("ownerReferences") or []]}


def _container(spec):
    env = []
    for item in spec.get("env") or []:
        entry = {"name": item.get("name", "")}
        if "value" in item:
            reason = classify_named_value(entry["name"], item["value"])
            entry["literal"] = True
            if reason:
                entry["finding"] = {"reason": reason, "masked": mask(item["value"])}
        elif "valueFrom" in item:
            entry["from"] = next(iter(item["valueFrom"]), "")
        env.append(entry)
    return {"name": spec.get("name", ""), "image": spec.get("image", ""),
            "securityContext": spec.get("securityContext") or {},
            "limits": bool((spec.get("resources") or {}).get("limits")),
            "env": env,
            "ports": [{"containerPort": p.get("containerPort"), "hostPort": p.get("hostPort")} for p in spec.get("ports") or []],
            "volumeMounts": [{"name": m.get("name"), "mountPath": m.get("mountPath"), "readOnly": bool(m.get("readOnly"))}
                             for m in spec.get("volumeMounts") or []]}


def clean_pod(item):
    spec = item.get("spec", {})
    out = _meta(item)
    out.update({
        "phase": (item.get("status") or {}).get("phase", ""),
        "serviceAccount": spec.get("serviceAccountName") or "default",
        "automount": spec.get("automountServiceAccountToken"),
        "hostNetwork": bool(spec.get("hostNetwork")), "hostPID": bool(spec.get("hostPID")),
        "hostIPC": bool(spec.get("hostIPC")), "node": spec.get("nodeName", ""),
        "securityContext": spec.get("securityContext") or {},
        "hostPaths": [{"name": v.get("name"), "path": v["hostPath"].get("path", "")} for v in spec.get("volumes") or []
                      if v.get("hostPath")],
        "claims": [{"name": v.get("name"), "claimName": v["persistentVolumeClaim"].get("claimName", ""),
                    "readOnly": bool(v["persistentVolumeClaim"].get("readOnly"))}
                   for v in spec.get("volumes") or [] if v.get("persistentVolumeClaim")],
        # Generic ephemeral volumes: the pod's controller creates a claim named <pod>-<volume> from this template.
        "ephemeral": [dict(_claim_template((v["ephemeral"] or {}).get("volumeClaimTemplate") or {}),
                           name=v.get("name", ""))
                      for v in spec.get("volumes") or [] if v.get("ephemeral")],
        "containers": [_container(c) for c in spec.get("containers") or []],
        "initContainers": [_container(c) for c in spec.get("initContainers") or []],
    })
    status = item.get("status") or {}
    ips = {status.get("podIP")} | {i.get("ip") for i in status.get("podIPs") or []}
    out["podIPs"] = sorted(ip for ip in ips if ip)
    return out


def _claim_template(item):
    """What decides which PersistentVolume a StatefulSet claim can bind: class, selector and volumeName."""
    spec = item.get("spec") or {}
    selector = spec.get("selector") or {}
    return {"name": (item.get("metadata") or {}).get("name", ""),
            "storageClassName": spec.get("storageClassName"),          # None: not set; "": no class
            "selector": {"matchLabels": selector.get("matchLabels") or {},
                         "matchExpressions": [{"key": e.get("key", ""), "operator": e.get("operator", ""),
                                               "values": e.get("values") or []}
                                              for e in selector.get("matchExpressions") or []]} if selector else None,
            "volumeName": spec.get("volumeName", "")}


def _workload_cleaner(kind):
    """A workload object and its pod template, cleaned like a pod, so templates are checked between runs."""
    def clean(item):
        spec, status = item.get("spec") or {}, item.get("status") or {}
        out = _meta(item)
        out["kind"] = kind
        if kind == "CronJob":
            out.update({"schedule": spec.get("schedule", ""), "suspend": bool(spec.get("suspend"))})
            template = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
        else:
            template = spec.get("template") or {}
        if kind in ("Deployment", "StatefulSet", "ReplicaSet"):
            out["replicas"] = spec.get("replicas", 1)
        if kind == "Deployment":
            out["paused"] = bool(spec.get("paused"))
        if kind == "StatefulSet":
            out["updateStrategy"] = (spec.get("updateStrategy") or {}).get("type") or "RollingUpdate"
            out["claimTemplates"] = [_claim_template(t) for t in spec.get("volumeClaimTemplates") or []]
        if kind == "Job":
            out["suspend"] = bool(spec.get("suspend"))
        if kind == "Job":
            out["finished"] = bool(status.get("completionTime")) or any(
                c.get("type") in ("Complete", "Failed") and c.get("status") == "True"
                for c in status.get("conditions") or [])
        out["template"] = clean_pod({"metadata": {"name": out["name"], "namespace": out["namespace"]},
                                     "spec": template.get("spec") or {}})
        return out
    return clean


def clean_endpointslice(item):
    """The Service it belongs to and its addresses with their conditions: enough to tell in-cluster from outside
    endpoints and which of them receive traffic."""
    meta = item.get("metadata") or {}
    endpoints = []
    for endpoint in item.get("endpoints") or []:
        conditions = endpoint.get("conditions") or {}
        ready = conditions.get("ready") is not False                  # unset counts as ready
        serving = conditions.get("serving")
        endpoints.append({"addresses": sorted(endpoint.get("addresses") or []), "ready": ready,
                          "serving": ready if serving is None else bool(serving),
                          "terminating": bool(conditions.get("terminating"))})
    return {"name": meta.get("name", ""), "namespace": meta.get("namespace", ""),
            "service": (meta.get("labels") or {}).get("kubernetes.io/service-name", ""), "endpoints": endpoints}


def clean_configmap(item):
    out = _meta(item)
    out["keys"] = sorted((item.get("data") or {}).keys()) + sorted((item.get("binaryData") or {}).keys())
    out["findings"] = []
    if NOISY_CONFIGMAPS.match(out["name"]):
        return out
    for key, value in (item.get("data") or {}).items():
        value = value or ""
        reason = classify_named_value(key, value) if "\n" not in value and len(value) < 300 else None
        if reason:
            out["findings"].append({"key": key, "reason": reason, "masked": mask(value)})
            continue
        for reason, masked in scan_text(value)[:10]:
            out["findings"].append({"key": key, "reason": reason, "masked": masked})
    return out


def clean_role(item):
    out = _meta(item)
    out["rules"] = [{"apiGroups": r.get("apiGroups") or [], "resources": r.get("resources") or [],
                     "verbs": r.get("verbs") or [], "resourceNames": r.get("resourceNames") or [],
                     "nonResourceURLs": r.get("nonResourceURLs") or []} for r in item.get("rules") or []]
    out["aggregated"] = bool(item.get("aggregationRule"))
    return out


def clean_binding(item):
    out = _meta(item)
    out["roleRef"] = {"kind": (item.get("roleRef") or {}).get("kind", ""), "name": (item.get("roleRef") or {}).get("name", "")}
    out["subjects"] = [{"kind": s.get("kind", ""), "name": s.get("name", ""), "namespace": s.get("namespace", "")}
                       for s in item.get("subjects") or []]
    return out


def clean_service(item):
    spec = item.get("spec", {})
    out = _meta(item)
    out.update({"type": spec.get("type", "ClusterIP"), "externalIPs": spec.get("externalIPs") or [],
                # None: no selector. An empty selector is kept apart: it matches every pod in the namespace.
                "selector": dict(spec["selector"]) if spec.get("selector") else None,
                "emptySelector": spec.get("selector") == {},
                "externalName": spec.get("externalName", ""),
                "ports": [{"port": p.get("port"), "nodePort": p.get("nodePort"), "protocol": p.get("protocol", "TCP")}
                          for p in spec.get("ports") or []],
                "loadBalancer": [i.get("ip") or i.get("hostname") for i in
                                 ((item.get("status") or {}).get("loadBalancer") or {}).get("ingress") or []]})
    return out


def clean_ingress(item):
    spec = item.get("spec", {})
    out = _meta(item)
    out.update({"hosts": [r.get("host", "*") for r in spec.get("rules") or []],
                "tlsHosts": [h for t in spec.get("tls") or [] for h in (t.get("hosts") or ["*"])]})
    return out


def clean_node(item):
    info = (item.get("status") or {}).get("nodeInfo") or {}
    out = _meta(item)
    out.update({k: info.get(k, "") for k in ("kubeletVersion", "osImage", "kernelVersion", "containerRuntimeVersion")})
    out["roles"] = sorted(k.split("/", 1)[1] for k in out["labels"] if k.startswith("node-role.kubernetes.io/"))
    out["labels"] = {}
    return out


def clean_namespace(item):
    out = _meta(item)
    out["podSecurity"] = {k.split("/", 1)[1]: v for k, v in out["labels"].items()
                          if k.startswith("pod-security.kubernetes.io/")}
    return out


def clean_pvc(item):
    out = _meta(item)
    out["volumeName"] = (item.get("spec") or {}).get("volumeName", "")
    return out


PV_SOURCES = ("hostPath", "local", "csi", "nfs", "iscsi", "fc", "rbd", "cephfs", "glusterfs", "awsElasticBlockStore",
              "gcePersistentDisk", "azureDisk", "azureFile", "vsphereVolume", "cinder", "portworxVolume", "flexVolume")


def clean_pv(item):
    """Only the kind of storage and, for host-backed volumes, the node path. Driver attributes are left out."""
    spec = item.get("spec") or {}
    out = _meta(item)
    claim = spec.get("claimRef") or {}
    out["claimRef"] = {"namespace": claim.get("namespace", ""), "name": claim.get("name", "")}
    kind = next((k for k in PV_SOURCES if spec.get(k)), "other")
    out["source"] = {"kind": kind}
    if kind in ("hostPath", "local"):
        out["source"]["path"] = (spec[kind] or {}).get("path", "")
    out["storageClassName"] = spec.get("storageClassName") or ""
    out["phase"] = (item.get("status") or {}).get("phase", "")
    return out


def _safe_url(url):
    """Scheme, host and path of a webhook URL: no user info, query or fragment."""
    match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)(?:[^@/?#]*@)?([^/?#]*)([^?#]*)", url or "")
    return "".join(match.groups()) if match else ""


def _client_config(config):
    config = config or {}
    service = config.get("service") or {}
    return {"url": _safe_url(config.get("url")) if config.get("url") else "",
            "service": {"namespace": service.get("namespace", ""), "name": service.get("name", "")} if service else None,
            "caBundle": bool(config.get("caBundle"))}


def clean_webhook_configuration(item):
    out = _meta(item)
    out["webhooks"] = [{"name": w.get("name", ""), "clientConfig": _client_config(w.get("clientConfig")),
                        "failurePolicy": w.get("failurePolicy") or "Fail",
                        "rules": [{"apiGroups": r.get("apiGroups") or [], "resources": r.get("resources") or [],
                                   "operations": r.get("operations") or []} for r in w.get("rules") or []]}
                       for w in item.get("webhooks") or []]
    return out


def clean_policy_binding(item):
    spec = item.get("spec") or {}
    out = _meta(item)
    out.update({"policyName": spec.get("policyName", ""), "validationActions": spec.get("validationActions") or []})
    return out


def clean_apiservice(item):
    spec = item.get("spec") or {}
    out = _meta(item)
    service = spec.get("service") or {}
    out.update({"service": {"namespace": service.get("namespace", ""), "name": service.get("name", "")} if service
                else None, "insecureSkipTLSVerify": bool(spec.get("insecureSkipTLSVerify")),
                "caBundle": bool(spec.get("caBundle"))})
    return out


CLEANERS = {"pods": clean_pod, "configmaps": clean_configmap, "roles": clean_role, "clusterroles": clean_role,
            "rolebindings": clean_binding, "clusterrolebindings": clean_binding, "services": clean_service,
            "ingresses": clean_ingress, "nodes": clean_node, "namespaces": clean_namespace,
            "networkpolicies": _meta, "serviceaccounts": _meta, "persistentvolumeclaims": clean_pvc,
            "persistentvolumes": clean_pv, "mutatingwebhookconfigurations": clean_webhook_configuration,
            "validatingwebhookconfigurations": clean_webhook_configuration,
            "validatingadmissionpolicies": _meta, "validatingadmissionpolicybindings": clean_policy_binding,
            "apiservices": clean_apiservice, "deployments": _workload_cleaner("Deployment"),
            "daemonsets": _workload_cleaner("DaemonSet"), "statefulsets": _workload_cleaner("StatefulSet"),
            "replicasets": _workload_cleaner("ReplicaSet"), "jobs": _workload_cleaner("Job"),
            "cronjobs": _workload_cleaner("CronJob"), "endpointslices": clean_endpointslice}


def parse_secret_table(text, namespace=None):
    """`kubectl get secrets` prints [NAMESPACE] NAME TYPE DATA AGE. Values never leave the API server."""
    rows = []
    for line in text.splitlines()[1:]:
        cols = ([namespace] if namespace else []) + line.split()
        if len(cols) >= 4:
            rows.append({"namespace": cols[0], "name": cols[1], "type": cols[2], "keys": cols[3]})
    return rows


def sweep_logs(kube, pods, tail, limit_bytes, max_containers, say):
    """Look for credentials in recent container output. Only masked hits are kept; log text is never stored."""
    findings, checked = [], 0
    for pod in pods:
        if pod["phase"] != "Running":
            continue
        for container in pod["containers"]:
            if checked >= max_containers:
                return findings, checked, True
            checked += 1
            ok, out, _ = kube.run("logs", "-n", pod["namespace"], pod["name"], "-c", container["name"],
                                  f"--tail={tail}", f"--limit-bytes={limit_bytes}")
            if not ok:
                continue
            for number, line in enumerate(out.splitlines(), 1):
                for reason, masked in scan_text(line):
                    findings.append({"namespace": pod["namespace"], "pod": pod["name"], "container": container["name"],
                                     "line": number, "reason": reason, "masked": masked})
            if say and checked % 25 == 0:
                say(f"  logs: {checked} container(s) read")
    return findings, checked, False


def collect(kube, namespaces=None, logs=False, log_tail=200, log_bytes=262144, log_max=200, say=None):
    say = say or (lambda text: None)
    snapshot = {"tool": "k8s-readonly-audit", "version": __version__, "context": kube.context,
                "collected": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "namespaces_filter": namespaces or [],
                "unreadable": {}, "resources": {}}
    ok, out, err = kube.run("version", "-o", "json")
    if not ok:
        raise RuntimeError(f"cannot reach the cluster with context '{kube.context}': {err.splitlines()[-1] if err else 'no answer'}")
    try:
        snapshot["server_version"] = (json.loads(out).get("serverVersion") or {}).get("gitVersion", "unknown")
    except ValueError:
        snapshot["server_version"] = "unknown"
    say(f"connected: Kubernetes {snapshot['server_version']}")

    for resource in RESOURCES + CLUSTER_RESOURCES:
        name = SHORT.get(resource, resource)
        scoped = None if resource in CLUSTER_RESOURCES or name in ("namespaces", "nodes") else namespaces
        if name in ("namespaces", "nodes") or resource in CLUSTER_RESOURCES:
            ok, out, err = kube.run("get", resource, "-o", "json")
            items, error = (json.loads(out).get("items", []), None) if ok else ([], _reason(err))
        else:
            items, error = kube.get_json(resource, scoped)
        if error:
            snapshot["unreadable"][name] = error
        snapshot["resources"][name] = [CLEANERS[name](item) for item in items]
        say(f"  {name}: {len(items)}" + (f" ({error})" if error else ""))

    unread_storage = [n for n in ("persistentvolumeclaims", "persistentvolumes") if n in snapshot["unreadable"]]
    claimed = [f"{p['namespace']}/{p['name']} (claim {c['claimName']})" for p in snapshot["resources"]["pods"]
               for c in p.get("claims", [])]
    if unread_storage and claimed:
        # Without volumes and claims these mounts cannot be checked for host folders: say so rather than pass them.
        shown = ", ".join(claimed[:20]) + (f" and {len(claimed) - 20} more" if len(claimed) > 20 else "")
        snapshot["unreadable"]["volumes claimed by pods"] = \
            f"not checked for host folders because {' and '.join(unread_storage)} could not be read: {shown}"

    if "endpointslices" in snapshot["unreadable"]:
        hooks = service_backed_sensitive_webhooks(snapshot["resources"])
        if hooks:
            shown = ", ".join(hooks[:20]) + (f" and {len(hooks) - 20} more" if len(hooks) > 20 else "")
            snapshot["unreadable"]["webhook endpoints"] = \
                f"not checked for addresses outside the cluster because endpointslices could not be read: {shown}"

    secrets = []
    for scope in ([["-A"]] if not namespaces else [["-n", ns] for ns in namespaces]):
        ok, out, err = kube.run("get", "secrets", *scope)
        if not ok:
            snapshot["unreadable"]["secrets"] = _reason(err)
            break
        rows = parse_secret_table(out, None if scope == ["-A"] else scope[1])
        secrets += rows
    snapshot["resources"]["secrets"] = secrets
    say(f"  secrets: {len(secrets)} (names and types only)")

    ok, out, _ = kube.run("auth", "can-i", "--list")
    snapshot["can_i"] = out.splitlines()[:400] if ok else []
    ok, out, _ = kube.run("auth", "can-i", "*", "*", "--all-namespaces")
    snapshot["is_admin"] = ok and out.strip().lower().startswith("yes")

    snapshot["logs"] = {"swept": False}
    if logs:
        say("reading recent container logs (masked hits only are kept)...")
        hits, checked, capped = sweep_logs(kube, snapshot["resources"]["pods"], log_tail, log_bytes, log_max, say)
        snapshot["logs"] = {"swept": True, "containers": checked, "capped": capped, "findings": hits}
    snapshot["kubectl_calls"] = kube.calls
    return snapshot


def _reason(error):
    line = (error or "").strip().splitlines()[-1] if (error or "").strip() else "unknown error"
    return "not allowed for this account (forbidden)" if "forbidden" in line.lower() else line[:200]
