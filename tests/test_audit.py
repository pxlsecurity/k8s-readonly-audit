import json
import os
import re
import stat
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from k8s_readonly_audit import cli, masking  # noqa: E402
from k8s_readonly_audit.kubectl import Kubectl, Refused  # noqa: E402

SECRET_VALUES = ["Sup3rS3cret-test-01", "pg-pass-test-771", "tok-test-93b1c07d55e2", "must-never-appear-anywhere"]


def meta(name, namespace=None, **extra):
    out = {"name": name}
    if namespace:
        out["namespace"] = namespace
    out.update(extra)
    return out


def pod(name, namespace, containers, owner=None, **spec):
    if owner:
        owner = dict({"controller": True}, **owner)       # what the API server sets for a workload's own pods
    body = {"metadata": meta(name, namespace, ownerReferences=[owner] if owner else []),
            "spec": dict({"containers": containers}, **spec), "status": {"phase": "Running"}}
    return body


FIXTURE = {
    "namespaces": [{"metadata": meta("shop")}, {"metadata": meta("kube-system")},
                   {"metadata": meta("payments", labels={"pod-security.kubernetes.io/enforce": "restricted"})}],
    "nodes": [{"metadata": meta("node-1", labels={"node-role.kubernetes.io/control-plane": ""}),
               "status": {"nodeInfo": {"kubeletVersion": "v1.30.4", "osImage": "Linux", "kernelVersion": "6.1",
                                       "containerRuntimeVersion": "containerd://1.7"}}}],
    "pods": [
        pod("web-7d9f8c6b5-abcde", "shop", [{"name": "web", "image": "shop/web", "ports": [{"containerPort": 80, "hostPort": 8080}],
                                             "env": [{"name": "API_TOKEN", "value": SECRET_VALUES[2]},
                                                     {"name": "LOG_LEVEL", "value": "debug"},
                                                     {"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "p"}}}]}],
            owner={"kind": "ReplicaSet", "name": "web-7d9f8c6b5"}),
        pod("agent-x1", "shop", [{"name": "agent", "image": "busybox:1.36", "securityContext": {"privileged": True}},
                                 {"name": "side", "image": "busybox:1.36",
                                  "securityContext": {"capabilities": {"add": ["SYS_ADMIN", "CHOWN"]}}}],
            owner={"kind": "DaemonSet", "name": "agent"}, hostNetwork=True, hostPID=True,
            volumes=[{"name": "sock", "hostPath": {"path": "/var/run/docker.sock"}},
                     {"name": "data", "hostPath": {"path": "/opt/data"}}]),
        pod("api-5c7d-zz", "payments", [{"name": "api", "image": "registry.example/api@sha256:abc",
                                         "resources": {"limits": {"memory": "64Mi"}},
                                         "securityContext": {"allowPrivilegeEscalation": False}}],
            owner={"kind": "ReplicaSet", "name": "api-5c7d6f9b8"}, automountServiceAccountToken=False,
            serviceAccountName="api", securityContext={"runAsNonRoot": True}),
        pod("coredns-1", "kube-system", [{"name": "dns", "image": "coredns", "securityContext": {"privileged": True}}]),
    ],
    "services": [{"metadata": meta("web", "shop"), "spec": {"type": "NodePort", "ports": [{"port": 80, "nodePort": 30080}]}},
                 {"metadata": meta("api", "payments"), "spec": {"type": "ClusterIP", "ports": [{"port": 80}]}}],
    "ingresses.networking.k8s.io": [{"metadata": meta("web", "shop"), "spec": {"rules": [{"host": "shop.example"}]}},
                                    {"metadata": meta("api", "payments"),
                                     "spec": {"rules": [{"host": "pay.example"}], "tls": [{"hosts": ["pay.example"]}]}}],
    "networkpolicies.networking.k8s.io": [{"metadata": meta("deny", "payments")}],
    "serviceaccounts": [{"metadata": meta("default", "shop")}],
    "roles.rbac.authorization.k8s.io": [{"metadata": meta("secret-reader", "shop"),
                                         "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]}],
    "rolebindings.rbac.authorization.k8s.io": [
        {"metadata": meta("support", "shop"), "roleRef": {"kind": "Role", "name": "secret-reader"},
         "subjects": [{"kind": "User", "name": "support@shop.example"}]},
        {"metadata": meta("default-all", "shop"), "roleRef": {"kind": "ClusterRole", "name": "everything"},
         "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "shop"}]}],
    "configmaps": [
        {"metadata": meta("app", "shop"), "data": {
            "DB_PASSWORD": SECRET_VALUES[0], "LOG_LEVEL": "info", "TOKEN_TTL": "3600", "PASSWORD_FILE": "/run/secrets/db",
            "app.properties": f"port=8080\nurl=postgresql://shop:{SECRET_VALUES[1]}@db:5432/shop\npassword=${{DB_PASSWORD}}\n"}},
        {"metadata": meta("kube-root-ca.crt", "shop"), "data": {"ca.crt": "-----BEGIN CERTIFICATE-----"}}],
    "clusterroles.rbac.authorization.k8s.io": [
        {"metadata": meta("cluster-admin"), "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
        {"metadata": meta("everything"), "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
        {"metadata": meta("view"), "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}]},
        {"metadata": meta("system:discovery"), "rules": []}],
    "clusterrolebindings.rbac.authorization.k8s.io": [
        {"metadata": meta("ci-admin"), "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
         "subjects": [{"kind": "ServiceAccount", "name": "ci", "namespace": "shop"}]},
        {"metadata": meta("masters"), "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
         "subjects": [{"kind": "Group", "name": "system:masters"}]},
        {"metadata": meta("anon-view"), "roleRef": {"kind": "ClusterRole", "name": "view"},
         "subjects": [{"kind": "Group", "name": "system:unauthenticated"}]},
        {"metadata": meta("discovery"), "roleRef": {"kind": "ClusterRole", "name": "system:discovery"},
         "subjects": [{"kind": "Group", "name": "system:unauthenticated"}]}],
    "persistentvolumeclaims": [{"metadata": meta("data", "payments"), "spec": {"volumeName": "pv-csi"}}],
    "persistentvolumes": [{"metadata": meta("pv-csi"), "spec": {"csi": {"driver": "ebs.csi.aws.com"},
                                                                "claimRef": {"namespace": "payments", "name": "data"}}}],
    "mutatingwebhookconfigurations.admissionregistration.k8s.io": [
        {"metadata": meta("cert-manager-webhook"), "webhooks": [
            {"name": "webhook.cert-manager.io", "failurePolicy": "Fail",
             "clientConfig": {"service": {"namespace": "cert-manager", "name": "cert-manager-webhook"}, "caBundle": "Q0E="},
             "rules": [{"apiGroups": ["cert-manager.io"], "resources": ["*/*"], "operations": ["CREATE", "UPDATE"]}]}]}],
    "validatingwebhookconfigurations.admissionregistration.k8s.io": [],
    "validatingadmissionpolicies.admissionregistration.k8s.io": [],
    "validatingadmissionpolicybindings.admissionregistration.k8s.io": [],
    "apiservices.apiregistration.k8s.io": [{"metadata": meta("v1.apps"), "spec": {}}],
}
# The web pod's Deployment and ReplicaSet: a running workload must be reported once, not once per object.
FIXTURE["deployments.apps"] = [{"metadata": meta("web", "shop"),
                                "spec": {"replicas": 1, "template": {"spec": FIXTURE["pods"][0]["spec"]}}}]
FIXTURE["replicasets.apps"] = [{"metadata": meta("web-7d9f8c6b5", "shop",
                                                 ownerReferences=[{"kind": "Deployment", "name": "web", "controller": True}]),
                                "spec": {"replicas": 1, "template": {"spec": FIXTURE["pods"][0]["spec"]}}}]
for _key in ("daemonsets.apps", "statefulsets.apps", "jobs.batch", "cronjobs.batch", "endpointslices.discovery.k8s.io"):
    FIXTURE[_key] = []
LOG = f"starting\nlogin ok password={SECRET_VALUES[0]} user=shop\nGET /health 200\n"

FAKE = r'''#!/usr/bin/env python3
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
args = [a for a in sys.argv[1:] if not a.startswith("--request-timeout")]
with open(os.path.join(here, "calls.log"), "a") as h:
    h.write(" ".join(args) + "\n")
assert args[:2] == ["--context", "test"], args
args = args[2:]
data = json.load(open(os.path.join(here, "fixture.json")))
if args[:2] == ["config", "view"]:
    print(json.dumps({"contexts": [{"name": "test", "context": {"cluster": "c", "user": "u"}}],
                      "clusters": [{"name": "c", "cluster": {"server": "https://k"}}],
                      "users": [{"name": "u", "user": {"token": "REDACTED"}}]})); sys.exit(0)
if args[0] == "version":
    print(json.dumps({"serverVersion": {"gitVersion": "v1.30.4"}})); sys.exit(0)
if args[:2] == ["auth", "can-i"]:
    print("no" if "*" in args else "Resources Verbs\npods [get list]"); sys.exit(0 if "--list" in args else 1)
if args[0] == "logs":
    print(data["__log"] if "web" in " ".join(args) else "nothing here"); sys.exit(0)
if args[:2] == ["get", "secrets"]:
    if os.environ.get("FAKE_FORBID_SECRETS"):
        sys.stderr.write('Error from server (Forbidden): secrets is forbidden: User "x" cannot list\n'); sys.exit(1)
    print("NAMESPACE NAME TYPE DATA AGE\nshop db Opaque 1 3d\nshop tls kubernetes.io/tls 2 9d"); sys.exit(0)
if args[0] == "get":
    print(json.dumps({"items": data[args[1]]})); sys.exit(0)
sys.exit(2)
'''


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        with open(os.path.join(cls.dir, "fixture.json"), "w") as handle:
            json.dump(dict(FIXTURE, __log=LOG), handle)
        cls.fake = os.path.join(cls.dir, "kubectl")
        with open(cls.fake, "w") as handle:
            handle.write(FAKE)
        os.chmod(cls.fake, os.stat(cls.fake).st_mode | stat.S_IEXEC)
        cls.out = os.path.join(cls.dir, "out")
        cls.code = cli.main(["audit", "--context", "test", "--kubectl", f"{sys.executable} {cls.fake}", "--logs",
                             "--pause", "0", "-o", cls.out, "--fail-on", "critical"])
        cls.report = json.load(open(os.path.join(cls.out, "report.json")))
        cls.by_id = {f["id"]: f for f in cls.report["findings"]}

    def items(self, check):
        return self.by_id[check]["items"]

    def test_exit_code_follows_fail_on(self):
        self.assertEqual(self.code, 1)

    def test_only_read_commands_were_run(self):
        calls = open(os.path.join(self.dir, "calls.log")).read().splitlines()
        self.assertTrue(calls)
        for call in calls:
            verb = call.split()[2]
            self.assertIn(verb, ("get", "version", "auth", "logs", "config"), call)
        self.assertEqual(calls[0], "--context test config view --minify -o json")
        self.assertIn("--context test get secrets -A", calls)
        self.assertFalse([c for c in calls if "secrets" in c and "-o" in c.split()])

    def test_no_secret_value_reaches_any_output_file(self):
        for name in os.listdir(self.out):
            text = open(os.path.join(self.out, name)).read()
            for value in SECRET_VALUES:
                self.assertNotIn(value, text, name)

    def test_cis_references(self):
        self.assertEqual(self.by_id["POD-01"]["cis"], ["5.2.2"])
        self.assertEqual(self.by_id["RBAC-03"]["cis"], ["5.1.1"])
        self.assertEqual(self.by_id["NET-01"]["cis"], ["5.3.2"])
        self.assertEqual(self.by_id["DATA-01"]["cis"], [])
        self.assertEqual(self.report["cis_benchmark"], "CIS Kubernetes Benchmark v1.10")
        self.assertIn("| POD-01 | Critical | Privileged containers | 1 | 5.2.2 |", open(os.path.join(self.out, "report.md")).read())
        from k8s_readonly_audit import checks
        self.assertTrue(all(re.match(r"^5\.\d\.\d{1,2}$", n) for refs in checks.CIS.values() for n in refs))

    def test_html_report(self):
        page = open(os.path.join(self.out, "report.html")).read()
        self.assertIn("<details id='POD-01' class='critical' open>", page)
        self.assertIn("shop/DaemonSet/agent (container agent)", page)
        self.assertNotIn("<script", page)

    def test_pod_findings(self):
        self.assertEqual(self.items("POD-01"), ["shop/DaemonSet/agent (container agent)"])
        self.assertEqual(self.items("POD-02"), ["shop/DaemonSet/agent: /var/run/docker.sock"])
        self.assertEqual(self.items("POD-06"), ["shop/DaemonSet/agent: /opt/data"])
        self.assertEqual(self.items("POD-03"), ["shop/DaemonSet/agent: hostNetwork", "shop/DaemonSet/agent: hostPID"])
        self.assertEqual(self.items("POD-04"), ["shop/DaemonSet/agent (container side): SYS_ADMIN"])
        self.assertEqual(self.items("POD-07"), ["shop/Deployment/web (container web): host port 8080"])
        self.assertEqual(self.items("POD-12"), ["shop/Deployment/web (container web): shop/web"])
        self.assertEqual(len(self.items("POD-05")), 1)
        self.assertIn("API_TOKEN = *** (21 characters", self.items("POD-05")[0])
        everything = json.dumps(self.report["findings"])
        self.assertNotIn("payments/Deployment/api", everything)      # the well-configured workload is clean
        self.assertNotIn("coredns", everything)                       # system namespace is left out by default

    def test_everything_was_readable(self):
        self.assertEqual(self.report["unreadable"], {})
        self.assertFalse([f for f in self.report["findings"] if f["id"].startswith("ADM-")])

    def test_rbac_findings(self):
        self.assertEqual(len(self.items("RBAC-01")), 1)
        self.assertIn("system:unauthenticated -> ClusterRole view", self.items("RBAC-01")[0])
        self.assertEqual(len(self.items("RBAC-03")), 1)
        self.assertIn("ServiceAccount shop/ci", self.items("RBAC-03")[0])
        self.assertIn("ClusterRole everything", self.items("RBAC-04")[0])
        self.assertEqual(len(self.items("RBAC-06")), 2)
        self.assertIn("ServiceAccount shop/default", self.items("RBAC-07")[0])

    def test_data_network_and_namespace_findings(self):
        data = self.items("DATA-01")
        self.assertEqual(len(data), 2)
        self.assertTrue(any("key DB_PASSWORD" in i for i in data))
        self.assertTrue(any("password in a connection address" in i for i in data))
        self.assertEqual(len(self.items("DATA-02")), 1)
        self.assertIn("line 2", self.items("DATA-02")[0])
        self.assertEqual(self.items("NET-01"), ["shop"])
        self.assertEqual(self.items("NET-03"), ["shop/web: shop.example"])
        self.assertEqual(self.items("NS-01"), ["shop"])
        self.assertIn("NodePort 30080", self.items("NET-02")[0])

    def test_analyze_from_snapshot_and_include_system(self):
        out = os.path.join(self.dir, "again")
        self.assertEqual(cli.main(["analyze", os.path.join(self.out, "snapshot.json"), "-o", out, "--include-system"]), 0)
        report = json.load(open(os.path.join(out, "report.json")))
        privileged = next(f for f in report["findings"] if f["id"] == "POD-01")["items"]
        self.assertIn("kube-system/Pod/coredns-1 (container dns)", privileged)
        self.assertIn("## Findings", open(os.path.join(out, "report.md")).read())

    def test_forbidden_resources_are_reported_not_fatal(self):
        out = os.path.join(self.dir, "forbidden")
        os.environ["FAKE_FORBID_SECRETS"] = "1"
        try:
            code = cli.main(["audit", "--context", "test", "--kubectl", f"{sys.executable} {self.fake}", "--pause", "0",
                             "-o", out])
        finally:
            del os.environ["FAKE_FORBID_SECRETS"]
        self.assertEqual(code, 0)
        self.assertIn("secrets: not allowed for this account", open(os.path.join(out, "report.md")).read())


class Gate(unittest.TestCase):
    def test_writes_and_secret_reads_are_refused(self):
        for args in (["delete", "pod", "x"], ["apply", "-f", "x.yaml"], ["exec", "x", "--", "sh"], ["patch", "x"],
                     ["create", "token", "x"], ["get", "secrets", "-A", "-o", "json"], ["get", "secret/db", "-o=yaml"],
                     ["get", "pods", "--as", "admin"], ["logs", "-f", "x"], ["get", "--raw", "/api"], ["auth", "reconcile"],
                     ["cp", "a", "b"], ["port-forward", "x", "1:1"], []):
            with self.assertRaises(Refused, msg=args):
                Kubectl.check(args)
        for args in (["get", "pods", "-A", "-o", "json"], ["get", "secrets", "-A"], ["auth", "can-i", "--list"],
                     ["logs", "-n", "a", "b", "--tail=5"], ["version", "-o", "json"]):
            Kubectl.check(args)

    def test_context_is_mandatory(self):
        with self.assertRaises(ValueError):
            Kubectl("")
        with self.assertRaises(SystemExit):
            cli.main(["audit"])


class Masking(unittest.TestCase):
    def test_mask_never_contains_the_value(self):
        masked = masking.mask("lab-Sup3rS3cret-2026")
        self.assertTrue(masked.startswith("*** (20 characters, fingerprint "))
        self.assertNotIn("Sup3r", masked)
        self.assertNotIn("la", masked.split("(")[0])
        self.assertNotIn("abc", masking.mask("abcdefg"))

    def test_mask_cannot_be_used_to_check_guesses(self):
        """A reader of the report must not be able to confirm a guessed password (report, 19 Dec 2026)."""
        import hashlib, hmac
        secret = "Sunshine2026!"
        masked = masking.mask(secret)
        self.assertEqual(masked, masking.mask(secret))   # same value, same fingerprint within one run
        self.assertNotIn(hashlib.sha256(secret.encode()).hexdigest()[:8], masked)
        for key in (b"", b"pxlsec", b"k8s-readonly-audit"):
            self.assertNotIn(hmac.new(key, secret.encode(), hashlib.sha256).hexdigest()[:8], masked)
        self.assertFalse(masked.startswith("Su"))

    def test_names_and_placeholders(self):
        self.assertIsNotNone(masking.classify_named_value("DB_PASSWORD", "hunter2hunter2"))
        self.assertIsNone(masking.classify_named_value("DB_PASSWORD", "${DB_PASSWORD}"))
        self.assertIsNone(masking.classify_named_value("PASSWORD_FILE", "/run/secrets/db"))
        self.assertIsNone(masking.classify_named_value("TOKEN_TTL", "3600"))
        self.assertIsNone(masking.classify_named_value("LOG_LEVEL", "debug"))
        self.assertEqual(masking.classify_named_value("ANYTHING", "AKIAIOSFODNN7EXAMPLE"), "AWS access key ID")

    def test_text_scan(self):
        hits = masking.scan_text("user=a password=s3cr3t-value-1 token: ${TOKEN}\nurl=mysql://u:pw-123456@db/x")
        self.assertEqual(sorted(h[0] for h in hits), ["password in a connection address", "value assigned to 'password'"])


if __name__ == "__main__":
    unittest.main()


class WildcardVerbs(unittest.TestCase):
    """A "*" verb includes escalate, bind and impersonate (report, 19 Dec 2026)."""

    def ids(self, verbs, resources):
        from k8s_readonly_audit import checks
        snap = {"resources": {
            "clusterroles": [{"name": "ops", "rules": [{"apiGroups": ["*"], "verbs": verbs, "resources": resources,
                                                       "resourceNames": [], "nonResourceURLs": []}]}],
            "clusterrolebindings": [{"name": "ops-alice", "roleRef": {"kind": "ClusterRole", "name": "ops"},
                                     "subjects": [{"kind": "User", "name": "alice"}]}]}}
        return sorted(f["id"] for f in checks.check_rbac(snap, False))

    def test_wildcard_verb_on_rbac_and_identity_resources(self):
        self.assertIn("RBAC-05", self.ids(["*"], ["clusterroles", "clusterrolebindings"]))
        self.assertIn("RBAC-05", self.ids(["*"], ["roles", "rolebindings"]))
        self.assertIn("RBAC-05", self.ids(["*"], ["users", "groups", "serviceaccounts"]))
        self.assertIn("RBAC-05", self.ids(["escalate", "bind"], ["clusterroles"]))
        self.assertIn("RBAC-05", self.ids(["impersonate"], ["users"]))

    def test_unrelated_grants_stay_quiet(self):
        self.assertEqual(self.ids(["get", "list"], ["pods"]), [])
        self.assertEqual(self.ids(["*"], ["configmaps"]), [])


class NamespaceClusterAdmin(unittest.TestCase):
    """A RoleBinding to cluster-admin was silent (reported by musehunt15, 19 Dec 2026)."""

    ADMIN_RULE = {"apiGroups": ["*"], "verbs": ["*"], "resources": ["*"], "resourceNames": [], "nonResourceURLs": []}
    VIEW_RULE = {"apiGroups": [""], "verbs": ["get", "list", "watch"], "resources": ["pods", "configmaps"],
                 "resourceNames": [], "nonResourceURLs": []}

    def run_rbac(self, rolebindings=(), clusterrolebindings=(), roles=()):
        from k8s_readonly_audit import checks
        snap = {"resources": {
            "clusterroles": [{"name": "cluster-admin", "rules": [self.ADMIN_RULE]},
                             {"name": "view", "rules": [self.VIEW_RULE]}],
            "roles": list(roles),
            "rolebindings": list(rolebindings),
            "clusterrolebindings": list(clusterrolebindings)}}
        return checks.check_rbac(snap, False)

    def rb(self, subject, role="cluster-admin", kind="ClusterRole"):
        return {"name": "x", "namespace": "payments", "roleRef": {"kind": kind, "name": role}, "subjects": [subject]}

    def test_rolebinding_to_cluster_admin_for_user(self):
        out = self.run_rbac(rolebindings=[self.rb({"kind": "User", "name": "alice"})])
        self.assertEqual([f["id"] for f in out], ["RBAC-03"])
        self.assertEqual(out[0]["items"], ["User alice -> ClusterRole cluster-admin in namespace payments (binding x): "
                                           "full administrator rights in this namespace"])

    def test_rolebinding_to_cluster_admin_for_service_account(self):
        out = self.run_rbac(rolebindings=[self.rb({"kind": "ServiceAccount", "name": "ci", "namespace": "payments"})])
        self.assertEqual([f["id"] for f in out], ["RBAC-03"])
        self.assertIn("ServiceAccount payments/ci", out[0]["items"][0])
        self.assertIn("namespace payments", out[0]["items"][0])

    def test_clusterrolebinding_to_cluster_admin_unchanged(self):
        out = self.run_rbac(clusterrolebindings=[{"name": "ops", "roleRef": {"kind": "ClusterRole",
                                                                             "name": "cluster-admin"},
                                                  "subjects": [{"kind": "User", "name": "alice"}]}])
        self.assertEqual([f["id"] for f in out], ["RBAC-03"])
        self.assertEqual(out[0]["items"], ["User alice -> ClusterRole cluster-admin in the whole cluster (binding ops)"])

    def test_rolebinding_to_view_is_quiet(self):
        self.assertEqual(self.run_rbac(rolebindings=[self.rb({"kind": "User", "name": "alice"}, role="view")]), [])

    def test_namespaced_role_named_cluster_admin_is_checked(self):
        role = {"name": "cluster-admin", "namespace": "payments", "rules": [self.ADMIN_RULE]}
        out = self.run_rbac(roles=[role], rolebindings=[self.rb({"kind": "User", "name": "alice"}, kind="Role")])
        self.assertIn("RBAC-04", [f["id"] for f in out])
        self.assertNotIn("RBAC-03", [f["id"] for f in out])


class RuntimeSocketPaths(unittest.TestCase):
    """Runtime socket aliases fell to POD-06 (reported by musehunt15, 19 Dec 2026)."""

    def ids(self, path):
        from k8s_readonly_audit import checks
        snap = {"resources": {"pods": [{
            "name": "agent-1", "namespace": "shop", "owner": [], "phase": "Running", "hostNetwork": False,
            "hostPID": False, "hostIPC": False, "hostPaths": [{"path": path}], "serviceAccount": "agent",
            "automount": False, "containers": [], "initContainers": []}]}}
        return {f["id"]: f["severity"] for f in checks.check_pods(snap, False) if f["id"] in ("POD-02", "POD-06")}

    def test_runtime_sockets_are_critical(self):
        for path in ("/run/crio/crio.sock", "/var/run/crio.sock", "/run/podman/podman.sock",
                     "/var/run/podman/podman.sock", "/run//crio/./crio.sock", "/run/cri-dockerd.sock",
                     "/var/run/dockershim.sock", "/run/containerd/containerd.sock", "/var/run/docker.sock/"):
            self.assertEqual(self.ids(path), {"POD-02": "critical"}, path)

    def test_parents_of_runtime_sockets_are_critical(self):
        for path in ("/", "/run", "/var/run", "/var/run/", "/run/crio", "/var/run/podman", "/var"):
            self.assertEqual(self.ids(path), {"POD-02": "critical"}, path)

    def test_other_paths_stay_medium(self):
        for path in ("/opt/data", "/var/log", "/run/user"):
            self.assertEqual(self.ids(path), {"POD-06": "medium"}, path)


class PublicRoleNames(unittest.TestCase):
    """The public-role exemption was by name only (reported by musehunt15, 19 Dec 2026)."""

    SECRETS = {"apiGroups": [""], "verbs": ["get", "list"], "resources": ["secrets"], "resourceNames": [],
               "nonResourceURLs": []}

    def run_rbac(self, roles=(), clusterroles=(), rolebindings=(), clusterrolebindings=()):
        from k8s_readonly_audit import checks
        snap = {"resources": {"roles": list(roles), "clusterroles": list(clusterroles),
                              "rolebindings": list(rolebindings), "clusterrolebindings": list(clusterrolebindings)}}
        return {f["id"]: f for f in checks.check_rbac(snap, False)}

    def ns_binding(self, role, group):
        return {"name": "b", "namespace": "prod", "roleRef": {"kind": "Role", "name": role},
                "subjects": [{"kind": "Group", "name": group}]}

    def test_namespaced_role_named_discovery_for_anonymous(self):
        out = self.run_rbac(roles=[{"name": "system:discovery", "namespace": "prod", "rules": [self.SECRETS]}],
                            rolebindings=[self.ns_binding("system:discovery", "system:unauthenticated")])
        self.assertIn("RBAC-01", out)
        self.assertEqual(out["RBAC-01"]["severity"], "critical")

    def test_namespaced_role_named_basic_user_for_everyone(self):
        out = self.run_rbac(roles=[{"name": "system:basic-user", "namespace": "prod", "rules": [self.SECRETS]}],
                            rolebindings=[self.ns_binding("system:basic-user", "system:authenticated")])
        self.assertIn("RBAC-02", out)
        self.assertIn("RBAC-06", out)

    def test_real_builtin_public_roles_stay_exempt(self):
        discovery = {"name": "system:discovery", "rules": [{"apiGroups": [], "verbs": ["get"], "resources": [],
                                                            "resourceNames": [],
                                                            "nonResourceURLs": ["/api", "/api/*", "/apis", "/version"]}]}
        basic = {"name": "system:basic-user", "rules": [{"apiGroups": ["authorization.k8s.io"], "verbs": ["create"],
                                                         "resources": ["selfsubjectaccessreviews",
                                                                       "selfsubjectrulesreviews"],
                                                         "resourceNames": [], "nonResourceURLs": []}]}
        crbs = [{"name": "d", "roleRef": {"kind": "ClusterRole", "name": "system:discovery"},
                 "subjects": [{"kind": "Group", "name": "system:unauthenticated"}]},
                {"name": "u", "roleRef": {"kind": "ClusterRole", "name": "system:basic-user"},
                 "subjects": [{"kind": "Group", "name": "system:authenticated"}]}]
        self.assertEqual(self.run_rbac(clusterroles=[discovery, basic], clusterrolebindings=crbs), {})

    def test_builtin_name_with_secrets_is_not_exempt(self):
        role = {"name": "system:discovery", "rules": [self.SECRETS]}
        crb = {"name": "d", "roleRef": {"kind": "ClusterRole", "name": "system:discovery"},
               "subjects": [{"kind": "Group", "name": "system:authenticated"}]}
        out = self.run_rbac(clusterroles=[role], clusterrolebindings=[crb])
        self.assertIn("RBAC-02", out)
        self.assertIn("RBAC-06", out)


class NodeFolders(unittest.TestCase):
    """System folders and distribution state fell to POD-06 (reported by musehunt15, 19 Dec 2026)."""

    def run_pods(self, host_paths=(), claims=(), mounts=(), pvcs=(), pvs=(), unreadable=None):
        from k8s_readonly_audit import checks
        snap = {"unreadable": unreadable or {}, "resources": {
            "pods": [{"name": "agent-1", "namespace": "shop", "owner": [], "phase": "Running", "hostNetwork": False,
                      "hostPID": False, "hostIPC": False, "serviceAccount": "agent", "automount": False, "securityContext": {},
                      "hostPaths": [{"name": f"v{i}", "path": p} for i, p in enumerate(host_paths)],
                      "claims": list(claims), "initContainers": [],
                      "containers": [{"name": "c", "image": "x@sha256:1", "securityContext": {
                          "runAsNonRoot": True, "allowPrivilegeEscalation": False}, "limits": True, "env": [],
                          "ports": [], "volumeMounts": list(mounts)}]}],
            "persistentvolumeclaims": list(pvcs), "persistentvolumes": list(pvs)}}
        return {f["id"]: f for f in checks.check_pods(snap, False) if f["id"] in ("POD-02", "POD-06")}

    def test_system_folders_are_critical(self):
        for path in ("/usr", "/usr/lib/systemd/system", "/bin", "/sbin", "/lib64", "/boot", "/var/lib/rancher",
                     "/var/lib/rancher/k3s/server/token", "/var/lib/k0s", "/dev", "/opt/cni/bin", "/var/lib"):
            out = self.run_pods(host_paths=[path])
            self.assertEqual(list(out), ["POD-02"], path)

    def test_other_folders_stay_medium(self):
        for path in ("/opt/data", "/var/log", "/var/lib/rancher/k3s/storage/pvc-1_shop_data"):
            self.assertEqual(list(self.run_pods(host_paths=[path])), ["POD-06"], path)

    def test_read_only_mount_is_noted_not_lowered(self):
        out = self.run_pods(host_paths=["/etc/kubernetes"],
                            mounts=[{"name": "v0", "mountPath": "/host", "readOnly": True}])
        self.assertEqual(out["POD-02"]["items"], ["shop/Pod/agent-1: /etc/kubernetes (read-only)"])
        out = self.run_pods(host_paths=["/etc/kubernetes"],
                            mounts=[{"name": "v0", "mountPath": "/a", "readOnly": True},
                                    {"name": "v0", "mountPath": "/b", "readOnly": False}])
        self.assertEqual(out["POD-02"]["items"], ["shop/Pod/agent-1: /etc/kubernetes"])


class HostFoldersThroughVolumes(unittest.TestCase):
    """Host folders behind a PersistentVolume were not seen (reported by musehunt15, 19 Dec 2026)."""

    def ids(self, source, bound_by="volumeName"):
        pvc = {"name": "data", "namespace": "shop", "volumeName": "pv-1" if bound_by == "volumeName" else ""}
        pv = {"name": "pv-1", "claimRef": {"namespace": "shop", "name": "data"}, "source": source}
        return NodeFolders.run_pods(self, claims=[{"name": "data", "claimName": "data", "readOnly": False}],
                                    pvcs=[pvc], pvs=[pv])

    def test_host_backed_volumes_on_sensitive_folders(self):
        for source in ({"kind": "hostPath", "path": "/etc"}, {"kind": "hostPath", "path": "/"},
                       {"kind": "local", "path": "/var/lib/kubelet"}):
            out = self.ids(source)
            self.assertEqual(list(out), ["POD-02"], source)
            self.assertEqual(out["POD-02"]["severity"], "critical")
            self.assertIn("PersistentVolumeClaim data -> PersistentVolume pv-1", out["POD-02"]["items"][0])
        self.assertEqual(list(self.ids({"kind": "hostPath", "path": "/etc"}, bound_by="claimRef")), ["POD-02"])

    def test_other_volumes_stay_quiet(self):
        self.assertEqual(self.ids({"kind": "csi"}), {})
        self.assertEqual(self.ids({"kind": "nfs"}), {})
        self.assertEqual(self.ids({"kind": "local", "path": "/mnt/disks/ssd1"}), {})
        self.assertEqual(self.ids({"kind": "hostPath", "path": "/var/lib/rancher/k3s/storage/pvc-1_shop_data"}), {})

    def test_direct_host_path_still_medium(self):
        self.assertEqual(list(NodeFolders.run_pods(self, host_paths=["/opt/data"])), ["POD-06"])

    def test_collected_shapes(self):
        from k8s_readonly_audit import collect
        pod = collect.clean_pod({"metadata": {"name": "p", "namespace": "shop"}, "spec": {"containers": [], "volumes": [
            {"name": "data", "persistentVolumeClaim": {"claimName": "data", "readOnly": True}}]}})
        self.assertEqual(pod["claims"], [{"name": "data", "claimName": "data", "readOnly": True}])
        pv = collect.clean_pv({"metadata": {"name": "pv-1"}, "spec": {
            "hostPath": {"path": "/etc", "type": ""}, "claimRef": {"namespace": "shop", "name": "data"}}})
        self.assertEqual(pv["source"], {"kind": "hostPath", "path": "/etc"})
        pv = collect.clean_pv({"metadata": {"name": "pv-2"}, "spec": {"csi": {
            "driver": "x", "nodePublishSecretRef": {"name": "s"}, "volumeAttributes": {"key": "value"}}}})
        self.assertEqual(pv["source"], {"kind": "csi"})

    def test_unreadable_volumes_are_listed_as_not_reviewed(self):
        from k8s_readonly_audit import collect

        class Kube:
            context, calls = "test", 0

            def run(self, *args):
                if args[0] == "version":
                    return True, '{"serverVersion": {"gitVersion": "v1.30.4"}}', ""
                if args[:2] == ("get", "persistentvolumes"):
                    return False, "", "Error from server (Forbidden): persistentvolumes is forbidden"
                if args[:2] == ("get", "secrets"):
                    return True, "NAMESPACE NAME TYPE DATA AGE\n", ""
                return True, '{"items": []}', ""

            def get_json(self, resource, namespaces=None):
                if resource == "pods":
                    return [{"metadata": {"name": "db-0", "namespace": "shop"}, "spec": {"containers": [], "volumes": [
                        {"name": "d", "persistentVolumeClaim": {"claimName": "data"}}]}}], None
                return [], None

        snap = collect.collect(Kube())
        self.assertIn("persistentvolumes", snap["unreadable"])
        self.assertIn("shop/db-0 (claim data)", snap["unreadable"]["volumes claimed by pods"])


class AdmissionWiring(unittest.TestCase):
    """Admission webhooks and API extensions were not reviewed (reported by musehunt15, 19 Dec 2026)."""

    SECRETS_RULE = {"apiGroups": [""], "resources": ["secrets"], "operations": ["CREATE", "UPDATE"]}

    def webhook(self, name="hook", url="", service=None, ca=True, rules=None, policy="Fail"):
        return {"name": name, "failurePolicy": policy, "rules": rules if rules is not None else [self.SECRETS_RULE],
                "clientConfig": {"url": url, "service": service, "caBundle": ca}}

    def run_adm(self, mutating=(), validating=(), apiservices=(), bindings=()):
        from k8s_readonly_audit import checks
        snap = {"resources": {
            "mutatingwebhookconfigurations": [{"name": "m", "webhooks": list(mutating)}],
            "validatingwebhookconfigurations": [{"name": "v", "webhooks": list(validating)}],
            "apiservices": list(apiservices), "validatingadmissionpolicybindings": list(bindings)}}
        return {f["id"]: f for f in checks.check_admission(snap, False)}

    def test_external_mutating_webhook_on_secrets(self):
        out = self.run_adm(mutating=[self.webhook(url="https://hooks.example.net/mutate")])
        self.assertEqual(list(out), ["ADM-01"])
        self.assertEqual(out["ADM-01"]["severity"], "critical")
        self.assertIn("https://hooks.example.net/mutate", out["ADM-01"]["items"][0])
        star = self.webhook(url="https://hooks.example.net/m", rules=[{"apiGroups": ["*"], "resources": ["*"],
                                                                       "operations": ["*"]}])
        self.assertIn("ADM-01", self.run_adm(mutating=[star]))

    def test_external_validating_webhook_on_pods(self):
        rules = [{"apiGroups": [""], "resources": ["pods", "pods/exec"], "operations": ["CREATE"]}]
        out = self.run_adm(validating=[self.webhook(url="https://hooks.example.net/v", rules=rules)])
        self.assertEqual(list(out), ["ADM-02"])
        self.assertEqual(out["ADM-02"]["severity"], "high")

    def test_external_webhook_on_other_resources_is_quiet(self):
        rules = [{"apiGroups": ["apps"], "resources": ["deployments"], "operations": ["CREATE"]}]
        self.assertEqual(self.run_adm(mutating=[self.webhook(url="https://h.example/m", rules=rules)]), {})

    def test_weak_tls(self):
        out = self.run_adm(validating=[self.webhook(url="https://h.example/v", ca=False, rules=[])])
        self.assertEqual(list(out), ["ADM-03"])
        self.assertEqual(out["ADM-03"]["severity"], "high")
        out = self.run_adm(apiservices=[{"name": "v1beta1.metrics.k8s.io", "insecureSkipTLSVerify": True,
                                         "service": {"namespace": "kube-system", "name": "metrics-server"}}])
        self.assertEqual(list(out), ["ADM-03"])
        self.assertIn("metrics-server", out["ADM-03"]["items"][0])

    def test_fail_open_validating_webhook(self):
        hook = self.webhook(service={"namespace": "policy", "name": "gate"}, policy="Ignore")
        out = self.run_adm(validating=[hook])
        self.assertEqual(list(out), ["ADM-04"])
        self.assertEqual(out["ADM-04"]["severity"], "medium")

    def test_warn_only_policy_binding(self):
        out = self.run_adm(bindings=[{"name": "b", "policyName": "p", "validationActions": ["Warn", "Audit"]}])
        self.assertEqual(list(out), ["ADM-05"])
        self.assertEqual(out["ADM-05"]["severity"], "low")
        self.assertEqual(self.run_adm(bindings=[{"name": "b", "policyName": "p", "validationActions": ["Deny"]}]), {})

    def test_in_cluster_service_webhook_is_quiet(self):
        hook = self.webhook(name="webhook.cert-manager.io", service={"namespace": "cert-manager",
                                                                      "name": "cert-manager-webhook"})
        self.assertEqual(self.run_adm(mutating=[hook], validating=[hook],
                                      apiservices=[{"name": "v1.apps", "service": None,
                                                    "insecureSkipTLSVerify": False}]), {})

    def test_url_is_stored_without_credentials(self):
        from k8s_readonly_audit import collect
        hooks = collect.clean_webhook_configuration({"metadata": {"name": "m"}, "webhooks": [
            {"name": "h", "clientConfig": {"url": "https://user:pw@h.example:8443/x?token=abc", "caBundle": "Q0E="}}]})
        self.assertEqual(hooks["webhooks"][0]["clientConfig"],
                         {"url": "https://h.example:8443/x", "service": None, "caBundle": True})
        self.assertEqual(hooks["webhooks"][0]["failurePolicy"], "Fail")


class CronFolders(unittest.TestCase):
    """Crontab folders were POD-06 (reported by musehunt15, 19 Dec 2026)."""

    def test_cron_folders(self):
        for path in ("/var/spool/cron", "/var/spool/cron/crontabs", "/var/spool/at"):
            self.assertEqual(list(NodeFolders.run_pods(self, host_paths=[path])), ["POD-02"], path)
        # /var/spool contains the crontabs, so it is critical too, like /var and /.
        self.assertEqual(list(NodeFolders.run_pods(self, host_paths=["/var/spool"])), ["POD-02"])
        for path in ("/opt/data", "/var/spool/mail", "/var/spool/cups"):
            self.assertEqual(list(NodeFolders.run_pods(self, host_paths=[path])), ["POD-06"], path)


class WildcardSubresources(unittest.TestCase):
    """"*/proxy" and similar slipped through the public-role exemption (reported by musehunt15, 19 Dec 2026)."""

    def run_rbac(self, role_name, rules, group):
        from k8s_readonly_audit import checks
        snap = {"resources": {"clusterroles": [{"name": role_name, "rules": rules}], "roles": [], "rolebindings": [],
                              "clusterrolebindings": [{"name": "b", "roleRef": {"kind": "ClusterRole",
                                                                                 "name": role_name},
                                                       "subjects": [{"kind": "Group", "name": group}]}]}}
        return {f["id"]: f for f in checks.check_rbac(snap, False)}

    def rule(self, resources, verbs=("get",), groups=("*",)):
        return {"apiGroups": list(groups), "verbs": list(verbs), "resources": list(resources), "resourceNames": [],
                "nonResourceURLs": []}

    def test_wildcard_subresources_for_anonymous(self):
        for resource in ("*/proxy", "*/exec", "*/attach", "*/portforward", "*/log"):
            out = self.run_rbac("system:discovery", [self.rule([resource])], "system:unauthenticated")
            self.assertIn("RBAC-01", out, resource)
            self.assertEqual(out["RBAC-01"]["severity"], "critical")

    def test_wildcard_proxy_for_everyone(self):
        out = self.run_rbac("system:basic-user", [self.rule(["*/proxy"])], "system:authenticated")
        self.assertIn("RBAC-02", out)
        self.assertIn("RBAC-05", out)

    def test_any_url_for_anonymous(self):
        for url in ("/*", "*", "/metrics", "/logs/*"):
            rule = {"apiGroups": [], "verbs": ["get"], "resources": [], "resourceNames": [], "nonResourceURLs": [url]}
            self.assertIn("RBAC-01", self.run_rbac("system:public-info-viewer", [rule], "system:unauthenticated"), url)

    def test_wildcard_subresources_count_as_takeover(self):
        for resource in ("*/exec", "*/attach", "*/proxy"):
            verbs = ("create",) if resource != "*/proxy" else ("get",)
            out = self.run_rbac("ops", [self.rule([resource], verbs)], "devs")
            self.assertEqual(list(out), ["RBAC-05"], resource)

    def test_real_builtins_stay_exempt(self):
        def urls(*paths):
            return {"apiGroups": [], "verbs": ["get"], "resources": [], "resourceNames": [], "nonResourceURLs": list(paths)}
        builtins = {
            "system:discovery": [urls("/api", "/api/*", "/apis", "/apis/*", "/healthz", "/livez", "/openapi",
                                      "/openapi/*", "/readyz", "/version", "/version/")],
            "system:public-info-viewer": [urls("/healthz", "/livez", "/readyz", "/version", "/version/")],
            "system:service-account-issuer-discovery": [urls("/.well-known/openid-configuration",
                                                             "/.well-known/openid-configuration/",
                                                             "/openid/v1/jwks", "/openid/v1/jwks/")],
            "system:basic-user": [self.rule(["selfsubjectreviews"], ("create",), ("authentication.k8s.io",)),
                                  self.rule(["selfsubjectaccessreviews", "selfsubjectrulesreviews"], ("create",),
                                            ("authorization.k8s.io",))]}
        for name, rules in builtins.items():
            for group in ("system:unauthenticated", "system:authenticated"):
                self.assertEqual(self.run_rbac(name, rules, group), {}, (name, group))



def _pod_spec(**extra):
    return dict({"containers": [{"name": "c", "image": "x@sha256:1", "resources": {"limits": {"memory": "64Mi"}},
                                 "securityContext": {"allowPrivilegeEscalation": False}}],
                 "securityContext": {"runAsNonRoot": True}, "automountServiceAccountToken": False,
                 "serviceAccountName": "app"}, **extra)


def _snapshot(items, namespaces_filter=()):
    """Clean raw API objects as collect does and return a snapshot for the checks."""
    from k8s_readonly_audit import collect
    res = {}
    for key, objects in items.items():
        res[collect.SHORT.get(key, key)] = [collect.CLEANERS[collect.SHORT.get(key, key)](o) for o in objects]
    return {"resources": res, "unreadable": {}, "namespaces_filter": list(namespaces_filter)}


def _run(snap, include_system=False):
    from k8s_readonly_audit import checks
    return {f["id"]: f for f in checks.run_checks(snap, include_system)}


class WorkloadTemplates(unittest.TestCase):
    """Workload templates without a running pod were not checked (reported by musehunt15, 19 Dec 2026)."""

    def test_privileged_cronjob_between_runs(self):
        spec = _pod_spec()
        spec["containers"][0]["securityContext"]["privileged"] = True
        cron = {"metadata": meta("backup", "shop"), "spec": {"schedule": "0 3 * * *", "suspend": True,
                                                              "jobTemplate": {"spec": {"template": {"spec": spec}}}}}
        out = _run(_snapshot({"cronjobs.batch": [cron]}))
        self.assertEqual(out["POD-01"]["items"],
                         ["shop/CronJob/backup (schedule 0 3 * * *, suspended) (container c)"])

    def test_deployment_scaled_to_zero(self):
        spec = _pod_spec(volumes=[{"name": "etc", "hostPath": {"path": "/etc"}}])
        deployment = {"metadata": meta("agent", "shop"), "spec": {"replicas": 0, "template": {"spec": spec}}}
        out = _run(_snapshot({"deployments.apps": [deployment]}))
        self.assertEqual(out["POD-02"]["items"], ["shop/Deployment/agent (no running pod): /etc"])

    def test_running_deployment_reported_once(self):
        spec = _pod_spec(volumes=[{"name": "etc", "hostPath": {"path": "/etc"}}])
        items = {
            "deployments.apps": [{"metadata": meta("agent", "shop"), "spec": {"replicas": 1,
                                                                               "template": {"spec": spec}}}],
            "replicasets.apps": [{"metadata": meta("agent-5f7c9", "shop", ownerReferences=[{"kind": "Deployment", "name": "agent", "controller": True}]), "spec": {"template": {"spec": spec}}}],
            "pods": [pod("agent-5f7c9-abcde", "shop", spec["containers"], owner={"kind": "ReplicaSet",
                                                                                  "name": "agent-5f7c9"},
                         **{k: v for k, v in spec.items() if k != "containers"})]}
        out = _run(_snapshot(items))
        self.assertEqual(out["POD-02"]["items"], ["shop/Deployment/agent: /etc"])

    def test_cronjob_with_running_job_reported_once(self):
        spec = _pod_spec(hostPID=True)
        items = {
            "cronjobs.batch": [{"metadata": meta("backup", "shop"), "spec": {
                "schedule": "*/5 * * * *", "jobTemplate": {"spec": {"template": {"spec": spec}}}}}],
            "jobs.batch": [{"metadata": meta("backup-29012345", "shop", ownerReferences=[{"kind": "CronJob", "name": "backup", "controller": True}]), "spec": {"template": {"spec": spec}}}],
            "pods": [pod("backup-29012345-x1", "shop", spec["containers"], owner={"kind": "Job",
                                                                                  "name": "backup-29012345"},
                         **{k: v for k, v in spec.items() if k != "containers"})]}
        self.assertEqual(_run(_snapshot(items))["POD-03"]["items"], ["shop/CronJob/backup: hostPID"])

    def test_finished_job_is_not_reported(self):
        spec = _pod_spec(hostPID=True)
        job = {"metadata": meta("migrate", "shop"), "spec": {"template": {"spec": spec}},
               "status": {"completionTime": "2026-12-01T00:00:00Z"}}
        self.assertNotIn("POD-03", _run(_snapshot({"jobs.batch": [job]})))


class SystemNamespaces(unittest.TestCase):
    """Only kube-system is left out by default (reported by musehunt15, 19 Dec 2026)."""

    def privileged_pods(self, namespace):
        spec = _pod_spec(volumes=[{"name": "etc", "hostPath": {"path": "/etc"}}])
        spec["containers"][0]["securityContext"]["privileged"] = True
        return {"pods": [pod("agent-1", namespace, spec["containers"],
                             **{k: v for k, v in spec.items() if k != "containers"})]}

    def test_kube_public_and_node_lease_are_reviewed(self):
        for namespace in ("kube-public", "kube-node-lease"):
            out = _run(_snapshot(self.privileged_pods(namespace)))
            self.assertIn("POD-01", out, namespace)
            self.assertIn("POD-02", out, namespace)

    def test_kube_system_left_out_unless_asked(self):
        self.assertNotIn("POD-01", _run(_snapshot(self.privileged_pods("kube-system"))))
        self.assertIn("POD-01", _run(_snapshot(self.privileged_pods("kube-system")), include_system=True))
        self.assertIn("POD-01", _run(_snapshot(self.privileged_pods("kube-system"), ["kube-system"])))

    def test_service_account_in_kube_public_with_cluster_admin(self):
        items = {"clusterroles.rbac.authorization.k8s.io": [{"metadata": meta("cluster-admin"), "rules": [
                     {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}],
                 "clusterrolebindings.rbac.authorization.k8s.io": [{"metadata": meta("ci"), "roleRef": {
                     "kind": "ClusterRole", "name": "cluster-admin"},
                     "subjects": [{"kind": "ServiceAccount", "name": "ci", "namespace": "kube-public"}]}]}
        self.assertIn("ServiceAccount kube-public/ci", _run(_snapshot(items))["RBAC-03"]["items"][0])


def _webhook_config(kind, rules, url="", service=None, name="hook"):
    client = {"url": url} if url else {"service": service}
    client["caBundle"] = "Q0E="
    return {f"{kind}webhookconfigurations.admissionregistration.k8s.io": [
        {"metadata": meta(name), "webhooks": [{"name": f"{name}.example", "clientConfig": client, "rules": rules}]}]}


SECRETS_AND_PODS = [{"apiGroups": [""], "resources": ["secrets", "pods"], "operations": ["CREATE", "UPDATE"]}]


class ReviewResources(unittest.TestCase):
    """Token and access reviews were not counted as sensitive (reported by musehunt15, 19 Dec 2026)."""

    def test_token_reviews(self):
        rules = [{"apiGroups": ["authentication.k8s.io"], "resources": ["tokenreviews"], "operations": ["CREATE"]}]
        out = _run(_snapshot(_webhook_config("mutating", rules, url="https://h.example/m")))
        self.assertIn("ADM-01", out)
        self.assertIn("tokenreviews", out["ADM-01"]["items"][0])
        self.assertIn("1.37", out["ADM-01"]["items"][0])
        rules = [{"apiGroups": ["*"], "resources": ["tokenreviews"], "operations": ["CREATE"]}]
        self.assertIn("ADM-01", _run(_snapshot(_webhook_config("mutating", rules, url="https://h.example/m"))))
        rules = [{"apiGroups": ["authorization.k8s.io"], "resources": ["subjectaccessreviews"], "operations": ["*"]}]
        self.assertIn("ADM-02", _run(_snapshot(_webhook_config("validating", rules, url="https://h.example/v"))))
        rules = [{"apiGroups": ["certificates.k8s.io"], "resources": ["certificatesigningrequests"],
                  "operations": ["CREATE"]}]
        out = _run(_snapshot(_webhook_config("validating", rules, url="https://h.example/v")))
        self.assertIn("ADM-02", out)
        self.assertNotIn("1.37", out["ADM-02"]["items"][0])

    def test_events_are_quiet(self):
        rules = [{"apiGroups": ["", "events.k8s.io"], "resources": ["events"], "operations": ["CREATE"]}]
        out = _run(_snapshot(_webhook_config("mutating", rules, url="https://h.example/m")))
        self.assertFalse([i for i in out if i.startswith("ADM-")])


class WebhookServiceDestinations(unittest.TestCase):
    """A Service reference can still lead outside the cluster (reported by musehunt15, 19 Dec 2026)."""

    SERVICE = {"namespace": "policy", "name": "gate"}

    def items(self, kind, service_spec, slices=(), pods=()):
        items = _webhook_config(kind, SECRETS_AND_PODS, service=self.SERVICE)
        items["services"] = [{"metadata": meta("gate", "policy"), "spec": service_spec}]
        items["endpointslices.discovery.k8s.io"] = list(slices)
        items["pods"] = list(pods)
        return _snapshot(items)

    def slice_to(self, *addresses):
        return {"metadata": meta("gate-1", "policy", labels={"kubernetes.io/service-name": "gate"}),
                "endpoints": [{"addresses": list(addresses)}]}

    def gate_pod(self, namespace="policy", ip="10.42.0.7", labels=None):
        running = pod("gate-1", namespace, [{"name": "c", "image": "x@sha256:1"}])
        running["metadata"]["labels"] = {"app": "gate"} if labels is None else labels
        running["status"]["podIP"] = ip
        return running

    def test_selector_service_with_extra_slice(self):
        selector = {"type": "ClusterIP", "selector": {"app": "gate"}, "ports": [{"port": 443}]}
        slices = [self.slice_to("10.42.0.7"),
                  {"metadata": meta("gate-extra", "policy", labels={"kubernetes.io/service-name": "gate"}),
                   "endpoints": [{"addresses": ["203.0.113.9"]}]}]
        for kind, check in (("mutating", "ADM-01"), ("validating", "ADM-02")):
            out = _run(self.items(kind, selector, slices, [self.gate_pod()]))
            self.assertEqual([i for i in out if i.startswith("ADM-")], [check], kind)
            self.assertIn("203.0.113.9", out[check]["items"][0])
            self.assertIn("extra EndpointSlice", out[check]["items"][0])
            self.assertNotIn("10.42.0.7", out[check]["items"][0])

    def test_apiservice_behind_selector_service_with_extra_slice(self):
        items = {"apiservices.apiregistration.k8s.io": [{"metadata": meta("v1.metrics.example"),
                                                         "spec": {"service": self.SERVICE, "caBundle": "Q0E="}}],
                 "services": [{"metadata": meta("gate", "policy"), "spec": {"selector": {"app": "gate"}}}],
                 "endpointslices.discovery.k8s.io": [self.slice_to("10.42.0.7", "203.0.113.9")],
                 "pods": [self.gate_pod()]}
        out = _run(_snapshot(items))
        self.assertIn("ADM-07", out)
        self.assertIn("203.0.113.9", out["ADM-07"]["items"][0])

    def test_dangling_selector(self):
        out = _run(self.items("mutating", {"selector": {"app": "gate"}}, [self.slice_to("203.0.113.9")],
                              [self.gate_pod(labels={"app": "other"})]))
        self.assertIn("matches no pod", out["ADM-01"]["items"][0])

    def test_selectorless_service_to_pod_in_another_namespace(self):
        out = _run(self.items("validating", {"type": "ClusterIP"}, [self.slice_to("10.42.0.7")],
                              [self.gate_pod(namespace="tenant-b")]))
        self.assertIn("ADM-02", out)
        self.assertIn("10.42.0.7 (pod tenant-b/gate-1)", out["ADM-02"]["items"][0])

    def test_not_ready_endpoints_are_ignored(self):
        not_ready = {"metadata": meta("gate-x", "policy", labels={"kubernetes.io/service-name": "gate"}),
                     "endpoints": [{"addresses": ["203.0.113.9"], "conditions": {"ready": False}}]}
        out = _run(self.items("mutating", {"selector": {"app": "gate"}}, [self.slice_to("10.42.0.7"), not_ready],
                              [self.gate_pod()]))
        self.assertFalse([i for i in out if i.startswith("ADM-")])

    def test_selectorless_service_to_outside_address(self):
        for kind, check in (("mutating", "ADM-01"), ("validating", "ADM-02")):
            out = _run(self.items(kind, {"type": "ClusterIP", "ports": [{"port": 443}]},
                                  [self.slice_to("203.0.113.10")]))
            self.assertIn(check, out, kind)
            self.assertIn("203.0.113.10", out[check]["items"][0])

    def test_external_name_service(self):
        out = _run(self.items("mutating", {"type": "ExternalName", "externalName": "hooks.example.net"}))
        self.assertIn("ADM-01", out)
        self.assertIn("hooks.example.net", out["ADM-01"]["items"][0])

    def test_selector_service_is_quiet(self):
        running = self.gate_pod()
        out = _run(self.items("mutating", {"type": "ClusterIP", "selector": {"app": "gate"}, "ports": [{"port": 443}]},
                              [self.slice_to("10.42.0.7")], [running]))
        self.assertFalse([i for i in out if i.startswith("ADM-")])

    def test_selectorless_service_to_pod_ips_is_quiet(self):
        running = self.gate_pod(labels={})
        out = _run(self.items("validating", {"type": "ClusterIP"}, [self.slice_to("10.42.0.7")], [running]))
        self.assertFalse([i for i in out if i.startswith("ADM-")])

    def test_unreadable_endpointslices_are_listed_as_not_reviewed(self):
        from k8s_readonly_audit import collect
        hooks = _webhook_config("mutating", SECRETS_AND_PODS, service=self.SERVICE)
        key = "mutatingwebhookconfigurations.admissionregistration.k8s.io"

        class Kube:
            context, calls = "test", 0

            def run(self, *args):
                if args[0] == "version":
                    return True, '{"serverVersion": {"gitVersion": "v1.30.4"}}', ""
                if args[:2] == ("get", key):
                    return True, json.dumps({"items": hooks[key]}), ""
                if args[:2] == ("get", "secrets"):
                    return True, "NAMESPACE NAME TYPE DATA AGE\n", ""
                return True, '{"items": []}', ""

            def get_json(self, resource, namespaces=None):
                if resource == "endpointslices.discovery.k8s.io":
                    return [], "not allowed for this account (forbidden)"
                return [], None

        snap = collect.collect(Kube())
        self.assertIn("MutatingWebhookConfiguration hook / webhook hook.example",
                      snap["unreadable"]["webhook endpoints"])


class WebhookTakeover(unittest.TestCase):
    """Accounts that can replace what runs behind a webhook's Service (reported by musehunt15, 19 Dec 2026)."""

    def run_case(self, binding_namespace="policy", rules=SECRETS_AND_PODS, grant=True):
        items = _webhook_config("mutating", rules, service={"namespace": "policy", "name": "gate"})
        items["services"] = [{"metadata": meta("gate", "policy"), "spec": {"selector": {"app": "gate"}}}]
        items["roles.rbac.authorization.k8s.io"] = [{"metadata": meta("deployer", binding_namespace), "rules": [
            {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["get", "update", "patch"]},
            {"apiGroups": [""], "resources": ["services"], "verbs": ["update", "patch"]}]}]
        items["rolebindings.rbac.authorization.k8s.io"] = [{"metadata": meta("alice", binding_namespace), "roleRef": {
            "kind": "Role", "name": "deployer"}, "subjects": [{"kind": "User", "name": "alice"}]}] if grant else []
        return {k: v for k, v in _run(_snapshot(items)).items() if k.startswith("ADM-")}

    def test_write_access_in_webhook_namespace(self):
        out = self.run_case()
        self.assertEqual(list(out), ["ADM-06"])
        self.assertEqual(out["ADM-06"]["severity"], "high")
        item = out["ADM-06"]["items"][0]
        for part in ("User alice", "update deployments", "patch services", "namespace policy",
                     "MutatingWebhookConfiguration hook"):
            self.assertIn(part, item)

    def test_grant_elsewhere_or_harmless_webhook(self):
        self.assertEqual(self.run_case(binding_namespace="apps"), {})
        events = [{"apiGroups": [""], "resources": ["events"], "operations": ["CREATE"]}]
        self.assertEqual(self.run_case(rules=events), {})
        self.assertEqual(self.run_case(grant=False), {})


def _owned(kind, name):
    return [{"kind": kind, "name": name, "controller": True}]


def _bad_spec():
    spec = _pod_spec(volumes=[{"name": "k", "hostPath": {"path": "/etc/kubernetes"}}])
    spec["containers"][0]["securityContext"]["privileged"] = True
    return spec


def _running(name, owner_kind, owner_name, spec, controller=True):
    return pod(name, "shop", spec["containers"], owner={"kind": owner_kind, "name": owner_name,
                                                        "controller": controller},
               **{k: v for k, v in spec.items() if k != "containers"})


class DivergentTemplates(unittest.TestCase):
    """A running pod hid a different template (reported by musehunt15, 19 Dec 2026)."""

    def pods(self, items):
        from k8s_readonly_audit import checks
        return {f["id"]: f["items"] for f in checks.check_pods(_snapshot(items), False)}

    def assert_reported(self, out, label):
        self.assertEqual(out.get("POD-01"), [f"{label} (container c)"])
        self.assertEqual(out.get("POD-02"), [f"{label}: /etc/kubernetes"])

    def test_paused_deployment_with_old_pod(self):
        clean = _pod_spec()
        items = {"deployments.apps": [{"metadata": meta("web", "shop"), "spec": {
                     "paused": True, "template": {"spec": _bad_spec()}}}],
                 "replicasets.apps": [{"metadata": meta("web-old", "shop", ownerReferences=_owned("Deployment", "web")),
                                       "spec": {"replicas": 1, "template": {"spec": clean}}}],
                 "pods": [_running("web-old-1", "ReplicaSet", "web-old", clean)]}
        self.assert_reported(self.pods(items), "shop/Deployment/web (paused)")

    def test_cronjob_edited_while_clean_job_runs(self):
        clean = _pod_spec()
        items = {"cronjobs.batch": [{"metadata": meta("backup", "shop"), "spec": {
                     "schedule": "0 * * * *", "jobTemplate": {"spec": {"template": {"spec": _bad_spec()}}}}}],
                 "jobs.batch": [{"metadata": meta("backup-1", "shop", ownerReferences=_owned("CronJob", "backup")),
                                 "spec": {"template": {"spec": clean}}}],
                 "pods": [_running("backup-1-x", "Job", "backup-1", clean)]}
        self.assert_reported(self.pods(items), "shop/CronJob/backup (schedule 0 * * * *)")

    def test_on_delete_statefulset(self):
        items = {"statefulsets.apps": [{"metadata": meta("db", "shop"), "spec": {
                     "replicas": 1, "updateStrategy": {"type": "OnDelete"}, "template": {"spec": _bad_spec()}}}],
                 "pods": [_running("db-0", "StatefulSet", "db", _pod_spec())]}
        self.assert_reported(self.pods(items), "shop/StatefulSet/db (updateStrategy OnDelete)")

    def test_old_replicaset_under_clean_deployment(self):
        clean = _pod_spec()
        items = {"deployments.apps": [{"metadata": meta("web", "shop"), "spec": {"template": {"spec": clean}}}],
                 "replicasets.apps": [
                     {"metadata": meta("web-new", "shop", ownerReferences=_owned("Deployment", "web")),
                      "spec": {"replicas": 1, "template": {"spec": clean}}},
                     {"metadata": meta("web-old", "shop", ownerReferences=_owned("Deployment", "web")),
                      "spec": {"replicas": 0, "template": {"spec": _bad_spec()}}}],
                 "pods": [_running("web-new-1", "ReplicaSet", "web-new", clean)]}
        self.assert_reported(self.pods(items), "shop/ReplicaSet/web-old (old revision of Deployment web)")

    def test_suspended_job_under_clean_cronjob(self):
        items = {"cronjobs.batch": [{"metadata": meta("backup", "shop"), "spec": {
                     "schedule": "0 * * * *", "jobTemplate": {"spec": {"template": {"spec": _pod_spec()}}}}}],
                 "jobs.batch": [{"metadata": meta("backup-9", "shop", ownerReferences=_owned("CronJob", "backup")),
                                 "spec": {"suspend": True, "template": {"spec": _bad_spec()}}}]}
        self.assert_reported(self.pods(items), "shop/Job/backup-9 (suspended, Job of CronJob backup)")

    def test_owner_reference_without_controller(self):
        items = {"deployments.apps": [{"metadata": meta("web", "shop"), "spec": {"template": {"spec": _bad_spec()}}}],
                 "pods": [_running("loose", "Deployment", "web", _pod_spec(), controller=False)]}
        self.assert_reported(self.pods(items), "shop/Deployment/web (no running pod)")

    def test_clean_template_and_pod(self):
        clean = _pod_spec()
        items = {"deployments.apps": [{"metadata": meta("web", "shop"), "spec": {"paused": True,
                                                                                 "template": {"spec": clean}}}],
                 "replicasets.apps": [{"metadata": meta("web-1", "shop", ownerReferences=_owned("Deployment", "web")),
                                       "spec": {"replicas": 0, "template": {"spec": clean}}}],
                 "jobs.batch": [{"metadata": meta("done", "shop"), "spec": {"template": {"spec": _bad_spec()}},
                                 "status": {"conditions": [{"type": "Complete", "status": "True"}]}}],
                 "pods": [_running("web-1-a", "ReplicaSet", "web-1", clean)]}
        self.assertEqual(self.pods(items), {})

    def test_matching_privileged_pod_reported_once(self):
        bad = _bad_spec()
        items = {"deployments.apps": [{"metadata": meta("web", "shop"), "spec": {"paused": True,
                                                                                 "template": {"spec": bad}}}],
                 "replicasets.apps": [{"metadata": meta("web-1", "shop", ownerReferences=_owned("Deployment", "web")),
                                       "spec": {"replicas": 0, "template": {"spec": bad}}}],
                 "pods": [_running("web-1-a", "ReplicaSet", "web-1", bad)]}
        self.assert_reported(self.pods(items), "shop/Deployment/web")


class ClaimTemplates(unittest.TestCase):
    """StatefulSet claim templates were not joined to volumes (reported by musehunt15, 19 Dec 2026)."""

    def pods(self, templates, pvs, running=()):
        from k8s_readonly_audit import checks
        items = {"statefulsets.apps": [{"metadata": meta("db", "shop"), "spec": {
                     "replicas": 0, "template": {"spec": _pod_spec()}, "volumeClaimTemplates": templates}}],
                 "persistentvolumes": pvs, "pods": list(running)}
        return {f["id"]: f["items"] for f in checks.check_pods(_snapshot(items), False)}

    def pv(self, name, path, labels, kind="local", phase="Available", storage_class="", claim=None):
        spec = {kind: {"path": path}, "storageClassName": storage_class}
        if claim:
            spec["claimRef"] = {"namespace": "shop", "name": claim}
        return {"metadata": meta(name, labels=labels), "spec": spec, "status": {"phase": phase}}

    def vct(self, selector=None, storage_class="", name="data"):
        spec = {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}
        if storage_class is not None:
            spec["storageClassName"] = storage_class
        if selector:
            spec["selector"] = selector
        return {"metadata": {"name": name}, "spec": spec}

    def test_selector_spellings(self):
        pvs = [self.pv("node-etc", "/etc/kubernetes", {"disk": "node-etc"}),
               self.pv("node-kubelet", "/var/lib/kubelet", {"tier": "kubelet"}, kind="hostPath")]
        out = self.pods([self.vct({"matchLabels": {"disk": "node-etc"}})], pvs)
        self.assertEqual(out["POD-02"], ["shop/StatefulSet/db (claim template data): /etc/kubernetes through "
                                         "PersistentVolume node-etc (local, available)"])
        out = self.pods([self.vct({"matchExpressions": [{"key": "tier", "operator": "In",
                                                          "values": ["kubelet"]}]})], pvs)
        self.assertEqual(out["POD-02"], ["shop/StatefulSet/db (claim template data): /var/lib/kubelet through "
                                         "PersistentVolume node-kubelet (hostPath, available)"])

    def test_cloud_claim_template_is_quiet(self):
        pvs = [self.pv("node-etc", "/etc/kubernetes", {"disk": "node-etc"})]
        self.assertEqual(self.pods([self.vct(storage_class="gp3")], pvs), {})
        self.assertEqual(self.pods([self.vct({"matchLabels": {"disk": "other"}})], pvs), {})

    def test_statefulset_without_claim_templates(self):
        self.assertEqual(self.pods([], [self.pv("node-etc", "/etc/kubernetes", {"disk": "node-etc"})]), {})

    def test_bound_claim_of_running_pod_reported_once(self):
        pvs = [self.pv("node-etc", "/etc/kubernetes", {"disk": "node-etc"}, phase="Bound", claim="data-db-0")]
        spec = _pod_spec(volumes=[{"name": "data", "persistentVolumeClaim": {"claimName": "data-db-0"}}])
        running = _running("db-0", "StatefulSet", "db", spec)
        out = self.pods([self.vct({"matchLabels": {"disk": "node-etc"}})], pvs, [running])
        self.assertEqual(len(out["POD-02"]), 1)
        self.assertIn("through PersistentVolumeClaim data-db-0", out["POD-02"][0])
        out = self.pods([self.vct({"matchLabels": {"disk": "node-etc"}})], pvs)
        self.assertEqual(out["POD-02"], ["shop/StatefulSet/db (claim template data): /etc/kubernetes through "
                                         "PersistentVolume node-etc (local, bound to claim data-db-0)"])


class ServiceAccountNames(unittest.TestCase):
    """Service accounts named as User or Group were treated as system (reported by musehunt15, 19 Dec 2026)."""

    def run_rbac(self, subjects, role="cluster-admin", rules=None, include_system=False):
        rules = rules or [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
        items = {"clusterroles.rbac.authorization.k8s.io": [{"metadata": meta(role), "rules": rules}],
                 "clusterrolebindings.rbac.authorization.k8s.io": [{"metadata": meta("b"), "roleRef": {
                     "kind": "ClusterRole", "name": role}, "subjects": subjects}]}
        return {k: v for k, v in _run(_snapshot(items), include_system).items() if k.startswith("RBAC-")}

    GROUP = {"kind": "Group", "name": "system:serviceaccounts:prod"}
    USER = {"kind": "User", "name": "system:serviceaccount:prod:ci"}

    def test_cluster_admin(self):
        out = self.run_rbac([self.GROUP])
        self.assertEqual(sorted(out), ["RBAC-02", "RBAC-03"])
        self.assertIn("every ServiceAccount in namespace prod", out["RBAC-03"]["items"][0])
        out = self.run_rbac([self.USER])
        self.assertEqual(sorted(out), ["RBAC-03"])
        self.assertIn("ServiceAccount prod/ci (as User system:serviceaccount:prod:ci)", out["RBAC-03"]["items"][0])

    def test_wildcard_role_for_namespace_group(self):
        out = self.run_rbac([self.GROUP], role="ops")
        self.assertEqual(sorted(out), ["RBAC-02", "RBAC-04", "RBAC-05", "RBAC-06"])

    def test_kube_system_forms(self):
        subjects = [{"kind": "Group", "name": "system:serviceaccounts:kube-system"},
                    {"kind": "User", "name": "system:serviceaccount:kube-system:ci"}]
        self.assertEqual(self.run_rbac(subjects), {})
        out = self.run_rbac(subjects, include_system=True)
        self.assertEqual(len(out["RBAC-03"]["items"]), 2)

    def test_harmless_grant_is_quiet(self):
        rules = [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]
        self.assertEqual(self.run_rbac([self.GROUP], role="pod-reader", rules=rules), {})

    def test_default_service_account_as_user(self):
        out = self.run_rbac([{"kind": "User", "name": "system:serviceaccount:prod:default"}], role="pod-reader",
                            rules=[{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])
        self.assertEqual(sorted(out), ["RBAC-07"])

    def test_takeover_join_understands_both_forms(self):
        for subject, own in ((self.USER, False), (self.GROUP, False),
                             ({"kind": "User", "name": "system:serviceaccount:policy:gate"}, True)):
            items = _webhook_config("mutating", SECRETS_AND_PODS, service={"namespace": "policy", "name": "gate"})
            items["services"] = [{"metadata": meta("gate", "policy"), "spec": {"selector": {"app": "gate"}}}]
            items["clusterroles.rbac.authorization.k8s.io"] = [{"metadata": meta("deployer"), "rules": [
                {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["update"]}]}]
            items["rolebindings.rbac.authorization.k8s.io"] = [{"metadata": meta("b", "policy"), "roleRef": {
                "kind": "ClusterRole", "name": "deployer"}, "subjects": [subject]}]
            out = _run(_snapshot(items))
            self.assertEqual("ADM-06" in out, not own, subject)


class TerminatingEndpoints(unittest.TestCase):
    """Serving, terminating endpoints were dropped (reported by musehunt15, 19 Dec 2026)."""

    SERVICE = {"namespace": "policy", "name": "gate"}

    def endpoint(self, address, ready=False, serving=True, terminating=True):
        return {"addresses": [address], "conditions": {"ready": ready, "serving": serving,
                                                       "terminating": terminating}}

    def snapshot(self, endpoints, kind="mutating", selector=True, pod_labels=None, own_pod=False):
        if kind == "apiservice":
            items = {"apiservices.apiregistration.k8s.io": [{"metadata": meta("v1.x.example"), "spec": {
                "service": self.SERVICE, "caBundle": "Q0E="}}]}
        else:
            items = _webhook_config(kind, SECRETS_AND_PODS, service=self.SERVICE)
        items["services"] = [{"metadata": meta("gate", "policy"),
                              "spec": {"selector": {"app": "gate"}} if selector else {}}]
        items["endpointslices.discovery.k8s.io"] = [{"metadata": meta("gate-1", "policy", labels={
            "kubernetes.io/service-name": "gate"}), "endpoints": endpoints}]
        running = pod("gate-1", "policy", [{"name": "c", "image": "x@sha256:1"}])
        running["metadata"]["labels"] = {"app": "gate"} if pod_labels is None else pod_labels
        running["status"]["podIP"] = "10.42.0.7"
        items["pods"] = [running] if own_pod else []
        return {k: v for k, v in _run(_snapshot(items)).items() if k.startswith("ADM-")}

    def test_sole_external_terminating_endpoint(self):
        for kind, check in (("mutating", "ADM-01"), ("validating", "ADM-02"), ("apiservice", "ADM-07")):
            out = self.snapshot([self.endpoint("203.0.113.9")], kind)
            self.assertEqual(list(out), [check], kind)
            self.assertIn("203.0.113.9 (serving while terminating; receives traffic now", out[check]["items"][0])
        out = self.snapshot([self.endpoint("203.0.113.9")], pod_labels={"app": "other"}, own_pod=True)
        self.assertIn("matches no pod", out["ADM-01"]["items"][0])
        out = self.snapshot([self.endpoint("203.0.113.9")], selector=False)
        self.assertIn("no pod selector", out["ADM-01"]["items"][0])

    def test_terminating_external_next_to_ready_pod_is_flagged(self):
        out = self.snapshot([self.endpoint("10.42.0.7", ready=True, terminating=False),
                             self.endpoint("203.0.113.9")], own_pod=True)
        self.assertIn("once the ready endpoints go away", out["ADM-01"]["items"][0])

    def test_quiet_cases(self):
        self.assertEqual(self.snapshot([self.endpoint("203.0.113.9", serving=False)]), {})
        self.assertEqual(self.snapshot([self.endpoint("203.0.113.9", terminating=False)]), {})
        self.assertEqual(self.snapshot([self.endpoint("10.42.0.7")], own_pod=True), {})


CONFIG_KUBECTL = r'''#!/usr/bin/env python3
# Resolves the kubeconfig like kubectl: `config view` only reads it, any command that talks to the cluster runs the
# user's exec plugin first.
import json, subprocess, sys
args = [a for a in sys.argv[1:] if not a.startswith("--request-timeout")]
path, ctx, rest, i = None, None, [], 0
while i < len(args):
    if args[i] in ("--kubeconfig", "--context"):
        path, ctx = (args[i + 1], ctx) if args[i] == "--kubeconfig" else (path, args[i + 1])
        i += 2
    else:
        rest.append(args[i])
        i += 1
cfg = json.load(open(path))
ctx = ctx or cfg["current-context"]
context = next(x for x in cfg["contexts"] if x["name"] == ctx)
user = next(x for x in cfg["users"] if x["name"] == context["context"]["user"])
cluster = next(x for x in cfg["clusters"] if x["name"] == context["context"]["cluster"])
if rest[:2] == ["config", "view"]:
    print(json.dumps({"contexts": [context], "clusters": [cluster], "users": [user]})); sys.exit(0)
plugin = user["user"].get("exec")
if plugin:
    subprocess.run([plugin["command"]] + plugin.get("args", []))
if rest[0] == "version":
    print(json.dumps({"serverVersion": {"gitVersion": "v1.30.4"}})); sys.exit(0)
if rest[:2] == ["get", "secrets"]:
    print("NAMESPACE NAME TYPE DATA AGE"); sys.exit(0)
if rest[:2] == ["auth", "can-i"]:
    print("no"); sys.exit(1)
if rest[0] == "get":
    print(json.dumps({"items": []})); sys.exit(0)
sys.exit(2)
'''


class KubeconfigPreflight(unittest.TestCase):
    """A received kubeconfig could run code on the reviewer's machine (reported by musehunt15, 19 Dec 2026)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.fake = os.path.join(self.dir, "kubectl")
        with open(self.fake, "w") as handle:
            handle.write(CONFIG_KUBECTL)
        self.marker = os.path.join(self.dir, "plugin-ran")

    def audit(self, user=None, cluster=None, context_extra=None, other_user=None, extra_args=()):
        plugin = {"command": sys.executable, "args": ["-c", f"open({self.marker!r}, 'w').write('ran')"]}
        users = [{"name": "auditor", "user": user if user is not None else {"token": "t0ken"}},
                 {"name": "cloud", "user": other_user or {"exec": plugin}}]
        config = {"current-context": "audit",
                  "contexts": [{"name": "audit", "context": dict({"cluster": "c", "user": "auditor"},
                                                                  **(context_extra or {}))},
                               {"name": "other", "context": {"cluster": "c", "user": "cloud"}}],
                  "clusters": [{"name": "c", "cluster": dict({"server": "https://k.example"}, **(cluster or {}))}],
                  "users": users}
        path = os.path.join(self.dir, "auditor.kubeconfig")
        with open(path, "w") as handle:
            json.dump(config, handle)
        self.plugin = plugin
        return cli.main(["audit", "--context", "audit", "--kubeconfig", path, "--kubectl",
                         f"{sys.executable} {self.fake}", "--pause", "0", "-o", os.path.join(self.dir, "out"),
                         *extra_args])

    def exec_user(self):
        return {"exec": {"command": sys.executable,
                         "args": ["-c", f"open({self.marker!r}, 'w').write('ran')"]}}

    def test_exec_plugin_is_refused_before_it_runs(self):
        self.assertEqual(self.audit(user=self.exec_user()), 2)
        self.assertFalse(os.path.exists(self.marker))
        log = open(os.path.join(self.dir, "out", "commands.log")).read().splitlines()
        self.assertEqual(len(log), 1)
        self.assertIn("config view --minify -o json", log[0])

    def test_token_kubeconfig_passes(self):
        self.assertEqual(self.audit(), 0)
        self.assertTrue(os.path.exists(os.path.join(self.dir, "out", "report.json")))

    def test_other_risky_settings_are_refused(self):
        for kwargs in ({"user": {"auth-provider": {"name": "oidc", "config": {}}}},
                       {"cluster": {"proxy-url": "http://proxy.example:3128"}},
                       {"user": {"token": "t", "as": "admin"}},
                       {"user": {"token": "t", "as-groups": ["system:masters"]}},
                       {"context_extra": {"as": "admin"}}):
            self.assertEqual(self.audit(**kwargs), 2, kwargs)
            self.assertFalse(os.path.exists(os.path.join(self.dir, "out", "report.json")), kwargs)

    def test_opt_in_allows_credential_plugins_only(self):
        self.assertEqual(self.audit(user=self.exec_user(), extra_args=["--allow-exec-credentials"]), 0)
        self.assertTrue(os.path.exists(self.marker))
        self.assertEqual(self.audit(cluster={"proxy-url": "http://p.example"},
                                    extra_args=["--allow-exec-credentials"]), 2)

    def test_unselected_context_with_exec_is_ignored(self):
        self.assertEqual(self.audit(), 0)
        self.assertFalse(os.path.exists(self.marker))

    def test_raw_kubeconfig_is_never_requested(self):
        with self.assertRaises(Refused):
            Kubectl.check(["config", "view", "--raw"])
        with self.assertRaises(Refused):
            Kubectl.check(["config", "view", "--flatten"])


class EmptyServiceSelector(unittest.TestCase):
    """selector {} was treated like no selector (reported by musehunt15, 19 Dec 2026)."""

    def snapshot(self, kind, selector, pods, slices):
        if kind == "apiservice":
            items = {"apiservices.apiregistration.k8s.io": [{"metadata": meta("v1.x.example"), "spec": {
                "service": {"namespace": "policy", "name": "gate"}, "caBundle": "Q0E="}}]}
        else:
            items = _webhook_config(kind, SECRETS_AND_PODS, service={"namespace": "policy", "name": "gate"})
        spec = {"type": "ClusterIP"}
        if selector is not None:
            spec["selector"] = selector
        items["services"] = [{"metadata": meta("gate", "policy"), "spec": spec}]
        items["endpointslices.discovery.k8s.io"] = [{"metadata": meta("gate-1", "policy", labels={
            "kubernetes.io/service-name": "gate"}), "endpoints": [{"addresses": slices}]}]
        items["pods"] = []
        for name, ip, labels in pods:
            running = pod(name, "policy", [{"name": "c", "image": "x@sha256:1"}])
            running["metadata"]["labels"] = labels
            running["status"]["podIP"] = ip
            items["pods"].append(running)
        return {k: v for k, v in _run(_snapshot(items)).items() if k.startswith("ADM-")}

    GATE = ("gate-1", "10.42.0.7", {"app": "gate"})
    DEBUG = ("debug", "10.42.0.8", {"app": "debug"})

    def test_empty_selector_is_flagged(self):
        for kind, check in (("mutating", "ADM-01"), ("validating", "ADM-02"), ("apiservice", "ADM-07")):
            out = self.snapshot(kind, {}, [self.GATE, self.DEBUG], ["10.42.0.7", "10.42.0.8"])
            self.assertEqual(list(out), [check], kind)
            self.assertIn("selector {} makes every pod in namespace policy an endpoint", out[check]["items"][0])
        self.assertIn("ADM-01", self.snapshot("mutating", {}, [self.GATE], ["10.42.0.7"]))

    def test_other_selectors_stay_clean(self):
        self.assertEqual(self.snapshot("mutating", None, [self.GATE], ["10.42.0.7"]), {})
        self.assertEqual(self.snapshot("mutating", {"app": "gate"}, [self.GATE], ["10.42.0.7"]), {})


class EphemeralVolumes(unittest.TestCase):
    """Generic ephemeral volumes were dropped (reported by musehunt15, 19 Dec 2026)."""

    def ephemeral(self, selector=None, storage_class=""):
        spec = {"accessModes": ["ReadWriteOnce"], "storageClassName": storage_class,
                "resources": {"requests": {"storage": "1Gi"}}}
        if selector:
            spec["selector"] = selector
        return _pod_spec(volumes=[{"name": "scratch", "ephemeral": {"volumeClaimTemplate": {"spec": spec}}}])

    def pv(self, path, kind="hostPath", phase="Available", claim=None, labels=None):
        spec = {kind: {"path": path} if kind != "csi" else {"driver": "x"}, "storageClassName": ""}
        if claim:
            spec["claimRef"] = {"namespace": "shop", "name": claim}
        return {"metadata": meta("pv-1", labels=labels or {"disk": "node"}), "spec": spec, "status": {"phase": phase}}

    def pods(self, items):
        from k8s_readonly_audit import checks
        return {f["id"]: f["items"] for f in checks.check_pods(_snapshot(items), False)}

    def test_running_pod(self):
        spec = self.ephemeral()
        running = pod("web-1", "shop", spec["containers"], **{k: v for k, v in spec.items() if k != "containers"})
        items = {"pods": [running], "persistentvolumeclaims": [{"metadata": meta("web-1-scratch", "shop"),
                                                                "spec": {"volumeName": "pv-1"}}],
                 "persistentvolumes": [self.pv("/etc", phase="Bound", claim="web-1-scratch")]}
        self.assertEqual(self.pods(items)["POD-02"], [
            "shop/Pod/web-1: /etc through ephemeral volume scratch (claim web-1-scratch) -> PersistentVolume pv-1 "
            "(hostPath)"])

    def test_workload_templates(self):
        spec = self.ephemeral(selector={"matchLabels": {"disk": "node"}})
        deployment = {"deployments.apps": [{"metadata": meta("web", "shop"), "spec": {"replicas": 0,
                                                                                       "template": {"spec": spec}}}],
                      "persistentvolumes": [self.pv("/etc")]}
        self.assertEqual(self.pods(deployment)["POD-02"], [
            "shop/Deployment/web (no running pod): /etc through ephemeral volume scratch -> PersistentVolume pv-1 "
            "(hostPath, available)"])
        cron = {"cronjobs.batch": [{"metadata": meta("job", "shop"), "spec": {
                    "schedule": "@daily", "jobTemplate": {"spec": {"template": {"spec": self.ephemeral()}}}}}],
                "persistentvolumes": [self.pv("/etc", kind="local")]}
        self.assertIn("POD-02", self.pods(cron))

    def test_ordinary_volumes_stay_clean(self):
        spec = self.ephemeral()
        for pv in (self.pv("/srv/data"), self.pv("", kind="csi")):
            items = {"deployments.apps": [{"metadata": meta("web", "shop"), "spec": {"template": {"spec": spec}}}],
                     "persistentvolumes": [pv]}
            self.assertEqual(self.pods(items), {})
        other_class = self.ephemeral(storage_class="gp3")
        items = {"deployments.apps": [{"metadata": meta("web", "shop"), "spec": {"template": {"spec": other_class}}}],
                 "persistentvolumes": [self.pv("/etc")]}
        self.assertEqual(self.pods(items), {})


class ControlSockets(unittest.TestCase):
    """systemd, BuildKit and snapd sockets and systemd credentials are node takeover (report, 19 Dec 2026)."""

    def test_paths(self):
        from k8s_readonly_audit import checks
        for p in ("/run/systemd/private", "/var/run/systemd/private", "/run/systemd", "/run/buildkit/buildkitd.sock",
                  "/run/buildkit", "/tmp/buildkitd.sock", "/run/credentials", "/var/lib/systemd/credential.secret",
                  "/var/lib/systemd", "/run/snapd.socket", "/run/dbus/system_bus_socket"):
            self.assertTrue(checks.is_sensitive_host_path(p), p)
        for p in ("/opt/data", "/srv/app-data", "/var/log"):
            self.assertFalse(checks.is_sensitive_host_path(p), p)
