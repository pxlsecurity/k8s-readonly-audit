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
}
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
            self.assertIn(verb, ("get", "version", "auth", "logs"), call)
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
