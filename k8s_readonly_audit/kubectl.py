"""The only place that runs kubectl. Every command passes one gate that allows reading and nothing else."""

import json
import shlex
import subprocess
import time

ALLOWED = {("get",), ("version",), ("auth", "can-i"), ("logs",), ("api-resources",), ("config", "get-contexts"),
           ("config", "view")}
FORBIDDEN_FLAGS = ("--as", "--as-group", "--token", "--server", "--kubeconfig", "--filename", "-f", "--force",
                   "--overwrite", "--prune", "--watch", "-w", "--follow")


class Refused(Exception):
    """The command is not on the read-only list. Nothing was run."""


class Kubectl:
    def __init__(self, context, binary="kubectl", pause=0.3, timeout=60, log_path=None):
        if not context:
            raise ValueError("a cluster context must be named explicitly")
        self.context, self.binary, self.pause, self.timeout = context, shlex.split(binary), pause, timeout
        self.log_path = log_path
        self.calls = 0

    @staticmethod
    def check(args):
        """Raise Refused unless the command only reads."""
        if not args:
            raise Refused("empty command")
        verb = tuple(args[:2]) if tuple(args[:2]) in ALLOWED else tuple(args[:1])
        if verb not in ALLOWED:
            raise Refused(f"'kubectl {' '.join(args[:2])}' is not a read-only command")
        for arg in args:
            name = arg.split("=", 1)[0]
            if name in FORBIDDEN_FLAGS:
                raise Refused(f"flag {name} is not allowed")
        if verb == ("get",) and any(a in ("secret", "secrets") or a.startswith(("secret/", "secrets/")) for a in args) \
                and any(a.startswith(("-o", "--output")) for a in args):
            raise Refused("secrets are only ever listed as a table: their values are never requested")
        if verb == ("get",) and "--raw" in args:
            raise Refused("raw API paths are not used")
        if verb == ("config", "view") and any(a.split("=", 1)[0] in ("--raw", "--flatten") for a in args):
            raise Refused("the kubeconfig is only read with credentials redacted")

    def run(self, *args):
        """Run one read-only command. Returns (ok, stdout, stderr)."""
        args = [str(a) for a in args]
        self.check(args)
        if self.calls and self.pause:
            time.sleep(self.pause)
        self.calls += 1
        command = self.binary + ["--context", self.context, f"--request-timeout={self.timeout}s"] + args
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write(time.strftime("%Y-%m-%dT%H:%M:%S ") + " ".join(shlex.quote(c) for c in command) + "\n")
        try:
            done = subprocess.run(command, capture_output=True, text=True, timeout=self.timeout + 15, errors="replace")
        except FileNotFoundError:
            return False, "", f"{self.binary[0]} was not found: install kubectl or pass --kubectl"
        except subprocess.TimeoutExpired:
            return False, "", "timed out"
        return done.returncode == 0, done.stdout, done.stderr.strip()

    def get_json(self, resource, namespaces=None):
        """List a resource. Returns (items, error)."""
        items = []
        for scope in ([["-A"]] if not namespaces else [["-n", ns] for ns in namespaces]):
            ok, out, err = self.run("get", resource, *scope, "-o", "json")
            if not ok:
                return items, _short(err)
            try:
                items += json.loads(out).get("items", [])
            except ValueError:
                return items, "the answer was not JSON"
        return items, None


def _short(error):
    line = (error or "unknown error").strip().splitlines()[-1] if error else "unknown error"
    if "forbidden" in line.lower():
        return "not allowed for this account (forbidden)"
    return line[:200]


# Kubeconfig settings that make kubectl run something or act as someone else before the review has read anything
# (report, 19 Dec 2026). A kubeconfig received from someone else must not run code on the reviewer's machine.
CREDENTIAL_PLUGINS = ("exec", "auth-provider")
IMPERSONATION = ("as", "as-groups", "as-uid", "as-user-extra")


def preflight(kube, allow_exec_credentials=False):
    """Check the kubeconfig entry that will be used, without contacting the cluster or running any plugin.

    `kubectl config view --minify` (credentials redacted) shows the merged entry for the selected context, the same
    way every later command resolves it, including a KUBECONFIG with several files. Its output is never printed."""
    ok, out, err = kube.run("config", "view", "--minify", "-o", "json")
    if not ok:
        raise RuntimeError(f"cannot read the kubeconfig for context '{kube.context}': {_short(err)}")
    try:
        config = json.loads(out)
    except ValueError:
        raise RuntimeError("the kubeconfig could not be read") from None
    problems = []
    for entry in config.get("users") or []:
        user, name = entry.get("user") or {}, entry.get("name", "?")
        if user.get("exec") and not allow_exec_credentials:
            problems.append(f"user '{name}' runs the command '{(user['exec'] or {}).get('command', '?')}' to get "
                            "credentials")
        if user.get("auth-provider") and not allow_exec_credentials:
            problems.append(f"user '{name}' uses the auth-provider plugin "
                            f"'{(user['auth-provider'] or {}).get('name', '?')}'")
        problems += [f"user '{name}' impersonates another identity ({key})" for key in IMPERSONATION if user.get(key)]
    for entry in config.get("contexts") or []:
        context = entry.get("context") or {}
        problems += [f"context '{entry.get('name', '?')}' impersonates another identity ({key})"
                     for key in IMPERSONATION if context.get(key)]
    for entry in config.get("clusters") or []:
        if (entry.get("cluster") or {}).get("proxy-url"):
            problems.append(f"cluster '{entry.get('name', '?')}' sends traffic through a proxy (proxy-url)")
    if problems:
        plugin = any("credentials" in p or "auth-provider" in p for p in problems)
        raise RuntimeError(
            "refusing to use this kubeconfig: " + "; ".join(problems) + ". A kubeconfig can run programs on this "
            "machine and send the review elsewhere, so treat one you received like a script. Ask for a token-based "
            "kubeconfig (rbac/make-kubeconfig.sh writes one)" +
            (", or pass --allow-exec-credentials if this is your own kubeconfig and you trust its credential "
             "command" if plugin else "") + ".")
    return config
