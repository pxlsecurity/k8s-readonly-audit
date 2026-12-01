"""The only place that runs kubectl. Every command passes one gate that allows reading and nothing else."""

import json
import shlex
import subprocess
import time

ALLOWED = {("get",), ("version",), ("auth", "can-i"), ("logs",), ("api-resources",), ("config", "get-contexts")}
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
