"""kubectl wrapper -- all Kubernetes API access flows through here.

  * Every call is READ-ONLY (only `get`, `config`, `version`; the optional proxy transport only issues GET).
  * Secret values are never requested: Secrets are read through an allow-list go-template
    (see secret_template.py) or the server-side Table format, never with -o json/yaml.
  * Failures are returned as (None, error) so one inaccessible API group never aborts a scan.
  * Transient failures (429, 5xx, connection resets, ...) are retried with jittered backoff.
  * Two transports: one `kubectl get` process per call, or a single `kubectl proxy` per cluster with
    paginated HTTP GETs (see api_transport.py). `auto` uses the proxy and falls back to kubectl.
"""
from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

from . import runtime as rt
from .api_transport import NOT_A_TABLE, TABLE_ACCEPT, ApiTransport
from .logging_utils import debug, error, info, warn
from .secret_template import parse_output, parse_table

_READ_ONLY_VERBS = {"get", "config", "version"}


def _run(args: List[str], timeout: int = 30, kubeconfig: str = "") -> Tuple[str, str, int]:
    """Run kubectl; return (stdout, stderr, returncode). Refuses non read-only verbs."""
    # The verb is always the first argument (flags go after it, see KubectlClient._flags).
    verb = args[1] if len(args) > 1 else ""
    if verb not in _READ_ONLY_VERBS:
        raise ValueError("refusing non read-only kubectl invocation: %r" % verb)
    if rt.shutdown.is_set():
        return "", rt.INTERRUPTED, 130
    env = os.environ.copy()
    if kubeconfig:
        env["KUBECONFIG"] = kubeconfig
    try:
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True, env=env)
    except FileNotFoundError:
        return "", "kubectl not found in PATH", 127
    except Exception as exc:  # pragma: no cover
        return "", str(exc), 1
    rt.register(proc)
    try:
        if rt.shutdown.is_set():          # signal arrived between the check above and register()
            proc.kill()
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return "", "kubectl timed out after %ds" % timeout, 124
    finally:
        rt.unregister(proc)
    if rt.shutdown.is_set() and proc.returncode != 0:
        return "", rt.INTERRUPTED, 130
    return out, err, proc.returncode


class KubectlClient:
    """kubectl wrapper bound to one kubeconfig context."""

    def __init__(self, context: str, kubeconfig: str = "", timeout: int = 30, parallel: int = 16,
                 retries: int = 3, api_mode: str = "auto", secrets_source: str = "kubectl",
                 page_size: int = 500):
        self.context = context
        self.kubeconfig = kubeconfig
        self.timeout = timeout
        # Shorter timeout for cluster-wide "probe" lists; on timeout we fall back to per-namespace calls.
        self.probe_timeout = min(timeout, 60)
        # Set when a cluster-wide list timed out: later lists go straight to per-namespace calls.
        self.cluster_wide_slow = False
        self.ns_workers = max(1, parallel)                       # thread pool size
        self._sem = threading.BoundedSemaphore(self.ns_workers)  # cap on concurrent API calls / processes
        self.retries = max(0, retries)
        self.api_mode = api_mode                                 # auto | proxy | kubectl
        self.secrets_source = secrets_source                     # kubectl (template) | table (server-side Table)
        self.page_size = page_size
        self.stats = rt.CallStats()
        self.transport: Optional[ApiTransport] = None
        self.skipped: Dict[str, str] = {}                        # resource type -> why it was not scanned

    # ------------------------------------------------------------------ lifecycle
    def start_transport(self) -> str:
        """Start the proxy transport if requested. Returns an error only when api_mode == 'proxy' cannot be met."""
        if self.api_mode == "kubectl":
            return ""
        tr = ApiTransport(self.context, self.kubeconfig, self.timeout, self.retries, self.page_size,
                          self.stats, self._sem)
        err = tr.start()
        if not err:
            _, err = tr.get("/version", timeout=min(self.timeout, 30))
        if err:
            tr.close()
            if self.api_mode == "proxy":
                return "kubectl proxy transport unavailable: %s" % err
            warn("transport.fallback", context=self.context, to="kubectl", err=err[:200])
            return ""
        self.transport = tr
        info("transport.ready", context=self.context, transport="proxy", page_size=self.page_size)
        return ""

    def close(self) -> None:
        if self.transport is not None:
            self.transport.close()
            self.transport = None

    @property
    def transport_name(self) -> str:
        return "proxy" if self.transport is not None else "kubectl"

    def note_skipped(self, resource: str, reason: str) -> None:
        self.skipped.setdefault(resource, reason)

    # ------------------------------------------------------------------ kubectl
    def _call(self, cmd: List[str], timeout: Optional[int] = None) -> Tuple[str, str, int]:
        """Run kubectl with retries, never exceeding ``parallel`` concurrent processes for this cluster."""
        def once() -> Tuple[str, str, int]:
            with self._sem:
                self.stats.call()
                return _run(cmd, timeout or self.timeout, self.kubeconfig)

        def err_of(r: Tuple[str, str, int]) -> str:
            return "" if r[2] == 0 else (r[1].strip() or "exit %d" % r[2])

        res = rt.retry_call(once, err_of, self.retries, self.stats, what=" ".join(cmd[1:3]))
        if res[2] != 0:
            self.stats.failure(rt.classify(err_of(res)))
        return res

    def _flags(self, namespace: Optional[str] = None, all_namespaces: bool = False) -> List[str]:
        """Global flags. They MUST come after the verb: kubectl looks for plugins before parsing flags,
        so `kubectl --context X get ...` fails with 'flags cannot be placed before plugin name'."""
        flags: List[str] = []
        if self.kubeconfig:
            flags.append("--kubeconfig=" + self.kubeconfig)
        if self.context:
            flags.append("--context=" + self.context)
        if all_namespaces:
            flags.append("--all-namespaces")
        elif namespace:
            flags.append("--namespace=" + namespace)
        return flags

    def reachable(self) -> Tuple[bool, str]:
        out, err, rc = self._call(["kubectl", "get", "--raw=/version"] + self._flags())
        if rc != 0:
            return False, err.strip() or "exit %d" % rc
        try:
            return True, json.loads(out).get("gitVersion", "")
        except ValueError:
            return True, ""

    def namespaces(self) -> Tuple[Optional[List[str]], Optional[str]]:
        items, err = self.get_json("namespaces")
        if err:
            # OpenShift: users who cannot list namespaces can usually list the projects they can see.
            items, perr = self.get_json("projects.project.openshift.io")
            if perr:
                return None, err
            debug("namespaces.from_projects", context=self.context, count=len(items or []))
        return sorted(i.get("metadata", {}).get("name", "") for i in items or []), None

    def get_json(self, resource: str, namespace: Optional[str] = None, all_namespaces: bool = False,
                 timeout: Optional[int] = None) -> Tuple[Optional[List[dict]], Optional[str]]:
        """List a resource and return its items. NEVER use for 'secrets'."""
        base = resource.split(".")[0]
        if base == "secrets":
            raise ValueError("get_json('secrets') is forbidden; use get_template / get_secret_metas")
        if self.transport is not None:
            return self.transport.list_items(resource, namespace, all_namespaces, timeout)
        cmd = ["kubectl", "get", resource, "-o", "json", "--chunk-size=200"] + self._flags(namespace, all_namespaces)
        out, err, rc = self._call(cmd, timeout)
        if rc != 0:
            return None, err.strip() or "exit %d" % rc
        try:
            data = json.loads(out)
        except ValueError as exc:
            return None, "JSON parse error: %s" % exc
        return data.get("items", [data] if data.get("kind") else []), None

    def get_template(self, resource: str, template: str, namespace: Optional[str] = None,
                     all_namespaces: bool = False,
                     timeout: Optional[int] = None) -> Tuple[Optional[str], Optional[str]]:
        """kubectl get <resource> -o go-template=<template> (template passed as argv)."""
        cmd = ["kubectl", "get", resource, "--show-managed-fields", "--chunk-size=100",
               "-o", "go-template=" + template] + self._flags(namespace, all_namespaces)
        out, err, rc = self._call(cmd, timeout)
        if rc != 0:
            return None, err.strip() or "exit %d" % rc
        return out, None

    def get_secret_metas(self, template: str, namespace: Optional[str] = None, all_namespaces: bool = False,
                         timeout: Optional[int] = None) -> Tuple[Optional[List[dict]], int, Optional[str]]:
        """Secret metadata records (never values). Returns (records, malformed_count, error).

        ``secrets_source == 'table'`` (needs the proxy transport) uses the server-side Table format with
        ``includeObject=Metadata``: the API server returns only object metadata and a key count, never
        ``data``/``stringData``. Only allow-listed labels/annotations are kept on parse. The Table does not
        carry ``immutable``, so it is reported as not immutable in that mode.
        """
        if self.secrets_source == "table" and self.transport is not None:
            recs, err = self.transport.list_items("secrets", namespace, all_namespaces, timeout,
                                                  page_fn=parse_table, accept=TABLE_ACCEPT,
                                                  extra_query="includeObject=Metadata")
            if not err:
                return recs, 0, None
            if NOT_A_TABLE not in err:
                return None, 0, err
            warn("secret_discovery.table_unsupported", context=self.context, action="using kubectl template")
            self.secrets_source = "kubectl"
        raw, err = self.get_template("secrets", template, namespace, all_namespaces, timeout)
        if err:
            return None, 0, err
        if not raw or not raw.strip():
            return [], 0, None
        recs, bad = parse_output(raw)
        return recs, bad, None

    def list_crds(self) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        """Return [{group, plural, kind, scope, versions}] for installed CRDs."""
        crd_res = "customresourcedefinitions.apiextensions.k8s.io"
        if self.transport is not None:
            items, err = self.get_json(crd_res, all_namespaces=True)
            if err:
                return [], err
            crds = []
            for o in items or []:
                spec = o.get("spec") or {}
                names = spec.get("names") or {}
                if spec.get("group") and names.get("plural"):
                    crds.append({"group": spec["group"], "plural": names["plural"], "kind": names.get("kind", ""),
                                 "scope": spec.get("scope", ""),
                                 "versions": [v.get("name", "") for v in spec.get("versions") or []
                                              if v.get("served") and v.get("name")]})
            return crds, None
        tmpl = ('{{range .items}}{{.spec.group}}|{{.spec.names.plural}}|{{.spec.names.kind}}|'
                '{{.spec.scope}}|{{range .spec.versions}}{{if .served}}{{.name}},{{end}}{{end}}{{"\\n"}}{{end}}')
        out, err = self.get_template(crd_res, tmpl)
        if err:
            return [], err
        crds = []
        for line in (out or "").splitlines():
            p = line.split("|")
            if len(p) == 5 and p[0] and p[1]:
                crds.append({"group": p[0], "plural": p[1], "kind": p[2], "scope": p[3],
                             "versions": [v for v in p[4].split(",") if v]})
        return crds, None


def list_contexts(kubeconfig: str = "") -> Tuple[List[str], str]:
    cmd = ["kubectl", "config", "get-contexts", "-o", "name"] + (["--kubeconfig=" + kubeconfig] if kubeconfig else [])
    out, err, rc = _run(cmd, 15, kubeconfig)
    if rc != 0:
        error("kubeconfig.contexts.failed", err=err.strip())
        return [], err.strip()
    return [l.strip() for l in out.splitlines() if l.strip()], ""


def current_context(kubeconfig: str = "") -> str:
    cmd = ["kubectl", "config", "current-context"] + (["--kubeconfig=" + kubeconfig] if kubeconfig else [])
    out, _, rc = _run(cmd, 10, kubeconfig)
    return out.strip() if rc == 0 else ""


def is_missing_type(err: str) -> bool:
    """The API server does not have this resource type (CRD/operator not installed) -- not an error."""
    low = err.lower()
    return "doesn't have a resource type" in low or "the server could not find the requested resource" in low


def should_fallback(err: str) -> bool:
    """Cluster-wide call failed in a way that per-namespace calls may avoid."""
    low = err.lower()
    return "forbidden" in low or "timed out" in low


def list_resource(client: KubectlClient, resource: str, namespaces: Optional[List[str]],
                  errors: List[Dict[str, str]], fallback: Optional[List[str]] = None) -> List[dict]:
    """List ``resource`` cluster-wide (namespaces=None) or per namespace.

    Falls back to per-namespace listing (in parallel) if the cluster-wide call is forbidden or
    times out and a namespace list is known. A resource type the cluster does not have returns []
    and is recorded in ``client.skipped``. Errors are appended to ``errors`` (never raised).
    """
    if namespaces is None:
        if fallback and client.cluster_wide_slow:
            return list_resource(client, resource, fallback, errors)
        # with a fallback available, do not wait the full timeout on a cluster-wide call
        items, err = client.get_json(resource, all_namespaces=True,
                                     timeout=client.probe_timeout if fallback else None)
        if err:
            if is_missing_type(err):
                debug("discovery.type.missing", context=client.context, resource=resource)
                client.note_skipped(resource, "resource type not served by this cluster")
                return []
            if fallback and should_fallback(err):
                if "timed out" in err.lower():
                    client.cluster_wide_slow = True
                    warn("discovery.cluster_wide.slow", context=client.context, resource=resource,
                         action="switching to per-namespace listing")
                return list_resource(client, resource, fallback, errors)
            errors.append({"resource": resource, "scope": "cluster-wide", "error": err})
            warn("discovery.list.failed", context=client.context, resource=resource, err=err[:200])
            return []
        return items or []

    def one(ns: str):
        return ns, client.get_json(resource, namespace=ns)

    out: List[dict] = []
    if not namespaces:
        return out
    t0 = time.time()
    # First namespace alone: if the cluster does not have this resource type, skip the other calls.
    first = one(namespaces[0])
    if first[1][1] and is_missing_type(first[1][1]):
        debug("discovery.type.missing", context=client.context, resource=resource)
        client.note_skipped(resource, "resource type not served by this cluster")
        return []
    results = [first]
    rest = namespaces[1:]
    if rest:
        with ThreadPoolExecutor(max_workers=max(1, min(client.ns_workers, len(rest)))) as pool:
            results.extend(pool.map(one, rest))
    failed = 0
    for ns, (items, err) in results:
        if err:
            failed += 1
            errors.append({"resource": resource, "scope": ns, "error": err})
            debug("discovery.list.failed", context=client.context, resource=resource, ns=ns, err=err[:200])
            continue
        out.extend(items or [])
    info("discovery.list.done", context=client.context, resource=resource, namespaces=len(namespaces),
         failed=failed, items=len(out), seconds=round(time.time() - t0, 1))
    return out
