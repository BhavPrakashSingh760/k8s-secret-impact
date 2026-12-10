"""Read-only Kubernetes API transport built on ``kubectl proxy`` over a private unix socket.

Why: one ``kubectl`` process per list call re-runs API discovery every time. With hundreds of namespaces
that is thousands of processes and a lot of discovery traffic. Here ``kubectl proxy`` is started once per
cluster (kubectl keeps handling authentication: exec plugins, OIDC, tokens, ...) and every list is a plain
paginated HTTP GET (``limit`` / ``continue``) over the socket.

Guarantees:
  * The proxy only accepts paths under /api, /apis and /version and rejects every method except GET/HEAD.
  * This client only ever issues GET requests.
  * The socket lives in a private (0700) temp directory that is removed on close and on forced exit.
"""
from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable, ContextManager, Dict, List, Optional, Tuple
from urllib.parse import quote

from . import logging_utils as log
from .runtime import INTERRUPTED, CallStats, classify, register, retry_call, shutdown, track_dir, unregister, \
    untrack_dir

TABLE_ACCEPT = "application/json;as=Table;g=meta.k8s.io;v=v1"
NOT_A_TABLE = "server did not return a usable Table"

_ACCEPT_PATHS = r"^/(api|apis|version)(/|$)"
_REJECT_METHODS = r"^(POST|PUT|PATCH|DELETE|CONNECT|TRACE|OPTIONS)$"
_START_TIMEOUT = 20.0
_MAX_RESTARTS = 3


def available() -> bool:
    return hasattr(socket, "AF_UNIX")


def missing_type(resource: str) -> str:
    # same wording as kubectl so cluster_discovery.is_missing_type() recognises it
    return 'the server doesn\'t have a resource type "%s"' % resource


class _NullGate:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *exc: Any) -> None:
        return None


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)   # Host header must match kubectl proxy --accept-hosts
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._path)
        except Exception:
            sock.close()
            raise
        self.sock = sock


def _status_error(status: int, body: bytes) -> str:
    """Render an HTTP error like kubectl does, so the existing error classification keeps working."""
    text = body.decode("utf-8", "replace").strip()
    try:
        doc = json.loads(text)
        if isinstance(doc, dict) and doc.get("kind") == "Status":
            reason = doc.get("reason") or "HTTP %d" % status
            msg = doc.get("message") or ""
            if status == 404 and not (doc.get("details") or {}).get("name"):
                return "the server could not find the requested resource (%s) [HTTP 404]" % msg
            return "Error from server (%s): %s [HTTP %d]" % (reason, msg, status)
    except ValueError:
        pass
    return "Error from server: %s [HTTP %d]" % (" ".join(text.split())[:200] or "no body", status)


class ApiTransport:
    def __init__(self, context: str, kubeconfig: str, timeout: int, retries: int, page_size: int,
                 stats: CallStats, gate: Optional[ContextManager[Any]] = None):
        self.context = context
        self.kubeconfig = kubeconfig
        self.timeout = timeout
        self.retries = retries
        self.page_size = max(1, page_size)
        self.stats = stats
        self._gate = gate if gate is not None else _NullGate()
        self._dir = ""
        self._sock = ""
        self._proc: Optional[subprocess.Popen] = None
        self._err_path = ""
        self._lock = threading.RLock()
        self._restarts = 0
        self._closed = False
        self._groups_cache: Optional[Dict[str, List[str]]] = None
        self._res_cache: Dict[str, Tuple[str, bool, str]] = {}
        self._rl_cache: Dict[str, dict] = {}

    # ------------------------------------------------------------------ proxy lifecycle
    def start(self) -> Optional[str]:
        """Start the proxy. Returns an error string on failure."""
        if not available():
            return "unix sockets are not available on this platform"
        self._dir = tempfile.mkdtemp(prefix="ksi-")          # mode 0700
        track_dir(self._dir)
        self._sock = os.path.join(self._dir, "k.sock")
        self._err_path = os.path.join(self._dir, "proxy.err")
        return self._spawn()

    def _spawn(self) -> Optional[str]:
        if os.path.exists(self._sock):
            os.unlink(self._sock)
        cmd = ["kubectl", "proxy", "--unix-socket=" + self._sock, "--accept-paths=" + _ACCEPT_PATHS,
               "--reject-methods=" + _REJECT_METHODS]
        if self.kubeconfig:
            cmd.append("--kubeconfig=" + self.kubeconfig)
        if self.context:
            cmd.append("--context=" + self.context)
        env = os.environ.copy()
        if self.kubeconfig:
            env["KUBECONFIG"] = self.kubeconfig
        try:
            with open(self._err_path, "wb") as errf:
                self._proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=errf, env=env)
        except FileNotFoundError:
            return "kubectl not found in PATH"
        except OSError as exc:
            return "cannot start kubectl proxy: %s" % exc
        register(self._proc)
        deadline = time.time() + _START_TIMEOUT
        while time.time() < deadline:
            if shutdown.is_set():
                return INTERRUPTED
            if self._proc.poll() is not None:
                return "kubectl proxy exited: %s" % (self._read_err() or "exit %s" % self._proc.returncode)
            if os.path.exists(self._sock):
                try:
                    c = _UnixConnection(self._sock, 2)
                    c.connect()
                    c.close()
                    log.info("proxy.started", context=self.context)
                    return None
                except OSError:
                    pass
            time.sleep(0.1)
        self._stop_proc()
        return "kubectl proxy did not become ready within %ds: %s" % (_START_TIMEOUT, self._read_err())

    def _read_err(self) -> str:
        try:
            with open(self._err_path, "rb") as fh:
                return " ".join(fh.read(600).decode("utf-8", "replace").split())
        except OSError:
            return ""

    def _stop_proc(self) -> None:
        p = self._proc
        if p is None:
            return
        try:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=3)
        except Exception:
            pass
        finally:
            unregister(p)

    def _restart_if_dead(self) -> None:
        with self._lock:
            if self._closed or shutdown.is_set() or self._restarts >= _MAX_RESTARTS:
                return
            if self._proc is not None and self._proc.poll() is None:
                return
            self._restarts += 1
            if self._proc is not None:
                unregister(self._proc)
            log.warn("proxy.restart", context=self.context, attempt=self._restarts, err=self._read_err()[:160])
            err = self._spawn()
            if err:
                log.error("proxy.restart.failed", context=self.context, err=err[:160])

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._stop_proc()
            if self._dir:
                shutil.rmtree(self._dir, ignore_errors=True)
                untrack_dir(self._dir)
                self._dir = ""

    # ------------------------------------------------------------------ HTTP
    def _request(self, path: str, accept: Optional[str], timeout: float) -> Tuple[Optional[dict], Optional[str]]:
        """One GET. Returns (json, None) or (None, error)."""
        if shutdown.is_set():
            return None, INTERRUPTED
        err = ""
        body = b""
        status = 0
        with self._gate:
            self.stats.call()
            conn = _UnixConnection(self._sock, max(1.0, timeout))
            try:
                conn.request("GET", path, headers={"Accept": accept or "application/json"})
                resp = conn.getresponse()
                status = resp.status
                body = resp.read()
            except socket.timeout:
                err = "API request timed out after %ds" % int(timeout)
            except (OSError, http.client.HTTPException) as exc:
                err = INTERRUPTED if shutdown.is_set() else "connection error: %s" % exc
            finally:
                conn.close()
        if err and err != INTERRUPTED and "connection error" in err:
            self._restart_if_dead()
        if not err and status != 200:
            err = _status_error(status, body)
        if err:
            self.stats.failure(classify(err))
            return None, err
        try:
            return json.loads(body), None
        except ValueError as exc:
            self.stats.failure("other")
            return None, "JSON parse error: %s" % exc

    def get(self, path: str, accept: Optional[str] = None,
            timeout: Optional[int] = None) -> Tuple[Optional[dict], Optional[str]]:
        """GET with retry on transient errors."""
        t = timeout or self.timeout
        return retry_call(lambda: self._request(path, accept, t), lambda r: r[1] or "", self.retries,
                          self.stats, what="GET " + path.split("?")[0])

    # ------------------------------------------------------------------ discovery
    def _groups(self) -> Tuple[Optional[Dict[str, List[str]]], Optional[str]]:
        with self._lock:
            if self._groups_cache is not None:
                return self._groups_cache, None
        doc, err = self.get("/apis")
        if err:
            return None, err
        groups: Dict[str, List[str]] = {}
        for g in (doc or {}).get("groups", []):
            pref = (g.get("preferredVersion") or {}).get("version", "")
            vers = [v.get("version", "") for v in g.get("versions", []) if v.get("version")]
            groups[g.get("name", "")] = ([pref] if pref in vers else []) + [v for v in vers if v != pref]
        with self._lock:
            self._groups_cache = groups
        return groups, None

    def _resource_list(self, prefix: str) -> Tuple[Optional[dict], Optional[str]]:
        with self._lock:
            if prefix in self._rl_cache:
                return self._rl_cache[prefix], None
        doc, err = self.get(prefix)
        if err:
            return None, err
        with self._lock:
            self._rl_cache[prefix] = doc or {}
        return doc, None

    def resolve(self, resource: str) -> Tuple[Optional[Tuple[str, bool, str]], Optional[str]]:
        """'deployments.apps' -> ('/apis/apps/v1', namespaced=True, 'deployments')."""
        with self._lock:
            if resource in self._res_cache:
                return self._res_cache[resource], None
        plural, _, group = resource.partition(".")
        if not group:
            prefixes = ["/api/v1"]
        else:
            groups, err = self._groups()
            if err:
                return None, err
            if group not in (groups or {}):
                return None, missing_type(resource)
            prefixes = ["/apis/%s/%s" % (group, v) for v in groups[group]]
        for prefix in prefixes:
            doc, err = self._resource_list(prefix)
            if err:
                if "could not find the requested resource" in err:
                    continue
                return None, err
            for r in (doc or {}).get("resources", []):
                if r.get("name") == plural:
                    found = (prefix, bool(r.get("namespaced")), plural)
                    with self._lock:
                        self._res_cache[resource] = found
                    return found, None
        return None, missing_type(resource)

    # ------------------------------------------------------------------ listing
    def _list_once(self, resource: str, namespace: Optional[str], all_namespaces: bool, timeout: int,
                   page_fn: Optional[Callable[[dict], List[dict]]], accept: Optional[str], extra_query: str
                   ) -> Tuple[Optional[List[dict]], Optional[str]]:
        t0 = time.time()
        target, err = self.resolve(resource)
        if err or target is None:
            return None, err or missing_type(resource)
        prefix, namespaced, plural = target
        if namespaced and namespace and not all_namespaces:
            path = "%s/namespaces/%s/%s" % (prefix, quote(namespace, safe=""), plural)
        else:
            path = "%s/%s" % (prefix, plural)
        out: List[dict] = []
        token = ""
        while True:
            remaining = timeout - (time.time() - t0)
            if remaining <= 0:
                return None, "API request timed out after %ds" % timeout
            query = "limit=%d" % self.page_size + (("&" + extra_query) if extra_query else "") + \
                (("&continue=" + quote(token, safe="")) if token else "")
            doc, err = self._request(path + "?" + query, accept, remaining)
            if err or doc is None:
                return None, err or "empty response"
            if page_fn is not None:
                try:
                    out.extend(page_fn(doc))
                except ValueError as exc:
                    return None, str(exc)
            else:
                list_kind = doc.get("kind", "")
                kind = list_kind[:-4] if list_kind.endswith("List") else ""
                api_version = doc.get("apiVersion", "")
                for item in doc.get("items") or []:
                    if kind:
                        item.setdefault("kind", kind)
                        item.setdefault("apiVersion", api_version)
                    out.append(item)
            token = (doc.get("metadata") or {}).get("continue") or ""
            if not token:
                return out, None

    def list_items(self, resource: str, namespace: Optional[str] = None, all_namespaces: bool = False,
                   timeout: Optional[int] = None, page_fn: Optional[Callable[[dict], List[dict]]] = None,
                   accept: Optional[str] = None, extra_query: str = ""
                   ) -> Tuple[Optional[List[dict]], Optional[str]]:
        """Paginated list. The whole list is retried on transient errors (a mid-list failure restarts it)."""
        t = timeout or self.timeout
        return retry_call(
            lambda: self._list_once(resource, namespace, all_namespaces, t, page_fn, accept, extra_query),
            lambda r: r[1] or "", self.retries, self.stats, what="list " + resource)
