"""Process-wide runtime state: cooperative shutdown, child-process tracking, retry policy, call statistics."""
from __future__ import annotations

import atexit
import os
import random
import shutil
import signal
import threading
from typing import Any, Callable, Dict, Optional, Set

from . import logging_utils as log

INTERRUPTED = "interrupted"

# Set when SIGINT/SIGTERM is received: every kubectl/HTTP call then returns INTERRUPTED immediately
# and the scan finishes with whatever was collected so far.
shutdown = threading.Event()
interrupt_signal = ""

_lock = threading.Lock()
_children: Set[Any] = set()      # live subprocess.Popen objects (kubectl calls and kubectl proxy)
_tempdirs: Set[str] = set()      # private temp dirs (proxy sockets) removed on forced exit


def register(proc: Any) -> None:
    with _lock:
        _children.add(proc)


def unregister(proc: Any) -> None:
    with _lock:
        _children.discard(proc)


def track_dir(path: str) -> None:
    with _lock:
        _tempdirs.add(path)


def untrack_dir(path: str) -> None:
    with _lock:
        _tempdirs.discard(path)


def kill_children() -> None:
    with _lock:
        procs = list(_children)
    for p in procs:
        try:
            p.kill()
        except Exception:  # already gone
            pass


def cleanup_dirs() -> None:
    with _lock:
        dirs = list(_tempdirs)
        _tempdirs.clear()
    for d in dirs:
        shutil.rmtree(d, ignore_errors=True)


# Never leave a `kubectl proxy` behind, even on an unexpected crash.
atexit.register(kill_children)
atexit.register(cleanup_dirs)


def request_shutdown(reason: str) -> bool:
    """Ask every worker to stop. Returns True for the first request."""
    global interrupt_signal
    first = not shutdown.is_set()
    if first:
        interrupt_signal = reason
    shutdown.set()
    kill_children()
    return first


def install_signal_handlers() -> None:
    """First SIGINT/SIGTERM: stop gracefully and write partial results. Second: exit immediately."""
    def handler(signum, _frame):
        name = signal.Signals(signum).name
        if shutdown.is_set():
            log.error("scan.interrupt.forced", signal=name)
            kill_children()
            cleanup_dirs()
            os._exit(130)
        log.warn("scan.interrupt", signal=name, action="stopping kubectl calls; partial results will be written")
        request_shutdown(name)

    signal.signal(signal.SIGINT, handler)
    signal.signal(signal.SIGTERM, handler)


# --------------------------------------------------------------------------
# Retry policy
# --------------------------------------------------------------------------
# Never retried: the answer will not change.
_PERMANENT = ("forbidden", "unauthorized", "not found", "doesn't have a resource type",
              "could not find the requested resource", INTERRUPTED)
# Retried: the API server / network is momentarily unhealthy.
_TRANSIENT = ("too many requests", "toomanyrequests", "http 429", "http 500", "http 502", "http 503", "http 504",
              "http 410", "continue parameter is too old",
              "serviceunavailable", "service unavailable", "unable to handle the request", "bad gateway",
              "gateway timeout", "connection reset", "connection refused", "tls handshake timeout",
              "i/o timeout", "unexpected eof", ": eof", "broken pipe", "etcdserver: leader changed",
              "etcdserver: request timed out", "connection error")


def is_transient(err: str) -> bool:
    low = (err or "").lower()
    if any(m in low for m in _PERMANENT):
        return False
    if "etcdserver" in low:
        return True
    # Our own call timeouts are handled by the cluster-wide -> per-namespace fallback, not by retrying.
    if "timed out after" in low:
        return False
    return any(m in low for m in _TRANSIENT)


def classify(err: str) -> str:
    """Failure class used for scan statistics."""
    low = (err or "").lower()
    if INTERRUPTED in low:
        return "interrupted"
    if "forbidden" in low or "unauthorized" in low:
        return "forbidden"
    if "timed out" in low or "timeout" in low:
        return "timeout"
    if "too many requests" in low or "toomanyrequests" in low or "http 429" in low:
        return "throttled"
    if "http 5" in low or "serviceunavailable" in low or "service unavailable" in low or "etcdserver" in low:
        return "server_error"
    if "connection" in low or "eof" in low or "tls" in low or "broken pipe" in low:
        return "connection"
    if "doesn't have a resource type" in low or "could not find the requested resource" in low:
        return "not_found"
    return "other"


def backoff_delay(attempt: int, base: float = 1.0, cap: float = 20.0) -> float:
    """Exponential backoff with jitter: ~1s, 2s, 4s ... capped."""
    d = min(cap, base * (2 ** (attempt - 1)))
    return random.uniform(d / 2.0, d)


class CallStats:
    """Thread-safe counters for one cluster scan (kubectl/API calls, retries, failures by class)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.calls = 0
        self.retries = 0
        self.failures: Dict[str, int] = {}

    def call(self) -> None:
        with self._lock:
            self.calls += 1

    def retry(self) -> None:
        with self._lock:
            self.retries += 1

    def failure(self, kind: str) -> None:
        with self._lock:
            self.failures[kind] = self.failures.get(kind, 0) + 1

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {"calls": self.calls, "retries": self.retries, "failures": dict(sorted(self.failures.items()))}


def retry_call(call: Callable[[], Any], get_err: Callable[[Any], str], retries: int,
               stats: Optional[CallStats] = None, what: str = "") -> Any:
    """Run ``call`` and retry transient failures with backoff. ``get_err(result)`` returns "" on success."""
    attempt = 0
    while True:
        result = call()
        err = get_err(result)
        if not err or attempt >= retries or shutdown.is_set() or not is_transient(err):
            return result
        attempt += 1
        delay = backoff_delay(attempt)
        if stats:
            stats.retry()
        log.warn("call.retry", what=what, attempt=attempt, of=retries, delay_s=round(delay, 1), err=err[:160])
        if shutdown.wait(delay):
            return result
