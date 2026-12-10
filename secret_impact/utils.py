"""General-purpose helpers shared across modules."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, TypeVar

T = TypeVar("T")

# Kubernetes names are RFC 1123 lower-case alphanumeric + hyphens + dots.
_K8S_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{0,252}[a-z0-9]$|^[a-z0-9]$")


def is_valid_k8s_name(name: str) -> bool:
    return bool(_K8S_NAME_RE.match(name)) if name else False


def coerce_namespace(ns: str) -> str:
    """Treat empty-string or 'None' (from JSON nulls) as 'default'."""
    if not ns or ns in ("None", "null"):
        return "default"
    return ns


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_k8s_ts(ts: Optional[str]) -> Optional[datetime]:
    if not ts or ts in ("<none>", "None", "null", ""):
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(ts, fmt)
        except ValueError:
            continue
    return None


def age_human(ts: Optional[str]) -> str:
    dt = parse_k8s_ts(ts)
    if dt is None:
        return "unknown"
    now = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    secs = int((now - dt).total_seconds())
    if secs < 60:
        return "%ds" % secs
    if secs < 3600:
        return "%dm" % (secs // 60)
    if secs < 86400:
        return "%dh" % (secs // 3600)
    return "%dd" % (secs // 86400)


def stable_id(*parts: str) -> str:
    """Deterministic short ID from concatenated string parts."""
    raw = ":".join(parts)
    return hashlib.sha1(raw.encode()).hexdigest()[:12]


def flatten(nested: Iterable[Iterable[T]]) -> List[T]:
    result: List[T] = []
    for inner in nested:
        result.extend(inner)
    return result


def safe_get(d: Any, *keys: str, default: Any = None) -> Any:
    """Navigate a nested dict safely."""
    cur = d
    for k in keys:
        if not isinstance(cur, dict):
            return default
        cur = cur.get(k, default)
        if cur is None:
            return default
    return cur


def collect_string_values(obj: Any, depth: int = 6) -> Iterator[str]:
    """Recursively yield all string leaf values in an arbitrary structure."""
    if depth <= 0:
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from collect_string_values(v, depth - 1)
    elif isinstance(obj, list):
        for item in obj:
            yield from collect_string_values(item, depth - 1)


def jsonl_safe(obj: Any) -> str:
    """Serialize to JSON handling non-serialisable objects."""
    return json.dumps(obj, default=str, ensure_ascii=False)


def chunks(lst: List[T], size: int) -> Iterator[List[T]]:
    for i in range(0, len(lst), size):
        yield lst[i : i + size]


def dedup_list(items: Iterable[T], key: Optional[Callable[[T], Any]] = None) -> List[T]:
    seen = set()
    result = []
    for item in items:
        k = key(item) if key else item
        if k not in seen:
            seen.add(k)
            result.append(item)
    return result


def merge_dicts(*dicts: Dict[str, Any]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for d in dicts:
        result.update(d)
    return result
