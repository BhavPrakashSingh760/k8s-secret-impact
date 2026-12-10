"""Configuration loading (JSON file + CLI overrides)."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, fields
from typing import Any, List, Optional

API_MODES = ("auto", "proxy", "kubectl")
SECRETS_SOURCES = ("kubectl", "table")
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
LOG_FORMATS = ("text", "json")


@dataclass
class ContextConfig:
    """Per-cluster (kubeconfig context) settings."""

    context: str                                          # kubeconfig context name
    alias: str = ""                                       # display name (defaults to the context name)
    namespaces: List[str] = field(default_factory=list)   # empty = whole cluster
    skip_namespaces: List[str] = field(default_factory=list)


@dataclass
class ScanConfig:
    kubeconfig: str = ""                                  # "" = default kubectl resolution (KUBECONFIG / ~/.kube/config)
    contexts: List[ContextConfig] = field(default_factory=list)
    all_contexts: bool = False
    namespaces: List[str] = field(default_factory=list)   # global namespace restriction
    skip_namespaces: List[str] = field(default_factory=list)
    scan_crds: bool = True                                # heuristic scan of custom resources for secret refs
    scan_configmaps: bool = True                          # match secret names inside ConfigMaps
    crd_include: List[str] = field(default_factory=list)  # if set, ONLY CRs whose "plural.group" contains one of these
    crd_exclude: List[str] = field(default_factory=list)  # CRs whose "plural.group" contains one of these are skipped
    max_crd_types: int = 150
    kubectl_timeout: int = 180                            # seconds per kubectl / API call
    workers: int = 4                                      # clusters scanned in parallel
    threads: int = 16                                     # parallel API calls per cluster
    retries: int = 3                                      # retries per call on transient errors (0 = off)
    api_mode: str = "auto"                                # auto | proxy | kubectl (see api_transport.py)
    secrets_source: str = "kubectl"                       # kubectl (go-template) | table (server-side Table, needs proxy)
    page_size: int = 500                                  # list page size (limit=) for the proxy transport
    output_dir: str = "./reports"
    report_base_name: str = "secret-dependency-report"
    log_level: str = "INFO"
    log_format: str = "text"                              # text | json
    compare_with: str = ""                                # previous JSON report to diff against


def load_config(path: Optional[str]) -> ScanConfig:
    cfg = ScanConfig()
    if not path:
        return cfg
    if not os.path.isfile(path):
        raise FileNotFoundError("config file not found: %s" % path)
    with open(path) as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("config file must contain a JSON object")
    known = {f.name for f in fields(ScanConfig)}
    unknown = sorted(set(data) - known)
    if unknown:
        raise ValueError("unknown config key(s): %s" % ", ".join(unknown))
    for key, val in data.items():
        if key == "contexts":
            cfg.contexts = [_ctx(c) for c in val]
        else:
            setattr(cfg, key, val)
    return cfg


def _ctx(d) -> ContextConfig:
    if isinstance(d, str):
        return ContextConfig(context=d)
    known = {f.name for f in fields(ContextConfig)}
    bad = sorted(set(d) - known)
    if bad:
        raise ValueError("unknown context config key(s): %s" % ", ".join(bad))
    return ContextConfig(**d)


def apply_overrides(cfg: ScanConfig, **kw) -> ScanConfig:
    """CLI values (when not None / not empty) win over the config file.

    ``False`` and ``0`` are real values, not "unset"; boolean flags that default to off are passed as ``None``
    by the CLI when not given.
    """
    for key, val in kw.items():
        if val is None or val == []:
            continue
        if key == "contexts":
            cfg.contexts = [ContextConfig(context=c) for c in val]
        else:
            setattr(cfg, key, val)
    return cfg


def _int(name: str, val: Any, lo: int, hi: int) -> List[str]:
    if isinstance(val, bool) or not isinstance(val, int):
        return ["%s must be an integer (got %r)" % (name, val)]
    if not lo <= val <= hi:
        return ["%s must be between %d and %d (got %d)" % (name, lo, hi, val)]
    return []


def validate(cfg: ScanConfig) -> List[str]:
    """Return a list of human-readable problems (empty = valid)."""
    p: List[str] = []
    p += _int("timeout", cfg.kubectl_timeout, 1, 3600)
    p += _int("workers", cfg.workers, 1, 64)
    p += _int("threads", cfg.threads, 1, 256)
    p += _int("retries", cfg.retries, 0, 10)
    p += _int("page_size", cfg.page_size, 10, 5000)
    p += _int("max_crd_types", cfg.max_crd_types, 0, 5000)
    for name, val, allowed in (("api_mode", cfg.api_mode, API_MODES),
                               ("secrets_source", cfg.secrets_source, SECRETS_SOURCES),
                               ("log_level", cfg.log_level, LOG_LEVELS),
                               ("log_format", cfg.log_format, LOG_FORMATS)):
        if val not in allowed:
            p.append("%s must be one of %s (got %r)" % (name, "|".join(allowed), val))
    for name in ("namespaces", "skip_namespaces", "crd_include", "crd_exclude"):
        v = getattr(cfg, name)
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            p.append("%s must be a list of strings" % name)
    for name in ("scan_crds", "scan_configmaps", "all_contexts"):
        if not isinstance(getattr(cfg, name), bool):
            p.append("%s must be true or false" % name)
    if cfg.secrets_source == "table" and cfg.api_mode == "kubectl":
        p.append("secrets_source=table needs the proxy transport (api_mode auto or proxy)")
    return p
