"""Discover Kubernetes Secrets (metadata only — no values ever retrieved)."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from .cluster_discovery import KubectlClient, should_fallback
from .logging_utils import debug, error, info, warn
from .secret_template import assert_template_safe, build_template
from .utils import age_human, now_utc, stable_id

# Secret types that are managed by controllers and are recycled automatically.
CONTROLLER_MANAGED_TYPES = {
    "kubernetes.io/service-account-token",
    "bootstrap.kubernetes.io/token",
    "helm.sh/release.v1",
}

# Secret types strongly associated with TLS/PKI.
TLS_TYPES = {
    "kubernetes.io/tls",
    "cert-manager.io/v1alpha2",
    "cert-manager.io/v1alpha3",
    "certmanager.k8s.io/v1alpha1",
}

# Secret types used for pulling images.
PULL_TYPES = {
    "kubernetes.io/dockercfg",
    "kubernetes.io/dockerconfigjson",
}

# Annotations whose *presence* (not value) indicates external management.
EXTERNAL_MANAGEMENT_ANNOTATIONS = [
    "reconcile.external-secrets.io/managed-by",
    "meta.helm.sh/release-name",
    "sealedsecrets.bitnami.com/managed",
    "argocd.argoproj.io/secret-type",
    "kustomize.toolkit.fluxcd.io/name",
    "helm.toolkit.fluxcd.io/name",
]

# Labels whose value should be extracted for the managed-by field.
MANAGED_BY_LABELS = [
    "app.kubernetes.io/managed-by",
]


def _managed_by(meta: dict) -> List[str]:
    result: List[str] = []
    for k in MANAGED_BY_LABELS:
        v = meta.get("labels", {}).get(k, "")
        if v:
            result.append(v)
    for ann in EXTERNAL_MANAGEMENT_ANNOTATIONS:
        v = meta.get("annotations", {}).get(ann, "")
        if v:
            result.append("%s=%s" % (ann.split("/")[-1], v))
    return list(dict.fromkeys(result))


def _last_updated(meta: dict) -> str:
    """Best-effort 'last updated' from managedFields Apply times."""
    best = ""
    for mf in meta.get("managedFields", []):
        t = mf.get("time", "")
        if t > best:
            best = t
    return best


def _categorize(meta: dict) -> Dict[str, str]:
    stype = meta.get("type") or "Opaque"
    ann = meta.get("annotations") or {}
    lbls = meta.get("labels") or {}
    owners = meta.get("ownerReferences") or []
    owner_kinds = {o.get("kind", "") for o in owners}
    managed = _managed_by(meta)
    managed_str = ", ".join(managed) if managed else ""

    is_external = any(
        ann.get(a) for a in EXTERNAL_MANAGEMENT_ANNOTATIONS
    ) or "external-secrets" in managed_str.lower()
    is_helm = any("helm" in m.lower() for m in managed)
    is_cert = stype in TLS_TYPES or ann.get("cert-manager.io/certificate-name", "")
    is_sa = stype == "kubernetes.io/service-account-token" or "ServiceAccount" in owner_kinds
    is_pull = stype in PULL_TYPES
    is_sealed = ann.get("sealedsecrets.bitnami.com/managed", "")
    is_argocd = ann.get("argocd.argoproj.io/secret-type", "")
    is_flux = any("fluxcd" in m for m in ann)
    is_bootstrap = stype == "bootstrap.kubernetes.io/token"
    is_helm_release = stype == "helm.sh/release.v1"

    category = "generic"
    if is_external:
        category = "externalsecret_synced"
    elif is_cert:
        category = "tls_certificate"
    elif is_helm_release:
        category = "helm_release"
    elif is_sealed:
        category = "sealed_secret"
    elif is_sa:
        category = "service_account_token"
    elif is_pull:
        category = "image_pull"
    elif is_argocd:
        category = "argocd_secret"
    elif is_flux:
        category = "flux_secret"
    elif is_bootstrap:
        category = "bootstrap_token"
    elif is_helm:
        category = "helm_managed"

    return {
        "category": category,
        "managed_by": managed_str,
        "is_external": is_external,
        "is_cert": is_cert,
        "is_sa_token": is_sa,
        "is_pull": is_pull,
        "is_bootstrap": is_bootstrap,
    }


def normalize_secret(cluster: str, meta: dict) -> dict:
    """Convert raw metadata dict to the canonical Secret record."""
    ns = meta["namespace"]
    name = meta["name"]
    extra = _categorize(meta)
    return {
        "id": stable_id(cluster, ns, name),
        "cluster": cluster,
        "namespace": ns,
        "name": name,
        "type": meta.get("type", "Opaque"),
        "category": extra["category"],
        "managed_by": extra["managed_by"],
        "is_external": extra["is_external"],
        "is_cert": extra["is_cert"],
        "is_sa_token": extra["is_sa_token"],
        "is_pull": extra["is_pull"],
        "is_bootstrap": extra["is_bootstrap"],
        "immutable": meta.get("immutable", False),
        "data_keys": meta.get("data_keys", 0),
        "data_key_names": meta.get("data_key_names", []),
        "creationTimestamp": meta.get("creationTimestamp", ""),
        "lastUpdated": _last_updated(meta),
        "age": age_human(meta.get("creationTimestamp", "")),
        "labels": meta.get("labels", {}),
        "annotations": meta.get("annotations", {}),
        "ownerReferences": meta.get("ownerReferences", []),
        # Populated later by dependency_mapper
        "consumers": [],
        "consumer_count": 0,
        "external_secret": None,
        "sync_status": "unknown",
        "risk_level": "Unknown",
        "risk_reasons": [],
        "impact": {},
        "recommendations": [],
        "usage_status": "unknown",
        "scan_time": now_utc(),
    }


def discover_secrets(
    client: KubectlClient,
    cluster: str,
    namespaces: Optional[List[str]],
    fallback: Optional[List[str]] = None,
) -> Tuple[List[dict], List[str]]:
    """Fetch secret metadata for the given namespaces.

    Returns (secret_records, warning_messages).
    Security guarantee: uses go-template that never emits .data or .stringData.
    """
    template = build_template()
    assert_template_safe(template)

    all_records: List[dict] = []
    warnings: List[str] = []
    total_bad = 0

    def fetch(ns: Optional[str]):
        return ns, client.get_secret_metas(template, namespace=ns, all_namespaces=ns is None)

    # namespaces=None => one cluster-wide call (falls back to per-namespace if forbidden or too slow)
    results: List[Tuple[Optional[str], Tuple[Optional[List[dict]], int, Optional[str]]]] = []
    if namespaces is None:
        res = (None, client.get_secret_metas(template, all_namespaces=True,
                                             timeout=client.probe_timeout if fallback else None))
        err0 = res[1][2]
        if err0 and fallback and should_fallback(err0):
            if "timed out" in err0.lower():
                client.cluster_wide_slow = True
            warn("secret_discovery.fallback", cluster=cluster, reason=err0[:100], namespaces=len(fallback))
            namespaces = fallback
        else:
            results.append(res)
    if namespaces is not None:
        if namespaces:
            info("secret_discovery.per_namespace", cluster=cluster, namespaces=len(namespaces),
                 threads=min(client.ns_workers, len(namespaces)))
            with ThreadPoolExecutor(max_workers=max(1, min(client.ns_workers, len(namespaces)))) as pool:
                results.extend(pool.map(fetch, namespaces))

    for ns, (metas, bad, err) in results:
        if err:
            msg = "cluster=%s ns=%s resource=secrets err=%s" % (cluster, ns, err)
            warn("secret_discovery.failed", cluster=cluster, ns=ns, err=err)
            warnings.append(msg)
            continue
        if not metas:
            debug("secret_discovery.empty", cluster=cluster, ns=ns)
            continue
        if bad:
            total_bad += bad
            warnings.append(
                "cluster=%s ns=%s: %d secret records failed to parse" % (cluster, ns, bad)
            )
        for meta in metas:
            meta["namespace"] = meta.get("namespace") or ns or ""
            all_records.append(normalize_secret(cluster, meta))

    if total_bad:
        warn("secret_discovery.parse_errors", cluster=cluster, count=total_bad)

    info(
        "secret_discovery.done",
        cluster=cluster,
        namespaces=len(namespaces) if namespaces is not None else -1,
        secrets=len(all_records),
    )
    return all_records, warnings
