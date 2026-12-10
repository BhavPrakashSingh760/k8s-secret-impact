"""Discover External Secrets Operator, CSI Secret Store and cert-manager objects.

Only metadata/spec/status fields are read. Remote keys are *references* (paths in
the external store), never values.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from .cluster_discovery import KubectlClient, list_resource
from .utils import stable_id

ESO_STORE_RES = ["secretstores.external-secrets.io", "clustersecretstores.external-secrets.io"]
ESO_ES_RES = ["externalsecrets.external-secrets.io", "clusterexternalsecrets.external-secrets.io"]
CSI_SPC_RES = "secretproviderclasses.secrets-store.csi.x-k8s.io"
CERT_RES = "certificates.cert-manager.io"

# provider key -> spec fields that identify the backend (references only)
_PROVIDER_REF_FIELDS = {
    "aws": ["service", "region"],
    "azurekv": ["vaultUrl", "tenantId"],
    "vault": ["server", "path"],
    "gcpsm": ["projectID"],
    "kubernetes": ["remoteNamespace"],
    "ibm": ["serviceUrl"],
    "oracle": ["vault", "region"],
    "gitlab": ["projectID"],
    "akeyless": ["akeylessGWApiURL"],
    "webhook": ["url"],
    "doppler": ["project", "config"],
    "onepassword": ["connectHost"],
    "fake": [],
}


def provider_of(store_spec: dict) -> Dict[str, str]:
    prov = (store_spec or {}).get("provider") or {}
    for name, body in prov.items():
        body = body if isinstance(body, dict) else {}
        refs = ["%s=%s" % (f, body[f]) for f in _PROVIDER_REF_FIELDS.get(name, []) if body.get(f)]
        return {"provider": name, "reference": ", ".join(refs)}
    return {"provider": "unknown", "reference": ""}


def _secret_refs_in(node, found: List[Dict[str, str]], path: str = "") -> None:
    """Find {name, namespace} secretRef blocks inside a store provider spec (auth)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, dict) and k.lower().endswith("secretref") and isinstance(v.get("name"), str) and v.get("name"):
                found.append({"name": v["name"], "namespace": v.get("namespace", ""),
                              "field": (path + "." + k).strip(".")})
            else:
                _secret_refs_in(v, found, (path + "." + k).strip("."))
    elif isinstance(node, list):
        for i in node:
            _secret_refs_in(i, found, path)


def _condition(status: dict, ctype: str = "Ready") -> Dict[str, str]:
    for c in (status or {}).get("conditions") or []:
        if c.get("type") == ctype:
            return {"status": c.get("status", "Unknown"), "reason": c.get("reason", ""),
                    "message": (c.get("message", "") or "")[:300],
                    "lastTransitionTime": c.get("lastTransitionTime", "")}
    return {"status": "", "reason": "", "message": "", "lastTransitionTime": ""}


def sync_status(ready: Dict[str, str]) -> str:
    """Synced | Error | Unknown, derived from the Ready condition."""
    if ready["status"] == "True":
        return "Synced"
    if ready["status"] == "False":
        return "Error"
    return "Unknown"


def normalize_store(cluster: str, obj: dict) -> dict:
    meta, spec, status = obj.get("metadata", {}), obj.get("spec", {}), obj.get("status", {})
    kind = obj.get("kind") or "SecretStore"
    ns = "" if kind == "ClusterSecretStore" else meta.get("namespace", "")
    prov = provider_of(spec)
    auth_refs: List[Dict[str, str]] = []
    _secret_refs_in(spec.get("provider", {}), auth_refs)
    for a in auth_refs:
        a["namespace"] = a["namespace"] or ns
    ready = _condition(status)
    return {
        "id": stable_id(cluster, kind, ns, meta.get("name", "")),
        "cluster": cluster, "kind": kind, "namespace": ns, "name": meta.get("name", ""),
        "provider": prov["provider"], "provider_ref": prov["reference"],
        "auth_secrets": auth_refs,
        "ready": ready["status"] or "Unknown", "ready_reason": ready["reason"],
        "ready_message": ready["message"],
        "creationTimestamp": meta.get("creationTimestamp", ""),
    }


def normalize_externalsecret(cluster: str, obj: dict) -> dict:
    meta, spec, status = obj.get("metadata", {}), obj.get("spec", {}), obj.get("status", {})
    kind = obj.get("kind") or "ExternalSecret"
    ns = meta.get("namespace", "")
    store = spec.get("secretStoreRef") or {}
    remote: List[Dict[str, str]] = []
    for d in spec.get("data") or []:
        rr = d.get("remoteRef") or {}
        remote.append({"secretKey": d.get("secretKey", ""), "key": rr.get("key", ""),
                       "property": rr.get("property", ""), "version": rr.get("version", "")})
    for d in spec.get("dataFrom") or []:
        ex = d.get("extract") or d.get("find") or {}
        key = ex.get("key") or (ex.get("name") or {}).get("regexp", "") or ""
        remote.append({"secretKey": "*", "key": key, "property": ex.get("property", ""), "version": ""})
    ready = _condition(status)
    target = spec.get("target") or {}
    if kind == "ClusterExternalSecret":
        # the generated ExternalSecret spec lives under spec.externalSecretSpec
        inner = spec.get("externalSecretSpec") or {}
        store = inner.get("secretStoreRef") or store
        target = inner.get("target") or target
    return {
        "id": stable_id(cluster, kind, ns, meta.get("name", "")),
        "cluster": cluster, "kind": kind, "namespace": ns, "name": meta.get("name", ""),
        "target_secret": target.get("name") or meta.get("name", ""),
        "target_namespaces": list(status.get("provisionedNamespaces") or []) if kind == "ClusterExternalSecret" else [],
        "creation_policy": target.get("creationPolicy", "Owner"),
        "deletion_policy": target.get("deletionPolicy", "Retain"),
        "refresh_interval": spec.get("refreshInterval", "1h"),
        "store_name": store.get("name", ""), "store_kind": store.get("kind", "SecretStore"),
        "remote_refs": remote,
        "ready": ready["status"] or "Unknown", "ready_reason": ready["reason"],
        "ready_message": ready["message"],
        "last_transition": ready["lastTransitionTime"],
        "refresh_time": status.get("refreshTime", ""),
        "sync_status": sync_status(ready),
        "creationTimestamp": meta.get("creationTimestamp", ""),
    }


def normalize_spc(cluster: str, obj: dict) -> dict:
    meta, spec = obj.get("metadata", {}), obj.get("spec", {})
    synced = [{"secretName": so.get("secretName", ""), "type": so.get("type", "Opaque")}
              for so in spec.get("secretObjects") or []]
    return {"id": stable_id(cluster, "SPC", meta.get("namespace", ""), meta.get("name", "")),
            "cluster": cluster, "namespace": meta.get("namespace", ""), "name": meta.get("name", ""),
            "provider": spec.get("provider", ""), "synced_secrets": synced}


def normalize_certificate(cluster: str, obj: dict) -> dict:
    meta, spec = obj.get("metadata", {}), obj.get("spec", {})
    ref = spec.get("issuerRef") or {}
    return {"cluster": cluster, "namespace": meta.get("namespace", ""), "name": meta.get("name", ""),
            "secret_name": spec.get("secretName", ""), "issuer": ref.get("name", ""),
            "issuer_kind": ref.get("kind", "Issuer"),
            "ready": _condition(obj.get("status", {}))["status"] or "Unknown"}


def _missing_crd(err: str) -> bool:
    low = err.lower()
    return ("doesn't have a resource type" in low or "the server could not find" in low
            or "notfound" in low or "no matches for kind" in low)


def discover_eso(client: KubectlClient, cluster: str, namespaces: Optional[List[str]],
                 errors: List[Dict[str, str]]) -> Dict[str, List[dict]]:
    """Return {'stores', 'externalsecrets', 'spcs', 'certificates'} lists.

    A cluster without the ESO/CSI/cert-manager CRDs simply yields empty lists
    (a missing CRD is not an error).
    """
    local: List[Dict[str, str]] = []
    stores = []
    for r in ESO_STORE_RES:
        scope = None if r.startswith("clustersecretstores") else namespaces
        stores += [normalize_store(cluster, o) for o in list_resource(client, r, scope, local)]
    ess = []
    for r in ESO_ES_RES:
        scope = None if r.startswith("clusterexternalsecrets") else namespaces
        ess += [normalize_externalsecret(cluster, o) for o in list_resource(client, r, scope, local)]
    spcs = [normalize_spc(cluster, o) for o in list_resource(client, CSI_SPC_RES, namespaces, local)]
    certs = [normalize_certificate(cluster, o) for o in list_resource(client, CERT_RES, namespaces, local)]
    errors.extend(e for e in local if not _missing_crd(e["error"]))
    return {"stores": stores, "externalsecrets": ess, "spcs": spcs, "certificates": certs}
