"""Build the secret -> consumer dependency map and relationship graph.

Evidence classes
  confirmed : derived directly from discovered configuration (e.g. a pod spec names the secret)
  inferred  : derived from heuristics (CR field names, ConfigMap text, namespace-less refs)
Anything we cannot see (application behaviour, un-scanned CRDs) is "unknown" and is handled
by the impact analyzer / risk engine, never silently treated as "no dependency".
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import (
    ACTIVE_STATES, Consumer, EV_CONFIRMED, EV_INFERRED, METHOD_DELIVERY, METHOD_LABELS, M_CONFIGMAP,
    M_CSI_SYNCED, M_STORE_AUTH, SecretRef, ST_NA,
)
from .secret_discovery import normalize_secret
from .utils import stable_id

SecretKey = Tuple[str, str]


def _ref_sig(r: SecretRef) -> tuple:
    return (r.method, r.container, r.container_type, r.key, r.mount_path, r.sub_path, r.optional,
            r.directness, r.confidence, r.via, r.env_name)


def _is_active(c: Consumer) -> bool:
    return c.state in ACTIVE_STATES if c.is_workload else True


def _selector_match(selector: Dict[str, str], labels: Dict[str, str]) -> bool:
    return bool(selector) and all(labels.get(k) == v for k, v in selector.items())


def _placeholder(cluster: str, ns: str, name: str, external: bool = False) -> dict:
    """Record for a Secret that is referenced but does not exist in the cluster."""
    ph = normalize_secret(cluster, {"namespace": ns, "name": name, "type": "", "labels": {},
                                    "annotations": {}, "ownerReferences": [], "managedFields": [],
                                    "data_keys": 0, "creationTimestamp": "", "immutable": False})
    ph.update({"exists": False, "type": "(not found)", "category": "missing", "is_external": external,
               "configmap_mentions": [], "store_dependents": []})
    return ph


def _store_consumers(stores: List[dict]) -> List[Consumer]:
    out = []
    for s in stores:
        refs = [SecretRef(a["name"], a["namespace"], M_STORE_AUTH, key=a["field"]) for a in s["auth_secrets"]]
        if refs:
            out.append(Consumer(kind=s["kind"], namespace=s["namespace"], name=s["name"], is_workload=False,
                                state=ST_NA, refs=refs, scope="cluster" if not s["namespace"] else "namespaced"))
    return out


def _add_csi_refs(consumers: List[Consumer], spcs: Dict[SecretKey, dict]) -> None:
    for c in consumers:
        for m in c.spc_mounts:
            spc = spcs.get((c.namespace, m["spc"]))
            if not spc:
                continue
            for so in spc["synced_secrets"]:
                if so["secretName"]:
                    c.refs.append(SecretRef(so["secretName"], c.namespace, M_CSI_SYNCED, m.get("container", ""),
                                            "container" if m.get("container") else "pod",
                                            mount_path=m.get("mount_path", ""), directness="indirect",
                                            via="SecretProviderClass/%s" % spc["name"]))
        c.refs = list(dict.fromkeys(c.refs))


def map_dependencies(cluster: str, secrets: List[dict], consumers: List[Consumer], eso: Dict[str, List[dict]],
                     services: List[dict], cm_tokens: Dict[SecretKey, Set[str]]) -> Dict[str, Any]:
    """Return {'secrets': [records], 'missing_refs': [...]}; records are fully mapped (no risk yet)."""
    stores = eso.get("stores", [])
    ess = eso.get("externalsecrets", [])
    spcs = {(s["namespace"], s["name"]): s for s in eso.get("spcs", [])}
    certs = eso.get("certificates", [])
    consumers = list(consumers) + _store_consumers(stores)
    _add_csi_refs(consumers, spcs)

    secrets = list(secrets)
    index: Dict[SecretKey, dict] = {(s["namespace"], s["name"]): s for s in secrets}
    by_name: Dict[str, List[dict]] = {}
    for s in secrets:
        by_name.setdefault(s["name"], []).append(s)
        s.update({"exists": True, "configmap_mentions": [], "store_dependents": []})

    # ---- ExternalSecret / store linkage --------------------------------------------------
    es_by_target: Dict[SecretKey, List[dict]] = {}
    for es in ess:
        if es["kind"] == "ExternalSecret":
            targets = [(es["namespace"], es["target_secret"])]
        else:
            targets = [(n, es["target_secret"]) for n in es["target_namespaces"]]
        for t in targets:
            es_by_target.setdefault(t, []).append(es)
    store_idx = {(s["kind"], s["namespace"], s["name"]): s for s in stores}

    def find_store(es: dict) -> Optional[dict]:
        if es["store_kind"] == "ClusterSecretStore":
            return store_idx.get(("ClusterSecretStore", "", es["store_name"]))
        return store_idx.get(("SecretStore", es["namespace"], es["store_name"]))

    # ExternalSecret targets that do not exist (sync broken / never created)
    for key in es_by_target:
        if key not in index and key[0]:
            ph = _placeholder(cluster, key[0], key[1], external=True)
            index[key] = ph
            secrets.append(ph)
            by_name.setdefault(key[1], []).append(ph)

    # ---- attach consumers ---------------------------------------------------------------
    attach: Dict[SecretKey, Dict[Tuple[str, str, str], Tuple[Consumer, List[SecretRef]]]] = {}
    missing: List[Dict[str, Any]] = []

    def attach_ref(key: SecretKey, c: Consumer, r: SecretRef) -> None:
        slot = attach.setdefault(key, {}).setdefault(c.key, (c, []))
        if _ref_sig(r) not in {_ref_sig(x) for x in slot[1]}:
            slot[1].append(r)

    def note_missing(c: Consumer, r: SecretRef, ns: str) -> None:
        missing.append({"cluster": cluster, "namespace": ns, "name": r.secret_name,
                        "consumer_kind": c.kind, "consumer_name": c.name,
                        "consumer_namespace": c.namespace, "method": r.method,
                        "optional": r.optional, "active": _is_active(c)})

    for c in consumers:
        for r in c.refs:
            if r.secret_namespace:
                if (r.secret_namespace, r.secret_name) in index:
                    attach_ref((r.secret_namespace, r.secret_name), c, r)
                else:
                    note_missing(c, r, r.secret_namespace)
                    ph = _placeholder(cluster, r.secret_namespace, r.secret_name)
                    index[(ph["namespace"], ph["name"])] = ph
                    secrets.append(ph)
                    attach_ref((ph["namespace"], ph["name"]), c, r)
            else:
                matches = by_name.get(r.secret_name, [])
                if not matches:
                    note_missing(c, r, "")
                for m in matches:
                    attach_ref((m["namespace"], m["name"]), c,
                               replace(r, secret_namespace=m["namespace"], confidence=EV_INFERRED,
                                       via=(r.via or "namespace not stated; matched by name")))

    # ConfigMap -> secret name mentions (inferred, indirect)
    secrets_by_ns: Dict[str, List[dict]] = {}
    for s in index.values():
        if s["exists"]:
            secrets_by_ns.setdefault(s["namespace"], []).append(s)
    for (cm_ns, cm_name), toks in cm_tokens.items():
        for s in secrets_by_ns.get(cm_ns, []):
            if s["name"] in toks:
                s["configmap_mentions"].append(cm_name)
    for c in consumers:
        for cm in c.configmaps:
            toks = cm_tokens.get((c.namespace, cm), set())
            for s in secrets_by_ns.get(c.namespace, []):
                if s["name"] in toks:
                    attach_ref((s["namespace"], s["name"]), c,
                               SecretRef(s["name"], s["namespace"], M_CONFIGMAP, directness="indirect",
                                         confidence=EV_INFERRED, via="ConfigMap/%s" % cm))

    svc_by_ns: Dict[str, List[dict]] = {}
    for sv in services:
        svc_by_ns.setdefault(sv["namespace"], []).append(sv)

    for key, rec in index.items():
        entries = [_consumer_entry(c, refs, svc_by_ns, ess)
                   for c, refs in attach.get(key, {}).values()]
        entries.sort(key=lambda e: (not e["is_workload"], e["kind"], e["namespace"], e["name"]))
        rec["consumers"] = entries
        rec["consumer_count"] = len(entries)
        rec["workload_count"] = sum(1 for e in entries if e["is_workload"])
        rec["active_workload_count"] = sum(1 for e in entries if e["is_workload"] and e["active"])
        rec["workload_types"] = sorted({e["kind"] for e in entries})
        rec["consumer_namespaces"] = sorted({e["namespace"] for e in entries if e["namespace"]})
        rec["store_dependents"] = sorted({d for e in entries for d in e.get("dependents", [])})

        owner_es = {o["name"] for o in rec.get("ownerReferences", []) if o.get("kind") == "ExternalSecret"}
        cands = list(es_by_target.get(key, []))
        for es in ess:
            if es["kind"] == "ExternalSecret" and es["namespace"] == key[0] and es["name"] in owner_es \
                    and es not in cands:
                cands.append(es)
        rec["external_secret"] = None
        rec["sync_status"] = "N/A"
        rec["externalsecret_conflict"] = []
        if cands:
            es = sorted(cands, key=lambda e: (e["kind"], e["namespace"], e["name"]))[0]
            st = find_store(es)
            rec["external_secret"] = dict(es, store=st or {"kind": es["store_kind"], "name": es["store_name"],
                                                          "provider": "unknown", "provider_ref": "",
                                                          "ready": "Unknown", "missing": True})
            rec["sync_status"] = es["sync_status"] if rec["exists"] else "Missing secret"
            if len(cands) > 1:
                rec["externalsecret_conflict"] = [e["namespace"] + "/" + e["name"] for e in cands]
        rec["certificate"] = next(({"name": ct["name"], "issuer": ct["issuer"], "issuer_kind": ct["issuer_kind"],
                                    "ready": ct["ready"]} for ct in certs
                                   if ct["namespace"] == key[0] and ct["secret_name"] == key[1]), None)
        rec["csi_spcs"] = sorted(s["name"] for s in spcs.values() if s["namespace"] == key[0] and
                                 any(so["secretName"] == key[1] for so in s["synced_secrets"]))
        rec["configmap_mentions"] = sorted(set(rec["configmap_mentions"]))
        if rec["lastUpdated"]:
            rec["last_updated"], rec["last_updated_source"] = rec["lastUpdated"], "managedFields"
        elif rec["creationTimestamp"]:
            rec["last_updated"], rec["last_updated_source"] = rec["creationTimestamp"], \
                "creationTimestamp (no update info available)"
        else:
            rec["last_updated"], rec["last_updated_source"] = "", "unavailable"
        rec["graph"] = _build_graph(rec)

    return {"secrets": secrets, "missing_refs": missing}


def _consumer_entry(c: Consumer, refs: List[SecretRef], svc_by_ns: Dict[str, List[dict]],
                    ess: List[dict]) -> Dict[str, Any]:
    services = sorted({sv["name"] for sv in svc_by_ns.get(c.namespace, [])
                       if c.is_workload and _selector_match(sv["selector"], c.labels)} | set(c.backend_services))
    dependents: List[str] = []
    if c.kind in ("SecretStore", "ClusterSecretStore"):
        dependents = sorted("%s/%s" % (e["namespace"], e["name"]) for e in ess
                            if e["store_name"] == c.name and
                            ((c.kind == "ClusterSecretStore" and e["store_kind"] == "ClusterSecretStore") or
                             (c.kind == "SecretStore" and e["store_kind"] == "SecretStore" and
                              e["namespace"] == c.namespace)))
    return {
        "id": stable_id(c.kind, c.namespace, c.name),
        "kind": c.kind, "name": c.name, "namespace": c.namespace, "is_workload": c.is_workload,
        "state": c.state, "desired": c.desired, "ready": c.ready, "active": _is_active(c),
        "application": c.application, "owner": c.owner, "managed_by": c.managed_by,
        "service_account": c.service_account, "reloader": c.reloader, "reloader_secrets": c.reloader_secrets,
        "refs": [r.to_dict() for r in refs],
        "methods": sorted({METHOD_LABELS.get(r.method, r.method) for r in refs}),
        "deliveries": sorted({METHOD_DELIVERY.get(r.method, "other") for r in refs}),
        "directness": "direct" if any(r.directness == "direct" for r in refs) else "indirect",
        "confidence": EV_CONFIRMED if any(r.confidence == EV_CONFIRMED for r in refs) else EV_INFERRED,
        "optional_only": all(r.optional for r in refs),
        "containers": sorted({"%s (%s)" % (r.container, r.container_type) for r in refs if r.container}),
        "services": services, "hosts": c.hosts, "dependents": dependents, "scope": c.scope,
    }


def _build_graph(rec: dict) -> Dict[str, List[dict]]:
    """ExternalSecret -> Secret -> workload/resource -> Service/Application graph (nodes + edges)."""
    nodes: Dict[str, dict] = {}
    edges: List[dict] = []

    def node(nid: str, ntype: str, label: str, sub: str = "", state: str = "") -> str:
        nodes.setdefault(nid, {"id": nid, "type": ntype, "label": label, "sub": sub, "state": state})
        return nid

    sid = node("secret", "secret", rec["name"], "%s | %s" % (rec["namespace"], rec["type"]),
               "" if rec["exists"] else "missing")
    es = rec.get("external_secret")
    if es:
        eid = node("es", "externalsecret", es["name"], es["kind"], es["sync_status"])
        st = es.get("store") or {}
        stid = node("store", "store", st.get("name", es["store_name"]),
                    "%s (%s)" % (st.get("kind", ""), st.get("provider", "")), st.get("ready", ""))
        edges.append({"from": stid, "to": eid, "label": "secretStoreRef", "confidence": EV_CONFIRMED})
        edges.append({"from": eid, "to": sid, "label": "target", "confidence": EV_CONFIRMED})
    if rec.get("certificate"):
        cid = node("cert", "certificate", rec["certificate"]["name"], "cert-manager Certificate")
        edges.append({"from": cid, "to": sid, "label": "issues", "confidence": EV_CONFIRMED})
    for spc in rec.get("csi_spcs", []):
        pid = node("spc:" + spc, "spc", spc, "SecretProviderClass")
        edges.append({"from": pid, "to": sid, "label": "secretObjects sync", "confidence": EV_CONFIRMED})
    for e in rec["consumers"]:
        cid = node("c:" + e["id"], "workload" if e["is_workload"] else "resource", e["name"],
                   "%s | %s" % (e["kind"], e["namespace"]), e["state"])
        edges.append({"from": sid, "to": cid, "label": ", ".join(e["methods"]), "confidence": e["confidence"]})
        for svc in e["services"]:
            vid = node("svc:%s:%s" % (e["namespace"], svc), "service", svc, "Service | " + e["namespace"])
            edges.append({"from": cid, "to": vid, "label": "selected by" if e["is_workload"] else "routes to",
                          "confidence": EV_INFERRED if e["is_workload"] else EV_CONFIRMED})
        if e["application"]:
            aid = node("app:%s:%s" % (e["namespace"], e["application"]), "application", e["application"],
                       "Application | " + e["namespace"])
            edges.append({"from": cid, "to": aid, "label": "part of", "confidence": EV_INFERRED})
    return {"nodes": list(nodes.values()), "edges": edges}
