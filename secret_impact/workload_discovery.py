"""Discover secret consumers: workloads, pods, ServiceAccounts, Ingress, ConfigMaps, CRs.

Only *references* (secret names / key names / env var names) are extracted. No
Secret value is ever fetched by this module (Secrets are not listed here).
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from .cluster_discovery import KubectlClient, list_resource
from .logging_utils import debug, info
from .models import (
    Consumer, EV_CONFIRMED, EV_INFERRED, SecretRef,
    M_CSI_NODE, M_CUSTOM, M_ENV_FROM, M_ENV_KEY, M_INGRESS_ANN, M_INGRESS_TLS,
    M_PROJECTED, M_PULL, M_PULL_VIA_SA, M_SA_PULL, M_SA_SECRET, M_VOLUME, M_VOLUME_PLUGIN,
    ST_COMPLETED, ST_FAILED, ST_NA, ST_NOT_READY, ST_NO_PODS, ST_PENDING, ST_RUNNING,
    ST_SCALED_ZERO, ST_SCHEDULED, ST_SUSPENDED, ST_UNKNOWN,
)

CSI_SECRETS_STORE_DRIVER = "secrets-store.csi.k8s.io"

# Pods owned by these controllers are covered by listing the controller itself.
_COVERED_POD_OWNERS = {"ReplicaSet", "StatefulSet", "DaemonSet", "Job"}

APP_LABELS = ["app.kubernetes.io/part-of", "app.kubernetes.io/name", "app.kubernetes.io/instance",
              "app", "k8s-app"]

# nginx-style Ingress annotations that point at a Secret ("name" or "ns/name")
INGRESS_SECRET_ANN_SUFFIXES = ("auth-secret", "auth-tls-secret", "proxy-ssl-secret",
                               "ssl-client-certificate-secret")

SKIP_CONFIGMAPS = {"kube-root-ca.crt", "openshift-service-ca.crt"}

# Custom-resource types not worth scanning (reports/events/metrics) or handled elsewhere.
DEFAULT_CRD_SKIP = ("report", "event", "metrics", "external-secrets.io", "secrets-store.csi.x-k8s.io",
                    "certificates.cert-manager.io", "apiextensions", "snapshot.storage",
                    # OpenShift / OLM: very large lists, no secret references of interest
                    "operators.coreos.com", "console.openshift.io", "packages.operators", "migration.k8s.io")

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9.\-]*[a-z0-9]")


# --------------------------------------------------------------------------
# Pod spec parsing
# --------------------------------------------------------------------------

def _containers(pod_spec: dict) -> Iterable[Tuple[str, str, dict]]:
    for key, ctype in (("containers", "container"), ("initContainers", "init_container"),
                       ("ephemeralContainers", "ephemeral_container")):
        for c in pod_spec.get(key) or []:
            yield c.get("name", ""), ctype, c


def extract_pod_refs(pod_spec: dict, namespace: str) -> Tuple[List[SecretRef], List[Dict[str, str]], List[str]]:
    """Return (secret refs, CSI SecretProviderClass mounts, referenced ConfigMap names)."""
    refs: List[SecretRef] = []
    spc_mounts: List[Dict[str, str]] = []
    configmaps: List[str] = []
    pod_spec = pod_spec or {}

    vol_info: Dict[str, List[Tuple[str, str, bool, str]]] = {}   # vol -> [(secret, method, optional, key)]
    vol_spc: Dict[str, str] = {}
    for v in pod_spec.get("volumes") or []:
        vname = v.get("name", "")
        entries: List[Tuple[str, str, bool, str]] = []
        sec = v.get("secret")
        if isinstance(sec, dict) and sec.get("secretName"):
            entries.append((sec["secretName"], M_VOLUME, bool(sec.get("optional")), ""))
        proj = v.get("projected")
        if isinstance(proj, dict):
            for s in proj.get("sources") or []:
                if isinstance(s.get("secret"), dict) and s["secret"].get("name"):
                    entries.append((s["secret"]["name"], M_PROJECTED, bool(s["secret"].get("optional")), ""))
                if isinstance(s.get("configMap"), dict) and s["configMap"].get("name"):
                    configmaps.append(s["configMap"]["name"])
        cm = v.get("configMap")
        if isinstance(cm, dict) and cm.get("name"):
            configmaps.append(cm["name"])
        csi = v.get("csi")
        if isinstance(csi, dict):
            if csi.get("driver") == CSI_SECRETS_STORE_DRIVER:
                spc = (csi.get("volumeAttributes") or {}).get("secretProviderClass", "")
                if spc:
                    vol_spc[vname] = spc
            nref = csi.get("nodePublishSecretRef")
            if isinstance(nref, dict) and nref.get("name"):
                entries.append((nref["name"], M_CSI_NODE, False, ""))
        for plugin, body in v.items():
            if plugin in ("name", "secret", "projected", "configMap", "csi") or not isinstance(body, dict):
                continue
            sref = body.get("secretRef")
            if isinstance(sref, dict) and sref.get("name"):
                entries.append((sref["name"], M_VOLUME_PLUGIN, False, ""))
            elif isinstance(body.get("secretName"), str) and body["secretName"]:
                entries.append((body["secretName"], M_VOLUME_PLUGIN, False, ""))
        if entries:
            vol_info[vname] = entries

    mounted: Set[str] = set()
    mounted_spc: Set[str] = set()
    for cname, ctype, c in _containers(pod_spec):
        for vm in c.get("volumeMounts") or []:
            vname = vm.get("name", "")
            if vname in vol_info:
                mounted.add(vname)
                for sname, method, opt, key in vol_info[vname]:
                    refs.append(SecretRef(sname, namespace, method, cname, ctype, key,
                                          vm.get("mountPath", ""), bool(vm.get("subPath")), opt))
            if vname in vol_spc:
                mounted_spc.add(vname)
                spc_mounts.append({"spc": vol_spc[vname], "container": cname,
                                   "mount_path": vm.get("mountPath", "")})
        for e in c.get("env") or []:
            vf = e.get("valueFrom") or {}
            sk = vf.get("secretKeyRef")
            if isinstance(sk, dict) and sk.get("name"):
                refs.append(SecretRef(sk["name"], namespace, M_ENV_KEY, cname, ctype, sk.get("key", ""),
                                      optional=bool(sk.get("optional")), env_name=e.get("name", "")))
            ck = vf.get("configMapKeyRef")
            if isinstance(ck, dict) and ck.get("name"):
                configmaps.append(ck["name"])
        for ef in c.get("envFrom") or []:
            sr = ef.get("secretRef")
            if isinstance(sr, dict) and sr.get("name"):
                refs.append(SecretRef(sr["name"], namespace, M_ENV_FROM, cname, ctype,
                                      optional=bool(sr.get("optional"))))
            cr = ef.get("configMapRef")
            if isinstance(cr, dict) and cr.get("name"):
                configmaps.append(cr["name"])

    # volumes no container mounts: kubelet still resolves them when the pod starts
    for vname, entries in vol_info.items():
        if vname not in mounted:
            for sname, method, opt, key in entries:
                refs.append(SecretRef(sname, namespace, method, "", "pod", key, optional=opt))
    for vname, spc in vol_spc.items():
        if vname not in mounted_spc:
            spc_mounts.append({"spc": spc, "container": "", "mount_path": ""})

    for ips in pod_spec.get("imagePullSecrets") or []:
        if isinstance(ips, dict) and ips.get("name"):
            refs.append(SecretRef(ips["name"], namespace, M_PULL, "", "pod"))

    uniq_refs = list(dict.fromkeys(refs))
    uniq_spc = [dict(t) for t in dict.fromkeys(tuple(sorted(m.items())) for m in spc_mounts)]
    return uniq_refs, uniq_spc, sorted(set(configmaps))


# --------------------------------------------------------------------------
# Workload normalisation
# --------------------------------------------------------------------------

def _controller_owner(meta: dict) -> Tuple[str, str]:
    owners = meta.get("ownerReferences") or []
    for o in owners:
        if o.get("controller"):
            return o.get("kind", ""), o.get("name", "")
    if owners:
        return owners[0].get("kind", ""), owners[0].get("name", "")
    return "", ""


def _managed_by(meta: dict) -> List[str]:
    out: List[str] = []
    labels, ann = meta.get("labels") or {}, meta.get("annotations") or {}
    if labels.get("app.kubernetes.io/managed-by"):
        out.append(labels["app.kubernetes.io/managed-by"])
    if ann.get("meta.helm.sh/release-name"):
        out.append("helm:%s" % ann["meta.helm.sh/release-name"])
    if ann.get("argocd.argoproj.io/tracking-id") or labels.get("argocd.argoproj.io/instance"):
        out.append("argocd")
    if labels.get("kustomize.toolkit.fluxcd.io/name") or labels.get("helm.toolkit.fluxcd.io/name"):
        out.append("flux")
    return list(dict.fromkeys(out))


def _application(meta: dict, tmpl_labels: Dict[str, str]) -> str:
    for src in (tmpl_labels, meta.get("labels") or {}):
        for k in APP_LABELS:
            if src.get(k):
                return str(src[k])
    return ""


def _reloader(meta: dict) -> Tuple[str, List[str]]:
    ann = meta.get("annotations") or {}
    if str(ann.get("reloader.stakater.com/auto", "")).lower() == "true" or \
            str(ann.get("secret.reloader.stakater.com/auto", "")).lower() == "true":
        return "auto", []
    names = ann.get("secret.reloader.stakater.com/reload", "")
    if names:
        return "explicit", [n.strip() for n in names.split(",") if n.strip()]
    return "", []


def _state(kind: str, obj: dict) -> Tuple[str, Optional[int], Optional[int]]:
    spec, st = obj.get("spec") or {}, obj.get("status") or {}
    if kind in ("Deployment", "StatefulSet", "ReplicaSet"):
        desired = spec.get("replicas", 1)
        ready = st.get("readyReplicas") or 0
        if desired == 0:
            return ST_SCALED_ZERO, 0, ready
        return (ST_RUNNING if ready > 0 else ST_NOT_READY), desired, ready
    if kind == "DaemonSet":
        desired, ready = st.get("desiredNumberScheduled") or 0, st.get("numberReady") or 0
        if desired == 0:
            return ST_NO_PODS, 0, ready
        return (ST_RUNNING if ready > 0 else ST_NOT_READY), desired, ready
    if kind == "Job":
        if st.get("active"):
            return ST_RUNNING, None, st.get("active")
        if st.get("succeeded"):
            return ST_COMPLETED, None, None
        if st.get("failed"):
            return ST_FAILED, None, None
        return ST_PENDING, None, None
    if kind == "CronJob":
        if spec.get("suspend"):
            return ST_SUSPENDED, None, None
        return (ST_RUNNING if st.get("active") else ST_SCHEDULED), None, None
    if kind == "Pod":
        phase = st.get("phase", "")
        return {"Running": ST_RUNNING, "Pending": ST_PENDING, "Succeeded": ST_COMPLETED,
                "Failed": ST_FAILED}.get(phase, ST_UNKNOWN), None, None
    return ST_UNKNOWN, None, None


def _pod_spec_and_labels(kind: str, obj: dict) -> Tuple[dict, Dict[str, str]]:
    spec = obj.get("spec") or {}
    if kind == "Pod":
        return spec, (obj.get("metadata") or {}).get("labels") or {}
    if kind == "CronJob":
        tmpl = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
    else:
        tmpl = spec.get("template") or {}
    return tmpl.get("spec") or {}, (tmpl.get("metadata") or {}).get("labels") or {}


def build_workload(kind: str, obj: dict) -> Consumer:
    meta = obj.get("metadata") or {}
    ns = meta.get("namespace", "")
    pod_spec, tmpl_labels = _pod_spec_and_labels(kind, obj)
    refs, spcs, cms = extract_pod_refs(pod_spec, ns)
    state, desired, ready = _state(kind, obj)
    okind, oname = _controller_owner(meta)
    rl, rl_names = _reloader(meta)
    return Consumer(
        kind=kind, namespace=ns, name=meta.get("name", ""), is_workload=True,
        api_version=obj.get("apiVersion", ""), state=state, desired=desired, ready=ready,
        labels=dict(tmpl_labels),
        service_account=pod_spec.get("serviceAccountName") or pod_spec.get("serviceAccount") or "default",
        owner=("%s/%s" % (okind, oname)) if okind else "", owner_kind=okind, owner_name=oname,
        managed_by=_managed_by(meta), refs=refs, spc_mounts=spcs, configmaps=cms,
        application=_application(meta, tmpl_labels), reloader=rl, reloader_secrets=rl_names,
    )


def build_service_account(obj: dict) -> Consumer:
    meta = obj.get("metadata") or {}
    ns = meta.get("namespace", "")
    refs = [SecretRef(i["name"], ns, M_SA_PULL) for i in obj.get("imagePullSecrets") or [] if i.get("name")]
    refs += [SecretRef(i["name"], ns, M_SA_SECRET) for i in obj.get("secrets") or [] if i.get("name")]
    return Consumer(kind="ServiceAccount", namespace=ns, name=meta.get("name", ""), is_workload=False,
                    state=ST_NA, refs=refs, managed_by=_managed_by(meta))


def build_ingress(obj: dict) -> Consumer:
    meta, spec = obj.get("metadata") or {}, obj.get("spec") or {}
    ns = meta.get("namespace", "")
    refs: List[SecretRef] = []
    hosts: List[str] = []
    for t in spec.get("tls") or []:
        hosts += t.get("hosts") or []
        if t.get("secretName"):
            refs.append(SecretRef(t["secretName"], ns, M_INGRESS_TLS))
    for k, v in (meta.get("annotations") or {}).items():
        if k.endswith(INGRESS_SECRET_ANN_SUFFIXES) and isinstance(v, str) and v:
            sns, _, sname = v.rpartition("/")
            refs.append(SecretRef(sname, sns or ns, M_INGRESS_ANN, key=k.split("/")[-1]))
    services: List[str] = []
    db = (spec.get("defaultBackend") or {}).get("service") or {}
    if db.get("name"):
        services.append(db["name"])
    for rule in spec.get("rules") or []:
        if rule.get("host"):
            hosts.append(rule["host"])
        for p in (rule.get("http") or {}).get("paths") or []:
            sn = ((p.get("backend") or {}).get("service") or {}).get("name")
            if sn:
                services.append(sn)
    return Consumer(kind="Ingress", namespace=ns, name=meta.get("name", ""), is_workload=False,
                    state=ST_NA, refs=list(dict.fromkeys(refs)), backend_services=sorted(set(services)),
                    hosts=sorted(set(hosts)), managed_by=_managed_by(meta))


def build_service(obj: dict) -> Dict[str, Any]:
    meta, spec = obj.get("metadata") or {}, obj.get("spec") or {}
    return {"namespace": meta.get("namespace", ""), "name": meta.get("name", ""),
            "type": spec.get("type", "ClusterIP"), "selector": spec.get("selector") or {}}


# --------------------------------------------------------------------------
# Custom resources (heuristic, field-name based => "inferred")
# --------------------------------------------------------------------------

def _is_name_field(key: str) -> bool:
    return key.lower().endswith(("secretname", "existingsecret"))


def _is_ref_field(key: str) -> bool:
    return key.lower().endswith(("secretref", "secretkeyref", "secretkeyselector", "secretreference"))


def scan_custom_resource(obj: dict) -> Tuple[List[SecretRef], List[Dict[str, str]], List[str]]:
    """Walk a CR (never ``status``) collecting secret references by field-name heuristics.

    Embedded pod specs (dicts containing ``containers``) are parsed exactly.
    """
    meta = obj.get("metadata") or {}
    ns = meta.get("namespace", "")
    refs: List[SecretRef] = []
    spcs: List[Dict[str, str]] = []
    cms: List[str] = []

    def add(name: Any, rns: str, key: str, field: str) -> None:
        if isinstance(name, str) and name:
            refs.append(SecretRef(name, rns or ns, M_CUSTOM, key=key or field, directness="direct",
                                  confidence=EV_INFERRED, via=field))

    def walk(node: Any, path: str, depth: int) -> None:
        if depth > 12:
            return
        if isinstance(node, dict):
            if isinstance(node.get("containers"), list):
                r, s, c = extract_pod_refs(node, ns)
                refs.extend(SecretRef(x.secret_name, x.secret_namespace, x.method, x.container,
                                      x.container_type, x.key, x.mount_path, x.sub_path, x.optional,
                                      "direct", EV_CONFIRMED, "embedded pod spec at " + path, x.env_name)
                            for x in r)
                spcs.extend(s)
                cms.extend(c)
                return
            for k, v in node.items():
                p = (path + "." + k).strip(".")
                lk = k.lower()
                if isinstance(v, str) and (_is_name_field(k) or lk == "secret"):
                    add(v, "", "", p)
                elif isinstance(v, dict) and (_is_ref_field(k) or lk == "secret") and isinstance(v.get("name"), str):
                    add(v["name"], v.get("namespace", ""), v.get("key", ""), p)
                elif lk.endswith("secrets") and isinstance(v, list):
                    for i in v:
                        if isinstance(i, str):
                            add(i, "", "", p)
                        elif isinstance(i, dict) and isinstance(i.get("name"), str):
                            add(i["name"], i.get("namespace", ""), "", p)
                else:
                    walk(v, p, depth + 1)
        elif isinstance(node, list):
            for i in node:
                walk(i, path, depth + 1)

    for top, val in obj.items():
        if top in ("metadata", "status", "apiVersion", "kind"):
            continue
        walk(val, top, 0)
    return list(dict.fromkeys(refs)), spcs, sorted(set(cms))


def build_custom_consumer(obj: dict, scope: str) -> Optional[Consumer]:
    refs, spcs, cms = scan_custom_resource(obj)
    if not refs and not spcs:
        return None
    meta = obj.get("metadata") or {}
    okind, oname = _controller_owner(meta)
    return Consumer(kind=obj.get("kind", "CustomResource"), namespace=meta.get("namespace", ""),
                    name=meta.get("name", ""), is_workload=False, api_version=obj.get("apiVersion", ""),
                    state=ST_NA, refs=refs, spc_mounts=spcs, configmaps=cms, owner_kind=okind,
                    owner_name=oname, owner=("%s/%s" % (okind, oname)) if okind else "",
                    managed_by=_managed_by(meta), scope=scope)


def crd_allowed(crd: dict, include: List[str], exclude: List[str]) -> bool:
    full = "%s.%s" % (crd["plural"], crd["group"])
    if include:
        return any(i in full for i in include)
    return not any(s in full for s in tuple(DEFAULT_CRD_SKIP) + tuple(exclude))


# --------------------------------------------------------------------------
# ConfigMap name matching (inferred, indirect)
# --------------------------------------------------------------------------

def configmap_tokens(obj: dict, limit: int = 262144) -> Set[str]:
    """Name-like tokens in a ConfigMap's data (held in memory only, never reported)."""
    toks: Set[str] = set()
    for blob in (obj.get("data") or {}).values():
        if isinstance(blob, str):
            toks.update(_TOKEN_RE.findall(blob[:limit].lower()))
    return toks


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

WORKLOAD_RESOURCES = [
    ("deployments.apps", "Deployment"), ("statefulsets.apps", "StatefulSet"),
    ("daemonsets.apps", "DaemonSet"), ("replicasets.apps", "ReplicaSet"),
    ("jobs.batch", "Job"), ("cronjobs.batch", "CronJob"), ("pods", "Pod"),
]


def discover_consumers(client: KubectlClient, cluster: str, namespaces: Optional[List[str]],
                       fallback: Optional[List[str]], errors: List[Dict[str, str]],
                       scan_crds: bool = True, scan_configmaps: bool = True,
                       crd_include: Optional[List[str]] = None, crd_exclude: Optional[List[str]] = None,
                       max_crd_types: int = 150) -> Dict[str, Any]:
    """Return {'consumers': [Consumer], 'services': [dict], 'configmaps': {(ns, name): set(tokens)}}.

    ``namespaces=None`` means cluster-wide listing; ``fallback`` is the namespace list used
    when a cluster-wide list is forbidden.
    """
    consumers: Dict[Tuple[str, str, str], Consumer] = {}
    cronjob_active: Set[Tuple[str, str]] = set()

    # List every core resource type concurrently. Total kubectl processes stay capped by the client's semaphore.
    core = [r for r, _ in WORKLOAD_RESOURCES] + ["serviceaccounts", "ingresses.networking.k8s.io", "services"]
    if scan_configmaps:
        core.append("configmaps")
    prefetched: Dict[str, List[dict]] = {}
    with ThreadPoolExecutor(max_workers=len(core)) as pool:
        futs = {r: pool.submit(list_resource, client, r, namespaces, errors, fallback) for r in core}
        for r, f in futs.items():
            prefetched[r] = f.result()

    def lst(res: str) -> List[dict]:
        return prefetched.get(res, [])

    for res, kind in WORKLOAD_RESOURCES:
        for obj in lst(res):
            meta = obj.get("metadata") or {}
            okind, oname = _controller_owner(meta)
            if kind == "ReplicaSet" and okind == "Deployment":
                continue
            if kind == "Job" and okind == "CronJob":
                if (obj.get("status") or {}).get("active"):
                    cronjob_active.add((meta.get("namespace", ""), oname))
                continue
            if kind == "Pod" and okind in _COVERED_POD_OWNERS:
                continue
            c = build_workload(kind, obj)
            consumers[c.key] = c
    for ns, name in cronjob_active:
        cj = consumers.get(("CronJob", ns, name))
        if cj:
            cj.child_active = True
            cj.state = ST_RUNNING

    sa_pull: Dict[Tuple[str, str], List[SecretRef]] = {}
    for obj in lst("serviceaccounts"):
        c = build_service_account(obj)
        if c.refs:
            consumers[c.key] = c
            sa_pull[(c.namespace, c.name)] = [r for r in c.refs if r.method == M_SA_PULL]

    for obj in lst("ingresses.networking.k8s.io"):
        c = build_ingress(obj)
        if c.refs:
            consumers[c.key] = c

    # ServiceAccount imagePullSecrets are injected into every pod using that SA (indirect, confirmed)
    for c in list(consumers.values()):
        if c.is_workload:
            for r in sa_pull.get((c.namespace, c.service_account), []):
                c.refs.append(SecretRef(r.secret_name, r.secret_namespace, M_PULL_VIA_SA, "", "pod",
                                        directness="indirect", via="ServiceAccount/%s" % c.service_account))
            c.refs = list(dict.fromkeys(c.refs))

    services = [build_service(o) for o in lst("services")]

    cm_tokens: Dict[Tuple[str, str], Set[str]] = {}
    if scan_configmaps:
        for obj in lst("configmaps"):
            m = obj.get("metadata") or {}
            if m.get("name") in SKIP_CONFIGMAPS:
                continue
            cm_tokens[(m.get("namespace", ""), m.get("name", ""))] = configmap_tokens(obj)

    if scan_crds:
        crds, err = client.list_crds()
        if err:
            errors.append({"resource": "customresourcedefinitions", "scope": "cluster-wide", "error": err})
        selected = [c for c in crds if crd_allowed(c, crd_include or [], crd_exclude or [])][:max_crd_types]
        debug("crd.scan.selected", cluster=cluster, total=len(crds), selected=len(selected))
        def scan_crd(crd: dict):
            res = "%s.%s" % (crd["plural"], crd["group"])
            cluster_scoped = crd["scope"] == "Cluster"
            local_errors: List[Dict[str, str]] = []
            # CRs are listed cluster-wide only (no per-namespace fallback): hundreds of types x namespaces is too slow.
            items = list_resource(client, res, None if cluster_scoped else namespaces, local_errors, None)
            return cluster_scoped, items, local_errors

        with ThreadPoolExecutor(max_workers=max(1, client.ns_workers)) as pool:
            for cluster_scoped, items, local_errors in pool.map(scan_crd, selected):
                errors.extend(local_errors)
                for obj in items:
                    c = build_custom_consumer(obj, "cluster" if cluster_scoped else "namespaced")
                    if c:
                        consumers[c.key] = c
    info("consumer_discovery.done", cluster=cluster, consumers=len(consumers))
    return {"consumers": list(consumers.values()), "services": services, "configmaps": cm_tokens}
