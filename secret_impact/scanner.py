"""Scan orchestration: discovery -> mapping -> risk -> impact, per cluster, plus the final summary."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Set, Tuple

from . import logging_utils as log
from . import runtime as rt
from .cluster_discovery import KubectlClient, current_context, list_contexts
from .config import ContextConfig, ScanConfig
from .dependency_mapper import map_dependencies
from .externalsecret_discovery import discover_eso
from .impact_analyzer import analyze
from .models import RISK_LEVELS, SCHEMA_VERSION, TOOL_NAME, TOOL_VERSION
from .risk_engine import RULES, assess_risk, assess_usage
from .secret_discovery import discover_secrets
from .utils import now_utc, stable_id
from .workload_discovery import discover_consumers

SECRET_HINT_RESOURCES = ("deployments.apps", "statefulsets.apps", "daemonsets.apps", "jobs.batch",
                         "cronjobs.batch", "pods", "serviceaccounts")


def resolve_contexts(cfg: ScanConfig) -> Tuple[List[ContextConfig], List[str]]:
    """Decide which contexts to scan. Returns (contexts, problems)."""
    problems: List[str] = []
    if cfg.contexts:
        return list(cfg.contexts), problems
    if cfg.all_contexts:
        names, err = list_contexts(cfg.kubeconfig)
        if err:
            problems.append("could not list contexts: %s" % err)
        return [ContextConfig(context=n) for n in names], problems
    cur = current_context(cfg.kubeconfig)
    if not cur:
        problems.append("no --context/--all-contexts given and kubectl has no current-context")
        return [], problems
    return [ContextConfig(context=cur)], problems


def _short(err: str, n: int = 220) -> str:
    err = " ".join(err.split())
    return err if len(err) <= n else err[: n - 3] + "..."


def _scan_one(client: KubectlClient, ctx: ContextConfig, cfg: ScanConfig) -> Dict[str, Any]:
    """Scan one cluster; always releases the proxy/socket, even on error or interrupt."""
    try:
        return _scan_cluster(client, ctx, cfg)
    finally:
        client.close()


def _scan_cluster(client: KubectlClient, ctx: ContextConfig, cfg: ScanConfig) -> Dict[str, Any]:
    cluster = ctx.alias or ctx.context
    t0 = time.time()
    started = now_utc()
    info: Dict[str, Any] = {"name": cluster, "context": ctx.context, "status": "failed", "started": started,
                            "error": "", "server_version": "", "namespaces": [], "errors": []}
    empty = {"secrets": [], "stores": [], "externalsecrets": [], "missing_refs": []}
    if rt.shutdown.is_set():                          # interrupted before this cluster started
        info.update(status="interrupted", error="not scanned: interrupted", finished=now_utc(), duration_s=0)
        return dict(cluster=info, **empty)
    log.info("cluster.scan.start", cluster=cluster, context=ctx.context)
    ok, detail = client.reachable()
    if not ok:
        interrupted = rt.shutdown.is_set()
        info.update(status="interrupted" if interrupted else "failed", error=_short(detail),
                    finished=now_utc(), duration_s=round(time.time() - t0, 1), stats=client.stats.snapshot())
        log.error("cluster.unreachable", cluster=cluster, err=info["error"])
        return dict(cluster=info, **empty)
    info["server_version"] = detail
    terr = client.start_transport()
    if terr:
        info.update(error=_short(terr), finished=now_utc(), duration_s=round(time.time() - t0, 1),
                    stats=client.stats.snapshot())
        log.error("cluster.transport.failed", cluster=cluster, err=info["error"])
        return dict(cluster=info, **empty)

    errors: List[Dict[str, str]] = []
    wanted = ctx.namespaces or cfg.namespaces
    skip = set(ctx.skip_namespaces) | set(cfg.skip_namespaces)
    all_ns, ns_err = client.namespaces()
    if ns_err:
        errors.append({"resource": "namespaces", "scope": "cluster-wide", "error": ns_err})
    if wanted:
        scope: Optional[List[str]] = [n for n in wanted if n not in skip]
        fallback: Optional[List[str]] = None
    else:
        scope = None                                   # cluster-wide list calls
        fallback = [n for n in (all_ns or []) if n not in skip] or None

    # ---- discovery: secrets, ExternalSecret/CSI/cert-manager objects and consumers run concurrently ----
    log.info("cluster.discovery.start", cluster=cluster, threads=client.ns_workers,
             namespaces=len(fallback) if fallback else (len(scope) if scope else 0))
    with ThreadPoolExecutor(max_workers=3) as pool:
        f_sec = pool.submit(discover_secrets, client, cluster, scope, fallback)
        f_eso = pool.submit(discover_eso, client, cluster, scope, errors)
        f_con = pool.submit(discover_consumers, client, cluster, scope, fallback, errors, cfg.scan_crds,
                            cfg.scan_configmaps, cfg.crd_include, cfg.crd_exclude, cfg.max_crd_types)
        secrets, secret_warnings = f_sec.result()
        eso = f_eso.result()
        found = f_con.result()
    for w in secret_warnings:
        errors.append({"resource": "secrets", "scope": "-", "error": w})

    # ---- namespace filtering (cluster-wide calls return everything) ----
    def keep(ns: str) -> bool:
        return (not ns or ns not in skip) and (not wanted or not ns or ns in wanted)

    secrets = [s for s in secrets if keep(s["namespace"])]
    consumers = [c for c in found["consumers"] if keep(c.namespace)]
    for k in ("stores", "externalsecrets", "spcs", "certificates"):
        eso[k] = [o for o in eso[k] if keep(o["namespace"])]
    services = [s for s in found["services"] if keep(s["namespace"])]
    cm_tokens = {k: v for k, v in found["configmaps"].items() if keep(k[0])}

    # ---- mapping, risk, impact ----
    if rt.shutdown.is_set():       # recorded before the gap list is built, so no secret is reported as "Unused"
        errors.append({"resource": "scan", "scope": "-", "error": "interrupted by %s: discovery is incomplete"
                       % (rt.interrupt_signal or "signal")})
    mapped = map_dependencies(cluster, secrets, consumers, eso, services, cm_tokens)
    gaps = sorted({"%s (%s): %s" % (e["resource"], e["scope"], _short(e["error"], 90)) for e in errors
                   if e["resource"].split(".")[0] in {r.split(".")[0] for r in SECRET_HINT_RESOURCES} | {"ingresses", "secrets", "scan"}})
    for rec in mapped["secrets"]:
        usage = assess_usage(rec, gaps)
        risk = assess_risk(rec, gaps)
        imp = analyze(rec, risk, usage, gaps)
        rec.update(usage_status=usage["status"], usage_note=usage["note"], risk_level=risk["level"],
                   risk_reasons=risk["reasons"], risk_rules=risk["rules"], impact=imp,
                   recommendations=imp["recommendations"], recommended_action=imp["recommended_action"])
        rec.pop("lastUpdated", None)

    ns_seen = sorted({s["namespace"] for s in mapped["secrets"] if s["namespace"]} |
                     {c.namespace for c in consumers if c.namespace})
    ns_list = sorted(n for n in (all_ns or []) if keep(n)) if not wanted else sorted(scope or [])
    info.update(namespaces=ns_list or ns_seen, errors=[dict(e, error=_short(e["error"])) for e in errors],
                status="partial" if errors else "complete", finished=now_utc(),
                duration_s=round(time.time() - t0, 1), transport=client.transport_name,
                stats=client.stats.snapshot(), types_skipped=dict(sorted(client.skipped.items())),
                counts={"secrets": sum(1 for s in mapped["secrets"] if s["exists"]),
                        "consumers": len(consumers), "externalsecrets": len(eso["externalsecrets"]),
                        "stores": len(eso["stores"]), "spcs": len(eso["spcs"])})
    log.info("cluster.scan.done", cluster=cluster, status=info["status"], secrets=info["counts"]["secrets"],
             errors=len(errors), seconds=info["duration_s"], transport=info["transport"],
             calls=info["stats"]["calls"], retries=info["stats"]["retries"],
             failures=",".join("%s:%d" % kv for kv in info["stats"]["failures"].items()) or "none",
             types_skipped=len(info["types_skipped"]))
    return {"cluster": info, "secrets": mapped["secrets"], "stores": eso["stores"],
            "externalsecrets": eso["externalsecrets"], "missing_refs": mapped["missing_refs"]}


def summarize(clusters: List[dict], secrets: List[dict], stores: List[dict], ess: List[dict],
              missing: List[dict]) -> Dict[str, Any]:
    real = [s for s in secrets if s["exists"]]
    workloads: Set[tuple] = set()
    for s in secrets:
        for c in s["consumers"]:
            if c["is_workload"]:
                workloads.add((s["cluster"], c["kind"], c["namespace"], c["name"]))
    by_risk = {lvl: 0 for lvl in RISK_LEVELS}
    for s in real:
        by_risk[s["risk_level"]] += 1
    unhealthy = [s for s in secrets if s["external_secret"] and s["sync_status"] != "Synced"]
    return {
        "clusters_total": len(clusters),
        "clusters_scanned": sum(1 for c in clusters if c["status"] in ("complete", "partial")),
        "clusters_failed": sum(1 for c in clusters if c["status"] == "failed"),
        "clusters_interrupted": sum(1 for c in clusters if c["status"] == "interrupted"),
        "clusters_partial": sum(1 for c in clusters if c["status"] == "partial"),
        "namespaces": sum(len(c["namespaces"]) for c in clusters),
        "secrets": len(real),
        "externalsecrets": len(ess),
        "secretstores": sum(1 for s in stores if s["kind"] == "SecretStore"),
        "clustersecretstores": sum(1 for s in stores if s["kind"] == "ClusterSecretStore"),
        "dependent_workloads": len(workloads),
        "unused_secrets": sum(1 for s in real if s["usage_status"] == "Unused"),
        "unknown_usage_secrets": sum(1 for s in real if s["usage_status"] == "Unknown"),
        "unhealthy_sync": len(unhealthy),
        "high_risk": by_risk["High"], "critical_risk": by_risk["Critical"],
        "by_risk": by_risk,
        "missing_references": len(missing),
        "api_errors": sum(len(c["errors"]) for c in clusters),
    }


def run_scan(cfg: ScanConfig) -> Dict[str, Any]:
    started = now_utc()
    jobs: List[Tuple[KubectlClient, ContextConfig]] = []
    ctxs, problems = resolve_contexts(cfg)
    for c in ctxs:
        jobs.append((KubectlClient(c.context, cfg.kubeconfig, cfg.kubectl_timeout, cfg.threads,
                                   retries=cfg.retries, api_mode=cfg.api_mode,
                                   secrets_source=cfg.secrets_source, page_size=cfg.page_size), c))
    for p in problems:
        log.error("scan.config.problem", problem=p)

    results: List[Dict[str, Any]] = []
    if jobs:
        with ThreadPoolExecutor(max_workers=max(1, min(cfg.workers, len(jobs)))) as pool:
            futures = [pool.submit(_scan_one, cl, ctx, cfg) for cl, ctx in jobs]
            for (cl, ctx), fut in zip(jobs, futures):
                try:
                    results.append(fut.result())
                except Exception as exc:  # one broken cluster must not abort the others
                    log.error("cluster.scan.crashed", context=ctx.context, err=_short(str(exc)))
                    results.append({"cluster": {"name": ctx.alias or ctx.context, "context": ctx.context,
                                                "status": "failed", "error": "internal error: " + _short(str(exc)),
                                                "namespaces": [], "errors": [], "server_version": "",
                                                "started": started, "finished": now_utc(), "duration_s": 0},
                                    "secrets": [], "stores": [], "externalsecrets": [], "missing_refs": []})
    clusters = [r["cluster"] for r in results]
    secrets = [s for r in results for s in r["secrets"]]
    stores = [s for r in results for s in r["stores"]]
    ess = [s for r in results for s in r["externalsecrets"]]
    missing = [m for r in results for m in r["missing_refs"]]
    secrets.sort(key=lambda s: (s["cluster"], s["namespace"], s["name"]))
    finished = now_utc()
    return {
        "schema_version": SCHEMA_VERSION, "tool": TOOL_NAME, "tool_version": TOOL_VERSION,
        "scan_id": stable_id(started, ",".join(c["name"] for c in clusters)),
        "scan_started": started, "scan_finished": finished, "problems": problems,
        "interrupted": rt.shutdown.is_set(), "interrupt_signal": rt.interrupt_signal,
        "read_only": True, "secret_values_collected": False,
        "clusters": clusters, "secrets": secrets, "secret_stores": stores, "external_secrets": ess,
        "missing_references": missing, "summary": summarize(clusters, secrets, stores, ess, missing),
        "risk_rules": RULES,
    }
