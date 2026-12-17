"""Write the machine-readable and text outputs: JSON, CSV, scan summary, and scan-to-scan diff."""
from __future__ import annotations

import csv
import json
import os
import tempfile
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional, TextIO, Tuple

from .models import RISK_RANK

CSV_COLUMNS = [
    "cluster", "namespace", "secret_name", "secret_type", "secret_keys", "exists", "externalsecret", "externalsecret_kind",
    "secret_store", "store_kind", "provider", "provider_ref", "remote_keys", "consumers", "workloads",
    "consumer_details", "workload_types", "consumption_methods", "risk_level", "risk_rules", "sync_status",
    "last_updated", "usage_status", "created", "recommended_action",
]


def _consumer_text(rec: dict) -> str:
    return "; ".join("%s/%s/%s" % (c["kind"], c["namespace"], c["name"]) for c in rec["consumers"])


def csv_rows(secrets: List[dict]) -> List[Dict[str, Any]]:
    rows = []
    for s in secrets:
        es = s.get("external_secret") or {}
        st = es.get("store") or {}
        rows.append({
            "cluster": s["cluster"], "namespace": s["namespace"], "secret_name": s["name"],
            "secret_type": s["type"],
            "secret_keys": "; ".join(sorted(set(s.get("data_key_names", [])) |
                                            {r["secretKey"] for r in es.get("remote_refs", [])
                                             if r.get("secretKey") and r["secretKey"] != "*"})),
            "exists": "yes" if s["exists"] else "no",
            "externalsecret": ("%s/%s" % (es["namespace"], es["name"])) if es else "",
            "externalsecret_kind": es.get("kind", ""),
            "secret_store": es.get("store_name", ""), "store_kind": es.get("store_kind", ""),
            "provider": st.get("provider", ""), "provider_ref": st.get("provider_ref", ""),
            "remote_keys": "; ".join(sorted({r["key"] + (("#" + r["property"]) if r["property"] else "")
                                             for r in es.get("remote_refs", []) if r["key"]})),
            "consumers": s["consumer_count"], "workloads": s["workload_count"],
            "consumer_details": _consumer_text(s), "workload_types": "; ".join(s["workload_types"]),
            "consumption_methods": "; ".join(sorted({m for c in s["consumers"] for m in c["methods"]})),
            "risk_level": s["risk_level"], "risk_rules": ",".join(s.get("risk_rules", [])),
            "sync_status": s["sync_status"], "last_updated": s["last_updated"],
            "usage_status": s["usage_status"], "created": s["creationTimestamp"],
            "recommended_action": s["recommended_action"],
        })
    return rows


def _csv_safe(v: Any) -> Any:
    """Neutralise spreadsheet formula injection in CSV cells."""
    if isinstance(v, str) and v and v[0] in "=+-@\t\r":
        return "'" + v
    return v


@contextmanager
def atomic_write(path: str, newline: Optional[str] = None) -> Iterator[TextIO]:
    """Write ``path`` atomically with mode 0600: temp file in the same directory, fsync, os.replace.

    A crash or kill mid-write leaves the previous file intact (never a truncated report).
    """
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", suffix=".tmp", dir=d)   # created 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline=newline) as fh:
            yield fh
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_csv(path: str, secrets: List[dict]) -> None:
    with atomic_write(path, newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_COLUMNS)
        w.writeheader()
        for row in csv_rows(secrets):
            w.writerow({k: _csv_safe(v) for k, v in row.items()})


def write_json(path: str, report: Dict[str, Any]) -> None:
    with atomic_write(path) as fh:
        json.dump(report, fh, indent=2, sort_keys=True, ensure_ascii=False)
        fh.write("\n")


def secret_key(s: dict) -> str:
    return "%s|%s|%s" % (s["cluster"], s["namespace"], s["name"])


def diff_reports(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two JSON reports (repeatable scans): added/removed secrets and changes."""
    o = {secret_key(s): s for s in old.get("secrets", []) if s.get("exists", True)}
    n = {secret_key(s): s for s in new.get("secrets", []) if s.get("exists", True)}
    changed = []
    for k in sorted(set(o) & set(n)):
        a, b = o[k], n[k]
        delta = {}
        if a["risk_level"] != b["risk_level"]:
            delta["risk_level"] = [a["risk_level"], b["risk_level"]]
        if a["consumer_count"] != b["consumer_count"]:
            delta["consumer_count"] = [a["consumer_count"], b["consumer_count"]]
        ca = {"%s/%s/%s" % (c["kind"], c["namespace"], c["name"]) for c in a["consumers"]}
        cb = {"%s/%s/%s" % (c["kind"], c["namespace"], c["name"]) for c in b["consumers"]}
        if ca != cb:
            delta["consumers_added"] = sorted(cb - ca)
            delta["consumers_removed"] = sorted(ca - cb)
        if a["sync_status"] != b["sync_status"]:
            delta["sync_status"] = [a["sync_status"], b["sync_status"]]
        if a["usage_status"] != b["usage_status"]:
            delta["usage_status"] = [a["usage_status"], b["usage_status"]]
        if delta:
            changed.append({"key": k, "changes": delta})
    return {
        "previous_scan": old.get("scan_started", ""), "current_scan": new.get("scan_started", ""),
        "added": sorted(set(n) - set(o)), "removed": sorted(set(o) - set(n)), "changed": changed,
        "risk_increased": [c["key"] for c in changed if "risk_level" in c["changes"] and
                           RISK_RANK[c["changes"]["risk_level"][1]] > RISK_RANK[c["changes"]["risk_level"][0]]],
    }


def load_previous(path: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """Return (report, "") or (None, reason) so "missing" and "corrupt" can be told apart."""
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        return None, "file not found"
    except OSError as exc:
        return None, "cannot read: %s" % exc
    except ValueError as exc:
        return None, "not valid JSON (truncated or corrupt?): %s" % exc
    if not isinstance(doc, dict) or not isinstance(doc.get("secrets"), list):
        return None, "not a secret-impact report (no 'secrets' list)"
    if doc.get("interrupted"):
        return None, "previous scan was interrupted (partial); diffing against it would report false removals"
    return doc, ""


def render_summary(report: Dict[str, Any], files: List[str]) -> str:
    s = report["summary"]
    L: List[str] = []
    add = L.append
    add("KUBERNETES SECRET DEPENDENCY SCAN SUMMARY")
    add("=" * 60)
    add("Tool            : %s %s" % (report["tool"], report["tool_version"]))
    add("Scan ID         : %s" % report["scan_id"])
    add("Started (UTC)   : %s" % report["scan_started"])
    add("Finished (UTC)  : %s" % report["scan_finished"])
    add("Mode            : read-only; secret values collected: NO")
    if report.get("interrupted"):
        add("Status          : INTERRUPTED by %s -- results below are PARTIAL" % report.get("interrupt_signal", "signal"))
    add("")
    add("SCAN COMPLETENESS")
    add("-" * 60)
    add("Clusters        : %d total, %d scanned (%d complete, %d partial), %d failed" % (
        s["clusters_total"], s["clusters_scanned"], s["clusters_scanned"] - s["clusters_partial"],
        s["clusters_partial"], s["clusters_failed"]))
    for c in report["clusters"]:
        add("  - %-32s %-9s ns=%-4d secrets=%-5s %5.1fs %s" % (
            c["name"][:32], c["status"].upper(), len(c["namespaces"]), c.get("counts", {}).get("secrets", "-"),
            c.get("duration_s", 0), c.get("server_version", "")))
        if c.get("transport") or c.get("stats"):
            st = c.get("stats") or {}
            add("      transport=%s calls=%s retries=%s failures=%s" % (
                c.get("transport", "-"), st.get("calls", 0), st.get("retries", 0),
                ",".join("%s:%d" % kv for kv in (st.get("failures") or {}).items()) or "none"))
        if c["status"] == "failed":
            add("      error: %s" % c["error"])
        if c["status"] == "interrupted":
            add("      scan was interrupted before this cluster finished")
        if c.get("types_skipped"):
            add("      types not scanned: %s" % ", ".join(
                "%s (%s)" % (k, v) for k, v in list(sorted(c["types_skipped"].items()))[:12]))
        for e in c["errors"][:8]:
            add("      gap: %s [%s] %s" % (e["resource"], e["scope"], e["error"][:110]))
        if len(c["errors"]) > 8:
            add("      ... %d more gaps (see JSON)" % (len(c["errors"]) - 8))
    for p in report["problems"]:
        add("Problem         : %s" % p)
    if s["api_errors"] or s["clusters_failed"] or report.get("interrupted"):
        add("")
        add("WARNING: scan is INCOMPLETE. Consumers in failed/forbidden resources are not shown;")
        add("         risk and 'unused' results for the affected clusters may be understated.")
    add("")
    add("TOTALS")
    add("-" * 60)
    for label, key in [("Namespaces", "namespaces"), ("Kubernetes Secrets", "secrets"),
                       ("ExternalSecrets", "externalsecrets"), ("SecretStores", "secretstores"),
                       ("ClusterSecretStores", "clustersecretstores"), ("Dependent workloads", "dependent_workloads"),
                       ("Appear unused", "unused_secrets"), ("Usage unknown", "unknown_usage_secrets"),
                       ("Unhealthy/missing ES sync", "unhealthy_sync"), ("Dangling references", "missing_references")]:
        add("%-26s: %d" % (label, s[key]))
    add("")
    add("RISK DISTRIBUTION")
    add("-" * 60)
    for lvl in ("Critical", "High", "Medium", "Low", "Unknown"):
        add("%-26s: %d" % (lvl, s["by_risk"][lvl]))
    top = sorted([x for x in report["secrets"] if x["exists"]],
                 key=lambda x: (-RISK_RANK[x["risk_level"]], -x["consumer_count"], x["cluster"], x["name"]))[:15]
    add("")
    add("TOP SECRETS BY RISK")
    add("-" * 60)
    for x in top:
        add("%-8s %-24s %-22s %-34s consumers=%d" % (x["risk_level"], x["cluster"][:24], x["namespace"][:22],
                                                    x["name"][:34], x["consumer_count"]))
    if report.get("diff"):
        d = report["diff"]
        add("")
        add("CHANGES SINCE PREVIOUS SCAN (%s)" % d["previous_scan"])
        add("-" * 60)
        add("Added: %d   Removed: %d   Changed: %d   Risk increased: %d" % (
            len(d["added"]), len(d["removed"]), len(d["changed"]), len(d["risk_increased"])))
        for k in d["risk_increased"][:20]:
            add("  risk increased: %s" % k)
    add("")
    add("NOTES")
    add("-" * 60)
    add("* 'Unused' means no reference was discovered; it is NEVER proof that a secret is safe to delete.")
    add("* Inferred dependencies (CR field heuristics, ConfigMap text) are labelled and not counted as confirmed.")
    add("* Application behaviour (reload, pooling) is not observable from cluster state.")
    add("")
    add("OUTPUT FILES")
    add("-" * 60)
    for f in files:
        add(f)
    return "\n".join(L) + "\n"


def write_all(report: Dict[str, Any], out_dir: str, base: str, html_text: str) -> List[str]:
    """Write all outputs. The directory is created 0700 and every file 0600 (reports map the cluster's secrets)."""
    os.makedirs(out_dir, mode=0o700, exist_ok=True)
    paths = {
        "html": os.path.join(out_dir, base + ".html"),
        "json": os.path.join(out_dir, base + ".json"),
        "csv": os.path.join(out_dir, base + ".csv"),
        "txt": os.path.join(out_dir, "scan-summary.txt"),
    }
    with atomic_write(paths["html"]) as fh:
        fh.write(html_text)
    write_json(paths["json"], report)
    write_csv(paths["csv"], report["secrets"])
    with atomic_write(paths["txt"]) as fh:
        fh.write(render_summary(report, [paths[k] for k in ("html", "json", "csv", "txt")]))
    return [paths[k] for k in ("html", "json", "csv", "txt")]
