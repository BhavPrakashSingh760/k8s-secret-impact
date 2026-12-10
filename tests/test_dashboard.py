"""Tests for the HTML dashboard renderer (placeholder safety, embedding, structure, offline-ness)."""
import json
import os
import re
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from secret_impact.html_dashboard import _embed, render_html  # noqa: E402

HOSTILE = '</script><img src=x onerror=alert(1)>__DATA__ __STYLE__ & "quote"'


def secret(name="s1", risk="Critical", ns="ns1", cluster="c1", exists=True, es=None, usage="Used", consumers=3):
    cons = [{"kind": "Deployment", "namespace": ns, "name": "app%d" % i, "methods": ["env"], "state": "running",
             "is_workload": True, "confidence": "confirmed", "directness": "direct", "containers": ["c"],
             "refs": [], "managed_by": [], "application": "", "desired": 1, "ready": 1, "active": True}
            for i in range(consumers)]
    return {"cluster": cluster, "namespace": ns, "name": name, "type": "Opaque", "category": "generic", "exists": exists,
            "consumers": cons, "consumer_count": consumers, "workload_count": consumers, "workload_types": ["Deployment"],
            "external_secret": es, "sync_status": "Synced" if es else "N/A", "risk_level": risk, "risk_reasons": [],
            "risk_rules": [], "usage_status": usage, "usage_note": "", "impact": {"deletion": {"items": []},
            "rotation": {"items": []}, "update": {"items": []}}, "recommendations": [], "recommended_action": "x",
            "graph": {"nodes": [], "edges": []}, "creationTimestamp": "2025-01-01T00:00:00Z",
            "last_updated": "2025-01-01T00:00:00Z", "last_updated_source": "managedFields", "managed_by": "",
            "immutable": False, "data_keys": 1}


def report(secrets=None, clusters=None, **extra):
    secrets = secrets if secrets is not None else [secret()]
    clusters = clusters if clusters is not None else [{
        "name": "c1", "context": "ctx", "status": "complete", "server_version": "v1", "namespaces": ["ns1"], "errors": [],
        "counts": {"secrets": 1, "consumers": 3, "externalsecrets": 0, "stores": 0, "spcs": 0}, "duration_s": 2.5,
        "transport": "proxy", "stats": {"calls": 10, "retries": 1, "failures": {"throttled": 1}}, "types_skipped": {}}]
    real = [s for s in secrets if s["exists"]]
    by = {k: 0 for k in ("Critical", "High", "Medium", "Low", "Unknown")}
    for s in real:
        by[s["risk_level"]] += 1
    r = {"schema_version": 1, "tool": "k8s-secret-impact", "tool_version": "1", "scan_id": "abc",
         "scan_started": "2026-01-01T00:00:00Z", "scan_finished": "2026-01-01T00:01:00Z", "problems": [],
         "interrupted": False, "interrupt_signal": "", "read_only": True, "secret_values_collected": False,
         "clusters": clusters, "secrets": secrets, "secret_stores": [], "external_secrets": [], "missing_references": [],
         "risk_rules": [{"id": "R1", "level": "Critical", "condition": "x"}],
         "summary": {"clusters_total": len(clusters), "clusters_scanned": len(clusters), "clusters_failed": 0,
                     "clusters_interrupted": 0, "clusters_partial": 0, "namespaces": 1, "secrets": len(real),
                     "externalsecrets": 0, "secretstores": 0, "clustersecretstores": 0, "dependent_workloads": 3,
                     "unused_secrets": 0, "unknown_usage_secrets": 0, "unhealthy_sync": 0, "high_risk": by["High"],
                     "critical_risk": by["Critical"], "by_risk": by, "missing_references": 0, "api_errors": 0}}
    r.update(extra)
    return r


class RenderTests(unittest.TestCase):
    def test_no_placeholders_left_and_data_not_resubstituted(self):
        rep = report([secret(name=HOSTILE)])
        html = render_html(rep)
        self.assertNotRegex(html.replace("__DATA__ __STYLE__", ""), r"__(TITLE|TOOL|GENERATED|STYLE|SCRIPT|DATA)__")
        # the hostile marker text must survive only inside the JSON, still escaped, and not be expanded
        self.assertIn("\\u003c/script\\u003e", html)

    def test_embedded_json_is_script_safe_and_round_trips(self):
        rep = report([secret(name=HOSTILE)])
        txt = _embed(rep)
        for bad in ("<", ">", "&"):
            self.assertNotIn(bad, txt)
        self.assertEqual(json.loads(txt)["secrets"][0]["name"], HOSTILE)
        html = render_html(rep)
        body = re.search(r'<script id="report-data" type="application/json">(.*?)</script>', html, re.S).group(1)
        self.assertEqual(json.loads(body)["secrets"][0]["name"], HOSTILE)
        self.assertEqual(html.lower().count("</script>"), 2)  # data block + app script only

    def test_structure_and_features_present(self):
        html = render_html(report())
        for marker in ('id="tab-overview"', 'id="tab-inventory"', 'id="tab-scan"', 'id="b-theme"', 'id="b-csv"',
                       'id="b-print"', 'id="b-dl"', 'data-theme="dark"', "@media print",
                       "no secret values were collected"):
            self.assertIn(marker, html)

    def test_fully_offline(self):
        html = render_html(report())
        self.assertNotRegex(html, r'(?:src|href)\s*=\s*["\']https?://')
        self.assertNotRegex(html, r'url\(\s*["\']?https?://')
        self.assertNotRegex(html, r"@import")
        self.assertNotIn("<link", html)

    def test_title_and_footer_are_escaped(self):
        html = render_html(report(scan_finished="<b>x</b>"))
        self.assertNotIn("<b>x</b>", html)
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", html)

    def test_every_js_part_is_included_in_order(self):
        html = render_html(report())
        for fn in ("function analytics(", "function observations(", "function renderOverview(", "function renderScan(",
                   "function tbDraw(", "function donut("):
            self.assertIn(fn, html)
        self.assertLess(html.index("function esc("), html.index("function analytics("))


def _find_node():
    """Linux node, or Windows node.exe through WSL interop."""
    return shutil.which("node") or shutil.which("node.exe")


def _harness_arg(node):
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard_harness.js")
    if node.lower().endswith(".exe") and shutil.which("wslpath"):
        return subprocess.run(["wslpath", "-w", path], capture_output=True, text=True).stdout.strip()
    return path


@unittest.skipUnless(_find_node(), "node not available")
class NodeRuntimeTests(unittest.TestCase):
    """Run the generated script against a tiny DOM stub to catch runtime errors on edge-case reports."""

    def run_report(self, rep):
        import tempfile
        node = _find_node()
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "r.html")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(render_html(rep))
            with open(p, "rb") as fh:
                out = subprocess.run([node, _harness_arg(node)], stdin=fh, capture_output=True, text=True,
                                     encoding="utf-8", timeout=60)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        return out.stdout

    def test_normal_report(self):
        out = self.run_report(report([secret("a"), secret("b", risk="Unknown", usage="Unknown", consumers=0)]))
        self.assertIn("Executive summary", out)
        self.assertIn("Observations", out)

    def test_empty_report(self):
        out = self.run_report(report([]))
        self.assertIn("No Kubernetes Secrets were discovered", out)

    def test_hostile_names_are_escaped_in_rendered_dom(self):
        out = self.run_report(report([secret(name=HOSTILE, ns="<svg onload=1>")]))
        self.assertNotIn("<img src=x", out)
        self.assertNotIn("<svg onload=1>", out)

    def test_failed_interrupted_and_partial_clusters(self):
        cl = [{"name": "bad", "context": "c", "status": "failed", "error": "boom <b>", "namespaces": [], "errors": [],
               "duration_s": 0},
              {"name": "half", "context": "c2", "status": "partial", "namespaces": ["n"], "duration_s": 1,
               "errors": [{"resource": "pods", "scope": "n", "error": "forbidden"}], "counts": {}}]
        rep = report([secret()], clusters=cl, interrupted=True, interrupt_signal="SIGINT")
        rep["summary"].update(clusters_failed=1, clusters_partial=1, clusters_total=2, clusters_scanned=1, api_errors=1)
        out = self.run_report(rep)
        self.assertIn("Scan was interrupted", out)
        self.assertIn("coverage is incomplete", out)
        self.assertNotIn("Partial coverage", out)
        self.assertNotIn("Clusters fully scanned", out)
        self.assertNotIn("boom <b>", out)

    def test_diff_and_old_report_without_telemetry(self):
        rep = report([secret()])
        for c in rep["clusters"]:
            c.pop("stats"), c.pop("transport"), c.pop("types_skipped")
        rep["diff"] = {"previous_scan": "x", "current_scan": "y", "added": ["a"], "removed": [], "changed": [
            {"key": "c1|ns1|s1", "changes": {"risk_level": ["Low", "High"]}}], "risk_increased": ["c1|ns1|s1"]}
        out = self.run_report(rep)
        self.assertIn("increased in risk", out)


if __name__ == "__main__":
    unittest.main()
