"""Unit tests (stdlib only): python3 -m unittest discover -s tests -v"""
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from secret_impact import runtime as rt  # noqa: E402
from secret_impact.api_transport import NOT_A_TABLE, _status_error  # noqa: E402
from secret_impact.cluster_discovery import is_missing_type, should_fallback  # noqa: E402
from secret_impact.config import ScanConfig, apply_overrides, validate  # noqa: E402
from secret_impact.report_generator import atomic_write, load_previous, write_all  # noqa: E402
from secret_impact.secret_template import (ANNOTATION_ALLOWLIST, assert_template_safe, build_template,  # noqa: E402
                                           parse_output, parse_table)

SECRET_VALUE = "c3VwZXItc2VjcmV0LXZhbHVl"   # must never appear in a parsed record


def table_page(rows):
    return {"kind": "Table", "columnDefinitions": [{"name": "Name"}, {"name": "Type"}, {"name": "Data"}, {"name": "Age"}],
            "rows": rows}


def row(name, ns="ns1", typ="Opaque", data=2, annotations=None, labels=None):
    return {"cells": [name, typ, data, "1d"],
            "object": {"kind": "PartialObjectMetadata",
                       "metadata": {"name": name, "namespace": ns, "creationTimestamp": "2026-01-01T00:00:00Z",
                                    "annotations": annotations or {}, "labels": labels or {},
                                    "ownerReferences": [{"kind": "ExternalSecret", "name": "es", "uid": "x"}],
                                    "managedFields": [{"manager": "eso", "operation": "Apply", "time": "2026-01-02T00:00:00Z"}]}}}


class TableParseTests(unittest.TestCase):
    def test_keeps_only_allowlisted_annotations_and_labels(self):
        ann = {"kubectl.kubernetes.io/last-applied-configuration": json.dumps({"data": {"pw": SECRET_VALUE}}),
               "meta.helm.sh/release-name": "rel", "some/other": "x"}
        lbl = {"app.kubernetes.io/name": "n", "random": "y"}
        recs = parse_table(table_page([row("s1", annotations=ann, labels=lbl)]))
        self.assertEqual(recs[0]["annotations"], {"meta.helm.sh/release-name": "rel"})
        self.assertEqual(recs[0]["labels"], {"app.kubernetes.io/name": "n"})
        self.assertNotIn(SECRET_VALUE, json.dumps(recs))

    def test_fields(self):
        r = parse_table(table_page([row("s1", typ="kubernetes.io/tls", data=3)]))[0]
        self.assertEqual((r["namespace"], r["name"], r["type"], r["data_keys"]), ("ns1", "s1", "kubernetes.io/tls", 3))
        self.assertEqual(r["ownerReferences"], [{"kind": "ExternalSecret", "name": "es"}])
        self.assertEqual(r["managedFields"][0]["time"], "2026-01-02T00:00:00Z")
        self.assertFalse(r["immutable"])

    def test_not_a_table_is_rejected(self):
        with self.assertRaises(ValueError) as cm:
            parse_table({"kind": "SecretList", "items": [{"data": {"a": SECRET_VALUE}}]})
        self.assertIn(NOT_A_TABLE, str(cm.exception))
        self.assertNotIn(SECRET_VALUE, str(cm.exception))

    def test_row_without_object_metadata_is_rejected(self):
        page = table_page([{"cells": ["a", "Opaque", 1, "1d"]}])
        with self.assertRaises(ValueError):
            parse_table(page)

    def test_default_type(self):
        self.assertEqual(parse_table(table_page([row("s", typ="")]))[0]["type"], "Opaque")


class TemplateGuardTests(unittest.TestCase):
    def test_default_template_is_safe(self):
        assert_template_safe(build_template())

    def test_guard_rejects_value_access(self):
        for bad in ("{{.data}}", "{{.stringData.x}}", "{{base64decode .data.x}}", "x last-applied y",
                    "{{.metadata.annotations}}", "{{ .metadata.labels }}"):
            with self.assertRaises(ValueError, msg=bad):
                assert_template_safe(bad)

    def test_allowlists_have_no_last_applied(self):
        self.assertFalse(any("last-applied" in a for a in ANNOTATION_ALLOWLIST))

    def test_parse_output_roundtrip_and_malformed(self):
        fs, gs, rs, eor = "\x1f", "\x1d", "\x1c", "\x1e"
        rec = fs.join(["ns", "name", "Opaque", "2026-01-01T00:00:00Z", "true", "3",
                       "app" + gs + "x" + rs, "", "Kind" + gs + "n" + rs, "", "b" + rs + "a" + rs]) + eor
        recs, bad = parse_output(rec + "garbage" + eor)
        self.assertEqual(bad, 1)
        self.assertEqual((recs[0]["name"], recs[0]["data_keys"], recs[0]["immutable"]), ("name", 3, True))
        self.assertEqual(recs[0]["data_key_names"], ["a", "b"])

    def test_template_lists_key_names_but_never_values(self):
        t = build_template()
        self.assertIn("range $k, $_ := .data", t)
        self.assertNotIn("{{$_}}", t)
        with self.assertRaises(ValueError):
            assert_template_safe(t.replace("{{$k}}", "{{$_}}"))


class RetryTests(unittest.TestCase):
    def test_transient_classification(self):
        for e in ("Error from server (TooManyRequests): x [HTTP 429]", "Error from server (ServiceUnavailable): x [HTTP 503]",
                  "Unable to connect: connection reset by peer", "TLS handshake timeout",
                  "etcdserver: leader changed", "connection error: IncompleteRead(10 bytes read)",
                  "Error from server (Timeout): request did not complete [HTTP 504]"):
            self.assertTrue(rt.is_transient(e), e)

    def test_permanent_classification(self):
        for e in ("Error from server (Forbidden): secrets is forbidden [HTTP 403]", "Unauthorized",
                  'the server doesn\'t have a resource type "foos"', "kubectl timed out after 60s",
                  "API request timed out after 60s", rt.INTERRUPTED, ""):
            self.assertFalse(rt.is_transient(e), e)

    def test_retry_then_success(self):
        calls = []

        def call():
            calls.append(1)
            return (None, "Error from server (ServiceUnavailable): x [HTTP 503]") if len(calls) < 3 else ("ok", None)

        stats = rt.CallStats()
        with mock.patch.object(rt, "backoff_delay", return_value=0):
            res = rt.retry_call(call, lambda r: r[1] or "", 3, stats)
        self.assertEqual(res, ("ok", None))
        self.assertEqual((len(calls), stats.snapshot()["retries"]), (3, 2))

    def test_retries_are_bounded(self):
        calls = []

        def call():
            calls.append(1)
            return None, "HTTP 503"

        with mock.patch.object(rt, "backoff_delay", return_value=0):
            res = rt.retry_call(call, lambda r: r[1], 2)
        self.assertEqual(len(calls), 3)
        self.assertEqual(res[1], "HTTP 503")

    def test_forbidden_not_retried(self):
        calls = []

        def call():
            calls.append(1)
            return None, "Error from server (Forbidden): nope [HTTP 403]"

        rt.retry_call(call, lambda r: r[1], 5)
        self.assertEqual(len(calls), 1)

    def test_zero_retries(self):
        calls = []

        def call():
            calls.append(1)
            return None, "HTTP 503"

        rt.retry_call(call, lambda r: r[1], 0)
        self.assertEqual(len(calls), 1)

    def test_backoff_is_bounded_and_grows(self):
        for a in range(1, 12):
            d = rt.backoff_delay(a)
            self.assertLessEqual(d, 20.0)
            self.assertGreater(d, 0)
        self.assertLessEqual(rt.backoff_delay(1), 1.0)

    def test_shutdown_stops_retrying(self):
        calls = []

        def call():
            calls.append(1)
            return None, "HTTP 503"

        rt.shutdown.set()
        try:
            rt.retry_call(call, lambda r: r[1], 5)
        finally:
            rt.shutdown.clear()
        self.assertEqual(len(calls), 1)

    def test_classify(self):
        self.assertEqual(rt.classify("Error from server (Forbidden)"), "forbidden")
        self.assertEqual(rt.classify("kubectl timed out after 5s"), "timeout")
        self.assertEqual(rt.classify("HTTP 429"), "throttled")
        self.assertEqual(rt.classify("HTTP 503"), "server_error")
        self.assertEqual(rt.classify("connection error: x"), "connection")


class ErrorMappingTests(unittest.TestCase):
    def test_missing_type_recognised(self):
        body = json.dumps({"kind": "Status", "reason": "NotFound", "message": "the server could not find the requested resource",
                           "details": {}}).encode()
        self.assertTrue(is_missing_type(_status_error(404, body)))

    def test_forbidden_triggers_fallback(self):
        body = json.dumps({"kind": "Status", "reason": "Forbidden", "message": 'secrets is forbidden: User "u" cannot list'}).encode()
        err = _status_error(403, body)
        self.assertTrue(should_fallback(err))
        self.assertFalse(rt.is_transient(err))

    def test_503_is_transient(self):
        self.assertTrue(rt.is_transient(_status_error(503, b"upstream down")))


class ConfigTests(unittest.TestCase):
    def test_defaults_valid(self):
        self.assertEqual(validate(ScanConfig()), [])

    def test_invalid_values(self):
        cfg = ScanConfig(threads=-1, kubectl_timeout=0, retries=99, api_mode="x", page_size="5")
        msgs = " | ".join(validate(cfg))
        for key in ("threads", "timeout", "retries", "api_mode", "page_size"):
            self.assertIn(key, msgs)

    def test_string_int_rejected(self):
        self.assertTrue(validate(ScanConfig(threads="16")))

    def test_table_requires_proxy(self):
        self.assertTrue(validate(ScanConfig(secrets_source="table", api_mode="kubectl")))
        self.assertEqual(validate(ScanConfig(secrets_source="table", api_mode="auto")), [])

    def test_overrides_keep_falsy_values(self):
        cfg = ScanConfig(retries=3, scan_crds=True)
        apply_overrides(cfg, retries=0, scan_crds=False, threads=None, namespaces=[])
        self.assertEqual((cfg.retries, cfg.scan_crds, cfg.threads, cfg.namespaces), (0, False, 16, []))


def _read(path):
    with open(path) as fh:
        return fh.read()


def _write(path, text):
    with open(path, "w") as fh:
        fh.write(text)


class OutputTests(unittest.TestCase):
    def test_atomic_write_permissions_and_replace(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.json")
            with atomic_write(p) as fh:
                fh.write("one")
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
            self.assertEqual(_read(p), "one")

    def test_atomic_write_failure_keeps_previous_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "r.json")
            with atomic_write(p) as fh:
                fh.write("good")
            with self.assertRaises(RuntimeError):
                with atomic_write(p) as fh:
                    fh.write("half")
                    raise RuntimeError("crash")
            self.assertEqual(_read(p), "good")
            self.assertEqual(os.listdir(d), ["r.json"])

    def test_write_all_creates_private_dir(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "reports")
            report = {"secrets": [], "tool": "t", "tool_version": "1", "scan_id": "i", "scan_started": "s",
                      "scan_finished": "f", "clusters": [], "problems": [], "secret_stores": [],
                      "summary": {"clusters_total": 0, "clusters_scanned": 0, "clusters_failed": 0, "clusters_partial": 0,
                                  "api_errors": 0, "namespaces": 0, "secrets": 0, "externalsecrets": 0, "secretstores": 0,
                                  "clustersecretstores": 0, "dependent_workloads": 0, "unused_secrets": 0,
                                  "unknown_usage_secrets": 0, "unhealthy_sync": 0, "missing_references": 0,
                                  "by_risk": {k: 0 for k in ("Critical", "High", "Medium", "Low", "Unknown")}}}
            files = write_all(report, out, "rep", "<html></html>")
            self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o700)
            for f in files:
                self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o600, f)

    def test_load_previous_reasons(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertIn("not found", load_previous(os.path.join(d, "nope.json"))[1])
            bad = os.path.join(d, "bad.json")
            _write(bad, '{"secrets": [')
            self.assertIn("not valid JSON", load_previous(bad)[1])
            wrong = os.path.join(d, "wrong.json")
            _write(wrong, json.dumps({"x": 1}))
            self.assertIn("not a secret-impact report", load_previous(wrong)[1])
            part = os.path.join(d, "part.json")
            _write(part, json.dumps({"secrets": [], "interrupted": True}))
            self.assertIn("interrupted", load_previous(part)[1])
            ok = os.path.join(d, "ok.json")
            _write(ok, json.dumps({"secrets": []}))
            self.assertEqual(load_previous(ok), ({"secrets": []}, ""))


class RunAndShutdownTests(unittest.TestCase):
    def setUp(self):
        rt.shutdown.clear()

    def tearDown(self):
        rt.shutdown.clear()

    def test_run_refuses_mutating_verbs(self):
        from secret_impact.cluster_discovery import _run
        with self.assertRaises(ValueError):
            _run(["kubectl", "delete", "secret", "x"])
        with self.assertRaises(ValueError):
            _run(["kubectl", "apply", "-f", "x"])

    def test_run_returns_interrupted_when_shutdown(self):
        from secret_impact.cluster_discovery import _run
        rt.shutdown.set()
        self.assertEqual(_run(["kubectl", "get", "ns"])[1], rt.INTERRUPTED)

    def test_request_shutdown_kills_registered_children(self):
        proc = mock.Mock()
        rt.register(proc)
        try:
            self.assertTrue(rt.request_shutdown("SIGTERM"))
            proc.kill.assert_called_once()
            self.assertFalse(rt.request_shutdown("SIGINT"))     # second request is not "first"
        finally:
            rt.unregister(proc)

    def test_wait_is_interruptible(self):
        t = threading.Timer(0.1, rt.shutdown.set)
        t.start()
        self.assertTrue(rt.shutdown.wait(5))
        t.join()


class InterruptedScanTests(unittest.TestCase):
    """An interrupted scan must never present 'no references found' as 'Unused'."""

    def setUp(self):
        rt.shutdown.clear()

    def tearDown(self):
        rt.shutdown.clear()
        rt.interrupt_signal = ""

    def _scan(self, interrupted):
        from secret_impact import scanner
        from secret_impact.config import ContextConfig
        from secret_impact.secret_discovery import normalize_secret

        client = mock.Mock()
        client.reachable.return_value = (True, "v1.33")
        client.start_transport.return_value = ""
        client.namespaces.return_value = (["ns1"], None)
        client.ns_workers = 2
        client.transport_name = "proxy"
        client.stats.snapshot.return_value = {"calls": 1, "retries": 0, "failures": {}}
        client.skipped = {}
        secret = normalize_secret("c", {"namespace": "ns1", "name": "orphan", "type": "Opaque",
                                        "creationTimestamp": "2026-01-01T00:00:00Z", "data_keys": 1})
        empty_eso = {"stores": [], "externalsecrets": [], "spcs": [], "certificates": []}
        found = {"consumers": [], "services": [], "configmaps": {}}

        def consumers(*_a, **_k):
            if interrupted:                      # the signal arrives while discovery is running
                rt.interrupt_signal = "SIGINT"
                rt.shutdown.set()
            return found

        with mock.patch.object(scanner, "discover_secrets", return_value=([secret], [])), \
                mock.patch.object(scanner, "discover_eso", return_value=empty_eso), \
                mock.patch.object(scanner, "discover_consumers", side_effect=consumers):
            return scanner._scan_cluster(client, ContextConfig(context="c"), ScanConfig())

    def test_interrupt_before_cluster_start_is_not_scanned(self):
        rt.shutdown.set()
        out = self._scan(False)
        self.assertEqual(out["cluster"]["status"], "interrupted")
        self.assertEqual(out["secrets"], [])

    def test_complete_scan_reports_unused(self):
        out = self._scan(False)
        self.assertEqual(out["cluster"]["status"], "complete")
        self.assertEqual(out["secrets"][0]["usage_status"], "Unused")

    def test_interrupted_scan_reports_unknown_not_unused(self):
        out = self._scan(True)
        self.assertEqual(out["cluster"]["status"], "partial")
        self.assertEqual(out["secrets"][0]["usage_status"], "Unknown")
        self.assertEqual(out["secrets"][0]["risk_level"], "Unknown")
        self.assertIn("interrupted", out["cluster"]["errors"][0]["error"])


if __name__ == "__main__":
    unittest.main()
