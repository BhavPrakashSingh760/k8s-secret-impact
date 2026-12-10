#!/usr/bin/env python3
"""Kubernetes Secret Dependency & Change Impact Analysis.

    python3 main.py --kubeconfig ~/.kube/config --all-contexts --output ./reports

Read-only: only `kubectl get` is executed and no Secret value is ever requested.
Exit codes: 0 ok | 1 scan incomplete (some clusters failed / API gaps) | 2 usage/config error | 3 nothing scanned
            4 interrupted (SIGINT/SIGTERM): partial results were written
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from secret_impact import logging_utils as log  # noqa: E402
from secret_impact import runtime  # noqa: E402
from secret_impact.config import API_MODES, SECRETS_SOURCES, apply_overrides, load_config, validate  # noqa: E402
from secret_impact.html_dashboard import render_html  # noqa: E402
from secret_impact.report_generator import diff_reports, load_previous, render_summary, write_all  # noqa: E402
from secret_impact.scanner import run_scan  # noqa: E402


def _csv_list(v):
    return [x.strip() for x in v.split(",") if x.strip()] if v else []


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Kubernetes Secret Dependency & Change Impact Analysis (read-only)")
    p.add_argument("--config", help="JSON config file (CLI options override it)")
    p.add_argument("--kubeconfig", help="path to kubeconfig (default: kubectl's normal resolution)")
    p.add_argument("--context", action="append", dest="contexts", metavar="NAME",
                   help="kubeconfig context to scan (repeatable)")
    p.add_argument("--all-contexts", action="store_true", help="scan every context in the kubeconfig")
    p.add_argument("--namespaces", help="comma-separated namespaces to scan (default: cluster-wide)")
    p.add_argument("--skip-namespaces", help="comma-separated namespaces to skip")
    p.add_argument("--output", "-o", help="output directory (default ./reports)")
    p.add_argument("--no-crds", action="store_true", help="do not scan custom resources for secret references")
    p.add_argument("--no-configmaps", action="store_true", help="do not match secret names inside ConfigMaps")
    p.add_argument("--crd-include", help="comma-separated; only scan CRs whose plural.group contains one of these")
    p.add_argument("--crd-exclude", help="comma-separated; skip CRs whose plural.group contains one of these")
    p.add_argument("--timeout", type=int, help="seconds per kubectl / API call (default 180)")
    p.add_argument("--workers", type=int, help="clusters scanned in parallel (default 4)")
    p.add_argument("--threads", type=int, help="parallel API calls per cluster (default 16)")
    p.add_argument("--retries", type=int, help="retries per call on transient errors, 0 = off (default 3)")
    p.add_argument("--api-mode", choices=API_MODES,
                   help="auto: one kubectl proxy per cluster, fall back to kubectl (default) | proxy: require it | "
                        "kubectl: one kubectl process per call")
    p.add_argument("--secrets-source", choices=SECRETS_SOURCES,
                   help="kubectl: allow-listed go-template (default) | table: server-side Table via the proxy")
    p.add_argument("--page-size", type=int, help="list page size for the proxy transport (default 500)")
    p.add_argument("--compare-with", metavar="PREV.json", help="previous JSON report to diff against")
    p.add_argument("--log-level", choices=["DEBUG", "INFO", "WARNING", "ERROR"], help="default INFO")
    p.add_argument("--log-format", choices=["text", "json"], help="default text")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as exc:
        print("config error: %s" % exc, file=sys.stderr)
        return 2
    apply_overrides(
        cfg, kubeconfig=args.kubeconfig, contexts=args.contexts, all_contexts=True if args.all_contexts else None,
        namespaces=_csv_list(args.namespaces), skip_namespaces=_csv_list(args.skip_namespaces),
        output_dir=args.output, scan_crds=False if args.no_crds else None,
        scan_configmaps=False if args.no_configmaps else None,
        crd_include=_csv_list(args.crd_include), crd_exclude=_csv_list(args.crd_exclude),
        kubectl_timeout=args.timeout, workers=args.workers, threads=args.threads, retries=args.retries,
        api_mode=args.api_mode, secrets_source=args.secrets_source, page_size=args.page_size,
        compare_with=args.compare_with, log_level=args.log_level, log_format=args.log_format)
    problems = validate(cfg)
    if problems:
        for p in problems:
            print("config error: %s" % p, file=sys.stderr)
        return 2
    cfg.kubeconfig = os.path.expanduser(cfg.kubeconfig) if cfg.kubeconfig else ""
    if cfg.kubeconfig and not os.path.isfile(cfg.kubeconfig):
        print("kubeconfig not found: %s" % cfg.kubeconfig, file=sys.stderr)
        return 2

    log.configure(cfg.log_level, cfg.log_format)
    runtime.install_signal_handlers()
    log.info("scan.start", kubeconfig=cfg.kubeconfig or "(default)", all_contexts=cfg.all_contexts,
             contexts=",".join(c.context for c in cfg.contexts) or "-", output=cfg.output_dir,
             api_mode=cfg.api_mode, retries=cfg.retries)

    report = run_scan(cfg)
    if cfg.compare_with:
        prev, why = load_previous(cfg.compare_with)
        if prev is None:
            log.warn("compare.previous.unreadable", path=cfg.compare_with, reason=why)
        else:
            report["diff"] = diff_reports(prev, report)

    files = write_all(report, cfg.output_dir, cfg.report_base_name, render_html(report))
    sys.stdout.write(render_summary(report, files))
    s = report["summary"]
    if report.get("interrupted"):
        return 4
    if s["clusters_scanned"] == 0:
        return 3
    return 1 if (s["clusters_failed"] or s["api_errors"]) else 0


if __name__ == "__main__":
    sys.exit(main())
