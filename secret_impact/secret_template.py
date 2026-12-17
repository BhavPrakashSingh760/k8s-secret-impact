"""Metadata-only extraction of Kubernetes Secrets.

SECURITY DESIGN
---------------
We never run ``kubectl get secrets -o json|yaml``. Instead a go-template is
used which prints only an explicit allow-list of metadata fields. The Secret
``data``/``stringData`` maps are never printed (only their *number* of keys and the key *names*;
the range over ``.data`` binds the value to ``$_`` and never prints it),
and annotations are never dumped wholesale (``kubectl.kubernetes.io/
last-applied-configuration`` can contain secret values).

Because values never leave the kubectl process, they never reach this Python
process, the logs, or the reports.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from .api_transport import NOT_A_TABLE

FS = "\x1f"   # field separator
GS = "\x1d"   # key/value separator inside a field
RS = "\x1c"   # item separator inside a field
EOR = "\x1e"  # end of record

# Only these labels/annotations are ever extracted from a Secret.
LABEL_ALLOWLIST = [
    "app.kubernetes.io/managed-by",
    "app.kubernetes.io/instance",
    "app.kubernetes.io/name",
    "app.kubernetes.io/part-of",
    "app",
    "owner",
    "name",
    "status",
    "secrets-store.csi.k8s.io/managed",
    "reconcile.external-secrets.io/managed",
    "reconcile.external-secrets.io/created-by",
    "argocd.argoproj.io/secret-type",
    "argocd.argoproj.io/instance",
    "sealedsecrets.bitnami.com/sealed-secrets-key",
    "controller.cert-manager.io/fao",
    "helm.toolkit.fluxcd.io/name",
    "kustomize.toolkit.fluxcd.io/name",
]

ANNOTATION_ALLOWLIST = [
    "meta.helm.sh/release-name",
    "meta.helm.sh/release-namespace",
    "cert-manager.io/certificate-name",
    "cert-manager.io/issuer-name",
    "cert-manager.io/issuer-kind",
    "cert-manager.io/common-name",
    "kubernetes.io/service-account.name",
    "argocd.argoproj.io/tracking-id",
    "reconcile.external-secrets.io/managed-by",
    "sealedsecrets.bitnami.com/managed",
]

_FIELDS = 11

# Anything in a secret-reading template matching these is refused by the guard.
_FORBIDDEN_IN_TEMPLATE = [
    re.compile(r"stringData"),
    re.compile(r"last-applied"),
    # .data only inside `len .data` / `if .data` / `range $k, $_ := .data` (value discarded)
    re.compile(r"(?<!len )(?<!if )(?<!, \$_ := )\.data\b"),
    re.compile(r"\$_(?!\s*:=)"),                  # the discarded value variable may never be used
    re.compile(r"base64decode"),
    re.compile(r"\{\{-?\s*\.metadata\.annotations\s*-?\}\}"),  # bare whole-map print
    re.compile(r"\{\{-?\s*\.metadata\.labels\s*-?\}\}"),       # bare whole-map print
]


def _go_str(s: str) -> str:
    return '"%s"' % s.replace("\\", "\\\\").replace('"', '\\"')


def _sep(code: str) -> str:
    # renders to {{"\x1f"}} -- Go template string literal with a hex escape
    return '{{"\\x%s"}}' % code


def _allowlist_range(var_map: str, allow: List[str]) -> str:
    conds = " ".join("(eq $k %s)" % _go_str(a) for a in allow)
    return (
        "{{range $k, $v := %s}}{{if or %s}}{{$k}}%s{{$v}}%s{{end}}{{end}}"
        % (var_map, conds, _sep("1d"), _sep("1c"))
    )


def build_template() -> str:
    fs = _sep("1f")
    parts = [
        "{{range .items}}",
        "{{.metadata.namespace}}", fs,
        "{{.metadata.name}}", fs,
        "{{.type}}", fs,
        "{{.metadata.creationTimestamp}}", fs,
        "{{if .immutable}}true{{end}}", fs,
        "{{if .data}}{{len .data}}{{else}}0{{end}}", fs,
        _allowlist_range(".metadata.labels", LABEL_ALLOWLIST), fs,
        _allowlist_range(".metadata.annotations", ANNOTATION_ALLOWLIST), fs,
        "{{range .metadata.ownerReferences}}{{.kind}}", _sep("1d"), "{{.name}}", _sep("1c"), "{{end}}", fs,
        "{{range .metadata.managedFields}}{{.manager}}", _sep("1d"), "{{.operation}}", _sep("1d"),
        "{{.time}}", _sep("1c"), "{{end}}", fs,
        "{{range $k, $_ := .data}}{{$k}}", _sep("1c"), "{{end}}",
        _sep("1e"),
        "{{end}}",
    ]
    return "".join(parts)


def assert_template_safe(template: str) -> None:
    for pat in _FORBIDDEN_IN_TEMPLATE:
        if pat.search(template):
            raise ValueError("secret template rejected by safety guard: pattern %r" % pat.pattern)


def _clean(v: str) -> str:
    v = v.strip()
    return "" if v in ("<no value>", "<nil>", "<none>") else v


def _pairs(blob: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in blob.split(RS):
        if GS in item:
            k, v = item.split(GS, 1)
            out[k] = _clean(v)
    return out


def _key_names(blob: str) -> List[str]:
    return sorted({k.strip() for k in blob.split(RS) if k.strip()})


def parse_table(doc: Dict[str, Any]) -> List[dict]:
    """Parse one page of a server-side Table (``Accept: ...as=Table``, ``includeObject=Metadata``).

    The API server returns only object metadata plus the Secret ``Type``/``Data`` (key count) columns; ``data``
    and ``stringData`` are never part of a Table. The metadata can still carry the
    ``kubectl.kubernetes.io/last-applied-configuration`` annotation (which may contain values), so this
    function keeps ONLY the allow-listed labels/annotations and drops everything else immediately. Nothing
    from the raw page is ever logged or stored.

    Raises ValueError(NOT_A_TABLE) if the response is not a Table.
    """
    if doc.get("kind") != "Table":
        raise ValueError(NOT_A_TABLE)
    cols = [str(c.get("name", "")).lower() for c in doc.get("columnDefinitions") or []]
    records: List[dict] = []
    for row in doc.get("rows") or []:
        meta = (row.get("object") or {}).get("metadata") or {}
        if not meta.get("name"):
            raise ValueError(NOT_A_TABLE + " (row without object metadata)")
        cells = row.get("cells") or []
        cell = {cols[i]: cells[i] for i in range(min(len(cols), len(cells)))}
        try:
            data_keys = int(cell.get("data") or 0)
        except (TypeError, ValueError):
            data_keys = 0
        labels = {k: _clean(str(v)) for k, v in (meta.get("labels") or {}).items() if k in LABEL_ALLOWLIST}
        annotations = {k: _clean(str(v)) for k, v in (meta.get("annotations") or {}).items()
                       if k in ANNOTATION_ALLOWLIST}
        owners = [{"kind": o.get("kind", ""), "name": o.get("name", "")} for o in meta.get("ownerReferences") or []]
        managed = [{"manager": m.get("manager", ""), "operation": m.get("operation", ""),
                    "time": _clean(str(m.get("time") or ""))} for m in meta.get("managedFields") or []]
        records.append({
            "namespace": meta.get("namespace", ""),
            "name": meta["name"],
            "type": _clean(str(cell.get("type") or "")) or "Opaque",
            "creationTimestamp": _clean(str(meta.get("creationTimestamp") or "")),
            "immutable": False,          # not part of the Table
            "data_keys": data_keys,
            "data_key_names": [],        # not part of the Table (names need the kubectl template)
            "labels": labels,
            "annotations": annotations,
            "ownerReferences": owners,
            "managedFields": managed,
        })
    return records


def parse_output(text: str) -> Tuple[List[dict], int]:
    """Parse template output into normalized metadata dicts.

    Returns (records, malformed_record_count).
    """
    records: List[dict] = []
    bad = 0
    for raw in text.split(EOR):
        raw = raw.strip("\r\n")
        if not raw.strip():
            continue
        f = raw.split(FS)
        if len(f) != _FIELDS:
            bad += 1
            continue
        owners = []
        for item in f[8].split(RS):
            if GS in item:
                kind, name = item.split(GS, 1)
                owners.append({"kind": kind, "name": name})
        managed = []
        for item in f[9].split(RS):
            parts = item.split(GS)
            if len(parts) == 3:
                managed.append({"manager": parts[0], "operation": parts[1], "time": _clean(parts[2])})
        try:
            data_keys = int(f[5] or 0)
        except ValueError:
            data_keys = 0
        records.append({
            "namespace": f[0].strip(),
            "name": f[1].strip(),
            "type": _clean(f[2]) or "Opaque",
            "creationTimestamp": _clean(f[3]),
            "immutable": f[4].strip() == "true",
            "data_keys": data_keys,
            "data_key_names": _key_names(f[10]),
            "labels": _pairs(f[6]),
            "annotations": _pairs(f[7]),
            "ownerReferences": owners,
            "managedFields": managed,
        })
    return records, bad
