# k8s-secret-impact

Read-only Kubernetes Secret dependency discovery and change-impact analysis.
It scans one or more clusters, maps each Secret to the workloads and resources that use it, assesses the impact of deleting, rotating or updating it, and writes an interactive HTML report.

Secret values are never requested, logged or stored. Secrets are read through an allow-list template that returns metadata only (name, type, timestamps, key names, owner references).

## Requirements

- Python 3.8+ (standard library only, no `pip install`)
- `kubectl` on `PATH` with a working kubeconfig
- Read access (`get`/`list`) to the resources you want scanned. Only `kubectl get`, `config` and `version` are ever executed.

## Run

Run from the `k8s-secret-impact/` directory, not from inside `secret_impact/`.

**Scan all secrets in all namespaces.** Do not pass `--namespaces`. Without it the tool scans the whole cluster.

```bash
# current context, ALL namespaces, ALL secrets
python3 main.py --output ./reports

# every context in the kubeconfig, all namespaces
python3 main.py --kubeconfig ~/.kube/config --all-contexts --output ./reports

# only when you want to limit the scan
python3 main.py --context my-ctx --namespaces app1,app2 --output ./reports

# verbose logging for troubleshooting
python3 main.py --output ./reports --log-level DEBUG
```

How a full scan works on large clusters:

- By default (`--api-mode auto`) one `kubectl proxy` per cluster is started on a private unix socket (a 0700 temp directory) and every list is a paginated HTTP GET (`limit`/`continue`) over it. This avoids one `kubectl` process, and one API discovery round, per call. kubectl still handles authentication (exec plugins, OIDC, tokens). The proxy accepts only `/api`, `/apis` and `/version` and rejects every method except GET. If the proxy cannot start, `auto` falls back to one `kubectl get` per call. `--api-mode proxy` makes that a hard error, `--api-mode kubectl` forces the old behaviour.
- Secrets, ExternalSecrets and workloads are discovered at the same time, and each resource type is listed in parallel (`--threads`, default 16 API calls at once per cluster).
- Transient failures (HTTP 429/5xx, connection reset, TLS handshake timeout, etcd leader change) are retried with jittered exponential backoff (`--retries`, default 3). `Forbidden`, not-found and our own call timeouts are never retried (the timeout instead triggers the per-namespace fallback below).
- It first tries one cluster-wide call per resource type, waiting at most 60s. If that times out or is Forbidden, it switches to per-namespace calls run in parallel. After the first timeout it skips the cluster-wide attempt for the remaining types.
- If you cannot list namespaces, it falls back to the OpenShift projects you can see.
- Resource types the cluster does not have (for example the CSI `SecretProviderClass`) are skipped silently.
- A scan with `--namespaces` only sees references inside those namespaces. Secrets referenced from elsewhere (for example a cert-manager `ClusterIssuer` pointing at a secret in another namespace) are shown as "dangling references". A full scan resolves them.
- Check the `ns=` count on the cluster line of `scan-summary.txt` to confirm how many namespaces were scanned.

Optional: `--secrets-source table` reads Secrets through the server-side Table format (`Accept: ...as=Table`, `includeObject=Metadata`). The API server then returns only metadata and the key count, never `data`/`stringData`, so values never leave the API server. Only allow-listed labels/annotations are kept, and everything else (including `last-applied-configuration`) is dropped when the page is parsed. Limitation: the Table does not carry `immutable`, so it is reported as `false` in this mode, and it does not carry key names, so key-name search is unavailable in this mode. Requires the proxy transport.

Interrupts: `Ctrl-C` or `SIGTERM` stops all in-flight calls, kills `kubectl` children and the proxy, removes the socket directory, and still writes a report. The report is marked `interrupted`, the affected clusters are `partial`, secrets with no discovered consumers become `Unknown` rather than `Unused`, and the exit code is `4`. A second signal exits immediately (130). An interrupted report is refused by `--compare-with` so it cannot cause false "removed" results.

Output in `--output` (directory mode `0700`, files `0600`, written atomically so a crash never leaves a truncated file):

| File | Content |
|---|---|
| `secret-dependency-report.html` | Self-contained interactive dashboard |
| `secret-dependency-report.json` | Full machine-readable results |
| `secret-dependency-report.csv` | One row per secret |
| `scan-summary.txt` | Completeness summary, errors, top-risk secrets |

## Options

| Option | Description |
|---|---|
| `--config FILE` | JSON config file (optional) |
| `--kubeconfig FILE` | Kubeconfig path (default: kubectl default) |
| `--context NAME` | Scan one context (repeatable) |
| `--all-contexts` | Scan every context in the kubeconfig |
| `--namespaces a,b` | Only these namespaces (default: all) |
| `--skip-namespaces a,b` | Exclude namespaces |
| `--output`, `-o DIR` | Output directory (default `./reports`) |
| `--no-crds` | Skip custom resource heuristic scan |
| `--no-configmaps` | Skip ConfigMap scanning |
| `--crd-include` / `--crd-exclude` | Limit which CRDs are scanned |
| `--timeout SEC` | Per-kubectl/API-call timeout (default 180) |
| `--workers N` | Parallel clusters |
| `--threads N` | Parallel API calls per cluster (default 16). Lower it if the API server throttles |
| `--retries N` | Retries per call on transient errors, 0 = off (default 3) |
| `--api-mode` | `auto` (default), `proxy` or `kubectl`, see above |
| `--secrets-source` | `kubectl` (allow-listed go-template, default) or `table` (server-side Table) |
| `--page-size N` | List page size for the proxy transport (default 500) |
| `--compare-with FILE` | Previous JSON report, adds a diff to the summary |
| `--log-level` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `--log-format` | `text` or `json` |

Exit codes: `0` ok, `1` scan incomplete (partial results), `2` usage/config error, `3` nothing scanned, `4` interrupted (partial report written).

Config values are validated (integer ranges, enum values): an invalid value exits `2` with the reason.

## Scan statistics

Each cluster in the JSON report and in `scan-summary.txt` carries `transport`, `stats` (API calls, retries, failures by class: `forbidden`, `timeout`, `throttled`, `server_error`, `connection`, `not_found`, `interrupted`, `other`) and `types_skipped` (resource types the cluster does not serve, for example a CRD that is not installed, so a skipped type is visible and not silent).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## What it discovers

- Secrets (metadata only), ExternalSecrets, SecretStores, ClusterSecretStores (with sync status)
- Consumers: Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs, Pods
- Consumption patterns: `envFrom.secretRef`, `env.valueFrom.secretKeyRef`, `volumes[].secret`, projected volumes, `imagePullSecrets`, CSI Secret Store (`SecretProviderClass`)
- ServiceAccounts (`secrets`, `imagePullSecrets`), Ingress TLS, cert-manager Certificates
- Services selecting the workloads (for the Application/Service end of the graph)
- Custom resources: heuristic scan for secret-name fields (marked as *inferred*)
- ConfigMaps mentioning secret names (marked as *inferred*)

Every dependency is labelled **confirmed**, **inferred** or **unknown**.
A secret with no references is reported as "no references found", never as safe to delete.

## Risk levels

Risk is derived from discovered dependencies using documented rules (R1–R16, E1 in `secret_impact/risk_engine.py`): Critical, High, Medium, Low or Unknown. Unknown is used when discovery was incomplete (for example, Forbidden on a resource type) so impact cannot be determined.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `flags cannot be placed before plugin name` | Old version of the tool; use the current code |
| `ModuleNotFoundError: secret_impact` | Run `python3 main.py` from the `k8s-secret-impact/` directory |
| `Forbidden` warnings | Missing read permission; the tool falls back to per-namespace reads, and anything still blocked is shown as incomplete in `scan-summary.txt` |
| Cluster unreachable | Check `kubectl --context=<ctx> get ns`; the cluster is recorded as failed and the scan continues |
| `kubectl timed out after Ns` | Raise `--timeout`. Cluster-wide lists that time out are retried per namespace automatically |
| `transport.fallback` warning | `kubectl proxy` could not start (see `err=`); the scan continues with one `kubectl get` per call. Use `--api-mode kubectl` to silence it |
| `call.retry` warnings | The API server returned a transient error and the call is being retried. Many of them mean the server is overloaded: lower `--threads` |
| Only some namespaces/secrets in the report | You passed `--namespaces`. Run without it for all secrets |
| Many "dangling references" | Usually the scan was limited to some namespaces. Run a full scan |
| Slow scan | Use `--no-configmaps` or `--no-crds`, or `--crd-exclude` for noisy CRDs |
| Many "Unknown" risks | Look at the scan-completeness section in `scan-summary.txt` |
| Anything else | Rerun with `--log-level DEBUG` and check the first WARNING/ERROR lines (logs go to stderr) |
