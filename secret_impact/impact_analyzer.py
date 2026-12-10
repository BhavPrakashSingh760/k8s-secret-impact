"""Impact analysis: what happens if a secret is deleted, rotated or updated.

Every statement carries an evidence class:
  confirmed : follows from discovered configuration plus documented Kubernetes behaviour
  inferred  : depends on heuristics or on typical controller behaviour
  unknown   : cannot be determined from cluster state (application behaviour, external systems)

This module never sees secret values, so it can never claim to know *what* a secret contains
(for example "this is the database password"); it only reports how the secret is wired.
"""
from __future__ import annotations

from typing import Any, Dict, List

from .models import (
    DELIVERY_CONTROLLER, DELIVERY_CSI, DELIVERY_ENV, DELIVERY_INGRESS, DELIVERY_OTHER, DELIVERY_PULL,
    DELIVERY_VOLUME, EV_CONFIRMED, EV_INFERRED, EV_UNKNOWN, M_ENV_FROM, M_PROJECTED,
)

Item = Dict[str, str]


def _i(text: str, evidence: str = EV_CONFIRMED) -> Item:
    return {"text": text, "evidence": evidence}


def _label(items: List[dict], n: int = 5) -> str:
    shown = ", ".join("%s/%s" % (c["kind"], c["name"]) for c in items[:n])
    return shown + (" (+%d more)" % (len(items) - n) if len(items) > n else "")


def _with(consumers: List[dict], delivery: str) -> List[dict]:
    return [c for c in consumers if delivery in c["deliveries"]]


def _required(consumers: List[dict]) -> List[dict]:
    """Consumers where at least one reference is non-optional."""
    return [c for c in consumers if any(not r["optional"] for r in c["refs"])]


def _keys(consumers: List[dict], delivery: str) -> List[str]:
    return sorted({r["key"] for c in consumers for r in c["refs"] if r["delivery"] == delivery and r["key"]})


def _first(items: List[Item], default: str) -> str:
    return items[0]["text"] if items else default


def analyze(rec: Dict[str, Any], risk: Dict[str, Any], usage: Dict[str, str], gaps: List[str]) -> Dict[str, Any]:
    consumers: List[dict] = rec.get("consumers", [])
    workloads = [c for c in consumers if c["is_workload"]]
    active = [c for c in workloads if c["active"]]
    es = rec.get("external_secret")
    exists = rec.get("exists", True)

    env = _with(consumers, DELIVERY_ENV)
    vol = _with(consumers, DELIVERY_VOLUME)
    pull = _with(consumers, DELIVERY_PULL)
    csi = _with(consumers, DELIVERY_CSI)
    ing = _with(consumers, DELIVERY_INGRESS)
    ctl = _with(consumers, DELIVERY_CONTROLLER)
    oth = [c for c in consumers if DELIVERY_OTHER in c["deliveries"]]
    subpath = [c for c in consumers if any(r["delivery"] == DELIVERY_VOLUME and r["sub_path"] for r in c["refs"])]

    return {
        "deletion": _deletion(rec, consumers, workloads, active, env, vol, pull, csi, ing, ctl, oth, es, exists),
        "rotation": _rotation(rec, consumers, active, env, vol, pull, csi, ing, ctl, subpath, es),
        "update": _update(rec, consumers, env, vol, es),
        "recommendations": _recommendations(rec, consumers, workloads, env, vol, pull, ing, ctl, es, gaps, exists),
        "recommended_action": _action(rec, risk, es),
    }


def _deletion(rec, consumers, workloads, active, env, vol, pull, csi, ing, ctl, oth, es, exists) -> Dict[str, Any]:
    items: List[Item] = []
    if not exists:
        items.append(_i("The Secret object does not exist in the cluster. Consumers that reference it (non-optional) are "
                        "already failing to start new pods."))
    if not consumers:
        items.append(_i("No consumers were discovered, so no impact can be determined from cluster state. Applications "
                        "can read secrets through the Kubernetes API at runtime, and tools outside the scanned resources "
                        "(CI/CD, operators, other clusters) may use it. Do not treat this as safe to delete.", EV_UNKNOWN))
    req_active = _required(active)
    if req_active:
        items.append(_i("Workloads that could fail: %s." % _label(req_active)))
    if _required(env) or _required(vol):
        items.append(_i("New pods that reference this secret as env vars or volumes will not start "
                        "(CreateContainerConfigError / ContainerCreating) unless the reference is marked optional. This "
                        "affects rollouts, node drains, evictions, autoscaling scale-out and restarts of containers "
                        "using env references."))
        items.append(_i("Existing running pods keep running for now: injected env vars are fixed in the container process "
                        "and mounted files stay on the pod's tmpfs. The failure surfaces at the next pod/container "
                        "(re)start, which can be hours or days later and is then hard to correlate with the deletion."))
    if pull:
        items.append(_i("Image pulls can fail for %s: new pods scheduled on nodes without the image cached (or with "
                        "imagePullPolicy: Always, which is not evaluated here) will hit ImagePullBackOff." % _label(pull)))
    cron = [c for c in workloads if c["kind"] in ("CronJob", "Job")]
    if cron:
        items.append(_i("Scheduled/batch work will fail on its next run: %s." % _label(cron)))
    if any(c["kind"] in ("StatefulSet", "DaemonSet") for c in active):
        items.append(_i("StatefulSet/DaemonSet pods are not interchangeable; a failed restart can leave a replica or node "
                        "without that workload until the secret is restored."))
    if csi:
        items.append(_i("CSI Secret Store synced secret: the driver recreates it only when a pod mounting the "
                        "SecretProviderClass starts; until then pods that use this Kubernetes Secret directly cannot start.",
                        EV_INFERRED))
    if ing:
        hosts = ", ".join(h for c in ing for h in c["hosts"][:3]) or "its hosts"
        items.append(_i("Ingress %s references it. Ingress controllers typically fall back to a default certificate or "
                        "reject the route, causing TLS errors or auth failures for %s." % (_label(ing), hosts), EV_INFERRED))
    if ctl:
        deps = sum(len(c.get("dependents", [])) for c in ctl)
        items.append(_i("It holds credentials for %s. Without it the store cannot authenticate: %d dependent ExternalSecret(s) "
                        "stop refreshing and any secret they would have created or rotated stops updating." %
                        (_label(ctl), deps)))
    if oth:
        items.append(_i("Referenced by custom resource(s) %s; the owning operator/controller may malfunction or reconcile "
                        "into an error state. Its behaviour is not observable from here." % _label(oth), EV_UNKNOWN))
    if active:
        items.append(_i("If this secret holds database, API or service credentials (not determinable: this tool never reads "
                        "values), dependent applications will lose that connectivity on their next restart.", EV_UNKNOWN))
    if rec.get("category") == "helm_release":
        items.append(_i("Helm release history is lost: helm upgrade/rollback/uninstall of this release will not work as expected."))
    if es:
        healthy = es["sync_status"] == "Synced" and (es.get("store") or {}).get("ready") != "False"
        items.append(_i("Managed by ExternalSecret %s/%s (refreshInterval %s). If the ExternalSecret and store are healthy, "
                        "the External Secrets Operator recreates the secret on its next reconcile%s; until then, new "
                        "pods fail to start." % (es["namespace"], es["name"], es["refresh_interval"],
                                                  "" if healthy else ". Sync is NOT healthy, so it may not be recreated"),
                        EV_INFERRED if healthy else EV_CONFIRMED))
    if rec.get("certificate"):
        items.append(_i("Issued by cert-manager Certificate %s; cert-manager re-issues the secret on its next reconcile, "
                        "subject to issuer availability and rate limits." % rec["certificate"]["name"], EV_INFERRED))
    return {"summary": _first(items, "No impact could be determined."), "items": items}


def _rotation(rec, consumers, active, env, vol, pull, csi, ing, ctl, subpath, es) -> Dict[str, Any]:
    items: List[Item] = []
    if not consumers:
        items.append(_i("No consumers discovered. Rotation impact cannot be determined from cluster state.", EV_UNKNOWN))
    if env:
        items.append(_i("Environment variables are NOT updated in running containers. %s keep the old value until the pod "
                        "is restarted (a rolling restart is required)." % _label(env)))
    if vol:
        items.append(_i("Mounted secret volumes ARE updated by the kubelet without a pod restart, typically within about "
                        "1-2 minutes (kubelet sync period plus cache TTL). Affected: %s." % _label(vol)))
        items.append(_i("Whether the application re-reads the files is application behaviour and is not known. Applications "
                        "that read credentials only at startup keep using the old value until restarted or reloaded.",
                        EV_UNKNOWN))
        if subpath:
            items.append(_i("subPath mounts are never updated by Kubernetes; %s require a pod restart." % _label(subpath)))
        if any(r["method"] == M_PROJECTED for c in vol for r in c["refs"]):
            items.append(_i("Projected volumes are refreshed like normal secret volumes (same delay)."))
    if pull:
        items.append(_i("imagePullSecrets are read when an image is pulled. Running pods are unaffected; new pulls use the new "
                        "value. If the old registry credential is revoked first, new pods on nodes without the image cached "
                        "will fail with ImagePullBackOff."))
    if csi:
        items.append(_i("CSI Secret Store synced secret: updated only if secret rotation is enabled on the driver; otherwise "
                        "only when a pod mounting the SecretProviderClass is (re)created.", EV_INFERRED))
    if ing:
        items.append(_i("Ingress controllers watch referenced secrets and normally reload without restart.", EV_INFERRED))
    if ctl:
        items.append(_i("Store credentials are used on each reconcile; a wrong or not-yet-propagated value makes the store "
                        "NotReady and halts refresh of all dependent ExternalSecrets."))
    if es:
        keys = sorted({r["key"] for r in es["remote_refs"] if r["key"]})[:3]
        items.append(_i("Rotate the value in the external store (provider %s, remote key(s): %s). The External Secrets "
                        "Operator syncs it into this Kubernetes Secret at refreshInterval %s. A manual edit of the "
                        "Kubernetes Secret will be overwritten (creationPolicy %s)." %
                        ((es.get("store") or {}).get("provider", "unknown"), ", ".join(keys) or "not listed",
                         es["refresh_interval"], es.get("creation_policy", "Owner"))))
    if rec.get("immutable"):
        items.append(_i("The Secret is immutable: it cannot be updated in place. Rotation requires deleting and recreating "
                        "it (or switching consumers to a new secret name) and restarting pods."))
    reloaders = [c for c in consumers if c.get("reloader")]
    if reloaders:
        items.append(_i("Stakater Reloader annotations found on %s: pods may be restarted automatically on change "
                        "(verify the Reloader controller is installed and targets this secret)." % _label(reloaders),
                        EV_INFERRED))
    if active:
        items.append(_i("Temporary authentication failures are possible when the old credential is revoked before every "
                        "consumer has picked up the new one (env consumers need a restart; volume consumers need a reload). "
                        "Keep both credentials valid until all consumers are verified.", EV_INFERRED))
        items.append(_i("Existing connection pools and sessions stay authenticated with the old credential until they are "
                        "recycled; they fail at the next reconnect if the old credential has been revoked.", EV_UNKNOWN))
    return {"summary": _first(items, "No impact could be determined."), "items": items,
            "auto_propagates": {"env": False if env else None, "volume": True if vol else None,
                                "restart_required": bool(env or subpath or rec.get("immutable"))}}


def _update(rec, consumers, env, vol, es) -> Dict[str, Any]:
    items: List[Item] = []
    keys_env, keys_vol = _keys(consumers, "env"), _keys(consumers, "volume")
    if not consumers:
        items.append(_i("No consumers discovered. Compatibility impact cannot be determined from cluster state.", EV_UNKNOWN))
    if keys_env:
        items.append(_i("Keys referenced individually by env vars: %s. Removing or renaming any of them makes new pods fail "
                        "(CreateContainerConfigError) unless the reference is optional." % ", ".join(keys_env[:10])))
    if any(r["method"] == M_ENV_FROM for c in consumers for r in c["refs"]):
        items.append(_i("envFrom consumers import every key as an env var at pod start. Added keys appear only after a restart; "
                        "keys that are not valid env var names are skipped; a new key can shadow an existing variable."))
    if keys_vol:
        items.append(_i("Keys projected into files via items[]: %s. Removing them breaks the mounted path." % ", ".join(keys_vol[:10])))
    if vol:
        items.append(_i("Volume consumers see changed content within about 1-2 minutes. Applications with partial reads or "
                        "multi-file consistency requirements (cert + key pair) can observe a mixed state during the update.",
                        EV_INFERRED))
    if env:
        items.append(_i("Env consumers keep the old content until restart; a workload restart is required for the change to "
                        "take effect, and is the moment a bad update becomes visible."))
    items.append(_i("The Secret `type` field is immutable: changing the type requires delete and recreate (see deletion impact)."))
    if es:
        items.append(_i("Updating the Kubernetes Secret by hand is overwritten by the External Secrets Operator on the next "
                        "refresh. Change the source in the external store, or update the ExternalSecret definition."))
    if rec.get("category") == "tls_certificate":
        items.append(_i("TLS secret: tls.crt and tls.key must be updated together and match; a mismatch breaks the TLS "
                        "listeners of every consumer."))
    items.append(_i("Application-level compatibility (format, expected character set, token scope, client version) cannot "
                    "be assessed without knowing the value; validate in a non-production namespace first.", EV_UNKNOWN))
    return {"summary": _first(items, "No impact could be determined."), "items": items,
            "restart_required": bool(env), "reload_required": bool(vol)}


def _recommendations(rec, consumers, workloads, env, vol, pull, ing, ctl, es, gaps, exists) -> List[Item]:
    out: List[Item] = []
    ns_count = len(rec.get("consumer_namespaces", []))
    if workloads:
        kinds: Dict[str, int] = {}
        for c in workloads:
            kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
        desc = ", ".join("%d %s%s" % (n, k, "s" if n > 1 else "") for k, n in sorted(kinds.items()))
        out.append(_i("This secret is referenced by %s across %d namespace%s. Deletion could cause new pods to fail during "
                      "startup." % (desc, ns_count, "" if ns_count == 1 else "s")))
    if env:
        out.append(_i("This secret is injected through environment variables. Existing containers will not automatically "
                      "receive updated values. A workload restart may be required."))
    if vol:
        out.append(_i("This secret is mounted as a volume. Kubernetes can propagate updates to the volume, but application "
                      "reload behavior must be verified."))
    if pull:
        out.append(_i("Used as an imagePullSecret. Keep the old registry credential valid until every node has pulled with the "
                      "new one and new pods start successfully."))
    if ing:
        out.append(_i("Used by an Ingress. Verify the served certificate/auth behaviour on the affected hosts after any change.",
                      EV_INFERRED))
    if ctl:
        out.append(_i("Used as SecretStore credentials. Verify the store reports Ready and dependent ExternalSecrets sync "
                      "after any change."))
    if es:
        out.append(_i("This secret is managed by an ExternalSecret. Manual modification of the generated Kubernetes Secret "
                      "may be overwritten by the External Secrets Operator. Make changes in the external store."))
        if es["sync_status"] != "Synced" or (es.get("store") or {}).get("ready") == "False":
            reason = ": " + es["ready_reason"] if es.get("ready_reason") else ""
            out.append(_i("ExternalSecret synchronization is unhealthy (%s%s). Investigate before performing rotation or "
                          "deletion." % (es["sync_status"], reason)))
        if rec.get("externalsecret_conflict"):
            out.append(_i("Multiple ExternalSecrets target this secret (%s); they will fight over its content." %
                          ", ".join(rec["externalsecret_conflict"])))
        if (es.get("store") or {}).get("missing"):
            out.append(_i("The referenced %s '%s' was not found; the ExternalSecret cannot sync." %
                          (es["store_kind"], es["store_name"])))
    if rec.get("configmap_mentions"):
        out.append(_i("The secret name appears in ConfigMap(s) %s. This suggests application-level use (inferred, not "
                      "confirmed); check how the application resolves it." % ", ".join(rec["configmap_mentions"][:4]),
                      EV_INFERRED))
    inferred = [c for c in consumers if c["confidence"] != EV_CONFIRMED]
    if inferred:
        out.append(_i("%d dependency(ies) are inferred rather than confirmed (%s). Verify them before relying on this report." %
                      (len(inferred), _label(inferred, 3)), EV_INFERRED))
    if not consumers:
        out.append(_i("No direct workload references were found. Validate indirect application usage before deletion. "
                      "Absence of references is not proof that the secret is unused.", EV_UNKNOWN))
    if not exists:
        out.append(_i("The secret is referenced but missing. Restore it (or fix the ExternalSecret) before the next rollout."))
    if env and not any(c.get("reloader") for c in consumers):
        out.append(_i("No Stakater Reloader annotations were found on the consumers; plan an explicit rolling restart after "
                      "rotation.", EV_INFERRED))
    if gaps:
        out.append(_i("Discovery had gaps (%s). Consumers in unscanned resources are not shown." % "; ".join(gaps[:2]),
                      EV_UNKNOWN))
    out.append(_i("Application behaviour (reload on file change, connection pool handling, credential caching) is not "
                  "observable from cluster state and is unknown.", EV_UNKNOWN))
    return out


def _action(rec, risk, es) -> str:
    lvl = risk["level"]
    if not rec.get("exists", True):
        return "Restore the secret or fix the ExternalSecret/store before the next rollout; consumers cannot start new pods."
    if es and (es["sync_status"] != "Synced" or (es.get("store") or {}).get("ready") == "False"):
        return "Fix ExternalSecret/SecretStore synchronization first; do not rotate or delete until it is healthy."
    if lvl == "Critical":
        return ("Change only in a planned window: announce to owners of all listed consumers, keep the old credential valid, "
                "roll workloads one namespace at a time, verify health after each step, and keep a rollback path.")
    if lvl == "High":
        return ("Coordinate with the owning teams, perform a rolling restart after the change, and verify consumer health "
                "before revoking old values.")
    if lvl == "Medium":
        return "Notify the owners of the listed consumers, apply the change, restart/reload them, and verify they are healthy."
    if lvl == "Low":
        return "Low blast radius from discovered references; still confirm the consumers listed in this report before changing."
    return ("Impact cannot be determined from cluster state. Investigate ownership and indirect usage (application config, "
            "external systems, audit logs) before any change; do NOT delete on the basis of this report alone.")
