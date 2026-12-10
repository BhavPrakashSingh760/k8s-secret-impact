"""Shared constants and data models.

Nothing in this package ever stores Kubernetes Secret *values*. The models only
carry names, key names, references and status information.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

TOOL_NAME = "k8s-secret-impact"
TOOL_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"

# --------------------------------------------------------------------------
# Consumption methods (how a consumer references a secret)
# --------------------------------------------------------------------------
M_ENV_KEY = "env_secretKeyRef"
M_ENV_FROM = "envFrom_secretRef"
M_VOLUME = "volume"
M_PROJECTED = "projected_volume"
M_VOLUME_PLUGIN = "volume_plugin_secretRef"
M_PULL = "image_pull_secret"
M_PULL_VIA_SA = "image_pull_secret_via_serviceaccount"
M_SA_PULL = "serviceaccount_imagePullSecrets"
M_SA_SECRET = "serviceaccount_secrets"
M_CSI_NODE = "csi_nodePublishSecretRef"
M_CSI_SYNCED = "csi_secret_store_synced"
M_INGRESS_TLS = "ingress_tls"
M_INGRESS_ANN = "ingress_annotation"
M_STORE_AUTH = "secretstore_auth"
M_ISSUER_AUTH = "issuer_auth"
M_CUSTOM = "custom_resource_ref"
M_CONFIGMAP = "configmap_mention"

METHOD_LABELS: Dict[str, str] = {
    M_ENV_KEY: "Env var (secretKeyRef)",
    M_ENV_FROM: "Env vars (envFrom.secretRef)",
    M_VOLUME: "Mounted volume",
    M_PROJECTED: "Projected volume",
    M_VOLUME_PLUGIN: "Volume plugin secretRef",
    M_PULL: "imagePullSecrets (pod spec)",
    M_PULL_VIA_SA: "imagePullSecrets (via ServiceAccount)",
    M_SA_PULL: "ServiceAccount imagePullSecrets",
    M_CSI_NODE: "CSI nodePublishSecretRef",
    M_CSI_SYNCED: "CSI Secret Store sync (secretObjects)",
    M_INGRESS_TLS: "Ingress TLS",
    M_INGRESS_ANN: "Ingress annotation",
    M_STORE_AUTH: "SecretStore credentials",
    M_ISSUER_AUTH: "Issuer credentials",
    M_CUSTOM: "Custom resource reference",
    M_CONFIGMAP: "Name found in ConfigMap",
}

# Delivery classes drive the rotation/deletion semantics.
DELIVERY_ENV = "env"
DELIVERY_VOLUME = "volume"
DELIVERY_PULL = "image_pull"
DELIVERY_CSI = "csi"
DELIVERY_INGRESS = "ingress"
DELIVERY_CONTROLLER = "controller"
DELIVERY_OTHER = "other"

METHOD_DELIVERY: Dict[str, str] = {
    M_ENV_KEY: DELIVERY_ENV,
    M_ENV_FROM: DELIVERY_ENV,
    M_VOLUME: DELIVERY_VOLUME,
    M_PROJECTED: DELIVERY_VOLUME,
    M_VOLUME_PLUGIN: DELIVERY_VOLUME,
    M_PULL: DELIVERY_PULL,
    M_PULL_VIA_SA: DELIVERY_PULL,
    M_SA_PULL: DELIVERY_PULL,
    M_SA_SECRET: DELIVERY_OTHER,
    M_CSI_NODE: DELIVERY_CSI,
    M_CSI_SYNCED: DELIVERY_CSI,
    M_INGRESS_TLS: DELIVERY_INGRESS,
    M_INGRESS_ANN: DELIVERY_INGRESS,
    M_STORE_AUTH: DELIVERY_CONTROLLER,
    M_ISSUER_AUTH: DELIVERY_CONTROLLER,
    M_CUSTOM: DELIVERY_OTHER,
    M_CONFIGMAP: DELIVERY_OTHER,
}

# --------------------------------------------------------------------------
# Workload run states
# --------------------------------------------------------------------------
ST_RUNNING = "running"
ST_SCHEDULED = "scheduled"          # CronJob that is not suspended
ST_NOT_READY = "not_ready"          # desired > 0 but nothing ready
ST_PENDING = "pending"
ST_SCALED_ZERO = "scaled_to_zero"
ST_SUSPENDED = "suspended"
ST_COMPLETED = "completed"
ST_FAILED = "failed"
ST_NO_PODS = "no_pods"
ST_NA = "n/a"                       # not a workload (Ingress, SA, ...)
ST_UNKNOWN = "unknown"

# States in which a consumer can start new pods / is expected to consume the secret.
ACTIVE_STATES = {ST_RUNNING, ST_SCHEDULED, ST_NOT_READY, ST_PENDING}

WORKLOAD_KINDS = ["Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Pod"]

# --------------------------------------------------------------------------
# Risk levels
# --------------------------------------------------------------------------
RISK_LEVELS = ["Critical", "High", "Medium", "Low", "Unknown"]
RISK_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Unknown": 0}

# Evidence classes used in every impact statement and recommendation
EV_CONFIRMED = "confirmed"
EV_INFERRED = "inferred"
EV_UNKNOWN = "unknown"


@dataclass(frozen=True)
class SecretRef:
    """A reference from a consumer to a Secret (never contains values)."""

    secret_name: str
    secret_namespace: str          # "" => namespace not stated (cluster-scoped consumer)
    method: str
    container: str = ""
    container_type: str = "pod"    # pod | container | init_container | ephemeral_container
    key: str = ""
    mount_path: str = ""
    sub_path: bool = False
    optional: bool = False
    directness: str = "direct"     # direct | indirect
    confidence: str = EV_CONFIRMED  # confirmed | inferred
    via: str = ""                  # e.g. "ServiceAccount/default"
    env_name: str = ""             # env var NAME for secretKeyRef (never a value)

    def to_dict(self) -> Dict[str, object]:
        return {
            "method": self.method,
            "method_label": METHOD_LABELS.get(self.method, self.method),
            "delivery": METHOD_DELIVERY.get(self.method, DELIVERY_OTHER),
            "container": self.container,
            "container_type": self.container_type,
            "key": self.key,
            "mount_path": self.mount_path,
            "sub_path": self.sub_path,
            "optional": self.optional,
            "directness": self.directness,
            "confidence": self.confidence,
            "via": self.via,
            "env_name": self.env_name,
        }


@dataclass
class Consumer:
    """Anything that references secrets: workloads and non-workload resources."""

    kind: str
    namespace: str
    name: str
    is_workload: bool = True
    api_version: str = ""
    state: str = ST_UNKNOWN
    desired: Optional[int] = None
    ready: Optional[int] = None
    labels: Dict[str, str] = field(default_factory=dict)       # pod template labels
    service_account: str = ""
    owner: str = ""                                            # controller owner "Kind/name"
    owner_kind: str = ""
    owner_name: str = ""
    managed_by: List[str] = field(default_factory=list)
    refs: List[SecretRef] = field(default_factory=list)
    spc_mounts: List[Dict[str, str]] = field(default_factory=list)
    configmaps: List[str] = field(default_factory=list)
    backend_services: List[str] = field(default_factory=list)  # Ingress -> Service
    child_active: bool = False                                 # CronJob with an active Job
    application: str = ""                                      # app.kubernetes.io/part-of|name|app label
    reloader: str = ""                                         # "" | "auto" | "explicit" (Stakater Reloader)
    reloader_secrets: List[str] = field(default_factory=list)
    scope: str = "namespaced"                                  # namespaced | cluster
    hosts: List[str] = field(default_factory=list)             # Ingress hosts
    selector: Dict[str, str] = field(default_factory=dict)     # Service selector

    @property
    def key(self):
        return (self.kind, self.namespace, self.name)
