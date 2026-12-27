"""Work out how BNK is deployed, because some checks and advice only fit one mode."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Optional

from .logrules import component_of
from .model import Bundle, Resource, as_list, dig

HOST, DPU = "host", "dpu"
LICENSE_MODES = {"connected": "connected", "disconnected": "disconnected", "f5licenseproxy": "F5 License Proxy"}
FEATURES = ("firewallACL", "dynamicRouting", "pseudoCNI", "cgnat", "intrusionPrevention", "behavioralDoS",
            "policyEnforcement", "intelligentLB", "access", "ipsec")


@dataclass
class Mode:
    platform: Optional[str] = None  # host, dpu, or None when unknown
    platform_from: str = ""  # what it was read from
    layout: Optional[str] = None  # daemon-set or deployment
    installer: Optional[str] = None  # FLO or Helm
    product: Optional[str] = None  # BNK or CNF
    license: Optional[str] = None
    dpf: Optional[str] = None  # HostTrusted or ZeroTrust, when NVIDIA DPF manages the DPUs
    features: Optional[List[str]] = None

    def describe(self) -> str:
        parts = []
        if self.platform:
            where = "on DPUs" if self.platform == DPU else "on hosts"
            parts.append(f"{self.product or 'BNK'} {where} ({self.platform_from})")
        elif self.product:
            parts.append(self.product)
        if self.dpf:
            parts.append(f"NVIDIA DPF in {self.dpf} mode")
        if self.layout:
            parts.append(f"TMM in {self.layout} mode")
        if self.installer:
            parts.append(f"installed with {self.installer}")
        if self.license:
            parts.append(f"{LICENSE_MODES.get(self.license, self.license)} licensing")
        return ", ".join(parts)


def _same(values: List[Any]) -> Any:
    """The value that all instances share, or None."""
    return values[0] if values and all(v == values[0] for v in values) else None


def detect(bundle: Bundle) -> Mode:
    if bundle.mode is None:
        bundle.mode = _detect(bundle)
    return bundle.mode


def _detect(bundle: Bundle) -> Mode:
    mode = Mode()
    instances = bundle.of("CNEInstance")
    pods = {component_of(p.name) for p in bundle.of("Pod", "PodRow")}

    if bundle.platform:
        mode.platform, mode.platform_from = bundle.platform, "set with --mode"
    elif instances:
        enabled = _same([dig(c.raw, "spec", "dpu", "enabled") for c in instances])
        if isinstance(enabled, bool):
            mode.platform, mode.platform_from = (DPU if enabled else HOST), "from the CNEInstance"
    if mode.platform is None:
        nodes = bundle.of("Node")
        if any(str(k).startswith("nvidia.com/bf3_") for n in nodes for k in dig(n.raw, "status", "allocatable", default={})) \
                or any(str(n.labels.get("f5-tmm", "")).lower() == "true" for n in nodes):
            mode.platform, mode.platform_from = DPU, "from the nodes"
        elif any(n.labels.get("app") == "f5-tmm" for n in nodes):
            mode.platform, mode.platform_from = HOST, "from the node labels"
        elif instances and all(dig(c.raw, "spec", "dpu", "enabled") is None for c in instances):
            mode.platform, mode.platform_from = HOST, "the CNEInstance does not turn on dpu"  # false is the default

    if instances:
        whole = _same([c.spec.get("wholeCluster") is True for c in instances])
        mode.layout = None if whole is None else "daemon-set" if whole else "deployment"
        mode.product = _same([dig(c.raw, "spec", "product", "type") for c in instances])
        mode.dpf = _same([dig(c.raw, "spec", "dpu", "dpf", "mode") or ("HostTrusted" if dig(c.raw, "spec", "dpu", "dpf") else None)
                          for c in instances])
        mode.features = [f for f in FEATURES if any(feature_on(c, f) for c in instances)]
    else:
        kinds = {w.kind for w in bundle.of("DaemonSet", "Deployment") if component_of(w.name) == "tmm"}
        mode.layout = {"DaemonSet": "daemon-set", "Deployment": "deployment"}.get(kinds.pop()) if len(kinds) == 1 else None
    if instances or "flo" in pods:
        mode.installer = "FLO"
    elif {"controller", "cwc"} <= pods:
        mode.installer = "Helm"  # the operator is always there in an FLO install
    licenses = bundle.of("License")
    if licenses:
        mode.license = _same([str(r.spec.get("operationMode") or "connected") for r in licenses])
    return mode


def feature_on(instance: Resource, name: str) -> bool:
    return dig(instance.raw, "spec", name, "enabled") is True


def instance_for(bundle: Bundle, namespace: str) -> Optional[Resource]:
    """The CNEInstance which handles resources in this namespace, if that is certain."""
    found = bundle.of("CNEInstance")
    if len(found) == 1:
        return found[0]
    mine = [c for c in found if c.namespace == namespace or namespace in as_list(c.spec.get("watchNamespaces"))]
    return mine[0] if len(mine) == 1 else None
