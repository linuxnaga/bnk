"""Settings which depend on how BNK is deployed."""

from __future__ import annotations

from typing import Iterator, List

from ..logrules import DOCS
from ..model import CRITICAL, INFO, WARNING, Bundle, Finding, as_list, clean, dig
from ..modes import DPU, detect, feature_on, instance_for
from . import NotEnoughData, check
from .refs import Refs
from .workloads import component_of, pods

API = DOCS + "reference/api-reference/"
INSTANCE_DOC = API + "installation-and-licensing/cneinstance.html"
LICENSE_API_DOC = API + "installation-and-licensing/license.html"
ZEBOS_DOC = DOCS + "how-tos/spk-zebos-config.html"
DPU_DOC = DOCS + "install/bnk-dpu-self-managed-flo/install/install-a-cne-instance-using-flo.html"


@check("MOD001", "CNEInstance settings fit together", "CNEInstance")
def instance_settings(bundle: Bundle) -> Iterator[Finding]:
    for c in bundle.of("CNEInstance"):
        r = Refs(bundle, "MOD001", c, INSTANCE_DOC)
        product, gateway = dig(c.raw, "spec", "product", "type"), dig(c.raw, "spec", "product", "gatewayAPI") is True
        whole, watch = c.spec.get("wholeCluster") is True, [w for w in as_list(c.spec.get("watchNamespaces")) if w]
        if whole and watch:
            r.bad(f"wholeCluster is true and watchNamespaces has {len(watch)} entries",
                  "Remove watchNamespaces when wholeCluster is true.")
        if product == "BNK" and gateway and not whole and watch != ["All"]:
            r.bad("gatewayAPI is true, but wholeCluster is not true and watchNamespaces is not [All]",
                  "With the Gateway API, set wholeCluster: true or watchNamespaces: [All].")
        if product == "CNF" and (gateway or whole):
            r.bad("product type CNF is used with " + ("gatewayAPI" if gateway else "wholeCluster"),
                  "Turn off gatewayAPI and wholeCluster for CNF.")
        yield from r.findings()

        dpu = dig(c.raw, "spec", "dpu", "enabled") is True
        if dpu and not whole:
            yield Finding("MOD001", WARNING, "DPU install is not in daemon-set mode", c.ref, ["dpu.enabled: true, wholeCluster: false"],
                          "F5's DPU install uses wholeCluster: true, which runs one TMM on each labelled DPU node.",
                          [c.source], DPU_DOC, topic="mode", resource=c)
        if "tmmReplicas" in c.spec and (dpu or whole):
            yield Finding("MOD001", INFO, "tmmReplicas has no effect in this mode", c.ref, [clean(f"tmmReplicas: {c.spec['tmmReplicas']}")],
                          "The number of TMM pods follows the labelled nodes when wholeCluster or dpu is on.",
                          [c.source], INSTANCE_DOC, topic="mode", resource=c)
        if dig(c.raw, "spec", "advanced", "maintenanceMode", "enabled") is True:
            yield Finding("MOD001", WARNING, "Maintenance mode is on", c.ref, ["advanced.maintenanceMode.enabled: true"],
                          "The lifecycle operator ignores changes to this CNEInstance and does not repair its components. "
                          "Turn it off when the maintenance is done.", [c.source], INSTANCE_DOC, topic="maintenance", resource=c)
        if dig(c.raw, "spec", "advanced", "demoMode", "enabled") is True:
            yield Finding("MOD001", WARNING, "Demo mode is on", c.ref, ["advanced.demoMode.enabled: true"],
                          "Demo mode forces the Tiny size and relaxes the DPU requirements. Turn it off for real traffic.",
                          [c.source], INSTANCE_DOC, topic="mode", resource=c)
    found = bundle.of("CNEInstance")
    if len(found) > 1 and any(dig(c.raw, "spec", "dpu", "enabled") is True for c in found):
        yield Finding("MOD001", WARNING, "DPU cluster has more than one CNEInstance", f"{len(found)} instances",
                      [c.ref for c in found], "F5 says to install only one CNEInstance in a cluster that uses DPUs.",
                      [], DPU_DOC, topic="mode")


@check("MOD002", "TMM runs on the right nodes for a DPU install", "Pod")
def placement(bundle: Bundle) -> Iterator[Finding]:
    if detect(bundle).platform != DPU:
        raise NotEnoughData("this only applies to DPU installs")
    arch = {n.name: str(dig(n.raw, "status", "nodeInfo", "architecture", default="")) for n in bundle.of("Node")}
    if not any(arch.values()):
        raise NotEnoughData("no node architecture in the bundle")
    for p in pods(bundle):
        where = str(p.spec.get("nodeName") or "")
        if component_of(p.name) == "tmm" and arch.get(where) == "amd64":
            yield Finding("MOD002", CRITICAL, "TMM runs on a host and not on a DPU", p.ref,
                          [clean(f"node {where} is amd64, and BlueField DPUs are arm64")],
                          "Remove the TMM label from the host node, and label the DPU nodes.", [p.source], DPU_DOC,
                          topic="mode", resource=p)


@check("NAD001", "Network attachments of TMM exist", "CNEInstance")
def attachments(bundle: Bundle) -> Iterator[Finding]:
    from .platform import quantity, tmm_nodes  # here, because platform reads the mode as well

    offered = {str(k) for n in tmm_nodes(bundle) for k, v in dig(n.raw, "status", "allocatable", default={}).items() if quantity(v)}
    for c in bundle.of("CNEInstance"):
        r = Refs(bundle, "NAD001", c, INSTANCE_DOC)
        for name in as_list(c.spec.get("networkAttachments")):
            space, _, short = str(name).rpartition("/")
            nad = r.need("NetworkAttachmentDefinition", short, "networkAttachments", space or None, only_if_sure=True)
            wanted = dig(nad.raw, "metadata", "annotations", "k8s.v1.cni.cncf.io/resourceName") if nad else None
            if wanted and offered and wanted not in offered:
                yield Finding("NAD001", CRITICAL, "No TMM node offers the device of a network attachment", nad.ref,
                              [clean(f"it needs {wanted}, and no TMM node has one to allocate")],
                              "Check the SR-IOV device plugin's configuration (sriovdp-config in kube-system) and its log.",
                              [nad.source], DOCS + "install/bnk-dpu-self-managed-flo/prepare-your-computer-and-cluster/"
                              "configure-the-sriov-network-device-plugin.html", topic="sriov", resource=nad)
        for f in r.findings():
            f.topic = "attachment"
            yield f


# F5 documents these switches, but not what happens to the resources while one is off. So this is a warning.
_NEEDS_FEATURE = (
    ("firewallACL", ("F5BigFwPolicy", "F5BigFwRulelist"), "firewall policies"),
    ("dynamicRouting", ("GlobalRoutingConfig", "RoutingConfig"), "BGP routing"),
)


@check("MOD003", "Features in use are turned on", "CNEInstance")
def features(bundle: Bundle) -> Iterator[Finding]:
    for feature, kinds, what in _NEEDS_FEATURE:
        off: List[str] = []
        first = None
        for r in bundle.of(*kinds):
            instance = instance_for(bundle, r.namespace)
            if instance and not feature_on(instance, feature):
                off.append(r.ref)
                first = first or instance
        if first:
            yield Finding("MOD003", WARNING, f"{feature} is off, but {what} are configured" if what.endswith("s") else
                          f"{feature} is off, but {what} is configured", first.ref, off[:5],
                          f"These resources probably have no effect until {feature}.enabled is true in the CNEInstance. Turn it on, "
                          "or remove them.",
                          [first.source], INSTANCE_DOC, topic="feature-" + feature, resource=first)
    for c in bundle.of("CNEInstance"):
        name = "f5-tmm-dynamic-routing-template"
        if feature_on(c, "dynamicRouting") and not bundle.of("GlobalRoutingConfig") \
                and bundle.collected("ConfigMap", c.namespace) and not bundle.find("ConfigMap", c.namespace, name):
            yield Finding("MOD003", WARNING, "Dynamic routing is on, but BGP has no configuration", c.ref,
                          [f"no ConfigMap {name} in the namespace, and no GlobalRoutingConfig"],
                          "Create the ConfigMap with a ZebOS.conf key, use a GlobalRoutingConfig, or turn dynamicRouting off.",
                          [c.source], ZEBOS_DOC, topic="mode", resource=c)


_PROXY = ("teemCertUrl", "teemEntitlementUrl", "teemInitialConfigUrl", "licenseProxyServerRootCaPath")


@check("LIC003", "License settings fit the licensing mode", "License")
def license_mode(bundle: Bundle) -> Iterator[Finding]:
    for r in bundle.of("License"):
        if r.group not in ("k8s.f5net.com", ""):
            continue
        refs = Refs(bundle, "LIC003", r, LICENSE_API_DOC)
        mode = r.spec.get("operationMode") or "connected"
        if mode not in ("connected", "disconnected", "f5licenseproxy"):
            refs.bad(f"operationMode: {mode}", "Use connected, disconnected or f5licenseproxy.")
        if mode == "f5licenseproxy" and any(not r.spec.get(k) for k in _PROXY):
            refs.bad("not set: " + ", ".join(k for k in _PROXY if not r.spec.get(k)),
                     "License Proxy mode needs all four of these fields.")
        refs.need("ConfigMap", dig(r.raw, "spec", "jwksConfigMapRef", "name"), "jwksConfigMapRef", only_if_sure=True)
        for f in refs.findings():
            f.topic = "license-settings"
            yield f
