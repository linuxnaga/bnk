"""Licensing, F5 custom resources and Gateway API."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from typing import Any, Dict, Iterator, List, Tuple

from ..logrules import CWC_LOG_DOC, DOCS, INSTALL_DOC, LICENSE_DOC
from ..model import CRITICAL, WARNING, Bundle, Finding, Resource, as_int, as_list, clean, dicts, dig
from . import NotEnoughData, check
from .workloads import component_of, pods

VLAN_DOC = DOCS + "reference/api-reference/configuration/bnk-gateway/f5spkvlan.html"
EGRESS_DOC = DOCS + "reference/api-reference/configuration/bnk-gateway/f5spkegress.html"
LICENSE_DAYS = 30
ROUTES = ("HTTPRoute", "GRPCRoute", "L4Route")


def _find_key(value: Any, names: Tuple[str, ...], depth: int = 0) -> str:
    if depth > 5 or not isinstance(value, dict):
        return ""
    for key, inner in value.items():
        if str(key).lower() in names and isinstance(inner, str):
            return inner
    for inner in value.values():
        found = _find_key(inner, names, depth + 1)
        if found:
            return found
    return ""


def license_active(r: Resource) -> bool:
    return _find_key(r.status, ("state",)).lower() == "active" or any(
        c.get("type") == "LicenseActive" and c.get("status") == "True" for c in dicts(r.status.get("conditions")))


@check("LIC001", "The cluster is licensed", "License")
def license_resource(bundle: Bundle) -> Iterator[Finding]:
    for r in bundle.of("License"):
        if r.group != "k8s.f5net.com" and r.group:
            continue
        state = _find_key(r.status, ("state",))
        if license_active(r):
            continue
        evidence = [f"state: {clean(state) or 'not reported'}"]
        evidence += [clean(f"{c.get('type')}={c.get('status')} {c.get('reason', '')}: {c.get('message', '')}")
                     for c in dicts(r.status.get("conditions"))]
        fix = "TMM stays in standby until the license is Active. " + {
            "disconnected": "In disconnected mode, download the report from CWC, submit it to F5, and post the receipt. "
                            "Telemetry reports are due every month.",
            "f5licenseproxy": "Check that the CWC pod can reach the F5 License Proxy, and that its CA path is correct.",
        }.get(str(r.spec.get("operationMode")), "Check outbound access and proxy settings for the CWC pod, which contacts "
              "F5 directly in connected mode.")
        yield Finding("LIC001", CRITICAL, "The License is not active", r.ref, evidence, fix.strip(), [r.source], LICENSE_DOC,
                      topic="license", resource=r)


@check("LIC002", "The license status reported by CWC")
def license_status(bundle: Bundle) -> Iterator[Finding]:
    if not bundle.license_status:
        raise NotEnoughData("no CWC license status in the bundle")
    for source, doc in bundle.license_status:
        parts = [doc.get(k) for k in ("Status", "SwitchLicenseStatus", "InitialRegistrationStatus")] + [doc]
        parts = [p for p in parts if isinstance(p, dict)]
        status: Dict[str, Any] = next((p["LicenseStatus"] for p in parts if dig(p, "LicenseStatus", "State")), {})
        details: Dict[str, Any] = next((p["LicenseDetails"] for p in parts if isinstance(p.get("LicenseDetails"), dict)), {})
        state = str(status.get("State") or "")
        error = status.get("Error") or status.get("ErrString")
        if state and state.lower() != "active" or error:
            action = status.get("SuggestedAction") or status.get("OperatorAction")
            yield Finding("LIC002", CRITICAL, "CWC reports a license problem", "CWC license status",
                          [f"state: {clean(state)}"] + ([f"error: {clean(error)}"] if error else []),
                          clean(action) if action else "Check the CWC log for the cause.", [source], CWC_LOG_DOC,
                          topic="license-status")
        days = details.get("LicenseExpiryInDays")
        if days is not None and str(days).lstrip("-").isdigit() and int(days) < LICENSE_DAYS:
            left = int(days)
            yield Finding("LIC002", CRITICAL if left <= 0 else WARNING,
                          "The license has expired" if left <= 0 else "The license expires soon", "CWC license status",
                          [f"{left} days left, expiry date {clean(details.get('LicenseExpiryDate', '?'))}"],
                          "Renew the subscription in MyF5 and update the License resource.", [source], LICENSE_DOC,
                          topic="license-status")


# Only conditions where False means trouble. Others, such as Conflicted, are the reverse.
_GOOD = {"Accepted", "Reconciled", "Available", "Programmed", "Ready", "ResolvedRefs"}
_ADVICE = {
    "Accepted": "The resource was rejected. Correct it as the message says.",
    "Reconciled": "The operator is waiting, usually for a missing CRD or Secret. Check the lifecycle operator's log.",
    "Available": "One of its pods is unhealthy. See the pod findings.",
    "Programmed": "The configuration did not reach TMM. Check that TMM runs, that the cluster is licensed, and the "
                  "CNE controller's log.",
    "Ready": "Check the CNE controller's log for this resource.",
    "ResolvedRefs": "It refers to a Service, Secret or other object that is missing, or is in another namespace with "
                    "no ReferenceGrant.",
}


def is_f5(r: Resource) -> bool:
    return r.group.endswith(("f5net.com", "k8s.f5.com")) or r.kind.startswith(("F5", "Bnk", "CNE"))


def _conditions(r: Resource) -> Iterator[Tuple[str, Dict[str, Any]]]:
    for c in dicts(r.status.get("conditions")):
        yield "", c
    for listener in dicts(r.status.get("listeners")):
        for c in dicts(listener.get("conditions")):
            yield f"listener {listener.get('name')}", c
    for parent in dicts(r.status.get("parents")):
        for c in dicts(parent.get("conditions")):
            yield f"parent {dig(parent, 'parentRef', 'name')}", c


@check("CRS001", "F5 and Gateway API resources are accepted and programmed")
def conditions(bundle: Bundle) -> Iterator[Finding]:
    chosen = [r for r in bundle.resources if (is_f5(r) or r.group == "gateway.networking.k8s.io") and r.kind != "License"]
    if not chosen:
        raise NotEnoughData("no F5 or Gateway API resources in the bundle")
    for r in chosen:
        bad = [(where, c) for where, c in _conditions(r) if c.get("type") in _GOOD and c.get("status") != "True"]
        if bad:
            kinds = list(dict.fromkeys(str(c.get("type")) for _, c in bad))
            yield Finding("CRS001", CRITICAL if any(c.get("status") == "False" for _, c in bad) else WARNING,
                          f"{r.kind} is not {' or '.join(kinds)}", r.ref,
                          [clean(f"{where + ': ' if where else ''}{c.get('type')}={c.get('status')} "
                                 f"{c.get('reason', '')}: {c.get('message', '')}") for where, c in bad],
                          _ADVICE[kinds[0]], [r.source], INSTALL_DOC,
                          topic="condition-" + kinds[0].lower(), resource=r)
        # Older releases report one status and message instead of conditions.
        elif is_f5(r) and str(r.status.get("status", "")).upper() in ("ERROR", "FAILED", "FAILURE"):
            yield Finding("CRS001", CRITICAL, f"{r.kind} was not applied", r.ref,
                          [clean(f"{r.status.get('status')}: {r.status.get('message', '')}")],
                          "Check the CNE controller's log for this resource.", [r.source], VLAN_DOC,
                          topic="condition-programmed", resource=r)


@check("VLN001", "VLAN settings are consistent", "F5SPKVlan")
def vlans(bundle: Bundle) -> Iterator[Finding]:
    vlans = bundle.of("F5SPKVlan")
    owners: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    replicas: Dict[str, int] = defaultdict(int)
    for p in pods(bundle):
        if component_of(p.name) == "tmm" and p.status.get("phase") in ("Running", "Pending"):
            replicas[p.namespace] += 1
    for v in vlans:
        for field, bits in (("selfip_v4s", 32), ("selfip_v6s", 128)):
            ips = [str(i) for i in as_list(v.spec.get(field))]
            for ip in ips:
                try:
                    owners[(v.namespace, str(ipaddress.ip_address(ip)))].append(v.name)
                except ValueError:
                    yield Finding("VLN001", CRITICAL, "VLAN self IP is not a valid address", v.ref,
                                  [clean(f"{field}: {ip}")], "Use a plain address. The prefix length goes in its own field.",
                                  [v.source], VLAN_DOC,
                                  topic="vlan", resource=v)
            if ips and len(set(ips)) < replicas[v.namespace]:
                yield Finding("VLN001", WARNING, "VLAN has fewer self IPs than TMM pods", v.ref,
                              [f"{field} has {len(set(ips))} addresses, {replicas[v.namespace]} TMM pods in the namespace"],
                              "The extra TMM pods stay in standby and carry no traffic, because each needs its own self IP on "
                              "every VLAN. Add addresses if they should be active.", [v.source], VLAN_DOC,
                              topic="vlan", resource=v)
        active, interfaces = v.spec.get("active_interface"), as_list(v.spec.get("interfaces"))
        if active and interfaces and active not in interfaces:
            yield Finding("VLN001", CRITICAL, "VLAN's active interface is not one of its interfaces", v.ref,
                          [clean(f"active_interface: {active}; interfaces: {', '.join(map(str, interfaces))}")],
                          "Name one of the listed interfaces.", [v.source], VLAN_DOC, topic="vlan", resource=v)
        if v.spec.get("trunk_hash") == "static" and len(interfaces) != 2:
            yield Finding("VLN001", CRITICAL, "Static VLAN bonding needs two interfaces", v.ref, [f"{len(interfaces)} interfaces"],
                          "List exactly two interfaces when trunk_hash is static.", [v.source], VLAN_DOC, topic="vlan", resource=v)
        mtu = v.spec.get("mtu")
        if mtu is not None and not 576 <= as_int(mtu) <= 9198:
            yield Finding("VLN001", CRITICAL, "VLAN MTU is out of range", v.ref, [f"mtu: {clean(mtu)}"],
                          "Use a value from 576 to 9198.", [v.source], VLAN_DOC,
                          topic="vlan", resource=v)
        elif mtu is not None and as_int(mtu) < 1280 and v.spec.get("selfip_v6s"):
            yield Finding("VLN001", CRITICAL, "VLAN MTU is too small for IPv6", v.ref, [f"mtu: {clean(mtu)}"],
                          "Use at least 1280 when the VLAN has IPv6 self IPs.", [v.source], VLAN_DOC,
                          topic="vlan", resource=v)
    for (namespace, ip), names in sorted(owners.items()):
        if len(names) > 1:
            yield Finding("VLN001", CRITICAL, "Self IP is used more than once", f"{namespace}/{ip}",
                          ["in VLANs: " + ", ".join(names)], "Give every self IP to one VLAN and one TMM pod only.",
                          [], VLAN_DOC)
    by_ns: Dict[str, List[Resource]] = defaultdict(list)
    for v in vlans:
        by_ns[v.namespace].append(v)
    for namespace, group in sorted(by_ns.items()):
        if len({as_int(v.spec.get("mtu", 1500)) for v in group}) > 1:
            yield Finding("VLN001", WARNING, "VLANs have different MTUs", f"namespace {namespace}",
                          [f"{v.name}: {clean(v.spec.get('mtu', '1500 (default)'))}" for v in group],
                          "This can be deliberate. If large transfers stall, compare the MTU on the host, the switch "
                          "and each VLAN.", sorted({v.source for v in group}), INSTALL_DOC)
        internal = [v.name for v in group if v.spec.get("internal") is True]
        if len(internal) > 1:
            yield Finding("VLN001", WARNING, "More than one VLAN is marked internal", f"namespace {namespace}",
                          [", ".join(internal)], "Set internal: true on one VLAN only.", [], VLAN_DOC)


@check("EGR001", "Egress SNAT pools exist", "F5SPKEgress")
def egress(bundle: Bundle) -> Iterator[Finding]:
    pools = {str(p.spec.get("name") or p.name): p for p in bundle.of("F5SPKSnatpool")}
    if not pools and any(e.spec.get("egressSnatpool") for e in bundle.of("F5SPKEgress")):
        raise NotEnoughData("no F5SPKSnatpool data in the bundle")
    for e in bundle.of("F5SPKEgress"):
        name = e.spec.get("egressSnatpool")
        if name and name not in pools:
            meta = next((p for p in pools.values() if p.name == name), None)
            fix = "Create the SNAT pool, or correct the name."
            if meta:
                fix = (f"Use the pool's spec.name, which is {clean(meta.spec.get('name'))}, and not its metadata.name.")
            yield Finding("EGR001", CRITICAL, "Egress refers to a SNAT pool that does not exist", e.ref,
                          [clean(f"egressSnatpool: {name}; pools: {', '.join(sorted(pools))}")], fix, [e.source], EGRESS_DOC,
                          topic="snatpool-missing", resource=e)
    for p in pools.values():
        count = sum(1 for t in pods(bundle) if component_of(t.name) == "tmm" and t.namespace == p.namespace)
        lists = as_list(p.spec.get("addressList"))
        if p.spec.get("sharedSnatAddressEnabled") is True:
            continue  # all TMM pods share one list
        if lists and len(lists) < count:
            yield Finding("EGR001", WARNING, "SNAT pool has fewer address lists than TMM pods", p.ref,
                          [f"{len(lists)} lists, {count} TMM pods"],
                          "Each TMM pod uses its own list, so some pods cannot translate egress traffic. Add lists.",
                          [p.source], EGRESS_DOC)


@check("GWY001", "Gateways and routes refer to objects that exist", "Gateway", *ROUTES)
def references(bundle: Bundle) -> Iterator[Finding]:
    """Only reports a missing object when the bundle has others of its kind in that
    namespace, because a qkview can be limited to some namespaces."""
    classes = {c.name for c in bundle.of("GatewayClass")}
    for g in bundle.of("Gateway"):
        if g.group not in ("gateway.networking.k8s.io", ""):
            continue  # Istio has a Gateway kind too
        name = g.spec.get("gatewayClassName")
        if classes and name not in classes:
            yield Finding("GWY001", CRITICAL, "Gateway names a class that does not exist", g.ref,
                          [clean(f"gatewayClassName: {name}; found: {', '.join(sorted(classes))}")],
                          "Correct the name, or create the GatewayClass.", [g.source],
                          topic="gateway-class", resource=g)
    seen_ns = {(r.kind, r.namespace) for r in bundle.of("Gateway", "Service")}
    backends = _ready_backends(bundle)
    for route in bundle.of(*ROUTES):
        for p in dicts(route.spec.get("parentRefs")):
            ns = str(p.get("namespace") or route.namespace)
            if p.get("kind", "Gateway") == "Gateway" and ("Gateway", ns) in seen_ns \
                    and not bundle.find("Gateway", ns, str(p.get("name"))):
                yield Finding("GWY001", CRITICAL, "Route refers to a Gateway that does not exist", route.ref,
                              [clean(f"parentRef: {ns}/{p.get('name')}")], "Correct parentRefs, or create the Gateway.",
                              [route.source],
                              topic="route-parent", resource=route)
        refs = {(str(b.get("namespace") or route.namespace), str(b.get("name")))
                for rule in dicts(route.spec.get("rules")) for b in dicts(rule.get("backendRefs"))
                if b.get("kind", "Service") == "Service"}
        for ns, name in sorted(refs):
            if ("Service", ns) not in seen_ns:
                continue
            if not bundle.find("Service", ns, name):
                yield Finding("GWY001", CRITICAL, "Route sends traffic to a Service that does not exist", route.ref,
                              [clean(f"backendRef: {ns}/{name}")], "Correct backendRefs, or create the Service.",
                              [route.source],
                              topic="route-backend", resource=route)
            elif backends.get((ns, name)) is False:
                yield Finding("GWY001", CRITICAL, "Route sends traffic to a Service with no ready endpoints", route.ref,
                              [clean(f"backendRef: {ns}/{name}")],
                              "Check that the Service's selector matches its pods and that the pods are Ready.",
                              [route.source],
                              topic="route-backend", resource=route)


def _ready_backends(bundle: Bundle) -> Dict[Tuple[str, str], bool]:
    ready: Dict[Tuple[str, str], bool] = defaultdict(bool)
    for e in bundle.of("Endpoints"):
        ready[(e.namespace, e.name)] |= any(s.get("addresses") for s in dicts(e.raw.get("subsets")))
    for s in bundle.of("EndpointSlice"):
        service = str(s.labels.get("kubernetes.io/service-name") or "")
        # A null "ready" means unknown, which consumers treat as ready.
        ready[(s.namespace, service)] |= any(
            dig(e, "conditions", "ready") is not False and e.get("addresses") for e in dicts(s.raw.get("endpoints")))
    return dict(ready)
