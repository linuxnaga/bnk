"""BGP, VRF, VXLAN, static routes, egress and the Infra resource."""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from typing import Any, Dict, Iterator, List, Optional, Tuple

from ..logrules import DOCS
from ..model import CRITICAL, WARNING, Bundle, Finding, Resource, as_int, as_list, clean, dicts, dig
from . import check
from .refs import Refs

GATEWAY_API = DOCS + "reference/api-reference/configuration/bnk-gateway/"
BGP_DOC = DOCS + "how-tos/border-gateway-protocol/troubleshooting-BGP-routing.html"


def _name(value: Any) -> Any:
    """Some references are a name, and others an object with a name."""
    return value.get("name") if isinstance(value, dict) else value


def _neighbors(r: Refs, neighbors: List[Dict[str, Any]], where: str, always_as: bool) -> None:
    for i, n in enumerate(neighbors, 1):
        ip, interface = n.get("ip"), n.get("interface")
        if ip and interface and not always_as:
            r.bad(f"{where} {i} has both ip and interface", "Give a neighbor either ip or interface.")
        if not ip and not interface:
            r.bad(f"{where} {i} has neither ip nor interface", "Give a neighbor either ip or interface.")
        if not n.get("remoteAs") and (ip or always_as):
            r.bad(f"{where} {i} has no remoteAs", "Add remoteAs to the neighbor.")
    for s in dicts(r.owner.spec.get("neighborSecrets")):
        r.need("Secret", dig(s, "secretRef", "name"), "neighborSecrets", only_if_sure=True)


@check("BGP001", "BGP routing is configured correctly", "GlobalRoutingConfig", "RoutingConfig")
def bgp(bundle: Bundle) -> Iterator[Finding]:
    overlay = [r for r in bundle.of("GlobalRoutingConfig", "RoutingConfig") if r.spec.get("vxlanRef")]
    for g in bundle.of("GlobalRoutingConfig"):
        r = Refs(bundle, "BGP001", g, BGP_DOC)
        settings = g.spec.get("bgp") if isinstance(g.spec.get("bgp"), dict) else {}
        start, end = settings.get("startASN"), settings.get("endASN")
        if not start:
            r.bad("bgp.startASN is not set", "Set startASN.")
        elif end is not None and as_int(end) < as_int(start):
            r.bad(f"endASN {end} is below startASN {start}", "Set endASN to startASN or higher.")
        if not settings.get("routerIdSource") and not (settings.get("routerIdSubnet") and settings.get("routerIdPrefix")):
            r.bad("no source for the router ID", "Set routerIdSource, or routerIdSubnet together with routerIdPrefix.")
        neighbors = dicts(settings.get("neighbors"))
        _neighbors(r, neighbors, "neighbor", always_as=False)
        r.need("RoutingTemplate", _name(g.spec.get("templateRef")), "templateRef")
        r.need("Vxlan", _name(g.spec.get("vxlanRef")), "vxlanRef")
        nodes = {n.name for n in bundle.of("Node")}
        for group in dicts(settings.get("peerGroups")):
            for peer in dicts(group.get("nodePeers")):
                if nodes and peer.get("nodeName") not in nodes:
                    r.missing.append(clean(f"peerGroups names Node {peer.get('nodeName')}"))
        yield from r.findings()
        if overlay and neighbors and not any("l2vpn-evpn" in str(f) for n in neighbors for f in as_list(n.get("families"))):
            yield Finding("BGP001", WARNING, "VXLAN is used with BGP, but no neighbor exchanges EVPN routes", g.ref,
                          ["no neighbor has l2vpn-evpn in its families"],
                          "Add l2vpn-evpn to the families of the neighbors that carry the overlay. The resource must be "
                          "deleted and created again to change it.", [g.source], BGP_DOC, topic="reference", resource=g)
    for c in bundle.of("RoutingConfig"):
        r = Refs(bundle, "BGP001", c, BGP_DOC)
        vxlan, vrf = _name(c.spec.get("vxlanRef")), _name(c.spec.get("vrf"))
        if bool(vxlan) == bool(vrf):
            r.bad("both vxlanRef and vrf are set" if vxlan else "neither vxlanRef nor vrf is set", "Set exactly one of vxlanRef and vrf.")
        _neighbors(r, dicts(c.spec.get("neighbors")), "neighbor", always_as=True)
        r.need("RoutingTemplate", _name(c.spec.get("templateRef")), "templateRef")
        r.need("Vxlan", vxlan, "vxlanRef")
        r.need("Vrf", vrf, "vrf")
        yield from r.findings()
        if not bundle.of("GlobalRoutingConfig"):
            yield Finding("BGP001", WARNING, "Tenant routing has no GlobalRoutingConfig", c.ref,
                          ["no GlobalRoutingConfig in the qkview"],
                          "A RoutingConfig is only used after a GlobalRoutingConfig succeeds. Deleting the global one also "
                          "deletes the tenant ones, so create both again.", [c.source], BGP_DOC, topic="reference", resource=c)


@check("VRF001", "VRFs and VXLANs are configured correctly", "Vrf", "Vxlan", "F5SPKVlan", "F5SPKStaticRoute")
def vrfs(bundle: Bundle) -> Iterator[Finding]:
    for v in bundle.of("Vrf"):
        r = Refs(bundle, "VRF001", v, BGP_DOC)
        if len(v.name) > 15:
            r.bad(f"the name has {len(v.name)} characters", "Use a VRF name of 15 characters or fewer.")
        for other in as_list(v.spec.get("interconnectVrf")):
            if other == v.name:
                r.bad("interconnectVrf names the VRF itself", "Remove the VRF's own name from interconnectVrf.")
            else:
                r.need("Vrf", other, "interconnectVrf")
        yield from r.findings()
    for user in bundle.of("F5SPKVlan", "F5SPKStaticRoute", "F5SPKSnatpool"):
        r = Refs(bundle, "VRF001", user, BGP_DOC)
        r.need("Vrf", user.spec.get("vrf"), "vrf")
        yield from r.findings()
    vnis = Counter(as_int(x.spec.get("vni")) for x in bundle.of("Vxlan"))
    for x in bundle.of("Vxlan"):
        r = Refs(bundle, "VRF001", x, GATEWAY_API + "vxlan.html")
        r.need("F5SPKVlan", x.spec.get("vlan"), "vlan")
        r.need("Vrf", x.spec.get("vrf"), "vrf")
        vni = as_int(x.spec.get("vni"))
        if vni and vnis[vni] > 1:
            r.bad(f"vni {vni} is used by {vnis[vni]} Vxlan resources", "Give every Vxlan its own vni.")
        yield from r.findings()
    evpn = [x for x in bundle.of("Vxlan") if x.spec.get("evpn") is True]
    if len(evpn) > 1:
        yield Finding("VRF001", CRITICAL, "More than one Vxlan is marked for EVPN", f"{len(evpn)} Vxlan resources",
                      [x.ref for x in evpn], "Set evpn: true on one Vxlan only.", [], GATEWAY_API + "vxlan.html", topic="vlan")


def _subnets(bundle: Bundle) -> List[Any]:
    out = []
    for v in bundle.of("F5SPKVlan"):
        for ips, length, default in (("selfip_v4s", "prefixlen_v4", 24), ("selfip_v6s", "prefixlen_v6", 120)):
            for ip in as_list(v.spec.get(ips)):
                try:
                    out.append((str(v.spec.get("vrf") or ""), ipaddress.ip_network(f"{ip}/{v.spec.get(length, default)}", strict=False)))
                except ValueError:
                    pass  # VLN001 reports the address
    return out


@check("SRT001", "Static routes can be resolved", "F5SPKStaticRoute")
def static_routes(bundle: Bundle) -> Iterator[Finding]:
    subnets = _subnets(bundle)
    seen: Dict[Tuple[str, str, str], List[str]] = defaultdict(list)
    for route in bundle.of("F5SPKStaticRoute"):
        r = Refs(bundle, "SRT001", route, GATEWAY_API + "f5spkstaticroute.html")
        vrf = str(route.spec.get("vrf") or "")
        for suffix, prefix, default in (("", "prefixLen", 32), ("_v6", "prefixLen_v6", 120)):
            target, gateway = route.spec.get("destination" + suffix), route.spec.get("gateway" + suffix)
            if target:
                length = as_int(route.spec.get(prefix, default))
                try:
                    address = ipaddress.ip_address(str(target))
                    if address.is_unspecified != (length == 0):
                        r.bad(f"destination{suffix} {target} with {prefix} {length}",
                              "Only a default route (0.0.0.0 or ::) has a prefix length of 0.")
                    seen[(route.namespace, vrf, str(ipaddress.ip_network(f"{target}/{length}", strict=False)))].append(route.name)
                except ValueError:
                    r.bad(f"destination{suffix}: {target}/{length} is not valid", "Use a plain address, with the prefix length in its own field.")
            if gateway:
                try:
                    hop = ipaddress.ip_address(str(gateway))
                except ValueError:
                    r.bad(f"gateway{suffix}: {gateway} is not an address", "Use a plain address.")
                    continue
                mine = [n for v, n in subnets if v == vrf and n.version == hop.version]
                if mine and not any(hop in n for n in mine):
                    yield Finding("SRT001", CRITICAL, "Static route has a gateway that no VLAN can reach", route.ref,
                                  [clean(f"gateway {gateway}; VLAN subnets: {', '.join(sorted({str(n) for n in mine})[:6])}")],
                                  "TMM needs a self IP in the gateway's subnet. Correct the gateway, or the VLAN's self IPs and "
                                  "prefix length.", [route.source], GATEWAY_API + "f5spkstaticroute.html",
                                  topic="static-route", resource=route)
        yield from r.findings()
    for (namespace, _, network), names in sorted(seen.items()):
        if len(names) > 1:
            yield Finding("SRT001", WARNING, "Several static routes have the same destination", f"namespace {namespace}",
                          [clean(f"{network}: {', '.join(names)}")], "Keep one, unless you mean to spread traffic over them.", [],
                          GATEWAY_API + "f5spkstaticroute.html", topic="static-route")


@check("EGR002", "Egress settings are valid", "F5SPKEgress")
def egress(bundle: Bundle) -> Iterator[Finding]:
    doc = GATEWAY_API + "f5spkegress.html"
    pools: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    captured: Dict[str, List[str]] = defaultdict(list)
    for e in bundle.of("F5SPKEgress"):
        r = Refs(bundle, "EGR002", e, doc)
        kind, pool = e.spec.get("snatType"), e.spec.get("egressSnatpool")
        if kind == "SRC_TRANS_SNATPOOL" and not pool:
            r.bad("snatType is SRC_TRANS_SNATPOOL, but egressSnatpool is not set", "Name the SNAT pool in egressSnatpool.")
        if kind in ("SRC_TRANS_AUTOMAP", "SRC_TRANS_NONE") and pool:
            r.bad(f"snatType is {kind}, but egressSnatpool is set", "Set snatType: SRC_TRANS_SNATPOOL to use the pool.")
        vlans = [str(v) for v in as_list(dig(e.raw, "spec", "vlans", "vlanList"))]
        cni = e.spec.get("pseudoCNIConfig")
        if isinstance(cni, dict) and isinstance(cni.get("vxlan"), dict):
            create = cni["vxlan"].get("create") is True
            if create and (vlans or cni.get("appNodeInterface")):
                r.bad("vxlan.create is true, but vlanList or appNodeInterface is set", "Leave both empty when vxlan.create is true.")
            if cni["vxlan"].get("create") is False and len(vlans) != 1:
                r.bad(f"vxlan.create is false, and vlanList has {len(vlans)} entries", "Give exactly one VLAN when vxlan.create is false.")
        for v in vlans:
            if not any(x.spec.get("name") == v for x in bundle.of("F5SPKVlan")):
                r.need("F5SPKVlan", v, "vlanList")
        r.need("F5BigFwPolicy", e.spec.get("firewallEnforcedPolicy"), "firewallEnforcedPolicy")
        r.need("F5BigLogProfile", e.spec.get("logProfile"), "logProfile")
        yield from r.findings()
        if pool:
            pools[(e.namespace, str(pool))].append(e.name)
        for ns in as_list(dig(cni, "namespaces")):
            captured[str(ns)].append(e.ref)
    for (namespace, pool), users in sorted(pools.items()):
        if len(users) > 1:
            yield Finding("EGR002", WARNING, "Several egress resources share one SNAT pool", f"namespace {namespace}",
                          [clean(f"{pool}: {', '.join(users)}")], "F5 says to use each pool in one F5SPKEgress only.", [], doc,
                          topic="egress")
    for ns, users in sorted(captured.items()):
        if len(users) > 1:
            yield Finding("EGR002", WARNING, "Several egress resources capture one namespace", f"namespace {ns}", users,
                          "Use one F5SPKEgress for each application namespace.", [], doc, topic="egress")


def _names(items: Any) -> set:
    return {str(i.get("name")) for i in dicts(items)}


@check("INF001", "The Infra resource is complete", "Infra")
def infra(bundle: Bundle) -> Iterator[Finding]:
    doc = GATEWAY_API + "infra.html"
    found = [i for i in bundle.of("Infra") if i.group == "gateway.k8s.f5.com"]
    for i in found:
        r = Refs(bundle, "INF001", i, doc)
        s = i.spec
        known = {"ipams": _names(s.get("ipams")), "networkAttachments": _names(s.get("networkAttachments")),
                 "networks": _names(s.get("networks")), "vrfs": _names(s.get("vrfs"))}

        def inside(section: str, refs: Any, where: str) -> None:
            for ref in dicts(refs if isinstance(refs, list) else [refs]):
                if str(ref.get("name")) not in known[section]:
                    r.missing.append(clean(f"{where} names {ref.get('name')}, which is not in spec.{section}"))

        for n in dicts(s.get("networks")):
            label, kind = f"network {n.get('name')}", str(n.get("type"))
            block = n.get(kind) if isinstance(n.get(kind), dict) else None
            if block is None:
                r.bad(f"{label} has type {kind}, but no {kind} block", "Give each network the block that matches its type.")
                continue
            inside("ipams", as_list(block.get("ipamRefs")) + as_list(block.get("vtepIpamRefs")), label)
            inside("vrfs", block.get("vrfRef"), label)
            if kind == "vlan":
                inside("networkAttachments", block.get("networkAttachmentRef"), label)
            else:
                inside("networks", block.get("networkRef"), label)
                if bool(block.get("networkRef")) == bool(block.get("vtepIpamRefs")):
                    r.bad(f"{label} needs exactly one of networkRef and vtepIpamRefs", "Set one of them, and not both.")
        for route in dicts(s.get("staticRoutes")):
            label = f"static route {route.get('name')}"
            if bool(route.get("nextHop")) == bool(route.get("networkRef")):
                r.bad(f"{label} needs exactly one of nextHop and networkRef", "Set one of them, and not both.")
            inside("networks", route.get("networkRef"), label)
            inside("vrfs", route.get("vrfRef"), label)
        inside("networks", dig(s, "egressDefaults", "networkRef"), "egressDefaults")
        for a in dicts(s.get("networkAttachments")):
            for nad in dicts(a.get("networkAttachmentDefinitions")):
                r.need("NetworkAttachmentDefinition", nad.get("name"), f"networkAttachment {a.get('name')}", only_if_sure=True)
        yield from r.findings()
    if len(found) > 1:
        yield Finding("INF001", CRITICAL, "There is more than one Infra resource", f"{len(found)} resources", [i.ref for i in found],
                      "F5 supports one Infra resource. Move everything into one and delete the others.", [], doc, topic="infra")


def _infra(bundle: Bundle) -> Optional[Resource]:
    found = [i for i in bundle.of("Infra") if i.group == "gateway.k8s.f5.com"]
    return found[0] if len(found) == 1 else None


@check("GWS001", "Gateway settings and egress gateways are complete", "GatewaySettings", "EgressGateway")
def gateway_settings(bundle: Bundle) -> Iterator[Finding]:
    base = _infra(bundle)
    for g in bundle.of("GatewaySettings"):
        r = Refs(bundle, "GWS001", g, GATEWAY_API + "gatewaysettings.html")
        pools = _names(g.spec.get("sourceNATPools"))
        listener = dig(g.raw, "spec", "ingressConfig", "defaultListenerNetwork", default={})
        egresses = dicts(g.spec.get("egressConfigs"))
        if not g.spec.get("ingressConfig") and not egresses:
            r.bad("neither ingressConfig nor egressConfigs is set", "Set at least one of them.")
        for where, block in [("ingressConfig", listener)] + [(f"egressConfig {e.get('name')}", e) for e in egresses]:
            nat = dig(block, "sourceNATConfig", default={})
            pool = dig(nat, "sourceNATPoolRef", "name")
            if dig(nat, "type") == "Pool" and not pool:
                r.bad(f"{where} uses source NAT type Pool with no sourceNATPoolRef", "Name one of the sourceNATPools.")
            elif pool and str(pool) not in pools:
                r.missing.append(clean(f"{where} names source NAT pool {pool}, which is not in spec.sourceNATPools"))
        if base:
            networks, ipams = _names(base.spec.get("networks")), _names(base.spec.get("ipams"))
            wanted = [("networks", networks, n) for b in [listener] + egresses for n in
                      dicts(b.get("networkRefs")) + dicts([b.get("networkRef")])]
            wanted += [("ipams", ipams, n) for b in [listener] + dicts(g.spec.get("sourceNATPools")) for n in dicts(b.get("ipamRefs"))]
            for section, known, ref in wanted:
                if str(ref.get("name")) not in known:
                    r.missing.append(clean(f"it names {ref.get('name')}, which is not in spec.{section} of the Infra resource"))
        yield from r.findings()
    for e in bundle.of("EgressGateway"):
        r = Refs(bundle, "GWS001", e, GATEWAY_API + "egressgateway.html")
        ref = dig(e.raw, "spec", "infrastructure", "parametersRef", default={})
        settings = r.need("GatewaySettings", dig(ref, "name"), "parametersRef")
        section = dig(ref, "sectionName")
        if settings and section and str(section) not in _names(settings.spec.get("egressConfigs")):
            r.missing.append(clean(f"sectionName {section} is not in egressConfigs of {settings.ref}"))
        r.need("GatewayClass", e.spec.get("gatewayClassName"), "gatewayClassName", "")
        yield from r.findings()
