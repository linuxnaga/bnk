"""Firewall policies, their lists, logging, and the policies that attach them to gateways."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Iterator, List, Tuple

from ..model import INFO, WARNING, Bundle, Finding, Resource, as_list, clean, dicts
from . import NotEnoughData, check
from .network import GATEWAY_API
from .refs import Refs

SEC, NET = ("SecPolicy", "BNKSecPolicy"), ("NetPolicy", "BNKNetPolicy")  # older releases use the longer names
_ALONE = ("action", "source", "destination", "ipProtocol", "logging", "servicePolicy")


@check("FWL001", "Firewall rules are valid", "F5BigFwPolicy", "F5BigFwRulelist")
def rules(bundle: Bundle) -> Iterator[Finding]:
    for p in bundle.of("F5BigFwPolicy", "F5BigFwRulelist"):
        policy = p.kind == "F5BigFwPolicy"
        r = Refs(bundle, "FWL001", p, GATEWAY_API + ("f5bigfwpolicy.html" if policy else "f5bigfwrulelist.html"))
        for rule in dicts(p.spec.get("rule")):
            label = f"rule {rule.get('name')}"
            listed = rule.get("ruleList") if policy else None
            # The API server fills in defaults, so only values that mean something count.
            extra = [k for k in _ALONE if rule.get(k) not in (None, "", {}, [], False, "any")]
            if listed:
                r.need("F5BigFwRulelist", listed, label)
                if extra:
                    r.bad(f"{label} has ruleList together with {', '.join(extra)}", "A rule that uses ruleList can have nothing else.")
                continue
            if not rule.get("action"):
                r.bad(f"{label} has no action", "Give each rule an action" + (", or a ruleList." if policy else "."))
            protocol = str(rule.get("ipProtocol") or "any").lower()
            for side in ("source", "destination"):
                block = rule.get(side) if isinstance(rule.get(side), dict) else {}
                if (block.get("ports") or block.get("portLists")) and protocol not in ("tcp", "udp", "sctp"):
                    r.bad(f"{label} has {side} ports with protocol {protocol}", "Ports need ipProtocol tcp, udp or sctp.")
                for name in as_list(block.get("addressLists")):
                    r.need("F5BigCneAddresslist", name, label)
                for name in as_list(block.get("portLists")):
                    r.need("F5BigCnePortlist", name, label)
        yield from r.findings()


@check("FWL002", "Firewall policies are attached to something", "F5BigFwPolicy")
def attached(bundle: Bundle) -> Iterator[Finding]:
    if not any(bundle.collected(k, None) for k in SEC):
        raise NotEnoughData("no SecPolicy data in the bundle")
    used = {(s.namespace, str(x.get("name"))) for s in bundle.of(*SEC) for x in dicts(s.spec.get("extensionRefs"))
            if x.get("kind") == "F5BigFwPolicy"}
    used |= {(e.namespace, str(e.spec.get("firewallEnforcedPolicy"))) for e in bundle.of("F5SPKEgress")}
    for p in bundle.of("F5BigFwPolicy"):
        if (p.namespace, p.name) not in used:
            yield Finding("FWL002", INFO, "Firewall policy is not used", p.ref, ["no SecPolicy or F5SPKEgress names it"],
                          "Its rules have no effect. Attach it with a SecPolicy in the same namespace, or remove it.",
                          [p.source], GATEWAY_API + "secpolicy.html", topic="unused", resource=p)


def _target(r: Refs, owner: Resource, ref: Dict[str, Any]) -> Tuple[str, str, str, str]:
    kind, name = str(ref.get("kind") or "Gateway"), str(ref.get("name"))
    space = "" if kind == "GatewayClass" else str(ref.get("namespace") or owner.namespace)
    section = str(ref.get("sectionName") or "")
    found = r.need(kind, name, "targetRefs", space)
    if found and section and kind == "Gateway":
        listeners = {str(x.get("name")) for x in dicts(found.spec.get("listeners"))}
        if section not in listeners:
            r.missing.append(clean(f"targetRefs names listener {section}, which {found.ref} does not have"))
    if found and space and space != owner.namespace:
        label = "secpolicy.gateway.k8s.f5.com/allowed-cross-namespace"
        home = r.bundle.find("Namespace", "", space)
        allowed = found.labels.get(label) or (home.labels.get(label) if home else None)
        if allowed != owner.namespace and (allowed or home):
            r.bad(f"the target is in namespace {space}, which does not allow policies from this one",
                  f"Add the label {label} to the target or its namespace, with this policy's namespace as the value.")
    return kind, space, name, section


@check("POL001", "Policies point at objects that exist", *SEC, *NET)
def policies(bundle: Bundle) -> Iterator[Finding]:
    targets: Dict[Tuple[bool, Tuple[str, str, str, str]], List[Resource]] = defaultdict(list)
    for p in bundle.of(*SEC, *NET):
        security = p.kind in SEC
        doc = GATEWAY_API + ("secpolicy.html" if security else "netpolicy.html")
        r = Refs(bundle, "POL001", p, doc)
        kinds = []
        for x in dicts(p.spec.get("extensionRefs")):
            kind = str(x.get("kind") or ("F5BigFwPolicy" if security else "F5BigCneIrule"))
            kinds.append(kind)
            r.need(kind, x.get("name"), "extensionRefs")
        refs = dicts(p.spec.get("targetRefs"))
        for ref in refs:
            targets[(security, _target(r, p, ref))].append(p)
        if "F5BigDdosGlobal" in kinds and any(ref.get("kind") != "GatewayClass" for ref in refs):
            r.bad("F5BigDdosGlobal is used with a target that is not a GatewayClass", "Attach F5BigDdosGlobal to a GatewayClass only.")
        for once in ("F5BigFwPolicy", "F5BigLogProfile", "F5BigDdosGlobal", "F5BigPersistenceProfile", "F5BigTcpSetting"):
            if kinds.count(once) > 1:
                r.bad(f"extensionRefs has {kinds.count(once)} entries of kind {once}", "Use each of these kinds once in a policy.")
        yield from r.findings()
    for (security, (kind, space, name, section)), owners in sorted(targets.items(), key=lambda t: t[0]):
        if len(owners) > 1:
            where = f"{kind} {space + '/' if space else ''}{name}" + (f", listener {section}" if section else "")
            yield Finding("POL001", WARNING, "Several policies have the same target", clean(where), [o.ref for o in owners],
                          "Only one can apply. The oldest SecPolicy wins, and the others have no effect." if security else
                          "Use one NetPolicy for a gateway, and one for each listener.", [o.source for o in owners][:1],
                          GATEWAY_API + ("secpolicy.html" if security else "netpolicy.html"), topic="policy-conflict")


def _publishers(value: Any, depth: int = 0) -> Iterator[str]:
    if isinstance(value, dict) and depth < 6:
        for key, inner in value.items():
            if key == "publisher" and isinstance(inner, str) and inner:
                yield inner
            else:
                yield from _publishers(inner, depth + 1)


@check("HSL001", "Log profiles have a publisher", "F5BigLogProfile")
def log_profiles(bundle: Bundle) -> Iterator[Finding]:
    for p in bundle.of("F5BigLogProfile"):
        r = Refs(bundle, "HSL001", p, GATEWAY_API + "f5biglogprofile.html")
        for name in sorted(set(_publishers(p.spec))):
            r.need("F5BigLogHslpub", name, "publisher")
        yield from r.findings()
