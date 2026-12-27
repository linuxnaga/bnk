"""Deployment modes, and the checks for BGP, firewall policies and the newer gateway resources."""

import json

import pytest
from sample import CORE, F5, GW, NS, cond, container, healthy, obj, pod, replace, vlan, write

from bnk_qkview import cli, modes
from bnk_qkview.causes import link
from bnk_qkview.checks import run_all
from bnk_qkview.loader import load

K8S = "gateway.k8s.f5.com/v1alpha1"
BGP = "k8s.f5net.com/v1alpha1"


def make(tmp_path, objects):
    return load(str(write(tmp_path / "qk", objects)))


def run(tmp_path, *changed, base=None):
    bundle = make(tmp_path, replace(base or healthy(), *changed))
    findings, results = run_all(bundle)
    assert [r for r in results if r.status == "error"] == []
    return findings


def instance(**spec):
    return obj("CNEInstance", "bnk", NS, "k8s.f5.com/v1", spec={"storageClassName": "nfs", "manifestVersion": "2.4.3-x", **spec},
               status={"conditions": [cond("Available")]})


def dpu_node(arch="arm64", **allocatable):
    have = {"hugepages-2Mi": "16Gi", "nvidia.com/bf3_p0_sf": "1", "nvidia.com/bf3_p1_sf": "1", **allocatable}
    return obj("Node", "worker-1", labels={"f5-tmm": "true"}, status={
        "conditions": [cond("Ready")], "allocatable": have,
        "nodeInfo": {"kubeletVersion": "v1.30.1", "architecture": arch}})


DPU = instance(dpu={"enabled": True}, wholeCluster=True, product={"type": "BNK", "gatewayAPI": True})


def test_host_and_dpu_are_detected(tmp_path):
    host = modes.detect(make(tmp_path / "a", healthy()))
    assert (host.platform, host.layout, host.installer, host.license) == ("host", "deployment", "FLO", "connected")
    dpu = modes.detect(make(tmp_path / "b", replace(healthy(), DPU, dpu_node())))
    assert (dpu.platform, dpu.layout, dpu.product) == ("dpu", "daemon-set", "BNK")
    assert dpu.describe().startswith("BNK on DPUs (from the CNEInstance)")


def test_mode_without_a_cneinstance(tmp_path):
    bare = [o for o in healthy() if o["kind"] != "CNEInstance" and "lifecycle" not in o["metadata"]["name"]]
    helm = modes.detect(make(tmp_path / "a", bare))
    assert (helm.platform, helm.installer, helm.layout) == ("host", "Helm", "daemon-set")
    assert modes.detect(make(tmp_path / "b", replace(bare, dpu_node()))).platform == "dpu"
    unknown = modes.detect(make(tmp_path / "c", [obj("Service", "web", NS)]))
    assert unknown.platform is None and unknown.describe() == ""


def test_healthy_dpu_cluster_has_no_findings(tmp_path):
    assert run(tmp_path, DPU, dpu_node()) == []


def test_mode_option_wins(tmp_path, capsys):
    root = write(tmp_path / "qk", healthy())
    cli.main(["analyze", str(root), "--mode", "dpu", "-f", "json"])
    report = json.loads(capsys.readouterr().out)
    assert report["bundle"]["deployment"]["platform"] == "dpu"
    assert any(f["check"] == "NOD003" for f in report["findings"])  # a DPU node must offer scalable functions


def test_advice_fits_the_mode(tmp_path):
    env = {"containers": [{"name": "f5-tmm", "env": [{"name": "TMM_GENERIC_SOCKET_DRIVER", "value": "TRUE"}]}]}
    crash = pod("f5-tmm-abc", NS, [container("f5-tmm", False, 9, {"reason": "CrashLoopBackOff"})], env)
    on_dpu = [f.fix for f in run(tmp_path / "a", DPU, dpu_node(), crash) if f.check == "POD001"]
    on_host = [f.fix for f in run(tmp_path / "b", instance(dpu={"enabled": False}), crash) if f.check == "POD001"]
    assert "TMM_GENERIC_SOCKET_DRIVER" in on_dpu[0] and "TMM_GENERIC_SOCKET_DRIVER" not in on_host[0]


def test_shared_snat_pool_needs_one_list(tmp_path):
    second = pod("f5-tmm-def", NS)
    pool = {"name": "egress_pool", "addressList": [["10.1.0.9"]]}
    vlans = [vlan("internal", ["10.0.0.1", "10.0.0.2"], internal=True), vlan("external", ["10.1.0.1", "10.1.0.2"])]
    assert "EGR001" in {f.check for f in run(tmp_path / "a", second, *vlans, obj("F5SPKSnatpool", "pool-cr", NS, F5, spec=pool))}
    shared = obj("F5SPKSnatpool", "pool-cr", NS, F5, spec={**pool, "sharedSnatAddressEnabled": True})
    assert run(tmp_path / "b", second, *vlans, shared) == []


def test_spare_tmm_is_a_warning(tmp_path):
    found = [f for f in run(tmp_path, pod("f5-tmm-def", NS)) if f.check == "VLN001"]
    assert found and {f.severity for f in found} == {"warning"}


# A working setup of everything new.
FULL = [
    instance(firewallACL={"enabled": True}, dynamicRouting={"enabled": True}),
    pod("f5-afm-abc", NS),
    obj("RoutingTemplate", "tpl", NS, BGP), obj("Vrf", "red", NS, F5, spec={"interconnectVrf": ["blue"]}),
    obj("Vrf", "blue", NS, F5, spec={}), obj("Vxlan", "vx", NS, F5, spec={"vlan": "external", "vrf": "red", "vni": 10}),
    obj("GlobalRoutingConfig", "global", NS, BGP, spec={"templateRef": {"name": "tpl"}, "vxlanRef": "vx", "bgp": {
        "startASN": 65000, "routerIdSource": "%POD_IP%",
        "neighbors": [{"ip": "10.1.0.254", "remoteAs": 65001, "families": ["l2vpn-evpn"]}]}}),
    obj("RoutingConfig", "tenant", NS, BGP, spec={"templateRef": {"name": "tpl"}, "vrf": "blue",
                                                   "neighbors": [{"ip": "10.1.0.253", "remoteAs": 65002}]}),
    obj("F5SPKStaticRoute", "default", NS, F5, spec={"destination": "0.0.0.0", "prefixLen": 0, "gateway": "10.1.0.254"}),
    obj("F5BigCneAddresslist", "nets", NS, F5), obj("F5BigCnePortlist", "ports", NS, F5),
    obj("F5BigFwRulelist", "common", NS, F5, spec={"rule": [{"name": "a", "action": "accept"}]}),
    obj("F5BigFwPolicy", "fw", NS, F5, spec={"rule": [
        {"name": "shared", "ruleList": "common", "ipProtocol": "any", "logging": False},
        {"name": "web", "action": "accept", "ipProtocol": "tcp",
         "source": {"addressLists": ["nets"]}, "destination": {"portLists": ["ports"]}}]}),
    obj("F5BigLogHslpub", "pub", NS, F5),
    obj("F5BigLogProfile", "log", NS, "k8s.f5net.com/v2", spec={"firewall": {"network": {"publisher": "pub"}}}),
    obj("Gateway", "gw", NS, GW, spec={"gatewayClassName": "bnk", "listeners": [{"name": "http"}]}),
    obj("SecPolicy", "sec", NS, K8S, spec={
        "extensionRefs": [{"kind": "F5BigFwPolicy", "name": "fw"}, {"kind": "F5BigLogProfile", "name": "log"}],
        "targetRefs": [{"kind": "Gateway", "name": "gw", "sectionName": "http"}]}),
    obj("F5BigCneIrule", "irule", NS, F5),
    obj("NetPolicy", "net", NS, K8S, spec={"extensionRefs": [{"kind": "F5BigCneIrule", "name": "irule"}],
                                            "targetRefs": [{"kind": "Gateway", "name": "gw"}]}),
    obj("Infra", "infra", NS, K8S, spec={
        "ipams": [{"name": "pool"}], "vrfs": [{"name": "red"}], "networkAttachments": [{"name": "nic"}],
        "networks": [{"name": "ext", "type": "vlan", "vlan": {
            "ipamRefs": [{"name": "pool"}], "networkAttachmentRef": {"name": "nic"}, "vrfRef": {"name": "red"}}}],
        "staticRoutes": [{"name": "r", "nextHop": "10.1.0.254"}], "egressDefaults": {"networkRef": {"name": "ext"}}}),
    obj("GatewaySettings", "settings", NS, K8S, spec={
        "sourceNATPools": [{"name": "nat", "ipamRefs": [{"name": "pool"}]}],
        "egressConfigs": [{"name": "out", "networkRefs": [{"name": "ext"}],
                           "sourceNATConfig": {"type": "Pool", "sourceNATPoolRef": {"name": "nat"}}}]}),
    obj("EgressGateway", "eg", NS, K8S, spec={"gatewayClassName": "bnk", "infrastructure": {
        "parametersRef": {"name": "settings", "sectionName": "out"}}}),
]


@pytest.fixture
def full():
    return replace(healthy(), *FULL)


@pytest.mark.parametrize("layout", ["lists", "typed", "yaml", "single", "nested"])
def test_full_setup_has_no_findings(tmp_path, full, layout):
    findings, results = run_all(load(str(write(tmp_path / "qk", full, None, layout))))
    assert findings == []
    ran = {r.check for r in results if r.status not in ("skipped", "error")}
    assert {"BGP001", "VRF001", "SRT001", "INF001", "GWS001", "FWL001", "FWL002", "POL001", "HSL001", "EGR002"} <= ran


def rules(*items):
    return obj("F5BigFwPolicy", "fw", NS, F5, spec={"rule": list(items)})


def sec(**spec):
    return obj("SecPolicy", "sec", NS, K8S, spec={"extensionRefs": [{"kind": "F5BigFwPolicy", "name": "fw"}],
                                                   "targetRefs": [{"kind": "Gateway", "name": "gw"}], **spec})


def global_bgp(**bgp):
    return obj("GlobalRoutingConfig", "global", NS, BGP, spec={"templateRef": {"name": "tpl"}, "bgp": {
        "startASN": 65000, "routerIdSource": "%POD_IP%", **bgp}})


def tenant(**spec):
    return obj("RoutingConfig", "tenant", NS, BGP, spec={"templateRef": {"name": "tpl"}, **spec})


def static(**spec):
    return obj("F5SPKStaticRoute", "default", NS, F5, spec=spec)


BROKEN = [
    ("BGP001", "endASN 1 is below", global_bgp(endASN=1)),
    ("BGP001", "no source for the router ID", global_bgp(routerIdSource=None)),
    ("BGP001", "neighbor 1 has no remoteAs", global_bgp(neighbors=[{"ip": "10.1.0.254"}])),
    ("BGP001", "both ip and interface", global_bgp(neighbors=[{"ip": "1.1.1.1", "interface": "x", "remoteAs": 1}])),
    ("BGP001", "names Node gone", global_bgp(peerGroups=[{"nodePeers": [{"nodeName": "gone"}]}])),
    ("BGP001", "no neighbor has l2vpn-evpn", obj("GlobalRoutingConfig", "global", NS, BGP, spec={
        "templateRef": {"name": "tpl"}, "vxlanRef": "vx",
        "bgp": {"startASN": 1, "routerIdSource": "x", "neighbors": [{"ip": "1.1.1.1", "remoteAs": 1}]}})),
    ("BGP001", "both vxlanRef and vrf", tenant(vrf="red", vxlanRef="vx")),
    ("BGP001", "neither vxlanRef nor vrf", tenant()),
    ("BGP001", "names Vrf f5-bnk/green", tenant(vrf="green")),
    ("VRF001", "20 characters", obj("Vrf", "a" * 20, NS, F5, spec={})),
    ("VRF001", "names the VRF itself", obj("Vrf", "red", NS, F5, spec={"interconnectVrf": ["red"]})),
    ("VRF001", "vni 10 is used by 2", obj("Vxlan", "vy", NS, F5, spec={"vlan": "external", "vni": 10})),
    ("SRT001", "gateway 10.9.0.1", static(destination="0.0.0.0", prefixLen=0, gateway="10.9.0.1")),
    ("SRT001", "0.0.0.0 with prefixLen 24", static(destination="0.0.0.0", prefixLen=24, gateway="10.1.0.254")),
    ("EGR002", "egressSnatpool is not set", obj("F5SPKEgress", "egress", NS, F5, spec={"snatType": "SRC_TRANS_SNATPOOL"})),
    ("EGR002", "egress, second", obj("F5SPKEgress", "second", NS, F5, spec={"egressSnatpool": "egress_pool"})),
    ("FWL001", "has no action", rules({"name": "a"})),
    ("FWL001", "with protocol any", rules({"name": "a", "action": "drop", "destination": {"ports": ["80"]}})),
    ("FWL001", "ruleList together with action", rules({"name": "a", "action": "drop", "ruleList": "common"})),
    ("FWL001", "names F5BigFwRulelist f5-bnk/gone", rules({"name": "a", "ruleList": "gone"})),
    ("FWL001", "names F5BigCneAddresslist f5-bnk/gone", rules({"name": "a", "action": "drop", "source": {"addressLists": ["gone"]}})),
    ("FWL002", "no SecPolicy or F5SPKEgress", obj("F5BigFwPolicy", "spare", NS, F5, spec={"rule": []})),
    ("POL001", "names Gateway f5-bnk/gone", sec(targetRefs=[{"kind": "Gateway", "name": "gone"}])),
    ("POL001", "listener https", sec(targetRefs=[{"kind": "Gateway", "name": "gw", "sectionName": "https"}])),
    ("POL001", "SecPolicy f5-bnk/other", obj("SecPolicy", "other", NS, K8S, spec={
        "targetRefs": [{"kind": "Gateway", "name": "gw", "sectionName": "http"}]})),
    ("HSL001", "names F5BigLogHslpub f5-bnk/gone", obj("F5BigLogProfile", "log", NS, "k8s.f5net.com/v2", spec={"publisher": "gone"})),
    ("INF001", "names gone, which is not in spec.ipams", obj("Infra", "infra", NS, K8S, spec={
        "networks": [{"name": "ext", "type": "vlan", "vlan": {"ipamRefs": [{"name": "gone"}]}}]})),
    ("INF001", "infra-2", obj("Infra", "infra-2", NS, K8S, spec={})),
    ("GWS001", "neither ingressConfig nor egressConfigs", obj("GatewaySettings", "settings", NS, K8S, spec={})),
    ("GWS001", "sectionName gone", obj("EgressGateway", "eg", NS, K8S, spec={"infrastructure": {
        "parametersRef": {"name": "settings", "sectionName": "gone"}}})),
    ("MOD001", "wholeCluster is true and watchNamespaces", instance(wholeCluster=True, watchNamespaces=["a"])),
    ("MOD001", "gatewayAPI is true, but", instance(product={"type": "BNK", "gatewayAPI": True})),
    ("MOD001", "maintenanceMode", instance(advanced={"maintenanceMode": {"enabled": True}})),
    ("MOD001", "demoMode", instance(advanced={"demoMode": {"enabled": True}})),
    ("MOD001", "tmmReplicas: 3", instance(wholeCluster=True, tmmReplicas=3)),
    ("MOD003", "F5BigFwPolicy f5-bnk/fw", instance(dynamicRouting={"enabled": True})),
    ("MOD003", "GlobalRoutingConfig f5-bnk/global", instance(firewallACL={"enabled": True})),
    ("LIC003", "not set: teemCertUrl", obj("License", "f5-cne-cluster-license", CORE, F5, spec={"operationMode": "f5licenseproxy"},
                                             status={"state": "Active"})),
    ("VLN001", "active_interface: 1.9", vlan("external", ["10.1.0.1"], interfaces=["1.1"], active_interface="1.9")),
]


@pytest.mark.parametrize("check,text,changed", BROKEN, ids=[f"{c}-{t[:30]}" for c, t, _ in BROKEN])
def test_each_new_problem_is_found(tmp_path, full, check, text, changed):
    findings = run(tmp_path, changed, base=full)
    assert any(text in line for f in findings if f.check == check for line in f.evidence), \
        [(f.check, f.evidence) for f in findings]


def test_tmm_on_the_host_of_a_dpu_install(tmp_path):
    found = run(tmp_path, DPU, dpu_node("amd64"), pod("f5-tmm-abc", NS, spec={"nodeName": "worker-1"}))
    assert "MOD002" in {f.check for f in found}


def test_missing_kind_is_only_a_warning(tmp_path):
    """Nothing of that kind may mean that it was not collected."""
    found = [f for f in run(tmp_path, rules({"name": "a", "action": "drop", "source": {"addressLists": ["x"]}})) if f.check == "FWL001"]
    assert [f.severity for f in found] == ["warning"]


def test_bad_reference_explains_the_failed_condition(tmp_path, full):
    bad = obj("RoutingConfig", "tenant", NS, BGP, spec={"templateRef": {"name": "tpl"}, "vrf": "green"},
              status={"conditions": [cond("Ready", "False")]})
    bundle = make(tmp_path, replace(full, bad))
    findings, _ = run_all(bundle)
    link(bundle, findings)
    effect = next(f for f in findings if f.check == "CRS001")
    assert [l.cause.check for l in effect.links] == ["BGP001"]


def test_new_names_are_redacted(tmp_path, capsys):
    secret = "zebracorp"
    objects = replace(healthy(), instance(), rules(
        {"name": f"{secret}-rule", "action": "drop", "source": {"addressLists": [f"{secret}-nets"]}}),
        obj("Vrf", f"{secret}1", NS, F5, spec={"interconnectVrf": [f"{secret}2"]}),
        tenant(vrf=f"{secret}3", neighbors=[{"ip": "10.7.7.7"}]),
        sec(targetRefs=[{"kind": "Gateway", "name": f"{secret}-gw", "sectionName": f"{secret}-l"}]),
        obj("Infra", f"{secret}-i", NS, K8S, spec={"networks": [{"name": f"{secret}-n", "type": "vlan", "vlan": {
            "ipamRefs": [{"name": f"{secret}-p"}]}}]}),
        obj("F5BigLogProfile", "log", NS, "k8s.f5net.com/v2", spec={"publisher": f"{secret}-pub"}))
    cli.main(["analyze", str(write(tmp_path / "qk", objects)), "--redact", "-f", "json"])
    out = capsys.readouterr().out
    assert "FWL001" in out and "INF001" in out and "HSL001" in out
    assert secret not in out and "10.7.7.7" not in out
