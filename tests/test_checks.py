import pytest
from sample import CORE, F5, GW, NS, cond, container, healthy, obj, pod, replace, route, vlan, write

from bnk_qkview.checks import run_all
from bnk_qkview.loader import load
from bnk_qkview.model import parse_time

# The sample has no data for these. Most are about resources that many clusters do not use.
NOT_IN_SAMPLE = ["LIC002", "MOD002", "BGP001", "SRT001", "INF001", "GWS001", "FWL001", "FWL002", "POL001", "HSL001", "VER006"]
LAYOUTS = ["lists", "typed", "yaml", "single", "nested"]


def run(tmp_path, objects, logs=None, layout="lists", now=None):
    bundle = load(str(write(tmp_path / "qk", objects, logs, layout)))
    bundle.now = parse_time(now) if now else None
    findings, results = run_all(bundle)
    assert [r for r in results if r.status == "error"] == []
    return findings, {r.check: r for r in results}


@pytest.mark.parametrize("layout", LAYOUTS)
def test_healthy_cluster_has_no_findings(tmp_path, layout):
    findings, results = run(tmp_path, healthy(), {"logs/f5-tmm.log": "2026-12-01T10:00:00Z all good\n"}, layout)
    assert findings == []
    assert [c for c, r in results.items() if r.status == "skipped"] == NOT_IN_SAMPLE


@pytest.mark.parametrize("layout", LAYOUTS)
def test_same_problems_found_in_every_layout(tmp_path, layout):
    broken = replace(
        healthy(),
        pod("f5-spk-cwc-abc", CORE, [container("cwc", False, 9, {"reason": "ImagePullBackOff", "message": "denied"})]),
        obj("License", "f5-cne-cluster-license", CORE, F5, status={"state": "PendingVerification"}),
    )
    findings, _ = run(tmp_path, broken, layout=layout)
    assert {f.check for f in findings} == {"POD001", "POD005", "LIC001"}


OOM = {"reason": "OOMKilled", "exitCode": 137, "finishedAt": "2026-12-01T09:00:00Z"}
CASES = [
    ("POD001", "crash loop", pod("f5-tmm-abc", NS, [container("f5-tmm", False, 7, {"reason": "CrashLoopBackOff"},
                                                              {"reason": "Error", "exitCode": 1})])),
    ("POD002", "OOMKilled", pod("f5-tmm-abc", NS, [container("f5-tmm", False, 7, {"reason": "CrashLoopBackOff"}, OOM)])),
    ("POD003", "scheduled", pod("f5-tmm-abc", NS, phase="Pending", conditions=[
        cond("PodScheduled", "False", "Unschedulable", "0/3 nodes: 3 Insufficient hugepages-2Mi.")])),
    ("POD004", "not ready", pod("f5-tmm-abc", NS, [container("f5-tmm", ready=False)])),
    ("WRK001", "short of replicas", obj("DaemonSet", "f5-tmm", NS, "apps/v1",
                                        status={"desiredNumberScheduled": 2, "numberReady": 1})),
    ("NOD001", "not Ready", obj("Node", "worker-1", labels={"app": "f5-tmm"}, status={"conditions": [cond("Ready", "Unknown")]})),
    ("NOD003", "no hugepages", obj("Node", "worker-1", labels={"app": "f5-tmm"}, status={
        "conditions": [cond("Ready")], "allocatable": {"hugepages-2Mi": "0"}})),
    ("PVC001", "not bound", obj("PersistentVolumeClaim", "cluster-wide-controller", CORE, status={"phase": "Pending"})),
    ("PVC002", "storage class", obj("CNEInstance", "bnk", NS, "k8s.f5.com/v1", spec={"storageClassName": "gone"})),
    ("CRT001", "not Ready", obj("ClusterIssuer", "f5-cne-internal-ca", api="cert-manager.io/v1",
                                status={"conditions": [cond("Ready", "False")]})),
    ("CRT001", "has expired", obj("Certificate", "tls", CORE, "cert-manager.io/v1", status={"notAfter": "2026-11-01T00:00:00Z"})),
    ("WBH001", "CA bundle", obj("ValidatingWebhookConfiguration", "f5validate-default",
                                webhooks=[{"name": "f5validate.f5net.com", "clientConfig": {}}])),
    ("CRS001", "Programmed", obj("Gateway", "gw", NS, GW, spec={"gatewayClassName": "bnk"},
                                 status={"conditions": [cond("Programmed", "False", "AddressNotAssigned")]})),
    ("CRS001", "ResolvedRefs", obj("Gateway", "gw", NS, GW, spec={"gatewayClassName": "bnk"}, status={
        "listeners": [{"name": "https", "conditions": [cond("ResolvedRefs", "False", "InvalidCertificateRef")]}]})),
    ("VLN001", "used more than once", vlan("external", ["10.0.0.1"])),
    ("VLN001", "not a valid address", vlan("external", ["10.1.0.1", "10.1.0.2/24"])),
    ("VLN001", "out of range", vlan("external", ["10.1.0.1"], mtu=9999)),
    ("VLN001", "marked internal", vlan("external", ["10.1.0.1"], internal=True)),
    ("EGR001", "does not exist", obj("F5SPKEgress", "egress", NS, F5, spec={"egressSnatpool": "pool-cr"})),
    ("GWY001", "class that does not exist", obj("Gateway", "gw", NS, GW, spec={"gatewayClassName": "nope"})),
    ("GWY001", "Gateway that does not exist", route("web", "web", gateway="nope")),
    ("GWY001", "Service that does not exist", route("web", "nope")),
    ("GWY001", "no ready endpoints", obj("Endpoints", "web", NS, subsets=[])),
    ("EVT001", "FailedMount", obj("Event", "e2", NS, type="Warning", reason="FailedMount", count=4,
                                  message='secret "tls-f5ingress-grpc-clt-secret" not found',
                                  involvedObject={"kind": "Pod", "name": "f5-tmm-abc", "namespace": NS})),
]


@pytest.mark.parametrize("check,words,changed", CASES, ids=[f"{c}-{w}" for c, w, _ in CASES])
def test_each_problem_is_found(tmp_path, check, words, changed):
    findings, _ = run(tmp_path, replace(healthy(), changed))
    assert any(f.check == check and words in f.title for f in findings), findings


def test_vlan_needs_one_self_ip_for_each_tmm(tmp_path):
    findings, _ = run(tmp_path, healthy() + [pod("f5-tmm-def", NS)])
    assert sum("fewer self IPs" in f.title for f in findings) == 2


def test_egress_hint_when_metadata_name_is_used(tmp_path):
    findings, _ = run(tmp_path, replace(healthy(), next(c[2] for c in CASES if c[0] == "EGR001")))
    assert "egress_pool" in next(f for f in findings if f.check == "EGR001").fix


def test_mixed_tmm_images(tmp_path):
    def tmm(name, image):
        return pod(name, NS, [container("f5-tmm")], {"containers": [{"name": "f5-tmm", "image": image}]})
    findings, _ = run(tmp_path, replace(healthy(), tmm("f5-tmm-abc", "r/tmm:1"), tmm("f5-tmm-def", "r/tmm:2")))
    assert "VER001" in {f.check for f in findings}


def test_missing_component_and_unlabelled_nodes(tmp_path):
    objects = [o for o in healthy() if not o["metadata"]["name"].startswith("f5-tmm")]
    findings, _ = run(tmp_path, replace(objects, obj("Node", "worker-1", status={"conditions": [cond("Ready")]})))
    assert {"CMP001", "NOD002"} <= {f.check for f in findings}


def test_customer_pods_are_left_alone(tmp_path):
    app = pod("shop-1", "shop", [container("shop", False, 50, {"reason": "CrashLoopBackOff"})])
    assert run(tmp_path, healthy() + [app])[0] == []


def test_route_check_is_silent_when_namespace_was_not_collected(tmp_path):
    objects = [o for o in healthy() if o["kind"] not in ("Service", "Endpoints")]
    assert run(tmp_path, objects)[0] == []


def test_expiry_can_be_judged_at_another_time(tmp_path):
    findings, _ = run(tmp_path, healthy(), now="2027-07-01T00:00:00Z")
    assert [f.title for f in findings] == ["Certificate has expired"]


def test_cwc_status(tmp_path):
    status = ('{"InitialRegistrationStatus": {"LicenseDetails": {"LicenseExpiryInDays": "5"}, "LicenseStatus": '
              '{"State": "Device Registration Failed", "Error": "no route", "SuggestedAction": "Check DNS"}}}')
    findings, _ = run(tmp_path, healthy(), {"cwc/status": status})
    assert [f.title for f in findings] == ["CWC reports a license problem", "The license expires soon"]
    assert findings[0].fix == "Check DNS"


def test_no_objects_means_skipped_and_not_healthy(tmp_path):
    findings, results = run(tmp_path, [], {"a/f5-tmm.log": "hello\n"})
    assert findings == []
    assert {c for c, r in results.items() if r.status == "ok"} == {"COR001", "LOGS"}


def test_pod_table(tmp_path):
    table = ("NAMESPACE NAME READY STATUS RESTARTS AGE\n"
             "f5-bnk f5-tmm-x 3/4 OOMKilled 12 (3m ago) 2d\nkube-system coredns-1 0/1 Error 1 2d\n")
    findings, _ = run(tmp_path, [], {"commands/pods.txt": table})
    assert [f.subject for f in findings if f.check == "POD001"] == ["Pod f5-bnk/f5-tmm-x"]


LOGS = [
    ("LOG001", "f5-tmm.log", "Fatal xnet DPDK Driver Configuration Error"),
    ("LOG001", "f5-tmm.log", "Failed to bind uio_pci_generic driver"),
    ("LOG002", "f5-tmm.log", "decl_static_route_handler: ERR_RTE"),
    ("LOG003", "f5-cne-controller.log", 'failed calling webhook "f5validate.f5net.com": x509: certificate has expired'),
    ("LOG005", "f5-coremond.log", "failed to create log watcher: too many open files"),
    ("LOG006", "kube-multus.log", "cp: cannot create regular file 'multus-shim': Text file busy"),
    ("LOG010", "f5-spk-cwc.log", '{"severity":"alert","msg":"License expired on 2026-11-30."}'),
    ("LOG011", "f5-spk-cwc.log", "Failed to activate JWT: bad signature"),
    ("LOG012", "f5-spk-cwc.log", "cpcl-config-secret not found, waiting for License CR"),
    ("LOG013", "f5-spk-cwc.log", "Failed to send telemetry report timeout"),
    ("LOG014", "f5-cne-controller.log", "Failed to establish connection to rabbitmq server. Error EOF"),
    ("LOG020", "f5-cne-controller.log", "grpc: connection refused"),
    ("LOG021", "dmesg", "Memory cgroup out of memory: Killed process 4 (tmm)"),
    ("LOG022", "f5-tmm.log", "2026-12-01 panic: oops"),
    ("LOG023", "proc/meminfo", "HugePages_Total:       0"),
]


@pytest.mark.parametrize("rule,path,line", LOGS)
def test_log_signatures(tmp_path, rule, path, line):
    findings, _ = run(tmp_path, [], {f"x/{path}": f"start\n{line}\nend\n"})
    assert rule in {f.check for f in findings}
