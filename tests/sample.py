"""Synthetic bundles.

These are made up for the tests. They are NOT copied from a real qkview, and
their folder layout is a guess. The same data is written in several layouts to
prove that the results do not depend on one.
"""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import yaml

NS, CORE = "f5-bnk", "f5-cne-core"
F5, GW = "k8s.f5net.com/v1", "gateway.networking.k8s.io/v1"


def obj(kind, name, namespace="", api="v1", labels=None, **rest):
    meta = {"name": name, **({"namespace": namespace} if namespace else {}), **({"labels": labels} if labels else {})}
    return {"apiVersion": api, "kind": kind, "metadata": meta, **rest}


def cond(type, status="True", reason="", message=""):
    return {"type": type, "status": status, "reason": reason, "message": message}


def container(name, ready=True, restarts=0, waiting=None, last=None):
    state = {"waiting": waiting} if waiting else {"running": {}}
    return {"name": name, "ready": ready, "restartCount": restarts, "state": state,
            "lastState": {"terminated": last} if last else {}}


def pod(name, namespace, containers=None, spec=None, phase="Running", conditions=()):
    containers = containers or [container("main")]
    spec = spec or {"nodeName": "worker-1", "containers": [{"name": c["name"], "image": "repo/x:1"} for c in containers]}
    return obj("Pod", name, namespace, spec=spec,
               status={"phase": phase, "containerStatuses": containers, "conditions": list(conditions)})


def vlan(name, ips, **spec):
    return obj("F5SPKVlan", name, NS, F5, spec={"name": name, "selfip_v4s": ips, "prefixlen_v4": 24, **spec},
               status={"conditions": [cond("Programmed")]})


def route(name, service, gateway="gw"):
    return obj("HTTPRoute", name, NS, GW, spec={"parentRefs": [{"name": gateway}],
                                                "rules": [{"backendRefs": [{"name": service, "port": 80}]}]})


def healthy():
    return [
        pod("f5-tmm-abc", NS, [container("f5-tmm"), container("f5-tmm-debug")]),
        pod("f5-cne-controller-abc", NS), pod("f5-spk-cwc-abc", CORE),
        pod("f5-dssm-db-0", CORE), pod("f5-lifecycle-operator-abc", CORE), pod("f5-rabbit-abc", CORE),
        obj("Node", "worker-1", labels={"app": "f5-tmm"},
            status={"conditions": [cond("Ready")], "allocatable": {"hugepages-2Mi": "16Gi"},
                    "nodeInfo": {"kubeletVersion": "v1.35.0"}}),
        obj("DaemonSet", "f5-tmm", NS, "apps/v1", status={"desiredNumberScheduled": 1, "numberReady": 1}),
        obj("PersistentVolumeClaim", "cluster-wide-controller", CORE, status={"phase": "Bound"}),
        obj("StorageClass", "nfs", api="storage.k8s.io/v1"),
        obj("CNEInstance", "bnk", NS, "k8s.f5.com/v1", spec={"storageClassName": "nfs", "manifestVersion": "2.4.3-x"},
            status={"conditions": [cond("Available")]}),
        obj("Certificate", "tls", CORE, "cert-manager.io/v1",
            status={"conditions": [cond("Ready")], "notAfter": "2027-06-01T00:00:00Z"}),
        obj("ClusterIssuer", "f5-cne-internal-ca", api="cert-manager.io/v1", status={"conditions": [cond("Ready")]}),
        obj("ValidatingWebhookConfiguration", "f5validate-default", api="admissionregistration.k8s.io/v1",
            webhooks=[{"name": "f5validate.f5net.com", "clientConfig": {"caBundle": "QUJD"}}]),
        obj("License", "f5-cne-cluster-license", CORE, F5, spec={"jwt": "eyJhbGciOi.SECRETPART.sig"},
            status={"state": "Active"}),
        vlan("internal", ["10.0.0.1"], internal=True), vlan("external", ["10.1.0.1"]),
        obj("F5SPKSnatpool", "pool-cr", NS, F5, spec={"name": "egress_pool", "addressList": [["10.1.0.9"]]}),
        obj("F5SPKEgress", "egress", NS, F5, spec={"egressSnatpool": "egress_pool"}),
        obj("GatewayClass", "bnk", api=GW, status={"conditions": [cond("Accepted")]}),
        obj("Gateway", "gw", NS, GW, spec={"gatewayClassName": "bnk"}, status={
            "conditions": [cond("Accepted"), cond("Programmed")],
            "listeners": [{"name": "http", "conditions": [cond("Conflicted", "False"), cond("ResolvedRefs")]}]}),
        obj("Service", "web", NS), route("web", "web"),
        obj("Endpoints", "web", NS, subsets=[{"addresses": [{"ip": "10.2.0.1"}]}]),
        obj("Event", "e1", NS, type="Normal", reason="Pulled", lastTimestamp="2026-12-01T10:00:00Z",
            involvedObject={"kind": "Pod", "name": "f5-tmm-abc", "namespace": NS}),
    ]


def replace(objects, *changed):
    keys = {(o["kind"], o["metadata"]["name"]) for o in changed}
    return [o for o in objects if (o["kind"], o["metadata"]["name"]) not in keys] + list(changed)


def write(root: Path, objects, logs=None, layout="lists"):
    root.mkdir(parents=True, exist_ok=True)
    kinds = {}
    for o in objects:
        kinds.setdefault(o["kind"], []).append(o)

    def put(path, text):
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    if layout == "lists":  # like `kubectl get -o json`
        for kind, items in kinds.items():
            put(f"cluster/{kind.lower()}s.json", json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
    elif layout == "typed":  # like the Kubernetes API, where the items carry no kind
        for kind, items in kinds.items():
            bare = [{k: v for k, v in o.items() if k not in ("kind", "apiVersion")} for o in items]
            put(f"api/{kind}.txt", json.dumps({"kind": kind + "List", "apiVersion": items[0]["apiVersion"], "items": bare}))
    elif layout == "yaml":  # one file with many documents
        put("resources/everything.yaml", yaml.safe_dump_all(objects))
    elif layout == "single":  # one file for each object
        for i, o in enumerate(objects):
            put(f"{o['metadata'].get('namespace', 'cluster')}/{o['kind']}/{i}.json", json.dumps(o, indent=2))
    elif layout == "nested":  # archives left inside the extracted folder
        with tarfile.open(root / "resources.tar.gz", "w:gz") as tar:
            for i, o in enumerate(objects):
                data = json.dumps(o).encode()
                info = tarfile.TarInfo(f"out/{i}.json")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    for path, text in (logs or {}).items():
        put(path, text)
    return root
