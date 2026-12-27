import json

import pytest
from sample import CORE, F5, GW, NS, cond, container, healthy, obj, pod, replace, write

from bnk_qkview import causes, cli, timeline
from bnk_qkview.checks import run_all
from bnk_qkview.loader import load
from bnk_qkview.model import Finding, parse_time

T = "2026-12-01T09:{:02d}:00Z".format


def analyze(tmp_path, objects, logs=None):
    bundle = load(str(write(tmp_path / "qk", objects, logs)))
    findings, results = run_all(bundle)
    assert not [r for r in results if r.status == "error"]
    moments = timeline.build(bundle)
    timeline.add_first_seen(bundle, findings, moments)
    causes.link(bundle, findings)
    return findings, causes.tree(findings), moments


def event(name, target, reason, message, first, last=None, type="Warning"):
    return obj("Event", name, NS, type=type, reason=reason, message=message, count=3, firstTimestamp=first,
               lastTimestamp=last or first, involvedObject={"kind": "Pod", "name": target, "namespace": NS})


def cert_outage():
    """A broken issuer: no certificate, no Secret, and pods that never start."""
    issuer = obj("ClusterIssuer", "f5-cne-internal-ca", api="cert-manager.io/v1",
                 status={"conditions": [{**cond("Ready", "False", "ErrGetKeyPair", "no CA"), "lastTransitionTime": T(1)}]})
    cert = obj("Certificate", "grpc", NS, "cert-manager.io/v1",
               spec={"secretName": "tls-grpc", "issuerRef": {"kind": "ClusterIssuer", "name": "f5-cne-internal-ca"}},
               status={"conditions": [{**cond("Ready", "False", "Pending"), "lastTransitionTime": T(2)}]})
    out = [issuer, cert]
    for i, name in enumerate(("f5-tmm-abc", "f5-cne-controller-abc")):
        p = pod(name, NS, [container("main", False, waiting={"reason": "ContainerCreating"})],
                {"nodeName": "worker-1", "containers": [{"name": "main"}],
                 "volumes": [{"name": "tls", "secret": {"secretName": "tls-grpc"}}]}, phase="Pending")
        p["metadata"]["creationTimestamp"] = T(3 + i)
        out += [p, event(f"m{i}", name, "FailedMount", 'secret "tls-grpc" not found', T(5 + i), T(50))]
    return replace(healthy(), *out)


def test_one_issuer_explains_the_whole_outage(tmp_path):
    findings, roots, moments = analyze(tmp_path, cert_outage())
    assert len(findings) == 6
    assert [n.finding.title for n in roots] == ["ClusterIssuer is not Ready"]
    assert len(roots[0].all()) == 6
    cert = roots[0].children[0]
    assert cert.finding.title == "Certificate is not Ready"
    assert {c.finding.check for c in cert.children} == {"POD006", "EVT001"}
    assert all(f.links[0].direct for f in findings if f.links)
    assert timeline.first_trouble(moments).subject == "ClusterIssuer f5-cne-internal-ca"
    assert roots[0].finding.since == parse_time(T(1))


def test_unrelated_problems_stay_apart(tmp_path):
    _, roots, _ = analyze(tmp_path, cert_outage() + [
        obj("PersistentVolumeClaim", "f5-toda-fluentd", CORE, status={"phase": "Pending"})])
    assert [n.finding.check for n in roots] == ["CRT001", "PVC001"]


def test_storage_class_to_claim_to_pod(tmp_path):
    p = pod("f5-spk-cwc-abc", CORE, phase="Pending", spec={
        "containers": [], "volumes": [{"persistentVolumeClaim": {"claimName": "cwc"}}]},
        conditions=[cond("PodScheduled", "False", "Unschedulable", "unbound PersistentVolumeClaims")])
    _, roots, _ = analyze(tmp_path, replace(
        healthy(), p, obj("CNEInstance", "bnk", NS, "k8s.f5.com/v1", spec={"storageClassName": "gone"}),
        obj("PersistentVolumeClaim", "cwc", CORE, spec={"storageClassName": "gone"}, status={"phase": "Pending"})))
    assert [f.check for f in roots[0].all()] == ["PVC002", "PVC001", "POD003"]
    assert len(roots) == 1


def unprogrammed():
    return obj("Gateway", "gw", NS, GW, spec={"gatewayClassName": "bnk"},
               status={"conditions": [cond("Programmed", "False")]})


CWC_LOG = {"f5-spk-cwc.log": f"{T(1)} cpcl-config-secret not found, waiting for License CR\n"}


def test_license_is_a_likely_cause(tmp_path):
    _, roots, _ = analyze(tmp_path, replace(healthy(), unprogrammed(), obj(
        "License", "f5-cne-cluster-license", CORE, F5, status={"state": "Failed"})), CWC_LOG)
    assert len(roots) == 1
    gateway = next(f for f in roots[0].all() if f.check == "CRS001")
    assert gateway.links and not gateway.links[0].direct


def test_old_license_log_is_not_blamed_when_license_is_active(tmp_path):
    _, roots, _ = analyze(tmp_path, replace(healthy(), unprogrammed()), CWC_LOG)
    assert len(roots) == 2


def test_two_possible_causes_are_both_kept(tmp_path):
    crash = pod("f5-tmm-abc", NS, [container("f5-tmm", False, 3, {"reason": "CrashLoopBackOff"}, {"exitCode": 1})])
    findings, _, _ = analyze(tmp_path, replace(healthy(), unprogrammed(), crash, obj(
        "License", "f5-cne-cluster-license", CORE, F5, status={"state": "Failed"})))
    gateway = next(f for f in findings if f.check == "CRS001")
    assert {x.cause.check for x in gateway.links} == {"POD001", "LIC001"}


def test_missing_component_is_never_a_cause(tmp_path):
    objects = [o for o in healthy() if o["metadata"]["name"] != "f5-spk-cwc-abc"]
    _, roots, _ = analyze(tmp_path, replace(objects, obj(
        "License", "f5-cne-cluster-license", CORE, F5, status={"state": "Failed"})))
    assert {n.finding.check for n in roots} == {"CMP001", "LIC001"}


def test_cycles_cannot_form(tmp_path, monkeypatch):
    a, b = Finding("A", "critical", "a", topic="a"), Finding("B", "critical", "b", topic="b")
    always = lambda *_: True  # noqa: E731
    monkeypatch.setattr(causes, "RULES", (causes._rule("a", "b", always, ""), causes._rule("b", "a", always, "")))
    causes.link(None, [a, b])
    assert len(causes.tree([a, b])) == 1
    assert len(causes.tree([a, b])[0].all()) == 2


def test_rule_topics_exist():
    """A misspelt topic would silently never match."""
    import pathlib
    import re
    from bnk_qkview.logrules import RULES
    code = "".join(p.read_text() for p in pathlib.Path(causes.__file__).parent.glob("checks/*.py"))
    known = set(re.findall(r'topic\s?=\s?"([\w-]+)"', code)) | {"log-" + r.id for r in RULES}
    known |= {"crash", "image", "container-config", "certificate", "issuer"}
    known |= {"feature-firewallACL", "feature-dynamicRouting"}
    known |= {f"condition-{c}" for c in ("accepted", "reconciled", "available", "programmed", "ready", "resolvedrefs")}
    used = set().union(*(r.causes | r.effects for r in causes.RULES))
    assert used <= known


def test_timeline_order_and_kinds(tmp_path):
    crash = pod("f5-tmm-abc", NS, [{**container("f5-tmm", True, 2, last={
        "reason": "Error", "exitCode": 139, "finishedAt": T(20)}), "state": {"running": {"startedAt": T(21)}}}])
    changed = next(o for o in healthy() if o["metadata"]["name"] == "external")
    changed["metadata"]["managedFields"] = [
        {"manager": "kubectl", "time": T(19), "fieldsV1": {"f:spec": {}}},
        {"manager": "f5-controller", "time": T(30), "subresource": "status", "fieldsV1": {"f:status": {}}}]
    _, _, moments = analyze(tmp_path, replace(
        healthy(), crash, changed, event("k", "f5-tmm-abc", "Pulled", "routine", T(18), type="Normal")),
        {"f5-tmm.log": f'{{"ts":{int(parse_time(T(20)).timestamp()) - 5}.25,"msg":"panic: oops"}}\n'})
    assert [(m.kind, m.problem, m.when.strftime("%M:%S")) for m in moments] == [
        ("change", False, "19:00"), ("log", True, "19:55"), ("restart", True, "20:00"), ("restart", False, "21:00")]
    assert "changed by kubectl" in moments[0].text


@pytest.fixture
def outage(tmp_path):
    return str(write(tmp_path / "qk", cert_outage()))


def test_reports_show_causes(outage, capsys):
    cli.main(["analyze", outage])
    text = capsys.readouterr().out
    assert "5 of the 6 are explained by others, which leaves 1 to look at" in text
    assert "First sign of trouble: 2026-12-01 09:01:00" in text and text.count("Next:") == 1
    cli.main(["analyze", outage, "--flat"])
    assert capsys.readouterr().out.count("Next:") == 6
    cli.main(["analyze", outage, "-f", "markdown"])
    assert "Explains 5 other findings" in capsys.readouterr().out
    cli.main(["analyze", outage, "-f", "json"])
    data = json.loads(capsys.readouterr().out)
    assert len(data["root_causes"]) == 1 and len(data["findings"]) == 6
    assert sum(bool(f["caused_by"]) for f in data["findings"]) == 5


@pytest.mark.parametrize("fmt", ["text", "markdown", "json"])
def test_timeline_command(outage, capsys, fmt):
    assert cli.main(["timeline", outage, "-f", fmt]) == 0
    everything = capsys.readouterr().out
    assert "FailedMount" in everything and "pod created" in everything
    assert cli.main(["timeline", outage, "-f", fmt, "--problems", "--since", T(4), "--until", T(5)]) == 0
    some = capsys.readouterr().out
    assert some.count("FailedMount") == (1 if fmt != "text" else 2)  # text repeats it as the first sign of trouble
    assert "pod created" not in some
