import json
import os
import re
import stat
import tarfile

import pytest
from sample import CORE, F5, GW, NS, cond, container, healthy, obj, pod, replace, vlan, write
from test_causes_timeline import cert_outage

from bnk_qkview import causes, cli, knownissues, releases
from bnk_qkview.checks import run_all
from bnk_qkview.loader import load


def review(tmp_path, objects, logs=None, release=None, manifest=None):
    bundle = load(str(write(tmp_path / "qk", objects, logs)))
    bundle.release, bundle.manifest = release, manifest
    findings, results = run_all(bundle)
    assert not [r for r in results if r.status == "error"]
    known, _ = knownissues.match(bundle, findings)
    causes.link(bundle, findings + known)
    return findings + known


def instance(version, name="bnk", **spec):
    return obj("CNEInstance", name, NS, "k8s.f5.com/v1", spec={"manifestVersion": version, **spec})


def node(version, labels=None):
    return obj("Node", "worker-1", labels={"app": "f5-tmm", **(labels or {})}, status={
        "conditions": [cond("Ready")], "allocatable": {"hugepages-2Mi": "4Gi"}, "nodeInfo": {"kubeletVersion": version}})


def checks(findings):
    return {f.check for f in findings}


# --- versions ---------------------------------------------------------------


@pytest.mark.parametrize("text,expected", [
    ("2.3.1-3.2598.3-0.0.304", (2, 3, 1)), ("v2.4.3", (2, 4, 3)), ("2.4", None), ("", None), (None, None)])
def test_release_parsing(text, expected):
    assert releases.parse(text) == expected


@pytest.mark.parametrize("image,expected", [
    ("repo.f5.com/images/tmm-img:v10.1", ("tmm-img", "v10.1")), ("reg:5000/a/tmm-img", ("tmm-img", "")),
    ("repo/x:1@sha256:abc", ("x", "1")), ("repo/x@sha256:abc", ("x", ""))])
def test_image_parsing(image, expected):
    assert releases.split_image(image) == expected


@pytest.mark.parametrize("release,version,labels,spec,flagged", [
    ("2.4.3", "v1.35.2", None, {}, False),
    ("2.4.3", "v1.32.0", None, {}, True),
    ("2.4.3", "v1.30.1", {"f5-tmm": "true"}, {}, False),  # a DPU node
    ("2.4.3", "v1.30.1", None, {"dpu": {"enabled": False}}, True),  # 1.30 is listed for DPU installs only
    ("2.4.3", "v1.33.1", {"node.openshift.io/os_id": "rhel"}, {}, False),
    ("2.4.0", "v1.33.1", {"node.openshift.io/os_id": "rhel"}, {}, True),  # 4.20 was added in 2.4.1
    ("2.4.2", "v1.20.0", None, {}, False),  # no list on file, so nothing is claimed
    ("2.4.3", "v1.20.0", {"robin.io/x": "y"}, {}, False),
])
def test_supported_platforms(tmp_path, release, version, labels, spec, flagged):
    findings = review(tmp_path, replace(healthy(), node(version, labels), instance(release, **spec)))
    assert ("VER003" in checks(findings)) == flagged


def test_newer_patch(tmp_path):
    assert "VER005" in checks(review(tmp_path / "a", replace(healthy(), instance("2.4.1-x"))))
    assert "VER005" not in checks(review(tmp_path / "b", replace(healthy(), instance("2.4.4-x"))))


def test_mixed_releases_and_nodes(tmp_path):
    second = node("v1.34.0")
    second["metadata"]["name"] = "worker-2"
    findings = review(tmp_path, healthy() + [instance("2.3.4-x", "other"), second])
    assert {"VER002", "VER004"} <= checks(findings)


MANIFEST = {"releases": [{"version": "2.4.3", "docker_images": [{"name": "images/tmm-img", "version": "v2"}]},
                         {"version": "2.4.2", "docker_images": [{"name": "images/tmm-img", "version": "v1"}]}]}


@pytest.mark.parametrize("tag,flagged", [("v1", True), ("v2", False)])
def test_images_against_manifest(tmp_path, tag, flagged):
    tmm = pod("f5-tmm-abc", NS, [container("f5-tmm")], {"containers": [{"name": "f5-tmm", "image": f"r/images/tmm-img:{tag}"}]})
    assert ("VER006" in checks(review(tmp_path, replace(healthy(), tmm), manifest=MANIFEST))) == flagged


# --- known issues -----------------------------------------------------------

BACKOFF = {"lastFailureTime": "2026-12-01T01:00:00Z", "failedIssuanceAttempts": 4}


def certificate(ready):
    return obj("Certificate", "tls", CORE, "cert-manager.io/v1",
               spec={"issuerRef": {"kind": "ClusterIssuer", "name": "f5-cne-internal-ca"}},
               status={"conditions": [cond("Ready", ready), cond("Issuing", "False")], **BACKOFF})


def shared_claim():
    out = [obj("PersistentVolumeClaim", "tmm-data", NS, spec={"accessModes": ["ReadWriteOnce"]}, status={"phase": "Bound"})]
    for name, phase in (("f5-tmm-abc", "Running"), ("f5-tmm-def", "Pending")):
        out.append(pod(name, NS, phase=phase, spec={"containers": [], "volumes": [
            {"persistentVolumeClaim": {"claimName": "tmm-data"}}]}, conditions=[
                cond("PodScheduled", "False", "", "volume conflict")] if phase == "Pending" else []))
    return out


ISSUES = [
    ("2569605", "2.4.2", "2.4.0", [obj("License", "f5-cne-cluster-license", CORE, F5, status={
        "state": "Failed", "conditions": [cond("LicenseActive", "False", "", "JWT verification failed: x509 expired")]})], {}),
    ("2331381", "2.4.3", "2.3.4", [obj("F5SPKVlan", "external", NS, F5, spec={"selfip_v4s": ["10.1.0.1"]}, status={
        "conditions": [cond("Programmed", "False", "", "Waiting for one or more dependent CRs to be applied")]})], {}),
    ("2284409", "2.3.4", "2.3.0", [obj("Gateway", "gw", NS, GW, spec={"gatewayClassName": "bnk"}, status={
        "conditions": [cond("Programmed", "False", "AddressNotAssigned", "IP pool exhausted")]})], {}),
    ("2483173", "2.4.0", "2.4.1", [], {"f5-cne-controller.log": "listen tcp :8080: bind: address already in use\n"}),
    ("2711637", "2.4.2", "2.4.3", shared_claim(), {}),
    ("2690861", "2.4.2", "2.4.3", [], {"f5ingress.log": "Could not configure TMM: code = DeadlineExceeded\n"}),
    ("2482985", "2.4.1", "2.3.4", [], {"f5-observer-0.log": "query timed out in expression evaluation\n"}),
    ("2484001", "2.4.3", "2.3.4", [certificate("False")], {}),
    ("2483861", "2.4.3", "2.3.4", [certificate("True")], {}),
    ("2471977", "2.2.4", "2.5.0", [obj("CustomResourceDefinition", "f5-big-gslb-instances.k8s.f5.com",
                                       status={"storedVersions": ["v1alpha1"]})], {}),
]


def test_every_known_issue_has_a_case():
    assert {i[0] for i in ISSUES} == {i.id for i in knownissues.ISSUES}


@pytest.mark.parametrize("issue,affected,clear,changed,logs", ISSUES, ids=[i[0] for i in ISSUES])
def test_known_issue(tmp_path, issue, affected, clear, changed, logs):
    def found(folder, release):
        findings = review(tmp_path / folder, replace(healthy(), *changed), logs, releases.parse(release))
        return [f for f in findings if f.check == "KNI001"]
    assert [issue in f.title for f in found("a", affected)] == [True]
    assert found("b", clear) == []
    assert found("c", None) or releases.parse("2.4.3") not in next(i for i in knownissues.ISSUES if i.id == issue).listed


def test_healthy_cluster_matches_no_known_issue(tmp_path):
    assert "KNI001" not in checks(review(tmp_path, healthy(), release=(2, 4, 0)))


def test_known_issue_explains_its_finding(tmp_path):
    findings = review(tmp_path, replace(healthy(), *ISSUES[0][3]), release=(2, 4, 2))
    license = next(f for f in findings if f.check == "LIC001")
    assert license.cause.check == "KNI001" and not license.links[0].direct


# --- reading the archive ----------------------------------------------------


@pytest.mark.parametrize("prefix", ["", "./", "qkview-1/"])
@pytest.mark.parametrize("mode,name", [("w:gz", "qk.tar.gz"), ("w", "qk.tar"), ("w:gz", "qk.qkview")])
def test_archive_gives_the_same_report(tmp_path, capsys, mode, name, prefix):
    folder = write(tmp_path / "out", [], None)
    write(folder / prefix, cert_outage(), {"f5-tmm.log": "2026-12-01T09:00:00Z ERR_RTE\n"}, layout="nested")
    with tarfile.open(tmp_path / name, mode) as tar:
        for path in sorted(p for p in folder.rglob("*") if p.is_file()):
            tar.add(path, arcname=prefix + str(path.relative_to(folder / prefix)))
    reports = []
    for path in (folder, tmp_path / name):
        assert cli.main(["analyze", str(path), "-f", "json"]) == 1
        data = json.loads(capsys.readouterr().out)
        reports.append((data["findings"], data["bundle"]["resources"]))
    assert reports[0] == reports[1]


def test_cut_off_archive_is_reported(tmp_path, capsys):
    folder = write(tmp_path / "out", healthy(), {"noise.log": "".join(f"{os.urandom(30).hex()}\n" for _ in range(4000))}, "single")
    with tarfile.open(tmp_path / "full.tgz", "w:gz") as tar:
        tar.add(folder, arcname=".")
    data = (tmp_path / "full.tgz").read_bytes()
    (tmp_path / "cut.tgz").write_bytes(data[: len(data) // 2])
    cli.main(["analyze", str(tmp_path / "cut.tgz")])
    assert "could not be read" in capsys.readouterr().out


# --- redaction and HTML -----------------------------------------------------

PRIVATE = ["acme", "10.77.1.5", "fd00:77::5", "worker-paris", "paris-gw", "bob@", "00:11:22:33:44:55",
           "3f2b8c1e-1111-2222-3333-444455556666", "SECRETPART"]


def private_bundle(root):
    n = node("v1.32.0")
    n["metadata"]["name"] = "worker-paris.acme.example"
    line = ("2026-12-01T09:00:00Z ERR_RTE via 10.77.1.5 fd00:77::5 host db.acme.example bob@acme.example "
            "00:11:22:33:44:55 3f2b8c1e-1111-2222-3333-444455556666 eyJhbGciOi.SECRETPART.sig on worker-paris.acme.example\n")
    objects = replace([o for o in healthy() if o["kind"] != "Node"], n, vlan("internal", ["10.77.1.5"], mtu=9999)) + [
        obj("Gateway", "paris-gw", "acme-shop", GW, spec={"gatewayClassName": "gone"},
            status={"conditions": [{**cond("Programmed", "False", "", "no address for paris-gw in acme-shop"),
                                    "lastTransitionTime": "2026-12-01T08:00:00Z"}]}),
        obj("F5SPKEgress", "acme-egress", NS, F5, spec={"egressSnatpool": "acme-pool"}),
        obj("PersistentVolumeClaim", "f5-data", NS, spec={"storageClassName": "acme-nfs"}, status={"phase": "Pending"}),
        obj("StorageClass", "acme-nfs")]
    return str(write(root, objects, {"acme-shop/f5-tmm.log": line, "acmecorp/out/acmeweb-7.log": "2026-12-01T09:01:00Z too many open files\n", "f5-spk-cwc.log": "<script>alert(1)</script> License expired on x\n"}))


@pytest.mark.parametrize("command", [["analyze", "-f", "html"], ["analyze", "-f", "json", "--redact"],
                                     ["analyze", "--redact", "-v"], ["analyze", "-f", "markdown", "--redact"],
                                     ["timeline", "--redact"], ["timeline", "-f", "json", "--redact"]])
def test_redaction_leaves_nothing_private(tmp_path, capsys, command):
    path = private_bundle(tmp_path / "acme-qk")
    cli.main([command[0], path, *command[1:]])
    out = capsys.readouterr().out
    assert [p for p in PRIVATE if p in out] == []
    assert "f5-bnk" in out or "tmm" in out  # BNK's own names stay
    assert "2026-12-01" in out and "ip-1" in out


def test_redact_key_and_consistency(tmp_path, capsys):
    path, key = private_bundle(tmp_path / "qk"), tmp_path / "key.json"
    cli.main(["analyze", path, "-f", "json", "--redact", "--redact-key", str(key)])
    data = json.loads(key.read_text())
    assert data["node-1"] == "worker-paris.acme.example" and "10.77.1.5" in data.values()
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert set(re.findall(r"\bip-\d+\b", capsys.readouterr().out)) <= set(data)


def test_unredacted_is_the_default_for_text(tmp_path, capsys):
    cli.main(["analyze", private_bundle(tmp_path / "qk")])
    assert "paris-gw" in capsys.readouterr().out


def test_html_is_safe_and_stands_alone(tmp_path, capsys):
    cli.main(["analyze", private_bundle(tmp_path / "qk"), "-f", "html", "--no-redact"])
    out = capsys.readouterr().out
    assert "<script" not in out and "&lt;script&gt;" in out
    assert not re.search(r"(?:\ssrc=|@import|url\()", out)
    assert "not redacted" in out and "paris-gw" in out


@pytest.mark.parametrize("options", [["--release", "x"], ["--manifest", "/nope"], ["--redact-key", "/tmp/x"]])
def test_bad_options(tmp_path, options):
    with pytest.raises(SystemExit) as exc:
        cli.main(["analyze", str(write(tmp_path / "qk", healthy())), *options])
    assert exc.value.code == 2
