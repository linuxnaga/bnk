import gzip
import json
import os
import tarfile

import pytest
from sample import CORE, F5, healthy, obj, replace, write

from bnk_qkview import cli
from bnk_qkview.loader import load
from bnk_qkview.logrules import component_of
from bnk_qkview.model import clean


def categories(root):
    return {f.path: f.category for f in load(str(root)).files}


def test_classification(tmp_path):
    (tmp_path / "bin").write_bytes(b"\x7fELF\0\0")
    (tmp_path / "empty").write_text("")
    (tmp_path / "core.tmm.123").write_bytes(b"\0\1")
    (tmp_path / "core.log").write_text("text\n")
    (tmp_path / "bad.json").write_text('{"kind": "Pod", ')
    (tmp_path / "bad.tar.gz").write_bytes(b"not an archive")
    (tmp_path / "bad.gz").write_bytes(b"not gzip")
    (tmp_path / "f5-tmm.log.gz").write_bytes(gzip.compress(b"ERR_RTE\n"))
    assert categories(tmp_path) == {
        "bin": "binary", "empty": "empty", "core.tmm.123": "core", "core.log": "text", "bad.json": "text",
        "bad.tar.gz": "error", "bad.gz": "error", "f5-tmm.log.gz": "text"}
    assert [h.rule_id for h in load(str(tmp_path)).log_hits] == ["LOG002"]


def test_json_log_without_log_suffix_is_scanned(tmp_path):
    (tmp_path / "f5-tmm").write_text('{"severity":"error","msg":"ERR_RTE"}\n' * 3)
    bundle = load(str(tmp_path))
    assert bundle.log_hits[0].count == 3
    assert bundle.log_hits[0].component == "tmm"


def test_symlinks_are_not_followed(tmp_path):
    (tmp_path / "secret").write_text("ERR_RTE\n")
    root = tmp_path / "qk"
    root.mkdir()
    os.symlink(tmp_path / "secret", root / "link")
    os.symlink(tmp_path, root / "dir")
    assert load(str(root)).files == []


def test_yaml_aliases_are_refused(tmp_path):
    (tmp_path / "a.yaml").write_text("a: &a [x, x]\nb: &b [*a, *a]\nkind: Pod\nmetadata: {name: p}\n")
    assert load(str(tmp_path)).resources == []


def test_archives_nested_too_deeply(tmp_path):
    inner = tmp_path / "f.txt"
    inner.write_text("x\n")
    for i in range(5):
        outer = tmp_path / f"{i}.tar"
        with tarfile.open(outer, "w") as tar:
            tar.add(inner, arcname=inner.name)
        inner.unlink()
        inner = outer
    assert "nested too deeply" in " ".join(f.detail for f in load(str(tmp_path)).files)


@pytest.mark.parametrize("path,component", [
    ("f5-cne-core/f5-spk-cwc-7d/logs/cwc.log", "cwc"), ("tmm_logs/f5-dssm-db-0/x.log", "dssm"),
    ("a/f5ingress-1/current.log", "controller"), ("a/f5-lifecycle-operator-9/x", "flo"), ("var/messages", ""),
])
def test_component_of(path, component):
    assert component_of(path) == component


def test_clean_removes_secrets_and_control_codes():
    out = clean("jwt eyJhbGciOiJ.abc.def Bearer abcdefghijkl password=hunter22 \x1b[31mred")
    assert "eyJ" not in out and "abcdefgh" not in out and "hunter22" not in out and "\x1b" not in out


@pytest.fixture
def broken(tmp_path):
    return str(write(tmp_path / "qk", replace(
        healthy(), obj("License", "f5-cne-cluster-license", CORE, F5, spec={"jwt": "eyJhbGciOi.SECRETPART.sig"},
                       status={"state": "Failed", "message": "bad eyJhbGciOi.SECRETPART.sig"})),
        {"f5-spk-cwc.log": "Failed to activate JWT: eyJhbGciOi.SECRETPART.sig\n"}))


@pytest.mark.parametrize("fmt", ["text", "markdown", "json"])
def test_reports_never_show_the_license_key(broken, capsys, fmt):
    assert cli.main(["analyze", broken, "-f", fmt]) == 1
    out = capsys.readouterr().out
    assert "LIC001" in out and "SECRETPART" not in out
    if fmt == "json":
        assert json.loads(out)["findings"][0]["severity"] == "critical"


def test_exit_codes(tmp_path, broken, capsys):
    good = str(write(tmp_path / "good", healthy()))
    assert cli.main(["analyze", good]) == 0
    assert cli.main(["analyze", broken, "--fail-on", "never"]) == 0
    assert cli.main(["inventory", good]) == 0
    assert cli.main(["checks"]) == 0
    archive = tmp_path / "qk.tar.gz"
    archive.write_bytes(b"x")
    for bad in (str(tmp_path / "nope"), str(archive)):
        with pytest.raises(SystemExit) as exc:
            cli.main(["analyze", bad])
        assert exc.value.code == 2
    assert "cannot be read as a tar archive" in capsys.readouterr().err


def test_line_numbers_and_times_across_blocks(tmp_path, monkeypatch):
    monkeypatch.setattr("bnk_qkview.loader.BLOCK", 50)
    lines = [f"2026-12-01T10:00:{i:02d}Z {'ERR_RTE' if i in (7, 41) else 'fine'}" for i in range(60)]
    (tmp_path / "f5-tmm.log").write_text("\n".join(lines))
    bundle = load(str(tmp_path))
    hit = bundle.log_hits[0]
    assert [n for n, _ in hit.samples] == [8, 42]
    assert (hit.first.second, hit.last.second, bundle.latest.second) == (7, 41, 59)
    assert bundle.files[0].detail == "60 lines, tmm"
