"""Small ZIP v0.1 budget checks. No wall-clock sleeps or large archives."""
import json
import struct
import zipfile

import pytest

from sovereign_plugins.cli import main
from sovereign_plugins.contracts import PluginRequest, PluginResult, canonical_json
from sovereign_plugins.plugins import archive as z


def fixture(tmp_path, names=("é", 'q"\t', "../x")):
    path = tmp_path / "tiny.zip"
    with zipfile.ZipFile(path, "w") as out:
        out.comment = b"end"
        for name in names:
            info = zipfile.ZipInfo(name)
            info.extra = struct.pack("<HH", 123, 1) + b"x"
            info.comment = b"cc"
            out.writestr(info, b"v")
    return PluginRequest.from_path(path)


def wire(value):
    return canonical_json(value).encode("utf-8")


def policy(monkeypatch, **limits):
    for key, value in limits.items():
        monkeypatch.setattr(z, key, value, raising=False)


def forbid(*args, **kwargs):
    pytest.fail("normal ZIP parser ran after refusal")


def test_defaults():
    assert z.MAX_METADATA_BYTES == z.MAX_JSON_BYTES == 8 * 1024**2
    assert z.SUMMARY_RESERVE == 1024
    assert z.DEADLINE_SECONDS == 10


def test_metadata_boundary(tmp_path, monkeypatch):
    names = ("é", "b")
    req = fixture(tmp_path, names)
    total = 22 + 3 + sum(46 + len(n.encode()) + 5 + 2 for n in names)
    policy(monkeypatch, MAX_METADATA_BYTES=total)
    assert len(z.ArchiveInspector().run(req).findings) == 2
    policy(monkeypatch, MAX_METADATA_BYTES=total - 1)
    monkeypatch.setattr(z.zipfile, "ZipFile", forbid)
    result = z.ArchiveInspector().run(req)
    assert result.errors == ["ArchiveLimitExceeded"] and not result.findings
    assert result.artifacts[0]["limit"] == "max_metadata_bytes"


def test_zip64_end_budget(tmp_path, monkeypatch):
    monkeypatch.setattr(zipfile, "ZIP64_LIMIT", 0)
    req = fixture(tmp_path, ("a",))
    data = req.content
    assert b"PK\x06\x06" in data
    size = len(data) - data.index(b"PK\x01\x02")
    policy(monkeypatch, MAX_METADATA_BYTES=size)
    assert len(z.ArchiveInspector().run(req).findings) == 1
    policy(monkeypatch, MAX_METADATA_BYTES=size - 1)
    monkeypatch.setattr(z.zipfile, "ZipFile", forbid)
    assert z.ArchiveInspector().run(req).errors == ["ArchiveLimitExceeded"]


def test_record_overrun(tmp_path, monkeypatch):
    req = fixture(tmp_path, ("a",))
    data = bytearray(req.content)
    struct.pack_into("<H", data, data.index(b"PK\x01\x02") + 32, 3)
    req.path.write_bytes(data)
    monkeypatch.setattr(z.zipfile, "ZipFile", forbid)
    assert z.ArchiveInspector().run(PluginRequest.from_path(req.path)).errors == ["BadZipFile"]


def expected(req):
    result = PluginResult("archive.inspect", "1.0.0", req.input_sha256)
    result.findings = [{"member": n, "size": 1, "unsafe_path": n == "../x"}
                       for n in ("é", 'q"\t', "../x")]
    result.artifacts = [{"kind": "archive_manifest", "members": 3, "expanded_bytes": 3,
                         "sizes_are_declared": True}]
    return result


def room(req, n):
    empty = PluginResult("archive.inspect", "1.0.0", req.input_sha256)
    return len(wire(empty.to_dict())) + 1024 + len(wire(expected(req).findings[:n])) - 2


def test_exact_fit_and_ordinary_bytes(tmp_path, monkeypatch):
    req = fixture(tmp_path)
    policy(monkeypatch, MAX_JSON_BYTES=room(req, 3))
    result = z.ArchiveInspector().run(req)
    assert wire(result.to_dict()) == wire(expected(req).to_dict())
    assert not (tmp_path.parent / "x").exists()


@pytest.mark.parametrize("fits", [0, 1, 2])
@pytest.mark.usefixtures("cli_in_process")
def test_first_excess_and_cli(tmp_path, monkeypatch, capsys, fits):
    req = fixture(tmp_path)
    cap = room(req, fits + 1) - 1
    policy(monkeypatch, MAX_JSON_BYTES=cap)
    assert main(["run", "archive.inspect", str(req.path)]) == 2
    raw = capsys.readouterr().out.rstrip("\n").encode()
    assert len(raw) <= cap
    out = json.loads(raw)
    assert out["errors"] == ["ArchiveLimitExceeded"]
    assert out["findings"] == expected(req).findings[:fits]
    assert out["artifacts"] == [{"kind": "archive_limit", "complete": False,
        "truncated": True, "reason": "max_output_bytes", "members_total": 3,
        "members_reported": fits, "members_omitted": 3 - fits}]


def test_incremental_only(tmp_path, monkeypatch):
    req = fixture(tmp_path)
    cap = room(req, 1)
    policy(monkeypatch, MAX_JSON_BYTES=cap)
    seen = []
    original = json.dumps

    def spy(obj, **kwargs):
        if isinstance(obj, dict):
            assert not obj.get("findings")
            if "member" in obj:
                seen.append(obj["member"])
        assert not isinstance(obj, list) or not obj
        return original(obj, **kwargs)

    monkeypatch.setattr(json, "dumps", spy)
    result = z.ArchiveInspector().run(req)
    assert seen == ["é", 'q"\t']
    assert len(result.findings) == 1


@pytest.mark.parametrize("phase", ["read", "preflight", "parse", "enumerate", "finish"])
def test_deadline(tmp_path, monkeypatch, phase):
    req = fixture(tmp_path)
    cap = room(req, 3)
    policy(monkeypatch, MAX_JSON_BYTES=cap)
    now = 20
    original = zipfile.ZipFile

    def expire():
        nonlocal now
        now = 30

    if phase == "read":
        read = PluginRequest.read_bytes

        def slow_read(self):
            expire()
            return read(self)

        monkeypatch.setattr(PluginRequest, "read_bytes", slow_read)
        monkeypatch.setattr(z, "_count_central_directory", forbid)
    elif phase == "preflight":
        header = z._CENTRAL_HEADER

        class Header:
            size = header.size

            @staticmethod
            def unpack(data):
                assert now < 30
                expire()
                return header.unpack(data)

        monkeypatch.setattr(z, "_CENTRAL_HEADER", Header)
        monkeypatch.setattr(zipfile, "ZipFile", forbid)
    else:
        class SlowZip(original):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                if phase == "parse":
                    expire()

            def infolist(self):
                assert phase != "parse"
                return super().infolist()

            def __exit__(self, *args):
                if phase == "finish":
                    expire()
                return super().__exit__(*args)

        monkeypatch.setattr(zipfile, "ZipFile", SlowZip)
        if phase == "enumerate":
            class Drive:
                @staticmethod
                def match(name):
                    assert now < 30
                    expire()
                    return None

            monkeypatch.setattr(z, "_DRIVE", Drive)
    result = z.ArchiveInspector(clock=lambda: now).run(req)
    assert result.errors == ["ArchiveDeadlineExceeded"]
    assert not result.findings and not result.artifacts
    assert len(wire(result.to_dict())) <= cap


def test_reserve_covers_widest_summary(tmp_path, monkeypatch):
    req = fixture(tmp_path)
    result = PluginResult("archive.inspect", "1.0.0", req.input_sha256)
    start = len(wire(result.to_dict()))
    result.errors.append("ArchiveLimitExceeded")
    result.artifacts.append({"kind": "archive_limit", "complete": False,
        "truncated": True, "reason": "max_output_bytes", "members_total": 100000,
        "members_reported": 100000, "members_omitted": 100000})
    assert len(wire(result.to_dict())) - start <= z.SUMMARY_RESERVE
    result.artifacts = [{"kind": "archive_manifest", "members": 100000,
        "expanded_bytes": 100000 * (2**64 - 1), "sizes_are_declared": True}]
    assert len(wire(result.to_dict())) - start <= z.SUMMARY_RESERVE
