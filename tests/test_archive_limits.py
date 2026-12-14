"""Regression tests for scan 5b5d3ea9 finding 3: ZIP enumeration must be bounded before parsing."""

import struct
import tracemalloc
import zipfile
from pathlib import Path

import pytest

from sovereign_plugins.contracts import PluginRequest
from sovereign_plugins.plugins import archive as archive_module
from sovereign_plugins.plugins.archive import ArchiveInspector


def _zip(path: Path, names, **kwargs) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED, **kwargs) as archive:
        for name in names:
            archive.writestr(name, b"")
    return path


def _run(path: Path, **options):
    return ArchiveInspector().run(PluginRequest.from_path(path, options=options))


def _forbid_zipfile(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("zipfile.ZipFile was asked to parse an over-limit archive")

    monkeypatch.setattr(archive_module.zipfile, "ZipFile", refuse)


def test_over_limit_archive_is_refused_before_parsing(tmp_path, monkeypatch):
    path = _zip(tmp_path / "many.zip", (f"m{i}" for i in range(2000)))
    _forbid_zipfile(monkeypatch)
    result = _run(path, max_members=100)
    assert result.errors == ["ArchiveLimitExceeded"]
    assert result.findings == []


def test_enumeration_memory_is_bounded(tmp_path):
    path = _zip(tmp_path / "huge.zip", (f"{i:x}" for i in range(100_000)))
    request = PluginRequest.from_path(path)
    tracemalloc.start()
    result = ArchiveInspector().run(request)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert result.errors == ["ArchiveLimitExceeded"]
    assert peak < 5_000_000, f"parsed the whole central directory: peak {peak} bytes"


def test_declared_entry_count_cannot_hide_members(tmp_path, monkeypatch):
    path = _zip(tmp_path / "liar.zip", (f"m{i}" for i in range(500)))
    data = bytearray(path.read_bytes())
    eocd = data.rfind(b"PK\x05\x06")
    struct.pack_into("<HH", data, eocd + 8, 1, 1)  # claim one entry on this disk and in total
    path.write_bytes(bytes(data))
    _forbid_zipfile(monkeypatch)
    result = _run(path, max_members=100)
    assert result.errors == ["ArchiveLimitExceeded"]


def test_zip64_directory_is_counted(tmp_path):
    path = _zip(tmp_path / "z64.zip", (f"{i:x}" for i in range(70_000)))
    assert b"PK\x06\x06" in path.read_bytes()[-200:], "fixture must use a Zip64 end record"
    assert _run(path, max_members=1000).errors == ["ArchiveLimitExceeded"]
    accepted = _run(path, max_members=100_000)
    assert accepted.errors == []
    assert accepted.artifacts[0]["members"] == 70_000


def test_within_limits_output_is_unchanged(tmp_path):
    path = _zip(tmp_path / "ok.zip", ["a.txt", "dir/b.txt", "../escape.txt"])
    result = _run(path)
    assert result.errors == []
    assert [f["member"] for f in result.findings] == ["a.txt", "dir/b.txt", "../escape.txt"]
    assert [f["unsafe_path"] for f in result.findings] == [False, False, True]
    assert result.artifacts[0]["members"] == 3
    assert result.artifacts[0]["expanded_bytes"] == 0


def test_prepended_data_is_still_counted(tmp_path):
    inner = _zip(tmp_path / "inner.zip", (f"m{i}" for i in range(50)))
    path = tmp_path / "sfx.zip"
    path.write_bytes(b"#!stub " * 20 + inner.read_bytes())
    assert _run(path, max_members=100).artifacts[0]["members"] == 50
    assert _run(path, max_members=10).errors == ["ArchiveLimitExceeded"]


def test_drive_letter_names_are_unsafe(tmp_path):
    path = _zip(tmp_path / "drives.zip", ["C:/Windows/x.txt", "C:evil.txt", "d:\\x.txt", "ok.txt"])
    flags = {f["member"]: f["unsafe_path"] for f in _run(path).findings}
    assert flags == {"C:/Windows/x.txt": True, "C:evil.txt": True, "d:/x.txt": True, "ok.txt": False}


def test_long_member_names_are_capped_in_output(tmp_path):
    long_name = "../" + "a" * 5000
    path = _zip(tmp_path / "long.zip", [long_name])
    finding = _run(path).findings[0]
    assert len(finding["member"]) <= 1024
    assert finding["member_truncated"] is True
    assert finding["unsafe_path"] is True  # judged on the full name


def test_sizes_are_labelled_as_declared(tmp_path):
    path = _zip(tmp_path / "ok.zip", ["a.txt"])
    assert _run(path).artifacts[0]["sizes_are_declared"] is True


def test_corrupt_directory_is_still_a_bad_zip(tmp_path):
    path = _zip(tmp_path / "bad.zip", ["a.txt"])
    data = bytearray(path.read_bytes())
    data[data.find(b"PK\x01\x02")] = 0
    path.write_bytes(bytes(data))
    assert _run(path).errors == ["BadZipFile"]


def test_member_limit_option_is_clamped():
    assert ArchiveInspector.member_limit({}) == 10_000
    assert ArchiveInspector.member_limit({"max_members": 5}) == 5
    assert ArchiveInspector.member_limit({"max_members": 10**9}) == 100_000
    assert ArchiveInspector.member_limit({"max_members": 0}) == 1


def test_count_disagreement_with_zipfile_fails_closed(tmp_path, monkeypatch):
    path = _zip(tmp_path / "ok.zip", ["a.txt", "b.txt"])
    monkeypatch.setattr(archive_module, "_count_central_directory", lambda data, limit, *args: 1)
    result = _run(path)
    assert result.errors == ["RuntimeError"]
    assert result.findings == []
