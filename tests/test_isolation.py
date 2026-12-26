"""Findings 1, 2 and 4: limits that the operating system enforces around real parsing."""
import hashlib
import io
import os
import re
import time
import zipfile
import zlib
from pathlib import Path

import pytest

from sovereign_plugins import isolation
from sovereign_plugins.bounded_worker import MIB, Limits
from sovereign_plugins.contracts import PluginRequest, canonical_json
from sovereign_plugins.plugins import document
from sovereign_plugins.plugins.archive import MAX_JSON_BYTES, MAX_MEMBERS_CEILING, MAX_MEMBERS_DEFAULT
from sovereign_plugins.plugins.claims import MAX_OUTPUT_BYTES
from sovereign_plugins.registry import default_registry

from test_document_limits import _pdf


def request(name, data, **options):
    return PluginRequest(Path(name), hashlib.sha256(data).hexdigest(), options, data)


def limited(megabytes, seconds=60.0):
    return Limits(seconds=seconds, memory_bytes=megabytes * MIB, stdout_bytes=isolation.MAX_RESULT_BYTES)


def archive(members, level=zipfile.ZIP_DEFLATED):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", level) as target:
        for name, data in members:
            target.writestr(name, data)
    return buffer.getvalue()


SAMPLES = {
    "archive.inspect": ("a.zip", archive([("a/b.txt", b"x"), ("../up", b"y")])),
    "research.claims": ("a.md", b"research required https://example.invalid/x\n"),
    "document.extract": ("a.md", "caf\u00e9 \u2028 \U0001f600".encode()),
    "privacy.detect": ("a.txt", b"a@example.com"),
}


@pytest.mark.parametrize("plugin_id", SAMPLES)
def test_worker_returns_the_same_result(plugin_id):
    item = request(*SAMPLES[plugin_id])
    assert isolation.run_isolated(plugin_id, item).to_dict() == default_registry().get(plugin_id).run(item).to_dict()


def test_worker_receives_bytes_and_never_the_path(tmp_path):
    path = tmp_path / "note.txt"
    path.write_bytes(b"original")
    item = PluginRequest.from_path(path)
    path.write_bytes(b"replaced")
    assert isolation.run_isolated("document.extract", item).artifacts[0]["content"] == "original"


def test_mismatched_bytes_are_refused_before_a_worker_starts(monkeypatch):
    monkeypatch.setattr(isolation, "run_bounded", lambda *a, **k: pytest.fail("started"))
    with pytest.raises(ValueError, match="do not match"):
        isolation.run_isolated("privacy.detect", PluginRequest(Path("a.txt"), "0" * 64, {}, b"x"))


@pytest.mark.parametrize("payload", [b"", b"[]", b"{}", b"\xff", b"[" * 100_000,
                                     canonical_json({"authority": "write"}).encode()])
def test_invalid_worker_output_is_refused(monkeypatch, payload):
    from sovereign_plugins.bounded_worker import Completed
    monkeypatch.setattr(isolation, "run_bounded", lambda *a, **k: Completed(0, payload, b""))
    with pytest.raises(ValueError, match="invalid result"):
        isolation.run_isolated("privacy.detect", request("a.txt", b"x"))


def test_time_and_memory_limits_become_incomplete_results():
    item = request("a.txt", b"x")
    late = isolation.run_isolated("privacy.detect", item, limited(1024, 0.01))
    assert (late.errors, late.artifacts[0]["limit"]) == (["WorkerLimitExceeded"], "time")
    big = request("a.md", b"line\n" * (20 * MIB))  # 100 MiB cannot fit in 64
    small = isolation.run_isolated("research.claims", big, limited(64))
    assert small.errors == ["WorkerFailed"] and small.artifacts[0]["complete"] is False


# ---- finding 1


def test_pdf_run_is_isolated_for_every_caller(monkeypatch):
    pytest.importorskip("pypdf")
    seen = []
    real = isolation.run_isolated
    monkeypatch.setattr(isolation, "run_isolated", lambda *a, **k: seen.append(a[0]) or real(*a, **k))
    result = document.DocumentExtractor().run(request("a.pdf", _pdf(["ONE", "TWO"])))
    assert seen == ["document.extract"] and result.artifacts[0]["content"].split() == ["ONE", "TWO"]


def test_hostile_pdf_is_stopped_whatever_it_would_return(monkeypatch):
    pytest.importorskip("pypdf")
    stream = zlib.compress(b"BT /F1 12 Tf " + b"(a) Tj " * 1_500_000 + b"ET", 9)
    data = re.sub(rb"<< /Length \d+ >>\nstream\n.*?\nendstream", lambda _: (
        b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream"), _pdf(["MARK"]))
    assert len(data) < MIB and stream in data
    monkeypatch.setattr(isolation, "DEFAULT_LIMITS", limited(768, 3))
    started = time.monotonic()
    result = document.DocumentExtractor().run(request("a.pdf", data, max_chars=1))
    assert time.monotonic() - started < 10
    assert result.errors == ["WorkerLimitExceeded"]


def test_pdf_object_limit(monkeypatch):
    pytest.importorskip("pypdf")
    monkeypatch.setattr(document, "MAX_PDF_OBJECTS", 5)
    with pytest.raises(document.DocumentLimitExceeded):
        document._bounded_pdf_text(_pdf(["ONE", "TWO"]), 10, 10)


@pytest.mark.parametrize("name", ["a.docx", "a.pptx"])
def test_expanding_office_file_is_refused_before_conversion(name):
    data = archive([("word/document.xml", bytes(document.MAX_EXPANDED_BYTES // 2 + 1)), ("b", bytes(document.MAX_EXPANDED_BYTES // 2))])
    assert len(data) < MIB
    result = document.DocumentExtractor().run(request(name, data))
    assert (result.errors, result.artifacts) == (["DocumentLimitExceeded"], [])


def test_office_budget_is_exact_and_member_count_is_limited(monkeypatch):
    monkeypatch.setattr(document, "MAX_EXPANDED_BYTES", 10)
    document._check_office_archive(archive([("a", b"12345"), ("b", b"12345")]))
    with pytest.raises(document.DocumentLimitExceeded):
        document._check_office_archive(archive([("a", b"12345"), ("b", b"123456")]))
    monkeypatch.setattr(document, "MAX_OFFICE_MEMBERS", 1)
    with pytest.raises(ValueError, match="max_members"):
        document._check_office_archive(archive([("a", b""), ("b", b"")]))


def test_understated_member_size_cannot_expand_past_what_was_counted():
    """The budget relies on zipfile stopping at the declared size."""
    data = bytearray(archive([("a", bytes(MIB))]))
    central = data.rindex(b"PK\x01\x02")
    assert int.from_bytes(data[central + 24:central + 28], "little") == MIB
    data[central + 24:central + 28] = (10).to_bytes(4, "little")
    with zipfile.ZipFile(io.BytesIO(bytes(data))) as target:
        with target.open("a") as stream, pytest.raises(zipfile.BadZipFile):
            while block := stream.read(1 << 16):
                assert len(block) <= 10


# ---- findings 2 and 4: peak memory at the limits, enforced rather than sampled


@pytest.mark.parametrize("members", [MAX_MEMBERS_DEFAULT, MAX_MEMBERS_CEILING])
def test_archive_at_the_member_threshold_fits_a_fixed_memory_limit(members):
    data = archive([(f"m{n:06d}", b"") for n in range(members)], zipfile.ZIP_STORED)
    result = isolation.run_isolated("archive.inspect", request("a.zip", data, max_members=members), limited(384))
    assert result.errors == [] and len(result.findings) == members
    assert len(canonical_json(result.to_dict()).encode()) <= MAX_JSON_BYTES


@pytest.mark.parametrize("line", [b"citation needed\n", b"https://example.invalid/%08d\n"])
def test_large_claims_input_fits_a_fixed_memory_limit(line):
    if b"%" in line:
        data = b"".join(line % n for n in range(400_000))
    else:
        data = line * (32 * MIB // len(line))
    result = isolation.run_isolated("research.claims", request("a.md", data), limited(320))
    assert result.errors == ["ClaimsLimitExceeded"]
    summary = result.artifacts[0]
    assert summary["counts_complete"] and sum(summary["matches_seen"].values()) == data.count(b"\n")
    assert len(canonical_json(result.to_dict()).encode()) <= MAX_OUTPUT_BYTES


@pytest.mark.parametrize("name,threads", [("a.docx", "1"), ("a.PPTX", "1"), ("a.pdf", "8"), ("a.zip", "8")])
def test_only_office_conversion_runs_its_maths_library_on_one_thread(monkeypatch, name, threads):
    """Linux counts reserved memory, and OpenBLAS reserves some for every thread."""
    monkeypatch.setenv("OPENBLAS_NUM_THREADS", "8")
    monkeypatch.setattr(isolation, "_CHILD", "import os, sys; sys.stdin.buffer.read(); "
                        "sys.stdout.write(os.environ['OPENBLAS_NUM_THREADS'])")
    seen, real = [], isolation.run_bounded

    def spy(command, limits, **options):
        done = real(command, limits, **options)
        seen.append((done.stdout.decode(), limits))
        return done

    monkeypatch.setattr(isolation, "run_bounded", spy)
    with pytest.raises(ValueError):  # the stand-in child does not return a plugin result
        isolation.run_isolated("document.extract", request(name, b"x"))
    office = threads == "1"
    assert seen == [(threads, isolation.OFFICE_LIMITS if office else isolation.DEFAULT_LIMITS)]
    assert os.environ["OPENBLAS_NUM_THREADS"] == "8"
    assert (isolation.OFFICE_LIMITS.memory_bytes, isolation.OFFICE_LIMITS.seconds) == (4096 * MIB, 300)
