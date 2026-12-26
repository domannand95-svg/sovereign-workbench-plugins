"""Regression tests for scan 5b5d3ea9 finding 2: document limits must bound the work, not only the output."""

import io
import sys
import tracemalloc
import types
import zipfile
from pathlib import Path

import pytest

from sovereign_plugins import isolation
from sovereign_plugins.contracts import PluginRequest
from sovereign_plugins.plugins.document import DocumentExtractor


def _run(path: Path, **options):
    request = PluginRequest.from_path(path, options=options)
    return DocumentExtractor().run(request)


def _pdf(pages: list[str]) -> bytes:
    """Minimal multi-page PDF with one line of Helvetica text per page."""
    count = len(pages)
    objs: list[bytes] = [b"<< /Type /Catalog /Pages 2 0 R >>"]
    kids = " ".join(f"{3 + 2 * i} 0 R" for i in range(count))
    objs.append(f"<< /Type /Pages /Kids [{kids}] /Count {count} >>".encode())
    font = 3 + 2 * count
    for i, text in enumerate(pages):
        stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
        objs.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {4 + 2 * i} 0 R "
            f"/Resources << /Font << /F1 {font} 0 R >> >> >>".encode()
        )
        objs.append(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def _old_style_pdf_text(path: Path, max_chars: int) -> str:
    from pypdf import PdfReader

    return "\n".join(page.extract_text() or "" for page in PdfReader(path).pages)[:max_chars]


# ---------------------------------------------------------------- text ----


def test_text_extraction_memory_is_bounded_by_max_chars(tmp_path):
    path = tmp_path / "big.txt"
    path.write_bytes(b"abcdefghij" * 2_000_000)  # 20 MB
    request = PluginRequest.from_path(path, options={"max_chars": 1000})
    tracemalloc.start()
    result = DocumentExtractor().run(request)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < 4_000_000, f"decoded the whole input: peak {peak} bytes"
    artifact = result.artifacts[0]
    assert artifact["content"] == ("abcdefghij" * 100)
    assert artifact["truncated"] is True


def test_text_invalid_utf8_after_the_limit_is_still_refused(tmp_path):
    path = tmp_path / "bad.txt"
    path.write_bytes(b"x" * 100_000 + b"\xff")
    result = _run(path, max_chars=10)
    assert result.errors == ["UnicodeDecodeError"]
    assert result.artifacts == []


def test_text_prefix_matches_full_decode_including_newlines(tmp_path):
    path = tmp_path / "crlf.txt"
    path.write_bytes(b"ab\r\ncd\re\n" * 1000)
    full = path.read_text(encoding="utf-8")
    for limit in (1, 3, 4, 7, 9000, 10_000_000):
        artifact = _run(path, max_chars=limit).artifacts[0]
        assert artifact["content"] == full[:limit]
        assert artifact["truncated"] is (limit < len(full))


# ----------------------------------------------------------------- PDF ----


def test_pdf_stops_reading_pages_once_max_chars_is_reached(tmp_path):
    pytest.importorskip("pypdf", reason="PDF tests need pypdf (documents extra)")
    path = tmp_path / "many.pdf"
    path.write_bytes(_pdf([f"PAGE-{n:02d} body text" for n in range(1, 41)]))
    artifact = _run(path, max_chars=30).artifacts[0]
    assert artifact["pages_read"] <= 3
    assert artifact["truncated"] is True
    assert artifact["content"] == _old_style_pdf_text(path, 30)


def test_pdf_page_cap_limits_pages_read(tmp_path):
    pytest.importorskip("pypdf", reason="PDF tests need pypdf (documents extra)")
    path = tmp_path / "many.pdf"
    path.write_bytes(_pdf([f"PAGE-{n:02d}" for n in range(1, 41)]))
    artifact = _run(path, max_pages=10).artifacts[0]
    assert "PAGE-10" in artifact["content"]
    assert "PAGE-11" not in artifact["content"]
    assert artifact["pages_read"] == 10
    assert artifact["truncated"] is True


def test_pdf_within_limits_is_unchanged(tmp_path):
    pytest.importorskip("pypdf", reason="PDF tests need pypdf (documents extra)")
    path = tmp_path / "small.pdf"
    path.write_bytes(_pdf([f"PAGE-{n}" for n in range(1, 6)]))
    artifact = _run(path).artifacts[0]
    assert artifact["content"] == _old_style_pdf_text(path, 200_000)
    assert artifact["pages_read"] == 5
    assert artifact["truncated"] is False


def test_page_limit_option_is_clamped():
    assert DocumentExtractor.page_limit({}) == 500
    assert DocumentExtractor.page_limit({"max_pages": 7}) == 7
    assert DocumentExtractor.page_limit({"max_pages": 10**9}) == 2000
    assert DocumentExtractor.page_limit({"max_pages": 0}) == 1


# --------------------------------------------------------------- Office ----


def test_office_conversion_is_given_the_page_limit(tmp_path, monkeypatch):
    """docling is not installed in CI; a stand-in records how the converter is called."""
    calls = {}

    class FakeStream:
        def __init__(self, name, stream):
            calls["stream_name"] = name
            calls["stream_bytes"] = stream.read()

    class FakeConverter:
        def convert(self, source, **kwargs):
            calls["kwargs"] = kwargs
            document = types.SimpleNamespace(export_to_markdown=lambda: "converted " * 10)
            return types.SimpleNamespace(document=document)

    base_models = types.ModuleType("docling.datamodel.base_models")
    base_models.DocumentStream = FakeStream
    converter = types.ModuleType("docling.document_converter")
    converter.DocumentConverter = FakeConverter
    for name, module in {
        "docling": types.ModuleType("docling"),
        "docling.datamodel": types.ModuleType("docling.datamodel"),
        "docling.datamodel.base_models": base_models,
        "docling.document_converter": converter,
    }.items():
        monkeypatch.setitem(sys.modules, name, module)

    path = tmp_path / "deck.docx"
    monkeypatch.setattr(isolation, "inside_worker", True)  # check the converter call in this process
    office = io.BytesIO()
    with zipfile.ZipFile(office, "w") as archive:
        archive.writestr("word/document.xml", "<w/>")
    path.write_bytes(office.getvalue())
    result = _run(path, max_pages=12, max_chars=25)
    assert result.errors == []
    assert calls["stream_bytes"] == office.getvalue()
    assert calls["kwargs"].get("max_num_pages") == 12
    artifact = result.artifacts[0]
    assert artifact["content"] == ("converted " * 10)[:25]
    assert artifact["truncated"] is True
