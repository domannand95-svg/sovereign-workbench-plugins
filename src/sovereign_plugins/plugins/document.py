from __future__ import annotations

import hashlib
import io
import zipfile
from typing import Any

from .. import isolation
from ..contracts import PluginManifest, PluginRequest, PluginResult
from .archive import _count_central_directory

MAX_CHARS_DEFAULT = 200_000
MAX_CHARS_CEILING = 1_000_000
MAX_PAGES_DEFAULT = 500
MAX_PAGES_CEILING = 2_000
MAX_PDF_OBJECTS = 500_000
MAX_OFFICE_MEMBERS = 10_000
MAX_EXPANDED_BYTES = 256 * 1024 * 1024
_DECODE_CHUNK = 64 * 1024


class DocumentLimitExceeded(ValueError):
    """Refusal before conversion or page parsing starts."""


def _check_office_archive(data: bytes) -> None:
    """Refuse a DOCX/PPTX that would expand past the budget, before any converter sees it.

    ``zipfile`` never returns more than a member's declared size (it reports a checksum error
    instead), so the declared total is an upper bound on what a zipfile-based reader decompresses.
    """
    _count_central_directory(data, MAX_OFFICE_MEMBERS, lambda: None)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if sum(member.file_size for member in archive.infolist()) > MAX_EXPANDED_BYTES:
            raise DocumentLimitExceeded("expanded bytes")


def _bounded_text(data: bytes, max_chars: int) -> tuple[str, bool]:
    """Strict UTF-8 with universal newlines, keeping at most ``max_chars`` characters.

    The remainder is still decoded (so invalid UTF-8 anywhere is refused, as before) but in
    fixed-size chunks that are discarded, so memory stays bounded by ``max_chars``.
    """
    reader = io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="strict", newline=None)
    kept = reader.read(max_chars)
    truncated = False
    while reader.read(_DECODE_CHUNK):
        truncated = True
    return kept, truncated


def _bounded_pdf_text(data: bytes, max_chars: int, max_pages: int) -> tuple[str, bool, int]:
    """Extract page text in order and stop as soon as ``max_chars`` or ``max_pages`` is reached.

    Produces the same text as joining every page with newlines and slicing to ``max_chars``.
    Per-stream decompression is additionally capped by pypdf itself.
    """
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    declared = sum(len(entries) for entries in reader.xref.values()) + len(reader.xref_objStm)
    if declared > MAX_PDF_OBJECTS:
        raise DocumentLimitExceeded("objects")
    pages = reader.pages
    total_pages = len(pages)
    parts: list[str] = []
    length = 0
    pages_read = 0
    for page in pages:
        if length >= max_chars or pages_read >= max_pages:
            break
        piece = page.extract_text() or ""
        pages_read += 1
        length += len(piece) + (1 if parts else 0)
        parts.append(piece)
    text = "\n".join(parts)
    truncated = pages_read < total_pages or len(text) > max_chars
    return text[:max_chars], truncated, pages_read


class DocumentExtractor:
    manifest = PluginManifest("document.extract", "1.0.0", "Bounded local text extraction", (".pdf", ".docx", ".pptx", ".html", ".md", ".txt"), False)

    @staticmethod
    def char_limit(options: dict[str, Any]) -> int:
        return max(0, min(int(options.get("max_chars", MAX_CHARS_DEFAULT)), MAX_CHARS_CEILING))

    @staticmethod
    def page_limit(options: dict[str, Any]) -> int:
        return max(1, min(int(options.get("max_pages", MAX_PAGES_DEFAULT)), MAX_PAGES_CEILING))

    def run(self, request: PluginRequest) -> PluginResult:
        """Complex formats are always parsed in a limited child, whoever calls this."""
        if request.path.suffix.casefold() not in {".txt", ".md", ".html"} and not isolation.inside_worker:
            return isolation.run_isolated(self.manifest.plugin_id, request)
        result = PluginResult(self.manifest.plugin_id, self.manifest.version, request.input_sha256)
        max_chars = self.char_limit(request.options)
        max_pages = self.page_limit(request.options)
        data = request.read_bytes()
        pages_read: int | None = None
        try:
            suffix = request.path.suffix.casefold()
            if suffix in {".txt", ".md", ".html"}:
                text, truncated = _bounded_text(data, max_chars)
            elif suffix == ".pdf":
                text, truncated, pages_read = _bounded_pdf_text(data, max_chars, max_pages)
            else:
                _check_office_archive(data)
                from docling.datamodel.base_models import DocumentStream
                from docling.document_converter import DocumentConverter
                source = DocumentStream(name=request.path.name, stream=io.BytesIO(data))
                # The page limit is enforced by the converter before conversion work, not after.
                converted = DocumentConverter().convert(source, max_num_pages=max_pages)
                full = converted.document.export_to_markdown()
                text, truncated = full[:max_chars], len(full) > max_chars
            encoded = text.encode("utf-8")
            artifact = {"kind": "extracted_text", "sha256": hashlib.sha256(encoded).hexdigest(), "characters": len(text), "content": text, "truncated": truncated}
            if pages_read is not None:
                artifact["pages_read"] = pages_read
            result.artifacts.append(artifact)
        except (OSError, UnicodeDecodeError, ImportError, Exception) as exc:
            result.errors.append(type(exc).__name__)
        return result
