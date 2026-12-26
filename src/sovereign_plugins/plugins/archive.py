from __future__ import annotations

import io
import re
import struct
import time
import zipfile
from collections.abc import Callable
from typing import Any

from ..contracts import PluginManifest, PluginRequest, PluginResult, canonical_json

MAX_MEMBERS_DEFAULT = 10_000
MAX_MEMBERS_CEILING = 100_000
MAX_NAME_CHARS = 1024
MAX_METADATA_BYTES = 8 * 1024**2
MAX_JSON_BYTES = 8 * 1024**2
SUMMARY_RESERVE = 1024
DEADLINE_SECONDS = 10
_CENTRAL_HEADER = struct.Struct("<4s4B4HL2L5H2L")  # zipfile.structCentralDir
_CENTRAL_SIGNATURE = b"PK\x01\x02"
_DRIVE = re.compile(r"^[A-Za-z]:")


class ArchiveLimitExceeded(ValueError):
    """Refusal before normal parsing."""

    def __init__(self, limit: str, value: int):
        super().__init__(limit)
        self.limit = limit
        self.value = value


class ArchiveDeadlineExceeded(Exception):
    """The cooperative inspection deadline has expired."""


def _count_central_directory(data: bytes, limit: int, check: Callable[[], None]) -> int:
    """Count central-directory records exactly as ``zipfile`` will parse them, without parsing.

    ``zipfile`` walks the directory by its byte size and ignores the declared entry count, so the
    declared count cannot be trusted. The directory is located with zipfile's own end-record
    reader so both agree on where it starts; if that reader is unavailable, inspection is refused.
    Raises ArchiveLimitExceeded as soon as ``limit`` is passed and BadZipFile for a malformed
    directory.
    """
    required = ("_EndRecData", "_ECD_SIZE", "_ECD_LOCATION", "_ECD_SIGNATURE", "_ECD_COMMENT_SIZE", "sizeEndCentDir",
                "stringEndArchive64", "sizeEndCentDir64", "sizeEndCentDir64Locator")
    if not all(hasattr(zipfile, name) for name in required):
        raise RuntimeError("zipfile internals changed; refusing an archive that cannot be counted")
    try:
        end_record = zipfile._EndRecData(io.BytesIO(data))  # same locator ZipFile uses
    except OSError:
        raise zipfile.BadZipFile("File is not a zip file") from None
    if not end_record:
        raise zipfile.BadZipFile("File is not a zip file")
    size_cd = end_record[zipfile._ECD_SIZE]
    location = end_record[zipfile._ECD_LOCATION]
    zip64 = end_record[zipfile._ECD_SIGNATURE] == zipfile.stringEndArchive64
    # The directory ends where the end records begin. For Zip64, Python versions differ in what
    # the reported location points at (the Zip64 record, or the classic record 76 bytes later), so
    # look at the bytes rather than copying either version's arithmetic.
    if zip64 and data[location:location + 4] != zipfile.stringEndArchive64:
        location -= zipfile.sizeEndCentDir64 + zipfile.sizeEndCentDir64Locator
    start = location - size_cd
    if start < 0:
        raise zipfile.BadZipFile("Bad offset for central directory")
    # Count encoded records (including names, extras and comments) plus both
    # kinds of end records and the archive comment. Never charge a prepended stub.
    end = location
    if zip64:
        if (data[end:end + 4] != zipfile.stringEndArchive64
                or end + zipfile.sizeEndCentDir64 > len(data)
                or struct.unpack_from("<Q", data, end + 4)[0] != zipfile.sizeEndCentDir64 - 12):
            raise zipfile.BadZipFile("Unsupported Zip64 end record")
        end += zipfile.sizeEndCentDir64 + zipfile.sizeEndCentDir64Locator
    end += zipfile.sizeEndCentDir + end_record[zipfile._ECD_COMMENT_SIZE]
    if end > len(data):
        raise zipfile.BadZipFile("Truncated end record")
    if end - start > MAX_METADATA_BYTES:
        raise ArchiveLimitExceeded("max_metadata_bytes", MAX_METADATA_BYTES)
    directory = memoryview(data)[start:start + size_cd]
    position = members = 0
    while position < size_cd:
        check()
        header = directory[position:position + _CENTRAL_HEADER.size]
        if len(header) != _CENTRAL_HEADER.size:
            raise zipfile.BadZipFile("Truncated central directory")
        fields = _CENTRAL_HEADER.unpack(header)
        if fields[0] != _CENTRAL_SIGNATURE:
            raise zipfile.BadZipFile("Bad magic number for central directory")
        members += 1
        if members > limit:
            raise ArchiveLimitExceeded("max_members", limit)
        name_len, extra_len, comment_len = fields[12], fields[13], fields[14]
        position += _CENTRAL_HEADER.size + name_len + extra_len + comment_len
        if position > size_cd:
            raise zipfile.BadZipFile("Central directory record exceeds directory")
    return members


class ArchiveInspector:
    manifest = PluginManifest("archive.inspect", "1.0.0", "Inspect ZIP members without extraction", (".zip",), True)

    def __init__(self, *, clock: Callable[[], float] = time.monotonic):
        self._clock = clock

    @staticmethod
    def member_limit(options: dict[str, Any]) -> int:
        return max(1, min(int(options.get("max_members", MAX_MEMBERS_DEFAULT)), MAX_MEMBERS_CEILING))

    def run(self, request: PluginRequest) -> PluginResult:
        deadline = self._clock() + DEADLINE_SECONDS

        def check() -> None:
            if self._clock() >= deadline:
                raise ArchiveDeadlineExceeded

        result = PluginResult(self.manifest.plugin_id, self.manifest.version, request.input_sha256)
        try:
            check()
            data = request.read_bytes()
            check()
            try:
                self._inspect(data, self.member_limit(request.options), result, check)
            except ArchiveLimitExceeded as exc:
                result.errors.append(type(exc).__name__)
                result.artifacts.append({"kind": "archive_limit", "limit": exc.limit, "value": exc.value})
            except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
                result.errors.append(type(exc).__name__)
            check()
        except ArchiveDeadlineExceeded:
            result.findings.clear()
            result.artifacts.clear()
            result.errors = ["ArchiveDeadlineExceeded"]
        return result

    @staticmethod
    def _inspect(data: bytes, limit: int, result: PluginResult, check: Callable[[], None]) -> None:
        counted = _count_central_directory(data, limit, check)
        # The empty envelope includes the array brackets. Reserve space for
        # bounded artifacts and errors, then charge only each entry and comma.
        remaining = MAX_JSON_BYTES - len(canonical_json(result.to_dict()).encode("utf-8")) - SUMMARY_RESERVE
        check()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            check()
            members = archive.infolist()
            if len(members) != counted:
                raise RuntimeError("central directory count disagrees with zipfile")
            total = 0
            for member in members:
                check()
                normalized = member.filename.replace("\\", "/")
                unsafe = normalized.startswith("/") or bool(_DRIVE.match(normalized)) or ".." in normalized.split("/")
                finding = {"member": normalized[:MAX_NAME_CHARS], "size": member.file_size, "unsafe_path": unsafe}
                if len(normalized) > MAX_NAME_CHARS:
                    finding["member_truncated"] = True
                cost = len(canonical_json(finding).encode("utf-8")) + int(bool(result.findings))
                check()
                if cost > remaining:
                    reported = len(result.findings)
                    result.errors.append("ArchiveLimitExceeded")
                    result.artifacts.append({
                        "kind": "archive_limit", "complete": False, "truncated": True,
                        "reason": "max_output_bytes", "members_total": counted,
                        "members_reported": reported, "members_omitted": counted - reported,
                    })
                    return
                remaining -= cost
                total += member.file_size
                result.findings.append(finding)
            result.artifacts.append({"kind": "archive_manifest", "members": counted,
                                     "expanded_bytes": total, "sizes_are_declared": True})
