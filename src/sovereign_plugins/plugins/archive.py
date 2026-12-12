from __future__ import annotations

import io
import re
import struct
import zipfile
from typing import Any

from ..contracts import PluginManifest, PluginRequest, PluginResult

MAX_MEMBERS_DEFAULT = 10_000
MAX_MEMBERS_CEILING = 100_000
MAX_NAME_CHARS = 1024
_CENTRAL_HEADER = struct.Struct("<4s4B4HL2L5H2L")  # zipfile.structCentralDir
_CENTRAL_SIGNATURE = b"PK\x01\x02"
_DRIVE = re.compile(r"^[A-Za-z]:")


class ArchiveLimitExceeded(ValueError):
    """The archive's central directory holds more members than the configured limit."""


def _count_central_directory(data: bytes, limit: int) -> int:
    """Count central-directory records exactly as ``zipfile`` will parse them, without parsing.

    ``zipfile`` walks the directory by its byte size and ignores the declared entry count, so the
    declared count cannot be trusted. The directory is located with zipfile's own end-record
    reader so both agree on where it starts; if that reader is unavailable, inspection is refused.
    Raises ArchiveLimitExceeded as soon as ``limit`` is passed and BadZipFile for a malformed
    directory.
    """
    required = ("_EndRecData", "_ECD_SIZE", "_ECD_LOCATION", "_ECD_SIGNATURE",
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
    directory = memoryview(data)[start:start + size_cd]
    position = members = 0
    while position < size_cd:
        header = directory[position:position + _CENTRAL_HEADER.size]
        if len(header) != _CENTRAL_HEADER.size:
            raise zipfile.BadZipFile("Truncated central directory")
        fields = _CENTRAL_HEADER.unpack(header)
        if fields[0] != _CENTRAL_SIGNATURE:
            raise zipfile.BadZipFile("Bad magic number for central directory")
        members += 1
        if members > limit:
            raise ArchiveLimitExceeded(f"more than {limit} members")
        name_len, extra_len, comment_len = fields[12], fields[13], fields[14]
        position += _CENTRAL_HEADER.size + name_len + extra_len + comment_len
    return members


class ArchiveInspector:
    manifest = PluginManifest("archive.inspect", "1.0.0", "Inspect ZIP members without extraction", (".zip",), True)

    @staticmethod
    def member_limit(options: dict[str, Any]) -> int:
        return max(1, min(int(options.get("max_members", MAX_MEMBERS_DEFAULT)), MAX_MEMBERS_CEILING))

    def run(self, request: PluginRequest) -> PluginResult:
        result = PluginResult(self.manifest.plugin_id, self.manifest.version, request.input_sha256)
        data = request.read_bytes()
        limit = self.member_limit(request.options)
        try:
            counted = _count_central_directory(data, limit)
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                members = archive.infolist()
                if len(members) != counted:  # the pre-count and zipfile must agree, or fail closed
                    raise RuntimeError("central directory count disagrees with zipfile")
                total = 0
                for member in members:
                    normalized = member.filename.replace("\\", "/")
                    unsafe = normalized.startswith("/") or bool(_DRIVE.match(normalized)) or ".." in normalized.split("/")
                    total += member.file_size
                    finding = {"member": normalized[:MAX_NAME_CHARS], "size": member.file_size, "unsafe_path": unsafe}
                    if len(normalized) > MAX_NAME_CHARS:
                        finding["member_truncated"] = True
                    result.findings.append(finding)
                result.artifacts.append({"kind": "archive_manifest", "members": len(members), "expanded_bytes": total, "sizes_are_declared": True})
        except ArchiveLimitExceeded as exc:
            result.errors.append(type(exc).__name__)
            result.artifacts.append({"kind": "archive_limit", "limit": "max_members", "value": limit})
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            result.errors.append(type(exc).__name__)
        return result
