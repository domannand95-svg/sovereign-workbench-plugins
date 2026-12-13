from __future__ import annotations

import hashlib
import io
import json
import os
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol


@dataclass(frozen=True)
class PluginManifest:
    plugin_id: str
    version: str
    description: str
    accepted_suffixes: tuple[str, ...]
    deterministic: bool
    network: str = "denied"
    requested_capabilities: tuple[str, ...] = ("filesystem.read",)


DEFAULT_MAX_BYTES = 100 * 1024 * 1024


@dataclass(frozen=True)
class PluginRequest:
    """An input bound to its SHA-256.

    ``content`` holds the exact bytes that were hashed. Plugins must analyse ``read_bytes()``,
    never reopen ``path``: ``path`` is for naming and file-type decisions only.
    """

    path: Path
    input_sha256: str
    options: dict[str, Any] = field(default_factory=dict)
    content: bytes | None = field(default=None, repr=False, compare=False)

    @classmethod
    def from_path(cls, path: Path, max_bytes: int = DEFAULT_MAX_BYTES, options: dict[str, Any] | None = None) -> "PluginRequest":
        """Read the input once and bind the request to the hash of exactly those bytes."""
        data = read_input(path, max_bytes)
        return cls(Path(path), hashlib.sha256(data).hexdigest(), dict(options or {}), data)

    def read_bytes(self, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
        """The bytes this request is bound to. Raises ValueError if they do not match the hash."""
        data = self.content if self.content is not None else read_input(self.path, max_bytes)
        if hashlib.sha256(data).hexdigest() != self.input_sha256:
            raise ValueError("Input bytes do not match the recorded SHA-256")
        return data


@dataclass
class PluginResult:
    plugin_id: str
    plugin_version: str
    input_sha256: str
    status: str = "candidate"
    findings: list[dict[str, Any]] = field(default_factory=list)
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    requested_actions: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"contract_version": "sovereign.plugin.result.v1", "authority": "none", **asdict(self)}


class Plugin(Protocol):
    manifest: PluginManifest
    def run(self, request: PluginRequest) -> PluginResult: ...


def read_input(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    """Open the input once and return at most ``max_bytes`` bytes.

    Refuses links and non-regular files, refuses an entry that changed between the check and the
    open (same device and inode required), and enforces the size limit on the bytes actually read,
    so a file that grows after a size check cannot exceed it.
    """
    entry = os.lstat(path)
    if stat.S_ISLNK(entry.st_mode) or not stat.S_ISREG(entry.st_mode):
        raise ValueError("Input must be a regular non-link file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb", buffering=0) as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (entry.st_dev, entry.st_ino):
            raise ValueError("Input changed while it was being opened")
        if opened.st_size > max_bytes:
            raise ValueError("Input exceeds configured size limit")
        remaining = max_bytes + 1
        chunks = []
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    if remaining == 0:
        raise ValueError("Input exceeds configured size limit")
    return b"".join(chunks)


def hash_file(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
    return hashlib.sha256(read_input(path, max_bytes)).hexdigest()


def decode_text(data: bytes) -> str:
    """Strict UTF-8 with universal newlines: the same text Path.read_text() produced."""
    return io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="strict", newline=None).read()


def canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
