"""Regression tests for scan 5b5d3ea9 finding 1: every result must describe the bytes that were hashed.

The race is simulated deterministically: the plugin's ``run`` is wrapped so the input on disk is
changed after the CLI has hashed it and before the plugin analyses it.
"""

import json
import os
import zipfile
from pathlib import Path

import pytest

from sovereign_plugins import contracts
from sovereign_plugins.cli import main
from sovereign_plugins.contracts import PluginRequest, hash_file
from sovereign_plugins.plugins.archive import ArchiveInspector
from sovereign_plugins.plugins.claims import ClaimResearchAnalyzer
from sovereign_plugins.plugins.document import DocumentExtractor
from sovereign_plugins.plugins.privacy import PrivacyDetector
from sovereign_plugins.registry import default_registry


def _zip_bytes(tmp_path: Path, member: str) -> bytes:
    scratch = tmp_path / f"build-{member}.zip"
    with zipfile.ZipFile(scratch, "w") as archive:
        archive.writestr(member, "x")
    data = scratch.read_bytes()
    scratch.unlink()
    return data


def _swap_before_run(monkeypatch, plugin_cls, path: Path, replacement: bytes) -> None:
    original_run = plugin_cls.run

    def run_after_swap(self, request):
        path.write_bytes(replacement)  # a concurrent writer replaces the input
        return original_run(self, request)

    monkeypatch.setattr(plugin_cls, "run", run_after_swap)


def _run_cli(capsys, *argv: str) -> tuple[int, dict]:
    code = main(list(argv))
    return code, json.loads(capsys.readouterr().out)


CASES = {
    "document.extract": (DocumentExtractor, ".txt", b"ORIGINAL evidence\n", b"REPLACED text\n"),
    "research.claims": (ClaimResearchAnalyzer, ".md", b"DOI 10.1234/original\n", b"DOI 10.9999/replaced\n"),
    "privacy.detect": (PrivacyDetector, ".txt", b"mail person@example.org\n", b"nothing sensitive\n"),
    "archive.inspect": (ArchiveInspector, ".zip", None, None),
}


def _expected_view(plugin_id: str, result: dict):
    if plugin_id == "document.extract":
        return result["artifacts"][0]["content"]
    if plugin_id == "research.claims":
        return [f["value"] for f in result["findings"]]
    if plugin_id == "privacy.detect":
        return [f["kind"] for f in result["findings"]]
    return [f["member"] for f in result["findings"]]


ORIGINAL_VIEW = {
    "document.extract": "ORIGINAL evidence\n",
    "research.claims": ["10.1234/original"],
    "privacy.detect": ["email"],
    "archive.inspect": ["original.txt"],
}


@pytest.mark.parametrize("plugin_id", sorted(CASES))
@pytest.mark.usefixtures("cli_in_process")
def test_content_replaced_after_hashing_is_never_analysed(plugin_id, tmp_path, monkeypatch, capsys):
    plugin_cls, suffix, original, replacement = CASES[plugin_id]
    if plugin_id == "archive.inspect":
        original = _zip_bytes(tmp_path, "original.txt")
        replacement = _zip_bytes(tmp_path, "replaced.txt")
    path = tmp_path / f"evidence{suffix}"
    path.write_bytes(original)
    expected_sha = hash_file(path)
    _swap_before_run(monkeypatch, plugin_cls, path, replacement)

    code, out = _run_cli(capsys, "run", plugin_id, str(path))

    assert code == 0, out
    assert out["input_sha256"] == expected_sha
    assert _expected_view(plugin_id, out) == ORIGINAL_VIEW[plugin_id], "analysed bytes the hash never covered"


@pytest.mark.usefixtures("cli_in_process")
def test_symlink_swapped_in_after_hashing_does_not_redirect_reads(tmp_path, monkeypatch, capsys):
    path = tmp_path / "evidence.txt"
    path.write_bytes(b"hashed input\n")
    elsewhere = tmp_path / "elsewhere.txt"
    elsewhere.write_bytes(b"CONTENT FROM A DIFFERENT FILE\n")
    probe = tmp_path / "probe-link"
    try:
        probe.symlink_to(elsewhere)
    except OSError as exc:  # Windows without symlink privilege; covered on Linux
        pytest.skip(f"symlinks unavailable here: {exc}")
    probe.unlink()
    original_run = DocumentExtractor.run

    def run_after_link(self, request):
        path.unlink()
        path.symlink_to(elsewhere)
        return original_run(self, request)

    monkeypatch.setattr(DocumentExtractor, "run", run_after_link)
    code, out = _run_cli(capsys, "run", "document.extract", str(path))
    assert code == 0, out
    assert out["artifacts"][0]["content"] == "hashed input\n"


def test_size_limit_holds_when_growth_follows_the_size_check(tmp_path, monkeypatch, capsys):
    path = tmp_path / "grow.txt"
    path.write_bytes(b"y" * 5000)
    real_stat = Path.stat

    def stale_small_stat(self, *args, **kwargs):
        st = real_stat(self, *args, **kwargs)
        if self == path:  # report the size the file had when it was first checked
            values = list(st)
            values[6] = 10
            return os.stat_result(values)
        return st

    monkeypatch.setattr(Path, "stat", stale_small_stat)
    code, out = _run_cli(capsys, "run", "document.extract", str(path), "--max-bytes", "100")
    assert code == 3, out
    assert "size limit" in out["error"]


def test_direct_plugin_call_refuses_input_that_no_longer_matches_its_hash(tmp_path):
    path = tmp_path / "note.txt"
    path.write_text("Contact person@example.org", encoding="utf-8")
    stale = hash_file(path)
    path.write_text("changed after hashing", encoding="utf-8")
    plugin = default_registry().get("privacy.detect")
    with pytest.raises(ValueError, match="SHA-256"):
        plugin.run(PluginRequest(path, stale))


def test_symlink_input_is_rejected(tmp_path, capsys):
    target = tmp_path / "target.txt"
    target.write_text("x", encoding="utf-8")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"symlinks unavailable here: {exc}")
    code, out = _run_cli(capsys, "run", "privacy.detect", str(link))
    assert code == 3
    assert "link" in out["error"]


def test_text_newlines_are_unchanged_by_byte_binding(tmp_path, capsys):
    path = tmp_path / "crlf.txt"
    path.write_bytes(b"a\r\nb\rc\n")
    code, out = _run_cli(capsys, "run", "document.extract", str(path))
    assert code == 0, out
    assert out["artifacts"][0]["content"] == "a\nb\nc\n"


def test_hash_file_is_unchanged_for_ordinary_input(tmp_path):
    path = tmp_path / "plain.bin"
    path.write_bytes(b"abc")
    assert hash_file(path) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert contracts.hash_file is hash_file
