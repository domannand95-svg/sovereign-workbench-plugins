from __future__ import annotations

import bisect
import re
from typing import Any, Iterator

from ..contracts import PluginManifest, PluginRequest, PluginResult, decode_text


DOI = re.compile(r"\b10\.\d{4,9}/[-._;()/:A-Z0-9]+\b", re.I)
URL = re.compile(r"https?://[^\s)>\]}]+")
CUES = ("citation needed", "research required", "verify source", "open question")
MAX_FINDINGS_DEFAULT = 1_000
MAX_FINDINGS_CEILING = 10_000
# Exactly the boundaries str.splitlines() uses (CR and CR LF are already folded to LF by decode_text).
_LINE_BREAK = re.compile("\r\n|[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")


def _lines(text: str) -> Iterator[str]:
    """Yield the same lines as ``text.splitlines()`` without building the list."""
    start = 0
    for match in _LINE_BREAK.finditer(text):
        yield text[start:match.start()]
        start = match.end()
    if start < len(text):
        yield text[start:]


class _SmallestDistinct:
    """Keep the ``limit`` smallest distinct values, so output equals ``sorted(set(all))[:limit]``."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.values: list[str] = []
        self.seen = 0
        self.truncated = False

    def add(self, value: str) -> None:
        self.seen += 1
        index = bisect.bisect_left(self.values, value)
        if index < len(self.values) and self.values[index] == value:
            return
        if len(self.values) < self.limit:
            self.values.insert(index, value)
            return
        self.truncated = True  # a distinct value beyond the limit exists
        if index < self.limit:
            self.values.insert(index, value)
            self.values.pop()


class ClaimResearchAnalyzer:
    manifest = PluginManifest("research.claims", "1.0.0", "Extract citation identifiers and explicit research gaps", (".txt", ".md"), True)

    @staticmethod
    def finding_limit(options: dict[str, Any]) -> int:
        return max(1, min(int(options.get("max_findings", MAX_FINDINGS_DEFAULT)), MAX_FINDINGS_CEILING))

    def run(self, request: PluginRequest) -> PluginResult:
        result = PluginResult(self.manifest.plugin_id, self.manifest.version, request.input_sha256)
        limit = self.finding_limit(request.options)
        data = request.read_bytes()
        try:
            text = decode_text(data)
            dois, urls = _SmallestDistinct(limit), _SmallestDistinct(limit)
            for match in DOI.finditer(text):
                dois.add(match.group())
            for match in URL.finditer(text):
                urls.add(match.group())
            result.findings.extend({"kind": "doi", "value": value} for value in dois.values)
            result.findings.extend({"kind": "url", "value": value} for value in urls.values)
            gaps_seen = 0
            for number, line in enumerate(_lines(text), 1):
                if any(cue in line.casefold() for cue in CUES):
                    gaps_seen += 1
                    if gaps_seen <= limit:
                        result.findings.append({"kind": "research_gap", "line": number, "text": line.strip()[:500]})
            truncated = [kind for kind, flag in (("doi", dois.truncated), ("url", urls.truncated), ("research_gap", gaps_seen > limit)) if flag]
            if truncated:
                result.artifacts.append({
                    "kind": "finding_limits",
                    "max_findings": limit,
                    "matches_seen": {"doi": dois.seen, "url": urls.seen, "research_gap": gaps_seen},
                    "truncated_kinds": truncated,
                })
        except (OSError, UnicodeDecodeError) as exc:
            result.errors.append(type(exc).__name__)
        return result
