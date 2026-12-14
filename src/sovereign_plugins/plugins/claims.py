from __future__ import annotations

import re
from typing import Any, Iterator

from ..contracts import PluginManifest, PluginRequest, PluginResult, canonical_json, decode_text


DOI = re.compile(r"\b10\.\d{4,9}/[-._;()/:A-Z0-9]+\b", re.I)
URL = re.compile(r"https?://[^\s)>\]}]+")
CUES = ("citation needed", "research required", "verify source", "open question")
MAX_FINDINGS_DEFAULT = 1_000
MAX_FINDINGS_CEILING = 10_000
MAX_TOTAL_FINDINGS = 3_000
MAX_OUTPUT_BYTES = 4 * 1024**2
SUMMARY_RESERVE = 1024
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
    """Keep only the smallest eligible identifiers as references into the input."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.values: list[re.Match[str]] = []
        self.seen = 0
        self.truncated = False

    @staticmethod
    def _compare(a: re.Match[str], b: re.Match[str]) -> int:
        # Preserve Python string order without materializing either long identifier.
        left, right = a.start(), b.start()
        common = min(a.end() - left, b.end() - right)
        for offset in range(0, common, 128):
            end = min(offset + 128, common)
            x = a.string[left + offset:left + end]
            y = b.string[right + offset:right + end]
            if x != y:
                return -1 if x < y else 1
        return (a.end() - left) - (b.end() - right)

    def add(self, match: re.Match[str]) -> None:
        self.seen += 1
        lo, hi = 0, len(self.values)
        while lo < hi:
            mid = (lo + hi) // 2
            order = self._compare(match, self.values[mid])
            if not order:
                return
            if order < 0:
                hi = mid
            else:
                lo = mid + 1
        if len(self.values) == self.limit:
            self.truncated = True
            if lo == self.limit:
                return
            self.values.pop()
        self.values.insert(lo, match)


def _size(value: object) -> int:
    return len(canonical_json(value).encode("utf-8"))


# JSON string escaping with ensure_ascii=False is additive across code points.
# Ask the canonical encoder for actual widths, excluding the two surrounding quotes.
_ASCII_COST = tuple(_size(chr(i)) - 2 for i in range(128))
_KINDS = ("doi", "url", "research_gap")


class _Output:
    """Charge the empty envelope once, then each accepted array item and comma."""

    def __init__(self, result: PluginResult, options: dict[str, Any], per_kind: int):
        self.result = result
        self.per_kind = per_kind
        requested = int(options.get("max_total_findings", MAX_TOTAL_FINDINGS))
        self.total = min(MAX_TOTAL_FINDINGS, max(0, requested))
        self.cap = min(MAX_OUTPUT_BYTES, int(options.get("max_output_bytes", MAX_OUTPUT_BYTES)))
        self.remaining = self.cap - _size(result.to_dict()) - SUMMARY_RESERVE
        if self.remaining < 0:
            raise ValueError("max_output_bytes must fit the Claims envelope and summary reserve")
        self.emitted = dict.fromkeys(_KINDS, 0)
        self.seen = dict.fromkeys(_KINDS, 0)
        self.truncated: set[str] = set()
        self.reasons: list[str] = []
        self.stopped = False

    def slots(self) -> int:
        if self.stopped:
            return 0
        return min(self.per_kind, self.total - len(self.result.findings))

    def omit(self, kind: str, reason: str) -> None:
        self.truncated.add(kind)
        if reason not in self.reasons:
            self.reasons.append(reason)
        if reason != "max_findings":
            self.stopped = True

    def count_overflow(self, kind: str) -> None:
        if self.stopped:
            self.truncated.add(kind)
        elif len(self.result.findings) == self.total:
            self.omit(kind, "max_total_findings")
        else:
            self.omit(kind, "max_findings")

    def add(self, kind: str, text: str, start: int, end: int, *, line: int | None = None) -> None:
        field = "text" if line is not None else "value"
        item: dict[str, Any] = {"kind": kind, field: ""}
        if line is not None:
            item["line"] = line
        left = self.remaining - _size(item) - int(bool(self.result.findings))
        if end - start > left:  # Even one byte per code point cannot fit.
            self.omit(kind, "max_output_bytes")
            return
        for index in range(start, end):
            ch = text[index]
            left -= _ASCII_COST[ord(ch)] if ch.isascii() else _size(ch) - 2
            if left < 0:
                self.omit(kind, "max_output_bytes")
                return
        item[field] = text[start:end]
        self.result.findings.append(item)
        self.emitted[kind] += 1
        self.remaining = left

    def finish(self, *, counts_complete: bool) -> PluginResult:
        if self.truncated:
            self.result.errors.append("ClaimsLimitExceeded")
        if self.truncated or not counts_complete:
            summary = {
                "kind": "finding_limits", "complete": False, "truncated": bool(self.truncated),
                "reasons": self.reasons, "max_findings": self.per_kind,
                "max_total_findings": self.total, "max_output_bytes": self.cap,
                "matches_seen": self.seen, "findings_emitted": self.emitted,
                "truncated_kinds": [k for k in _KINDS if k in self.truncated],
                "counts_complete": counts_complete,
            }
            if counts_complete:
                summary["research_gaps_omitted"] = self.seen["research_gap"] - self.emitted["research_gap"]
            # Only the contents of the two previously empty arrays are additional.
            if _size(summary) + _size(self.result.errors[0]) > SUMMARY_RESERVE:
                raise ValueError("Claims summary exceeds reserved space")
            self.result.artifacts.append(summary)
        return self.result


class ClaimResearchAnalyzer:
    manifest = PluginManifest("research.claims", "1.0.0", "Extract citation identifiers and explicit research gaps", (".txt", ".md"), True)

    @staticmethod
    def finding_limit(options: dict[str, Any]) -> int:
        return max(1, min(int(options.get("max_findings", MAX_FINDINGS_DEFAULT)), MAX_FINDINGS_CEILING))

    def run(self, request: PluginRequest) -> PluginResult:
        result = PluginResult(self.manifest.plugin_id, self.manifest.version, request.input_sha256)
        output = _Output(result, request.options, self.finding_limit(request.options))
        data = request.read_bytes()
        try:
            text = decode_text(data)
            # Exhaust every iterator even when the output prefix is already closed.
            for kind, pattern in (("doi", DOI), ("url", URL)):
                selected = _SmallestDistinct(output.slots())
                for match in pattern.finditer(text):
                    selected.add(match)
                output.seen[kind] = selected.seen
                for match in selected.values:
                    output.add(kind, text, match.start(), match.end())
                    if output.stopped:
                        break
                if selected.truncated:
                    output.count_overflow(kind)

            kind = "research_gap"
            for number, line in enumerate(_lines(text), 1):
                if any(cue in line.casefold() for cue in CUES):
                    output.seen[kind] += 1
                    if output.stopped or output.emitted[kind] >= output.per_kind or not output.slots():
                        output.count_overflow(kind)
                        continue
                    excerpt = line.strip()[:500]
                    output.add(kind, excerpt, 0, len(excerpt), line=number)
        except (OSError, UnicodeDecodeError) as exc:
            result.errors.append(type(exc).__name__)
            return output.finish(counts_complete=False)
        return output.finish(counts_complete=True)
