from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import chain

from ..contracts import PluginManifest, PluginRequest, PluginResult, decode_text


MAX_ANALYSIS_BYTES = 4 * 1024**2
MAX_MATCHES = 500_000

PATTERNS = {
    "phone": re.compile(r"(?<!\d)(?:\+?61|0)[2-478](?:[ -]?\d){8}(?!\d)"),
    "payment_card_candidate": re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
}


def _email_spans(
    text: Iterable[str], *, trace: Callable[[int, str], None] | None = None
) -> Iterator[tuple[int, int]]:
    """Leftmost, greedy nonoverlapping spans with the legacy Unicode word boundaries.

    Track the earliest possible local start alongside the current domain. Each
    later valid suffix supersedes the previous endpoint. Only starts at or past
    that endpoint can belong to the next match. No token buffers or rescans.
    """
    local = start = end = None
    at = suffix = -1
    previous_word = False
    # Each character and the final non-word sentinel take at most four stages.
    for i, ch in enumerate(chain(text, ("\0",))):
        if trace:
            trace(i, "visit")
        word = ch.isalnum() or ch == "_"
        boundary = word != previous_word
        previous_word = word
        # Python's [A-Z] with Unicode IGNORECASE also accepts these four letters.
        letter = "A" <= ch <= "Z" or "a" <= ch <= "z" or ch in "İıſK"
        domain_char = letter or "0" <= ch <= "9" or ch in ".-"
        if start is not None:
            if boundary and suffix == 2:
                if trace:
                    trace(i, "boundary")
                end = i
                local = None
            if trace:
                trace(i, "domain")
            if not domain_char:
                if end is not None:
                    yield start, end
                start = end = None
            elif ch == "." and i > at + 1:
                suffix = 0
            elif letter and suffix >= 0:
                suffix = min(2, suffix + 1)
            else:
                suffix = -1

        if trace:
            trace(i, "local")
        if ch == "@" and local is not None:
            start, at, suffix = local, i, -1
        if not domain_char and ch not in "_%+":
            local = None
        elif boundary and local is None:
            local = i


def _limit(request: PluginRequest, key: str, ceiling: int) -> int:
    return min(ceiling, max(0, int(request.options.get(key, ceiling))))


def _incomplete(result: PluginResult, limit: str, value: int, count: int) -> PluginResult:
    for finding in result.findings:
        finding["partial"] = True
    result.errors.append("PrivacyLimitExceeded")
    result.artifacts.append({
        "kind": "privacy_limit", "complete": False, "limit": limit,
        "value": value, "matches_counted": count, "counts_partial": True,
    })
    return result


class PrivacyDetector:
    manifest = PluginManifest("privacy.detect", "1.0.0", "Detect sensitive-data candidates locally", (".txt", ".md", ".csv", ".json"), True)

    def run(self, request: PluginRequest) -> PluginResult:
        result = PluginResult(self.manifest.plugin_id, self.manifest.version, request.input_sha256)
        data = request.read_bytes()
        byte_limit = _limit(request, "max_analysis_bytes", MAX_ANALYSIS_BYTES)
        match_limit = _limit(request, "max_matches", MAX_MATCHES)
        if len(data) > byte_limit:
            return _incomplete(result, "max_analysis_bytes", byte_limit, 0)
        try:
            text = decode_text(data)
            total = 0
            for kind in ("email", *PATTERNS):
                matches = _email_spans(text) if kind == "email" else PATTERNS[kind].finditer(text)
                count = 0
                excess = False
                for _ in matches:
                    # One excess observation distinguishes exhaustion from an exact fit.
                    if total == match_limit:
                        excess = True
                        break
                    count += 1
                    total += 1
                if count:
                    result.findings.append({"kind": kind, "count": count, "route": "privacy-review"})
                if excess:
                    return _incomplete(result, "max_matches", match_limit, total)
        except (OSError, UnicodeDecodeError) as exc:
            result.errors.append(type(exc).__name__)
        return result
