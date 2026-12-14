"""Regression tests for scan 5b5d3ea9 finding 4: text analyzers must not materialise amplified collections."""

import random
import re
import tracemalloc
from pathlib import Path

from sovereign_plugins.contracts import PluginRequest
from sovereign_plugins.plugins.claims import CUES, DOI, URL, ClaimResearchAnalyzer
from sovereign_plugins.plugins.privacy import PATTERNS, PrivacyDetector


def _request(path: Path, **options) -> PluginRequest:
    return PluginRequest.from_path(path, options=options)


def _peak(plugin, request):
    tracemalloc.start()
    result = plugin.run(request)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return result, peak


def _original_claims(text: str) -> list[dict]:
    """The pre-fix algorithm, kept here as the reference for within-limit output."""
    findings = [{"kind": "doi", "value": v} for v in sorted(set(DOI.findall(text)))]
    findings += [{"kind": "url", "value": v} for v in sorted(set(URL.findall(text)))]
    for number, line in enumerate(text.splitlines(), 1):
        if any(cue in line.casefold() for cue in CUES):
            findings.append({"kind": "research_gap", "line": number, "text": line.strip()[:500]})
    return findings


# --------------------------------------------------------------- claims ----


def test_claims_memory_does_not_scale_with_match_count(tmp_path):
    path = tmp_path / "dois.md"
    path.write_text("".join(f"10.1234/a{i} " for i in range(150_000)), encoding="utf-8")
    size = path.stat().st_size
    result, peak = _peak(ClaimResearchAnalyzer(), _request(path))
    assert peak < 6 * size, f"materialised every match: peak {peak} for {size} input bytes"
    assert sum(f["kind"] == "doi" for f in result.findings) == 1000
    limits = [a for a in result.artifacts if a["kind"] == "finding_limits"]
    assert limits and limits[0]["matches_seen"]["doi"] == 150_000
    assert limits[0]["truncated_kinds"] == ["doi"]


def test_claims_research_gaps_are_capped_and_counted(tmp_path):
    path = tmp_path / "gaps.md"
    path.write_text("open question here\n" * 5000, encoding="utf-8")
    result = ClaimResearchAnalyzer().run(_request(path, max_findings=100))
    gaps = [f for f in result.findings if f["kind"] == "research_gap"]
    assert [g["line"] for g in gaps] == list(range(1, 101))
    limits = [a for a in result.artifacts if a["kind"] == "finding_limits"][0]
    assert limits["matches_seen"]["research_gap"] == 5000
    assert limits["truncated_kinds"] == ["research_gap"]


def test_claims_output_within_limits_is_unchanged(tmp_path):
    rng = random.Random(5)
    seps = ["\n", "\r\n", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", " ", " "]
    pieces = []
    for i in range(400):
        pieces.append(rng.choice([
            f"see 10.{1000 + i % 37}/x.{i % 11}", "https://example.org/p?q=" + str(i % 13),
            "Citation needed here", "plain text", "", "Verify source: x" * (i % 3), "OPEN QUESTION",
        ]))
        pieces.append(rng.choice(seps))
    text = "".join(pieces) + "trailing research required"
    path = tmp_path / "mixed.md"
    path.write_bytes(text.encode("utf-8"))
    decoded = path.read_text(encoding="utf-8")  # same universal-newline decoding the plugin uses
    result = ClaimResearchAnalyzer().run(_request(path))
    assert result.findings == _original_claims(decoded)
    assert [a for a in result.artifacts if a["kind"] == "finding_limits"] == []


def test_finding_limit_option_is_clamped():
    assert ClaimResearchAnalyzer.finding_limit({}) == 1000
    assert ClaimResearchAnalyzer.finding_limit({"max_findings": 5}) == 5
    assert ClaimResearchAnalyzer.finding_limit({"max_findings": 10**9}) == 10_000
    assert ClaimResearchAnalyzer.finding_limit({"max_findings": 0}) == 1


# -------------------------------------------------------------- privacy ----


def test_privacy_memory_does_not_scale_with_match_count(tmp_path):
    path = tmp_path / "emails.txt"
    path.write_text("a@b.co " * 500_000, encoding="utf-8")
    size = path.stat().st_size
    result, peak = _peak(PrivacyDetector(), _request(path))
    assert peak < 3 * size, f"materialised every match: peak {peak} for {size} input bytes"
    assert result.findings == [{"kind": "email", "count": 500_000, "route": "privacy-review"}]


def test_privacy_counts_are_unchanged(tmp_path):
    text = "x@y.org 0412 345 678 4111 1111 1111 1111 +61 2 9876 5432 nobody " * 50
    path = tmp_path / "mixed.txt"
    path.write_text(text, encoding="utf-8")
    expected = [
        {"kind": kind, "count": len(pattern.findall(text)), "route": "privacy-review"}
        for kind, pattern in (("email", re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)),
                              ("phone", PATTERNS["phone"]),
                              ("payment_card_candidate", PATTERNS["payment_card_candidate"]))
        if pattern.findall(text)
    ]
    assert PrivacyDetector().run(_request(path)).findings == expected
    assert all(re.compile(p.pattern) for p in PATTERNS.values())


def test_capped_values_are_the_first_of_the_sorted_unique_list(tmp_path):
    rng = random.Random(11)
    values = [f"10.{rng.randint(1000, 1099)}/k{rng.randint(0, 400)}" for _ in range(3000)]
    path = tmp_path / "dups.md"
    path.write_text(" ".join(values), encoding="utf-8")
    result = ClaimResearchAnalyzer().run(_request(path, max_findings=50))
    kept = [f["value"] for f in result.findings if f["kind"] == "doi"]
    assert kept == sorted(set(DOI.findall(" ".join(values))))[:50]
    limits = [a for a in result.artifacts if a["kind"] == "finding_limits"][0]
    assert limits["matches_seen"]["doi"] == 3000 and limits["truncated_kinds"] == ["doi"]
