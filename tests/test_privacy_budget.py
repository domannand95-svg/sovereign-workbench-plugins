"""Privacy v0.1. Keep the previous recognizer only as a small-corpus oracle."""
import hashlib
import json
import re

import pytest

from sovereign_plugins.cli import main
from sovereign_plugins.contracts import PluginRequest, PluginResult, canonical_json
from sovereign_plugins.plugins import privacy as p


OLD = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
CORPUS = [
    "person@example.org", "x@y.org", "a@b.co", "First.Last@example.com",
    "person+tag@example.com", "first_last@example.com", "user@sub.example.org",
    "user@example-domain.org", "PERSON@EXAMPLE.ORG", "Contact person@example.org.",
    "person@example", "person@", "", "Ordinary text.", "a@b.c", "a@b.co2",
    "(one@ex.org), <two@ex.co>.", "'one@ex.org';two@ex.co!", "a@b.co+c@d.org",
    "a@b.co-c@d.org", "a@b.co.c@d.org", "a@b.co@c.org", "team%box@dept.ex.org",
    "élise@example.org", "éamy@example.org", "a@ex.orgé", "İ@K.org",
    "prefix: _me@ex.org / +alt@example.net", "a@b.co.uk.", "a@b.co_",
    "a@b.co.9", "two@host.local\tteam@org.net\n", "word+@ab.co", "a@x.y.za",
    "a@b.co/next@example.com", "note — a@b.co…", "a@b.co, a@b.co",
]


def request(tmp_path, text, **options):
    path = tmp_path / "sample.txt"
    path.write_bytes(text.encode())
    return PluginRequest.from_path(path, options=options)


def run(req):
    return p.PrivacyDetector().run(req)


@pytest.mark.parametrize("text", CORPUS, ids=[f"mail-{i}" for i in range(len(CORPUS))])
def test_legacy_spans(text):
    assert list(p._email_spans(text)) == [m.span() for m in OLD.finditer(text)]


def test_ordinary_bytes(tmp_path):
    text = "\n".join(CORPUS) + "\n0412 345 678 4111 1111 1111 1111"
    req = request(tmp_path, text)
    old = PluginResult("privacy.detect", "1.0.0", hashlib.sha256(text.encode()).hexdigest())
    for kind, pattern in (("email", OLD), ("phone", p.PATTERNS["phone"]),
                          ("payment_card_candidate", p.PATTERNS["payment_card_candidate"])):
        count = len(pattern.findall(text))
        assert count
        old.findings.append({"kind": kind, "count": count, "route": "privacy-review"})
    assert canonical_json(run(req).to_dict()).encode() == canonical_json(old.to_dict()).encode()


@pytest.mark.parametrize("part", ["text ", "a@host.co ", "x. ", "name@host ", "a@b.co.uk!"])
def test_work(part):
    for copies in (1, 2, 4, 8):
        text = part * copies
        events = []
        spans = list(p._email_spans(iter(text), trace=lambda i, step: events.append((i, step))))
        assert spans == [m.span() for m in OLD.finditer(text)]
        visits = [i for i, step in events if step == "visit"]
        assert visits == list(range(len(text) + 1))  # one final sentinel
        assert [i for i, _ in events] == sorted(i for i, _ in events)
        assert len(events) == len(set(events))
        assert {s for _, s in events} <= {"visit", "boundary", "domain", "local"}
        assert len(events) <= 4 * (len(text) + 1)


def incomplete(result, reason, value, count):
    assert result.errors == ["PrivacyLimitExceeded"]
    assert result.artifacts == [{"kind": "privacy_limit", "complete": False, "limit": reason,
                                 "value": value, "matches_counted": count, "counts_partial": True}]
    assert sum(f["count"] for f in result.findings) == count
    assert all(f["partial"] and f["route"] == "privacy-review" for f in result.findings)


def test_defaults_and_ceilings(tmp_path, monkeypatch):
    assert p.MAX_ANALYSIS_BYTES == 4 * 1024**2 and p.MAX_MATCHES == 500_000
    monkeypatch.setattr(p, "MAX_ANALYSIS_BYTES", 5)
    monkeypatch.setattr(p, "MAX_MATCHES", 0)
    req = request(tmp_path, "a@b.co", max_analysis_bytes=50, max_matches=50)
    incomplete(run(req), "max_analysis_bytes", 5, 0)
    monkeypatch.setattr(p, "MAX_ANALYSIS_BYTES", 6)
    incomplete(run(req), "max_matches", 0, 0)


def test_byte_boundary(tmp_path, monkeypatch):
    text = "é\r\n"
    assert not run(request(tmp_path, text, max_analysis_bytes=4)).errors
    req = request(tmp_path, text, max_analysis_bytes=3)
    monkeypatch.setattr(p, "decode_text", lambda _: pytest.fail("decoded over budget"))
    result = run(req)
    incomplete(result, "max_analysis_bytes", 3, 0)
    assert result.input_sha256 == req.input_sha256


def test_invalid_encoding(tmp_path):
    path = tmp_path / "bad.txt"
    path.write_bytes(b"\xff")
    assert run(PluginRequest.from_path(path)).errors == ["UnicodeDecodeError"]


def test_exact_and_excess(tmp_path):
    text = "a@b.co b@ex.org"
    result = run(request(tmp_path, text, max_matches=2))
    assert not result.errors and not result.artifacts and result.findings[0]["count"] == 2
    incomplete(run(request(tmp_path, text + " c@ex.org", max_matches=2)), "max_matches", 2, 2)
    assert not run(request(tmp_path, "ordinary", max_matches=0)).errors


def test_shared_across_kinds(tmp_path):
    text = "person@example.org\n0412 345 678\n4111 1111 1111 1111"
    result = run(request(tmp_path, text, max_matches=2))
    incomplete(result, "max_matches", 2, 2)
    assert [f["kind"] for f in result.findings] == ["email", "phone"]
    complete = run(request(tmp_path, text, max_matches=3))
    assert not complete.errors and len(complete.findings) == 3


def test_stop_at_first_excess(tmp_path, monkeypatch):
    def matches(text):
        yield (0, 6)
        yield (7, 13)
        pytest.fail("continued after first excess")
    monkeypatch.setattr(p, "_email_spans", matches, raising=False)
    incomplete(run(request(tmp_path, "a@b.co b@c.co", max_matches=1)), "max_matches", 1, 1)


@pytest.mark.parametrize("budget", ["MAX_MATCHES", "MAX_ANALYSIS_BYTES"])
@pytest.mark.usefixtures("cli_in_process")
def test_cli_incomplete(tmp_path, monkeypatch, capsys, budget):
    req = request(tmp_path, "person@example.org")
    monkeypatch.setattr(p, budget, 0, raising=False)
    assert main(["run", "privacy.detect", str(req.path)]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out["errors"] == ["PrivacyLimitExceeded"] and not out["findings"]
    assert out["artifacts"][0]["complete"] is False
    assert out["input_sha256"] == req.input_sha256
    assert "person@example.org" not in str(out)
