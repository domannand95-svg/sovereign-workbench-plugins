"""Claims v0.1 checks use tiny budgets and the actual canonical encoder."""
import hashlib
import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from sovereign_plugins.cli import main
from sovereign_plugins.contracts import PluginRequest, PluginResult, canonical_json
from sovereign_plugins.plugins import claims as c


def request(tmp_path, text, **options):
    path = tmp_path / "note.md"
    path.write_bytes(text.encode())
    return PluginRequest.from_path(path, options=options)


def run(req):
    return c.ClaimResearchAnalyzer().run(req)


def wire(value):
    return canonical_json(value).encode("utf-8")


def room(req, findings):
    envelope = PluginResult("research.claims", "1.0.0", req.input_sha256)
    envelope.findings = findings
    return len(wire(envelope.to_dict())) + 1024


def partial(req, result):
    assert result.input_sha256 == req.input_sha256
    assert result.errors == ["ClaimsLimitExceeded"]
    assert len(result.artifacts) == 1
    info = result.artifacts[0]
    assert info["kind"] == "finding_limits"
    assert info["truncated"] is True and info["complete"] is False
    assert sum(info["findings_emitted"].values()) == len(result.findings)
    assert len(wire(result.to_dict())) <= info["max_output_bytes"]
    schema = Path(__file__).parents[1] / "schemas/plugin-result-v1.schema.json"
    Draft202012Validator(json.loads(schema.read_text())).validate(result.to_dict())
    return info


def test_caps_and_caller_cannot_raise(tmp_path, monkeypatch):
    assert (c.MAX_TOTAL_FINDINGS, c.MAX_OUTPUT_BYTES, c.SUMMARY_RESERVE) == (3000, 4 * 1024**2, 1024)
    monkeypatch.setattr(c, "MAX_TOTAL_FINDINGS", 1)
    monkeypatch.setattr(c, "MAX_OUTPUT_BYTES", 2048)
    req = request(tmp_path, "10.1234/a\nopen question", max_total_findings=99, max_output_bytes=99999)
    result = run(req)
    info = partial(req, result)
    assert info["max_total_findings"] == 1 and info["max_output_bytes"] == 2048


def test_ordinary_exact_count_and_bytes(tmp_path):
    text = "Verify source: 10.1234/x\r\nhttps://example.org/a\n10.1234/x"
    req = request(tmp_path, text, max_total_findings=3)
    expected = PluginResult("research.claims", "1.0.0", hashlib.sha256(text.encode()).hexdigest())
    expected.findings = [{"kind": "doi", "value": "10.1234/x"},
                         {"kind": "url", "value": "https://example.org/a"},
                         {"kind": "research_gap", "line": 1, "text": "Verify source: 10.1234/x"}]
    req.options["max_output_bytes"] = room(req, expected.findings)
    assert wire(run(req).to_dict()) == wire(expected.to_dict())


@pytest.mark.parametrize("reverse", [False, True])
def test_late_smaller_values_and_raw_counts(tmp_path, reverse):
    values = ["10.1234/z", "10.1234/a", "10.1234/a", "https://z", "https://a", "https://a"]
    if reverse:
        values.reverse()
    req = request(tmp_path, " ".join(values) + "\nverify source\nopen question", max_total_findings=3)
    out = run(req)
    assert [f["value"] for f in out.findings] == ["10.1234/a", "10.1234/z", "https://a"]
    info = partial(req, out)
    assert info["truncated_kinds"] == ["url", "research_gap"]
    assert info["matches_seen"] == {"doi": 3, "url": 3, "research_gap": 2}
    assert info["findings_emitted"] == {"doi": 2, "url": 1, "research_gap": 0}
    assert info["counts_complete"] is True and info["research_gaps_omitted"] == 2
    assert info["reasons"] == ["max_total_findings"]


def test_per_kind_still_allows_next_kind(tmp_path):
    req = request(tmp_path, "10.1234/z 10.1234/a https://z https://a\nopen question\nverify source", max_findings=1)
    out = run(req)
    info = partial(req, out)
    assert [f.get("value", f.get("line")) for f in out.findings] == ["10.1234/a", "https://a", 2]
    assert info["reasons"] == ["max_findings"]
    assert info["research_gaps_omitted"] == 1
    assert info["truncated_kinds"] == ["doi", "url", "research_gap"]


@pytest.mark.parametrize("suffix", ["ascii", "é🦋", 'a"b\\c', "x\t\x01z", "\u2028"])
def test_exact_usable_json_then_one_byte_less(tmp_path, suffix):
    # The line separator is an actual splitlines boundary.
    text = "10.1234/a\nopen question " + suffix
    req = request(tmp_path, text)
    expected = [{"kind": "doi", "value": "10.1234/a"},
                {"kind": "research_gap", "line": 2, "text": text.splitlines()[1].strip()}]
    req.options["max_output_bytes"] = room(req, expected)
    exact = run(req)
    assert exact.findings == expected and not exact.errors and not exact.artifacts
    req.options["max_output_bytes"] -= 1
    out = run(req)
    assert out.findings == expected[:1]
    info = partial(req, out)
    assert info["reasons"] == ["max_output_bytes"] and info["counts_complete"] is True


def test_minimum_envelope(tmp_path):
    req = request(tmp_path, "open question")
    req.options["max_output_bytes"] = room(req, [])
    out = run(req)
    assert not out.findings
    assert partial(req, out)["research_gaps_omitted"] == 1
    req.options["max_output_bytes"] -= 1
    with pytest.raises(ValueError, match="max_output_bytes"):
        run(req)


def test_no_whole_serialization_or_skipping_large_sorted_value(tmp_path, monkeypatch):
    large = "https://a" + "é" * 140
    text = "https://z " + large + " https://b\nopen question\ncitation needed"
    req = request(tmp_path, text)
    req.options["max_output_bytes"] = room(req, [{"kind": "url", "value": "https://z"}])
    original = json.dumps

    def inspect(value, **kwargs):
        if isinstance(value, dict):
            assert not value.get("findings") and value.get("value") != large
        if isinstance(value, str):
            assert value != large
        assert not isinstance(value, list) or not value
        return original(value, **kwargs)

    with monkeypatch.context() as guard:
        guard.setattr(json, "dumps", inspect)
        out = run(req)
    assert not out.findings
    info = partial(req, out)
    assert info["matches_seen"] == {"doi": 0, "url": 3, "research_gap": 2}
    assert info["counts_complete"] is True and info["research_gaps_omitted"] == 2
    assert info["truncated_kinds"] == ["url", "research_gap"]


def test_sorted_prefix_long_common_part_and_duplicate(tmp_path):
    prefix = "https://example.org/" + "q" * 160
    req = request(tmp_path, " ".join(prefix+s for s in "zzcaba"), max_total_findings=2)
    out = run(req)
    assert [f["value"] for f in out.findings] == [prefix+"a", prefix+"b"]
    assert partial(req, out)["matches_seen"]["url"] == 6


def test_exact_duplicate_cap_is_complete(tmp_path):
    out = run(request(tmp_path, "https://a https://a", max_total_findings=1, max_findings=1))
    assert not out.errors and not out.artifacts and len(out.findings) == 1


@pytest.mark.parametrize("kind", ["count", "bytes"])
@pytest.mark.usefixtures("cli_in_process")
def test_cli_partial(tmp_path, monkeypatch, capsys, kind):
    req = request(tmp_path, "10.1234/a\nopen question")
    if kind == "count":
        monkeypatch.setattr(c, "MAX_TOTAL_FINDINGS", 1, raising=False)
    else:
        monkeypatch.setattr(c, "MAX_OUTPUT_BYTES", room(req, []), raising=False)
    assert main(["run", "research.claims", str(req.path)]) == 2
    raw = capsys.readouterr().out.rstrip("\n")
    obj = json.loads(raw)
    assert obj["errors"] == ["ClaimsLimitExceeded"]
    assert len(obj["findings"]) == (1 if kind == "count" else 0)
    assert obj["artifacts"][0]["complete"] is False
    assert len(raw.encode()) <= obj["artifacts"][0]["max_output_bytes"]


def test_bounded_selection(tmp_path, monkeypatch):
    # No retained identifier strings or list of all matches during selection.
    original = c._SmallestDistinct.add
    lengths = []

    def observe(self, match):
        assert isinstance(match, re.Match)
        original(self, match)
        lengths.append(len(self.values))
        assert len(self.values) <= 2
        assert all(isinstance(v, re.Match) for v in self.values)

    monkeypatch.setattr(c._SmallestDistinct, "add", observe)
    req = request(tmp_path, " ".join("https://example.org/" + k for k in "fedcba"), max_total_findings=2)
    out = run(req)
    assert max(lengths) == 2 and len(lengths) == 6
    assert partial(req, out)["matches_seen"]["url"] == 6


def test_decode_failure_is_not_a_completed_search(tmp_path):
    path = tmp_path / "broken.txt"
    path.write_bytes(b"\xff")
    result = run(PluginRequest.from_path(path))
    assert result.errors == ["UnicodeDecodeError"]
    assert not result.findings and result.artifacts[0]["counts_complete"] is False
    assert result.artifacts[0]["complete"] is False


def test_reserved_space_for_widest_summary(tmp_path):
    req = request(tmp_path, "10.1234/a 10.1234/b https://a https://b\nopen question", max_findings=1)
    result = run(req)
    info = partial(req, result)
    info.update(reasons=["max_findings", "max_total_findings", "max_output_bytes"],
                truncated_kinds=["doi", "url", "research_gap"], counts_complete=False,
                max_output_bytes=4194304, max_total_findings=3000, max_findings=10000,
                research_gaps_omitted=2**63-1)
    for k in info["matches_seen"]:
        info["matches_seen"][k] = 2**63-1
        info["findings_emitted"][k] = 3000
    assert len(wire(result.to_dict())) <= room(req, result.findings)
