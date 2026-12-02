"""A small Socket/OSV snapshot exercises the maintainer entry point offline."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from check_ioc_refresh import check


@pytest.fixture
def refresh(tmp_path):
    # The registry took the package down after its version decision was made.
    row = dict(eco="npm", name="@vendor/pkg", missing=["1.0.0"], camps="campaign",
               own={"status": 404}, namesakes={}, pub="", partial="none")
    (tmp_path / "screen.jsonl").write_text(json.dumps(row) + "\n")
    (tmp_path / "socket-uncovered.tsv").write_text("npm\t@vendor/pkg\t1.0.0\t1\tcampaign\t\tnone\n")
    (tmp_path / "osv-missing.json").write_text(json.dumps(
        {"npm|@vendor/pkg": [["MAL-2026-10", ["2.0.0"]]]}))
    decision = {
        "ecosystem": "npm", "name": "@vendor/pkg", "class": "compromised-legit",
        "decision": "version-records", "versions": ["1.0.0"], "confidence": "high",
        "evidence": "Published artifact comparison at https://example.org/report",
        "excluded": {"2.0.0": "Artifact matches the clean release."},
    }
    decisions = tmp_path / "adjudications.json"
    decisions.write_text(json.dumps({"decisions": [decision]}))
    policy = tmp_path / "ioc-list.txt"
    policy.write_text("VERSION: npm | @vendor/pkg | 1.0.0\n")
    return tmp_path, decisions, policy


def test_refresh_candidate_and_held_output(refresh):
    directory, decisions, policy = refresh
    assert check(*refresh) == []
    data = json.loads(decisions.read_text())
    data["decisions"][0].update(decision="hold", versions=[], excluded={})
    decisions.write_text(json.dumps(data))
    (directory / "osv-missing.json").write_text('{"npm|@vendor/pkg":[["MAL-2026-10",["0.0.1-security"]]]}')
    policy.write_text("unrelated\n")
    result = subprocess.run([sys.executable, str(Path(__file__).with_name("check_ioc_refresh.py")), *refresh],
                            capture_output=True, text=True, check=True)
    assert result.stdout == "held\tnpm\t@vendor/pkg\n"
    policy.write_text("VERSION: npm | @vendor/pkg | 1.0.0\n")
    with pytest.raises(ValueError, match="publishes a held identity or release"):
        check(*refresh)


def test_automatic_publication_with_a_live_namesake(refresh):
    directory, decisions, policy = refresh
    name = "candidate"
    row = dict(eco="RubyGems", name=name, missing=["1.0.0"], camps="campaign", pub="",
               partial="none", own={"status": "removed"},
               namesakes={"npm": "live:2", "PyPI": "live", "crates.io": "none"})
    (directory / "screen.jsonl").write_text(json.dumps(row) + "\n")
    (directory / "socket-uncovered.tsv").write_text("RubyGems\tcandidate\t1.0.0\t1\tcampaign\t\tnone\n")
    (directory / "osv-missing.json").write_text("{}")
    decisions.write_text('{"decisions": []}')
    exact = "VERSION: RubyGems | candidate | 1.0.0\n"
    policy.write_text(exact)
    assert check(*refresh) == []
    policy.write_text(exact + "candidate\n")
    with pytest.raises(ValueError, match="plain policy entry with live namesakes.*npm"):
        check(*refresh)
    policy.write_text(exact + "Candidate\n")
    with pytest.raises(ValueError, match="plain policy entry with live namesakes.*PyPI"):
        check(*refresh)


@pytest.mark.parametrize(("edit", "message"), [
    ("duplicate", "duplicate decision"), ("scalar", "array of version strings"),
    ("whitespace", "array of version strings"), ("prose", "unaccounted releases"),
    ("reason", "invalid decision"), ("empty osv", "empty OSV"), ("screen", "screen row"),
    ("status", "registry screen"), ("publish excluded", "disagrees"), ("takedown", "acquired"),
])
def test_refresh_rejects_bad_snapshot(refresh, edit, message):
    directory, decisions, policy = refresh
    data = json.loads(decisions.read_text())
    d = data["decisions"][0]
    if edit == "duplicate":
        data["decisions"].append(d)
    if edit == "scalar":
        d["versions"] = "1.0.0"
    if edit == "whitespace":
        d["versions"] = ["0.0.1-security "]
    if edit == "prose":
        d["evidence"] += " 2.0.0 or later"
        d["excluded"] = {}
    if edit == "reason":
        d["excluded"]["2.0.0"] = " "
    if edit == "empty osv":
        (directory / "osv-missing.json").write_text('{"npm|@vendor/pkg":[["MAL-2026-10",[]]]}')
    if edit == "screen":
        (directory / "screen.jsonl").write_text("")
    if edit == "status":
        path = directory / "screen.jsonl"
        path.write_text(path.read_text().replace("404", "503"))
    if edit == "publish excluded":
        policy.write_text(policy.read_text() + "VERSION: npm | @vendor/pkg | 2.0.0\n")
    if edit == "takedown":
        policy.write_text(policy.read_text() + "@vendor/pkg\n")
    decisions.write_text(json.dumps(data))
    with pytest.raises(ValueError, match=message):
        check(*refresh)


@pytest.mark.parametrize(("eco", "name", "reported", "selected", "forbidden"), [
    ("Packagist", "vendor/pkg", "v1.0.0", "1.0", "2.0.0.0"),
    ("RubyGems", "sample-pkg", "1.0.0", "1.0", "2.0.0"),
    ("PyPI", "sample-pkg", "1.0.0", "1.0", "2.0.0"),
])
def test_refresh_uses_classifier_equality(refresh, eco, name, reported, selected, forbidden):
    directory, decisions, policy = refresh
    (directory / "screen.jsonl").write_text("")
    (directory / "socket-uncovered.tsv").write_text("")
    (directory / "osv-missing.json").write_text(json.dumps({
        f"{eco}|{name}": [["MAL-2026-10", [reported, "2.0"]]],
    }))
    data = json.loads(decisions.read_text())
    d = data["decisions"][0]
    d.update(ecosystem=eco, name=name, versions=[selected], excluded={"2.0": "Clean artifact."})
    decisions.write_text(json.dumps(data))
    allowed = f"VERSION: {eco} | {name} | {reported}\n"
    policy.write_text(allowed)
    assert check(*refresh) == []
    policy.write_text(allowed + f"VERSION: {eco} | {name} | {forbidden}\n")
    with pytest.raises(ValueError, match="excluded releases"):
        check(*refresh)
    d.update(decision="hold", versions=[], excluded={})
    decisions.write_text(json.dumps(data))
    policy.write_text(f"VERSION: {eco} | {name} | {selected}\n")
    with pytest.raises(ValueError, match="held identity or release"):
        check(*refresh)
    if eco == "PyPI":
        policy.write_text("SAMPLE_PKG\nVERSION: PyPI | sample-pkg | 3.0\n")
        with pytest.raises(ValueError, match="held identity or release"):
            check(*refresh)
