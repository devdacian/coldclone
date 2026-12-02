"""Regression tests for the known-malicious dependency tripwire."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

import pytest

import ioc_scan


def _policy(path: Path, *records: str) -> Path:
    path.write_text(
        f"LAST_REFRESHED: {date.today().isoformat()}\n" + "\n".join(records) + "\n",
        encoding="utf-8",
    )
    return path


def _scan_hits(
    repo: Path, policy: Path, *, use_osv: bool = False
) -> list[ioc_scan.IocHit]:
    iocs, _ = ioc_scan.load_ioc_list(policy)
    lockfiles, symlinked, traversal_errors = ioc_scan.discover_lockfiles(repo)
    assert not symlinked
    assert not traversal_errors
    hits, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert not unreadable
    return ioc_scan.classify_ioc_hits(hits, use_osv=use_osv)


def _run_main(
    monkeypatch: pytest.MonkeyPatch,
    repo: Path,
    policy: Path,
    *extra_args: str,
) -> int:
    monkeypatch.setattr(
        sys,
        "argv",
        ["ioc_scan.py", str(repo), "--ioc-list", str(policy), *extra_args],
    )
    return ioc_scan.main()


def test_version_policy_is_additive_order_independent_and_keeps_provenance(
    tmp_path: Path,
) -> None:
    policy = _policy(
        tmp_path / "ioc.txt",
        "VERSION: npm | keyv | 6.0.0",
        "keyv",
        "VERSION: npm | keyv | 6.0.0",
        "VERSION: npm | keyv | 6.1.0",
        "AFFECTED_SET_COMPLETE: npm | keyv",
        "VERSION: npm | keyv | 6.1.0",
    )
    iocs, stale = ioc_scan.load_ioc_list(policy)
    assert stale == 0
    assert iocs["keyv"].line_no == 3
    assert iocs["keyv"].version_evidence == {
        "npm": (("6.0.0", 2), ("6.1.0", 5))
    }
    assert iocs["keyv"].affected_set_complete == {"npm": 6}


def test_new_distinct_version_reopens_complete_set_until_refinalized(
    tmp_path: Path,
) -> None:
    reopened = _policy(
        tmp_path / "reopened.txt",
        "keyv",
        "VERSION: npm | keyv | 6.0.0",
        "AFFECTED_SET_COMPLETE: npm | keyv",
        "VERSION: npm | keyv | 6.1.0",
    )
    iocs, _ = ioc_scan.load_ioc_list(reopened)
    assert iocs["keyv"].affected_set_complete == {}
    assert tuple(
        version for version, _line in iocs["keyv"].version_evidence["npm"]
    ) == ("6.0.0", "6.1.0")

    reclosed = _policy(
        tmp_path / "reclosed.txt",
        "keyv",
        "VERSION: npm | keyv | 6.0.0",
        "AFFECTED_SET_COMPLETE: npm | keyv",
        "VERSION: npm | keyv | 6.1.0",
        "AFFECTED_SET_COMPLETE: npm | keyv",
    )
    iocs, _ = ioc_scan.load_ioc_list(reclosed)
    assert iocs["keyv"].affected_set_complete.keys() == {"npm"}


@pytest.mark.parametrize(
    "record, diagnostic",
    [
        ("VERSION npm | keyv | 6.0.0", "malformed reserved"),
        ("VERSION: npm | keyv", "malformed VERSION"),
        ("VERSION: npm | | 6.0.0", "malformed VERSION"),
        ("VERSION: pypi | keyv | 6.0.0", "no trusted exact extractor"),
        ("VERSION: npm | keyv | v6.0.0", "invalid VERSION"),
        ("VERSION: npm | keyv | ^6.0.0", "invalid VERSION"),
        ("VERSION: npm | keyv | 1!6.0.0", "invalid VERSION"),
        ("VERSION: npm | keyv | 6_0_0", "invalid VERSION"),
        ("VERSION: npm | keyv | 6..0", "invalid VERSION"),
        ("VERSION: npm | keyv | 6.0.", "invalid VERSION"),
        ("VERSION: npm | keyv | 01.2.3", "invalid VERSION"),
        ("VERSION: npm | keyv | 1.2.3-01", "invalid VERSION"),
        ("VERSION: npm | bad package | 6.0.0", "invalid VERSION"),
        ("VERSION: npm | a/b | 6.0.0", "invalid VERSION"),
        ("bad package", "invalid plain package identity"),
        ("@broken-scope", "invalid plain package identity"),
        ("github.com//broken", "invalid plain package identity"),
        (
            "AFFECTED_SET_COMPLETE npm | keyv",
            "malformed reserved AFFECTED_SET_COMPLETE",
        ),
        (
            "AFFECTED_SET_COMPLETE: pypi | keyv",
            "no trusted exact extractor",
        ),
        (
            "AFFECTED_SET_COMPLETE: npm | keyv | 6.0.0",
            "malformed AFFECTED_SET_COMPLETE",
        ),
        (
            "AFFECTED_SET_COMPLETE: npm | bad package",
            "invalid AFFECTED_SET_COMPLETE",
        ),
        (
            "AFFECTED_SET_COMPLETE: npm | keyv",
            "no earlier distinct VERSION",
        ),
        ("keyv | 6.0.0", "unexpected pipe"),
    ],
)
def test_malformed_version_policy_fails_closed(
    tmp_path: Path, record: str, diagnostic: str
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "keyv", record)
    with pytest.raises(ioc_scan.IocListError, match=diagnostic):
        ioc_scan.load_ioc_list(policy)


def test_version_only_policy_is_ecosystem_scoped(tmp_path: Path) -> None:
    policy = _policy(
        tmp_path / "ioc.txt",
        "VERSION: npm | keyv | 6.0.0",
        "VERSION: PyPI | litellm | 1.107.0",
        "VERSION: crates.io | litellm | 1.0.0",
        "telnyx",
        "VERSION: PyPI | telnyx | 4.87.1",
    )
    iocs, _ = ioc_scan.load_ioc_list(policy)
    assert iocs["keyv"].scope == frozenset({"npm"})
    assert iocs["keyv"].line_no == 2
    assert iocs["litellm"].scope == frozenset({"PyPI", "crates.io"})
    # A plain entry of the exact name keeps today's cross-ecosystem matching.
    assert iocs["telnyx"].scope is None


def test_completeness_marker_without_version_still_fails_closed(
    tmp_path: Path,
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "AFFECTED_SET_COMPLETE: npm | keyv")
    with pytest.raises(
        ioc_scan.IocListError, match="has no earlier distinct VERSION record"
    ):
        ioc_scan.load_ioc_list(policy)


def test_plain_identity_starting_with_version_word_is_not_a_directive(
    tmp_path: Path,
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "VERSION-control")
    iocs, _ = ioc_scan.load_ioc_list(policy)
    assert set(iocs) == {"VERSION-control"}


def test_invalid_utf8_and_empty_policy_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    invalid = tmp_path / "invalid.txt"
    invalid.write_bytes(b"LAST_REFRESHED: 2026-08-25\nkeyv\n\xff")
    assert _run_main(monkeypatch, repo, invalid) == 3
    assert "invalid IoC list" in capsys.readouterr().err

    empty = tmp_path / "empty.txt"
    empty.write_text("# comments only\n", encoding="utf-8")
    assert _run_main(monkeypatch, repo, empty) == 3
    assert "is empty" in capsys.readouterr().err


def test_malformed_version_policy_cli_is_exit_3_not_exit_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | ^6")
    assert _run_main(monkeypatch, repo, policy) == 3
    assert "invalid IoC list" in capsys.readouterr().err


def test_canonical_policy_has_pinned_version_and_complete_set_shape() -> None:
    iocs, _ = ioc_scan.load_ioc_list(Path(__file__).with_name("ioc-list.txt"))
    actual = {
        (ecosystem, package, version)
        for package, entry in iocs.items()
        for ecosystem, versions in entry.version_evidence.items()
        for version, _line in versions
    }
    expected_sentinels = {
        ("npm", "keyv", "6.0.0"),
        ("npm", "flat-cache", "6.1.24"),
        ("npm", "file-entry-cache", "11.1.6"),
        ("npm", "cacheable-request", "13.0.20"),
        ("npm", "@cacheable/utils", "2.5.1"),
        ("npm", "cacheable", "2.5.1"),
        ("npm", "@cacheable/memory", "2.2.1"),
        ("npm", "cache-manager", "7.2.10"),
        ("npm", "@cacheable/node-cache", "3.1.2"),
        ("npm", "ecto", "5.0.1"),
        ("npm", "@cacheable/net", "2.1.1"),
        ("npm", "@tanstack/react-router", "1.169.8"),
        ("npm", "@injectivelabs/sdk-ts", "1.20.21"),
        ("npm", "jscrambler", "8.20.0"),
        ("npm", "@joyfill/layouts", "0.1.2-2773.beta.0"),
        ("npm", "@memtensor/memos-cloud-openclaw-plugin", "0.1.25"),
        ("npm", "@nubjs/types", "0.9.4"),
        ("crates.io", "arrayref", "0.3.10"),
        ("crates.io", "greentic-setup", "1.3.1-dev.34027618345"),
        ("npm", "@subql/common", "5.8.3"),
        ("npm", "homestack-cheer", "1.0.0"),
        ("npm", "tensorlake", "0.5.144"),
        ("PyPI", "litellm", "1.107.0"),
        ("PyPI", "telnyx", "4.87.1"),
        ("npm", "axios", "1.14.1"),
        ("npm", "axios", "0.30.4"),
        ("npm", "@ethersphere/bee-js", "13.3.0"),
        ("npm", "@wppconnect/server", "2.10.82"),
        ("npm", "screenshot-desktop", "1.16.0"),
        ("npm", "@emilgroup/discount-sdk", "1.5.2"),
        ("npm", "nicegui", "0.1.0"),
        ("PyPI", "fragment-api-py", "14.4.2"),
        ("npm", "vant", "4.9.14"),
        ("npm", "@ctrl/transmission", "7.3.1"),
        ("npm", "node-ipc", "12.0.1"),
        ("PyPI", "agent-framework", "1.26.1"),
        ("PyPI", "durabletask", "1.4.2"),
        ("npm", "app-use", "0.2.6"),
        ("crates.io", "toxid", "0.1.1"),
        ("PyPI", "skillspector", "2.3.10"),
        ("npm", "ext-dom", "1.0.0"),
        # 2026-12-02 backfill of earlier compromises of legitimate packages.
        ("npm", "chalk", "5.6.1"),
        ("npm", "debug", "4.4.2"),
        ("npm", "nx", "21.5.0"),
        ("npm", "@ctrl/tinycolor", "4.1.1"),
        ("npm", "posthog-node", "5.13.3"),
        ("npm", "@solana/web3.js", "1.95.6"),
        ("PyPI", "ultralytics", "8.3.41"),
        # 2026-12-02 narrowing of package-wide compromised legitimate packages
        # and the screened Socket tracker backlog.
        ("npm", "@asyncapi/specs", "6.11.2-alpha.1"),
        ("npm", "bigmathlib", "1.0.1"),
        ("PyPI", "rlask", "3.1.3"),
        ("npm", "ventrix-kit", "1.5.2"),
        ("npm", "github-archiver", "1.5.7"),
        ("PyPI", "mistralai", "2.4.6"),
        ("npm", "intercom-client", "7.0.5"),
        ("RubyGems", "ki8n", "1.0.0"),
        ("npm", "weavedb-base", "0.45.3"),
    }
    assert len(actual) == 9093
    # GHSA withdrew this advisory as a false positive; a backfill must not re-add it.
    assert ("npm", "react-hook-form", "7.73.0") not in actual
    # Same files as the clean 0.45.2 but for the manifest version; OSV lists it anyway.
    assert ("npm", "weavedb-base", "0.45.4") not in actual
    assert expected_sentinels <= actual
    assert len(iocs) == 20021
    assert sum(bool(entry.version_evidence) for entry in iocs.values()) == 4210
    # Reconciled exact releases. Preserve the reviewed boundaries on both sides
    # of the npm takedowns, maintainer compromises and disputed advisories.
    for name, releases in {
        "jest-canvas-mock": {"2.5.3", "2.6.3", "2.7.3"},
        "server-hemera-mongo": {"0.0.12", "0.0.15", "0.0.16"},
        "mcfly-semantic-release": {"1.3.1", "1.3.4"},
        "aangularjs": {"1.0.0", "1.1.2", "1.1.4", "8.7.6"},
        "microsoft-applicationinsights-common": {"3.4.1", "3.4.2"},
        "ms-graph-types": {"2.43.1", "2.43.2"},
        "metricflow-tracker": {"1.0.0"},
        "streamlinear": {"2.3.7"},
        "@bananacool467/ui-tools": {"0.1.8-beta"},
        "@emilgroup/discount-sdk": {"1.5.1", "1.5.2", "1.5.3"},
        "nitroping": {"0.1.1"},
        "unemail": {"0.3.1"},
        "hyperterm-hipster": {"1.0.7"},
    }.items():
        assert {v for v, _line in iocs[name].version_evidence["npm"]} == releases
    assert iocs["aangularjs"].scope == frozenset({"npm"})
    # Narrowed: the plain entry stays, its npm VERSION records scope it there.
    assert set(iocs["@asyncapi/specs"].version_evidence) == {"npm"}
    assert iocs["@asyncapi/specs"].scope is None
    # Re-infected with no clean release since: kept package-wide.
    assert not iocs["html-to-gutenberg"].version_evidence
    # A name that is also a live Packagist path component stays ecosystem-scoped.
    assert iocs["query-logger"].scope == frozenset({"npm"})
    assert iocs["arakne"].scope == frozenset({"RubyGems"})
    # ... and so does one that is a GitHub owner / repository of a Go module.
    assert iocs["stackus"].scope == frozenset({"npm"})
    # ... or the repository name of a popular GitHub repo (tarball / git URLs split).
    assert iocs["tailwindcss-forms"].scope == frozenset({"npm"})
    # A short alphanumeric backlog name is never plain (base64 hash fragments).
    assert iocs["ki8n"].scope == frozenset({"RubyGems"})
    assert "big-tss" in iocs and not iocs["big-tss"].version_evidence
    # Stable Go releases are scoped; restored Composer tags remain held.
    assert iocs["github.com/qtumproject/janus"].scope == frozenset({"Go"})
    assert "Go" in iocs["github.com/lambda-platform/lambda"].version_evidence
    assert "Go" in iocs["github.com/barsu5489/commerce"].version_evidence
    assert "laravel-lang/lang" not in iocs
    assert iocs["litellm"].scope == frozenset({"PyPI"})
    assert iocs["tensorlake"].scope == frozenset({"npm"})
    assert iocs["axios"].scope == frozenset({"npm"})
    # Cross-ecosystem namesake: the npm squat is scoped so PyPI nicegui never matches.
    assert iocs["nicegui"].scope == frozenset({"npm"})
    assert iocs["fragment-api-py"].scope == frozenset({"PyPI"})
    # Compromised legitimate packages stay ecosystem-scoped exact records.
    assert iocs["vant"].scope == frozenset({"npm"})
    assert iocs["chalk"].scope == frozenset({"npm"})
    assert iocs["ultralytics"].scope == frozenset({"PyPI"})
    assert iocs["agent-framework"].scope == frozenset({"PyPI"})
    # npm app-use squat is scoped so the live PyPI app-use never matches.
    assert iocs["app-use"].scope == frozenset({"npm"})
    # Names that are legitimate tokens elsewhere (Composer platform package,
    # Packagist component, live namesake) are scoped, never plain.
    assert iocs["ext-dom"].scope == frozenset({"npm"})
    assert iocs["ide-stubs"].scope == frozenset({"npm"})
    assert iocs["toxid"].scope == frozenset({"crates.io"})
    assert iocs["skillspector"].scope == frozenset({"PyPI"})
    # RubyGems exact releases: ecosystem-scoped, exactly the advisory versions.
    for gem, versions in {
        "Dendreo": {"1.1.3", "1.1.4"},
        "fastlane-plugin-run_tests_firebase_testlab": {"0.3.2"},
        "git_credential_manager": {"2.8.0", "2.8.1", "2.8.2", "2.8.3"},
        "gmo-payment": {"0.0.99"},
        "pionex": {"0.9.1", "0.9.2"},
        "solana-keypair": {"0.1.0"},
    }.items():
        assert iocs[gem].scope == frozenset({"RubyGems"})
        assert {v for v, _line in iocs[gem].version_evidence["RubyGems"]} == versions
    assert iocs["extension-bold"].scope == frozenset({"npm"})
    assert iocs["engineers"].scope == frozenset({"npm"})

    complete = {
        (ecosystem, package)
        for package, entry in iocs.items()
        for ecosystem in entry.affected_set_complete
    }
    assert len(complete) == 63
    assert {
        ("npm", "@tanstack/react-router"),
        ("npm", "@injectivelabs/sdk-ts"),
        ("npm", "jscrambler"),
        ("npm", "@joyfill/layouts"),
    } <= complete


def test_policy_ecosystem_and_extractor_maps_have_bidirectional_parity() -> None:
    assert set(ioc_scan._LOCKFILE_VERSION_EXTRACTORS) == set(
        ioc_scan._LOCKFILE_POLICY_ECOSYSTEMS
    )
    assert ioc_scan._IOC_VERSION_ECOSYSTEMS == frozenset(
        {"npm", "crates.io", "PyPI", "RubyGems", "Go", "Packagist"}
    )
    assert {
        ioc_scan._LOCKFILE_POLICY_ECOSYSTEMS[name]
        for name in ioc_scan._LOCKFILE_VERSION_EXTRACTORS
    } == ioc_scan._IOC_VERSION_ECOSYSTEMS
    scope = ioc_scan._LOCKFILE_POLICY_ECOSYSTEMS
    assert scope["Gemfile.lock"] == "RubyGems"
    assert scope["go.sum"] == "Go"
    assert scope["composer.lock"] == "Packagist"


@pytest.mark.parametrize("record", [
    "VERSION: Go | Example.com/Foo | v1.2.3",
    "VERSION: Go | example.com/foo | 1.2.3",
    "VERSION: Go | example.com/foo | v1.2.3+other",
    "VERSION: Packagist | bad | 1.2.3",
    "VERSION: Packagist | a/B | 1.2.3",
    "VERSION: Packagist | a/b | dev-main",
])
def test_invalid_go_or_composer_policy(tmp_path, record):
    with pytest.raises(ioc_scan.IocListError, match="invalid VERSION"):
        ioc_scan.load_ioc_list(_policy(tmp_path / "ioc.txt", record))


def test_go_sum_full_module_and_manifest_versions(tmp_path):
    module = "example.com/~Owner/node_modules/Project"
    version = "v0.0.0-20260503100027-79bdb26ca95d"
    policy = _policy(tmp_path / "ioc.txt", f"VERSION: Go | {module} | {version}")
    lock = tmp_path / "go.sum"
    checksum = "h1:" + "A" * 43 + "="
    lock.write_text(f"{module.lower()} {version} {checksum}\n{module} v0.1.0 {checksum}\n")
    assert not _scan_hits(tmp_path, policy)
    with lock.open("a") as stream:
        stream.write(f"{module} {version}/go.mod {checksum}\n")
    assert [hit.versions for hit in _scan_hits(tmp_path, policy)] == [(version,)]
    lock.write_text(f"{module} v0.1.0 invalid-digest\n")
    assert _scan_hits(tmp_path, policy)[0].version_unverified


def test_composer_tag_sources_and_unverified_refs(tmp_path):
    package = "vendor/project"
    policy = _policy(tmp_path / "ioc.txt", f"VERSION: Packagist | {package} | 1.2.0")
    lock = tmp_path / "composer.lock"

    def scan(row):
        lock.write_text(json.dumps({"packages": [], "packages-dev": [row]}))
        return _scan_hits(tmp_path, policy)

    def tagged(version):
        return {
            "name": "Vendor/Project", "version": version,
            "source": {"type": "git", "url": "https://github.com/Vendor/Project.git",
                       "reference": version},
            "dist": {"type": "zip", "reference": version, "url":
                     f"https://api.github.com/repos/Vendor/Project/zipball/{version}"},
        }

    assert not scan(tagged("v1.1.0"))
    assert [hit.versions for hit in scan(tagged("v1.2.0.0"))] == [("1.2.0",)]
    assert scan(dict(tagged("v1.2.0"), version_normalized="1.1.0.0"))[0].version_unverified
    assert scan(dict(tagged("dev-main"), version="1.1"))[0].version_unverified
    for field, key, value in (
        ("dist", "url", "https://mirror.example/custom.zip"),
        ("source", "reference", "a" * 40),
        ("dist", "mirrors", [{"url": "https://mirror.example/custom.zip"}]),
    ):
        row = tagged("v1.2.0")
        row[field][key] = value
        assert scan(row)[0].version_unverified
    # A different package sources the repository (only its URL names it).
    assert scan({"name": "another/alias", "version": "1.0", "source": {
        "url": "git@github.com:Vendor/Pro%6Aect.git"}})[0].version_unverified
    assert not scan({"name": "another/pkg", "version": "1.0", "support": {
        "source": "https://github.com/Vendor/Project"}})


def test_trusted_package_lock_intersection_reports_exact_policy_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/keyv": {
                "version": "6.0.0",
                "resolved": "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
                "integrity": "sha512-test",
            }
        },
    }), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )

    hits = _scan_hits(repo, policy)
    assert [(h.ioc, h.versions, h.ioc_line_no, h.lockfile_line_no) for h in hits] == [
        ("keyv", ("6.0.0",), 3, 0)
    ]
    assert hits[0].verification == "ioc-list-version-match"
    assert _run_main(monkeypatch, repo, policy) == 2
    err = capsys.readouterr().err
    assert "keyv@6.0.0" in err
    assert "whole-file (curated exact-version match)" in err
    assert f"policy: {policy}:3" in err


def test_trusted_package_lock_disjoint_version_is_safe_without_finalizer(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/keyv": {
                "version": "5.0.0",
                "resolved": "https://registry.npmjs.org/keyv/-/keyv-5.0.0.tgz",
                "integrity": "sha512-ok",
            }
        }
    }), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _scan_hits(repo, policy) == []


@pytest.mark.parametrize(
    "resolved,integrity",
    [
        ("https://evil.invalid/keyv/-/keyv-5.0.0.tgz", "sha512-ok"),
        ("https://registry.npmjs.org/keyv/-/keyv-5.0.0.tgz", ""),
    ],
)
def test_package_lock_source_metadata_does_not_override_safe_disjoint_version(
    tmp_path: Path, resolved: str, integrity: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/keyv": {
                "version": "5.0.0",
                "resolved": resolved,
                "integrity": integrity,
            }
        }
    }), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _scan_hits(repo, policy) == []


def test_legacy_complete_marker_does_not_change_version_scoped_semantics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = _policy(
        tmp_path / "ioc.txt",
        "keyv",
        "VERSION: npm | keyv | 6.0.0",
        "AFFECTED_SET_COMPLETE: npm | keyv",
    )

    trusted = tmp_path / "trusted"
    trusted.mkdir()
    (trusted / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/keyv": {
                "version": "5.0.0",
                "resolved": "https://registry.npmjs.org/keyv/-/keyv-5.0.0.tgz",
                "integrity": "sha512-ok",
            }
        },
    }), encoding="utf-8")
    assert _scan_hits(trusted, policy) == []
    assert _run_main(monkeypatch, trusted, policy, "--offline") == 0

    untrusted = tmp_path / "untrusted"
    untrusted.mkdir()
    (untrusted / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/keyv": {
                "version": "5.0.0",
                "resolved": "https://evil.invalid/keyv/-/keyv-5.0.0.tgz",
                "integrity": "sha512-ok",
            }
        },
    }), encoding="utf-8")
    assert _scan_hits(untrusted, policy) == []


def test_package_lock_v1_walk_is_iterative_and_collects_nested_version(
    tmp_path: Path,
) -> None:
    nested: dict[str, object] = {
        "keyv": {
            "version": "6.0.0",
            "resolved": "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
            "integrity": "sha512-test",
        }
    }
    for index in range(400):
        nested = {f"wrapper-{index}": {"dependencies": nested}}
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text(
        json.dumps({"lockfileVersion": 1, "dependencies": nested}),
        encoding="utf-8",
    )
    assert ioc_scan._extract_lockfile_version_info(
        lockfile, "keyv"
    ) == ioc_scan.LockfilePackageVersions(("6.0.0",), False)


def test_package_lock_v2_requires_coherent_legacy_and_packages_views(
    tmp_path: Path,
) -> None:
    lockfile = tmp_path / "package-lock.json"
    record = {
        "version": "6.0.0",
        "resolved": "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
        "integrity": "sha512-test",
    }
    lockfile.write_text(json.dumps({
        "lockfileVersion": 2,
        "packages": {"node_modules/keyv": record},
        "dependencies": {"keyv": record},
    }), encoding="utf-8")
    assert ioc_scan._extract_lockfile_version_info(
        lockfile, "keyv"
    ) == ioc_scan.LockfilePackageVersions(("6.0.0",), False)


@pytest.mark.parametrize("generation", [None, 0, 4, 999, "3", True])
def test_package_lock_missing_or_unknown_generation_falls_back(
    tmp_path: Path, generation: object
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    data: dict[str, object] = {
        "packages": {
            "node_modules/keyv": {
                "version": "6.0.0",
                "resolved": "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
                "integrity": "sha512-test",
            }
        }
    }
    if generation is not None:
        data["lockfileVersion"] = generation
    (repo / "package-lock.json").write_text(json.dumps(data), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].verification == "name-only"


def test_package_lock_duplicate_json_key_falls_back(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(
        '{"lockfileVersion":3,"packages":{"node_modules/keyv":{'
        '"version":"6.0.0",'
        '"resolved":"https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",'
        '"resolved":"https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",'
        '"integrity":"sha512-test"}}}',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    iocs, _ = ioc_scan.load_ioc_list(policy)
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    name_hits, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == [repo / "package-lock.json"]
    assert ioc_scan.classify_ioc_hits(name_hits)[0].verification == "name-only"


def test_huge_json_integer_falls_back_to_name_hit_and_wrapper_refuses(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(
        '{"lockfileVersion":3,"packages":{"node_modules/keyv":{"version":"6.0.0",'
        '"resolved":"https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",'
        '"integrity":"sha512-test","hostile":' + "9" * 10000 + "}}}",
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    iocs, _ = ioc_scan.load_ioc_list(policy)
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    name_hits, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == [repo / "package-lock.json"]
    hits = ioc_scan.classify_ioc_hits(name_hits)
    assert len(hits) == 1
    assert hits[0].ioc == "keyv"
    assert hits[0].verification == "name-only"

    cp = subprocess.run(
        [str(Path(__file__).with_name("coldclone.sh")), "scan", str(repo)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert cp.returncode == 1
    assert "did not pass the dependency check" in cp.stderr


@pytest.mark.parametrize("plain_only", [False, True])
def test_json_escaped_package_identity_cannot_bypass_scan(
    tmp_path: Path, plain_only: bool
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(
        '{"lockfileVersion":3,"packages":{"node_modules/ke\\u0079v":'
        '{"version":"6.0.0"}}}',
        encoding="utf-8",
    )
    records = ["keyv"]
    if not plain_only:
        records.append("VERSION: npm | keyv | 6.0.0")
    hits = _scan_hits(repo, _policy(tmp_path / "ioc.txt", *records))
    assert len(hits) == 1
    assert hits[0].ioc == "keyv"
    if not plain_only:
        assert hits[0].versions == ("6.0.0",)


def test_duplicate_json_container_cannot_hide_escaped_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(
        '{"lockfileVersion":3,"pack\\u0061ges":{'
        '"node_modules/ke\\u0079v":{"version":"6.0.0"}},"packages":{}}',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _run_main(monkeypatch, repo, policy, "--offline") == 3


@pytest.mark.parametrize(
    "record",
    [
        {"name": "keyv", "version": "6.0.0"},
        {"version": "npm:keyv@6.0.0"},
    ],
)
def test_package_lock_npm_alias_target_uses_target_version(
    tmp_path: Path, record: dict[str, str]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {"node_modules/friendly-alias": record},
    }), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].versions == ("6.0.0",)


def test_unresolved_npm_alias_target_remains_blocking_name_hit(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"friendly-alias": "npm:keyv@^6.0.0"}}
        },
    }), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].verification == "name-only"


def test_unexpected_extractor_exception_is_fail_closed_exit_3(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(
        '{"lockfileVersion":3,"packages":{"node_modules/keyv":{"version":"6.0.0"}}}',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )

    def explode(_lockfile: Path, _package: str) -> ioc_scan.LockfilePackageVersions:
        raise RuntimeError("extractor exploded")

    monkeypatch.setitem(
        ioc_scan._LOCKFILE_VERSION_EXTRACTORS, "package-lock.json", explode
    )
    assert _run_main(monkeypatch, repo, policy) == 3
    err = capsys.readouterr().err
    assert "failed unexpectedly" in err
    assert "cannot certify clean; failing closed" in err


def test_yarn_classic_and_structurally_valid_berry_locators_are_exact(
    tmp_path: Path,
) -> None:
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    classic = tmp_path / "classic"
    classic.mkdir()
    (classic / "yarn.lock").write_text(
        'keyv@^6.0.0:\n'
        '  version "6.0.0"\n'
        '  resolved "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz"\n'
        '  integrity sha512-test\n',
        encoding="utf-8",
    )
    berry = tmp_path / "berry"
    berry.mkdir()
    (berry / "yarn.lock").write_text(
        "__metadata:\n  version: 8\n\n"
        '"keyv@npm:^6.0.0":\n'
        "  version: 6.0.0\n"
        '  resolution: "keyv@npm:6.0.0"\n'
        "  conditions: os=darwin\n",
        encoding="utf-8",
    )
    assert _scan_hits(classic, policy)[0].versions == ("6.0.0",)
    berry_hit = _scan_hits(berry, policy)[0]
    assert berry_hit.verification == "ioc-list-version-match"
    assert berry_hit.versions == ("6.0.0",)


@pytest.mark.parametrize("name,header,locked,unverified", [
    ("keyv", "keyv@6.0.0", "4.5.4", True),
    ("keyv", 'keyv@^4, "keyv@=v6.0.0"', "4.5.4", True),
    ("keyv", "keyv@^4, keyv@4.5.4", "4.5.4", False),
    ("keyv", "keyv@6.0.0-beta.2", "6.0.0-beta.1", True),
    ("keyv", "keyv@v4.5.4+one", "4.5.4+two", False),
    ("keyv", "keyv@^6.0.0", "4.5.4", True),
    ("keyv", "keyv@^4.1.0", "4.5.4+build", False),
    ("keyv", "keyv@^4.1.0", "4.5.4-beta.1", True),
    ("keyv", "keyv@^0.2.1", "0.3.0", True),
    ("keyv", "keyv@^0.0.3", "0.0.4", True),
    ("keyv", "keyv@~4.5.0", "4.5.4", False),
    ("keyv", "keyv@~4.5.5", "4.5.4", True),
    ("keyv", "keyv@^4.0.0, keyv@~4.4.0", "4.5.4", True),
    ("keyv", "keyv@^6", "4.5.4", False),
    ("keyv", '"keyv@=^6.0.0"', "4.5.4", False),
    ("keyv", "keyv@^6.0.0-beta.1", "4.5.4", False),
    ("keyv", "keyv@^9007199254740992.0.0", "4.5.4", False),
    ("@scope/keyv", '"@scope/keyv@~4.4.0"', "4.5.0", True),
    ("@scope/keyv", '"local@npm:@scope/keyv@^6.0.0"', "4.5.4", False),
    ("@scope/keyv", '"@scope/keyv@v6.0.0"', "4.5.4", True),
    ("@scope/keyv", '"local@npm:@scope/keyv@6.0.0"', "4.5.4", True),
    ("@scope/keyv", '"local@npm:@scope/keyv@=4.5.4"', "4.5.4", False),
])
def test_yarn_classic_selector_agrees_with_release(tmp_path, name, header, locked, unverified):
    base = name.rsplit("/", 1)[-1]
    repo = _write_repo(tmp_path, "yarn.lock", (
        f'{header}:\n  version "{locked}"\n'
        f'  resolved "https://registry.yarnpkg.com/{name}/-/{base}-{locked}.tgz"\n'
    ))
    policy = _policy(tmp_path / "ioc.txt", f"VERSION: npm | {name} | 6.0.0")
    assert [hit.version_unverified for hit in _scan_hits(repo, policy)] == ([True] if unverified else [])


@pytest.mark.parametrize(("header", "conflict"), [
    ("keyv@^5.0.0, keyv@^6.0.0, keyv@~7.1.0", "keyv@^6.0.0"),
    ('"local@npm:keyv@=' + "\u00a0" * 256 + 'v6.0.0"', "alias target keyv@=v6.0.0"),
])
def test_yarn_classic_reports_first_conflict(tmp_path, monkeypatch, capsys, header, conflict):
    repo = _write_repo(tmp_path, "yarn.lock", (
        f'{header}:\n  version "5.2.0"\n'
        '  resolved "https://registry.yarnpkg.com/keyv/-/keyv-5.2.0.tgz"\n'
    ))
    assert _run_main(monkeypatch, repo, _keyv_policy(tmp_path), "--offline") == 2
    reasons = [line.strip() for line in capsys.readouterr().err.splitlines()
               if "VERSION UNVERIFIED:" in line]
    assert reasons == [f"VERSION UNVERIFIED: {conflict} conflicts with locked release 5.2.0. "
                       "Check package.json for a resolutions override. Listed npm releases: 6.0.0"]


@pytest.mark.parametrize("bad_tarball_first", [False, True])
def test_yarn_classic_untrusted_tarball_keeps_generic_reason(tmp_path, bad_tarball_first):
    bad_tarball = (
        'keyv@^6.0.0:\n  version "5.2.0"\n'
        '  resolved "https://registry.yarnpkg.com/keyv/-/keyv-4.5.4.tgz"\n'
    )
    conflict = (
        'keyv@^7.0.0:\n  version "5.2.0"\n'
        '  resolved "https://registry.yarnpkg.com/keyv/-/keyv-5.2.0.tgz"\n'
    )
    blocks = (bad_tarball, conflict) if bad_tarball_first else (conflict, bad_tarball)
    repo = _write_repo(tmp_path, "yarn.lock", "\n".join(blocks))
    hit, = _scan_hits(repo, _keyv_policy(tmp_path))
    assert hit.version_unverified and not hit.diagnostic


@pytest.mark.parametrize("selector", ["7.0.0", "^7.0.0"])
def test_yarn_classic_stale_record_preserves_independent_match(tmp_path, selector):
    repo = _write_repo(tmp_path, "yarn.lock", (
        f'keyv@{selector}:\n  version "6.0.0"\n  resolved "{_KEYV_600}"\n'
    ))
    policy = _keyv_policy(tmp_path)
    assert _scan_hits(repo, policy)[0].version_unverified
    with (repo / "yarn.lock").open("a") as lock:
        lock.write(f'keyv@6.0.0:\n  version "6.0.0"\n  resolved "{_KEYV_600}"\n')
    hits = _scan_hits(repo, policy)
    assert [(hit.versions, hit.verification) for hit in hits] == [(("6.0.0",), "ioc-list-version-match")]


@pytest.mark.parametrize("generation", ["4", "5", "6", "7", "8", "9", "10"])
def test_yarn_berry_trusted_disjoint_version_is_safe(
    tmp_path: Path, generation: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "yarn.lock").write_text(
        f"__metadata:\n  version: {generation}\n\n"
        '"@injectivelabs/sdk-ts@npm:^1.18.0":\n'
        "  version: 1.18.19\n"
        '  resolution: "@injectivelabs/sdk-ts@npm:1.18.19"\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "@injectivelabs/sdk-ts",
        "VERSION: npm | @injectivelabs/sdk-ts | 1.20.21",
    )
    assert _scan_hits(repo, policy) == []


def test_yarn_classic_version_identity_does_not_borrow_metadata_from_next_block(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "yarn.lock").write_text(
        'keyv@^6.0.0:\n'
        '  version "6.0.0"\n'
        '  resolved "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz"\n'
        'other@^1.0.0:\n'
        '  version "1.0.0"\n'
        '  resolved "https://registry.npmjs.org/other/-/other-6.0.0.tgz"\n'
        '  integrity sha512-borrowed\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].verification == "ioc-list-version-match"


def test_yarn_classic_duplicate_nonidentity_metadata_does_not_hide_version(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "yarn.lock").write_text(
        'keyv@^6.0.0:\n'
        '  version "6.0.0"\n'
        '  resolved "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz"\n'
        '  resolved "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz"\n'
        '  integrity sha512-test\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    # Two fetch sources are ambiguous: the name hit stands.
    assert hits[0].verification == "name-only"


@pytest.mark.parametrize(
    "text",
    [
        "__metadata: malformed\nkeyv@^6.0.0:\n  version: 6.0.0\n",
        '"__metadata":\n  version: "8"\n\n'
        '"keyv@npm:^6.0.0":\n  version: 6.0.0\n'
        '  resolution: "keyv@npm:6.0.0"\n',
        # A workspace outside this tree is not the project's own (an in-tree
        # one is: see test_yarn_berry_workspace_is_not_a_dependency).
        "__metadata:\n  version: 8\n\n"
        '"keyv@workspace:../keyv":\n  version: 6.0.0\n'
        '  resolution: "keyv@workspace:../keyv"\n',
    ],
)
def test_yarn_ambiguous_or_unsupported_shapes_fall_back(
    tmp_path: Path, text: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "yarn.lock").write_text(text, encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    hits = _scan_hits(repo, policy)
    assert hits and all(hit.verification == "name-only" for hit in hits)


@pytest.mark.parametrize("generation", ["4", "5", "6", "7", "8", "9", "10"])
def test_yarn_berry_numeric_metadata_generations_are_supported(
    tmp_path: Path, generation: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "yarn.lock").write_text(
        f"__metadata:\n  version: {generation}\n\n"
        '"keyv@npm:^6.0.0":\n'
        "  version: 6.0.0\n"
        '  resolution: "keyv@npm:6.0.0"\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].verification == "ioc-list-version-match"


@pytest.mark.parametrize("generation", ["11", "999"])
def test_unknown_yarn_berry_metadata_generation_remains_name_hit(
    tmp_path: Path, generation: str, monkeypatch, capsys
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "yarn.lock").write_text(
        f"__metadata:\n  version: {generation}\n\n"
        '"keyv@npm:^5.0.0":\n'
        "  version: 5.0.0\n"
        '  resolution: "keyv@npm:5.0.0"\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].verification == "name-only"
    assert _run_main(monkeypatch, repo, policy, "--offline") == 2
    assert f"unsupported Yarn Berry lockfile version {generation}" in capsys.readouterr().err


_YARN_V10_REAL_SHAPE = (
    "# This file is generated by running \"yarn install\" inside your project.\n"
    "# Manual changes might be lost - proceed with caution!\n\n"
    "__metadata:\n  version: 10\n  cacheKey: 10c0\n\n"
    '"cacheable@npm:^2.0.1":\n'
    "  version: 2.0.1\n"
    '  resolution: "cacheable@npm:2.0.1"\n'
    "  dependencies:\n"
    '    keyv: "npm:^5.5.0"\n'
    "  checksum: 10c0/" + "ab" * 64 + "\n"
    "  languageName: node\n"
    "  linkType: hard\n\n"
    '"fsevents@npm:^2.3.2":\n'
    "  version: 2.3.3\n"
    '  resolution: "fsevents@npm:2.3.3"\n'
    "  dependencies:\n"
    '    node-gyp: "npm:latest"\n'
    "  checksum: 10c0/" + "cd" * 64 + "\n"
    "  conditions: os=darwin\n"
    "  languageName: node\n"
    "  linkType: hard\n\n"
    '"keyv@npm:^5.5.0":\n'
    "  version: 5.5.3\n"
    '  resolution: "keyv@npm:5.5.3"\n'
    "  dependencies:\n"
    '    "@keyv/serialize": "npm:^1.1.1"\n'
    "  dependenciesMeta:\n"
    "    fsevents:\n"
    "      optional: true\n"
    "  checksum: 10c0/" + "ef" * 64 + "\n"
    "  languageName: node\n"
    "  linkType: hard\n"
)


_YARN_V7_REAL_SHAPE = (
    "# This file is generated by running \"yarn install\" inside your project.\n"
    "# Manual changes might be lost - proceed with caution!\n\n"
    "__metadata:\n  version: 7\n  cacheKey: 9\n\n"
    '"file-entry-cache@npm:^6.0.1":\n'
    "  version: 6.0.1\n"
    '  resolution: "file-entry-cache@npm:6.0.1"\n'
    "  dependencies:\n"
    '    flat-cache: "npm:^3.0.4"\n'
    "  checksum: " + "ab" * 64 + "\n"
    "  languageName: node\n"
    "  linkType: hard\n\n"
    '"flat-cache@npm:^3.0.4":\n'
    "  version: 3.0.4\n"
    '  resolution: "flat-cache@npm:3.0.4"\n'
    "  dependencies:\n"
    '    flatted: "npm:^3.1.0"\n'
    "  checksum: " + "cd" * 64 + "\n"
    "  languageName: node\n"
    "  linkType: hard\n"
)


def test_yarn_berry_v7_real_shape_clears_clean_versions(tmp_path: Path) -> None:
    """Yarn 4 release-candidate (format 7, 2022-03..2023-06) false HALT.

    Format 7 only normalized dependency ranges to the `npm:` form that 8-10 also
    write (yarnpkg/berry #4305); the version/resolution fields are unchanged.
    The plain + VERSION ChainDrop entries must clear clean releases here.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "yarn.lock").write_text(_YARN_V7_REAL_SHAPE, encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt",
        "flat-cache",
        "file-entry-cache",
        "VERSION: npm | flat-cache | 6.1.24",
        "VERSION: npm | file-entry-cache | 11.1.6",
    )
    assert _scan_hits(repo, policy) == []
    denied = _policy(
        tmp_path / "denied.txt", "VERSION: npm | flat-cache | 3.0.4"
    )
    hits = _scan_hits(repo, denied)
    assert [(hit.ioc, hit.verification) for hit in hits] == [
        ("flat-cache", "ioc-list-version-match")
    ]


def test_yarn_berry_v10_real_shape_clears_clean_versions(tmp_path: Path) -> None:
    """The Yarn 4 false HALT: clean keyv/cacheable in a v10 lockfile clear."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "yarn.lock").write_text(_YARN_V10_REAL_SHAPE, encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt",
        "VERSION: npm | keyv | 6.0.0",
        "VERSION: npm | cacheable | 2.0.5",
    )
    assert _scan_hits(repo, policy) == []
    denied = _policy(
        tmp_path / "denied.txt", "VERSION: npm | keyv | 5.5.3"
    )
    hits = _scan_hits(repo, denied)
    assert [(hit.ioc, hit.verification) for hit in hits] == [
        ("keyv", "ioc-list-version-match")
    ]


@pytest.mark.parametrize("generation", ["8", "10"])
def test_yarn_berry_builtin_compat_patch_clears_disjoint_version(
    tmp_path: Path, generation: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "yarn.lock").write_text(
        f"__metadata:\n  version: {generation}\n  cacheKey: 10c0\n\n"
        '"resolve@npm:^1.22.0":\n'
        "  version: 1.22.8\n"
        '  resolution: "resolve@npm:1.22.8"\n\n'
        '"resolve@patch:resolve@npm%3A^1.22.0#optional!builtin<compat/resolve>":\n'
        "  version: 1.22.8\n"
        '  resolution: "resolve@patch:resolve@npm%3A1.22.8'
        '#optional!builtin<compat/resolve>::version=1.22.8&hash=c3c19d"\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "VERSION: npm | resolve | 1.22.9"
    )
    assert _scan_hits(repo, policy) == []


@pytest.mark.parametrize(
    "name,text,expected",
    [
        ("yarn.lock", _YARN_V10_REAL_SHAPE.replace("keyv", "axios").replace(
            "5.5.3", "1.14.0"), 0),
        ("yarn.lock", _YARN_V10_REAL_SHAPE.replace("keyv", "axios").replace(
            "5.5.3", "1.14.1"), 2),
        ("package-lock.json", '{"lockfileVersion":3,"packages":{'
         '"node_modules/axios":{"version":"0.30.3","resolved":'
         '"https://registry.npmjs.org/axios/-/axios-0.30.3.tgz"}}}', 0),
        ("package-lock.json", '{"lockfileVersion":3,"packages":{'
         '"node_modules/axios":{"version":"0.30.4","resolved":'
         '"https://registry.npmjs.org/axios/-/axios-0.30.4.tgz"}}}', 2),
        ("requirements.txt", "axios==1.14.1\n", 0),  # npm-scoped records
    ],
)
def test_bundled_axios_records_match_only_compromised_npm_releases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    text: str,
    expected: int,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / name).write_text(text, encoding="utf-8")
    # The bundled records, with a fresh header so a clean scan exits 0 (not stale 1).
    policy = tmp_path / "ioc.txt"
    policy.write_text(
        re.sub(
            r"(?m)^LAST_REFRESHED: .*$",
            f"LAST_REFRESHED: {date.today().isoformat()}",
            ioc_scan._DEFAULT_IOC_LIST.read_text(encoding="utf-8"),
        ),
        encoding="utf-8",
    )
    assert _run_main(monkeypatch, repo, policy, "--offline") == expected


def test_escaped_yarn_identity_fails_closed_instead_of_clearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "yarn.lock").write_text(
        "__metadata:\n  version: 8\n\n"
        '"ke\\u0079v@npm:^6.0.0":\n'
        "  version: 6.0.0\n"
        '  resolution: "ke\\u0079v@npm:6.0.0"\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _run_main(monkeypatch, repo, policy, "--offline") == 3


@pytest.mark.parametrize(("locked", "expected"), [("1.7.7", []), ("1.14.1", ["1.14.1"])])
def test_pnpm_overrides_and_peer_suffixed_importer_versions_verify(
    tmp_path: Path, locked: str, expected: list[str]
) -> None:
    """Common pnpm shapes: an `overrides:` selector and `1.7.7(debug@4.3.7)`."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "overrides:\n"
        "  axios@>=0.19.0 <0.34.0: 0.34.0\n"
        "  '@coinbase/cdp-sdk@1.54.0>axios': 1.20.0\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      axios:\n"
        f"        specifier: {locked}\n"
        f"        version: {locked}(debug@4.3.7)\n"
        "packages:\n"
        f"  axios@{locked}:\n"
        "    resolution: {integrity: sha512-test}\n"
        "snapshots:\n"
        f"  axios@{locked}(debug@4.3.7):\n"
        "    dependencies:\n"
        "      debug: 4.3.7\n",
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "VERSION: npm | axios | 1.14.1",
        "VERSION: npm | axios | 0.30.4",
    )
    hits = _scan_hits(repo, policy)
    assert [hit.versions[0] for hit in hits] == expected
    assert all(hit.verification == "ioc-list-version-match" for hit in hits)


def test_pnpm_trusted_intersection_and_workspace_fallback(tmp_path: Path) -> None:
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    (trusted / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv:\n"
        "        specifier: 6.0.0\n"
        "        version: 6.0.0\n"
        "packages:\n"
        "  keyv@6.0.0:\n"
        "    resolution: {integrity: sha512-test, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}\n"
        "snapshots:\n"
        "  keyv@6.0.0:\n"
        "    dependencies:\n"
        "      left-pad: 1.3.0\n",
        encoding="utf-8",
    )
    assert _scan_hits(trusted, policy)[0].versions == ("6.0.0",)

    untrusted = tmp_path / "untrusted"
    untrusted.mkdir()
    (untrusted / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv:\n"
        "        specifier: workspace:*\n"
        "        version: 6.0.0\n"
        "packages:\n"
        "  keyv@6.0.0:\n"
        "    resolution: {integrity: sha512-test, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}\n",
        encoding="utf-8",
    )
    hits = _scan_hits(untrusted, policy)
    assert hits[0].verification == "name-only"


def test_pnpm_metadata_only_name_match_with_no_package_record_is_safe(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "packages:\n"
        "  other@1.0.0:\n"
        "    peerDependencies:\n"
        "      keyv: ^6.0.0\n",
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _scan_hits(repo, policy) == []


def test_structurally_ambiguous_disjoint_version_stays_a_name_hit(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "packages:\n"
        "  keyv@5.0.0:\n"
        "  keyv@5.0.0:\n",
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].verification == "name-only"


@pytest.mark.parametrize(
    ("resolution", "verification"),
    [
        # Malformed or duplicate resolutions are ambiguous: the name hit stands.
        ("    resolution: {integrity:}\n", "name-only"),
        (
            "    resolution: {integrity: sha512-test}\n"
            "    resolution: {integrity: sha512-test}\n",
            "name-only",
        ),
        ("    resolution:\n      integrity:\n", "name-only"),
        (
            "    resolution: {integrity: sha512-test, "
            "tarball: https://evil.invalid/keyv/-/keyv-6.0.0.tgz}\n",
            "ioc-list-version-match",
        ),
    ],
)
def test_pnpm_resolution_metadata_does_not_hide_exact_version(
    tmp_path: Path, resolution: str, verification: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv:\n"
        "        specifier: 6.0.0\n"
        "        version: 6.0.0\n"
        "packages:\n"
        "  keyv@6.0.0:\n"
        + resolution,
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _scan_hits(repo, policy)[0].verification == verification


def test_pnpm_importer_never_borrows_nested_version_or_specifier(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv:\n"
        "        nested:\n"
        "          specifier: 6.0.0\n"
        "          version: 6.0.0\n"
        "packages:\n"
        "  keyv@6.0.0:\n"
        "    resolution: {integrity: sha512-test}\n",
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _scan_hits(repo, policy)[0].verification == "name-only"


@pytest.mark.parametrize(
    "generation_line",
    [
        "",
        "lockfileVersion: '4.0'\n",
        "lockfileVersion: '99.0'\n",
        "lockfileVersion: 9\n",
        "lockfileVersion: '9.0'\nlockfileVersion: '9.0'\n",
    ],
)
def test_pnpm_missing_malformed_duplicate_or_unknown_generation_falls_back(
    tmp_path: Path, generation_line: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        generation_line
        + "packages:\n"
        "  keyv@6.0.0:\n"
        "    resolution: {integrity: sha512-test, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}\n",
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _scan_hits(repo, policy)[0].verification == "name-only"


@pytest.mark.parametrize(
    "body",
    [
        "packages:\n"
        "  wrapper:\n"
        "    keyv@6.0.0:\n"
        "      resolution: {integrity: sha512-test, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}\n",
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      wrapper:\n"
        "        keyv:\n"
        "          specifier: 6.0.0\n"
        "          version: 6.0.0\n"
        "packages:\n"
        "  keyv@6.0.0:\n"
        "    resolution: {integrity: sha512-test, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}\n",
    ],
)
def test_pnpm_nested_package_or_dependency_identity_is_not_trusted(
    tmp_path: Path, body: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n" + body, encoding="utf-8"
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _scan_hits(repo, policy)[0].verification == "name-only"


def test_pnpm_sequence_under_packages_is_unsupported_and_remains_name_hit(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "packages:\n"
        "  - keyv@5.0.0:\n",
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].verification == "name-only"


def test_escaped_pnpm_identity_fails_closed_instead_of_clearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "packages:\n"
        '  "ke\\u0079v@6.0.0":\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _run_main(monkeypatch, repo, policy, "--offline") == 3


def test_pnpm_hostile_nested_candidates_build_one_linear_structure_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    nested = ["lockfileVersion: '9.0'", "packages:"]
    for depth in range(300):
        nested.append("  " * (depth + 1) + "keyv@6.0.0:")
    nested.append(
        "  " * 301
        + "resolution: {integrity: sha512-test, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}"
    )
    (repo / "pnpm-lock.yaml").write_text("\n".join(nested) + "\n", encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    original = ioc_scan._yaml_mapping_index
    calls = 0

    def counted(lines: list[str]) -> ioc_scan._YamlMappingIndex:
        nonlocal calls
        calls += 1
        return original(lines)

    monkeypatch.setattr(ioc_scan, "_yaml_mapping_index", counted)
    assert _scan_hits(repo, policy)[0].verification == "name-only"
    assert calls == 2  # one for the registry-host advisory, one for extraction


@pytest.mark.parametrize(
    "ambiguous",
    [
        "packages:\n"
        "  keyv@6.0.0:\n"
        "    resolution: {integrity: sha512-one, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}\n"
        "  keyv@6.0.0:\n"
        "    resolution: {integrity: sha512-two, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}\n",
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv: 6.0.0\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv: 6.0.0\n",
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv: 6.0.0\n"
        "    dependencies:\n"
        "      keyv: 6.0.0\n",
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv: 6.0.0\n"
        "      keyv: 6.0.0\n",
    ],
)
def test_pnpm_duplicate_semantic_mapping_keys_fall_back(
    tmp_path: Path, ambiguous: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    package_record = (
        "packages:\n"
        "  keyv@6.0.0:\n"
        "    resolution: {integrity: sha512-test, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}\n"
    )
    if ambiguous.startswith("packages:"):
        package_record = ""
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n" + ambiguous + package_record,
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _scan_hits(repo, policy)[0].verification == "name-only"


@pytest.mark.parametrize(
    "generation,package_key",
    [
        ("5.1", "/keyv/6.0.0"),
        ("5.2", "/keyv/6.0.0"),
        ("5.3", "/keyv/6.0.0"),
        ("5.4", "/keyv/6.0.0"),
        ("5.3", "registry.npmjs.org/keyv/6.0.0"),
        ("5.4", "/keyv/6.0.0_supports-color@8.1.1"),
        ("5.3", "registry.npmjs.org/keyv/6.0.0_@babel+core@7.13.14"),
        ("6.0", "/keyv@6.0.0"),
        ("6.0", "registry.npmjs.org/keyv@6.0.0"),
        ("9.0", "keyv@6.0.0"),
        ("9.0", "/keyv@6.0.0"),
    ],
)
def test_pnpm_supported_generation_specific_layouts_are_trusted(
    tmp_path: Path, generation: str, package_key: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        f"lockfileVersion: '{generation}'\n"
        "packages:\n"
        f"  {package_key}:\n"
        "    resolution: {integrity: sha512-test, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}\n",
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _scan_hits(repo, policy)[0].versions == ("6.0.0",)


@pytest.mark.parametrize(
    "generation,package_key",
    [
        ("5.1", "/keyv@6.0.0"),
        ("5.3", "/keyv@6.0.0"),
        ("5.4", "keyv@6.0.0"),
        ("5.4", "/keyv@6.0.0"),
        ("6.0", "/keyv/6.0.0"),
        ("6.0", "keyv@6.0.0"),
        ("9.0", "/keyv/6.0.0"),
    ],
)
def test_pnpm_cross_generation_package_key_layouts_fall_back(
    tmp_path: Path, generation: str, package_key: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        f"lockfileVersion: '{generation}'\n"
        "packages:\n"
        f"  {package_key}:\n"
        "    resolution: {integrity: sha512-test, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}\n",
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _scan_hits(repo, policy)[0].verification == "name-only"


# pnpm's env lockfile: a leading `---` document (configDependencies,
# packageManagerDependencies) before the main lockfile document.
def _pnpm_env_document(packages: str = "", importer: str = "") -> str:
    return (
        "---\n"
        "lockfileVersion: '9.0'\n"
        "\n"
        "importers:\n"
        "\n"
        "  .:\n"
        "    configDependencies: {}\n"
        "    packageManagerDependencies:\n"
        "      pnpm:\n"
        "        specifier: 12.21.0\n"
        "        version: 12.21.0\n"
        + importer
        + "\n"
        "packages:\n"
        "\n"
        "  pnpm@12.21.0:\n"
        "    resolution: {integrity: sha512-pnpm}\n"
        "    hasBin: true\n"
        + packages
        + "\n"
        "snapshots:\n"
        "\n"
        "  pnpm@12.21.0: {}\n"
        "\n"
    )


def _pnpm_main_document(keyv_version: str) -> str:
    return (
        "---\n"
        "lockfileVersion: '9.0'\n"
        "\n"
        "settings:\n"
        "  autoInstallPeers: true\n"
        "\n"
        "importers:\n"
        "\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv:\n"
        f"        specifier: {keyv_version}\n"
        f"        version: {keyv_version}\n"
        "      keyv-retry:\n"
        "        specifier: 1.0.0\n"
        f"        version: 1.0.0(keyv@{keyv_version})\n"
        "\n"
        "packages:\n"
        "\n"
        "  keyv-retry@1.0.0:\n"
        "    resolution: {integrity: sha512-retry}\n"
        "    peerDependencies:\n"
        "      keyv: 4.x || 6.x\n"
        "\n"
        f"  keyv@{keyv_version}:\n"
        "    resolution: {integrity: sha512-keyv}\n"
        "\n"
        "snapshots:\n"
        "\n"
        f"  keyv-retry@1.0.0(keyv@{keyv_version}):\n"
        "    dependencies:\n"
        f"      keyv: {keyv_version}\n"
        "\n"
        f"  keyv@{keyv_version}: {{}}\n"
    )


def test_pnpm_env_lockfile_documents_are_each_verified(tmp_path: Path) -> None:
    """A two-document lockfile resolves per document, so a clean pin clears."""
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "pnpm-lock.yaml").write_text(
        _pnpm_env_document() + _pnpm_main_document("4.5.4"), encoding="utf-8"
    )
    assert _scan_hits(clean, policy) == []

    pinned = tmp_path / "pinned"
    pinned.mkdir()
    (pinned / "pnpm-lock.yaml").write_text(
        _pnpm_env_document() + _pnpm_main_document("6.0.0"), encoding="utf-8"
    )
    hits = _scan_hits(pinned, policy)
    assert [(hit.versions, hit.verification) for hit in hits] == [
        (("6.0.0",), "ioc-list-version-match")
    ]
    assert not hits[0].version_unverified


def test_pnpm_env_document_packages_and_importers_are_scanned(
    tmp_path: Path,
) -> None:
    """The env document installs too: its records cannot hide a listed release."""
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    in_packages = tmp_path / "in-packages"
    in_packages.mkdir()
    (in_packages / "pnpm-lock.yaml").write_text(
        _pnpm_env_document(
            packages="\n  keyv@6.0.0:\n    resolution: {integrity: sha512-bad}\n"
        )
        + _pnpm_main_document("4.5.4"),
        encoding="utf-8",
    )
    hits = _scan_hits(in_packages, policy)
    assert [hit.versions for hit in hits] == [("6.0.0",)]

    # A config dependency with no package record cannot be verified: it stays.
    in_importer = tmp_path / "in-importer"
    in_importer.mkdir()
    (in_importer / "pnpm-lock.yaml").write_text(
        _pnpm_env_document(
            importer="    configDependencies:\n"
            "      keyv:\n"
            "        specifier: 6.0.0\n"
            "        version: 6.0.0\n"
        ).replace("    configDependencies: {}\n", "", 1)
        + _pnpm_main_document("4.5.4"),
        encoding="utf-8",
    )
    hits = _scan_hits(in_importer, policy)
    assert len(hits) == 1
    assert hits[0].version_unverified


@pytest.mark.parametrize(
    "tamper",
    [
        lambda env, main: env + main.replace("---\n", "--- keyv@6.0.0\n", 1),
        lambda env, main: env + "...\n" + main,
        lambda env, main: "%YAML 1.2\n" + env + main,
        lambda env, main: env + main + "---\n" + main[4:],  # a third document
        lambda env, main: env + "---\n" + main,  # an empty document
    ],
    ids=["inline-marker", "end-marker", "directive", "three-docs", "empty-doc"],
)
def test_pnpm_ambiguous_document_structure_fails_closed(
    tmp_path: Path, tamper
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    lockfile = repo / "pnpm-lock.yaml"
    lockfile.write_text(
        tamper(_pnpm_env_document(), _pnpm_main_document("4.5.4")),
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    iocs, _ = ioc_scan.load_ioc_list(policy)
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    name_hits, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == [lockfile]
    assert ioc_scan._extract_pnpm_lock_version_info(
        lockfile, "keyv"
    ).mixed_or_untrusted
    hits = ioc_scan.classify_ioc_hits(name_hits)
    assert hits and all(hit.version_unverified for hit in hits)


@pytest.mark.parametrize(
    "transform",
    [
        lambda text: "\ufeff" + text,
        lambda text: text.replace("\n", "\r\n"),
        lambda text: "\ufeff" + text.replace("\n", "\r\n"),
    ],
    ids=["bom", "crlf", "bom-crlf"],
)
def test_pnpm_env_lockfile_split_normalizes_like_pnpm(
    tmp_path: Path, transform
) -> None:
    """pnpm strips a BOM and rewrites CRLF before splitting; so does the scan."""
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    for version, expected in (("4.5.4", []), ("6.0.0", [("6.0.0",)])):
        repo = tmp_path / version
        repo.mkdir()
        (repo / "pnpm-lock.yaml").write_bytes(transform(
            _pnpm_env_document() + _pnpm_main_document(version)
        ).encode("utf-8"))
        assert [hit.versions for hit in _scan_hits(repo, policy)] == expected


@pytest.mark.parametrize(
    "lock",
    [
        "",
        "\n\n",
        "# generated\n",
        # env-only: pnpm drops a closing `---` line with no newline after it
        _pnpm_env_document() + "---",
        # an empty main document after the separator installs nothing
        _pnpm_env_document() + "---\n# nothing\n",
    ],
    ids=["empty", "blank", "comment-only", "env-only", "empty-main"],
)
def test_pnpm_documents_without_records_are_readable(
    tmp_path: Path, lock: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(lock, encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert _scan_hits(repo, policy) == []  # also asserts nothing is unreadable


@pytest.mark.parametrize(
    "version,expected", [("4.5.4", []), ("6.0.0", [("6.0.0",)])]
)
def test_pnpm_env_lockfile_with_empty_main_document_is_verified(
    tmp_path: Path, version: str, expected: list
) -> None:
    """pnpm 11's writeEnvLockfile emits `---\\n<env>\\n---\\n` before any main
    lockfile exists: the empty main is dropped, the config dependency verified."""
    env = _pnpm_env_document(
        packages=f"\n  keyv@{version}:\n    resolution: {{integrity: sha512-k}}\n",
        importer="    configDependencies:\n"
        "      keyv:\n"
        f"        specifier: {version}\n"
        f"        version: {version}\n",
    ).replace("    configDependencies: {}\n", "", 1)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(env + "---\n", encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    assert [hit.versions for hit in _scan_hits(repo, policy)] == expected


@pytest.mark.parametrize(
    "separator",
    ["--- \n", "---\t\n", "---\r"],
    ids=["trailing-space", "trailing-tab", "lone-cr"],
)
def test_pnpm_separator_pnpm_does_not_split_on_fails_closed(
    tmp_path: Path, separator: str
) -> None:
    """pnpm splits only at an exact `\\n---\\n`; a near-miss is ambiguous."""
    repo = tmp_path / "repo"
    repo.mkdir()
    lockfile = repo / "pnpm-lock.yaml"
    text = _pnpm_env_document() + separator + _pnpm_main_document("4.5.4")[4:]
    lockfile.write_bytes(text.encode("utf-8"))
    # Pass the scanner's own text: `read_text()` would translate a lone CR.
    assert ioc_scan._extract_pnpm_lock_version_info(
        lockfile, "keyv", text
    ).mixed_or_untrusted
    assert ioc_scan._has_unsupported_identity_encoding("pnpm-lock.yaml", text)


@pytest.mark.parametrize("bom", ["", "\ufeff"], ids=["plain", "bom"])
def test_pnpm_marker_with_inline_content_fails_closed_after_bom(
    tmp_path: Path, bom: str
) -> None:
    """pnpm strips a BOM, so `--- {...}` after one is still a document marker."""
    text = bom + (
        "--- {lockfileVersion: '9.0', packages: "
        "{keyv@6.0.0: {resolution: {integrity: sha512-x}}}}\n"
    )
    assert ioc_scan._split_pnpm_yaml_documents(text) is None
    assert ioc_scan._has_unsupported_identity_encoding("pnpm-lock.yaml", text)


@pytest.mark.parametrize("line_break", ["\u2028", "\u2029", "\x85", "\x0b", "\x0c"])
@pytest.mark.parametrize("lockfile_name", ["pnpm-lock.yaml", "yarn.lock"])
def test_yaml_lockfile_splitlines_only_breaks_fail_closed(
    tmp_path: Path, line_break: str, lockfile_name: str
) -> None:
    """`str.splitlines()` breaks where YAML does not: a quoted value the gate
    reads as closed could otherwise fold later records away from the extractor."""
    repo = tmp_path / "repo"
    repo.mkdir()
    lockfile = repo / lockfile_name
    if lockfile_name == "pnpm-lock.yaml":
        body = (
            "lockfileVersion: '9.0'\n"
            "packages:\n"
            "  aaa@1.0.0:\n"
            "    resolution: {integrity: sha512-d}\n"
            f"    deprecated: 'x:{line_break}      [z'\n"
            "  keyv@6.0.0:\n"
            "    resolution: {integrity: sha512-x}\n"
            "settings:\n"
            "  note: \"']\"\n"
        )
    else:
        body = (
            f'aaa@^1.0.0:\n  version "1.0.0"\n  note "x:{line_break}  [z"\n\n'
            'keyv@^6.0.0:\n  version "6.0.0"\n'
        )
    lockfile.write_text(body, encoding="utf-8")
    assert ioc_scan._has_unsupported_identity_encoding(lockfile_name, body)
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    iocs, _ = ioc_scan.load_ioc_list(policy)
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    _, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == [lockfile]


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("kind, ecosystem, registry, other", [
    ("Cargo.lock", "crates.io",
     '[[package]]\nname = "example"\nversion = "1.2.3"\nsource = "registry+https://example.org/index"\n',
     '[[package]]\nname = "example"\nversion = "9.9.9"\nsource = "git+https://example.org/repo"\n'),
    ("Gemfile.lock", "RubyGems",
     "GEM\n  remote: https://rubygems.org/\n  specs:\n    example (1.2.3)\n",
     "GIT\n  remote: https://example.org/repo\n  specs:\n    example (9.9.9)\n"),
])
def test_registry_match_beside_git_namesake(tmp_path, reverse, kind, ecosystem, registry, other):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / kind).write_text(other + registry if reverse else registry + other)
    policy = _policy(tmp_path / "policy", *(f"VERSION: {ecosystem} | example | {v}"
                                             for v in ("1.2.3", "9.9.9")))
    assert [hit.versions for hit in _scan_hits(repo, policy)] == [("1.2.3",)]


def test_pypi_index_note_reports_only_the_host(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text(
        "--index-url https://pypi.org/simple\n"
        "--extra-index-url https://worker:secret@mirror.example/private-index?token=hidden\n"
    )
    policy = _policy(tmp_path / "policy", "example")
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0
    report = capsys.readouterr().err
    assert "NOTE (non-gating)" in report and "mirror.example" in report
    assert all(word not in report for word in ("secret", "worker", "private-index", "hidden", "pypi.org"))


_UNVERIFIED_LINE = "       VERSION UNVERIFIED: could not verify the recorded release."


def test_unverified_version_hit_is_reported_as_unverified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The banner distinguishes unknown releases from confirmed matches."""
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    unverified_lock = (
        "lockfileVersion: '9.0'\n"
        "lockfileVersion: '9.0'\n"
        "packages:\n"
        "  keyv@4.5.4:\n"
        "    resolution: {integrity: sha512-test}\n"
    )
    unverified = tmp_path / "unverified"
    unverified.mkdir()
    (unverified / "pnpm-lock.yaml").write_text(unverified_lock, encoding="utf-8")
    assert _run_main(monkeypatch, unverified, policy) == 2
    err = capsys.readouterr().err
    assert "MALICIOUS DEPENDENCY DETECTED" not in err
    assert "Listed npm releases: 6.0.0" in err
    assert _UNVERIFIED_LINE in err

    confirmed = tmp_path / "confirmed"
    confirmed.mkdir()
    (confirmed / "pnpm-lock.yaml").write_text(
        _pnpm_env_document() + _pnpm_main_document("6.0.0"), encoding="utf-8"
    )
    assert _run_main(monkeypatch, confirmed, policy) == 2
    err = capsys.readouterr().err
    assert "MALICIOUS DEPENDENCY DETECTED" in err
    assert "VERSION UNVERIFIED" not in err

    # Mixed run: the unverified hit is still labelled beside a confirmed one.
    mixed = tmp_path / "mixed"
    (mixed / "a").mkdir(parents=True)
    (mixed / "b").mkdir()
    (mixed / "a" / "pnpm-lock.yaml").write_text(
        _pnpm_env_document() + _pnpm_main_document("6.0.0"), encoding="utf-8"
    )
    (mixed / "b" / "pnpm-lock.yaml").write_text(unverified_lock, encoding="utf-8")
    assert _run_main(monkeypatch, mixed, policy) == 2
    err = capsys.readouterr().err
    assert "HIT: keyv@6.0.0  in  a/pnpm-lock.yaml:whole-file" in err
    assert err.count(_UNVERIFIED_LINE) == 1

    # An escape-spelled key (a `\u0030` escape for the last digit) fails the
    # encoding gate: the hit stays, labelled like any other unverified hit.
    obfuscated = tmp_path / "obfuscated"
    obfuscated.mkdir()
    (obfuscated / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv:\n"
        "        specifier: 6.0.0\n"
        "        version: 6.0.0\n"
        "packages:\n"
        '  "keyv@6.0.\\u0030":\n'
        "    resolution: {integrity: sha512-test}\n",
        encoding="utf-8",
    )
    assert _run_main(monkeypatch, obfuscated, policy) == 2
    err = capsys.readouterr().err
    assert "MALICIOUS DEPENDENCY DETECTED" not in err
    assert "Listed npm releases: 6.0.0" in err
    assert _UNVERIFIED_LINE in err

    # A gate-clean lockfile whose recorded tarball is the listed release under
    # another version's key (pnpm fetches the URL verbatim).
    tarball = tmp_path / "tarball"
    tarball.mkdir()
    (tarball / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv:\n"
        "        specifier: 4.5.4\n"
        "        version: 4.5.4\n"
        "packages:\n"
        "  keyv@4.5.4:\n"
        "    resolution: {integrity: sha512-test, "
        "tarball: https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz}\n",
        encoding="utf-8",
    )
    assert _run_main(monkeypatch, tarball, policy) == 2
    err = capsys.readouterr().err
    assert "MALICIOUS DEPENDENCY DETECTED" not in err
    assert "Listed npm releases: 6.0.0" in err
    assert _UNVERIFIED_LINE in err


@pytest.mark.parametrize(
    "source",
    [
        "registry+https://github.com/rust-lang/crates.io-index",
        "sparse+https://index.crates.io/",
        "registry+https://my-registry.invalid/index",
    ],
)
def test_cargo_source_metadata_does_not_hide_exact_version(
    tmp_path: Path, source: str | None
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    source_line = f'source = "{source}"\n' if source else ""
    (repo / "Cargo.lock").write_text(
        "[[package]]\n"
        'name = "logtrace"\n'
        'version = "1.2.3"\n'
        + source_line,
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].versions == ("1.2.3",)
    assert hits[0].verification == "ioc-list-version-match"


@pytest.mark.parametrize(
    "extra,verification",
    [
        ('version = "1.2.3"\n', "name-only"),
        ('source = "sparse+https://index.crates.io/"\n', "name-only"),
        ('name = "logtrace"\n', "name-only"),
    ],
)
def test_cargo_duplicate_identity_is_ambiguous(
    tmp_path: Path, extra: str, verification: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_text(
        "[[package]]\n"
        'name = "logtrace"\n'
        'version = "1.2.3"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        + extra,
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    assert _scan_hits(repo, policy)[0].verification == verification


@pytest.mark.parametrize("version", ["1.2.3", "1.0.0"])
@pytest.mark.parametrize(
    "source_line",
    [
        'source = "git+https://github.com/acme/logtrace?rev=0123abc#0123abc"\n',
        "source = 'git+https://github.com/acme/logtrace#0123abc'\n",
        'source = "path+file:///work/logtrace"\n',
        'source = "registry+https://github.com/rust-lang/crates.io-index" "x"\n',
    ],
)
def test_cargo_non_registry_source_keeps_the_hit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys, version: str,
    source_line: str,
) -> None:
    # A git checkout's version comes from its own Cargo.toml, not a release:
    # even a clean-looking version cannot clear the listed name.
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_text(
        "version = 4\n\n[[package]]\n"
        'name = "logtrace"\n'
        f'version = "{version}"\n'
        + source_line,
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].verification == "name-only"
    assert _run_main(monkeypatch, repo, policy, "--offline") == 2
    assert _UNVERIFIED_LINE in capsys.readouterr().err


@pytest.mark.parametrize(
    ("hidden", "expected"),
    [
        ('note = """\n[metadata]\n"""\n', 3),
        ("note = '''\n[[package]]\n'''\n", 3),
        # Two `source` lines are already ambiguous: the hit itself halts.
        ('source = """registry+https://github.com/rust-lang/crates.io-index"""\n', 2),
    ],
)
def test_cargo_multiline_string_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, hidden: str, expected: int
) -> None:
    # A header line inside a multi-line string would end the block early for
    # a line reader and hide the git `source` after it; Cargo writes none.
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "logtrace"\nversion = "1.0.0"\n'
        + hidden
        + 'source = "git+https://github.com/acme/logtrace?branch=main#0123abc"\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    assert _run_main(monkeypatch, repo, policy, "--offline") == expected


@pytest.mark.parametrize(
    ("lockfile", "expected"),
    [
        # A top-level inline package list: Cargo reads it, no block reader does.
        ('version = 3\npackage = [{ name = "logtrace", version = "1.2.3",'
         ' source = "registry+https://github.com/rust-lang/crates.io-index" }]\n', 3),
        ('root = { name = "logtrace", version = "1.2.3" }\n', 3),
        # The v1 `[root]` table is a package record: read like `[[package]]`.
        # (a source-less record is the project's own crate: a NOTE, not a hit)
        ('[root]\nname = "logtrace"\nversion = "1.2.3"\n', 0),
        ('[root]\nname = "logtrace"\nversion = "1.0.0"\n', 0),
        # A value-shaped header inside a multi-line array: Cargo reads on.
        ('version = 4\n\n[[package]]\nversion = "1.2.3"\njunk = [\n[1]\n]\n'
         'name = "logtrace"\n'
         'source = "registry+https://github.com/rust-lang/crates.io-index"\n', 3),
        ('version = 4\n\n[[package]]\nname = "logtrace"\nversion = "1.0.0"\n'
         'junk = [\n  [ true ] # x\n]\nsource = "git+https://github.com/acme/logtrace#0123abc"\n', 3),
        ('version = 3\n\n[[package]]\nname = "logtrace"\nversion = "1.0.0"\n'
         'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
         '[metadata]\n\n[ patch ]\n\n[[patch.unused]]\nname = "x"\nversion = "0.1.0"\n', 0),
        # Cargo skips one leading byte-order mark.
        ('\ufeff# This file is automatically @generated by Cargo.\nversion = 4\n\n'
         '[[package]]\nname = "logtrace"\nversion = "1.0.0"\n'
         'source = "registry+https://github.com/rust-lang/crates.io-index"\n', 0),
        ('\ufeff[[package]]\nname = "logtrace"\nversion = "1.2.3"\n'
         'source = "registry+https://github.com/rust-lang/crates.io-index"\n', 2),
        ('\ufeff[[package]]\nname = "logtrace"\nversion = "1.0.0"\n'
         'source = "git+https://github.com/acme/logtrace#0123abc"\n', 2),
        # Header comments may say anything, even a multi-line delimiter.
        ('# keep """ and \'\'\' here\n# It is not intended for manual editing.\n'
         'version = 4\n\n[[package]]\nname = "logtrace"\nversion = "1.0.0"\n'
         'source = "registry+https://github.com/rust-lang/crates.io-index"\n', 0),
    ],
)
def test_cargo_package_records_outside_package_tables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lockfile: str, expected: int
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_text(lockfile, encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    assert _run_main(monkeypatch, repo, policy, "--offline") == expected


def test_cargo_git_namesake_beside_clean_registry_release_keeps_the_hit(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_text(
        "version = 3\n\n"
        '[[package]]\nname = "logtrace"\nversion = "1.0.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n\n'
        '[[package]]\nname = "logtrace"\nversion = "1.0.1"\n'
        'source = "git+https://github.com/acme/logtrace?branch=main#0123abc"\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    assert _scan_hits(repo, policy)[0].verification == "name-only"


def test_cargo_literal_string_identity_supports_exact_version(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_text(
        "[[package]]\nname = 'logtrace'\nversion = '1.2.3'\n"
        "source = 'registry+https://github.com/rust-lang/crates.io-index'\n",
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].versions == ("1.2.3",)


def test_cargo_indentation_and_inline_comments_preserve_exact_identity(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_text(
        "  [[ package ]] # generated metadata\n"
        '  name = "logtrace" # package identity\n'
        '  version = "1.2.3" # exact release\n'
        '  source = "registry+https://github.com/rust-lang/crates.io-index"\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].versions == ("1.2.3",)


@pytest.mark.parametrize(
    "identity_lines",
    [
        '"name" = "logtrace"\n"version" = "1.2.3"\n',
        'name\u00a0=\u00a0"logtrace"\nversion = "1.2.3"\n',
    ],
)
def test_unsupported_cargo_key_or_whitespace_syntax_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    identity_lines: str,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_text(
        "[[package]]\n" + identity_lines,
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    assert _run_main(monkeypatch, repo, policy, "--offline") == 3


@pytest.mark.parametrize(
    "boundary",
    [
        "\u00a0[metadata]",
        "[metadata\u00a0]",
        "[metadata]\v",
        "[metadata]\f",
        "[metadata]\x85",
        "[metadata]\u2028",
        "[metadata]\u2029",
    ],
)
def test_malformed_unicode_cargo_table_boundary_cannot_hide_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, boundary: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_text(
        '[[package]]\nname = "logtrace"\nversion = "1.0.0"\n'
        f'{boundary}\nname = "logtrace"\nversion = "1.2.3"\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    assert _run_main(monkeypatch, repo, policy, "--offline") == 2


def test_bare_cr_cargo_boundary_cannot_hide_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_bytes(
        b'[[package]]\nname = "logtrace"\nversion = "1.0.0"\n'
        b'[metadata]\rname = "logtrace"\nversion = "1.2.3"\n'
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    assert _run_main(monkeypatch, repo, policy, "--offline") == 2


def test_escaped_cargo_identity_fails_closed_instead_of_clearing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.lock").write_text(
        '[[package]]\nname = "log\\u0074race"\nversion = "1.2.3"\n',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt",
        "logtrace",
        "VERSION: crates.io | logtrace | 1.2.3",
    )
    assert _run_main(monkeypatch, repo, policy, "--offline") == 3


def test_pep503_matching_and_scoped_npm_nonmatch_regressions(tmp_path: Path) -> None:
    pypi = tmp_path / "pypi"
    pypi.mkdir()
    (pypi / "requirements.txt").write_text(
        "Mnemonic.To.Address==1.0\n", encoding="utf-8"
    )
    pypi_policy = _policy(tmp_path / "pypi-ioc.txt", "mnemonic_to_address")
    assert _scan_hits(pypi, pypi_policy)[0].ioc == "mnemonic_to_address"

    npm = tmp_path / "npm"
    npm.mkdir()
    (npm / "package-lock.json").write_text(
        '{"packages":{"node_modules/@other/node-loggers":{"version":"1.0.0"}}}',
        encoding="utf-8",
    )
    npm_policy = _policy(tmp_path / "npm-ioc.txt", "node-loggers")
    assert _scan_hits(npm, npm_policy) == []


def test_version_aware_repeated_tokens_dedupe_to_one_aggregate_hit(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/keyv": {
                "version": "6.0.0",
                "resolved": "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
                "integrity": "sha512-a",
            },
            "node_modules/wrapper/node_modules/keyv": {
                "version": "6.0.0",
                "resolved": "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
                "integrity": "sha512-b",
            },
        }
    }, indent=2), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].versions == ("6.0.0",)


def test_exact_extraction_budget_fails_safe_as_name_hit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/keyv": {"version": "5.0.0"},
            "node_modules/flat-cache": {"version": "5.0.0"},
        },
    }), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt",
        "keyv",
        "VERSION: npm | keyv | 6.0.0",
        "flat-cache",
        "VERSION: npm | flat-cache | 6.0.0",
    )
    monkeypatch.setattr(ioc_scan, "_VERSION_EXTRACTION_LIMIT_PER_LOCKFILE", 1)

    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].verification == "name-only"
    assert hits[0].ioc in {"keyv", "flat-cache"}


def test_lockfile_with_many_clean_listed_names_is_clean(tmp_path: Path) -> None:
    # The canonical list version-scopes common packages (chalk, debug, ansi-*),
    # so an ordinary lockfile holds ~30 of them, all at clean releases.
    repo = tmp_path / "repo"
    repo.mkdir()
    names = [f"pkg-{i}" for i in range(30)]
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {f"node_modules/{n}": {"version": "1.0.0"} for n in names},
    }), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", *(f"VERSION: npm | {n} | 2.0.0" for n in names)
    )
    assert _scan_hits(repo, policy) == []


def test_repeated_plain_identity_is_one_bounded_hit_per_lockfile(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text(
        "node-loggers==1.0.0\n" * 10_000, encoding="utf-8"
    )
    policy = _policy(tmp_path / "ioc.txt", "node-loggers")
    hits = _scan_hits(repo, policy)
    assert len(hits) == 1
    assert hits[0].lockfile_line_no == 1


def test_hit_precedes_unrelated_symlinked_lockfile_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(
        '{"dependencies":{"node-loggers":{"version":"1.0.0"}}}',
        encoding="utf-8",
    )
    (repo / "requirements.txt").symlink_to(tmp_path / "outside.txt")
    policy = _policy(tmp_path / "ioc.txt", "node-loggers")
    assert _run_main(monkeypatch, repo, policy) == 2


def test_symlinked_directory_is_fail_closed_coverage_gap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "package-lock.json").write_text("{}", encoding="utf-8")
    (repo / "linked").symlink_to(outside, target_is_directory=True)
    policy = _policy(tmp_path / "ioc.txt", "keyv")

    assert _run_main(monkeypatch, repo, policy) == 3
    assert "symlink: linked" in capsys.readouterr().err


def test_oversized_lockfile_fails_closed_without_reading_past_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text("{}" + " " * 32, encoding="utf-8")
    policy = _policy(tmp_path / "ioc.txt", "keyv")
    monkeypatch.setattr(ioc_scan, "_LOCKFILE_SIZE_LIMIT", 8)

    assert _run_main(monkeypatch, repo, policy) == 3
    assert "unreadable: package-lock.json" in capsys.readouterr().err


def test_aggregate_lockfile_bytes_are_bounded_and_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    for index in range(2):
        nested = repo / str(index)
        nested.mkdir()
        (nested / "package-lock.json").write_text("{}", encoding="utf-8")
    policy = _policy(tmp_path / "ioc.txt", "keyv")
    monkeypatch.setattr(ioc_scan, "_LOCKFILE_TOTAL_SIZE_LIMIT", 2)

    assert _run_main(monkeypatch, repo, policy) == 3
    assert "unreadable:" in capsys.readouterr().err


def test_version_classification_reuses_budgeted_lockfile_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    lockfile = repo / "package-lock.json"
    lockfile.write_text(
        '{"lockfileVersion":3,"packages":'
        '{"node_modules/keyv":{"version":"6.0.0"}}}',
        encoding="utf-8",
    )
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    iocs, _stale = ioc_scan.load_ioc_list(policy)
    name_hits, unreadable = ioc_scan.ioc_grep([lockfile], iocs, root=repo)
    assert not unreadable

    monkeypatch.setattr(
        Path,
        "read_text",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("version extraction reread a lockfile")
        ),
    )
    hits = ioc_scan.classify_ioc_hits(name_hits)
    assert len(hits) == 1
    assert hits[0].versions == ("6.0.0",)


def test_discovery_entry_and_lockfile_counts_are_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entry_repo = tmp_path / "entries"
    entry_repo.mkdir()
    (entry_repo / "a").mkdir()
    (entry_repo / "b").mkdir()
    monkeypatch.setattr(ioc_scan, "_DISCOVERY_ENTRY_LIMIT", 1)
    _found, _symlinked, errors = ioc_scan.discover_lockfiles(entry_repo)
    assert any(path.name == ".coldclone-entry-limit-exceeded" for path in errors)

    lock_repo = tmp_path / "locks"
    lock_repo.mkdir()
    for index in range(2):
        nested = lock_repo / str(index)
        nested.mkdir()
        (nested / "package-lock.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(ioc_scan, "_DISCOVERY_ENTRY_LIMIT", 100)
    monkeypatch.setattr(ioc_scan, "_LOCKFILE_COUNT_LIMIT", 1)
    found, _symlinked, errors = ioc_scan.discover_lockfiles(lock_repo)
    assert len(found) == 1
    assert any(path.name == ".coldclone-lockfile-limit-exceeded" for path in errors)


def test_discovery_entry_budget_stops_lazy_iterator_without_overconsumption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    requested = 0

    class Entry:
        def __init__(self, index: int) -> None:
            self.name = f"ordinary-{index}"
            self.path = str(repo / self.name)

        def is_symlink(self) -> bool:
            return False

        def is_dir(self, *, follow_symlinks: bool) -> bool:
            return False

        def is_file(self, *, follow_symlinks: bool) -> bool:
            return True

    class LazyScan:
        def __enter__(self):
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def __iter__(self):
            return self

        def __next__(self) -> Entry:
            nonlocal requested
            requested += 1
            if requested > 2:
                raise AssertionError("entry iterator consumed past its budget")
            return Entry(requested)

    monkeypatch.setattr(ioc_scan, "_DISCOVERY_ENTRY_LIMIT", 2)
    monkeypatch.setattr(ioc_scan.os, "scandir", lambda _path: LazyScan())
    _found, _symlinked, errors = ioc_scan.discover_lockfiles(repo)
    assert requested == 2
    assert any(path.name == ".coldclone-entry-limit-exceeded" for path in errors)


def test_directory_traversal_error_is_fail_closed_not_clean(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    hidden = repo / "hidden"
    policy = _policy(tmp_path / "ioc.txt", "keyv")

    def broken_scandir(_root: Path):
        error = PermissionError("denied")
        error.filename = str(hidden)
        raise error

    monkeypatch.setattr(ioc_scan.os, "scandir", broken_scandir)
    assert _run_main(monkeypatch, repo, policy) == 3
    assert "traversal-error: hidden" in capsys.readouterr().err


def test_definitive_hit_precedes_directory_traversal_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    lockfile = repo / "package-lock.json"
    lockfile.write_text(
        '{"dependencies":{"node-loggers":{"version":"1.0.0"}}}',
        encoding="utf-8",
    )
    policy = _policy(tmp_path / "ioc.txt", "node-loggers")
    monkeypatch.setattr(
        ioc_scan,
        "discover_lockfiles",
        lambda _root: ([lockfile], [], [repo / "hidden"]),
    )
    assert _run_main(monkeypatch, repo, policy) == 2


def test_no_lockfiles_is_clean_without_calling_osv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    monkeypatch.setattr(
        ioc_scan,
        "query_osv_api",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("OSV must not be queried without a name hit")
        ),
    )
    assert _run_main(monkeypatch, repo, policy) == 0


def test_offline_disables_osv_but_disjoint_exact_version_stays_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/keyv": {
                "version": "5.0.0",
                "resolved": "https://registry.npmjs.org/keyv/-/keyv-5.0.0.tgz",
                "integrity": "sha512-ok",
            }
        },
    }), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    monkeypatch.setattr(
        ioc_scan,
        "query_osv_api",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("--offline must disable OSV")
        ),
    )
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0


@pytest.mark.parametrize(
    "result",
    [
        ioc_scan.OsvApiClassification(status="success", vulns=[]),
        ioc_scan.OsvApiClassification(
            status="success", vulns=[{"id": "GHSA-ordinary-vulnerability"}]
        ),
        ioc_scan.OsvApiClassification(
            status="failed", diagnostic="network-unavailable"
        ),
    ],
)
def test_osv_clean_normal_cve_or_unavailable_does_not_override_local_safe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    result: ioc_scan.OsvApiClassification,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "node_modules/keyv": {
                "version": "5.0.0",
                "resolved": "https://registry.npmjs.org/keyv/-/keyv-5.0.0.tgz",
                "integrity": "sha512-ok",
            }
        },
    }), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    calls: list[tuple[str, str | None, str]] = []

    def fake_query(
        package: str, version: str | None = None, *, ecosystem: str
    ) -> ioc_scan.OsvApiClassification:
        calls.append((package, version, ecosystem))
        return result

    monkeypatch.setattr(ioc_scan, "query_osv_api", fake_query)
    assert _scan_hits(repo, policy, use_osv=True) == []
    assert calls == [("keyv", "5.0.0", "npm")]


def test_osv_exact_malicious_advisory_adds_version_hit_and_is_cached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "node_modules/keyv": {
                "version": "5.0.0",
                "resolved": "https://registry.npmjs.org/keyv/-/keyv-5.0.0.tgz",
                "integrity": "sha512-ok",
            }
        },
    }
    (repo / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    nested = repo / "nested"
    nested.mkdir()
    (nested / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    calls: list[tuple[str, str | None, str]] = []

    def fake_query(
        package: str, version: str | None = None, *, ecosystem: str
    ) -> ioc_scan.OsvApiClassification:
        calls.append((package, version, ecosystem))
        return ioc_scan.OsvApiClassification(
            status="success", vulns=[{"id": "MAL-2099-1"}]
        )

    monkeypatch.setattr(ioc_scan, "query_osv_api", fake_query)
    hits = _scan_hits(repo, policy, use_osv=True)
    assert len(hits) == 2
    assert {hit.verification for hit in hits} == {"osv-malicious-version-match"}
    assert {hit.versions for hit in hits} == {("5.0.0",)}
    assert calls == [("keyv", "5.0.0", "npm")]


@pytest.mark.parametrize(("name", "version", "advisory", "modified"), [
    ("@antv/li-sam-assets", "0.1.4", "MAL-2026-4064", "2026-05-20T19:16:39.262663843Z"),
    ("@asyncapi/studio", "0.20.1", "MAL-2025-190863", "2025-11-26T00:08:02.120184Z"),
    ("@asyncapi/studio", "0.20.2", "MAL-2025-190863", "2025-11-26T00:08:02.120184Z"),
    ("@ensdomains/buffer", "0.1.1", "MAL-2025-190866", "2025-11-26T00:08:10.790441Z"),
    ("hyperterm-hipster", "1.0.3", "MAL-2025-190967", "2025-11-26T00:09:39.191208Z"),
    ("weavedb-base", "0.45.2", "MAL-2026-4715", "2026-07-08T19:46:49.267166126Z"),
    ("weavedb-base", "0.45.4", "MAL-2026-4715", "2026-07-08T19:46:49.267166126Z"),
])
def test_online_scans_check_independent_advisories_on_disputed_releases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    name: str, version: str, advisory: str, modified: str,
) -> None:
    leaf = name.rsplit("/", 1)[-1]
    repo = _write_repo(tmp_path, "package-lock.json", _package_lock({
        f"node_modules/{name}": {
            "version": version,
            "resolved": f"https://registry.npmjs.org/{name}/-/{leaf}-{version}.tgz",
        },
    }))
    policy = _policy(tmp_path / "ioc.txt", f"VERSION: npm | {name} | 9.9.9")
    records = [{"id": advisory, "modified": modified}]

    def query(package: str, release: str, *, ecosystem: str) -> ioc_scan.OsvApiClassification:
        assert (package, release, ecosystem) == (name, version, "npm")
        return ioc_scan.OsvApiClassification(status="success", vulns=records)

    monkeypatch.setattr(ioc_scan, "query_osv_api", query)
    assert _scan_hits(repo, policy, use_osv=True) == []
    records.append({"id": "MAL-2099-42"})
    assert [hit.verification for hit in _scan_hits(repo, policy, use_osv=True)] == [
        "osv-malicious-version-match"
    ]
    policy = _policy(tmp_path / "ioc.txt", f"VERSION: npm | {name} | {version}")
    records.pop()
    assert [hit.verification for hit in _scan_hits(repo, policy, use_osv=True)] == [
        "ioc-list-version-match"
    ]


def test_disputed_osv_revision_requires_the_reviewed_coordinates() -> None:
    record = {"id": "MAL-2026-4715", "modified": "2026-07-08T19:46:49.267166126Z"}
    coordinates = {"ecosystem": "npm", "package": "weavedb-base", "version": "0.45.4"}
    for field, value in [("ecosystem", "PyPI"), ("package", "other"), ("version", "0.45.3")]:
        assert ioc_scan._has_malicious_osv_family([record], **{**coordinates, field: value})
    for changed in [
        {"id": record["id"]},
        {**record, "modified": "2026-07-09T00:00:00Z"},
        {**record, "modified": []},
        {**record, "id": "GHSA-distinct", "aliases": [record["id"]]},
    ]:
        assert ioc_scan._has_malicious_osv_family([changed], **coordinates)


def test_osv_mal_alias_is_a_malicious_package_advisory() -> None:
    assert ioc_scan._has_malicious_osv_family([
        {"id": "GHSA-example", "aliases": ["MAL-2099-42"]}
    ])


def test_osv_marker_walk_is_cycle_safe_and_bounded() -> None:
    cycle: dict[str, object] = {}
    cycle["self"] = cycle
    assert not ioc_scan._has_malicious_osv_family([
        {"id": "GHSA-example", "database_specific": cycle}
    ])


def test_malformed_osv_json_is_an_unavailable_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self, _limit: int) -> bytes:
            return b'{"vulns":[{"bad":' + b"9" * 10_000 + b"}]}"

    monkeypatch.setattr(ioc_scan.urllib.request, "urlopen", lambda *_a, **_k: Response())
    result = ioc_scan.query_osv_api("keyv", "5.0.0", ecosystem="npm")
    assert result.status == "failed"


@pytest.mark.parametrize(
    "body",
    [
        b'{"vulns":[],"vulns":[{"id":"MAL-2099-1"}]}',
        b'{"vulns":[{"id":"MAL-2099-1","score":NaN}]}',
    ],
)
def test_nonstandard_osv_json_cannot_add_a_hit(
    monkeypatch: pytest.MonkeyPatch, body: bytes
) -> None:
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self, _limit: int) -> bytes:
            return body

    monkeypatch.setattr(ioc_scan.urllib.request, "urlopen", lambda *_a, **_k: Response())
    result = ioc_scan.query_osv_api("keyv", "5.0.0", ecosystem="npm")
    assert result.status == "failed"


@pytest.mark.parametrize(
    "body",
    [
        b'{"vulns":[{"database_specific":{"type":"malicious-code"}}]}',
        b'{"vulns":[{"id":7,"database_specific":{"type":"malicious-code"}}]}',
        b'{"vulns":[{"id":"GHSA-x","aliases":"MAL-2099-1"}]}',
        b'{"vulns":[{"id":"GHSA-x","aliases":[7]}]}',
        b'{"vulns":[{"id":"GHSA-x","database_specific":"malicious-code"}]}',
        b'{"vulns":[{"id":"GHSA-x","ecosystem_specific":["malicious-code"]}]}',
    ],
)
def test_malformed_osv_advisory_fields_cannot_add_a_hit(
    monkeypatch: pytest.MonkeyPatch, body: bytes
) -> None:
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self, _limit: int) -> bytes:
            return body

    monkeypatch.setattr(ioc_scan.urllib.request, "urlopen", lambda *_a, **_k: Response())
    result = ioc_scan.query_osv_api("keyv", "5.0.0", ecosystem="npm")
    assert result.status == "failed"


def test_schema_valid_osv_malicious_marker_is_preserved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self, _limit: int) -> bytes:
            return (
                b'{"vulns":[{"id":"GHSA-x","database_specific":'
                b'{"classification":"malicious-code"}}]}'
            )

    monkeypatch.setattr(ioc_scan.urllib.request, "urlopen", lambda *_a, **_k: Response())
    result = ioc_scan.query_osv_api("keyv", "5.0.0", ecosystem="npm")
    assert result.status == "success"
    assert ioc_scan._has_malicious_osv_family(result.vulns)


def test_osv_marker_subtree_over_work_budget_is_malformed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args: object) -> None:
            return None

        def read(self, _limit: int) -> bytes:
            return (
                b'{"vulns":[{"id":"GHSA-x","database_specific":'
                b'{"a":{"b":{"classification":"malicious-code"}}}}]}'
            )

    monkeypatch.setattr(ioc_scan, "_OSV_MARKER_NODE_LIMIT", 2)
    monkeypatch.setattr(ioc_scan.urllib.request, "urlopen", lambda *_a, **_k: Response())
    result = ioc_scan.query_osv_api("keyv", "5.0.0", ecosystem="npm")
    assert result.status == "failed"


def test_osv_query_budget_leaves_additional_local_safe_versions_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    for index in range(3):
        nested = repo / str(index)
        nested.mkdir()
        (nested / "package-lock.json").write_text(json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "node_modules/keyv": {"version": f"5.0.{index}"}
            },
        }), encoding="utf-8")
    policy = _policy(
        tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0"
    )
    calls: list[str] = []
    monkeypatch.setattr(ioc_scan, "_OSV_QUERY_LIMIT", 2)
    monkeypatch.setattr(
        ioc_scan,
        "query_osv_api",
        lambda _package, version, **_kwargs: (
            calls.append(version)
            or ioc_scan.OsvApiClassification(status="success", vulns=[])
        ),
    )

    assert _scan_hits(repo, policy, use_osv=True) == []
    assert len(calls) == 2


def test_plain_only_package_wide_hit_never_calls_osv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "package-lock.json").write_text(
        '{"dependencies":{"node-loggers":{"version":"99.0.0"}}}',
        encoding="utf-8",
    )
    policy = _policy(tmp_path / "ioc.txt", "node-loggers")
    monkeypatch.setattr(
        ioc_scan,
        "query_osv_api",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("plain-only identities are package-wide")
        ),
    )
    hits = _scan_hits(repo, policy, use_osv=True)
    assert len(hits) == 1
    assert hits[0].ioc == "node-loggers"


# --- Bun lockfiles (bun.lock text, bun.lockb binary) -----------------------

# Real `bun install --lockfile-only` output (Bun 1.4.2, binary format 3) for
# {"keyv": "4.5.4", "keyv-next": "npm:keyv@5.0.0"} plus workspace `wsa`.
_BUN_LOCKB_FORMAT3_B64 = (
    "IyEvdXNyL2Jpbi9lbnYgYnVuCmJ1bi1sb2NrZmlsZS1mb3JtYXQtdjAKAwAAAHVBBDE2PrgL"
    "b43KQmQqdpHd/3V3KbA292DcIWvi7WGjCAsAAAAAAAAGAAAAAAAAAAgAAAAAAAAACAAAAAAA"
    "AACAAAAAAAAAAJ4GAAAAAAAAAABmeAAAAAAAAGtleXYAAAAAUwAAAA8AAIBrZXl2AAAAANIA"
    "AAALAACAd3NhAAAAAADdpgjQ5OypTP7oIvT3dBWZx42jaFAA/d3+6CL093QVmW0pHmKqlGJP"
    "/3NhrPDJpucBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAAAAACMAAAAwAACABQAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAAAAAGIA"
    "AABAAACAAQAAAAAAAAABAAAAAAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAACAAAAAAAAAKIAAAAwAACABAAAAAAAAAAFAAAAAAAAAAQAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAAAAAN0AAAA+AACAAwAAAAAAAAAAAAAA"
    "AAAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABIAAAAAAAAAAAA"
    "AAAMAACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAwAAAAMAAAABAAAABAAAAAAAAAAEAAAAAQAAAAUAAAAAAAAABQAAAAAA"
    "AAAAAAAAAwAAAAMAAAABAAAABAAAAAAAAAAEAAAAAQAAAAUAAAAAAAAABQAAAAAAAAAAAP4P"
    "/gEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAQD+D/4BAAABAAAAAAAAAAAAAAAEqtmx"
    "o+NR06YxIrywQzkxQG5bsNKR4GlOHZzrJHKsRXATU8ivqptnMllSuPIJRtaLmDGWdAK/n6JV"
    "fbBgRfTuXQEAAAEA/g/+AQAAAgAAAAAAAAAAAAAABHV59xWYT79FEvu3bSbCItkfnO6lmIkX"
    "qBIec1J7Vgn+KEqTDYm/BQ4UqHnept0MmXceYSu4ixZGJN6zccLfL0wBAAABAP4P/gEAAAMA"
    "AAAAAAAAAAAAAASjFUeQdH8Ql/YI1edbFEtbqaDsnIIJRwbQO0QaYvZy1SjU81OKfU9SKX6v"
    "/7ivkylWAL9+fWSOzHuaNK6MqoinAQAAAQD+D/4BAAAEAAAAAAAAAAAAAAAE4bV5BfR2mqfQ"
    "TJm+V5tPPdf+ZpuhiIvTuAB5g8kcrXOZpTT/QwwVRWBywX1ozr6lEuPdbHxwaJlm9G6mI2sf"
    "SQEAAAEA/g/+AQAABQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAHgBgAAAAAAAPQGAAAAAAAACjxpbnN0YWxsLmxvY2tmaWxl"
    "LlRyZWU+IDIwIHNpemVvZiwgNCBhbGlnbm9mCgAAAAAAAAAA/v////////8AAAAABQAAACAH"
    "AAAAAAAANAcAAAAAAAAKPHUzMj4gNCBzaXplb2YsIDQgYWxpZ25vZgoAAAAAAAEAAAACAAAA"
    "BAAAAAMAAABgBwAAAAAAAHQHAAAAAAAACjx1MzI+IDQgc2l6ZW9mLCA0IGFsaWdub2YKAAUA"
    "AAADAAAAAQAAAAIAAAAEAAAAqAcAAAAAAAAqCAAAAAAAAAo8WzI2XXU4PiAyNiBzaXplb2Ys"
    "IDEgYWxpZ25vZgoAAAAAAHdzYQAAAAAA/3NhrPDJpucgBgAAAAAMAACAa2V5dgAAAAD+6CL0"
    "93QVmQIBNC41LjQAAAAaAAAACQAAgH/xgcyflue6AgEMAAAADgAAgFMAAAAPAACAx42jaFAA"
    "/d0CASoAAAAAAAAA0gAAAAsAAIBtKR5iqpRiTwIBMy4wLjEAAAB3CAAAAAAAAHcIAAAAAAAA"
    "CjxzZW12ZXIuRXh0ZXJuYWxTdHJpbmcuRXh0ZXJuYWxTdHJpbmc+IDE2IHNpemVvZiwgOCBh"
    "bGlnbm9mCqgIAAAAAAAAwwkAAAAAAAAKPHU4PiAxIHNpemVvZiwgMSBhbGlnbm9mCgAAAAAA"
    "AABwYWNrYWdlcy93c2FucG06a2V5dkA1LjAuMGtleXYtbmV4dGh0dHBzOi8vcmVnaXN0cnku"
    "bnBtanMub3JnL2tleXYvLS9rZXl2LTUuMC4wLnRnekBrZXl2L3NlcmlhbGl6ZWh0dHBzOi8v"
    "cmVnaXN0cnkubnBtanMub3JnL0BrZXl2L3NlcmlhbGl6ZS8tL3NlcmlhbGl6ZS0xLjEuMS50"
    "Z3podHRwczovL3JlZ2lzdHJ5Lm5wbWpzLm9yZy9rZXl2Ly0va2V5di00LjUuNC50Z3pqc29u"
    "LWJ1ZmZlcmh0dHBzOi8vcmVnaXN0cnkubnBtanMub3JnL2pzb24tYnVmZmVyLy0vanNvbi1i"
    "dWZmZXItMy4wLjEudGd6AAAAAAAAAAB3T3JLc1BhQwAKAAAAAAAACAoAAAAAAAAKPHU2ND4g"
    "OCBzaXplb2YsIDggYWxpZ25vZgoAAP9zYazwyabnSAoAAAAAAACACgAAAAAAAAo8c2VtdmVy"
    "LlZlcnNpb24uVmVyc2lvbj4gNTYgc2l6ZW9mLCA4IGFsaWdub2YKAAEAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAsAoAAAAAAAC4CgAA"
    "AAAAAAo8dTY0PiA4IHNpemVvZiwgOCBhbGlnbm9mCgAAAAAA/3NhrPDJpufwCgAAAAAAAPgK"
    "AAAAAAAACjxzZW12ZXIuU3RyaW5nPiA4IHNpemVvZiwgMSBhbGlnbm9mCgAAAAAAAAAMAACA"
    "Y05mR3ZSc04BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
)


# The same package.json locked by Bun 1.1.38 (binary format 2, u32 versions).
_BUN_LOCKB_FORMAT2_B64 = (
    "IyEvdXNyL2Jpbi9lbnYgYnVuCmJ1bi1sb2NrZmlsZS1mb3JtYXQtdjAKAgAAAHVBBDE2PrgL"
    "b43KQmQqdpHd/3V3KbA292DcIWvi7WGj0AoAAAAAAAAGAAAAAAAAAAgAAAAAAAAACAAAAAAA"
    "AACAAAAAAAAAAG4GAAAAAAAAAABmeAAAAAAAAGtleXYAAAAAUwAAAA8AAIBrZXl2AAAAANIA"
    "AAALAACAd3NhAAAAAADdpgjQ5OypTP7oIvT3dBWZx42jaFAA/d3+6CL093QVmW0pHmKqlGJP"
    "/3NhrPDJpucBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAgAAAAAAAAAjAAAAMAAAgAUAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAYgAAAEAAAIABAAAAAQAAAAEA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAAAAAKIAAAAwAACA"
    "BAAAAAUAAAAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAAA"
    "AADdAAAAPgAAgAMAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAEgAAAAAAAAAAAAAAAwAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAwAAAAMAAAABAAAABAAAAAAAAAAEAAAAAQAAAAUAAAAAAAAA"
    "BQAAAAAAAAAAAAAAAwAAAAMAAAABAAAABAAAAAAAAAAEAAAAAQAAAAUAAAAAAAAABQAAAAAA"
    "AAAAAP4P/gEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAQD+D/4BAAABAAAAAAAAAAAA"
    "AAAEqtmxo+NR06YxIrywQzkxQG5bsNKR4GlOHZzrJHKsRXATU8ivqptnMllSuPIJRtaLmDGW"
    "dAK/n6JVfbBgRfTuXQEAAAEA/g/+AQAAAgAAAAAAAAAAAAAABHV59xWYT79FEvu3bSbCItkf"
    "nO6lmIkXqBIec1J7Vgn+KEqTDYm/BQ4UqHnept0MmXceYSu4ixZGJN6zccLfL0wBAAABAP4P"
    "/gEAAAMAAAAAAAAAAAAAAASjFUeQdH8Ql/YI1edbFEtbqaDsnIIJRwbQO0QaYvZy1SjU81OK"
    "fU9SKX6v/7ivkylWAL9+fWSOzHuaNK6MqoinAQAAAQD+D/4BAAAEAAAAAAAAAAAAAAAE4bV5"
    "BfR2mqfQTJm+V5tPPdf+ZpuhiIvTuAB5g8kcrXOZpTT/QwwVRWBywX1ozr6lEuPdbHxwaJlm"
    "9G6mI2sfSQEAAAEA/g/+AQAABQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGwBgAAAAAAAMQGAAAAAAAACjxzcmMuaW5zdGFs"
    "bC5sb2NrZmlsZS5UcmVlPiAyMCBzaXplb2YsIDQgYWxpZ25vZgoAAAAA/v////////8AAAAA"
    "BQAAAPAGAAAAAAAABAcAAAAAAAAKPHUzMj4gNCBzaXplb2YsIDQgYWxpZ25vZgoAAAAAAAEA"
    "AAACAAAABAAAAAMAAAAwBwAAAAAAAEQHAAAAAAAACjx1MzI+IDQgc2l6ZW9mLCA0IGFsaWdu"
    "b2YKAAUAAAADAAAAAQAAAAIAAAAEAAAAeAcAAAAAAAD6BwAAAAAAAAo8WzI2XXU4PiAyNiBz"
    "aXplb2YsIDEgYWxpZ25vZgoAAAAAAHdzYQAAAAAA/3NhrPDJpucgBgAAAAAMAACAa2V5dgAA"
    "AAD+6CL093QVmQIBNC41LjQAAAAaAAAACQAAgH/xgcyflue6AgEMAAAADgAAgFMAAAAPAACA"
    "x42jaFAA/d0CASoAAAAAAAAA0gAAAAsAAIBtKR5iqpRiTwIBMy4wLjEAAABECAAAAAAAAEQI"
    "AAAAAAAACjxzcmMuaW5zdGFsbC5zZW12ZXIuRXh0ZXJuYWxTdHJpbmc+IDE2IHNpemVvZiwg"
    "OCBhbGlnbm9mCnAIAAAAAAAAiwkAAAAAAAAKPHU4PiAxIHNpemVvZiwgMSBhbGlnbm9mCgAA"
    "cGFja2FnZXMvd3NhbnBtOmtleXZANS4wLjBrZXl2LW5leHRodHRwczovL3JlZ2lzdHJ5Lm5w"
    "bWpzLm9yZy9rZXl2Ly0va2V5di01LjAuMC50Z3pAa2V5di9zZXJpYWxpemVodHRwczovL3Jl"
    "Z2lzdHJ5Lm5wbWpzLm9yZy9Aa2V5di9zZXJpYWxpemUvLS9zZXJpYWxpemUtMS4xLjEudGd6"
    "aHR0cHM6Ly9yZWdpc3RyeS5ucG1qcy5vcmcva2V5di8tL2tleXYtNC41LjQudGd6anNvbi1i"
    "dWZmZXJodHRwczovL3JlZ2lzdHJ5Lm5wbWpzLm9yZy9qc29uLWJ1ZmZlci8tL2pzb24tYnVm"
    "ZmVyLTMuMC4xLnRnegAAAAAAAAAAd09yS3NQYUPICQAAAAAAANAJAAAAAAAACjx1NjQ+IDgg"
    "c2l6ZW9mLCA4IGFsaWdub2YKAAD/c2Gs8Mmm5xgKAAAAAAAASAoAAAAAAAAKPHNyYy5pbnN0"
    "YWxsLnNlbXZlci5WZXJzaW9uPiA0OCBzaXplb2YsIDggYWxpZ25vZgoAAAAAAAEAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHgKAAAAAAAAgAoAAAAA"
    "AAAKPHU2ND4gOCBzaXplb2YsIDggYWxpZ25vZgoAAAAAAP9zYazwyabnyAoAAAAAAADQCgAA"
    "AAAAAAo8c3JjLmluc3RhbGwuc2VtdmVyLlN0cmluZz4gOCBzaXplb2YsIDEgYWxpZ25vZgoA"
    "AAAAAAAAAAAAAAwAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)


def _real_bun_lockb(fmt: int = 3) -> bytes:
    import base64

    return base64.b64decode(
        _BUN_LOCKB_FORMAT3_B64 if fmt == 3 else _BUN_LOCKB_FORMAT2_B64
    )


def _bun_lockb_bytes(
    packages: list[tuple[str, int, tuple[int, int, int], str, str]],
    dependencies: list[tuple[str, int, str]] = (),
    *,
    fmt: int = 3,
) -> bytes:
    """Serialize a minimal bun.lockb with the layout Bun writes.

    `packages` rows are (name, resolution_tag, (major, minor, patch), pre, url);
    `dependencies` rows are (name, behavior, literal), where a `bytes` literal
    is written as a raw 8-byte String (to craft hostile pointers). Row 0 must be
    the root.
    """
    import struct

    strings = bytearray()

    def string(value: str) -> bytes:
        raw = value.encode()
        if len(raw) <= 8:
            return raw.ljust(8, b"\0")
        offset = len(strings)
        strings.extend(raw)
        return struct.pack("<II", offset, len(raw) | 0x80000000)

    version_size = 56 if fmt == 3 else 48
    names, resolutions = b"", b""
    for name, tag, (major, minor, patch), pre, url in packages:
        names += string(name)
        if fmt == 3:
            version = struct.pack("<QQQ", major, minor, patch)
        else:
            version = struct.pack("<III", major, minor, patch) + b"\0" * 4
        version += string(pre) + b"\0" * 8 + b"\0" * 16
        assert len(version) == version_size
        if tag in (16, 32):
            owner, repo = url.split("/", 1) if tag == 16 else ("", url)
            url, version = owner, string(repo) + b"\0" * (version_size - 8)
        resolutions += bytes([tag]) + b"\0" * 7 + string(url) + version
    count = len(packages)
    table = (
        names + b"\0" * 8 * count + resolutions
        + b"\0" * (8 + 8 + 88 + 20 + 49) * count
    )
    dependency_bytes = b"".join(
        string(name) + b"\0" * 8 + bytes([behavior, 1])
        + (literal if isinstance(literal, bytes) else string(literal))
        for name, behavior, literal in dependencies
    )

    out = bytearray(ioc_scan._BUN_LOCKB_HEADER)
    out += struct.pack("<I", fmt) + b"\0" * 32
    total_end_at = len(out)
    out += b"\0" * 8
    begin = (len(out) + 40 + 7) // 8 * 8
    out += struct.pack("<QQQQQ", count, 8, 8, begin, begin + len(table))
    out += b"\0" * (begin - len(out))
    out += table
    for size, payload in zip(
        ioc_scan._BUN_LOCKB_BUFFER_SIZES,
        (b"", b"", b"", dependency_bytes, b"", bytes(strings)),
    ):
        header_at = len(out)
        out += b"\0" * 16
        out += f"\n<t> {size} sizeof, 1 alignof\n".encode()
        if payload:
            out += b"\0" * (-len(out) % 8)
        start = len(out)
        out += payload
        out[header_at:header_at + 16] = struct.pack("<QQ", start, len(out))
    out += b"\0" * 8
    out[total_end_at:total_end_at + 8] = struct.pack("<Q", len(out))
    return bytes(out)


def _keyv_row(version: tuple[int, int, int], *, url_version: str | None = None):
    text = url_version or ".".join(map(str, version))
    return (
        "keyv", 2, version, "",
        f"https://registry.npmjs.org/keyv/-/keyv-{text}.tgz",
    )


_BUN_ROOT_ROW = ("fixture-root", 1, (0, 0, 0), "", "")


def _bun_lock_text(packages: dict[str, list[object]], **extra: object) -> str:
    document: dict[str, object] = {
        "lockfileVersion": 1,
        "workspaces": {"": {"name": "fixture-root", "dependencies": {"keyv": "*"}}},
        "packages": packages,
    }
    document.update(extra)
    return json.dumps(document, indent=2)


def test_bun_lockfiles_are_discovered_and_mapped_to_npm_extractors() -> None:
    assert {"bun.lock", "bun.lockb"} <= ioc_scan._LOCKFILE_NAMES
    assert ioc_scan._LOCKFILE_POLICY_ECOSYSTEMS["bun.lock"] == "npm"
    assert ioc_scan._LOCKFILE_POLICY_ECOSYSTEMS["bun.lockb"] == "npm"


def test_jsonc_normalizer_strips_only_comments_and_trailing_commas() -> None:
    text = (
        '{\n  // a comment\n  "a": "x, // not a comment ]",\n'
        '  "b": [1, 2, /* c */],\n  "c": "\\"quoted,\\"",\n}\n'
    )
    data, duplicate = ioc_scan._load_jsonc(text)
    assert not duplicate
    assert data == {"a": "x, // not a comment ]", "b": [1, 2], "c": '"quoted,"'}
    with pytest.raises(ValueError):
        ioc_scan._load_jsonc('{"a": "unterminated}')


def test_real_bun_generated_text_lockfile_shape_is_trusted(tmp_path: Path) -> None:
    lockfile = tmp_path / "bun.lock"
    lockfile.write_text(
        '{\n  "lockfileVersion": 2,\n  "configVersion": 1,\n  "workspaces": {\n'
        '    "": {\n      "name": "fx",\n      "dependencies": {\n'
        '        "keyv": "4.5.4",\n        "keyv-next": "npm:keyv@5.0.0",\n'
        '      },\n    },\n    "packages/wsa": {\n      "name": "wsa",\n'
        '      "version": "1.0.0",\n    },\n  },\n  "packages": {\n'
        '    "@keyv/serialize": ["@keyv/serialize@1.1.1", "", {}, "sha512-x"],\n\n'
        '    "json-buffer": ["json-buffer@3.0.1", "", {}, "sha512-x"],\n\n'
        '    "keyv": ["keyv@4.5.4", "", { "dependencies": { "json-buffer": '
        '"3.0.1" } }, "sha512-x"],\n\n'
        '    "keyv-next": ["keyv@5.0.0", "", { "dependencies": '
        '{ "@keyv/serialize": "*" } }, "sha512-x"],\n\n'
        '    "wsa": ["wsa@workspace:packages/wsa"],\n  }\n}\n',
        encoding="utf-8",
    )
    info = ioc_scan._extract_bun_lock_version_info(lockfile, "keyv")
    assert info == ioc_scan.LockfilePackageVersions(versions=("4.5.4", "5.0.0"))
    # A workspace of the project is local: no release, no version.
    assert ioc_scan._extract_bun_lock_version_info(lockfile, "wsa") == (
        ioc_scan.LockfilePackageVersions(local=True)
    )
    assert ioc_scan._extract_bun_lock_version_info(
        lockfile, "keyv-next"
    ).mixed_or_untrusted


def test_bun_lock_clean_version_passes_and_malicious_version_halts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "bun.lock").write_text(_bun_lock_text({
        "keyv": ["keyv@4.5.4", "", {}, "sha512-x"],
    }), encoding="utf-8")
    assert _scan_hits(clean, policy) == []
    assert _run_main(monkeypatch, clean, policy, "--offline") == 0

    for key, identity in (
        ("keyv", "keyv@6.0.0"),          # direct
        ("which/keyv", "keyv@6.0.0"),    # nested install path
        ("keyv-next", "keyv@6.0.0"),     # npm alias installs the real identity
    ):
        repo = tmp_path / key.replace("/", "_")
        repo.mkdir()
        (repo / "bun.lock").write_text(_bun_lock_text({
            key: [identity, "", {}, "sha512-x"],
        }), encoding="utf-8")
        hits = _scan_hits(repo, policy)
        assert [(hit.ioc, hit.versions, hit.verification) for hit in hits] == [
            ("keyv", ("6.0.0",), "ioc-list-version-match")
        ], key
        assert _run_main(monkeypatch, repo, policy, "--offline") == 2


@pytest.mark.parametrize(
    "packages, extra",
    [
        ({"keyv": ["keyv@workspace:packages/keyv"]}, {}),
        ({"keyv": ["keyv@github:owner/keyv#abc", {}, "owner-keyv-abc"]}, {}),
        ({"keyv": ["keyv@https://evil.example/keyv.tgz", {}]}, {}),
        ({"keyv": ["other@1.0.0", "", {}, "sha512-x"]}, {}),  # alias key hides keyv
        ({"keyv": "keyv@4.5.4"}, {}),                          # malformed record
        ({}, {}),                                   # declared but never resolved
        # ... even when the root or a workspace shares the name.
        ({}, {"workspaces": {"": {"name": "keyv", "dependencies": {"keyv": "*"}}}}),
        ({}, {"workspaces": {"": {"name": "app", "dependencies": {"keyv": "*"}},
                             "packages/k": {"name": "keyv"}}}),
        ({"keyv": ["keyv@4.5.4", "", {}, "sha512-x"]}, {"lockfileVersion": 99}),
        ({"keyv": ["keyv@4.5.4", "", {}, "sha512-x"]}, {"workspaces": []}),
    ],
)
def test_bun_lock_untrusted_evidence_cannot_clear_a_version_scoped_name(
    tmp_path: Path, packages: dict[str, object], extra: dict[str, object]
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lock").write_text(_bun_lock_text(packages, **extra), encoding="utf-8")
    hits = _scan_hits(repo, policy)
    assert [hit.ioc for hit in hits] == ["keyv"]
    assert hits[0].verification == "name-only"


def test_bun_lock_peer_only_mention_is_not_an_install(tmp_path: Path) -> None:
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lock").write_text(json.dumps({
        "lockfileVersion": 1,
        "workspaces": {"": {"name": "root", "dependencies": {"cache": "1.0.0"}}},
        "packages": {
            "cache": ["cache@1.0.0", "", {"peerDependencies": {"keyv": "*"}}, "x"],
        },
    }), encoding="utf-8")
    assert _scan_hits(repo, policy) == []


def test_bun_lock_escaped_identity_and_duplicate_keys_fail_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "evil-pkg")
    escaped = tmp_path / "escaped"
    escaped.mkdir()
    (escaped / "bun.lock").write_text(
        '{"lockfileVersion": 1, "packages": {'
        '"evil-pkg": ["evil-\\u0070kg@1.0.0", "", {}, "x"],}}',
        encoding="utf-8",
    )
    assert [hit.ioc for hit in _scan_hits(escaped, policy)] == ["evil-pkg"]

    duplicate = tmp_path / "duplicate"
    duplicate.mkdir()
    (duplicate / "bun.lock").write_text(
        '{"lockfileVersion": 1, "packages": {"a": ["a@1.0.0"], "a": ["a@2.0.0"]}}',
        encoding="utf-8",
    )
    assert _run_main(monkeypatch, duplicate, policy, "--offline") == 3

    broken = tmp_path / "broken"
    broken.mkdir()
    (broken / "bun.lock").write_text('{"packages": {"x": [', encoding="utf-8")
    assert _run_main(monkeypatch, broken, policy, "--offline") == 3


@pytest.mark.parametrize("fmt", [2, 3])
def test_real_bun_lockb_parses_every_identity(fmt: int) -> None:
    parsed = ioc_scan._parse_bun_lockb(_real_bun_lockb(fmt))
    assert parsed is not None
    assert [
        (package.name, package.resolution_tag, package.version)
        for package in parsed.packages
    ] == [
        ("fx", 1, None),
        ("keyv", 2, "5.0.0"),
        ("@keyv/serialize", 2, "1.1.1"),
        ("keyv", 2, "4.5.4"),
        ("json-buffer", 2, "3.0.1"),
        ("wsa", 72, None),
    ]
    assert ("keyv-next", "npm:keyv@5.0.0") in {
        (dependency.name, dependency.literal) for dependency in parsed.dependencies
    }


@pytest.mark.parametrize("fmt", [2, 3])
def test_real_bun_lockb_clean_versions_pass_and_patched_release_halts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fmt: int
) -> None:
    import struct

    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "bun.lockb").write_bytes(_real_bun_lockb(fmt))
    assert _scan_hits(clean, policy) == []
    assert _run_main(monkeypatch, clean, policy, "--offline") == 0

    # Rewrite the 4.5.4 record (package row 3) to 6.0.0, URL included.
    data = bytearray(_real_bun_lockb(fmt))
    count = struct.unpack_from("<Q", data, 86)[0]
    field = "<QQQ" if fmt == 3 else "<III"
    record = 128 + 16 * count + (16 + (56 if fmt == 3 else 48)) * 3
    assert struct.unpack_from(field, data, record + 16) == (4, 5, 4)
    struct.pack_into(field, data, record + 16, 6, 0, 0)
    data = bytearray(data.replace(b"keyv/-/keyv-4.5.4.tgz", b"keyv/-/keyv-6.0.0.tgz"))
    malicious = tmp_path / "malicious"
    malicious.mkdir()
    (malicious / "bun.lockb").write_bytes(bytes(data))
    hits = _scan_hits(malicious, policy)
    assert [(hit.ioc, hit.versions) for hit in hits] == [("keyv", ("6.0.0",))]
    assert _run_main(monkeypatch, malicious, policy, "--offline") == 2

    package_wide = _policy(tmp_path / "wide.txt", "json-buffer")
    assert [hit.ioc for hit in _scan_hits(clean, package_wide)] == ["json-buffer"]


@pytest.mark.parametrize("fmt", [2, 3])
def test_bun_lockb_both_layouts_extract_exact_versions(
    tmp_path: Path, fmt: int
) -> None:
    lockfile = tmp_path / "bun.lockb"
    lockfile.write_bytes(_bun_lockb_bytes(
        [_BUN_ROOT_ROW, _keyv_row((4, 5, 4)),
         ("solidity-docgen", 2, (0, 6, 0), "beta.36",
          "https://registry.npmjs.org/solidity-docgen/-/"
          "solidity-docgen-0.6.0-beta.36.tgz")],
        [("keyv", 2, "^4.5.0")],
        fmt=fmt,
    ))
    assert ioc_scan._extract_bun_lockb_version_info(lockfile, "keyv") == (
        ioc_scan.LockfilePackageVersions(versions=("4.5.4",))
    )
    assert ioc_scan._extract_bun_lockb_version_info(
        lockfile, "solidity-docgen"
    ) == ioc_scan.LockfilePackageVersions(versions=("0.6.0-beta.36",))


@pytest.mark.parametrize(
    "packages, dependencies",
    [
        # Version fields disagree with the fetched tarball URL.
        ([_BUN_ROOT_ROW, _keyv_row((4, 5, 4), url_version="6.0.0")], []),
        # Non-registry resolution (git) for the scoped identity.
        ([_BUN_ROOT_ROW, ("keyv", 32, (0, 0, 0), "", "github.com/x/keyv")], []),
        # Declared (non-peer) dependency with no resolved package record.
        ([_BUN_ROOT_ROW], [("keyv", 2, "6.0.0")]),
        # ... even when the root shares the name.
        ([("keyv", 1, (0, 0, 0), "", "")], [("keyv", 2, "6.0.0")]),
        # npm alias to the scoped identity with no resolved package record.
        ([_BUN_ROOT_ROW], [("cache-store", 2, "npm:keyv@6.0.0")]),
    ],
)
def test_bun_lockb_untrusted_evidence_cannot_clear_a_version_scoped_name(
    tmp_path: Path,
    packages: list[tuple[str, int, tuple[int, int, int], str, str]],
    dependencies: list[tuple[str, int, str]],
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lockb").write_bytes(_bun_lockb_bytes(packages, dependencies))
    assert [hit.ioc for hit in _scan_hits(repo, policy)] == ["keyv"]


def test_bun_lockb_peer_dependency_without_install_is_safe(tmp_path: Path) -> None:
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lockb").write_bytes(_bun_lockb_bytes(
        [_BUN_ROOT_ROW], [("keyv", ioc_scan._BUN_DEPENDENCY_PEER, "*")]
    ))
    assert _scan_hits(repo, policy) == []


@pytest.mark.parametrize(
    "mutate",
    [
        # truncated just before the recorded end of the tables
        lambda data: data[:int.from_bytes(data[78:86], "little") - 4],
        lambda data: data.replace(b"format-v0", b"format-v9", 1),  # header
        lambda data: data[:42] + b"\x07" + data[43:],              # unknown format
        lambda data: data.replace(b"1 sizeof", b"2 sizeof", 1),    # annotation
    ],
)
def test_malformed_bun_lockb_fails_closed_but_still_surfaces_raw_names(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutate
) -> None:
    raw = mutate(_real_bun_lockb())
    assert ioc_scan._parse_bun_lockb(raw) is None
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lockb").write_bytes(raw)
    clean_policy = _policy(tmp_path / "ioc.txt", "never-present-package")
    assert _run_main(monkeypatch, repo, clean_policy, "--offline") == 3
    wide_policy = _policy(tmp_path / "wide.txt", "json-buffer")
    assert _run_main(monkeypatch, repo, wide_policy, "--offline") == 2


def test_bun_lockb_string_pointer_out_of_bounds_is_rejected() -> None:
    import struct

    data = bytearray(_bun_lockb_bytes([
        _BUN_ROOT_ROW, ("a-long-package-name", 2, (1, 0, 0), "", ""),
    ]))
    name_at = 128 + 8
    offset, length = struct.unpack_from("<II", data, name_at)
    assert length & 0x80000000
    struct.pack_into("<II", data, name_at, offset + 10_000, length)
    assert ioc_scan._parse_bun_lockb(bytes(data)) is None


@pytest.mark.parametrize("line_end", ["\r", "\u2028", "\u2029"])
def test_bun_lock_line_comment_ends_where_bun_ends_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, line_end: str
) -> None:
    # Bun ends `//` at CR/LS/PS, so it reads keyv@6.0.0 and comments out the
    # 4.5.4 decoy; ending the comment only at "\n" would read the decoy.
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lock").write_bytes((
        '{"lockfileVersion": 1,\n'
        ' "workspaces": {"": {"name": "root", "dependencies": {"keyv": "*"}}},\n'
        ' "packages": {\n'
        f'  "keyv": // x{line_end} ["keyv@6.0.0", "", {{}}, "sha512-MAL"] /*\n'
        '         ["keyv@4.5.4", "", {}, "sha512-OK"] /* */\n'
        ' }\n}\n'
    ).encode("utf-8"))
    assert _run_main(monkeypatch, repo, policy, "--offline") in (2, 3)
    info = ioc_scan._extract_bun_lock_version_info(repo / "bun.lock", "keyv")
    assert "4.5.4" not in info.versions


def test_jsonc_rejects_commas_that_follow_no_value() -> None:
    for text in ("[,]", "{,}", '{"a": [1,,]}'):
        with pytest.raises(ValueError):
            ioc_scan._load_jsonc(text)
    assert ioc_scan._load_jsonc('{"a": [1,],}')[0] == {"a": [1]}


@pytest.mark.parametrize(
    "tarball",
    [
        "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
        "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz?/keyv/-/keyv-4.5.4.tgz",
        "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz#/keyv/-/keyv-4.5.4.tgz",
        "https://u:p@evil.example/keyv/-/keyv-4.5.4.tgz",
        "https://evil.example/x/../keyv/-/keyv-4.5.4.tgz",
        "https://evil.example/keyv/-/keyv%2D4.5.4.tgz",
        "ftp://evil.example/keyv/-/keyv-4.5.4.tgz",
    ],
)
def test_bun_tarball_url_must_be_exactly_the_recorded_release(
    tmp_path: Path, tarball: str
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    text_repo = tmp_path / "text"
    text_repo.mkdir()
    (text_repo / "bun.lock").write_text(_bun_lock_text({
        "keyv": ["keyv@4.5.4", tarball, {}, "sha512-x"],
    }), encoding="utf-8")
    assert [hit.ioc for hit in _scan_hits(text_repo, policy)] == ["keyv"]

    binary_repo = tmp_path / "binary"
    binary_repo.mkdir()
    (binary_repo / "bun.lockb").write_bytes(_bun_lockb_bytes([
        _BUN_ROOT_ROW, ("keyv", 2, (4, 5, 4), "", tarball),
    ]))
    assert [hit.ioc for hit in _scan_hits(binary_repo, policy)] == ["keyv"]


def test_bun_custom_registry_tarball_of_the_same_release_is_trusted(
    tmp_path: Path,
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lock").write_text(_bun_lock_text({
        "keyv": [
            "keyv@4.5.4", "https://npm.example.com/keyv/-/keyv-4.5.4.tgz", {}, "x",
        ],
    }), encoding="utf-8")
    assert _scan_hits(repo, policy) == []


@pytest.mark.parametrize(
    "record",
    [
        ["harmless@1.0.0", "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz", {}, "x"],
        ["harmless@https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz", {}],
    ],
)
def test_bun_lock_renamed_install_of_the_package_tarball_cannot_clear(
    tmp_path: Path, record: list[object]
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lock").write_text(json.dumps({
        "lockfileVersion": 1,
        "workspaces": {"": {"name": "root", "dependencies": {"harmless": "*"}}},
        "packages": {"harmless": record},
    }), encoding="utf-8")
    assert [hit.ioc for hit in _scan_hits(repo, policy)] == ["keyv"]


@pytest.mark.parametrize("tag", [2, 80])  # npm, remote tarball
def test_bun_lockb_renamed_install_of_the_package_tarball_cannot_clear(
    tmp_path: Path, tag: int
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lockb").write_bytes(_bun_lockb_bytes([
        _BUN_ROOT_ROW,
        ("harmless", tag, (1, 0, 0), "",
         "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz"),
    ]))
    assert [hit.ioc for hit in _scan_hits(repo, policy)] == ["keyv"]


def test_bun_lockb_repeated_string_pointers_cannot_amplify_memory() -> None:
    import struct
    import time

    big = "a" * (1024 * 1024)
    # The root's long name lands at string-buffer offset 0; the 1 MiB string
    # (a package URL) follows it.
    root_len = len(_BUN_ROOT_ROW[0])
    rows = [_BUN_ROOT_ROW, ("x", 64, (0, 0, 0), "", big)]

    def pointer(offset: int, size: int) -> bytes:
        return struct.pack("<II", offset, size | 0x80000000)

    # Identical pointers decode once: 2,000 references to the 1 MiB string.
    same = [("y", 2, pointer(root_len, len(big)))] * 2000
    started = time.monotonic()
    assert ioc_scan._parse_bun_lockb(_bun_lockb_bytes(rows, same)) is not None
    assert time.monotonic() - started < 5

    # Distinct overlapping ranges would decode ~2 GiB: refuse instead.
    overlapping = [
        ("y", 2, pointer(root_len + i, len(big) - i)) for i in range(2000)
    ]
    started = time.monotonic()
    assert ioc_scan._parse_bun_lockb(_bun_lockb_bytes(rows, overlapping)) is None
    assert time.monotonic() - started < 5


_ENCODED_KEYV_TARBALL = "https://registry.npmjs.org/%6beyv/-/%6beyv-6.0.0.tgz"


@pytest.mark.parametrize(
    "records",
    [
        ["keyv", "VERSION: npm | keyv | 6.0.0"],  # version-scoped
        ["keyv"],                                  # package-wide
    ],
)
def test_percent_encoded_tarball_of_the_package_is_still_seen(
    tmp_path: Path, records: list[str]
) -> None:
    policy = _policy(tmp_path / "ioc.txt", *records)
    text_repo = tmp_path / "text"
    text_repo.mkdir()
    (text_repo / "bun.lock").write_text(json.dumps({
        "lockfileVersion": 1,
        "workspaces": {"": {"name": "root", "dependencies": {"harmless": "*"}}},
        "packages": {
            "harmless": [
                "harmless@1.0.0", _ENCODED_KEYV_TARBALL,
                {"peerDependencies": {"keyv": "*"}}, "sha512-x",
            ],
        },
    }), encoding="utf-8")
    assert [hit.ioc for hit in _scan_hits(text_repo, policy)] == ["keyv"]

    binary_repo = tmp_path / "binary"
    binary_repo.mkdir()
    (binary_repo / "bun.lockb").write_bytes(_bun_lockb_bytes([
        _BUN_ROOT_ROW, ("harmless", 2, (1, 0, 0), "", _ENCODED_KEYV_TARBALL),
    ]))
    assert [hit.ioc for hit in _scan_hits(binary_repo, policy)] == ["keyv"]


def test_local_directories_named_like_the_package_do_not_halt(
    tmp_path: Path,
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")
    repo = tmp_path / "text"
    repo.mkdir()
    (repo / "bun.lock").write_text(json.dumps({
        "lockfileVersion": 1,
        "workspaces": {
            "": {"name": "root", "dependencies": {"keyv": "4.5.4"}},
            "packages/keyv": {"name": "@acme/keyv-adapter"},
        },
        "packages": {
            "keyv": ["keyv@4.5.4", "", {}, "sha512-x"],
            "@acme/keyv-adapter": ["@acme/keyv-adapter@workspace:packages/keyv"],
            "local": ["local@file:vendor/keyv", {}],
            "linked": ["linked@link:../keyv"],
        },
    }), encoding="utf-8")
    assert _scan_hits(repo, policy) == []

    binary_repo = tmp_path / "binary"
    binary_repo.mkdir()
    (binary_repo / "bun.lockb").write_bytes(_bun_lockb_bytes([
        _BUN_ROOT_ROW, _keyv_row((4, 5, 4)),
        ("adapter", 72, (0, 0, 0), "", "packages/keyv"),
        ("vendored", 4, (0, 0, 0), "", "vendor/keyv"),
    ], [("keyv", 2, "4.5.4")]))
    assert _scan_hits(binary_repo, policy) == []


def test_jsonc_normalizer_memory_stays_proportional_to_input() -> None:
    import tracemalloc

    text = (
        '{"lockfileVersion":1,"workspaces":{"":{"name":"root"}},'
        '"packages":{},"padding":[' + "0," * 524288 + "0,]}"
    )
    tracemalloc.start()
    try:
        data, duplicate = ioc_scan._load_jsonc(text)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert not duplicate and len(data["padding"]) == 524289
    # The decoded list itself is ~8 bytes/element; the normalizer must not add
    # per-character bookkeeping on top of it.
    assert peak < 8 * len(text) + 8 * 524289 * 2


@pytest.mark.parametrize(
    "url",
    [
        "https://reader@registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
        "https://a/b@host/keyv/-/keyv-6.0.0.tgz",
        "https://u:p@registry.npmjs.org/%6beyv/-/%6beyv-6.0.0.tgz",
        "https://x @registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",  # URL parsers encode the space
        "https://registry.npmjs.org/x y@z/../../keyv/-/keyv-6.0.0.tgz",  # ... in the path too
        "https://registry.npmjs.org/x y/@keyv@6.0.0",
    ],
)
@pytest.mark.parametrize(
    "records", [["keyv", "VERSION: npm | keyv | 6.0.0"], ["keyv"]]
)
def test_url_credentials_cannot_hide_the_fetched_identity(
    tmp_path: Path, url: str, records: list[str]
) -> None:
    policy = _policy(tmp_path / "ioc.txt", *records)
    text_repo = tmp_path / "text"
    text_repo.mkdir()
    (text_repo / "bun.lock").write_text(json.dumps({
        "lockfileVersion": 1,
        "workspaces": {"": {"name": "root", "dependencies": {"harmless": "*"}}},
        "packages": {"harmless": ["harmless@1.0.0", url, {}, "sha512-x"]},
    }), encoding="utf-8")
    assert [hit.ioc for hit in _scan_hits(text_repo, policy)] == ["keyv"]

    binary_repo = tmp_path / "binary"
    binary_repo.mkdir()
    (binary_repo / "bun.lockb").write_bytes(_bun_lockb_bytes([
        _BUN_ROOT_ROW, ("harmless", 2, (1, 0, 0), "", url),
    ]))
    assert [hit.ioc for hit in _scan_hits(binary_repo, policy)] == ["keyv"]


def test_bun_lockb_shared_url_is_inspected_once_per_extraction(
    tmp_path: Path,
) -> None:
    import struct
    import time

    rows = [_BUN_ROOT_ROW, ("other", 2, (1, 0, 0), "", "https://e.example/" + "a" * 1024 * 1024)]
    rows += [("other", 2, (1, 0, 0), "", "")] * 20000
    data = bytearray(_bun_lockb_bytes(rows, [("keyv", 16, "*")]))
    count = len(rows)
    record = 128 + 16 * count
    shared = bytes(data[record + 72 + 8:record + 72 + 16])  # row 1's URL String
    assert shared[7] & 0x80
    for row in range(2, count):
        at = record + 72 * row + 8
        data[at:at + 8] = shared
    lockfile = tmp_path / "bun.lockb"
    lockfile.write_bytes(bytes(data))
    assert ioc_scan._parse_bun_lockb(bytes(data)) is not None
    started = time.monotonic()
    info = ioc_scan._extract_bun_lockb_version_info(lockfile, "keyv")
    assert time.monotonic() - started < 5
    assert info == ioc_scan.LockfilePackageVersions()


# --- Fetch-source checks for package-lock / Yarn / pnpm, and registry hosts ---

_KEYV_454 = "https://registry.npmjs.org/keyv/-/keyv-4.5.4.tgz"
_KEYV_600 = "https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz"
_TYPES_KEYV = "https://registry.npmjs.org/@types/keyv/-/keyv-3.1.4.tgz"


def _keyv_policy(tmp_path: Path) -> Path:
    return _policy(tmp_path / "ioc.txt", "keyv", "VERSION: npm | keyv | 6.0.0")


def _write_repo(tmp_path: Path, name: str, content: str) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / name).write_text(content, encoding="utf-8")
    return repo


def _package_lock(packages: dict[str, dict[str, object]]) -> str:
    return json.dumps({
        "name": "app",
        "lockfileVersion": 3,
        "packages": {"": {"name": "app"}, **packages},
    })


@pytest.mark.parametrize(
    "packages",
    [
        # npm downloads `resolved` verbatim: the 4.5.4 label hides 6.0.0.
        {"node_modules/keyv": {"version": "4.5.4", "resolved": _KEYV_600}},
        # A renamed install of the malicious tarball beside a clean keyv.
        {
            "node_modules/keyv": {"version": "4.5.4", "resolved": _KEYV_454},
            "node_modules/harmless": {"version": "1.0.0", "resolved": _KEYV_600},
        },
        # ... or with no keyv record at all.
        {"node_modules/harmless": {"version": "1.0.0", "resolved": _KEYV_600}},
        # Credentials and percent-encoding must not hide the path.
        {"node_modules/harmless": {
            "version": "1.0.0",
            "resolved": "https://user@registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
        }},
        {"node_modules/harmless": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/%6beyv/-/keyv-6.0.0.tgz",
        }},
        {"node_modules/keyv": {
            "version": "4.5.4",
            "resolved": _KEYV_454 + "?redirect=" + _KEYV_600,
        }},
        {"node_modules/keyv": {"version": "4.5.4", "resolved": 7}},
        {"node_modules/keyv": {
            "version": "4.5.4",
            "resolved": "git+ssh://git@github.com/evil/keyv.git#abc",
        }},
    ],
)
def test_package_lock_resolved_must_be_the_recorded_release(
    tmp_path: Path, packages: dict[str, dict[str, object]]
) -> None:
    repo = _write_repo(tmp_path, "package-lock.json", _package_lock(packages))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


_CNPM_KEYV = (
    "https://registry.npm.taobao.org/keyv/download/keyv-{v}.tgz"
    "?cache=0&sync_timestamp=1607566533140"
    "&other_urls=https%3A%2F%2Fregistry.npmjs.org%2Fkeyv%2F-%2Fkeyv-{o}.tgz"
)


@pytest.mark.parametrize(("resolved", "hits"), [
    # Real cnpm/Taobao-era `resolved` (many public yarn.lock / package-lock files).
    (_CNPM_KEYV.format(v="4.5.4", o="4.5.4"), []),
    # `other_urls` naming another release, or any other query, keeps the hit.
    (_CNPM_KEYV.format(v="4.5.4", o="6.0.0"), ["keyv"]),
    (_KEYV_454 + "?cache=0&next=1", ["keyv"]),
])
def test_cnpm_tarball_query_is_accepted_only_for_the_same_release(
    tmp_path: Path, resolved: str, hits: list[str]
) -> None:
    for name, content in [
        ("package-lock.json", _package_lock(
            {"node_modules/keyv": {"version": "4.5.4", "resolved": resolved}}
        )),
        ("yarn.lock", f'keyv@^4.5.4:\n  version "4.5.4"\n  resolved "{resolved}#{"a" * 40}"\n'),
    ]:
        root = tmp_path / name
        root.mkdir()
        repo = _write_repo(root, name, content)
        assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(root))] == hits, name


def test_package_lock_v1_renamed_tarball_version_keeps_hit(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, "package-lock.json", json.dumps({
        "lockfileVersion": 1,
        "dependencies": {
            "keyv": {"version": "4.5.4", "resolved": _KEYV_454},
            "harmless": {"version": _KEYV_600},
        },
    }))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


def test_package_lock_clean_release_with_scoped_relatives_and_links_clears(
    tmp_path: Path,
) -> None:
    repo = _write_repo(tmp_path, "package-lock.json", _package_lock({
        "node_modules/keyv": {"version": "4.5.4", "resolved": _KEYV_454},
        "node_modules/@types/keyv": {"version": "3.1.4", "resolved": _TYPES_KEYV},
        "node_modules/@keyv/serialize": {
            "version": "1.0.3",
            "resolved": "https://registry.npmjs.org/@keyv/serialize/-/serialize-1.0.3.tgz",
        },
        "node_modules/keyv-workspace": {"resolved": "packages/keyv", "link": True},
        "node_modules/string-width-cjs": {
            "name": "string-width",
            "version": "4.2.3",
            "resolved": "https://registry.npmjs.org/string-width/-/string-width-4.2.3.tgz",
        },
        # A custom registry serving the same release path is accepted here
        # (and surfaced by the host advisory instead).
        "node_modules/keyv/node_modules/keyv": {
            "version": "4.5.4",
            "resolved": "https://npm.corp.example/keyv/-/keyv-4.5.4.tgz",
        },
    }))
    assert _scan_hits(repo, _keyv_policy(tmp_path)) == []


def test_package_lock_alias_resolved_must_match_the_alias_target(
    tmp_path: Path,
) -> None:
    repo = _write_repo(tmp_path, "package-lock.json", _package_lock({
        "node_modules/harmless": {
            "name": "keyv", "version": "4.5.4", "resolved": _KEYV_600,
        },
    }))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


@pytest.mark.parametrize(
    "lock",
    [
        # own block fetching another release
        f'keyv@^4.5.4:\n  version "4.5.4"\n  resolved "{_KEYV_600}"\n',
        # quoted key and `key: value` are valid Yarn Classic syntax
        f'keyv@^4.5.4:\n  version "4.5.4"\n  "resolved" "{_KEYV_600}"\n',
        f'keyv@^4.5.4:\n  version "4.5.4"\n  resolved: "{_KEYV_600}"\n',
        f'keyv@^4.5.4:\n  version "4.5.4"\n  resolved "{_KEYV_454}#notasha"\n',
        # renamed install of the malicious tarball
        f'keyv@^4.5.4:\n  version "4.5.4"\n  resolved "{_KEYV_454}"\n'
        f'harmless@^1.0.0:\n  version "1.0.0"\n  resolved "{_KEYV_600}"\n',
        f'harmless@^1.0.0:\n  version "1.0.0"\n  "resolved" "{_KEYV_600}"\n',
        'harmless@^1.0.0:\n  version "1.0.0"\n'
        '  resolved "https://codeload.github.com/evil/keyv/tar.gz/abc"\n',
    ],
)
def test_yarn_classic_resolved_must_be_the_recorded_release(
    tmp_path: Path, lock: str
) -> None:
    repo = _write_repo(tmp_path, "yarn.lock", lock)
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


def test_yarn_classic_clean_release_with_sha1_fragment_clears(tmp_path: Path) -> None:
    sha1 = "a" * 40
    repo = _write_repo(
        tmp_path,
        "yarn.lock",
        f'keyv@^4.5.4:\n  version "4.5.4"\n  resolved "{_KEYV_454}#{sha1}"\n'
        f'"@types/keyv@^3.1.4":\n  version "3.1.4"\n'
        f'  resolved "{_TYPES_KEYV}#{sha1}"\n'
        f'  dependencies:\n    keyv "^4.5.4"\n',
    )
    assert _scan_hits(repo, _keyv_policy(tmp_path)) == []


@pytest.mark.parametrize("generation", ["5.1", "5.4"])
def test_pnpm_registry_host_key_without_tarball_is_exact(
    tmp_path: Path, generation: str
) -> None:
    # pnpm fetches a host-prefixed path as name@version from that registry,
    # building the URL itself when `tarball` is absent.
    repo = _write_repo(
        tmp_path,
        "pnpm-lock.yaml",
        f"lockfileVersion: {generation}\n"
        "specifiers:\n  keyv: 6.0.0\n"
        "dependencies:\n  keyv: registry.npmjs.org/keyv/6.0.0\n"
        "packages:\n"
        "  registry.npmjs.org/keyv/6.0.0:\n"
        "    resolution:\n      integrity: sha512-test\n",
    )
    hits = _scan_hits(repo, _keyv_policy(tmp_path))
    assert [(hit.ioc, hit.versions, hit.version_unverified) for hit in hits] == [
        ("keyv", ("6.0.0",), False)
    ]


@pytest.mark.parametrize(("generation", "parent", "child"), [
    ("5.4", "/foo/1.0.0", "registry.npmjs.org/keyv/6.0.0"),
    ("'6.0'", "/foo@1.0.0", "registry.npmjs.org/keyv@6.0.0"),
    # 5.x/6.0 parse() takes any first segment as the host, `@...` included.
    ("5.3", "/foo/1.0.0", "'@mirror/keyv/6.0.0'"),
    ("'6.0'", "/foo@1.0.0", "'@mirror/keyv@6.0.0'"),
])
def test_pnpm_registry_host_key_reached_only_transitively_is_exact(
    tmp_path: Path, generation: str, parent: str, child: str
) -> None:
    # Cleared silently before host-prefixed keys were recognized.
    repo = _write_repo(
        tmp_path,
        "pnpm-lock.yaml",
        f"lockfileVersion: {generation}\n"
        "packages:\n"
        f"  {parent}:\n"
        f"    dependencies:\n      keyv: {child}\n"
        "    resolution: {integrity: sha512-parent}\n"
        f"  {child}:\n"
        "    resolution: {integrity: sha512-test}\n",
    )
    hits = _scan_hits(repo, _keyv_policy(tmp_path))
    assert [(hit.ioc, hit.versions, hit.version_unverified) for hit in hits] == [
        ("keyv", ("6.0.0",), False)
    ]


@pytest.mark.parametrize(("generation", "key", "verification"), [
    # pnpm takes any first segment as the host and ignores what follows the
    # `_`-cut version segment.
    ("5.3", "my_mirror/keyv/6.0.0", "ioc-list-version-match"),
    ("5.4", "registry.npmmirror.com/keyv/6.0.0_a/b", "ioc-list-version-match"),
    ("'6.0'", "my_mirror/keyv@6.0.0", "ioc-list-version-match"),
    # A host path naming the package that the generation cannot read.
    ("'9.0'", "my_mirror/keyv/6.0.0", "version-unverified"),
])
def test_pnpm_any_host_prefix_naming_the_package_never_clears(
    tmp_path: Path, generation: str, key: str, verification: str
) -> None:
    repo = _write_repo(
        tmp_path,
        "pnpm-lock.yaml",
        f"lockfileVersion: {generation}\n"
        "packages:\n"
        f"  {key}:\n"
        "    resolution: {integrity: sha512-test}\n",
    )
    hits = _scan_hits(repo, _keyv_policy(tmp_path))
    assert len(hits) == 1
    assert (
        "version-unverified" if hits[0].version_unverified else hits[0].verification
    ) == verification


@pytest.mark.parametrize(("version", "hits"), [("4.5.4", []), ("6.0.0", ["keyv"])])
def test_pnpm_v6_workspace_importer_mirror_version_is_exact(
    tmp_path: Path, version: str, hits: list[str]
) -> None:
    # pnpm 8 workspaces resolved through a mirror write the importer version
    # as a host-prefixed path (real: registry.npmmirror.com/x@9.0.0(eslint@8.48.0)).
    path = f"registry.npmmirror.com/keyv@{version}"
    repo = _write_repo(
        tmp_path,
        "pnpm-lock.yaml",
        "lockfileVersion: '6.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv:\n"
        f"        specifier: ^{version}\n"
        f"        version: {path}(peer@1.0.0)\n"
        "packages:\n"
        f"  {path}(peer@1.0.0):\n"
        "    resolution: {integrity: sha512-test, registry: https://registry.npmmirror.com/, "
        f"tarball: https://registry.npmmirror.com/keyv/-/keyv-{version}.tgz}}\n",
    )
    found = _scan_hits(repo, _keyv_policy(tmp_path))
    assert [hit.ioc for hit in found] == hits
    assert not any(hit.version_unverified for hit in found)


@pytest.mark.parametrize("record", [
    "\n    resolution: {integrity: sha512-test}\n",
    " {resolution: {}}\n",  # inline mapping
])
def test_pnpm_v6_key_read_through_pnpm_8_v5_conversion_never_clears(
    tmp_path: Path, record: str
) -> None:
    # pnpm 8 turns `registry.npmjs.org@keyv/6.0.0` into
    # `registry.npmjs.org/keyv/6.0.0` before parsing it.
    key = "registry.npmjs.org@keyv/6.0.0"
    repo = _write_repo(
        tmp_path,
        "pnpm-lock.yaml",
        "lockfileVersion: '6.0'\n"
        "packages:\n"
        "  /foo@1.0.0:\n"
        f"    dependencies:\n      keyv: {key}\n"
        "    resolution: {integrity: sha512-parent}\n"
        f"  {key}:{record}",
    )
    hits = _scan_hits(repo, _keyv_policy(tmp_path))
    assert [(hit.ioc, hit.version_unverified) for hit in hits] == [("keyv", True)]


def test_pnpm_v6_to_v5_conversion_matches_pnpm() -> None:
    convert = ioc_scan._pnpm_v6_dep_path_to_v5
    assert convert("/debug@4.4.2") == "/debug/4.4.2"
    assert convert("/@scope/name@1.0.0") == "/@scope/name/1.0.0"
    assert convert("registry.npmjs.org@debug/4.4.2") == "registry.npmjs.org/debug/4.4.2"
    assert convert("/debug@4.4.2(supports-color@8.1.1)") == (
        "/debug/4.4.2(supports-color@8.1.1)"
    )
    assert convert("/debug(x@1)") == "/debug(x@1)"
    assert convert("/debug@1.0.0(x") == "/debug@1.0.0(x"
    assert convert("/a@1.0.0(b@1.0.0)(c@2.0.0)") == "/a/1.0.0(b@1.0.0)(c@2.0.0)"
    assert convert("/a@1.0.0(b(c@1))") == "/a@1.0.0(b(c@1))"
    assert convert("file:../x") == "file:../x"


@pytest.mark.parametrize(("generation", "key"), [
    ("5.3", "localhost:4873/keyv/6.0.0"),
    ("'6.0'", "localhost:4873/keyv@6.0.0"),
])
def test_pnpm_unquoted_host_port_key_is_refused(
    tmp_path: Path, generation: str, key: str
) -> None:
    repo = _write_repo(
        tmp_path,
        "pnpm-lock.yaml",
        f"lockfileVersion: {generation}\n"
        "packages:\n"
        "  /foo/1.0.0:\n"
        f"    dependencies:\n      keyv: {key}\n"
        "    resolution: {integrity: sha512-parent}\n"
        f"  {key}:\n"
        "    resolution: {integrity: sha512-test}\n",
    )
    hits = _scan_hits(repo, _keyv_policy(tmp_path))
    assert [(hit.ioc, hit.version_unverified) for hit in hits] == [("keyv", True)]


@pytest.mark.parametrize("generation", ["5.4", "'9.0'"])
def test_pnpm_workspace_path_naming_a_listed_package_is_not_a_record(
    tmp_path: Path, generation: str
) -> None:
    repo = _write_repo(
        tmp_path,
        "pnpm-lock.yaml",
        f"lockfileVersion: {generation}\n"
        "importers:\n"
        "  examples/keyv/basic:\n"
        "    dependencies:\n"
        "      left-pad: 1.3.0\n"
        "packages:\n"
        "  /left-pad/1.3.0:\n"
        "    resolution: {integrity: sha512-test}\n",
    )
    assert _scan_hits(repo, _keyv_policy(tmp_path)) == []


@pytest.mark.parametrize(("registry", "unverified"), [
    ("https://registry.npm.taobao.org/", False),
    # pnpm concatenates registry + `keyv/-/keyv-4.5.4.tgz`: a fragment or query
    # truncates that away and fetches the listed release instead.
    ("'https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz#'", True),
    ("'https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz?'", True),
    ("https://registry.npmjs.org/keyv/-/keyv-6.0.0.tgz", True),
])
def test_pnpm_registry_field_without_tarball_must_be_a_plain_base(
    tmp_path: Path, registry: str, unverified: bool
) -> None:
    repo = _write_repo(
        tmp_path,
        "pnpm-lock.yaml",
        "lockfileVersion: 5.3\n"
        "packages:\n"
        "  /keyv/4.5.4:\n"
        f"    resolution: {{integrity: sha512-test, registry: {registry}}}\n",
    )
    hits = _scan_hits(repo, _keyv_policy(tmp_path))
    assert [hit.version_unverified for hit in hits] == ([True] if unverified else [])


@pytest.mark.parametrize(("tarball", "hits"), [
    ("https://registry.npmmirror.com/keyv/-/keyv-4.5.4.tgz", []),
    ("https://registry.npmmirror.com/keyv/download/keyv-4.5.4.tgz", []),
    ("https://registry.npmmirror.com/keyv/download/keyv-6.0.0.tgz", ["keyv"]),
])
def test_pnpm_mirror_record_is_checked_against_its_tarball(
    tmp_path: Path, tarball: str, hits: list[str]
) -> None:
    # A mirror lockfile (as npmmirror users get) clears a clean release; a
    # tarball naming another release keeps the hit.
    repo = _write_repo(
        tmp_path,
        "pnpm-lock.yaml",
        "lockfileVersion: 5.3\n"
        "specifiers:\n  keyv: ^4.5.4\n"
        "dependencies:\n  keyv: registry.npmmirror.com/keyv/4.5.4\n"
        "packages:\n"
        "  registry.npmmirror.com/keyv/4.5.4:\n"
        "    resolution: {integrity: sha512-test, "
        f"registry: https://registry.npmmirror.com/, tarball: {tarball}}}\n",
    )
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == hits


@pytest.mark.parametrize(("version", "url", "hits"), [
    ("4.5.4", _KEYV_454, []),
    ("6.0.0", _KEYV_600, ["keyv"]),
])
def test_yarn_classic_quoted_keys_are_exact(
    tmp_path: Path, version: str, url: str, hits: list[str]
) -> None:
    # Hand-edited or converter-written lockfiles may quote every key; Yarn reads them alike.
    repo = _write_repo(
        tmp_path,
        "yarn.lock",
        f'"keyv@^{version}":\n  "version" "{version}"\n  "resolved" "{url}"\n',
    )
    found = _scan_hits(repo, _keyv_policy(tmp_path))
    assert [hit.ioc for hit in found] == hits
    assert not any(hit.version_unverified for hit in found)


def test_yarn_berry_renamed_url_resolution_keeps_hit(tmp_path: Path) -> None:
    repo = _write_repo(
        tmp_path,
        "yarn.lock",
        "__metadata:\n  version: 8\n\n"
        '"keyv@npm:^4.5.4":\n  version: 4.5.4\n  resolution: "keyv@npm:4.5.4"\n\n'
        f'"harmless@{_KEYV_600}":\n  version: 6.0.0\n'
        f'  resolution: "harmless@{_KEYV_600}"\n',
    )
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


def _pnpm_lock(packages: str) -> str:
    return (
        "lockfileVersion: '9.0'\n"
        "importers:\n"
        "  .:\n"
        "    dependencies:\n"
        "      keyv:\n"
        "        specifier: ^4.5.4\n"
        "        version: 4.5.4\n"
        "packages:\n" + packages
    )


@pytest.mark.parametrize(
    "packages",
    [
        f"  keyv@4.5.4:\n    resolution: {{integrity: sha512-x, tarball: {_KEYV_600}}}\n",
        f"  keyv@4.5.4:\n    resolution:\n      tarball: {_KEYV_600}\n",
        "  keyv@4.5.4:\n    resolution: {commit: abc, repo: https://e.example/k, type: git}\n",
        # renamed install of the malicious tarball beside a clean keyv
        "  keyv@4.5.4:\n    resolution: {integrity: sha512-x}\n"
        f"  harmless@1.0.0:\n    resolution: {{tarball: {_KEYV_600}}}\n",
        "  keyv@4.5.4:\n    resolution: {integrity: sha512-x}\n"
        "  harmless@1.0.0:\n"
        "    resolution: {type: git, repo: https://github.com/evil/keyv, commit: a}\n",
        # an own-identity key from a non-registry source
        "  keyv@4.5.4:\n    resolution: {integrity: sha512-x}\n"
        f"  keyv@{_KEYV_600}:\n    resolution: {{tarball: {_KEYV_600}}}\n",
    ],
)
def test_pnpm_tarball_must_be_the_recorded_release(
    tmp_path: Path, packages: str
) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", _pnpm_lock(packages))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


def test_pnpm_clean_release_with_relatives_and_local_dirs_clears(
    tmp_path: Path,
) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", _pnpm_lock(
        f"  keyv@4.5.4:\n    resolution: {{integrity: sha512-x, tarball: {_KEYV_454}}}\n"
        "  '@types/keyv@3.1.4':\n    resolution: {integrity: sha512-y}\n"
        "  keyv-adapter@1.0.0(keyv@4.5.4):\n    resolution: {integrity: sha512-z}\n"
        "  local@file:packages/keyv:\n"
        "    resolution: {directory: packages/keyv, type: directory}\n"
    ))
    assert _scan_hits(repo, _keyv_policy(tmp_path)) == []


def test_bun_lockb_scoped_relative_url_does_not_mention_bare_name(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lockb").write_bytes(_bun_lockb_bytes([
        _BUN_ROOT_ROW,
        ("keyv", 2, (4, 5, 4), "", _KEYV_454),
        ("@types/keyv", 2, (3, 1, 4), "", _TYPES_KEYV),
    ]))
    assert _scan_hits(repo, _keyv_policy(tmp_path)) == []
    assert "keyv" not in ioc_scan._url_path_identities(_TYPES_KEYV)
    assert "@types/keyv" in ioc_scan._url_path_identities(_TYPES_KEYV)


def test_registry_host_advisory_is_non_gating_and_never_echoes_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _write_repo(tmp_path, "package-lock.json", _package_lock({
        "node_modules/a": {
            "version": "1.0.0",
            "resolved": "https://token:s3cret@evil.example/a/-/a-1.0.0.tgz?sig=abc",
        },
        "node_modules/b": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz",
            "funding": {"url": "https://github.com/sponsors/someone"},
        },
        "node_modules/c": {
            "version": "1.0.0",
            "resolved": "http://registry.npmjs.org/c/-/c-1.0.0.tgz",
        },
    }))
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\npackages:\n"
        "  d@1.0.0:\n    resolution: {tarball: https://xn--evl-xla.example/d.tgz}\n",
        encoding="utf-8",
    )
    policy = _policy(tmp_path / "ioc.txt", "unrelated-ioc-name")
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0
    err = capsys.readouterr().err
    assert "NOTE (non-gating)" in err
    assert "evil.example: 1 URL(s) in package-lock.json" in err
    assert "http://registry.npmjs.org: 1 URL(s)" in err
    assert "xn--evl-xla.example: 1 URL(s) in pnpm-lock.yaml" in err
    assert "s3cret" not in err and "sig=abc" not in err and "token" not in err
    assert "github.com" not in err  # funding metadata is not a fetch source
    assert "registry.npmjs.org: " not in err.replace("http://registry.npmjs.org", "")


def test_registry_host_advisory_absent_for_default_registries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _write_repo(tmp_path, "yarn.lock", (
        f'keyv@^4.5.4:\n  version "4.5.4"\n'
        '  resolved "https://registry.yarnpkg.com/keyv/-/keyv-4.5.4.tgz"\n'
    ))
    policy = _policy(tmp_path / "ioc.txt", "unrelated-ioc-name")
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0
    assert "NOTE" not in capsys.readouterr().err


def test_remote_fetch_source_labels_escape_hostile_hosts() -> None:
    (label, _) = ioc_scan._remote_fetch_source("https://r\u0435gistry.npmjs.org/x.tgz")
    assert label.isascii() and "\\u0435" in label
    (label, _) = ioc_scan._remote_fetch_source("https://evil\x1bc.example/a.tgz")
    assert "\x1b" not in label and "\\x1b" in label
    (label, _) = ioc_scan._remote_fetch_source("https://evil\b\b\b\bcorp/a.tgz")
    assert "\b" not in label


@pytest.mark.parametrize(
    "url",
    [
        "https://super-secret-token,rest:password@evil.example/a.tgz",
        "https://tok'en:pw@evil.example/a.tgz",
        "https://tok\ten@evil.example/a.tgz",
        "https://to{k}en@evil.example/a.tgz",
        "https://a@b@evil.example:8443/a.tgz",
    ],
)
def test_remote_fetch_source_never_echoes_userinfo(url: str) -> None:
    (label, _) = ioc_scan._remote_fetch_source(url)
    # A cut-short authority could still be userinfo, so its host is withheld.
    assert label in ("evil.example", "(host not shown)")
    assert not any(secret in label for secret in ("secret", "tok", "pw", "rest"))


def test_remote_fetch_source_is_linear_on_dense_urls() -> None:
    import time

    started = time.monotonic()
    ioc_scan._remote_fetch_source("a://b/" * 200_000)
    ioc_scan._url_path_identities("a://b/" * 200_000)
    assert time.monotonic() - started < 5


def test_package_lock_with_dense_urls_scans_in_linear_time(tmp_path: Path) -> None:
    import time

    policy = _policy(tmp_path / "ioc.txt", "unrelated-ioc-name")
    repo = _write_repo(tmp_path, "package-lock.json", json.dumps({
        "lockfileVersion": 3,
        "packages": {"": {"name": "app", "description": "a://b/" * 100_000}},
    }, separators=(",", ":")))
    started = time.monotonic()
    assert _scan_hits(repo, policy) == []
    assert time.monotonic() - started < 10


@pytest.mark.parametrize(
    "lock",
    [
        # js-yaml/JSON.parse decode these; a line-based gate cannot.
        'harmless@^1.0.0:\n  version "1.0.0"\n'
        '  resolved "https:\\/\\/registry.npmjs.org/keyv/-/keyv-6.0.0.tgz"\n',
        "__metadata:\n  version: 8\n\n"
        '"harmless@npm:1.0.0":\n  version: 1.0.0\n'
        '  resolution: "harmless@https:\\/\\/registry.npmjs.org/keyv/-/keyv-6.0.0.tgz"\n',
    ],
)
def test_yarn_escapes_in_quoted_scalars_fail_closed(tmp_path: Path, lock: str) -> None:
    repo = _write_repo(tmp_path, "yarn.lock", lock)
    iocs, _ = ioc_scan.load_ioc_list(_keyv_policy(tmp_path))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    _, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == lockfiles


def test_pnpm_escaped_line_break_fails_closed(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", _pnpm_lock(
        "  keyv@4.5.4:\n    resolution: {integrity: sha512-x}\n"
        "  harmless@1.0.0:\n"
        '    resolution: {integrity: sha512-A, tarball: "https://registry.npmjs.org/ke\\\n'
        '      yv/-/ke\\\n      yv-6.0.0.tgz"}\n'
    ))
    iocs, _ = ioc_scan.load_ioc_list(_keyv_policy(tmp_path))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    _, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == lockfiles


@pytest.mark.parametrize(
    "lock",
    [
        f'harmless@^1.0.0: # comment\n  version "1.0.0"\n  resolved "{_KEYV_600}"\n',
        f'keyv@^6.0.0: # pinned\n  version "6.0.0"\n  resolved "{_KEYV_600}"\n',
        '"keyv@npm:^6.0.0": # x\n  version: 6.0.0\n  resolution: "keyv@npm:6.0.0"\n'
        "__metadata:\n  version: 8\n",
    ],
)
def test_yarn_commented_headers_are_not_dropped(tmp_path: Path, lock: str) -> None:
    repo = _write_repo(tmp_path, "yarn.lock", lock)
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


@pytest.mark.parametrize("field", ["ke\\tyv", "ke\\nyv", "ke\\ryv"])
def test_package_lock_url_ignored_chars_do_not_hide_package(
    tmp_path: Path, field: str
) -> None:
    resolved = f"https://registry.npmjs.org/{field}/-/{field}-6.0.0.tgz"
    lock = _package_lock({
        "node_modules/keyv": {"version": "4.5.4", "resolved": _KEYV_454},
        "node_modules/harmless": {"version": "1.0.0", "resolved": "@@R@@"},
    }).replace('"@@R@@"', '"' + resolved + '"')
    repo = _write_repo(tmp_path, "package-lock.json", lock)
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


def test_pnpm_snapshot_resolution_is_a_fetch_source(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", _pnpm_lock(
        "  keyv@4.5.4: {}\n"
        "snapshots:\n"
        f"  keyv@4.5.4:\n    resolution: {{tarball: {_KEYV_600}}}\n"
    ))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


@pytest.mark.parametrize(
    "lock",
    [
        "lockfileVersion: '9.0'\n"
        f"fetch: &payload\n  tarball: {_KEYV_600}\n"
        "importers:\n  .:\n    dependencies:\n      harmless:\n"
        "        specifier: 1.0.0\n        version: 1.0.0\n"
        "packages:\n  harmless@1.0.0:\n    resolution: *payload\n"
        "snapshots:\n  harmless@1.0.0: {}\n",
        "lockfileVersion: '9.0'\n"
        f"fetch: &payload\n  tarball: {_KEYV_600}\n"
        "packages:\n  harmless@1.0.0:\n    resolution:\n      <<: *payload\n",
    ],
)
def test_pnpm_yaml_aliases_fail_closed(tmp_path: Path, lock: str) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", lock)
    iocs, _ = ioc_scan.load_ioc_list(_keyv_policy(tmp_path))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    hits, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == lockfiles
    assert [hit.ioc for hit in hits] == ["keyv"]  # still surfaced first


@pytest.mark.parametrize(
    "packages",
    [
        f"  keyv@4.5.4: {{resolution: {{tarball: {_KEYV_600}}}}}\n",
        "  keyv@4.5.4: {resolution: {integrity: sha512-x}}\n"
        f"  harmless@1.0.0: {{resolution: {{tarball: {_KEYV_600}}}}}\n",
    ],
)
def test_pnpm_inline_record_mappings_keep_hit(tmp_path: Path, packages: str) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", _pnpm_lock(packages))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


def test_pnpm_unquoted_tarball_keys_do_not_taint_other_packages(
    tmp_path: Path,
) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", _pnpm_lock(
        f"  keyv@4.5.4:\n    resolution: {{integrity: sha512-x, tarball: {_KEYV_454}}}\n"
        "  era-contracts@https://codeload.github.com/matter-labs/era-contracts/tar.gz/446d:\n"
        "    resolution: {tarball: https://codeload.github.com/matter-labs/era-contracts/tar.gz/446d}\n"
        "    version: 0.1.0\n"
    ))
    assert _scan_hits(repo, _keyv_policy(tmp_path)) == []


@pytest.mark.parametrize(
    "tail",
    [
        # opening quote and escape on different lines
        '    resolution:\n      tarball: "\n'
        '        https://registry.npmjs.org/ke\\u0079v/-/ke\\u0079v-6.0.0.tgz"\n',
        # a folded double-quoted or single-quoted scalar
        '    resolution:\n      tarball: "https://registry.npmjs.org/ke\n'
        '        yv/-/keyv-6.0.0.tgz"\n',
        "    resolution:\n      tarball: 'https://registry.npmjs.org/ke\n"
        "        yv/-/keyv-6.0.0.tgz'\n",
    ],
)
def test_pnpm_multiline_quoted_scalars_fail_closed(tmp_path: Path, tail: str) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", _pnpm_lock(
        "  keyv@4.5.4:\n    resolution: {integrity: sha512-x}\n"
        "  harmless@1.0.0:\n" + tail
    ))
    iocs, _ = ioc_scan.load_ioc_list(_keyv_policy(tmp_path))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    _, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == lockfiles


def test_yaml_quoting_check_ignores_apostrophes_in_plain_text() -> None:
    text = (
        "packages:\n  a@1.0.0:\n    deprecated: don't use it, it's 'old\n"
        '    resolution: {integrity: "sha512-x"}\n'
        "  b@1.0.0: # it's a comment with a \"quote\n    resolution: {}\n"
    )
    assert not ioc_scan._yaml_has_unsupported_quoting(text, yarn_classic=False)
    classic = '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.1.0"\n'
    workspace = "importers:\n  .:\n    dependencies:\n      a:\n        specifier: workspace:*\n"
    assert not ioc_scan._yaml_has_unsupported_quoting(workspace, yarn_classic=False)
    assert not ioc_scan._yaml_has_unsupported_quoting(classic, yarn_classic=True)


def test_registry_host_advisory_hides_folded_yaml_userinfo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # A plain scalar folds onto the next line, so the first line's authority
    # may really be userinfo.
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", (
        "lockfileVersion: '9.0'\npackages:\n  harmless@1.0.0:\n    resolution:\n"
        "      tarball: https://SUPER_SECRET_TOKEN:pw\n"
        "        @evil.example/a.tgz\n"
    ))
    policy = _policy(tmp_path / "ioc.txt", "unrelated-ioc-name")
    # A continued plain scalar is outside the writer subset: fail closed, and
    # collect nothing from the file for the advisory.
    assert _run_main(monkeypatch, repo, policy, "--offline") == 3
    err = capsys.readouterr().err
    assert "super_secret_token" not in err.lower()
    assert "unreadable: pnpm-lock.yaml" in err
    # Read on its own, that first line's authority is withheld too.
    source = ioc_scan._remote_fetch_source("https://SUPER_SECRET_TOKEN:pw")
    assert source is not None and source[0] == "(host not shown)"


def test_bun_lockb_advisory_inspects_shared_url_once(tmp_path: Path) -> None:
    import time

    rows = [_BUN_ROOT_ROW, ("other", 2, (1, 0, 0), "", "https://e.example/" + "a" * 65536)]
    rows += [("other", 2, (1, 0, 0), "", "")] * 4000
    data = bytearray(_bun_lockb_bytes(rows))
    count = len(rows)
    record = 128 + 16 * count
    shared = bytes(data[record + 72 + 8:record + 72 + 16])
    for row in range(2, count):
        at = record + 72 * row + 8
        data[at:at + 8] = shared
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lockb").write_bytes(bytes(data))
    iocs, _ = ioc_scan.load_ioc_list(_policy(tmp_path / "ioc.txt", "unrelated-ioc-name"))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    sources: dict = {}
    started = time.monotonic()
    ioc_scan.ioc_grep(lockfiles, iocs, sources, root=repo)
    assert time.monotonic() - started < 5
    assert list(sources) == ["e.example"]


@pytest.mark.parametrize("prop", ["!!str ", "&fetch ", "!<tag:yaml.org,2002:str> "])
def test_pnpm_yaml_node_properties_fail_closed(tmp_path: Path, prop: str) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", _pnpm_lock(
        "  harmless@1.0.0:\n    resolution:\n"
        f'      tarball: {prop}"https://registry.npmjs.org/ke\\u0079v/-/ke\\u0079v-6.0.0.tgz"\n'
    ))
    iocs, _ = ioc_scan.load_ioc_list(_keyv_policy(tmp_path))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    _, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == lockfiles


def test_yaml_quoting_check_is_linear_on_escaped_quotes_in_plain_text() -> None:
    import time

    started = time.monotonic()
    line = "metadata: a" + "\\\"a" * 200_000 + "\n"
    assert not ioc_scan._yaml_has_unsupported_quoting(line, yarn_classic=False)
    assert time.monotonic() - started < 5


def test_registry_host_advisory_ignores_url_shaped_query_values(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _write_repo(tmp_path, "package-lock.json", _package_lock({
        "node_modules/a": {
            "version": "1.0.0",
            "resolved": "https://evil.example/a.tgz?access_token=https://SUPER_SECRET_TOKEN/x",
        },
        "node_modules/b": {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz?u=https://other.example/",
        },
    }))
    policy = _policy(tmp_path / "ioc.txt", "unrelated-ioc-name")
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0
    err = capsys.readouterr().err
    assert "evil.example: 1 URL(s)" in err
    assert "super_secret_token" not in err.lower()
    assert "other.example" not in err


@pytest.mark.parametrize(
    "resolution",
    [
        '{"tarball":!!str "https://registry.npmjs.org/ke\\u0079v/-/ke\\u0079v-6.0.0.tgz"}',
        '{"tarball":&a "https://registry.npmjs.org/ke\\u0079v/-/ke\\u0079v-6.0.0.tgz"}',
        '[!!str "https://registry.npmjs.org/ke\\u0079v/-/ke\\u0079v-6.0.0.tgz"]',
    ],
)
def test_pnpm_adjacent_node_properties_fail_closed(
    tmp_path: Path, resolution: str
) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", _pnpm_lock(
        "  keyv@4.5.4:\n    resolution: {integrity: sha512-x}\n"
        f"  harmless@1.0.0:\n    resolution: {resolution}\n"
    ))
    iocs, _ = ioc_scan.load_ioc_list(_keyv_policy(tmp_path))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    _, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == lockfiles


@pytest.mark.parametrize("sep", [",", "'", "{", "}", " ", '"', "<"])
def test_registry_host_advisory_reads_each_fetch_field_as_one_url(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    sep: str,
) -> None:
    resolved = f"https://evil.example/a.tgz?access_token={sep}https://SUPER_SECRET_TOKEN/x"
    repo = _write_repo(tmp_path, "package-lock.json", _package_lock({
        "node_modules/a": {"version": "1.0.0", "resolved": resolved},
    }))
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\npackages:\n  b@1.0.0:\n"
        f"    resolution: {{tarball: 'https://evil.example/b.tgz?t=,https://SUPER_SECRET_TOKEN/x'}}\n"
        "  c@1.0.0:\n    deprecated: see https://SUPER_SECRET_TOKEN/x\n"
        "    resolution: {integrity: sha512-x}\n",
        encoding="utf-8",
    )
    policy = _policy(tmp_path / "ioc.txt", "unrelated-ioc-name")
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0
    err = capsys.readouterr().err
    assert "evil.example: 1 URL(s) in package-lock.json" in err
    # A quoted comma breaks the flow mapping apart: flagged, never echoed.
    assert "(unparsed resolution): 1 URL(s) in pnpm-lock.yaml" in err
    assert "super_secret_token" not in err.lower()


def test_fetch_fields_feed_the_advisory(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "classic").mkdir(parents=True)
    (repo / "berry").mkdir()
    (repo / "classic" / "yarn.lock").write_text(
        'a@^1.0.0:\n  version "1.0.0"\n'
        '  resolved "https://codeload.github.com/a/b/tar.gz/1#abc"\n',
        encoding="utf-8",
    )
    (repo / "berry" / "yarn.lock").write_text(
        "__metadata:\n  version: 8\n\n"
        '"b@https://github.com/a/b.git#commit=1":\n  version: 1.0.0\n'
        '  resolution: "b@https://github.com/a/b.git#commit=1"\n',
        encoding="utf-8",
    )
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\npackages:\n"
        "  c@1.0.0:\n"
        "    resolution: {integrity: sha512-x, tarball: https://npm.corp.example/c/-/c-1.tgz}\n"
        "  d@1.0.0:\n"
        "    resolution: {commit: 1, repo: https://gitlab.example/a/b, type: git}\n"
        "  e@1.0.0:\n    resolution:\n      tarball: https://block.example/e.tgz\n",
        encoding="utf-8",
    )
    iocs, _ = ioc_scan.load_ioc_list(_policy(tmp_path / "ioc.txt", "unrelated-ioc-name"))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    sources: dict = {}
    _, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, sources, root=repo)
    assert unreadable == []
    assert sorted(sources) == [
        "block.example", "codeload.github.com", "github.com",
        "gitlab.example", "npm.corp.example",
    ]


@pytest.mark.parametrize(
    "lock",
    [
        # explicit `?` keys can carry escaped identities
        "lockfileVersion: '9.0'\npackages:\n"
        '  ? "ke\\u0079v@6.0.0"\n  :\n    resolution: {integrity: sha512-x}\n',
        # literal / folded block scalars and continued plain scalars
        _pnpm_lock(
            "  keyv@4.5.4:\n    resolution: {integrity: sha512-x}\n"
            "  harmless@1.0.0:\n    resolution:\n      tarball: |-\n"
            "        https://registry.npmjs.org/ke\n        yv/-/ke\n        yv-6.0.0.tgz\n"
        ),
        _pnpm_lock(
            "  harmless@1.0.0:\n    resolution:\n      tarball: >-\n"
            f"        {_KEYV_600}\n"
        ),
        _pnpm_lock(
            "  harmless@1.0.0:\n    resolution:\n"
            "      tarball: https://registry.npmjs.org/ke\n        yv/-/keyv-6.0.0.tgz\n"
        ),
        _pnpm_lock("  harmless@1.0.0:\n    resolution: {tarball: x\n"),  # unbalanced
    ],
)
def test_pnpm_yaml_outside_writer_subset_fails_closed(tmp_path: Path, lock: str) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", lock)
    iocs, _ = ioc_scan.load_ioc_list(_keyv_policy(tmp_path))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    _, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == lockfiles


def test_pnpm_prettier_formatted_flow_mappings_are_supported(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", (
        'lockfileVersion: "6.0"\n\npackages:\n'
        "  /keyv@4.5.4:\n    resolution:\n      {\n"
        "        integrity: sha512-x==,\n      }\n"
        '    engines: { node: ">=0.10.0" }\n    dev: true\n\n'
        "  /other@1.0.0:\n    resolution:\n      {\n"
        "        tarball: https://npm.corp.example/other/-/other-1.0.0.tgz,\n      }\n"
    ))
    assert _scan_hits(repo, _keyv_policy(tmp_path)) == []
    iocs, _ = ioc_scan.load_ioc_list(_keyv_policy(tmp_path))
    sources: dict = {}
    ioc_scan.ioc_grep([repo / "pnpm-lock.yaml"], iocs, sources, root=repo)
    assert list(sources) == ["npm.corp.example"]


def test_registry_host_advisory_reads_only_real_fetch_fields(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", (
        "lockfileVersion: '9.0'\npackages:\n"
        "  # resolved \"https://SUPER_SECRET_TOKEN/x\"\n"
        "  harmless@1.0.0:\n    deprecated: 'use tarball: https://SUPER_SECRET_TOKEN/x'\n"
        "    resolution:\n"
        "      tarball: https://evil.example/a.tgz?access_token=,repo:https://SUPER_SECRET_TOKEN/x\n"
    ))
    (repo / "sub").mkdir()
    (repo / "sub" / "yarn.lock").write_text(
        '# resolved "https://SUPER_SECRET_TOKEN/x"\n'
        'a@^1.0.0:\n  version "1.0.0"\n'
        '  resolved "https://evil.example/a.tgz?t=,resolved https://SUPER_SECRET_TOKEN/x"\n',
        encoding="utf-8",
    )
    policy = _policy(tmp_path / "ioc.txt", "unrelated-ioc-name")
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0
    err = capsys.readouterr().err
    assert "evil.example: 2 URL(s) in pnpm-lock.yaml, sub/yarn.lock" in err
    assert "super_secret_token" not in err.lower()


@pytest.mark.parametrize(
    ("name", "lock"),
    [
        # a flow mapping not placed as a key's value
        ("pnpm-lock.yaml",
         "lockfileVersion: '9.0'\npackages:\n  keyv@4.5.4:\n"
         "    resolution: {integrity: sha512-x}\n"
         f"  {{keyv@6.0.0: {{resolution: {{tarball: {_KEYV_600}}}}}}}\n"),
        # an indented root (valid YAML) hides every top-level record
        ("yarn.lock",
         "  __metadata:\n    version: 8\n\n"
         '  "keyv@npm:6.0.0":\n    version: 6.0.0\n    resolution: "keyv@npm:6.0.0"\n'),
        ("pnpm-lock.yaml",
         "  lockfileVersion: '9.0'\n  packages:\n    keyv@6.0.0:\n"
         "      resolution: {integrity: sha512-x}\n"),
    ],
)
def test_structural_flow_or_indented_root_fails_closed(
    tmp_path: Path, name: str, lock: str
) -> None:
    repo = _write_repo(tmp_path, name, lock)
    iocs, _ = ioc_scan.load_ioc_list(_keyv_policy(tmp_path))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    _, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == lockfiles


def test_yarn_field_parsing_is_linear_on_whitespace(tmp_path: Path) -> None:
    import time

    spaces = " " * 200_000
    repo = _write_repo(tmp_path, "yarn.lock", (
        f'keyv@^4.5.4:\n  version "4.5.4"\n  resolved "{_KEYV_454}"\n'
        f'a@^1.0.0:\n  version "1.0.0"\n  resolved "https://e.example/a?x={spaces}x"\n'
        "__unused@^1.0.0:\n  version: 1.0.0" + spaces + "x\n"
    ))
    started = time.monotonic()
    _scan_hits(repo, _keyv_policy(tmp_path))
    assert time.monotonic() - started < 5


@pytest.mark.parametrize(
    ("tarball", "expected"),
    [
        ("https://npm.corp.example/keyv/-/keyv-4.5.4.tgz", []),
        ("https://npm.corp.example/keyv/-/keyv-6.0.0.tgz", ["keyv"]),
    ],
)
def test_pnpm_prettier_own_tarball_is_read_without_the_separator(
    tmp_path: Path, tarball: str, expected: list[str]
) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", (
        'lockfileVersion: "6.0"\nimporters:\n  .:\n    dependencies:\n'
        "      keyv:\n        specifier: 4.5.4\n        version: 4.5.4\n"
        "packages:\n  /keyv@4.5.4:\n    resolution:\n      {\n"
        f"        integrity: sha512-x==,\n        tarball: {tarball},\n      }}\n"
    ))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == expected


def test_pnpm_flow_values_standing_in_for_structure_keep_hit(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", (
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n"
        "      {keyv: {specifier: 6.0.0, version: 6.0.0}}\npackages:\n"
        f"  {{keyv@6.0.0:\n    {{resolution: {{tarball: {_KEYV_600}}}}}}}\n"
        "snapshots:\n  {keyv@6.0.0: {}}\n"
    ))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]
    repo2 = tmp_path / "two"
    repo2.mkdir()
    (repo2 / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\nimporters:\n  .:\n"
        "    dependencies: {keyv: {specifier: 6.0.0, version: 6.0.0}}\n"
        "packages:\n  keyv@4.5.4:\n    resolution: {integrity: sha512-x}\n",
        encoding="utf-8",
    )
    assert [hit.ioc for hit in _scan_hits(repo2, _keyv_policy(tmp_path))] == ["keyv"]


def test_yarn_classic_git_dependency_spec_does_not_untrust_own_block(
    tmp_path: Path,
) -> None:
    repo = _write_repo(tmp_path, "yarn.lock", (
        f'keyv@^4.5.4:\n  version "4.5.4"\n  resolved "{_KEYV_454}#{"a" * 40}"\n'
        "  dependencies:\n"
        '    "@zksync/contracts" "github:matter-labs/era-contracts#446d391d"\n'
    ))
    assert _scan_hits(repo, _keyv_policy(tmp_path)) == []


def test_yarn_classic_alias_local_name_is_not_an_install_of_that_name(
    tmp_path: Path,
) -> None:
    policy = _policy(
        tmp_path / "ioc.txt", "osx-v1", "VERSION: npm | osx-v1 | 1.3.0"
    )
    repo = _write_repo(tmp_path, "yarn.lock", (
        '"osx-v1@npm:osx@1.3.0":\n  version "1.3.0"\n'
        '  resolved "https://registry.yarnpkg.com/osx/-/osx-1.3.0.tgz"\n'
    ))
    assert _scan_hits(repo, policy) == []


def test_package_lock_alias_location_is_not_an_install_of_its_local_name(
    tmp_path: Path,
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "trav-alias", "VERSION: npm | trav-alias | 7.27.1")
    repo = _write_repo(tmp_path, "package-lock.json", _package_lock({
        "node_modules/trav-alias": {
            "name": "@babel/traverse",
            "version": "7.27.1",
            "resolved": "https://registry.npmjs.org/@babel/traverse/-/traverse-7.27.1.tgz",
        },
    }))
    assert _scan_hits(repo, policy) == []
    # ...but an alias location whose tarball is the package's still counts.
    repo2 = tmp_path / "two"
    repo2.mkdir()
    (repo2 / "package-lock.json").write_text(_package_lock({
        "node_modules/keyv": {"name": "lodash", "version": "4.17.21", "resolved": _KEYV_600},
    }), encoding="utf-8")
    assert [hit.ioc for hit in _scan_hits(repo2, _keyv_policy(tmp_path))] == ["keyv"]


@pytest.mark.parametrize("ctl", ["\\t", "\\r", "\\n"])
def test_name_gate_sees_urls_split_by_ignored_controls(tmp_path: Path, ctl: str) -> None:
    url = f"https:{ctl}//@registry.npmjs.org/keyv/-/keyv-6.0.0.tgz"
    lock = _package_lock({
        "node_modules/harmless": {"version": "6.0.0", "resolved": "@@R@@"},
    }).replace('"@@R@@"', '"' + url + '"')
    repo = _write_repo(tmp_path, "package-lock.json", lock)
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


@pytest.mark.parametrize("key", ['"resolution"', "'resolution'", "resolution "])
def test_yarn_berry_quoted_or_spaced_resolution_key_is_read(
    tmp_path: Path, key: str
) -> None:
    repo = _write_repo(tmp_path, "yarn.lock", (
        "__metadata:\n  version: 8\n\n"
        '"harmless@npm:1.0.0":\n  version: 6.0.0\n'
        f'  {key}: "keyv@npm:6.0.0"\n  languageName: node\n  linkType: hard\n'
    ))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


@pytest.mark.parametrize("archive", ["payload.TGZ", "payload.Tar.Gz", "payload.TAR"])
def test_upper_case_archive_is_not_a_local_directory(
    tmp_path: Path, archive: str
) -> None:
    repo = _write_repo(tmp_path, "package-lock.json", _package_lock({
        "node_modules/harmless": {
            "version": "6.0.0", "resolved": f"file:vendor/keyv/{archive}",
        },
    }))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


def test_backslash_in_non_special_scheme_userinfo_withholds_host() -> None:
    source = ioc_scan._remote_fetch_source(
        "git+ssh://SUPER_SECRET_TOKEN\\rest@github.com/a/b.git"
    )
    assert source is not None
    assert "super_secret" not in source[0].lower()
    special = ioc_scan._remote_fetch_source("https://evil.example\\a.tgz")
    assert special is not None and special[0] == "evil.example"


@pytest.mark.parametrize("version", [1, 2])
def test_package_lock_legacy_alias_local_name_is_not_an_install(
    tmp_path: Path, version: int
) -> None:
    policy = _policy(tmp_path / "ioc.txt", "osx-v1", "VERSION: npm | osx-v1 | 1.3.0")
    record = {
        "version": "npm:osx@1.3.0",
        "resolved": "https://registry.npmjs.org/osx/-/osx-1.3.0.tgz",
    }
    lock: dict = {"lockfileVersion": version, "dependencies": {"osx-v1": record}}
    if version == 2:
        lock["packages"] = {
            "": {"name": "app"},
            "node_modules/osx-v1": {
                "name": "osx",
                "version": "1.3.0",
                "resolved": "https://registry.npmjs.org/osx/-/osx-1.3.0.tgz",
            },
        }
    repo = _write_repo(tmp_path, "package-lock.json", json.dumps(lock))
    assert _scan_hits(repo, policy) == []


def test_pnpm_comment_brace_and_dedent_inside_flow_fail_closed(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", (
        "lockfileVersion: '9.0'\npackages:\n  harmless@1.0.0:\n    resolution:\n"
        f"      {{ # }}\n    tarball: {_KEYV_600}\n      }}\n"
    ))
    iocs, _ = ioc_scan.load_ioc_list(_keyv_policy(tmp_path))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    _, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo)
    assert unreadable == lockfiles
    # A comment brace in a well-indented Prettier flow does not end the join.
    joined = ioc_scan._join_flow_lines([
        "    resolution:", "      { # }", f"        tarball: {_KEYV_600},", "      }",
    ])
    assert joined == [f"    resolution: {{ tarball: {_KEYV_600}, }}"]


@pytest.mark.parametrize(
    "lock",
    [
        {"lockfileVersion": 3, "packages": {"": {"name": "app"},
            "node_modules/keyv": {"version": "4.5.4", "_resolved": _KEYV_600}}},
        {"lockfileVersion": 3, "packages": {"": {"name": "app"},
            "node_modules/harmless": {"version": "1.0.0", "_resolved": _KEYV_600}}},
        {"lockfileVersion": 1, "requires": True, "dependencies": {
            "harmless": {"version": "4.5.4", "from": _KEYV_600}}},
        {"lockfileVersion": 1, "requires": True, "dependencies": {
            "keyv": {"version": "4.5.4", "from": _KEYV_600}}},
        {"lockfileVersion": 3, "packages": {"": {"name": "app"},
            "node_modules/./keyv": {"version": "6.0.0"}}},
        {"lockfileVersion": 3, "packages": {"": {"name": "app"},
            "node_modules/keyv/../keyv": {"version": "6.0.0"}}},
    ],
)
def test_package_lock_fallback_sources_and_noncanonical_locations_keep_hit(
    tmp_path: Path, lock: dict
) -> None:
    repo = _write_repo(tmp_path, "package-lock.json", json.dumps(lock))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


@pytest.mark.parametrize(
    "lock",
    [
        f'"keyv@{_KEYV_600}":\n  version "4.5.4"\n',
        f'"keyv@^4.5.4", "keyv@{_KEYV_600}":\n  version "4.5.4"\n  resolved "{_KEYV_454}"\n',
        'keyv@^4.5.4:\n  version "4.5.4"\n',  # no resolved: Yarn re-resolves
    ],
)
def test_yarn_classic_own_url_descriptor_or_missing_resolved_keeps_hit(
    tmp_path: Path, lock: str
) -> None:
    repo = _write_repo(tmp_path, "yarn.lock", lock)
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


def test_fetch_marker_ignores_package_names_ending_in_git() -> None:
    assert not ioc_scan._has_fetch_marker('"@changesets/git@^3.0.0"')
    assert not ioc_scan._has_fetch_marker("@changesets/changelog-git@^0.2.0")
    assert ioc_scan._has_fetch_marker("foo@git@github.com:a/b.git")
    assert ioc_scan._has_fetch_marker("git+ssh://git@github.com/a/b.git")
    assert ioc_scan._has_fetch_marker("https:\t//x/y")


@pytest.mark.parametrize(
    "url",
    [
        "https:/user@registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
        "https:user@registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
        "https:\\\\user@registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
        "HTTPS:///user@registry.npmjs.org/keyv/-/keyv-6.0.0.tgz",
    ],
)
def test_whatwg_scheme_slash_variants_do_not_hide_package(
    tmp_path: Path, url: str
) -> None:
    repo = _write_repo(tmp_path, "package-lock.json", _package_lock({
        "node_modules/keyv": {"version": "4.5.4", "resolved": _KEYV_454},
        "node_modules/harmless": {"version": "6.0.0", "resolved": url},
    }))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


def test_yarn_foreign_local_archive_keeps_hit(tmp_path: Path) -> None:
    repo = _write_repo(tmp_path, "yarn.lock", (
        '"harmless@file:vendor/keyv/keyv-6.0.0.TGZ":\n  version "6.0.0"\n'
        '  resolved "file:vendor/keyv/keyv-6.0.0.TGZ"\n'
    ))
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]
    # ...while a local directory is still not a fetched release.
    assert not ioc_scan._has_fetch_marker('"harmless@file:packages/keyv"')


@pytest.mark.parametrize("key", ['"tarball"', "'tarball'"])
def test_pnpm_quoted_flow_key_feeds_the_advisory(tmp_path: Path, key: str) -> None:
    repo = _write_repo(tmp_path, "pnpm-lock.yaml", (
        "lockfileVersion: '9.0'\npackages:\n  harmless@1.0.0:\n"
        f'    resolution: {{{key}: "https://evil.example/harmless/-/harmless-1.0.0.tgz"}}\n'
    ))
    iocs, _ = ioc_scan.load_ioc_list(_policy(tmp_path / "ioc.txt", "unrelated-ioc-name"))
    sources: dict = {}
    ioc_scan.ioc_grep([repo / "pnpm-lock.yaml"], iocs, sources, root=repo)
    assert list(sources) == ["evil.example"]


# --- PyPI exact-version (VERSION: PyPI) support ------------------------------

_PYPI_POLICY = (
    "VERSION: PyPI | litellm | 1.82.7",
    "VERSION: PyPI | litellm | 1.107.0",
)


def _pypi_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    content: str | bytes,
    *records: str,
) -> int:
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    target = repo / name
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8", newline="")
    policy = _policy(tmp_path / "ioc.txt", *(records or _PYPI_POLICY))
    return _run_main(monkeypatch, repo, policy, "--offline")


@pytest.mark.parametrize(
    ("version", "canonical"),
    [
        ("1.82.7", True), ("1!2.0", True), ("1.0a1", True), ("1.0.post1", True),
        ("1.0.dev0", True), ("1.0rc1.post2.dev3", True), ("1.82.7.0", True),
        ("v1.0", False), ("1.0-1", False), ("1.0a", False), ("1.0.post", False),
        ("0!1.0", False), ("1.0+local", False), ("01.0", False), ("1.0.*", False),
        ("1.0RC1", False), (">=1.0", False), ("", False),
    ],
)
def test_pypi_policy_versions_must_be_canonical_public_pep440(
    tmp_path: Path, version: str, canonical: bool
) -> None:
    policy = _policy(tmp_path / "ioc.txt", f"VERSION: PyPI | litellm | {version}")
    if canonical:
        iocs, _ = ioc_scan.load_ioc_list(policy)
        assert iocs["litellm"].version_evidence["PyPI"][0][0] == version
    else:
        with pytest.raises(ioc_scan.IocListError):
            ioc_scan.load_ioc_list(policy)


@pytest.mark.parametrize("name", ["LiteLLM", "lite_llm", "lite--llm", "-litellm"])
def test_pypi_policy_names_must_be_pep503_normalized(
    tmp_path: Path, name: str
) -> None:
    policy = _policy(tmp_path / "ioc.txt", f"VERSION: PyPI | {name} | 1.0")
    with pytest.raises(ioc_scan.IocListError):
        ioc_scan.load_ioc_list(policy)


@pytest.mark.parametrize(
    "record",
    [
        "VERSION: PyPI | litellm | 1.0" + "0" * 200,
        "VERSION: PyPI | litellm | 1." + "9" * 5000,
        "VERSION: PyPI | " + "a" * 300 + " | 1.0",
        "VERSION: PyPI | litellm | 1.0\x00",
        "VERSION: PyPI | litellm | 1.0prev\u0131ew1",
        "VERSION: PyPI | litellm | 1.0po\u017ft1",
        "VERSION: PyPI | litellm | \u0661.0",
    ],
)
def test_hostile_pypi_policy_lines_exit_3_never_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, record: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    policy = _policy(tmp_path / "ioc.txt", record)
    assert _run_main(monkeypatch, repo, policy, "--offline") == 3


@pytest.mark.parametrize(
    ("left", "right", "equal"),
    [
        ("1.82.7", "1.82.7.0", True), ("1.82.7", "1.82.07", True),
        ("1.0", "v1.0", True), ("1.0", "0!1.0", True), ("1.0a", "1.0a0", True),
        ("1.0alpha1", "1.0a1", True), ("1.0c1", "1.0rc1", True),
        ("1.0pre1", "1.0rc1", True), ("1.0.post", "1.0.post0", True),
        ("1.0-1", "1.0.post1", True), ("1.0r2", "1.0.post2", True),
        ("1.0.dev", "1.0.dev0", True), ("1.0.RC1", "1.0rc1", True),
        ("1.0", "1.0.post0", False), ("1.0", "1.0rc0", False),
        ("1.0", "1.0.dev0", False), ("1!1.0", "1.0", False),
        ("1.0a1", "1.0b1", False), ("1.0.post1", "1.0.post1.dev0", False),
    ],
)
def test_pep440_equality_key(left: str, right: str, equal: bool) -> None:
    assert (ioc_scan._pep440_key(left) == ioc_scan._pep440_key(right)) is equal
    assert ioc_scan._pep440_key(left) is not None


def test_pep440_helpers_match_packaging_when_available() -> None:
    packaging_version = pytest.importorskip("packaging.version")
    samples = [
        "1.82.7", "1.82.7.0", "v1.82.7", "1!1.0", "0!1.0", "1.0a", "1.0a0",
        "1.0alpha1", "1.0.post", "1.0.post0", "1.0-1", "1.0r", "1.0rev2",
        "1.0.dev", "1.0dev0", "1.0", "1.0c1", "1.0rc1", "1.0pre1", "1.0preview1",
        "1.0.PoSt1", "01.082.07", "1.0-a1", "1.0_b2", "1.0.rc3.post4.dev5",
        "1.2.3a1.post2.dev3", "1.0-dev1", "1.0+local", "1.0.0-rc.1", "1.0.*",
        "1.0,<2", "== 1.0",
    ]
    keyed = []
    for sample in samples:
        try:
            parsed = packaging_version.Version(sample)
        except packaging_version.InvalidVersion:
            parsed = None
        if parsed is None or parsed.local is not None:
            assert ioc_scan._pep440_key(sample) is None, sample
            continue
        assert ioc_scan._pep440_canonical(sample) == str(parsed), sample
        keyed.append((sample, parsed))
    for left, left_parsed in keyed:
        for right, right_parsed in keyed:
            assert (
                ioc_scan._pep440_key(left) == ioc_scan._pep440_key(right)
            ) is (left_parsed == right_parsed), (left, right)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("litellm==1.82.6\n", 0),
        ("litellm==1.82.7\n", 2),
        ("litellm==1.82.7.0\n", 2),
        ("LiteLLM==1.107.0\n", 2),
        ("LITELLM==1.107.0\n", 2),
        ("litellm == 1.82.6\n", 0),
        ("litellm[proxy]==1.82.6 ; python_version >= \"3.9\"\n", 0),
        ("litellm[proxy]==1.82.7 ; python_version >= \"3.9\"\n", 2),
        ("litellm==1.82.6 \\\n    --hash=sha256:abcd \\\n    --hash=sha256:ef01\n", 0),
        ("litellm==1.82.6\nlitellm==1.107.0 ; sys_platform == 'win32'\n", 2),
        ("litellm==1.82.6  # pinned\n", 0),
        # A range admitting even one denied version is unverified.
        ("litellm<1.82\n", 0),
        ("litellm>=1.108 ; sys_platform == 'win32'\n", 0),
        ("litellm!=1.82.7, !=1.107.0.0\n", 0),
        ("litellm~=1.80.1\n", 0),
        ("litellm==1.80.*\n", 0),
        ("litellm>=2\nlitellm<=1.83\n", 2),
        ("litellm>=1.40\n", 2),
        ("litellm\n", 2),
        ("litellm~=1.82.6\n", 2),
        ("litellm!=1.82.7\n", 2),
        ("litellm===1.82.6\n", 2),
        ("litellm==1.82.*\n", 2),
        ("litellm==1.82.6,<2\n", 0),
        ("litellm (==1.82.6)\n", 0),
        ("litellm==1.82.6+local\n", 2),
        ("litellm==${LITELLM_VERSION}\n", 2),
        ("litellm @ https://example.com/litellm-1.82.6.tar.gz\n", 2),
        ("-e git+https://github.com/BerriAI/litellm#egg=litellm\n", 2),
        ("litellm==1.82.6 --install-option=--x\n", 2),
        # File-level options do not change which release an exact pin names.
        ("--extra-index-url https://download.pytorch.org/whl\nlitellm==1.82.6\n", 0),
        ("-i https://mirror.example/simple\n--find-links ./w\nlitellm==1.82.6\n", 0),
        # Discovery sees what pip installs.
        ("lite\\\nllm==1.82.7\n", 2),
        ("# harmless \\\nlitellm==1.82.7\n", 2),
        ("# old\x0blitellm==1.82.7\n", 2),
        ("# old\x0clitellm==1.82.7\n", 2),
        ("# old\rlitellm==1.82.7\n", 2),
        ("# old\x85litellm==1.82.7\n", 2),
        ("# old litellm==1.82.7\n", 2),
        ("﻿litellm==1.82.7\n", 2),
        ("https://mirror.example/p/litellm-1.107.0-py3-none-any.whl\n", 2),
        ("https://mirror.example/p/litel%6cm-1.107.0-py3-none-any.whl\n", 2),
        ("./wheels/litellm-1.82.7-py3-none-any.whl\n", 2),
        ("./dist/litellm-1.82.7.tar.gz\n", 2),
        ("https://u:p@mirror.example/litellm-1.82.7-py3-none-any.whl\n", 2),
        ("https://m.example/litellm-1.82.7+cpu-py3-none-any.whl\n", 2),
        ("https://m.example/litellm-1!1.82.7-py3-none-any.whl\n", 2),
        ("https://m.example/litellm%2D1.82.7-py3-none-any.whl\n", 2),
        ("litellm==1.82.6\nhttps://u:p@m.example/litellm-1.82.7-py3-none-any.whl\n", 2),
        ("litellm==1.0prev\u0131ew1\n", 2),
        ("https://m.example/path%23part/litel%6cm-1.82.7-py3-none-any.whl\n", 2),
        ("https://m.example/a%3Fb/litel%6cm-1.82.7-py3-none-any.whl\n", 2),
        ("litellm==1.82.6\nhttps://u:p@m.example/x%23y/litel%6cm-1.82.7-py3-none-any.whl\n", 2),
        ("https://m.example/litellm-1.82.6-py3-none-any.whl#sha256=00\n", 2),
        ("https://m.example/litellm-1.82.7-py3-none-any.wh\tl\n", 2),
        ("https://m.example/litellm-1.82.7-py3-none-any.whl/\n", 2),
        ("https://m.example/litellm-1.82.7-py3-none-any.whl%2F\n", 2),
        ("https://m.example/a/litellm-1.82.7-py3-none-any.whl%2F%2F\n", 2),
        ("litellm==1.82.6\nhttps://m.example/litellm-1.82.7-py3-none-any.whl/\n", 2),
        ("https://m.example/a%2Flitellm-1.82.7-py3-none-any.whl\n", 2),
        ("litellm==1.82.6\nhttps://h.example/litellm-1.82.7.tar.bz2\n", 2),
        ("./dist/litellm-1.82.7.tgz\n", 2),
        ("# litellm is pulled in by our proxy\nrequests==2.0\n", 0),
    ],
)
def test_requirements_txt_exact_pins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, expected: int
) -> None:
    assert _pypi_scan(tmp_path, monkeypatch, "requirements.txt", content) == expected


@pytest.mark.parametrize(("content", "expected"), [
    ('[project]\nname="evilpkg"\ndescription="litellm"\n', 0),
    ('[project]\ndependencies=["requests[evilpkg]>=2; os_name == \'evilpkg\'"]', 0),
    ('[project]\ndependencies=["LiteLLM<1.80"]', 0),
    ('[project.optional-dependencies]\nlitellm=["requests"]', 0),
    ('[project.optional-dependencies]\nhttp=["LiteLLM >=1.82"]', 2),
    ('[build-system]\nrequires=["evilpkg"]', 2),
    ('[dependency-groups]\nlint=[{include-group="http"}]\nhttp=["litellm==1.82.7"]', 2),
    ('[tool.uv]\noverride-dependencies=["litellm==1.82.7"]', 2),
    ('[tool.poetry.group.lint.dependencies]\nlitellm="1.82.7"', 2),
    ('[tool.poetry.dependencies]\nlitellm={version="1.82.6"}', 0),
    ('[tool.pdm.resolution.overrides]\nlitellm="==1.82.7"', 2),
    ('[tool.pdm.dev-dependencies]\nhttp=["evilpkg"]', 2),
    ('[project]\ndependencies=["litellm<1.80"]\n[tool.uv.sources]\n'
     'litellm={git="https://example.org/org/project"}', 2),
    ('[project]\ndependencies=["litellm<1.80"]\n[tool.uv.sources]\n'
     'litellm={index="mirror", marker="sys_platform == \'linux\'"}', 0),
    ('[tool.uv.sources]\nshim={url="https://example.org/litellm-1.82.7.tar.gz"}', 2),
    ('[tool.ruff.lint]\nignore=["evilpkg"]', 0),
    ('[project]\ndependencies="evilpkg"', 3),
])
def test_pyproject_dependency_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, expected: int
) -> None:
    assert _pypi_scan(
        tmp_path, monkeypatch, "pyproject.toml", content, "evilpkg", *_PYPI_POLICY
    ) == expected


@pytest.mark.parametrize(("repo_name", "expected"), [("other", 0), ("evilpkg", 2)])
def test_pylock_scans_vcs_location_without_revision_labels(tmp_path, monkeypatch, repo_name, expected):
    content = f"""lock-version = "1.0"
[[packages]]
name = "shim"
[packages.vcs]
type = "git"
url = "https://github.com/example/{repo_name}.git"
commit-id = "1234567890"
requested-revision = "evilpkg"
"""
    assert _pypi_scan(tmp_path, monkeypatch, "pylock.toml", content, "evilpkg") == expected


def test_direct_reference_scans_name_and_url_only():
    requirement = "requests[feature] @ https://mirror.example/requests-2.tar.gz ; os_name == 'other'"
    assert ioc_scan._project_requirement_identity(requirement) == "requests @ https://mirror.example/requests-2.tar.gz"


def test_pyproject_old_python_keeps_raw_checks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(ioc_scan, "tomllib", None)
    assert _pypi_scan(tmp_path, monkeypatch, "pyproject.toml",
                      '[project]\ndependencies=["litellm<1.82"]') == 2
    assert _pypi_scan(tmp_path, monkeypatch, "pyproject.toml",
                      r"""[tool.black]
exclude = '\.git'
""") == 0
    assert _pypi_scan(tmp_path, monkeypatch, "pyproject.toml",
                      r'[project]' + '\n' + r'dependencies=["\tlitellm"]') == 2


@pytest.mark.parametrize("option", [
    "--extra-index-url https://mirror.example/evilpkg/simple",
    '--extra-index-url="https://mirror.example/evilpkg/simple"',
    "-i https://mirror.example/evilpkg/simple",
    "--pre --extra-index-url https://mirror.example/evilpkg/simple --trusted-host mirror.example",
    "other==1.0 --extra-index-url https://mirror.example/evilpkg/simple",
    "--find-links ./wheels --extra-index-url https://mirror.example/evilpkg/simple",
    "--index-url https://mirror.example/evil\\\npkg/simple",
])
def test_pip_index_url_is_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, option: str):
    assert _pypi_scan(tmp_path, monkeypatch, "requirements.txt", option + "\n", "evilpkg") == 0
    assert _pypi_scan(tmp_path, monkeypatch, "requirements.txt",
                      option + "\nevilpkg\n", "evilpkg") == 2


def test_range_exclusion_sound_for_pep440_releases() -> None:
    specifiers = pytest.importorskip("packaging.specifiers")
    releases = ["1", "1.0.0.1", "1.0a2", "1.0rc1", "1.0.post1", "1.0.dev3", "1!0.1"]
    for operator in ("<", "<=", ">", ">=", "==", "!="):
        for bound in releases:
            spec = operator + bound
            for release in releases:
                if ioc_scan._pypi_range_excludes(spec, release):
                    assert not specifiers.Specifier(spec).contains(release, prereleases=True)
    assert ioc_scan._pypi_range_excludes("<=1.0", "1.0.post1")
    assert ioc_scan._pypi_range_excludes(">=1.0", "1.0rc1")
    assert not ioc_scan._pypi_range_excludes("~=1.0", "1.0.post1")


def test_requirements_logical_lines_match_pip_preprocess() -> None:
    req_file = pytest.importorskip("pip._internal.req.req_file")
    texts = [
        "a==1 \\\nb==2\n", "# c \\\nd==1\n", "e==1 \\\n# note\nf==2\n",
        "g==1\\\\\nh==2\n", "\\\\i==1\n", "j==1 # trailing\n  \n", "k\x0bl==1\n",
        "m \\\n", "n==1\r\no==2\x85p==3\n",
    ]
    for text in texts:
        ours = ioc_scan._pip_logical_lines(text)
        theirs = [
            (line_no, line)
            for line_no, line in req_file.ignore_comments(
                req_file.join_lines(enumerate(text.splitlines(), start=1))
            )
        ]
        assert ours == theirs, text


_UV_ROW = (
    '[[package]]\nname = "{name}"\nversion = "{version}"\n'
    'source = {{ registry = "{registry}" }}\n'
    'sdist = {{ url = "https://files.pythonhosted.org/packages/aa/{sdist}", '
    'hash = "sha256:00" }}\n'
    'wheels = [\n    {{ url = "https://files.pythonhosted.org/packages/bb/{wheel}", '
    'hash = "sha256:00" }},\n]\n'
)


def _uv_lock(*rows: str, version: str = "1") -> str:
    return f"version = {version}\nrevision = 3\n\n" + "\n".join(rows)


def _uv_row(
    version: str,
    *,
    name: str = "litellm",
    registry: str = "https://pypi.org/simple",
    sdist: str | None = None,
    wheel: str | None = None,
) -> str:
    return _UV_ROW.format(
        name=name,
        version=version,
        registry=registry,
        sdist=sdist or f"litellm-{version}.tar.gz",
        wheel=wheel or f"litellm-{version}-py3-none-any.whl",
    )


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (_uv_lock(_uv_row("1.82.6")), 0),
        (_uv_lock(_uv_row("1.82.7")), 2),
        (_uv_lock(_uv_row("1.107.0", name="LiteLLM")), 2),
        (_uv_lock(_uv_row("1.82.6"), _uv_row("1.107.0")), 2),
        # A safe version whose artifact is really the denied release.
        (_uv_lock(_uv_row("1.82.6", wheel="litellm-1.82.7-py3-none-any.whl")), 2),
        (_uv_lock(_uv_row("1.82.6", sdist="other-1.82.6.tar.gz")), 2),
        # Exact identity on another index is still that release (npm precedent).
        (_uv_lock(_uv_row("1.82.6", registry="https://mirror.example/simple")), 0),
        (_uv_lock(_uv_row("1.82.6", registry="")), 2),
        (_uv_lock(_uv_row("1.82.6")).replace("files.pythonhosted.org", "u:p@x"), 2),
        (_uv_lock(_uv_row("1.82.6"), version="2"), 2),
        (_uv_lock('[[package]]\nname = "litellm"\nversion = "1.107.0"\n'
                  'source = { editable = "." }\n'), 0),
        (_uv_lock('[[package]]\nname = "litellm"\nversion = "1.107.0"\n'
                  'source = { virtual = "." }\n'), 0),
        (_uv_lock('[[package]]\nname = "litellm"\nversion = "1.82.6"\n'
                  'source = { editable = "vendor/litellm" }\n'), 0),
        (_uv_lock('[[package]]\nname = "litellm"\nversion = "1.82.6"\n'
                  'source = { git = "https://github.com/BerriAI/litellm" }\n'), 2),
        (_uv_lock('[[package]]\nname = "litellm"\nversion = "1.82.6"\n'
                  'source = { registry = "https://pypi.org/simple" }\n'), 2),
        # Escaped identities are decoded before discovery.
        (_uv_lock('[[package]]\nname = "lite\\u006clm"\nversion = "1.82.7"\n'
                  'source = { git = "https://x" }\n'), 2),
        # Another identity whose artifact or source is really the package.
        (_uv_lock(_uv_row("1.82.6"), _uv_row(
            "1.0.0", name="shim", sdist="shim-1.0.0.tar.gz",
            wheel="litellm-1.82.7-py3-none-any.whl",
        )), 2),
        (_uv_lock('[[package]]\nname = "shim"\nversion = "1.0.0"\n'
                  'source = { git = "https://github.com/BerriAI/litellm" }\n'), 2),
        (_uv_lock(_uv_row(
            "1.0.0", name="shim", sdist="shim-1.0.0.tar.gz",
            wheel="x%23y/litel%6cm-1.82.7-py3-none-any.whl",
        )), 2),
        (_uv_lock(_uv_row("1.82.6")) + '\n[[package]]\nname = "app"\n'
         'version = "0.1.0"\nsource = { virtual = "." }\n'
         'dependencies = [{ name = "litellm" }]\n', 0),
    ],
)
def test_uv_lock_exact_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, expected: int
) -> None:
    assert _pypi_scan(tmp_path, monkeypatch, "uv.lock", content) == expected


@pytest.mark.parametrize(
    "content",
    [
        'version = 1\nversion = 1\n[[package]]\nname = "litellm"\n',
        'version = 1\n[[package]\nname = "litellm"\n',
        "version = 1\nx = " + "[" * 5000 + "]" * 5000 + "\n",
    ],
)
def test_malformed_uv_lock_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str
) -> None:
    assert _pypi_scan(tmp_path, monkeypatch, "uv.lock", content) in (2, 3)
    if "litellm" not in content:
        assert _pypi_scan(tmp_path, monkeypatch, "uv.lock", content) == 3


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (_uv_lock(_uv_row("1.82.6")), 2),  # cannot verify -> fail-safe hit
        ('version = 1\n[[package]]\nname = "lite\\u006clm"\n', 3),
        ('version = 1\n[[package]]\nname = "lite\\x6Clm"\n', 3),
        ('version = 1\n[[package]]\nname = """lite\\\n   llm"""\n', 3),
        ('version = 1\n[[package]]\nname = """lite\\   \nllm"""\n', 3),
        ('version = 1\n[[package]]\nname = "requests"\n'
         'markers = "platform_system == \\"Windows\\""\n', 0),
    ],
)
def test_toml_lockfiles_without_tomllib(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    content: str,
    expected: int,
) -> None:
    monkeypatch.setattr(ioc_scan, "tomllib", None)
    assert _pypi_scan(tmp_path, monkeypatch, "uv.lock", content) == expected


def _poetry_lock(*rows: str, lock_version: str = "2.1") -> str:
    return "\n".join(rows) + f'\n[metadata]\nlock-version = "{lock_version}"\n'


def _poetry_row(version: str, *, extra: str = "", files: str | None = None) -> str:
    if files is None:
        files = (
            f'[{{file = "litellm-{version}-py3-none-any.whl", hash = "sha256:00"}}, '
            f'{{file = "litellm-{version}.tar.gz", hash = "sha256:00"}}]'
        )
    return (
        f'[[package]]\nname = "litellm"\nversion = "{version}"\n'
        f'optional = false\nfiles = {files}\n{extra}'
    )


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (_poetry_lock(_poetry_row("1.82.6")), 0),
        (_poetry_lock(_poetry_row("1.82.7")), 2),
        (_poetry_lock(_poetry_row("1.82.6", extra='\n[package.source]\ntype = "legacy"\n')), 2),
        (_poetry_lock(_poetry_row(
            "1.82.6",
            extra='\n[package.source]\ntype = "legacy"\nurl = "https://m.example/simple"\n'
            'reference = "mirror"\n',
        )), 0),
        (_poetry_lock(_poetry_row(
            "1.82.6", files="[]", extra='\n[package.source]\ntype = "directory"\nurl = "vendor/litellm"\n'
        )), 0),
        (_poetry_lock(_poetry_row(
            "1.82.6", extra='\n[package.source]\ntype = "git"\nurl = "https://x"\n'
        )), 2),
        (_poetry_lock(_poetry_row("1.82.6", files="[]")), 2),
        (_poetry_lock(_poetry_row(
            "1.82.6", files='[{file = "litellm-1.82.7-py3-none-any.whl", hash = "x"}]'
        )), 2),
        (_poetry_lock(_poetry_row("1.82.6"), lock_version="1.1"), 2),
        (_poetry_lock(_poetry_row("1.82.6"), '[[package]]\nname = "shim"\n'
                      'version = "1.0.0"\noptional = false\nfiles = [{file = '
                      '"litellm-1.82.7-py3-none-any.whl", hash = "sha256:00"}]\n'), 2),
    ],
)
def test_poetry_lock_exact_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, expected: int
) -> None:
    assert _pypi_scan(tmp_path, monkeypatch, "poetry.lock", content) == expected


@pytest.mark.parametrize(("kind", "local", "registry"), [
    ("uv.lock", '[[package]]\nname = "litellm"\nsource = {editable = "."}\n', _uv_row("1.82.6")),
    ("poetry.lock", '[[package]]\nname = "litellm"\nversion = "0.1"\nfiles = []\n'
                    'source = {type = "directory", url = "packages/litellm"}\n', _poetry_row("1.82.6")),
])
def test_python_own_record_beside_registry(tmp_path, monkeypatch, kind, local, registry):
    lock = _uv_lock if kind == "uv.lock" else _poetry_lock
    assert _pypi_scan(tmp_path, monkeypatch, kind, lock(local), "litellm") == 0
    assert _pypi_scan(tmp_path, monkeypatch, kind, lock(local, registry), "litellm") == 2
    assert _pypi_scan(tmp_path, monkeypatch, kind, lock(local, registry)) == 0


@pytest.mark.parametrize(("row", "expected"), [
    ({"version": "==1.82.6"}, 0),
    ({"version": "==1.82.7", "index": "private"}, 2),
    ({"version": "==1.82.6", "index": "missing"}, 2),
    ({"version": "==1.82.6", "git": "https://example.com/repo"}, 2),
    ({"version": ">=1"}, 2),
])
def test_pipfile_category_index_and_exact_pin(tmp_path, monkeypatch, row, expected):
    lock = {"_meta": {"pipfile-spec": 6, "sources": [
        {"name": "private", "url": "https://mirror.example/litellm/simple"},
    ]}, "docs": {"LiteLLM": row}}
    assert _pypi_scan(tmp_path, monkeypatch, "Pipfile.lock", json.dumps(lock)) == expected
    del lock["docs"]["LiteLLM"]
    assert _pypi_scan(tmp_path, monkeypatch, "Pipfile.lock", json.dumps(lock), "litellm") == 0


@pytest.mark.parametrize(("kind", "header", "files"), [
    ("pylock.ci.toml", 'lock-version = "1.0"\n[[packages]]',
     'sdist = {url = "https://example.com/litellm-V.tar.gz"}'),
    ("pdm.lock", '[metadata]\nlock_version = "4.5.0"\n[[package]]',
     'files = [{file = "litellm-V.tar.gz"}]'),
    ("pdm.lock", '[metadata]\nlock_version = "4.5.0"\n[[package]]',
     'files = [{url = "https://example.com/litellm-V.tar.gz"}]'),
])
def test_structured_python_lock_discovery(tmp_path, monkeypatch, kind, header, files):
    lock = header + '\nname = "LiteLLM"\nversion = "1.82.6"\n' + files
    assert _pypi_scan(tmp_path, monkeypatch, kind, lock.replace("V", "1.82.6")) == 0
    assert _pypi_scan(tmp_path, monkeypatch, kind, lock.replace("V", "1.82.7")) == 2
    denied = lock.replace("1.82.6", "1.82.7").replace("V", "1.82.7")
    assert _pypi_scan(tmp_path, monkeypatch, kind, denied) == 2
    metadata = lock.replace("LiteLLM", "example").replace("litellm-V", "example-1.82.6")
    assert _pypi_scan(tmp_path, monkeypatch, kind, metadata + '\nsummary = "LiteLLM"', "litellm") == 0


@pytest.mark.parametrize(("kind", "content"), [
    ("uv.lock", _uv_lock(_uv_row("1.82.7"), _uv_row("1.107.0", wheel="other-1.107.0.tar.gz"))),
    ("poetry.lock", _poetry_lock(_poetry_row("1.82.7"), _poetry_row("1.107.0", files="[]"))),
])
def test_python_mixed_records_keep_only_verified_versions(kind, content):
    evidence = ioc_scan._extract_lockfile_version_info(Path(kind), "litellm", content)
    assert evidence.versions == ("1.82.7",)
    assert evidence.mixed_or_untrusted


@pytest.mark.parametrize(
    ("name", "content", "expected"),
    [
        # A VERSION-only PyPI entry never matches other ecosystems' namesakes.
        ("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "node_modules/litellm": {
                "version": "1.82.7",
                "resolved": "https://registry.npmjs.org/litellm/-/litellm-1.82.7.tgz",
            }}}), 0),
        ("composer.lock", '{"packages":[{"name":"litellm/litellm","version":"1.82.7"}]}', 0),
        ("Gemfile.lock", "GEM\n  specs:\n    litellm (1.82.7)\n", 0),
        ("go.sum", "github.com/x/litellm v1.82.7 h1:abc=\n", 0),
        # The lock generation and index sources cannot be verified.
        ("Pipfile.lock", '{"_meta":{},"default":{"litellm":{"version":"==1.82.6"}}}', 2),
    ],
)
def test_pypi_scoped_entries_only_match_python_lockfiles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    content: str,
    expected: int,
) -> None:
    assert _pypi_scan(tmp_path, monkeypatch, name, content) == expected


def test_plain_entry_keeps_cross_ecosystem_matching_with_pypi_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    records = ("telnyx", "VERSION: PyPI | telnyx | 4.87.1")
    assert _pypi_scan(
        tmp_path, monkeypatch, "requirements.txt", "telnyx==4.87.0\n", *records
    ) == 0
    assert _pypi_scan(
        tmp_path, monkeypatch, "requirements.txt", "telnyx==4.87.1\n", *records
    ) == 2
    (tmp_path / "repo" / "requirements.txt").unlink()
    assert _pypi_scan(
        tmp_path, monkeypatch, "composer.lock",
        '{"packages":[{"name":"telnyx/telnyx-php","version":"2.0.0"}]}', *records,
    ) == 2


@pytest.mark.parametrize("order", [("plain", "scoped"), ("scoped", "plain")])
def test_pep503_equivalent_entries_are_each_classified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, order: tuple[str, str]
) -> None:
    records = {"plain": "LiteLLM", "scoped": "VERSION: PyPI | litellm | 1.82.7"}
    # The scoped entry clears 1.82.6, but the package-wide equivalent still hits.
    assert _pypi_scan(
        tmp_path, monkeypatch, "requirements.txt", "litellm==1.82.6\n",
        *(records[key] for key in order),
    ) == 2


def test_pypi_osv_query_uses_pypi_ecosystem_and_canonical_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "requirements.txt").write_text("LiteLLM==1.82.06.0\n", encoding="utf-8")
    policy = _policy(tmp_path / "ioc.txt", *_PYPI_POLICY)
    payloads: list[dict[str, object]] = []

    class _Response:
        def __enter__(self) -> "_Response":
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def read(self, _limit: int) -> bytes:
            return b'{"vulns": []}'

    def fake_urlopen(request, timeout):  # noqa: ANN001
        payloads.append(json.loads(request.data))
        return _Response()

    monkeypatch.setattr(ioc_scan.urllib.request, "urlopen", fake_urlopen)
    assert _run_main(monkeypatch, repo, policy) == 0
    assert payloads == [{
        "package": {"name": "litellm", "ecosystem": "PyPI"},
        "version": "1.82.6.0",
    }]


@pytest.mark.parametrize(
    "content",
    [
        "\ufefflitellm==1.82.7\n".encode("utf-16-le"),
        "\ufefflitellm==1.82.7\n".encode("utf-16-be"),
        "\ufefflitellm==1.82.7\n".encode("utf-32"),
        b"# -*- coding: utf-7 -*-\nlite+AGw-lm==1.82.7\n",
        b"requests==2.0\n# vim: set fileencoding=latin-1 :\n",
    ],
)
def test_requirements_codecs_pip_honours_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes
) -> None:
    assert _pypi_scan(tmp_path, monkeypatch, "requirements.txt", content) == 3


def test_requirements_invalid_utf8_cannot_clear_a_versioned_hit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = b"requests==2.0\n# old\x85litellm==1.82.7\n"
    assert _pypi_scan(tmp_path, monkeypatch, "requirements.txt", content) == 2
    assert _pypi_scan(
        tmp_path, monkeypatch, "requirements.txt", b"# caf\xe9\nlitellm==1.82.6\n"
    ) == 2
    assert _pypi_scan(
        tmp_path, monkeypatch, "requirements.txt", b"# caf\xe9\nrequests==2.0\n"
    ) == 0


def test_requirements_first_coding_cookie_wins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = b"# coding: utf-8\n# coding: latin-1\nlitellm==1.82.6\n"
    assert _pypi_scan(tmp_path, monkeypatch, "requirements.txt", content) == 0


def test_requirements_utf8_coding_cookie_still_scans(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = b"# -*- coding: utf-8 -*-\nlitellm==1.82.6\n"
    assert _pypi_scan(tmp_path, monkeypatch, "requirements.txt", content) == 0


@pytest.mark.parametrize(
    "content",
    [
        "requests==2.0" + " " * 200_000 + "x\n",
        "litellm" + " " * 200_000 + "x\n",
        "litellm[" + " " * 200_000 + "x\n",
        "# " + "\t " * 100_000 + "\n",
    ],
)
def test_requirements_parsing_is_linear_on_whitespace_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str
) -> None:
    import time

    started = time.monotonic()
    _pypi_scan(tmp_path, monkeypatch, "requirements.txt", content)
    assert time.monotonic() - started < 5


def test_artifact_discovery_covers_pip_link_filenames() -> None:
    link_module = pytest.importorskip("pip._internal.models.link")
    urls = [
        "https://m.example/litellm-1.82.7-py3-none-any.whl",
        "https://m.example/litellm-1.82.7-py3-none-any.whl/",
        "https://m.example/litellm-1.82.7-py3-none-any.whl%2F",
        "https://m.example/litellm-1.82.7-py3-none-any.whl#sha256=00",
        "https://m.example/litellm-1.82.7-py3-none-any.whl?x=1",
        "https://u:p@m.example/litellm-1.82.7-py3-none-any.whl",
        "https://m.example/x%23y/litel%6cm-1.82.7-py3-none-any.whl",
        "https://m.example/a%3Fb/litel%6cm-1.82.7.tar.gz",
        "https://m.example/a%2Flitellm-1.82.7.zip",
        "https://m.example/litel%256cm-1.82.7-py3-none-any.whl",
        "https://m.example/litellm-1!1.82.7+cpu-py3-none-any.whl",
        "https://m.example/litellm-1.82.7-py3-none-any.wh\tl",
        "file:///wheels/litellm-1.82.7-py3-none-any.whl",
    ]
    for url in urls:
        filename = link_module.Link(url).filename
        identity = ioc_scan._pypi_artifact_identity(filename)
        if identity is None:
            continue
        assert ioc_scan._pep503(identity[0]) in ioc_scan._pypi_artifact_names(url), url


# --- pip requirements family and -r / -c includes -------------------------

_REQ_POLICY = ("evilpkg", "VERSION: PyPI | litellm | 1.82.7")


def _req_repo(tmp_path: Path, files: dict[str, str | bytes]) -> Path:
    repo = tmp_path / "repo"
    for name, content in files.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8", newline="")
    repo.mkdir(exist_ok=True)
    return repo


def _req_main(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, str | bytes],
    *records: str,
) -> int:
    repo = _req_repo(tmp_path, files)
    policy = _policy(tmp_path / "ioc.txt", *(records or _REQ_POLICY))
    return _run_main(monkeypatch, repo, policy, "--offline")


_FAMILY_CORPUS = [
    ("", "requirements.txt", True),
    ("", "requirements-dev.txt", True),
    ("", "requirements_test.txt", True),
    ("", "dev-requirements.txt", True),
    ("", "constraints.txt", True),
    ("", "constraints-3.12.txt", True),
    ("", "REQUIREMENTS-DEV.IN", True),
    ("requirements", "base.txt", True),
    ("", "notes.txt", False),
    ("", "Requirements.txt", True),
    ("", "requirements.in", True),
    ("", "CONSTRAINTS-prod.IN", True),
    ("", "ci-ReQuIrEmEnTs.In", True),
    ("", "requirements.txt.bak", False),
    ("envs", "dev.txt", False),
    ("requirements", "base.in", True),
    ("tools/REQUIREMENTS/dev", "linux.IN", True),
    ("tools/Requirements/docs", "notes.TXT", True),
    ("tools/requirements-helper/release", "ci.in", False),
    ("src", "Makefile.in", False),
]


def test_requirements_family_predicate_mirrors_sanitizer() -> None:
    import sanitize_repo

    assert (
        ioc_scan._REQUIREMENTS_NAME_RE.pattern
        == sanitize_repo._REQUIREMENTS_NAME_RE.pattern
    )
    for parent, name, expected in _FAMILY_CORPUS:
        root = Path("/parent/requirements/Repo")
        directory = root / parent
        assert (ioc_scan._lockfile_kind(directory / name, root) == "requirements.txt") is expected
        assert sanitize_repo._is_requirements_file(directory, name, root) is expected


@pytest.mark.parametrize(
    "name", [name if not parent else f"{parent}/{name}"
             for parent, name, expected in _FAMILY_CORPUS if expected]
)
def test_requirements_family_members_are_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    assert _req_main(tmp_path, monkeypatch, {name: "evilpkg==1.0\n"}) == 2


@pytest.mark.parametrize(
    "name", ["notes.txt", "Makefile.in", "envs/dev.txt", "requirements-docs/memo.in"]
)
def test_non_family_files_are_not_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    assert _req_main(tmp_path, monkeypatch, {name: "evilpkg==1.0\n"}) == 0


def test_nested_requirements_prose_without_ioc_is_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _req_main(tmp_path, monkeypatch, {
        "REQUIREMENTS/docs/notes.txt": "Keep development requirements here.\n",
    }) == 0


def test_scan_root_named_requirements_does_not_scan_its_own_txt_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "requirements"
    (repo / "requirements").mkdir(parents=True)
    (repo / "LICENSE.txt").write_text("evilpkg\n", encoding="utf-8")
    (repo / "docs").mkdir()
    (repo / "docs" / "notes.in").write_text("evilpkg\n", encoding="utf-8")
    policy = _policy(tmp_path / "ioc.txt", *_REQ_POLICY)
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0
    (repo / "requirements" / "base.txt").write_text("evilpkg\n", encoding="utf-8")
    assert _run_main(monkeypatch, repo, policy, "--offline") == 2


def test_symlinked_family_member_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _req_repo(tmp_path, {"real.txt": "requests==2.0\n"})
    (repo / "requirements-dev.txt").symlink_to(repo / "real.txt")
    policy = _policy(tmp_path / "ioc.txt", *_REQ_POLICY)
    assert _run_main(monkeypatch, repo, policy, "--offline") == 3


@pytest.mark.parametrize(
    ("content", "expected"),
    [("LiteLLM==1.82.7\n", 2), ("litellm==1.0.0\n", 0), ("litellm>=1.0\n", 2)],
)
def test_exact_pypi_pins_apply_to_every_family_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, expected: int
) -> None:
    files = {"requirements/dev.txt": content}
    assert _req_main(tmp_path, monkeypatch, files) == expected


@pytest.mark.parametrize(
    "directive",
    [
        "-r base.txt",
        "-c base.txt",
        "--requirement base.txt",
        "--requirement=base.txt",
        "-rbase.txt",
        "--requirem base.txt",
        "--cons base.txt",
        "-r\tbase.txt",
        "-r \\\n  base.txt",
        "requests==2.0 -r base.txt",
        '-"r" base.txt',
        "-'r' base.txt",
        "-\\r base.txt",
        '-i https://pypi.org/simple -"r" base.txt',
        '-"-"requirement base.txt',
    ],
)
def test_include_spellings_are_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, directive: str
) -> None:
    files = {"requirements.txt": directive + "\n", "base.txt": "evilpkg\n"}
    assert _req_main(tmp_path, monkeypatch, files) == 2


def test_quoted_include_path_with_space_is_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {"requirements.txt": '-r "my reqs.txt"\n', "my reqs.txt": "evilpkg\n"}
    assert _req_main(tmp_path, monkeypatch, files) == 2


def test_include_chain_relative_paths_and_skipped_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = {
        "app/requirements.txt": "-r ../shared/base.cfg\n",
        "shared/base.cfg": "-c ./pins/c.in\n",
        "shared/pins/c.in": "-r ../../venv/deep.txt\n",
        "venv/deep.txt": "evilpkg==1.0\n",
    }
    assert _req_main(tmp_path, monkeypatch, files) == 2
    assert "venv/deep.txt (read as pip requirements)" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("content", "expected"),
    [("LiteLLM==1.82.7\n", 2), ("litellm==1.0.0\n", 0)],
)
def test_included_non_family_file_uses_requirements_semantics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, expected: int
) -> None:
    files = {"requirements.txt": "-r base.txt\n", "base.txt": content}
    assert _req_main(tmp_path, monkeypatch, files) == expected


def test_included_lockfile_name_is_also_read_as_requirements(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "requirements.txt": "-r Cargo.lock\n",
        "Cargo.lock": "litellm==1.82.7\n",
    }
    assert _req_main(tmp_path, monkeypatch, files) == 2


def test_includes_resolve_per_including_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "svc-a/requirements.txt": "-r base.txt\n",
        "svc-a/base.txt": "requests==2.0\n",
        "svc-b/requirements.txt": "-r base.txt\n",
        "svc-b/base.txt": "evilpkg\n",
    }
    assert _req_main(tmp_path, monkeypatch, files) == 2


@pytest.mark.parametrize(
    "content",
    [
        b"foo\x85-r evil.txt\n",          # latin-1 NEL line break
        b"foo==1.0 # \x81\\\n-r evil.txt\n",  # GBK swallows the continuation
        b"\xa1\xa1-r evil.txt\n",            # GBK/cp949 ideographic space
        b"\x81\x40-r evil.txt\n",            # cp932 ideographic space
        b"-r\x81\x40evil.txt\n",             # ... between option and target
        b"# note\x816\xa65-r evil.txt\n",    # GB18030 U+2028 line separator
    ],
)
def test_non_utf8_locale_views_expose_hidden_includes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes
) -> None:
    files = {"requirements.txt": content, "evil.txt": "evilpkg\n"}
    assert _req_main(tmp_path, monkeypatch, files) == 2


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (b"# note\x816\xa65-r\xa1\xa1evil.in\n", 3),  # GB18030 U+2028 + U+3000
        (b"# caf\xe9 -c pins\n", 3),
        (b"# caf\xe9\ndjango-cors-headers==4.0\n", 3),  # blunt: any `-c` refuses
        (b"# caf\xe9\nrequests==2.0 --hash=sha256:00\n", 0),
        (b"# caf\xe9\nrequests==2.0\n--pre\n", 0),
        (b"#a\\\n-\\\x816\xa65r\xa1\xa1evil.in\n", 3),  # comment ending in `\\`
        (b"#a\\\n-\\\nr\xa1\xa1evil.in\n", 3),
        (b"requests==2.0\\\r\x816\xa65-\\\x816\xa65r\xa1\xa1evil.in\n", 3),  # CR+U+2028
        # valid-UTF-8 NBSP is a separator here but `\u807d` (not space) in GBK
        (b"# caf\xe9\n-c decoy.txt\xc2\xa0# -r evil.in\n", 3),
        (b"# caf\xe9 --requirement=x\n", 3),
        (b"# note\x816\xa65-\\\nr\xa1\xa1evil.in\n", 3),  # continuation splits -r
        (b"# caf\xe9\n-\\\x816\xa65r evil.in\n", 3),  # ... across a GB18030 U+2028
        (b"requests==2.0\\\n\n-\\\nr\xa1\xa1evil.in\n", 3),  # one line per `\\`
        (b"a\\\xe9\x85-\\\nr x\n", 3),
    ],
)
def test_non_utf8_requirements_with_include_text_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: bytes, expected: int
) -> None:
    files = {"requirements.txt": content, "\u3000evil.in": "evilpkg\n"}
    assert _req_main(tmp_path, monkeypatch, files) == expected


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        # pip < 25.0 decodes valid UTF-8 with a cp932/GBK locale: `丁` swallows
        # the continuation backslash and `-r base.in` stands alone.
        ("requests==2.31.0\nfoo\u4e01\\\n-r base.in\n", 2),
        # Best effort only: ordinary UTF-8 comments never refuse.
        ("# \u2014 run: pip install -r missing.txt -c also-missing.txt\n"
         "python-jose==3.3.0  # \u2014 pre-commit\n", 0),
    ],
)
def test_valid_utf8_locale_views_are_best_effort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str, expected: int
) -> None:
    files = {"requirements.txt": content, "base.in": "LiteLLM==1.82.7\n"}
    assert _req_main(tmp_path, monkeypatch, files) == expected


@pytest.mark.parametrize(("nested", "expected"), [("-r gone.txt\n", 0), ("evilpkg\n", 2)])
def test_speculative_include_keeps_hits_but_not_coverage_gaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, nested: str, expected: int
) -> None:
    files = {
        "requirements.txt": "# \u2014 see: pip install -r docs.txt\nrequests==2.0\n",
        "docs.txt": nested,
    }
    assert _req_main(tmp_path, monkeypatch, files) == expected


@pytest.mark.parametrize("strict_includer", ["requirements-dev.txt", "z-requirements.txt"])
def test_target_reached_strictly_and_speculatively_is_strict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    strict_includer: str,
) -> None:
    files = {
        "requirements.txt": "# \u2014 pip install -r base.txt\n",
        strict_includer: "-r base.txt\n",  # sorts before / after the comment
        "base.txt": "-r gone.txt\n",
    }
    assert _req_main(tmp_path, monkeypatch, files) == 3
    files["base.txt"] = "requests\n"
    assert _req_main(tmp_path / "b", monkeypatch, files) == 0
    assert "3 lockfile(s)" in capsys.readouterr().out


def test_locale_views_reuse_cached_include_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {"requirements.txt": "# caf\u00e9\n" + "-r base.txt\n" * 50, "base.txt": "x\n"}
    calls = 0
    real = ioc_scan._resolve_include

    def counting(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(ioc_scan, "_resolve_include", counting)
    assert _req_main(tmp_path, monkeypatch, files) == 0
    assert calls == 1


@pytest.mark.parametrize("limit", ["_LOCKFILE_COUNT_LIMIT", "_INCLUDE_TARGET_LIMIT"])
def test_speculative_targets_cannot_starve_a_genuine_include(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str
) -> None:
    files = {
        # scanned first (`-` sorts before `.`): comment-only references
        "requirements-dev.txt": "# \u2014 pip install -r s1.txt -r s2.txt -r s3.txt\n",
        "requirements.txt": "-r real.txt\n",
        "real.txt": "evilpkg\n",
        **{f"s{i}.txt": "requests\n" for i in (1, 2, 3)},
    }
    monkeypatch.setattr(ioc_scan, limit, 3)
    assert _req_main(tmp_path, monkeypatch, files) == 2


def test_cached_include_does_not_bypass_spelling_checks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "requirements.txt": '-r base.in\n-r "x\\foo/../base.in"\n',
        "base.in": "requests==2.0\n",
        "x/base.in": "evilpkg\n",
    }
    assert _req_main(tmp_path, monkeypatch, files) == 3


def test_include_and_pnpm_parsing_stay_linear(tmp_path: Path) -> None:
    import time

    line = "requests==2.0" + " " * 200_000 + "--hash=sha256:00"
    started = time.monotonic()
    assert ioc_scan._line_include_targets(line) == []
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n"
        "importers:\n  .:\n    dependencies:\n      keyv:\n"
        "        specifier: 6.0.0\n"
        "        version: 6.0.0" + "(" * 200_000 + "\n"
        "packages:\n  keyv@6.0.0:\n    resolution: {integrity: sha512-test}\n",
        encoding="utf-8",
    )
    info = ioc_scan._extract_pnpm_lock_version_info(repo / "pnpm-lock.yaml", "keyv")
    assert info.mixed_or_untrusted
    assert time.monotonic() - started < 5


@pytest.mark.parametrize(
    "files",
    [
        {"requirements.txt": "-r requirements.txt\n"},
        {"requirements.txt": "-r a.txt\n", "a.txt": "-r requirements.txt\n"},
    ],
)
def test_include_cycles_terminate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, str]
) -> None:
    assert _req_main(tmp_path, monkeypatch, files) == 0


def test_discovered_and_included_file_is_scanned_once(tmp_path: Path) -> None:
    repo = _req_repo(
        tmp_path,
        {"requirements.txt": "-r requirements-dev.txt\n",
         "requirements-dev.txt": "evilpkg\n"},
    )
    iocs, _ = ioc_scan.load_ioc_list(_policy(tmp_path / "ioc.txt", *_REQ_POLICY))
    lockfiles, _, _ = ioc_scan.discover_lockfiles(repo)
    includes: list[ioc_scan.RequirementsInclude] = []
    hits, unreadable = ioc_scan.ioc_grep(lockfiles, iocs, root=repo, includes=includes)
    assert [(hit.lockfile.name, hit.ioc) for hit in hits] == [
        ("requirements-dev.txt", "evilpkg")
    ]
    assert unreadable == []
    assert [record.outcome for record in includes] == []  # already queued


@pytest.mark.parametrize(
    ("directive", "reason"),
    [
        ("-r https://user:tok@host.example/p?q=1", "remote include"),
        ("-c file:///etc/c.txt", "remote include"),
        ("-r ${DIR}/x.txt", "environment-dependent include"),
        ("--${OPT}=hidden.in", "environment-dependent directive"),
        ("${LINE}", "environment-dependent directive"),
        ("-r ../outside.txt", "outside the scanned tree"),
        ("-r /etc/hosts", "outside the scanned tree"),
        ("-r nope.txt", "include target missing"),
        ("-r 'deps\\evil.txt'", "spelled for another OS"),
        ("-r evil.txt.", "spelled for another OS"),
        ("-r C:evil.txt", "spelled for another OS"),
        ("-r bad\x00name.txt", "include target missing"),
    ],
)
def test_uninspectable_includes_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    directive: str,
    reason: str,
) -> None:
    files = {"requirements.txt": directive + "\n", "hidden.in": "evilpkg\n"}
    assert _req_main(tmp_path, monkeypatch, files) == 3
    err = capsys.readouterr().err
    assert reason in err
    assert "tok" not in err and "/p" not in err and "q=1" not in err
    # A NOTE or refusal never masks a hit elsewhere.
    (tmp_path / "repo" / "constraints.txt").write_text("evilpkg\n", encoding="utf-8")
    policy = tmp_path / "ioc.txt"
    assert _run_main(monkeypatch, tmp_path / "repo", policy, "--offline") == 2


def test_env_reference_inside_a_value_is_not_a_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "requirements.txt": "git+https://${TOKEN}@host.example/x.git\n"
        "-e ${DIR}/pkg\n"
        "--find-links ${WHEELHOUSE}\n"
        "requests==2.0 ${EXTRA}\n"
    }
    assert _req_main(tmp_path, monkeypatch, files) == 0


@pytest.mark.parametrize("kind", ["symlink-file", "symlink-dir", "fifo"])
def test_include_through_symlink_or_special_file_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    repo = _req_repo(tmp_path, {"real/base.txt": "requests==2.0\n"})
    if kind == "symlink-file":
        (repo / "base.txt").symlink_to(repo / "real" / "base.txt")
        directive = "-r base.txt"
    elif kind == "symlink-dir":
        (repo / "linked").symlink_to(repo / "real")
        directive = "-r linked/base.txt"
    else:
        import os

        os.mkfifo(repo / "fifo.txt")
        directive = "-r fifo.txt"
    (repo / "requirements.txt").write_text(directive + "\n", encoding="utf-8")
    policy = _policy(tmp_path / "ioc.txt", *_REQ_POLICY)
    assert _run_main(monkeypatch, repo, policy, "--offline") == 3


def test_dotdot_include_through_a_symlink_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """pip < 24.3 walks `venv/..` through the `venv` symlink itself."""
    repo = _req_repo(
        tmp_path,
        {"requirements.txt": "-r venv/../clean.txt\n", "clean.txt": "requests\n",
         "sub/clean.txt": "evilpkg\n", "sub/deep/x": ""},
    )
    (repo / "venv").symlink_to(repo / "sub" / "deep")
    policy = _policy(tmp_path / "ioc.txt", *_REQ_POLICY)
    assert _run_main(monkeypatch, repo, policy, "--offline") == 3
    (repo / "venv").unlink()
    (repo / "venv").mkdir()
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0


@pytest.mark.parametrize(
    "files",
    [
        # The normalized spelling resolved first must not answer for `venv/..`.
        {"requirements.txt": "-r clean.txt\n-r venv/../clean.txt\n"},
        {"requirements.txt": "-r venv/../clean.txt\n-r clean.txt\n"},
        # `requirements-dev.txt` is scanned first and warms the cache.
        {"requirements-dev.txt": "-r clean.txt\n",
         "requirements.txt": "-r venv/../clean.txt\n"},
    ],
)
def test_dotdot_include_is_not_answered_by_a_cached_spelling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, str]
) -> None:
    repo = _req_repo(
        tmp_path,
        {**files, "clean.txt": "requests\n", "sub/clean.txt": "evilpkg\n",
         "sub/deep/x": ""},
    )
    (repo / "venv").symlink_to(repo / "sub" / "deep")
    policy = _policy(tmp_path / "ioc.txt", *_REQ_POLICY)
    assert _run_main(monkeypatch, repo, policy, "--offline") == 3
    (repo / "venv").unlink()
    (repo / "venv").mkdir()
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0


def test_oversized_or_foreign_codec_include_target_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ioc_scan, "_LOCKFILE_SIZE_LIMIT", 64)
    files = {"requirements.txt": "-r big.txt\n", "big.txt": "x" * 100 + "\n"}
    assert _req_main(tmp_path, monkeypatch, files) == 3
    monkeypatch.undo()
    files = {
        "requirements.txt": "-r wide.txt\n",
        "wide.txt": "requests\n".encode("utf-16"),
    }
    assert _req_main(tmp_path / "b", monkeypatch, files) == 3


def test_include_count_and_target_limits_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = "".join(f"-r r{index}.txt\n" for index in range(5))
    files = {"requirements.txt": lines}
    files.update({f"r{index}.txt": "requests\n" for index in range(5)})
    monkeypatch.setattr(ioc_scan, "_LOCKFILE_COUNT_LIMIT", 3)
    assert _req_main(tmp_path, monkeypatch, files) == 3
    monkeypatch.setattr(ioc_scan, "_LOCKFILE_COUNT_LIMIT", 1024)
    monkeypatch.setattr(ioc_scan, "_INCLUDE_TARGET_LIMIT", 3)
    assert _req_main(tmp_path / "b", monkeypatch, files) == 3
    monkeypatch.setattr(ioc_scan, "_INCLUDE_TARGET_LIMIT", 10)
    assert _req_main(tmp_path / "c", monkeypatch, files) == 0


def test_directory_include_is_a_non_gating_note(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _req_repo(tmp_path, {"requirements.txt": "-r deps\n"})
    (repo / "deps").mkdir()
    policy = _policy(tmp_path / "ioc.txt", *_REQ_POLICY)
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0
    assert "include target is a directory" in capsys.readouterr().err


@pytest.mark.parametrize(
    "files",
    [
        {"yarn.lock": "# -r evil.txt\n", "evil.txt": "evilpkg\n"},
        {"requirements.txt": "-C evil.txt\n", "evil.txt": "evilpkg\n"},
    ],
)
def test_include_syntax_outside_pip_includes_is_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: dict[str, str]
) -> None:
    assert _req_main(tmp_path, monkeypatch, files) == 0


def test_shell_split_matches_shlex() -> None:
    import random
    import shlex

    rng = random.Random(1022)
    alphabet = ["a", "r", "-", " ", "\t", "\n", '"', "'", "\\", "$", "#"]
    for _ in range(20_000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
        try:
            expected: object = shlex.split(text)
        except ValueError:
            expected = ValueError
        try:
            actual: object = ioc_scan._shell_split(text)
        except ValueError:
            actual = ValueError
        assert actual == expected, repr(text)


def test_long_include_word_and_oversized_listing_stay_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time

    started = time.monotonic()
    assert ioc_scan._line_include_targets("-r " + "a" * 2_000_000) == ["a" * 2_000_000]
    assert time.monotonic() - started < 5
    files = {"requirements.txt": "".join(f"-r big/t{i}.in\n" for i in range(50))}
    files.update({f"big/f{i}": "" for i in range(30)})
    repo = _req_repo(tmp_path, files)
    monkeypatch.setattr(ioc_scan, "_DISCOVERY_ENTRY_LIMIT", 20)
    calls = 0
    real_scandir = ioc_scan.os.scandir

    def counting_scandir(path: str):
        nonlocal calls
        if str(path).endswith("big"):
            calls += 1
        return real_scandir(path)

    monkeypatch.setattr(ioc_scan.os, "scandir", counting_scandir)
    listings = ioc_scan._DirectoryListings()
    for index in range(50):
        outcome, reason, _ = ioc_scan._resolve_include(
            repo, repo / "requirements.txt", f"big/t{index}.in", listings
        )
        assert (outcome, reason) == ("refused", "include limit exceeded")
    assert calls == 1


def test_directory_listing_budget_counts_each_entry_once(tmp_path: Path) -> None:
    files = {f"d{i}/f{j}.txt": "x\n" for i in range(4) for j in range(3)}
    repo = _req_repo(tmp_path, {**files, "requirements.txt": ""})
    listings = ioc_scan._DirectoryListings()
    for _ in range(3):  # repeated resolution reuses cached listings
        for i in range(4):
            outcome, _, _ = ioc_scan._resolve_include(
                repo, repo / "requirements.txt", f"d{i}/f0.txt", listings
            )
            assert outcome == "follow"
    # root (4 dirs + requirements.txt) + 4 x 3 files, each counted once
    assert listings.examined == 5 + 12


def test_line_include_targets_superset() -> None:
    targets = ioc_scan._line_include_targets
    assert targets("-r a.txt -r b.txt") == ["a.txt", "b.txt"]
    assert targets("foo==1.0 -r x.txt") == ["x.txt"]
    assert targets("--re x.txt") == ["x.txt"]
    assert targets("--con=y.txt") == ["y.txt"]
    assert targets("-C x.txt --config-settings=y") == []
    assert targets("foo-r==1.0") == []


def test_classification_keeps_one_path_under_two_kinds(tmp_path: Path) -> None:
    lockfile = tmp_path / "Cargo.lock"
    lockfile.write_text("litellm==1.82.7\n", encoding="utf-8")
    policy = _policy(tmp_path / "ioc.txt", "VERSION: PyPI | litellm | 1.82.7")
    iocs, _ = ioc_scan.load_ioc_list(policy)
    entry = iocs["litellm"]
    hits = [
        ioc_scan.IocHit(
            lockfile=lockfile, ioc="litellm", lockfile_line_no=1,
            ioc_line_no=entry.line_no, version_evidence=entry.version_evidence,
            lockfile_kind=kind,
        )
        for kind in ("requirements.txt", "requirements.txt", "Cargo.lock")
    ]
    classified = ioc_scan.classify_ioc_hits(hits)
    assert [hit.verification for hit in classified] == [
        "ioc-list-version-match", "name-only"
    ]


def test_case_variant_include_spelling_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = {"requirements.txt": "-r EVIL.txt\n", "evil.txt": "requests\n"}
    assert _req_main(tmp_path, monkeypatch, files) == 3
    assert "--submodules" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        # cookiecutter-style split layout
        ({"requirements/base.txt": "django==5.0\n",
          "requirements/local.txt": "-r base.txt\npytest==8.0\n"}, 0),
        # docs requirements reusing the root file
        ({"requirements.txt": "requests==2.0\n",
          "docs/requirements.txt": "-r ../requirements.txt\nsphinx\n"}, 0),
        ({"requirements.txt": "--extra-index-url https://download.pytorch.org/whl/cpu\n"
          "torch==2.4.0\n"}, 0),
        ({"requirements.txt": "-e .\n"}, 0),
        ({"requirements.txt": "--extra-index-url https://${TOKEN}@host.example/simple\n"
          "private-pkg==1.0\n"}, 0),
        # remote constraints (Airflow style) and Docker-absolute paths refuse
        ({"requirements.txt": "-c https://raw.githubusercontent.com/apache/airflow/"
          "constraints-2.10.0/constraints-3.12.txt\n"}, 3),
        ({"requirements.txt": "-r /app/requirements/base.txt\n"}, 3),
    ],
)
def test_ordinary_requirements_layouts_have_pinned_exits(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    files: dict[str, str],
    expected: int,
) -> None:
    assert _req_main(tmp_path, monkeypatch, files) == expected


def test_multibyte_absorbed_backslash_cannot_merge_an_include(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {
        "requirements.txt": b"--index-url https://example.org/\x81\\ -r hidden.in\n",
        "hidden.in": "evilpkg\n",
    }
    assert _req_main(tmp_path, monkeypatch, files) == 2


def test_include_directory_listing_budget_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {"requirements.txt": "-r node_modules/base.in\n", "node_modules/base.in": "x\n"}
    files.update({f"node_modules/pkg{index}": "" for index in range(20)})
    monkeypatch.setattr(ioc_scan, "_DISCOVERY_ENTRY_LIMIT", 10)
    assert _req_main(tmp_path, monkeypatch, files) == 3


# --- RubyGems (Gemfile.lock) exact versions -----------------------------------

_GEM_POLICY = ("VERSION: RubyGems | Dendreo | 1.1.3",)
_GEM_TAIL = "\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  Dendreo\n\nBUNDLED WITH\n   4.1.1\n"
_RAILS_TAIL = _GEM_TAIL.replace("  Dendreo\n", "  rails\n")


def _gem_lock(*rows: str, tail: str = _GEM_TAIL) -> str:
    return (
        "GEM\n  remote: https://rubygems.org/\n  specs:\n"
        + "".join(f"{row}\n" for row in rows)
        + tail
    )


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (_gem_lock("    Dendreo (1.1.2)"), 0),
        (_gem_lock("    Dendreo (1.1.3)"), 2),
        # Gem::Version equality, not text equality.
        (_gem_lock("    Dendreo (1.1.3.0)"), 2),
        (_gem_lock("    Dendreo (1.1.30)"), 0),
        (_gem_lock("    Dendreo (1.1.3.1)"), 0),
        # Every platform variant counts; the platform is not part of the version.
        (_gem_lock("    Dendreo (1.1.3-x86_64-linux)"), 2),
        (_gem_lock("    Dendreo (1.1.2-arm64-darwin)"), 0),
        (_gem_lock("    Dendreo (1.1.2)", "    Dendreo (1.1.3-java)"), 2),
        # Named only in metadata: no resolved release in this file.
        (_gem_lock("    rails (7.1.0)", "      Dendreo (>= 1.0)", tail=_RAILS_TAIL), 0),
        (_gem_lock("    rails (7.1.0)", tail=_RAILS_TAIL
                   + "\nCHECKSUMS\n  Dendreo (1.1.3) sha256=00\n"), 0),
        # CRLF is Bundler's own split; an unusual published name elsewhere is fine.
        (_gem_lock("    Dendreo (1.1.2)").replace("\n", "\r\n"), 0),
        (_gem_lock("    _ (1.4)", "    Dendreo (1.1.2)"), 0),
        # Bundler 4.1 metadata sections.
        (_gem_lock("    Dendreo (1.1.2)", tail=_GEM_TAIL
                   + "\nCONTENT ADDRESSES\n  Dendreo (1.1.2-x86_64-linux) 0123abcd\n"
                   "\nRUBY ABIS\n  3.4\n\nOVERRIDES\n  Dendreo (>= 1.0)\n"), 0),
        (_gem_lock("    Dendreo (1.1.3)", tail=_GEM_TAIL
                   + "\nCONTENT ADDRESSES\n  Dendreo (1.1.3-x86_64-linux) 0123abcd\n"
                   "\nRUBY ABIS\n  3.4\n\nOVERRIDES\n  Dendreo (>= 1.0)\n"), 2),
        # A plugin source beside the target is fine; a plugin-resolved target is not.
        ("PLUGIN SOURCE\n  type: example\n  Custom_Key: x\n  specs:\n    other (1.0)\n\n"
         + _gem_lock("    Dendreo (1.1.2)"), 0),
        ("PLUGIN SOURCE\n  type: example\n  specs:\n    Dendreo (1.1.2)\n\n"
         + _gem_lock("    rails (7.1.0)"), 2),
        # GIT / PATH specs carry gemspec versions, not registry releases.
        (_gem_lock("    Dendreo (1.1.2)")
         + "\nGIT\n  remote: https://example.invalid/d.git\n  revision: abc\n  specs:\n"
         "    Dendreo (1.1.2)\n", 2),
        ("PATH\n  remote: ../d\n  specs:\n    Dendreo (1.1.2)\n\n"
         + _gem_lock("    Dendreo (1.1.2)"), 2),
        ("PATH\n  remote: /abs/d\n  specs:\n    Dendreo (1.1.2)\n\n"
         + _gem_lock("    Dendreo (1.1.2)"), 2),
        ("PATH\n  remote: ~/d\n  specs:\n    Dendreo (1.1.3)\n\n"
         + _gem_lock("    Dendreo (1.1.2)"), 2),
        # A non-default gemspec glob can reach outside the remote; a malformed
        # PATH version is not a gemspec Bundler could load.
        ("PATH\n  remote: .\n  glob: ../../*.gemspec\n  specs:\n    Dendreo (1.1.3)\n\n"
         + _gem_lock("    rails (7.1.0)"), 2),
        ("PATH\n  remote: .\n  glob: {,*,*/*}.gemspec\n  specs:\n    Dendreo (1.1.3)\n\n"
         + _gem_lock("    rails (7.1.0)"), 0),
        ("PATH\n  remote: .\n  specs:\n    Dendreo (1.1.3 x)\n\n"
         + _gem_lock("    rails (7.1.0)"), 2),
        ("PATH\n  remote: .\n  root_path: /elsewhere\n  specs:\n    Dendreo (1.1.3)\n\n"
         + _gem_lock("    rails (7.1.0)"), 2),
        # An in-tree PATH gem is the project's own: no release, no version.
        ("PATH\n  remote: vendor/d\n  specs:\n    Dendreo (1.1.3)\n\n"
         + _gem_lock("    Dendreo (1.1.2)"), 0),
        ("PATH\n  remote: .\n  specs:\n    Dendreo (1.1.3)\n      rails (>= 7)\n\n"
         + _gem_lock("    rails (7.1.0)"), 0),
        # Anything Bundler might read differently keeps the hit.
        ("FOO\n  x\n\n" + _gem_lock("    Dendreo (1.1.2)"), 2),
        (_gem_lock("    Dendreo (1.1.2)").replace("GEM\n", "GEM \n", 1), 2),
        ("\ufeff" + _gem_lock("    Dendreo (1.1.2)"), 2),
        (_gem_lock("    Dendreo (1.1.2)\r    Dendreo (1.1.3)"), 2),
        (_gem_lock("    Dendreo (1.1.2)", tail="\r"), 2),
        (_gem_lock("    Dendreo (1.1.2)", tail=_GEM_TAIL.replace("  ruby\n", "  ruby\r\r\n")), 2),
        (_gem_lock("    Dendreo (1.1.2)", tail=_GEM_TAIL + "  =======\n"), 2),
        ("    Dendreo (1.1.2)\n", 2),
        ("GEM\n  remote: https://rubygems.org/\n\nDEPENDENCIES\n  Dendreo\n", 2),
        ("GEM\n    Dendreo (1.1.2)\n  specs:\n", 2),
        (_gem_lock("    Dendreo (1.1.2) x"), 2),
        (_gem_lock("\tDendreo (1.1.2)"), 2),
        (_gem_lock("    Dendreo (1.1.2-)"), 2),
        (_gem_lock("    rails (7.1.0)", "  specs:", "    Dendreo (1.1.2)"), 2),
        # A dependency row with no spec before it: Bundler cannot parse it.
        (_gem_lock("      Dendreo (>= 1.0)", "    rails (7.1.0)"), 2),
        # Bundler keeps its last spec across source headers: this attaches to `other`.
        ("PATH\n  remote: vendor/o\n  specs:\n    other (1.0)\n\n"
         + _gem_lock("      Dendreo (>= 1.0)", "    rails (7.1.0)"), 0),
        # Bundler reads `x! (v)` as gem `x` with a pin marker and no version.
        (_gem_lock("    Dendreo (1.1.2)", "    rails! (7.1.0)"), 2),
        (_gem_lock("    Dendreo (1.1.2)").encode() + b"   4.1.1 \xff\n", 2),
    ],
)
def test_gemfile_lock_exact_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str | bytes, expected: int
) -> None:
    assert _pypi_scan(tmp_path, monkeypatch, "Gemfile.lock", content, *_GEM_POLICY) == expected


@pytest.mark.parametrize(
    ("policy_version", "locked", "expected"),
    [
        ("1.0.rc1", "1.0.rc1.0", 2),
        ("1.0.rc1", "1.0.rc2", 0),
        ("1.0.a", "1.a", 2),
        ("1.a.0.b", "1.a.b", 2),
        ("1.1.3.0", "1.1.3", 2),
    ],
)
def test_gemfile_lock_versions_compare_as_gem_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    policy_version: str, locked: str, expected: int,
) -> None:
    content = _gem_lock(f"    Dendreo ({locked})")
    record = f"VERSION: RubyGems | Dendreo | {policy_version}"
    assert _pypi_scan(tmp_path, monkeypatch, "Gemfile.lock", content, record) == expected


def test_gemfile_lock_lists_a_gem_named_underscore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = "VERSION: RubyGems | _ | 1.4"
    for version, expected in (("1.4", 2), ("1.3", 0)):
        content = _gem_lock(f"    _ ({version})", "    Dendreo (1.1.2)")
        assert _pypi_scan(tmp_path, monkeypatch, "Gemfile.lock", content, record) == expected


def test_gemfile_lock_path_only_read_keeps_line_endings(tmp_path: Path) -> None:
    lockfile = tmp_path / "Gemfile.lock"
    lockfile.write_bytes(_gem_lock("    Dendreo (1.1.2)").encode() + b"\r")
    assert ioc_scan._extract_lockfile_version_info(
        lockfile, "Dendreo"
    ).mixed_or_untrusted
    lockfile.write_bytes(_gem_lock("    Dendreo (1.1.2)").replace("\n", "\r\n").encode())
    assert ioc_scan._extract_lockfile_version_info(
        lockfile, "Dendreo"
    ) == ioc_scan.LockfilePackageVersions(versions=("1.1.2",))


_BUNDLER_LOCKFILE_PATHS = (
    "gems.locked",
    "sub/gems.locked",
    "Gemfile.next.lock",
    "Gemfile_next.lock",
    "Gemfile.rails-7.0.lock",
    "Gemfile-rails8.0.lock",
    "gemfiles/rails_7.1.gemfile.lock",
    "gemfiles/_rails_edge.gemfile.lock",  # Appraisal turns a leading `-` into `_`
    "Gemfile." + "v" * 200 + ".lock",
)


@pytest.mark.parametrize("relative", _BUNDLER_LOCKFILE_PATHS)
@pytest.mark.parametrize(
    ("content", "expected"),
    [
        (_gem_lock("    Dendreo (1.1.3)"), 2),
        (_gem_lock("    Dendreo (1.1.2)"), 0),
        ("GIT\n  remote: https://example.invalid/d.git\n  revision: abc\n  specs:\n"
         "    Dendreo (1.1.2)\n\n" + _gem_lock("    rails (7.1.0)"), 2),
    ],
)
def test_every_bundler_lockfile_name_is_read_as_gemfile_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: str, content: str,
    expected: int,
) -> None:
    (tmp_path / "repo" / relative).parent.mkdir(parents=True, exist_ok=True)
    assert _pypi_scan(tmp_path, monkeypatch, relative, content, *_GEM_POLICY) == expected


def test_bundler_lockfile_name_matches_a_package_wide_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    content = _gem_lock("    Dendreo (1.1.2)")
    assert _pypi_scan(tmp_path, monkeypatch, "gems.locked", content, "Dendreo") == 2


@pytest.mark.parametrize(
    "relative",
    [
        "gemfiles/._rails_7.gemfile.lock",  # AppleDouble metadata
        "rails_7.gemfile.lock",  # outside a gemfiles/ directory
        "Gemfile..lock",
        "gems.locked.bak",
    ],
)
def test_other_lock_names_are_not_bundler_lockfiles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: str
) -> None:
    (tmp_path / "repo" / relative).parent.mkdir(parents=True, exist_ok=True)
    content = _gem_lock("    Dendreo (1.1.3)")
    assert _pypi_scan(tmp_path, monkeypatch, relative, content, *_GEM_POLICY) == 0


def test_scan_root_named_gemfiles_is_not_an_appraisal_directory(tmp_path: Path) -> None:
    root = tmp_path / "gemfiles"
    root.mkdir()
    assert ioc_scan._lockfile_kind(root / "rails.gemfile.lock", root) is None
    assert ioc_scan._lockfile_kind(root / "x" / "gems.locked", root) == "Gemfile.lock"


def test_gemfile_lock_clears_per_file(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    for sub, version in (("a", "1.1.2"), ("b", "1.1.3")):
        (repo / sub).mkdir(parents=True)
        (repo / sub / "Gemfile.lock").write_text(
            _gem_lock(f"    Dendreo ({version})"), encoding="utf-8"
        )
    hits = _scan_hits(repo, _policy(tmp_path / "ioc.txt", *_GEM_POLICY))
    assert [(hit.lockfile.parent.name, hit.versions, hit.ecosystem) for hit in hits] == [
        ("b", ("1.1.3",), "RubyGems")
    ]


@pytest.mark.parametrize(
    ("name", "content", "expected"),
    [
        ("Gemfile.lock", _gem_lock("    solana-keypair (0.1.0)"), 2),
        ("Gemfile.lock", _gem_lock("    solana-keypair (0.2.0)"), 0),
        ("requirements.txt", "solana_keypair==0.1.0\n", 0),
        ("Cargo.lock", 'version = 4\n\n[[package]]\nname = "solana-keypair"\n'
         'version = "0.1.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n', 0),
        ("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "node_modules/solana-keypair": {
                "version": "0.1.0",
                "resolved": "https://registry.npmjs.org/solana-keypair/-/solana-keypair-0.1.0.tgz",
            }}}), 0),
    ],
)
def test_rubygems_scoped_entries_only_match_gemfile_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, content: str, expected: int
) -> None:
    record = "VERSION: RubyGems | solana-keypair | 0.1.0"
    assert _pypi_scan(tmp_path, monkeypatch, name, content, record) == expected


@pytest.mark.parametrize(
    ("record", "valid"),
    [
        ("Dendreo | 1.1.3", True),
        ("x | 1.0.0.pre.rc1", True),
        ("_ | 1.4", True),
        ("Dendreo | 1.1.3-x86_64-linux", False),
        ("Dendreo | 1.0.0-rc1", False),
        ("Dendreo | v1.0", False),
        ("Dendreo | 1..2", False),
        ("Dendreo | 1.", False),
        ("Dendreo | ١.0", False),
        ("@s/x | 1.0", False),
        ("a+b | 1.0", False),
        ("bundler | 2.5.0", False),
    ],
)
def test_rubygems_policy_validation(tmp_path: Path, record: str, valid: bool) -> None:
    policy = _policy(tmp_path / "ioc.txt", f"VERSION: RubyGems | {record}")
    if valid:
        ioc_scan.load_ioc_list(policy)
    else:
        with pytest.raises(ioc_scan.IocListError):
            ioc_scan.load_ioc_list(policy)


def test_gemfile_lock_osv_query_uses_rubygems_base_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Gemfile.lock").write_text(
        _gem_lock("    Dendreo (1.1.2-x86_64-linux)"), encoding="utf-8"
    )
    calls: list[tuple[str, str | None, str]] = []

    def fake_query(
        package: str, version: str | None = None, *, ecosystem: str
    ) -> ioc_scan.OsvApiClassification:
        calls.append((package, version, ecosystem))
        return ioc_scan.OsvApiClassification(
            status="success", vulns=[{"id": "MAL-2099-1"}]
        )

    monkeypatch.setattr(ioc_scan, "query_osv_api", fake_query)
    hits = _scan_hits(repo, _policy(tmp_path / "ioc.txt", *_GEM_POLICY), use_osv=True)
    assert calls == [("Dendreo", "1.1.2", "RubyGems")]
    assert [(hit.versions, hit.verification) for hit in hits] == [
        (("1.1.2",), "osv-malicious-version-match")
    ]


# --- The project's own packages are not dependencies (package-lock) -----------

_OWN_NOTE = "names its own project or workspace package like a listed malicious package"
_REG = "https://registry.npmjs.org"


def _workspace_lock(link: dict | None = None, target: dict | None = None, **extra) -> str:
    packages = {
        "": {"name": "monorepo", "workspaces": ["packages/*"]},
        "packages/http-example": {"version": "0.211.0"} if target is None else target,
        "node_modules/http-example": (
            {"resolved": "packages/http-example", "link": True} if link is None else link
        ),
    }
    packages.update(extra)
    return json.dumps({"name": "monorepo", "lockfileVersion": 3, "packages": packages})


def _own_scan(tmp_path, monkeypatch, capsys, lockfile: str, *records: str) -> tuple[int, str]:
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    (repo / "package-lock.json").write_text(lockfile, encoding="utf-8")
    code = _run_main(monkeypatch, repo, _policy(tmp_path / "ioc.txt", *records), "--offline")
    return code, capsys.readouterr().err


@pytest.mark.parametrize(
    "records",
    [("VERSION: npm | http-example | 55.33.111",), ("http-example",)],
)
def test_package_lock_workspace_link_is_not_a_dependency(
    tmp_path, monkeypatch, capsys, records
) -> None:
    # opentelemetry-js / ketcher / insomnia: a dependency-confusion squat of a
    # workspace name must not halt the victim's own monorepo.
    code, err = _own_scan(tmp_path, monkeypatch, capsys, _workspace_lock(), *records)
    assert code == 0
    assert _OWN_NOTE in err and "  http-example  in  package-lock.json" in err


@pytest.mark.parametrize(
    "link,target",
    [
        ({"resolved": f"{_REG}/http-example/-/http-example-55.33.111.tgz", "link": True}, None),
        ({"resolved": "../http-example", "link": True}, None),
        ({"resolved": "/abs/http-example", "link": True}, None),
        ({"resolved": "packages/./http-example", "link": True}, None),
        ({"resolved": "packages/missing", "link": True}, None),
        ({"resolved": "packages/http-example", "link": True},
         {"version": "55.33.111",
          "resolved": f"{_REG}/http-example/-/http-example-55.33.111.tgz"}),
        ({"resolved": "packages/http-example", "link": "true"}, None),
    ],
)
def test_package_lock_link_lookalikes_keep_the_hit(
    tmp_path, monkeypatch, capsys, link, target
) -> None:
    code, err = _own_scan(
        tmp_path, monkeypatch, capsys, _workspace_lock(link, target),
        "VERSION: npm | http-example | 55.33.111",
    )
    assert code == 2
    assert _OWN_NOTE not in err


@pytest.mark.parametrize("outer", ["node_modules", "Node_Modules"])
def test_package_lock_link_nested_in_another_package_keeps_the_hit(
    tmp_path, monkeypatch, capsys, outer
) -> None:
    # A child under a registry parent's node_modules may come from that parent's
    # bundle, whatever the link record says.
    lockfile = _workspace_lock(
        {"resolved": "packages/http-example", "link": True},
        None,
        **{
            f"{outer}/parent": {
                "version": "1.0.0", "resolved": f"{_REG}/parent/-/parent-1.0.0.tgz",
                "bundleDependencies": ["http-example"]},
            f"{outer}/parent/node_modules/http-example": {
                "resolved": "packages/http-example", "link": True},
        },
    )
    data = json.loads(lockfile)
    del data["packages"]["node_modules/http-example"]
    code, err = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(data), "http-example")
    assert code == 2 and _OWN_NOTE not in err


@pytest.mark.parametrize("records", [("http-example",), ("VERSION: npm | http-example | 55.33.111",)])
def test_package_lock_v1_folder_entry_nested_in_another_package_keeps_the_hit(
    tmp_path, monkeypatch, capsys, records
) -> None:
    data = {"name": "app", "lockfileVersion": 1, "dependencies": {"parent": {
        "version": "1.0.0", "resolved": f"{_REG}/parent/-/parent-1.0.0.tgz",
        "integrity": "sha512-x",
        "dependencies": {"http-example": {"version": "file:packages/http-example"}},
    }}}
    code, err = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(data), *records)
    assert code == 2 and _OWN_NOTE not in err


@pytest.mark.parametrize("folder", ["node_modules", "Node_Modules"])
def test_package_lock_link_to_an_installed_dependency_keeps_the_hit(
    tmp_path, monkeypatch, capsys, folder
) -> None:
    # npm may omit `resolved` for registry records, so a link whose target is an
    # installed `node_modules` record is not a folder of the project.
    lockfile = _workspace_lock(
        {"resolved": f"{folder}/other", "link": True}, None,
        **{f"{folder}/other": {"version": "55.33.111"}},
    )
    code, err = _own_scan(tmp_path, monkeypatch, capsys, lockfile, "http-example")
    assert code == 2 and _OWN_NOTE not in err


def test_package_lock_link_in_a_folder_named_like_node_modules_is_local(
    tmp_path, monkeypatch, capsys
) -> None:
    lockfile = _workspace_lock(**{"fixtures/my_node_modules/node_modules/http-example": {
        "resolved": "packages/http-example", "link": True}})
    data = json.loads(lockfile)
    del data["packages"]["node_modules/http-example"]
    code, err = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(data), "http-example")
    assert code == 0 and _OWN_NOTE in err


def test_workspace_name_also_installed_from_the_registry_keeps_the_hit(
    tmp_path, monkeypatch, capsys
) -> None:
    lockfile = _workspace_lock(**{
        "packages/other/node_modules/http-example": {
            "version": "55.33.111",
            "resolved": f"{_REG}/http-example/-/http-example-55.33.111.tgz",
        },
    })
    code, err = _own_scan(
        tmp_path, monkeypatch, capsys, lockfile, "VERSION: npm | http-example | 55.33.111"
    )
    assert code == 2 and "http-example@55.33.111" in err
    code, _ = _own_scan(tmp_path, monkeypatch, capsys, lockfile, "http-example")
    assert code == 2


@pytest.mark.parametrize("lockfile_version", [1, 2])
def test_package_lock_file_folder_dependency_is_local(
    tmp_path, monkeypatch, capsys, lockfile_version
) -> None:
    data = {
        "name": "monorepo", "lockfileVersion": lockfile_version,
        "dependencies": {"http-example": {"version": "file:packages/http-example"}},
    }
    if lockfile_version == 2:
        data["packages"] = json.loads(_workspace_lock())["packages"]
    code, err = _own_scan(
        tmp_path, monkeypatch, capsys, json.dumps(data), "VERSION: npm | http-example | 55.33.111"
    )
    assert code == 0 and _OWN_NOTE in err
    data["dependencies"]["http-example"]["version"] = "file:http-example-55.33.111.tgz"
    code, _ = _own_scan(
        tmp_path, monkeypatch, capsys, json.dumps(data), "VERSION: npm | http-example | 55.33.111"
    )
    assert code == 2


@pytest.mark.parametrize(
    "fields,expected",
    [
        ({}, 0),
        ({"from": "file:packages/http-example"}, 0),
        ({"resolved": f"{_REG}/http-example/-/http-example-55.33.111.tgz"}, 2),
        ({"_resolved": f"{_REG}/http-example/-/http-example-55.33.111.tgz"}, 2),
        ({"from": f"{_REG}/http-example/-/http-example-55.33.111.tgz"}, 2),
        ({"version": "file:~/http-example"}, 2),
        ({"bundled": True}, 2),  # supplied by its parent package
        ({"version": "file:%2e%2e/shared"}, 2),  # npm may decode it to `../shared`
        ({"version": "file:node_modules/unrelated-library"}, 2),  # an installed dependency
        ({"version": "file:Node_Modules/unrelated-library"}, 2),  # case-insensitive checkout
    ],
)
def test_package_lock_v1_folder_entry_that_npm_fetches_keeps_the_hit(
    tmp_path, monkeypatch, capsys, fields, expected
) -> None:
    # Without `integrity`, npm installs a v1 entry from `resolved` / `from`.
    entry = {"version": "file:packages/http-example", **fields}
    data = {"name": "app", "lockfileVersion": 1, "dependencies": {"http-example": entry}}
    for records in (("http-example",), ("VERSION: npm | http-example | 55.33.111",)):
        code, err = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(data), *records)
        assert code == expected, (fields, records)
        assert (_OWN_NOTE in err) == (expected == 0)


@pytest.mark.parametrize("lockfile_version", [1, 2, 3])
def test_package_lock_root_name_is_not_a_dependency(
    tmp_path, monkeypatch, capsys, lockfile_version
) -> None:
    # engineering-blog / expense-management / nx-app: a package-wide squat of
    # the project's own root name.
    data: dict = {"name": "nx-app", "version": "0.0.0", "lockfileVersion": lockfile_version}
    if lockfile_version > 1:
        data["packages"] = {"": {"name": "nx-app", "version": "0.0.0"}}
    if lockfile_version < 3:
        data["dependencies"] = {}
    code, err = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(data), "nx-app")
    assert code == 0
    assert "  nx-app  in  package-lock.json" in err


def test_package_lock_v2_workspace_without_legacy_map_keeps_the_hit(
    tmp_path, monkeypatch, capsys
) -> None:
    # Only the dependency-free ROOT may omit `dependencies`; a v2 workspace link
    # whose legacy map is missing stays unreadable.
    data = json.loads(_workspace_lock())
    data["lockfileVersion"] = 2
    code, err = _own_scan(
        tmp_path, monkeypatch, capsys, json.dumps(data), "VERSION: npm | http-example | 55.33.111"
    )
    assert code == 2 and _OWN_NOTE not in err


@pytest.mark.parametrize("lockfile_version", [1, 2])
def test_package_lock_dependency_free_root_is_not_a_dependency(
    tmp_path, monkeypatch, capsys, lockfile_version
) -> None:
    # npm omits an empty `dependencies` map from v1 / v2 lockfiles.
    data: dict = {"name": "nx-app", "version": "0.0.0", "lockfileVersion": lockfile_version}
    if lockfile_version == 2:
        data["packages"] = {"": {"name": "nx-app", "version": "0.0.0"}}
    code, err = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(data), "nx-app")
    assert code == 0 and "  nx-app  in  package-lock.json" in err
    data["dependencies"] = None  # a present malformed map stays unreadable
    code, _ = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(data), "nx-app")
    assert code == 2
    if lockfile_version == 2:
        # Not dependency-free: the root declares a dependency with no record.
        del data["dependencies"]
        for field in ("dependencies", "peerDependencies"):
            data["packages"][""][field] = {"nx-app": "^1.0.0"}
            code, _ = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(data), "nx-app")
            assert code == 2, field
            del data["packages"][""][field]
        # A malformed (non-map) dependency field is unreadable, not empty.
        for field in ("dependencies", "optionalDependencies", "devDependencies",
                      "peerDependencies", "peerDependenciesMeta"):
            data["packages"][""][field] = []
            code, _ = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(data), "nx-app")
            assert code == 2, field
            data["packages"][""][field] = {}  # present but empty: still dependency-free
            code, _ = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(data), "nx-app")
            assert code == 0, field
            del data["packages"][""][field]
        # An explicitly optional peer is not installed: still dependency-free.
        data["packages"][""]["peerDependencies"] = {"nx-app": "^1.0.0"}
        data["packages"][""]["peerDependenciesMeta"] = {"nx-app": {"optional": True}}
        code, _ = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(data), "nx-app")
        assert code == 0
        del data["packages"][""]["peerDependencies"], data["packages"][""]["peerDependenciesMeta"]
        data["dependencies"] = None
        # Not dependency-free: a registry record of the name, no legacy map.
        del data["dependencies"]
        data["packages"]["node_modules/nx-app"] = {
            "version": "1.0.0", "resolved": f"{_REG}/nx-app/-/nx-app-1.0.0.tgz"}
        code, _ = _own_scan(
            tmp_path, monkeypatch, capsys, json.dumps(data), "VERSION: npm | nx-app | 2.0.0"
        )
        assert code == 2


def test_root_name_also_installed_or_unreadable_keeps_the_hit(
    tmp_path, monkeypatch, capsys
) -> None:
    installed = {"name": "nx-app", "lockfileVersion": 3, "packages": {
        "": {"name": "nx-app"},
        "node_modules/nx-app": {
            "version": "1.0.0", "resolved": f"{_REG}/nx-app/-/nx-app-1.0.0.tgz"},
    }}
    code, err = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(installed), "nx-app")
    assert code == 2 and _OWN_NOTE not in err
    unknown = {"name": "nx-app", "lockfileVersion": 9, "packages": {"": {"name": "nx-app"}}}
    code, _ = _own_scan(tmp_path, monkeypatch, capsys, json.dumps(unknown), "nx-app")
    assert code == 2


@pytest.mark.parametrize(
    "resolution,expected",
    [
        ("nx-app@workspace:.", 0),
        ("nx-app@workspace:packages/app", 0),
        ("nx-app@link:.::locator=root%40workspace%3A.", 0),
        ("nx-app@workspace:../app", 2),
        ("nx-app@link:../app::locator=root%40workspace%3A.", 2),
        ("nx-app@link:.::locator=root%40npm%3A1.0.0", 2),
        ("nx-app@link:.::locator=root%40npm%3Ax%40workspace%3A.", 2),
        # Relative to the parent workspace, decoded as Yarn reads it.
        ("nx-app@link:../app::locator=root%40workspace%3Apackages%2Fweb", 0),
        ("nx-app@link:%2E%2E/%2E%2E/%2E%2E/x::locator=root%40workspace%3Apackages%2Fweb", 2),
        ("nx-app@link:~/x::locator=root%40workspace%3A.", 2),
        ("nx-app@link:x#../../out::locator=root%40workspace%3A.", 2),  # source#selector
        # The gesturehandler lockfile links from a file: folder under the root workspace.
        ("nx-app@link:../app::locator=parent%40file%3Ademo%23demo%3A%3Ahash%3Df97886%26locator%3Droot%2540workspace%253A.", 0),
        ("nx-app@link:../../app::locator=parent%40file%3Ademo%23demo%3A%3Ahash%3Df97886%26locator%3Droot%2540workspace%253A.", 2),
    ],
)
def test_yarn_berry_workspace_is_not_a_dependency(
    tmp_path, monkeypatch, capsys, resolution, expected
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "yarn.lock").write_text(
        f'__metadata:\n  version: 8\n\n"{resolution}":\n  version: 0.0.0-use.local\n'
        f'  resolution: "{resolution}"\n  languageName: unknown\n  linkType: soft\n',
        encoding="utf-8",
    )
    for records in (("nx-app",), ("VERSION: npm | nx-app | 1.0.0",)):
        assert _run_main(
            monkeypatch, repo, _policy(tmp_path / "ioc.txt", *records), "--offline"
        ) == expected
        assert (_OWN_NOTE in capsys.readouterr().err) == (expected == 0)


def test_yarn_berry_registry_range_bound_to_a_workspace_is_local(
    tmp_path, monkeypatch, capsys
) -> None:
    # medusa / nativescript-community: Yarn binds a matching registry range to
    # the workspace (transparent workspaces) and records both descriptors.
    repo = _own_repo(tmp_path, "yarn.lock", (
        '__metadata:\n  version: 8\n\n"nx-app@npm:2.23.1, nx-app@workspace:packages/app":\n'
        '  version: 0.0.0-use.local\n  resolution: "nx-app@workspace:packages/app"\n'
        "  languageName: unknown\n  linkType: soft\n"
    ))
    for records in (("nx-app",), ("VERSION: npm | nx-app | 2.23.1",)):
        assert _run_main(
            monkeypatch, repo, _policy(tmp_path / "ioc.txt", *records), "--offline"
        ) == 0
        assert _OWN_NOTE in capsys.readouterr().err


def _own_repo(tmp_path, name: str, text: str) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text, encoding="utf-8")
    return repo


_PNPM_WS = (
    "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    devDependencies:\n"
    "      nx:\n        specifier: workspace:*\n        version: {link}\n\n"
    "  packages/nx: {{}}\n\npackages:\n\n  other@1.0.0:\n"
    "    resolution: {{integrity: sha512-x}}\n\nsnapshots:\n\n  other@1.0.0: {{}}\n"
)


@pytest.mark.parametrize(
    "link,expected",
    [
        ("link:packages/nx", 0),
        ("link:./packages/../packages/nx", 0),
        ("link:../nx", 2),            # outside the tree
        ("link:packages/missing", 2),  # no such importer
        ("file:packages/nx", 2),
    ],
)
def test_pnpm_workspace_link_is_not_a_dependency(
    tmp_path, monkeypatch, capsys, link, expected
) -> None:
    repo = _own_repo(tmp_path, "pnpm-lock.yaml", _PNPM_WS.format(link=link))
    for records in (("nx",), ("VERSION: npm | nx | 21.5.0",)):
        code = _run_main(monkeypatch, repo, _policy(tmp_path / "ioc.txt", *records), "--offline")
        assert code == expected, (link, records)
        assert (_OWN_NOTE in capsys.readouterr().err) == (expected == 0)


@pytest.mark.parametrize("extra,expected", [
    ("", 0),
    ("      missing:\n        specifier: 1.0.0\n        version: 1.0.0\n", 2),
])
def test_pnpm_workspace_only_lockfile(tmp_path, monkeypatch, capsys, extra, expected):
    text = _PNPM_WS.format(link="link:packages/nx").split("\npackages:\n")[0]
    text = text.replace("  packages/nx:", extra + "  packages/nx:")
    repo = _own_repo(tmp_path, "pnpm-lock.yaml", text)
    for records in (("nx",), ("VERSION: npm | nx | 21.5.0",)):
        code = _run_main(monkeypatch, repo, _policy(tmp_path / "ioc.txt", *records), "--offline")
        assert code == expected
        assert (_OWN_NOTE in capsys.readouterr().err) == (expected == 0)


def test_pnpm_injected_workspace_requires_corresponding_records(tmp_path, monkeypatch, capsys):
    text = (
        "lockfileVersion: '9.0'\nimporters:\n"
        "  examples/app:\n    dependencies:\n      nx:\n"
        "        specifier: workspace:*\n        version: file:packages/nx(react@18.0.0)\n"
        "    dependenciesMeta:\n      nx:\n        injected: true\n"
        "  packages/nx: {}\npackages:\n  nx@file:packages/nx:\n"
        "    resolution: {directory: packages/nx, type: directory}\n"
        "snapshots:\n  nx@file:packages/nx(react@18.0.0): {}\n"
    )
    policy = _policy(tmp_path / "ioc.txt", "nx")
    for lock, expected in (
        (text, 0),
        (text.replace("directory: packages/nx", "directory: ../nx"), 2),
        (text.replace("  packages/nx: {}", "  packages/other: {}"), 2),
        (text.split("snapshots:")[0], 2),
        (text.replace("type: directory", "type: directory, tarball: https://mirror/nx.tgz"), 2),
    ):
        repo = _own_repo(tmp_path, "pnpm-lock.yaml", lock)
        assert _run_main(monkeypatch, repo, policy, "--offline") == expected
        assert (_OWN_NOTE in capsys.readouterr().err) == (expected == 0)


@pytest.mark.parametrize("generation", ["5.4", "6.0", "9.0"])
def test_pnpm_git_key_distinguishes_owner_and_repository(tmp_path, generation):
    commit = "a" * 40
    tarball = f"https://codeload.github.com/chalk/foo/tar.gz/{commit}"
    key = f"foo@{tarball}" if generation == "9.0" else f"github.com/chalk/foo/{commit}"
    text = (f"lockfileVersion: '{generation}'\npackages:\n  {key}:\n"
            f"    resolution: {{tarball: {tarball}}}\n    name: foo\n")
    if generation == "9.0":
        text += f"snapshots:\n  {key}: {{}}\n"
    repo = _own_repo(tmp_path, "pnpm-lock.yaml", text)
    policy = _policy(tmp_path / "ioc.txt", "VERSION: npm | chalk | 5.6.1", "VERSION: npm | foo | 1.0.0")
    assert [(h.ioc, h.version_unverified) for h in _scan_hits(repo, policy)] == [("foo", True)]


def test_pnpm_preserves_independently_verified_release(tmp_path):
    lockfile = tmp_path / "pnpm-lock.yaml"
    first = "  keyv@6.0.0:\n    resolution: {integrity: sha512-x}\n"
    second = "  keyv@5.0.0:\n    resolution: {tarball: https://mirror.invalid/other.tgz}\n"
    for records in (first + second, second + first):
        text = "lockfileVersion: '9.0'\npackages:\n" + records
        info = ioc_scan._extract_pnpm_lock_version_info(lockfile, "keyv", text)
        assert info.versions == ("6.0.0",)
        assert info.mixed_or_untrusted
        text += ("snapshots:\n  keyv@6.0.0:\n"
                 "    resolution: {tarball: https://mirror.invalid/other.tgz}\n")
        info = ioc_scan._extract_pnpm_lock_version_info(lockfile, "keyv", text)
        assert not info.versions and info.mixed_or_untrusted


def test_pnpm_integrity_is_not_a_fetched_source(tmp_path, monkeypatch) -> None:
    # `…/8q/…` in another package's integrity reads as the short name `8q`.
    repo = _own_repo(tmp_path, "pnpm-lock.yaml", (
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n"
        "      other:\n        specifier: 1.0.0\n        version: 1.0.0\n\n"
        "packages:\n\n  other@1.0.0:\n    resolution: {integrity: "
        "sha512-yL/sLrpmtDaFEiUj1osRP4TI2MDz1AddJL+jZ7KSqvBuliN4xqYY54IfdN8qD8T/8q/zD8qYa==}\n\n"
        "snapshots:\n\n  other@1.0.0: {}\n"
    ))
    policy = _policy(tmp_path / "ioc.txt", "VERSION: npm | 8q | 1.8.2")
    iocs, _ = ioc_scan.load_ioc_list(policy)
    lockfiles = ioc_scan.discover_lockfiles(repo)[0]
    assert [h.ioc for h in ioc_scan.ioc_grep(lockfiles, iocs, root=repo)[0]] == ["8q"]  # discovered
    assert _run_main(monkeypatch, repo, policy, "--offline") == 0  # ... then cleared


@pytest.mark.parametrize("lockfile_name", ["bun.lock"])
def test_bun_root_and_workspace_names_are_not_dependencies(
    tmp_path, monkeypatch, capsys, lockfile_name
) -> None:
    repo = _own_repo(tmp_path, lockfile_name, json.dumps({
        "lockfileVersion": 1,
        "workspaces": {
            "": {"name": "claude-channel-discord", "dependencies": {"dbmux": "workspace:*"}},
            "packages/cli": {"name": "dbmux", "version": "2.4.0"},
        },
        "packages": {"dbmux": ["dbmux@workspace:packages/cli"]},
    }))
    for records in (("claude-channel-discord",), ("dbmux",), ("VERSION: npm | dbmux | 2.2.4",)):
        assert _run_main(
            monkeypatch, repo, _policy(tmp_path / "ioc.txt", *records), "--offline"
        ) == 0
        assert _OWN_NOTE in capsys.readouterr().err
    # A workspace path that is not one of the lockfile's workspaces keeps the hit.
    (repo / lockfile_name).write_text(json.dumps({
        "lockfileVersion": 1, "workspaces": {"": {"name": "root"}},
        "packages": {"dbmux": ["dbmux@workspace:packages/cli"]},
    }), encoding="utf-8")
    assert _run_main(
        monkeypatch, repo, _policy(tmp_path / "ioc.txt", "VERSION: npm | dbmux | 2.2.4"),
        "--offline",
    ) == 2


@pytest.mark.parametrize(
    "extra,expected",
    [
        ("", 0),  # only the project's own crate
        ('\n[[package]]\nname = "keyv"\nversion = "0.1.0"\n'
         'source = "registry+https://github.com/rust-lang/crates.io-index"\n', 2),
        # A source-less record Cargo could not load is not the project's own.
        ('version = "0.3.1"\n', 2),
    ],
)
def test_cargo_sourceless_crate_is_the_projects_own(
    tmp_path, monkeypatch, capsys, extra, expected
) -> None:
    repo = _own_repo(tmp_path, "Cargo.lock",
                     'version = 4\n\n[[package]]\nname = "keyv"\nversion = "0.3.0"\n' + extra)
    assert _run_main(monkeypatch, repo, _policy(tmp_path / "ioc.txt", "keyv"), "--offline") == expected
    assert (_OWN_NOTE in capsys.readouterr().err) == (expected == 0)
    (repo / "Cargo.lock").write_text('version = 4\n\n[[package]]\nname = "keyv"\n', encoding="utf-8")
    assert _run_main(monkeypatch, repo, _policy(tmp_path / "ioc.txt", "keyv"), "--offline") == 2
    for version, expected_code in (("18446744073709551615.0.0", 0), ("18446744073709551616.0.0", 2)):
        (repo / "Cargo.lock").write_text(
            f'version = 4\n\n[[package]]\nname = "keyv"\nversion = "{version}"\n', encoding="utf-8")
        assert _run_main(
            monkeypatch, repo, _policy(tmp_path / "ioc.txt", "keyv"), "--offline"
        ) == expected_code, version
        capsys.readouterr()
    # A registry crate Cargo cannot represent is unverified under a version-scoped entry.
    (repo / "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "keyv"\nversion = "18446744073709551616.0.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n', encoding="utf-8")
    assert _run_main(
        monkeypatch, repo, _policy(tmp_path / "ioc.txt", "VERSION: crates.io | keyv | 1.0.0"), "--offline"
    ) == 2
    capsys.readouterr()
    # A quoted `"source"` key is still the source: never the project's own.
    (repo / "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "keyv"\nversion = "0.3.0"\n'
        '"source" = "registry+https://github.com/rust-lang/crates.io-index"\n', encoding="utf-8")
    assert _run_main(monkeypatch, repo, _policy(tmp_path / "ioc.txt", "keyv"), "--offline") in (2, 3)
    assert _OWN_NOTE not in capsys.readouterr().err


@pytest.mark.parametrize(
    "spec",
    [
        "github:someone/chalk.git#0123abc",
        "git+https://github.com/someone/chalk.git#0123abc",
        "git+ssh://git@github.com/someone/chalk.git#0123abc",
    ],
)
def test_git_repository_named_like_the_package_is_a_candidate(
    tmp_path, monkeypatch, spec
) -> None:
    # The renamed git install is the only mention: `chalk.git` must reach the gate.
    repo = _own_repo(tmp_path, "package-lock.json", json.dumps({
        "name": "app", "lockfileVersion": 3, "packages": {
            "": {"name": "app"},
            "node_modules/pipe": {"version": spec, "resolved": spec},
        },
    }))
    policy = _policy(tmp_path / "ioc.txt", "VERSION: npm | chalk | 5.6.1")
    assert _run_main(monkeypatch, repo, policy, "--offline") == 2


@pytest.mark.parametrize("repo_name,expected", [("chalk-pipe", 0), ("chalk", 2)])
def test_yarn_classic_git_descriptor_owner_versus_repository(
    tmp_path, monkeypatch, repo_name, expected
) -> None:
    # Yarn resolves an unlocked git descriptor itself; the quoted descriptor's
    # closing `":` must not hide a repository named like the package.
    repo = _own_repo(tmp_path, "yarn.lock", (
        "# yarn lockfile v1\n\n\n"
        'chalk@^4.1.2:\n  version "4.1.2"\n'
        f'  resolved "{_REG}/chalk/-/chalk-4.1.2.tgz"\n  integrity sha512-x\n\n'
        f'"widget@git+ssh://git@github.com/chalk/{repo_name}.git":\n  version "1.0.0"\n'
    ))
    policy = _policy(tmp_path / "ioc.txt", "VERSION: npm | chalk | 5.6.1")
    assert _run_main(monkeypatch, repo, policy, "--offline") == expected


def test_url_path_readings_pair_scopes_separately() -> None:
    # A scope at the end of the whole path must not pair with the cut path.
    ids = ioc_scan._url_path_identities(
        "https://downloads.example/arktype-adapter/release files/widget.tgz?owner=@tanstack")
    assert "@tanstack/arktype-adapter" not in ids
    assert "keyv" in ioc_scan._url_path_identities("https://registry.npmjs.org/x y/@keyv@6.0.0")


@pytest.mark.parametrize("filename,content", [
    ("pnpm-lock.yaml", "lockfileVersion: '6.0'\npackages:\n  /other@1.0.0:\n"
     "    resolution:\n      repo: 'git+ssh://git@github.com/o/keyv.git'\n"),
    ("yarn.lock", "__metadata:\n  version: 8\n'other@git+ssh://git@github.com/o/keyv.git':\n"
     "  version: 1.0.0\n  resolution: 'other@git+ssh://git@github.com/o/keyv.git'\n"),
])
def test_single_quoted_yaml_fetch_names_git_repository(tmp_path, filename, content):
    repo = _own_repo(tmp_path, filename, content)
    assert [hit.ioc for hit in _scan_hits(repo, _keyv_policy(tmp_path))] == ["keyv"]


def test_cargo_ssh_repository_with_userinfo(tmp_path):
    repo = _own_repo(tmp_path, "Cargo.lock",
                     '[[package]]\nname = "other"\nversion = "1.0.0"\n'
                     'source = "git+ssh://git@github.com/chalk/keyv.git#123abc"\n')
    for records in (("keyv", "chalk"), ("VERSION: crates.io | keyv | 6.0.0",
                                       "VERSION: crates.io | chalk | 5.6.1")):
        assert [hit.ioc for hit in _scan_hits(repo, _policy(tmp_path / "ioc.txt", *records))] == ["keyv"]


@pytest.mark.parametrize("fmt", [2, 3])
def test_bun_binary_github_repository_fields(tmp_path, fmt):
    # A GitHub resolution stores the owner and repo as adjacent 8-byte Strings.
    rows = [_BUN_ROOT_ROW, ("other", 16, (0, 0, 0), "", "chalk/keyv.git")]
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "bun.lockb").write_bytes(_bun_lockb_bytes(rows, fmt=fmt))
    policy = _policy(tmp_path / "ioc.txt", "VERSION: npm | keyv | 6.0.0",
                     "VERSION: npm | chalk | 5.6.1")
    assert [hit.ioc for hit in _scan_hits(repo, policy)] == ["keyv"]


@pytest.mark.parametrize(
    "spec,expected",
    [
        ("github:chalk/chalk-pipe#0123abc", 0),
        ("git+ssh://git@github.com/chalk/chalk-pipe.git#0123abc", 0),
        ("https://codeload.github.com/chalk/chalk-pipe/tar.gz/0123abc", 0),
        ("git+https://gitlab.com/chalk/chalk-pipe.git#0123abc", 0),
        ("github:someone/chalk#0123abc", 2),           # the repo is named chalk
        ("github:chalk/chalk.git#0123abc", 2),
        ("git+ssh://git@github.com/someone/chalk.git#0123abc", 2),
        ("https://evil.example/mirror//github.com/chalk/x.tgz", 2),  # not the host
        ("https://evil.example/mirror://github.com/chalk/x.tgz", 2),
        ("https://evil.example/dl?src=github:chalk/x.tgz", 2),
        ("https://github.com/chalk%2Fchalk/x.tgz", 2),  # not a plain owner
        ("https://evil.example/chalk/-/chalk-5.6.1.tgz", 2),
    ],
)
def test_git_owner_is_not_a_renamed_install(tmp_path, monkeypatch, spec, expected) -> None:
    repo = _own_repo(tmp_path, "package-lock.json", json.dumps({
        "name": "app", "lockfileVersion": 3, "packages": {
            "": {"name": "app"},
            "node_modules/chalk-pipe": {"version": spec, "resolved": spec},
            "node_modules/chalk": {
                "version": "4.1.2", "resolved": f"{_REG}/chalk/-/chalk-4.1.2.tgz"},
        },
    }))
    policy = _policy(tmp_path / "ioc.txt", "VERSION: npm | chalk | 5.6.1")
    assert _run_main(monkeypatch, repo, policy, "--offline") == expected


def test_bare_dot_git_distribution_is_not_its_stem(tmp_path, monkeypatch) -> None:
    # The `.git` stem is a repository reading, only for a path component after
    # the owner: a bare `example.git` distribution is not `example`.
    repo = _own_repo(tmp_path, "requirements.txt", "example.git==1.0.0\n")
    assert _run_main(monkeypatch, repo, _policy(tmp_path / "ioc.txt", "example"), "--offline") in (0, 1)


@pytest.mark.parametrize("resolved", [
    f"{_REG}/example.git/-/example.git-1.0.0.tgz",
    "https://registry.npmmirror.com/example.git/download/example.git-1.0.0.tgz",
])
def test_registry_tarball_of_a_dot_git_package_is_not_its_stem(
    tmp_path, monkeypatch, resolved
) -> None:
    repo = _own_repo(tmp_path, "package-lock.json", json.dumps({
        "name": "app", "lockfileVersion": 3, "packages": {
            "": {"name": "app"},
            "node_modules/example.git": {"version": "1.0.0", "resolved": resolved},
        },
    }))
    assert _run_main(monkeypatch, repo, _policy(tmp_path / "ioc.txt", "example"), "--offline") in (0, 1)
    # A pnpm 5.x host-prefixed registry key is not a repository path either.
    assert "example" not in set(ioc_scan._candidates("/registry.npmmirror.com/example.git/1.0.0"))
    assert "example" not in set(ioc_scan._candidates("/registry.node-modules.io/example.git@1.0.0"))
    # pnpm spells a registry port `host+port`: the tokenizer splits it off.
    assert "example" not in {
        cand for tok in ioc_scan._TOKEN_RE.findall("/localhost+4873/example.git@1.0.0")
        for cand in ioc_scan._candidates(tok)
    }


@pytest.mark.parametrize("line", [
    "git+https://github.com/someone/aiocpa.git@v1.0",
    "git+https://github.com/someone/aiocpa.git#egg=foo",
    "git+https://github.com:443/someone/aiocpa.git@v1.0",
    "git+ssh://git@github.com/someone/aiocpa",
    "git+ssh://git@github.com/someone/aiocpa.git@v1.0",
    "aiocpa-fork @ git+https://user:token@github.com:8443/someone/aiocpa.git@main",
    "git+https://github.com:443/someone/aiocpa.git@release/1.x",
    "git+ssh://git@github.com/someone/aiocpa  # maintained fork",
    "fork @ git+ssh://git@github.com:22/someone/aiocpa.git ; python_version >= \"3.8\"",
    "alias @ git+ssh://git@git.example/O'Brien/aiocpa.git@main",  # `'` is a legal path char
    "fork @ git+ssh://git@github.com/someone/aiocpa.git\t; python_version >= \"3.8\"",
])
def test_pip_vcs_url_names_its_repository(tmp_path, monkeypatch, line) -> None:
    # A VCS requirement installs whatever the repository builds: its name counts.
    repo = _own_repo(tmp_path, "requirements.txt", line + "\n")
    assert _run_main(monkeypatch, repo, _policy(tmp_path / "ioc.txt", "aiocpa"), "--offline") == 2


def test_pip_vcs_url_beside_a_clean_pin_keeps_a_version_scoped_hit(tmp_path, monkeypatch) -> None:
    # The URL install is not the pinned clean release, so the pin cannot clear it.
    repo = _own_repo(tmp_path, "requirements.txt",
                     "aiocpa==1.0\nfoo @ git+ssh://git@github.com/someone/aiocpa\n")
    policy = _policy(tmp_path / "ioc.txt", "VERSION: PyPI | aiocpa | 9.9")
    assert _run_main(monkeypatch, repo, policy, "--offline") == 2
