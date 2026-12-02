#!/usr/bin/env python3
"""ioc_scan.py — known-malicious-dependency tripwire for an untrusted repo.

Greps every discoverable lockfile in a freshly cloned untrusted repo for any
package identity on the bundled IoC list (`ioc-list.txt` next to this script).
Plain entries are package-wide triggers for identities whose entire release
family is malicious (for example, typosquats). Structured VERSION records turn
an identity into an exact malicious-version denylist: a trusted exact version
not in that denylist is locally safe. When enabled, an exact OSV query can add a
malicious version that has not yet reached the bundled list. Unparseable or
structurally ambiguous version evidence cannot establish a safe version and
still halts.

This runs FIRST in the coldclone flow, on the HOST, right after the hardened
clone and BEFORE sanitize + moving the tree into an isolation environment:

  - It only READS lockfiles (no install, no build, no code execution), so it is
    safe to run on an untrusted tree.
  - A hit HALTs prep (exit 2) so the repo is caught up front — the human decides
    whether to treat the repo as hostile or to examine it deliberately inside
    their isolation environment.

This is an identity-and-version-exact denylist (high precision via exact
matching; it catches only KNOWN drops, and its few residual false positives fail
SAFE — see the accepted limitation below). Trusted exact-version evidence is
extracted locally from npm-family (package-lock, Yarn, pnpm, Bun text and
binary), Cargo, Go, Packagist, Python locks and dependency declarations
(PEP 440 equality), and RubyGems (Bundler lockfile GEM-source specs;
Gem::Version equality) lockfiles. The pip requirements family
(requirements/constraints .txt and .in names, and .txt/.in descendants of
a requirements/ directory) is discovered case-insensitively, and its `-r` / `-c` includes are
followed to in-tree files, which are read as requirements whatever their name.
A VERSION-only package (no plain entry) is ecosystem-scoped and matches only
that ecosystem's lockfiles. By default the scanner
also makes opportunistic exact-version OSV API queries for version-scoped
packages; `--offline` disables those queries. It complements — never replaces —
the auto-execution sanitizer
(`sanitize_repo.py`) and the isolation boundary.

Exit codes: 0 clean, 1 IoC-list stale (>7 days) but no hit, 2 IoC hit (HALT),
3 config error — the gate could not actually run, so FAIL CLOSED and HALT:
IoC list missing / unreadable / EMPTY / invalid, a discovered lockfile that
could not be scanned (unreadable, oversized, malformed structured data, or a
symlink we refuse to follow), a requirements include that cannot be inspected
(remote, environment-dependent, outside the tree, missing, or reached through a
symlink), or a bad repo path. Only 0 and 1 mean "no malicious dependency
found — proceed" (1 also
flags a stale or header-less list). A repo with simply no lockfiles is
legitimately clean -> 0.

Usage: python3 ioc_scan.py <repo-dir> [--ioc-list <path>] [--offline]

Known limitation (accepted): plain package entries are not tagged by ecosystem,
so a slash-delimited path component (e.g. a go.sum module owner
`github.com/<org>/...`) is matched against the whole cross-ecosystem plain-name
list. A benign module whose owner equals an npm/PyPI IoC name can therefore
false-HALT. This fails SAFE (a HALT sends it to human review, never a miss) and
the alternative — matching only the last path component — would instead MISS go
modules whose package is not the last component (e.g. a `/v2` major-version
suffix), which is worse for a tripwire. Structured ecosystem tags scope exact
version evidence. A trusted exact version outside the recorded malicious set is
safe; legacy AFFECTED_SET_COMPLETE records are accepted as provenance but are
not needed to make that decision.

Bundled with the open-source coldclone tool; self-contained (no external deps).
"""

from __future__ import annotations

import argparse
import codecs
import io
import itertools
import posixpath
import json
import os
import re
import stat
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, replace
from datetime import date
from pathlib import Path
from typing import Callable, Mapping

try:  # tomllib is stdlib >= 3.11; below that TOML lockfiles fall back (see ioc_grep)
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised via monkeypatch
    tomllib = None

# Default: the bundled list shipped next to this script.
_DEFAULT_IOC_LIST = Path(__file__).resolve().parent / "ioc-list.txt"

# Lockfiles grepped, by ecosystem. Reading these is execution-free.
_LOCKFILE_NAMES = frozenset({
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "poetry.lock",
    "uv.lock",
    "requirements.txt",
    "pyproject.toml",
    "Pipfile.lock",
    "pdm.lock",
    "pylock.toml",
    "go.sum",
    "composer.lock",
    "Gemfile.lock",
    "bun.lock",
    "bun.lockb",
})

# pip requirements/constraints files are a SPLIT family (requirements-dev.txt,
# requirements/base.txt, constraints.txt, …), all read as `requirements.txt`.
# Mirrors sanitize_repo.py's predicate exactly (a test asserts parity).
_REQUIREMENTS_NAME_RE = re.compile(   # bounded quantifiers (ReDoS invariant)
    r"(?:requirements[\w.-]{0,128}|[\w.-]{1,128}-requirements|constraints[\w.-]{0,128})\.(?:txt|in)")
# pip's own spellings: a nested file that is a URL is fetched, and `${VAR}` is
# expanded from the install environment.
_PIP_SCHEME_RE = re.compile(r"^(http|https|file):", re.I)
_PIP_ENV_VAR_RE = re.compile(r"\$\{[A-Z0-9_]+\}")
_SHELL_QUOTING = str.maketrans("", "", "\"'\\")
# Characters that can sit between `-` and `r`/`c` in the bytes yet vanish
# before pip's option parser sees them: shlex quoting and escapes, and the line
# break of a `\` continuation.
_INCLUDE_GAP_CHARS = str.maketrans("", "", "\"'\\\r\n\x0b\x0c\x1c\x1d\x1e\x85")
_NON_ASCII_RUN_RES = (
    re.compile(r"[\x80-\xff]+"),
    re.compile(r"(?:[\x80-\xff][\x30-\x39\x40-\x7e]?)+"),
)
_INCLUDE_TARGET_LIMIT = 10_000
_INCLUDE_RECORD_LIMIT = 100


# Bundler writes `gems.locked` for a `gems.rb` and `<gemfile>.lock` otherwise:
# next_rails `Gemfile.next.lock`, Shopify bootboot `Gemfile_next.lock`,
# bundler-multilock `Gemfile.<variant>.lock`, `Gemfile-<variant>.lock`, Appraisal
# `gemfiles/<name>.gemfile.lock`. A `BUNDLE_LOCKFILE` / `lockfile` path of any
# other name is not discovered.
# Bounds are the 255-byte file-name limit (bounded quantifiers: ReDoS invariant).
_BUNDLER_LOCKFILE_NAME_RE = re.compile(r"gems\.locked|Gemfile[._-][\w.-]{1,255}\.lock")
_APPRAISAL_LOCKFILE_NAME_RE = re.compile(r"[\w-][\w.-]{0,255}\.gemfile\.lock")


def _is_requirements_file(dp: Path, nm: str, repo: Path | None = None) -> bool:
    name = nm.lower()
    if not name.endswith((".txt", ".in")):
        return False
    if _REQUIREMENTS_NAME_RE.fullmatch(name):
        return True
    # Only directories inside the scan root establish the requirements/ convention.
    parents = dp.relative_to(repo).parts if repo is not None else (dp.name,)
    return any(part.lower() == "requirements" for part in parents)


def _lockfile_kind(path: Path, root: Path | None = None) -> str | None:
    """The format a discovered file is read as, or None when it is not scanned.

    Every requirements-family member is `requirements.txt`, and every Bundler
    lockfile is `Gemfile.lock`. `root` (the scan root) keeps a clone named
    `requirements` or `gemfiles` from giving its own top-level files that role.
    """
    if path.name in _LOCKFILE_NAMES and path.name != "requirements.txt":
        return path.name
    if re.fullmatch(r"pylock\.[^.]+\.toml", path.name):
        return "pylock.toml"
    parent_name = None if root is not None and path.parent == root else path.parent.name
    if _is_requirements_file(path.parent, path.name, root):
        return "requirements.txt"
    if _BUNDLER_LOCKFILE_NAME_RE.fullmatch(path.name) or (
        parent_name == "gemfiles"
        and _APPRAISAL_LOCKFILE_NAME_RE.fullmatch(path.name)
    ):
        return "Gemfile.lock"
    return None

_LOCKFILE_POLICY_ECOSYSTEMS = {
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "bun.lock": "npm",
    "bun.lockb": "npm",
    "Cargo.lock": "crates.io",
    "uv.lock": "PyPI",
    "poetry.lock": "PyPI",
    "Pipfile.lock": "PyPI",
    "pdm.lock": "PyPI",
    "pylock.toml": "PyPI",
    "pyproject.toml": "PyPI",
    "requirements.txt": "PyPI",
    "Gemfile.lock": "RubyGems",
    "go.sum": "Go",
    "composer.lock": "Packagist",
}

_TOML_LOCKFILES = frozenset({"pyproject.toml", "uv.lock", "pdm.lock", "pylock.toml", "poetry.lock"})


def _pep503(name: str) -> str:
    """PEP 503 normalized PyPI distribution name."""
    return re.sub(r"[-_.]+", "-", name).lower()

# Directories never traversed — installed artifacts / build outputs. Matching an
# IoC inside a vendored/installed tree is meaningless (you would not install an
# untrusted repo) and node_modules is huge. NOTE: we deliberately DO descend
# into `lib/` — vendored or submodule source (e.g. the assembled Foundry
# SUBMODULE SOURCE a repo ships under `lib/`) can commit a real malicious
# lockfile, and that is a signal worth catching.
_SKIP_DIRS = frozenset({
    "node_modules", "target", "dist", "build", "out", "cache", "artifacts",
    "typechain", "typechain-types", "vendor", "venv", ".venv", "__pycache__",
    ".git",
})

_STALE_DAYS = 7
_OSV_API = "https://api.osv.dev/v1/query"
_OSV_TIMEOUT_SECONDS = 5
_OSV_RESPONSE_LIMIT = 4 * 1024 * 1024
_OSV_QUERY_LIMIT = 10
_LOCKFILE_SIZE_LIMIT = 8 * 1024 * 1024
_LOCKFILE_TOTAL_SIZE_LIMIT = 64 * 1024 * 1024
_LOCKFILE_COUNT_LIMIT = 1024
_DISCOVERY_ENTRY_LIMIT = 100_000
# Distinct names re-parsed per lockfile (every version-scoped name, and a
# package-wide name in a format that recognizes the project's own records); past
# the cap a version-scoped name is refused as unverified and a package-wide one
# keeps its hit. The list version-scopes common npm packages (chalk,
# debug, ansi-* ...): 29 per lockfile was the observed maximum across 1,593
# local lockfiles (2026-12-02), so 64 leaves room for list growth while still
# bounding attacker-forced reparsing (64 x the 64 MiB aggregate input cap).
_VERSION_EXTRACTION_LIMIT_PER_LOCKFILE = 64
# 4 (Yarn 2.x) and 5 (Yarn 3.0-3.1) write the same `version` / `resolution`
# fields as 6; Yarn reads all three through the same pre-v4 path.
_YARN_BERRY_METADATA_VERSIONS = frozenset({"4", "5", "6", "7", "8", "9", "10"})
_OSV_MARKER_NODE_LIMIT = 100_000
_JSON_LOCKFILES = frozenset({
    "package-lock.json", "Pipfile.lock", "composer.lock",
})
_YAML_LOCKFILES = frozenset({"yarn.lock", "pnpm-lock.yaml"})
# Public registries a fresh npm/Yarn/pnpm/Bun install uses by default. Fetch
# URLs on any other host are surfaced as a non-gating advisory.
_DEFAULT_NPM_REGISTRY_HOSTS = frozenset({"registry.npmjs.org", "registry.yarnpkg.com"})
_URL_SCHEME_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-"
)
_URL_SPECIAL_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp", "file"})
_URL_AUTHORITY_END_RE = re.compile(r"[/?#\\\s\"'<>{},]")
_YARN_BERRY_METADATA_RE = re.compile(
    r"^(?:__metadata|\"__metadata\"|'__metadata')\s*:", re.MULTILINE
)
_HOST_RE = re.compile(r"\[[0-9A-Fa-f:.]+\]|[^\s\"'<>{},:/?#\\\[\]]*")
_REMOTE_SOURCE_DISPLAY_LIMIT = 20
# Bun's text lockfile is JSON with comments and trailing commas (JSONC).
_JSONC_LOCKFILES = frozenset({"bun.lock"})
_BUN_LOCK_VERSIONS = frozenset({0, 1, 2})
_JSONC_LINE_COMMENT_END_RE = re.compile("[\n\r\u2028\u2029]")
_JSONC_WHITESPACE_RE = re.compile(r"\s+")
_URL_PATH_SPLIT_RE = re.compile(r"[/?#&=;:]")
_JSONC_PLAIN_RE = re.compile(r'[^\s"/,\[\]{}]+')
# Bun's binary lockfile (bun.lockb, Bun < 1.2 default). Layout per format:
# semver.Version is 48 bytes in format 2 (u32 major/minor/patch) and 56 bytes in
# format 3 (u64), which sizes the Resolution column of the package table.
_BUN_LOCKB_HEADER = b"#!/usr/bin/env bun\nbun-lockfile-format-v0\n"
_BUN_LOCKB_VERSION_SIZES = {2: 48, 3: 56}
# Package table columns, in serialized order: name String (8), name_hash u64
# (8), Resolution (16 + Version), dependencies slice (8), resolutions slice (8),
# Meta (88), Bin (20), Scripts (49).
_BUN_LOCKB_TAIL_COLUMN_SIZES = (8, 8, 88, 20, 49)
# Buffers after the package table: trees, hoisted deps, resolutions,
# dependencies, extern strings, string bytes (element sizes).
_BUN_LOCKB_BUFFER_SIZES = (20, 4, 4, 26, 16, 1)
_BUN_LOCKB_ANNOTATION_RE = re.compile(
    rb"\n<[^>\n]{1,200}> ([0-9]{1,4}) sizeof, ([0-9]{1,2}) alignof\n"
)
_BUN_LOCKB_DECODE_FACTOR = 4
_BUN_LOCKB_DECODE_FLOOR = 1024 * 1024
_BUN_RESOLUTION_NPM = 2
_BUN_RESOLUTION_ROOT = 1
_BUN_RESOLUTION_GITHUB = 16
_BUN_RESOLUTION_GIT = 32
_BUN_RESOLUTION_WORKSPACE = 72
# root, folder, symlink, workspace: local sources that never fetch a release.
_BUN_LOCAL_RESOLUTIONS = frozenset({1, 4, 64, 72})
_BUN_DEPENDENCY_PEER = 1 << 4
_YAML_LINE_BREAK_RE = re.compile(r"\r\n|\r|\n")
# `[[package]]`, or the v1 `[root]` table Cargo still reads as a package.
_CARGO_PACKAGE_HEADER_RE = re.compile(
    r"^[ \t]*(?:\[\[[ \t]*package[ \t]*\]\]|\[[ \t]*root[ \t]*\])[ \t]*(?:#.*)?$"
)
# Every table Cargo's lockfile schema has (`[[package]]` and `[root]` are
# package headers, matched before this set is consulted).
_CARGO_LOCK_HEADERS = frozenset({"[metadata]", "[patch]", "[[patch.unused]]"})
# The only key Cargo writes before the first table header.
_CARGO_PREAMBLE_LINE_RE = re.compile(r"[ \t]*(?:#.*|version[ \t]*=[ \t]*[0-9]+[ \t]*(?:#.*)?)?")
_CARGO_TABLE_HEADER_RE = re.compile(
    r"^[ \t]*(?:"
    r"\[[ \t]*[A-Za-z0-9_-]+(?:[ \t]*\.[ \t]*[A-Za-z0-9_-]+)*[ \t]*\]"
    r"|\[\[[ \t]*[A-Za-z0-9_-]+(?:[ \t]*\.[ \t]*[A-Za-z0-9_-]+)*[ \t]*\]\]"
    r")[ \t]*(?:#.*)?$"
)
_CARGO_IDENTITY_ASSIGNMENT_RE = re.compile(
    r"^[ \t]*(name|version|source)[ \t]*=[ \t]*(?:\"([^\"\\]*)\"|'([^']*)')"
    r"[ \t]*(?:#.*)?$"
)
# A registry release; any other source (git) records the version its own
# Cargo.toml declares, not a published release.
_CARGO_REGISTRY_SOURCE_PREFIXES = ("registry+", "sparse+")
_CARGO_QUOTED_KEY_RE = re.compile(
    r'''^(?:"[^"\n]*"|'[^'\n]*')[ \t]*='''
)
_CARGO_IDENTITY_LIKE_RE = re.compile(
    r"^\s*(?:name|version)(?=\s|=)"
)
# Breaks `str.splitlines()` honours that YAML 1.2 (and `_YAML_LINE_BREAK_RE`)
# does not.
_YAML_SPLITLINES_ONLY_BREAK_RE = re.compile(r"[\v\f\x1c-\x1e\x85\u2028\u2029]")
_CARGO_INVALID_LINE_BREAK_RE = re.compile(
    _YAML_SPLITLINES_ONLY_BREAK_RE.pattern + r"|\r(?!\n)"
)
_SEMVER_IDENTIFIER = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_EXACT_SEMVER_RE = re.compile(
    r"(?:0|[1-9][0-9]*)\."
    r"(?:0|[1-9][0-9]*)\."
    r"(?:0|[1-9][0-9]*)"
    rf"(?:-{_SEMVER_IDENTIFIER}(?:\.{_SEMVER_IDENTIFIER})*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


@dataclass
class IocEntry:
    name: str
    line_no: int
    version_evidence: dict[str, tuple[tuple[str, int], ...]] = field(
        default_factory=dict
    )
    affected_set_complete: dict[str, int] = field(default_factory=dict)
    # None: a plain entry, matched in every lockfile. Otherwise a VERSION-only
    # entry, matched only in lockfiles of these ecosystems.
    scope: frozenset[str] | None = None


@dataclass
class IocHit:
    lockfile: Path
    ioc: str
    lockfile_line_no: int  # 1-based; 0 means whole-file aggregate evidence
    ioc_line_no: int
    versions: tuple[str, ...] = ()
    ecosystem: str | None = None
    verification: str = "name-only"
    version_evidence: dict[str, tuple[tuple[str, int], ...]] = field(
        default_factory=dict
    )
    # Kept only because a VERSION-scoped package's locked version could not be
    # established (lockfile outside the supported subset, or extraction budget
    # spent): still a refusal, but reported as unverified, not as a match.
    version_unverified: bool = False
    diagnostic: str = ""
    whole_file_kind: str | None = None
    affected_set_complete: dict[str, int] = field(default_factory=dict)
    lockfile_text: str | None = field(default=None, repr=False, compare=False)
    # The format the file was read as; an included file is `requirements.txt`
    # whatever its name. None means "derive it from the path".
    lockfile_kind: str | None = None


@dataclass
class _DirectoryListings:
    """Directory listings for the include spelling check, with one budget.

    `names[path]` is None for a listing that exceeded the budget; `examined`
    counts every entry read so far, across all listings.
    """
    names: dict[str, frozenset[str] | None] = field(default_factory=dict)
    examined: int = 0


@dataclass(frozen=True)
class RequirementsInclude:
    """One `-r` / `-c` directive in a requirements file and what became of it.

    outcome: "followed" (the target was scanned), "note" (non-gating: the
    target is a directory, which pip cannot install from), or "refused" (the
    target could not be inspected, so coverage is incomplete).
    """
    source: Path
    line_no: int
    target: str  # display-safe; a URL keeps only scheme and host
    outcome: str
    reason: str = ""


@dataclass(frozen=True)
class LockfilePackageVersions:
    # Only versions supported by individually validated registry records.
    versions: tuple[str, ...] = ()
    mixed_or_untrusted: bool = False
    # The package appeared as the project's own (root, workspace, local path)
    # record, which installs no registry release and contributes no version.
    local: bool = False
    diagnostic: str = ""
    ranges: tuple[str, ...] = ()  # unresolved PyPI specifiers, one per declaration


@dataclass
class OsvApiClassification:
    status: str  # success | failed
    vulns: list[dict] = field(default_factory=list)
    diagnostic: str = ""


class IocListError(ValueError):
    """The shipped IoC policy could not be read or parsed safely."""


def load_ioc_list(path: Path) -> tuple[dict[str, IocEntry], int | None]:
    """Parse the IoC policy. Returns (ioc_map, stale_days_or_none).

    `stale_days` is days since the `LAST_REFRESHED: YYYY-MM-DD` header, or None
    if absent/malformed. VERSION records form an exact malicious-release set;
    a package with VERSION records but no plain entry is ecosystem-scoped. Legacy
    AFFECTED_SET_COMPLETE records are validated and retained as provenance but
    do not affect classification.
    """
    if not path.is_file():
        raise IocListError(f"IoC list not found at {path}")
    try:
        lines = path.read_text(encoding="utf-8", errors="strict").splitlines()
    except (OSError, UnicodeError) as exc:
        raise IocListError(f"cannot read IoC list {path}: {exc}") from exc

    iocs: dict[str, IocEntry] = {}
    policy_records: list[tuple[int, str, str, str, str | None]] = []
    last_refreshed: str | None = None
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("LAST_REFRESHED:"):
            last_refreshed = stripped.split(":", 1)[1].strip()
            continue
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("VERSION:"):
            fields = [
                part.strip()
                for part in stripped[len("VERSION:"):].split("|")
            ]
            if len(fields) != 3 or any(not field for field in fields):
                raise IocListError(f"line {line_no}: malformed VERSION record")
            ecosystem, package, version = fields
            if ecosystem not in _IOC_VERSION_ECOSYSTEMS:
                raise IocListError(
                    f"line {line_no}: VERSION ecosystem {ecosystem!r} "
                    "has no trusted exact extractor"
                )
            if (
                not _is_policy_package_identity(package, ecosystem)
                or not _is_exact_registry_version(version, ecosystem)
            ):
                raise IocListError(
                    f"line {line_no}: invalid VERSION package/version"
                )
            policy_records.append(
                (line_no, "version", ecosystem, package, version)
            )
            continue
        if re.match(r"^VERSION(?:\s|$)", stripped):
            raise IocListError(
                f"line {line_no}: malformed reserved VERSION record"
            )
        if stripped.startswith("AFFECTED_SET_COMPLETE:"):
            fields = [
                part.strip()
                for part in stripped[len("AFFECTED_SET_COMPLETE:"):].split("|")
            ]
            if len(fields) != 2 or any(not field for field in fields):
                raise IocListError(
                    f"line {line_no}: malformed AFFECTED_SET_COMPLETE record"
                )
            ecosystem, package = fields
            if ecosystem not in _IOC_VERSION_ECOSYSTEMS:
                raise IocListError(
                    f"line {line_no}: AFFECTED_SET_COMPLETE ecosystem "
                    f"{ecosystem!r} has no trusted exact extractor"
                )
            if not _is_policy_package_identity(package, ecosystem):
                raise IocListError(
                    f"line {line_no}: invalid AFFECTED_SET_COMPLETE package"
                )
            policy_records.append(
                (line_no, "complete", ecosystem, package, None)
            )
            continue
        if re.match(r"^AFFECTED_SET_COMPLETE(?:\s|$)", stripped):
            raise IocListError(
                f"line {line_no}: malformed reserved "
                "AFFECTED_SET_COMPLETE record"
            )
        if "|" in stripped:
            raise IocListError(
                f"line {line_no}: unexpected pipe in IoC policy record"
            )
        if not _is_plain_policy_identity(stripped):
            raise IocListError(
                f"line {line_no}: invalid plain package identity"
            )
        iocs.setdefault(stripped, IocEntry(name=stripped, line_no=line_no))

    by_package: dict[str, dict[str, dict[str, int]]] = {}
    active_complete: dict[tuple[str, str], int] = {}
    # A package with VERSION records but no plain entry of the exact same name is
    # ecosystem-scoped: it only matches lockfiles of the ecosystems it names, so a
    # compromised PyPI release cannot HALT an unrelated npm/composer namesake.
    scoped: dict[str, set[str]] = {}
    for line_no, kind, ecosystem, package, version in policy_records:
        if package not in iocs:
            if kind != "version":
                raise IocListError(
                    f"line {line_no}: AFFECTED_SET_COMPLETE for {package!r} "
                    "has no earlier distinct VERSION record"
                )
            iocs[package] = IocEntry(name=package, line_no=line_no)
            scoped[package] = set()
        if package in scoped:
            scoped[package].add(ecosystem)
        versions = by_package.setdefault(package, {}).setdefault(ecosystem, {})
        key = (package, ecosystem)
        if kind == "version":
            assert version is not None
            if version not in versions:
                versions[version] = line_no
                active_complete.pop(key, None)
            continue
        if not versions:
            raise IocListError(
                f"line {line_no}: AFFECTED_SET_COMPLETE for {package!r} "
                "has no earlier distinct VERSION record"
            )
        active_complete[key] = line_no
    for package, ecosystems in by_package.items():
        iocs[package].version_evidence = {
            ecosystem: tuple(sorted(versions.items(), key=lambda item: item[1]))
            for ecosystem, versions in ecosystems.items()
        }
    for (package, ecosystem), line_no in active_complete.items():
        iocs[package].affected_set_complete[ecosystem] = line_no
    for package, ecosystems in scoped.items():
        iocs[package].scope = frozenset(ecosystems)

    stale_days: int | None = None
    if last_refreshed:
        try:
            y, m, d = (int(x) for x in last_refreshed.split("-"))
            stale_days = (date.today() - date(y, m, d)).days
        except (ValueError, IndexError):
            stale_days = None
    return iocs, stale_days


def discover_lockfiles(root: Path) -> tuple[list[Path], list[Path], list[Path]]:
    """Discover lockfiles under `root`, skipping installed-artifact dirs and not
    following symlinks. Entries are consumed lazily so a single hostile giant
    directory cannot be materialized before the global discovery bound applies.
    Returns (regular, symlinked, traversal_errors): a lockfile that is itself a
    SYMLINK is NOT read (following it could be unsafe/exfil) but is also NOT
    silently dropped. Directory traversal errors are likewise retained so the
    caller cannot certify an incompletely walked tree clean. (In the hardened
    prep flow the clone uses core.symlinks=false; these fail-closed paths also
    protect standalone `ioc <dir>` use.)"""
    found: list[Path] = []
    symlinked: list[Path] = []
    traversal_errors: list[Path] = []
    entries_seen = 0

    def limit_error(kind: str) -> Path:
        return root / f".coldclone-{kind}-limit-exceeded"

    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            iterator_context = os.scandir(directory)
            with iterator_context as iterator:
                for entry in iterator:
                    entries_seen += 1
                    if entries_seen >= _DISCOVERY_ENTRY_LIMIT:
                        traversal_errors.append(limit_error("entry"))
                        return sorted(found), sorted(symlinked), sorted(
                            set(traversal_errors)
                        )
                    path = Path(entry.path)
                    try:
                        is_symlink = entry.is_symlink()
                        if is_symlink:
                            is_directory = entry.is_dir(follow_symlinks=True)
                            if is_directory and entry.name in _SKIP_DIRS:
                                continue
                            if is_directory or _lockfile_kind(path, root) is not None:
                                if len(found) + len(symlinked) >= _LOCKFILE_COUNT_LIMIT:
                                    traversal_errors.append(limit_error("lockfile"))
                                    return sorted(found), sorted(symlinked), sorted(
                                        set(traversal_errors)
                                    )
                                symlinked.append(path)
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name not in _SKIP_DIRS:
                                pending.append(path)
                            continue
                        if _lockfile_kind(path, root) is None:
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            traversal_errors.append(path)
                            continue
                        if len(found) + len(symlinked) >= _LOCKFILE_COUNT_LIMIT:
                            traversal_errors.append(limit_error("lockfile"))
                            return sorted(found), sorted(symlinked), sorted(
                                set(traversal_errors)
                            )
                        found.append(path)
                    except OSError:
                        traversal_errors.append(path)
        except OSError as exc:
            traversal_errors.append(
                Path(exc.filename) if exc.filename else directory
            )
    return sorted(found), sorted(symlinked), sorted(set(traversal_errors))


# A package-identifier-shaped run of characters (scope, name, path separators,
# version separator). We extract these tokens per line, then DERIVE candidate
# package identities from each and exact-match them against the IoC set — exact
# membership, not a boundary regex, so there is no substring false-positive tail.
_TOKEN_RE = re.compile(r"[A-Za-z0-9_./@-]+")
_NM_MARKER = "node_modules/"


def _candidates(token: str):
    """Yield candidate package identities from one lockfile token.

    Handles the real lockfile encodings across every ecosystem we scan:
      - bare `name`, `name@version`                         (yarn/pnpm/requirements)
      - `@scope/name`, `@scope/name@version`                (scoped npm)
      - npm package-lock v3 keys `node_modules/<name>` and nested
        `.../node_modules/@scope/name`                      (the DEFAULT npm format)
      - pnpm `/<name>@ver` keys                             (leading slash)
      - slash-delimited paths, e.g. go.sum `host/owner/<name>`

    Scope safety: a scoped `@scope/name` yields ONLY `@scope/name`, never the bare
    `name`, so an unscoped IoC cannot false-match a differently-scoped package
    (`@other/node-loggers` does NOT trip IoC `node-loggers`). A non-scoped path
    DOES split into components, so `node_modules/node-loggers` and
    `github.com/x/formstash` resolve to `node-loggers` / `formstash`.
    """
    t = token.strip().strip("\"'")
    if not t:
        return
    # Strip a trailing @version. A version `@` is preceded by a NAME char; a SCOPE
    # `@` is at index 0 or preceded by `/` (`@scope/n`, `node_modules/@scope/n`),
    # so it must NOT be stripped. Find the last `@` whose previous char is not `/`.
    versioned = False
    for i in range(len(t) - 1, 0, -1):
        if t[i] == "@" and t[i - 1] != "/":
            t = t[:i]
            # `<host>/<name>@<version>` is a package key, not a repository path; a
            # URL token's `@` is a VCS ref (pip `repo.git@v1.0`) or userinfo.
            versioned = not t.startswith("//")
            break
    idx = t.rfind(_NM_MARKER)  # npm nesting: keep only the part after the LAST node_modules/
    if idx != -1:
        t = t[idx + len(_NM_MARKER):]
    t = t.strip("/")
    if not t:
        return
    yield t  # full identity: bare `name` OR `@scope/name`
    if not t.startswith("@"):
        # Path-y token (go module path, or a registry tarball URL like
        # `//registry.npmjs.org/@other/name/-/name-1.0.0.tgz`): each component is
        # its own identity, BUT keep an `@scope/name` pair together so an unscoped
        # IoC cannot false-match a scoped package's name embedded in a URL/path
        # (`@other/node-loggers` must NOT yield bare `node-loggers`).
        comps = [c for c in t.split("/") if c]
        i = 0
        while i < len(comps):
            if comps[i].startswith("@") and i + 1 < len(comps):
                yield f"{comps[i]}/{comps[i + 1]}"
                i += 2
            else:
                yield comps[i]
                if (
                    not versioned
                    and 0 < i == len(comps) - 1  # `owner/<name>.git` ends a repository path
                    and comps[i][-4:].lower() == ".git"
                    and len(comps[i]) > 4
                ):
                    yield comps[i][:-4]  # a git repository `owner/<name>.git`
                i += 1


def _is_exact_registry_version(
    version: str, ecosystem: str | None = None
) -> bool:
    """Return true only for a canonical exact registry release.

    npm and crates.io both use SemVer release identities. Requiring the full
    three-part form prevents a malformed policy typo from silently turning an
    identity into a version-scoped allow-by-default rule. PyPI releases are
    PEP 440 public versions in their canonical normalized spelling. A RubyGems
    release is a base-version spelling of up to 128 ASCII characters (no `-`
    or platform suffix); equivalent spellings match by Gem::Version equality.
    """
    if ecosystem == "Go":
        return (
            version.startswith("v")
            and ("+" not in version or version.partition("+")[2] == "incompatible")
            and _is_exact_registry_version(version[1:])
        )
    if ecosystem == "Packagist":
        return _composer_version_key(version) is not None
    if ecosystem == "RubyGems":
        return _gem_version_key(version) is not None
    if ecosystem == "PyPI":
        return (
            _pep440_key(version) is not None
            and _pep440_canonical(version) == version
        )
    if ecosystem not in (None, "npm", "crates.io"):
        return False
    if not version or len(version) > 128:
        return False
    if _EXACT_SEMVER_RE.fullmatch(version) is None:
        return False
    # Cargo stores each core component as a u64.
    return ecosystem != "crates.io" or all(
        int(part) < 2**64 for part in re.split(r"[-+]", version, maxsplit=1)[0].split(".")
    )


def _is_policy_package_identity(
    package: str, ecosystem: str | None = None
) -> bool:
    """Validate identity shapes accepted by VERSION records.

    PyPI names must already be PEP 503-normalized, so one policy spelling
    covers every equivalent lockfile spelling. Gem names are case-sensitive;
    `bundler` is refused because Bundler never lists itself as a spec.
    """
    if ecosystem == "Go":
        return len(package) <= 256 and re.fullmatch(
            r"[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[A-Za-z0-9_~-][A-Za-z0-9_.~-]*)*",
            package,
        ) is not None
    if ecosystem == "Packagist":
        part = r"[a-z0-9]+(?:[._-]+[a-z0-9]+)*"
        return len(package) <= 256 and re.fullmatch(f"{part}/{part}", package) is not None
    if ecosystem == "RubyGems":
        return (
            re.fullmatch(r"[A-Za-z0-9._-]{1,255}", package) is not None
            and package != "bundler"
        )
    if ecosystem == "PyPI":
        return (
            len(package) <= 128
            and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", package)
            is not None
            and _pep503(package) == package
        )
    return re.fullmatch(
        r"(?:@[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|[A-Za-z0-9_.-]+)", package
    ) is not None


# PEP 440 public/local version grammar (the spec's appendix pattern), without
# the surrounding whitespace the spec tolerates: an oddly spaced lockfile
# version is untrusted evidence, never silently accepted.
_PEP440_RE = re.compile(
    r"""
    v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>
        [-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?
    )?
    (?P<post>
        -(?P<post_n1>[0-9]+)
        |[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?
    )?
    (?P<dev>[-_.]?dev[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    """,
    re.VERBOSE | re.IGNORECASE | re.ASCII,
)
_PEP440_PRE_ALIASES = {
    "alpha": "a", "a": "a", "beta": "b", "b": "b",
    "c": "rc", "pre": "rc", "preview": "rc", "rc": "rc",
}


def _pep440_parts(
    version: object,
) -> tuple[int, tuple[int, ...], tuple[str, int] | None, int | None, int | None] | None:
    """Parse a PEP 440 *public* version; None if invalid or local (`+tag`)."""
    if (
        not isinstance(version, str)
        or not version
        or len(version) > 128
        or not version.isascii()
    ):
        return None
    match = _PEP440_RE.fullmatch(version)
    if match is None or match.group("local") is not None:
        return None
    epoch = int(match.group("epoch") or 0)
    release = tuple(int(part) for part in match.group("release").split("."))
    pre = None
    if match.group("pre") is not None:
        label = _PEP440_PRE_ALIASES.get(match.group("pre_l").lower())
        if label is None:
            return None
        pre = (label, int(match.group("pre_n") or 0))
    post = None
    if match.group("post") is not None:
        post = int(match.group("post_n1") or match.group("post_n2") or 0)
    dev = None
    if match.group("dev") is not None:
        dev = int(match.group("dev_n") or 0)
    return epoch, release, pre, post, dev


def _pep440_key(version: object) -> tuple[object, ...] | None:
    """Equality key for a public PEP 440 version (`1.82.7` == `1.82.7.0`).

    Equality only: trailing zero release components are insignificant, while
    an absent post/pre/dev segment differs from one numbered 0.
    """
    parts = _pep440_parts(version)
    if parts is None:
        return None
    epoch, release, pre, post, dev = parts
    while len(release) > 1 and release[-1] == 0:
        release = release[:-1]
    return epoch, release, pre, post, dev


def _pep440_canonical(version: object) -> str | None:
    """The PEP 440 normalized spelling (as `packaging` prints it), or None."""
    parts = _pep440_parts(version)
    if parts is None:
        return None
    epoch, release, pre, post, dev = parts
    text = f"{epoch}!" if epoch else ""
    text += ".".join(str(part) for part in release)
    if pre is not None:
        text += f"{pre[0]}{pre[1]}"
    if post is not None:
        text += f".post{post}"
    if dev is not None:
        text += f".dev{dev}"
    return text


def _is_plain_policy_identity(package: str) -> bool:
    """Validate bounded cross-ecosystem identities accepted as plain records."""
    if not package or len(package) > 256:
        return False
    return re.fullmatch(
        r"(?:"
        r"@[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"
        r"|[A-Za-z0-9][A-Za-z0-9_.-]*"
        r"|[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.@+-]*)+"
        r")",
        package,
    ) is not None


def _npm_alias_target(value: object) -> tuple[str, str | None] | None:
    """Return (target, exact-version-or-None) for an npm alias specifier."""
    if not isinstance(value, str) or not value.startswith("npm:"):
        return None
    target_with_range = value[len("npm:"):]
    split_at = target_with_range.rfind("@")
    if split_at <= 0:
        return None
    target = target_with_range[:split_at]
    version = target_with_range[split_at + 1:]
    if not _is_policy_package_identity(target) or not version:
        return None
    return target, version if _is_exact_registry_version(version) else None


def _npm_in_tree_folder(path: object) -> bool:
    """A plain relative path inside the lockfile's own tree (no scheme, no `..`)."""
    return (
        isinstance(path, str)
        and path not in ("", ".")
        and not path.startswith(("/", "~"))
        and ":" not in path
        and "\\" not in path
        and posixpath.normpath(path) == path
        and path.split("/", 1)[0] != ".."
    )


def _package_lock_local_package(
    value: object, packages: object, *, dependency_entry: bool = False
) -> bool:
    """True for npm's record of a local workspace / folder package.

    npm links such a package from a folder of this tree and never fetches a
    release: a `packages` link record (`link: true`, `resolved` = the folder,
    which has its own record that fetches nothing), or a v1/v2 `dependencies`
    entry whose version is `file:<folder>`.
    """
    if not isinstance(value, dict):
        return False
    if dependency_entry:
        version = value.get("version")
        if not isinstance(version, str) or not version.startswith("file:"):
            return False
        folder = version[len("file:"):]
        if (
            not _npm_in_tree_folder(folder)
            or "%" in folder  # npm may decode `%2e%2e` to `..`
            or "node_modules" in folder.lower().split("/")  # an installed dependency
            or not _is_local_directory_resolution(version)
        ):
            return False
        if "resolved" in value or "_resolved" in value or "bundled" in value or (
            "from" in value and value["from"] != version
        ):
            # Without `integrity`, npm installs from `resolved` / `from`, not
            # from the folder the `version` names; a `bundled` child comes from
            # its parent package.
            return False
        return not isinstance(packages, dict) or isinstance(packages.get(folder), dict)
    if value.get("link") is not True or not _npm_in_tree_folder(value.get("resolved")):
        return False
    if "node_modules" in value["resolved"].lower().split("/"):
        return False  # an installed dependency, not a folder of the project
    target = packages.get(value["resolved"]) if isinstance(packages, dict) else None
    return isinstance(target, dict) and not any(
        key in target for key in ("resolved", "_resolved", "link")
    )


def _extract_package_lock_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    try:
        if text is None:
            text = lockfile.read_text(encoding="utf-8", errors="strict")
        data, duplicate_key = _load_json(text)
        if duplicate_key:
            return LockfilePackageVersions(mixed_or_untrusted=True)
    except (OSError, UnicodeError, ValueError, RecursionError):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    versions: set[str] = set()
    untrusted = False
    alias_referenced = False
    alias_resolved = False
    local_seen = False

    def consider(
        value: object, *, alias_version: str | None = None, alias: bool = False
    ) -> None:
        nonlocal untrusted, alias_resolved
        if not isinstance(value, dict):
            untrusted = True
            return
        version = alias_version if alias_version is not None else value.get("version")
        if isinstance(version, str) and _is_exact_registry_version(version):
            for field_name in ("resolved", "_resolved"):
                resolved = value.get(field_name)
                if resolved is not None and not (
                    isinstance(resolved, str)
                    and _tarball_url_matches(resolved, package, version)
                ):
                    # npm downloads `resolved` (or, without it, `_resolved`)
                    # verbatim, and the attacker also writes `integrity`: it
                    # must be exactly this release's tarball.
                    untrusted = True
                    return
            source = value.get("from")
            if source is not None and (
                not isinstance(source, str) or _has_fetch_marker(source)
                or source.startswith("file:")
            ):
                # Legacy `from` is fetched when `resolved` is absent.
                untrusted = True
                return
            versions.add(version)
            if alias or alias_version is not None:
                alias_resolved = True
        else:
            untrusted = True

    def check_foreign(value: object) -> None:
        """A record installing another identity must not fetch the package."""
        nonlocal untrusted
        if not isinstance(value, dict) or value.get("link") is True:
            return
        for field_name in ("resolved", "_resolved", "from", "version"):
            spec = value.get(field_name)
            if (
                isinstance(spec, str)
                and not _is_local_directory_resolution(spec)
                and _fetch_names_package(spec, package)
            ):
                untrusted = True

    def alias_for(value: object) -> str | None:
        nonlocal alias_referenced
        parsed = _npm_alias_target(value)
        if parsed is None or parsed[0] != package:
            return None
        alias_referenced = True
        return parsed[1]

    def scan_packages(packages: object) -> None:
        nonlocal untrusted, alias_referenced, alias_resolved, local_seen
        if not isinstance(packages, dict):
            untrusted = True
            return
        for key, value in packages.items():
            normalized = str(key).replace("\\", "/")
            if normalized and posixpath.normpath(normalized) != normalized:
                # npm resolves `node_modules/./keyv` or `a/../keyv` to the
                # installed location; npm never writes such keys.
                untrusted = True
            if normalized == f"node_modules/{package}" or normalized.endswith(
                f"/node_modules/{package}"
            ):
                if "node_modules" not in normalized[: -len(f"node_modules/{package}")].lower().split("/") and (
                    _package_lock_local_package(value, packages)
                ):
                    # A workspace folder of this tree: no release. (A link nested
                    # in another package's node_modules could come from that
                    # package's bundle instead.)
                    local_seen = True
                    continue
                installed = value.get("name") if isinstance(value, dict) else None
                if isinstance(installed, str) and installed != package:
                    # An alias location: it installs `name`, not `package`.
                    check_foreign(value)
                    continue
                consider(value)
                continue
            if not isinstance(value, dict) or _NM_MARKER not in normalized:
                check_foreign(value)
                continue
            # npm aliases are installed under the alias location, while either
            # the record's `name` or its `npm:<target>@<version>` value carries
            # the actual registry identity.
            owned = False
            if value.get("name") == package:
                alias_referenced = True
                owned = True
                consider(value, alias=True)
            alias_version = alias_for(value.get("version"))
            if alias_version is not None:
                owned = True
                consider(value, alias_version=alias_version)
            if not owned:
                check_foreign(value)

    def scan_dependencies(dependencies: object) -> None:
        nonlocal untrusted, local_seen
        if not isinstance(dependencies, dict):
            untrusted = True
            return
        stack = [dependencies]
        while stack:
            deps = stack.pop()
            if package in deps:
                local = deps.get(package)
                target = (
                    _npm_alias_target(local.get("version"))
                    if isinstance(local, dict) else None
                )
                if target is not None and target[0] != package:
                    # An alias local name: it installs `target`, not `package`.
                    check_foreign(local)
                elif deps is dependencies and _package_lock_local_package(
                    local, data.get("packages"), dependency_entry=True
                ):  # top level only: a nested child may come from its parent's bundle
                    local_seen = True
                else:
                    consider(local)
            for name, value in deps.items():
                if isinstance(value, dict):
                    alias_version = alias_for(value.get("version"))
                    if alias_version is not None:
                        consider(value, alias_version=alias_version)
                    elif name != package:
                        check_foreign(value)
                if isinstance(value, dict) and isinstance(
                    value.get("dependencies"), dict
                ):
                    stack.append(value["dependencies"])

    def scan_alias_references(root: object) -> None:
        """Notice alias declarations even when their install record is absent."""
        stack = [root]
        while stack:
            value = stack.pop()
            if isinstance(value, dict):
                stack.extend(value.keys())
                stack.extend(value.values())
            elif isinstance(value, list):
                stack.extend(value)
            else:
                alias_for(value)

    if not isinstance(data, dict):
        untrusted = True
    else:
        root_packages = data.get("packages")
        root_local = False
        root_record = root_packages.get("") if isinstance(root_packages, dict) else None
        if package in (
            data.get("name"),
            root_record.get("name") if isinstance(root_record, dict) else None,
        ):
            local_seen = root_local = True  # the lockfile's own root project
        scan_alias_references(data)

        def required_peers(record: dict) -> set[str] | None:
            # npm 7+ installs peers unless `peerDependenciesMeta[<name>].optional`
            # is true; None for a malformed map.
            peers = record.get("peerDependencies", {})
            meta = record.get("peerDependenciesMeta", {})
            if not isinstance(peers, dict) or not isinstance(meta, dict):
                return None
            return {
                name for name in peers
                if not (isinstance(meta.get(name), dict) and meta[name].get("optional") is True)
            }

        def own_dependencies() -> object:
            # npm omits an empty `dependencies` map; that only matters (and is
            # only accepted) for the project's own dependency-free root.
            root_only = not isinstance(root_packages, dict) or (
                set(root_packages) <= {""}
                and isinstance(root_record, dict)
                and all(
                    root_record.get(field, {}) == {}  # absent or empty; else unreadable
                    for field in ("dependencies", "optionalDependencies", "devDependencies")
                )
                and required_peers(root_record) == set()
            )
            if "dependencies" not in data and root_local and root_only:
                return {}
            return data.get("dependencies")

        lockfile_version = data.get("lockfileVersion")
        if (type(lockfile_version) is not int or lockfile_version not in (1, 2, 3)
                or (lockfile_version == 1 and "packages" in data)
                or (lockfile_version == 3 and "dependencies" in data)):
            return LockfilePackageVersions(mixed_or_untrusted=True)
        if lockfile_version in (2, 3):
            scan_packages(data.get("packages"))
        if lockfile_version in (1, 2):
            scan_dependencies(own_dependencies())
    if alias_referenced and not alias_resolved:
        untrusted = True
    return LockfilePackageVersions(
        versions=tuple(sorted(versions)), mixed_or_untrusted=untrusted,
        local=local_seen,
    )


def _yarn_descriptor_name(descriptor: str) -> str:
    descriptor = descriptor.strip().strip("\"'")
    if descriptor.startswith("@"):
        idx = descriptor.find("@", 1)
        return descriptor if idx == -1 else descriptor[:idx]
    return descriptor.split("@", 1)[0]


def _yarn_alias_target(descriptor: str) -> str | None:
    """Return the package targeted by an exact Yarn npm-alias descriptor."""
    value = descriptor.strip().strip("\"'")
    alias = _yarn_descriptor_name(value)
    marker = value[len(alias):]
    if not marker.startswith("@npm:"):
        return None
    target_with_range = marker[len("@npm:"):]
    target = _yarn_descriptor_name(target_with_range)
    range_part = target_with_range[len(target):]
    if not target or not range_part.startswith("@") or len(range_part) == 1:
        return None
    return target


_YARN_CLASSIC_SHA1_FRAGMENT_RE = re.compile(r"[0-9a-f]{40}")


def _yarn_classic_resolved_matches(url: str, name: str, version: str) -> bool:
    """Yarn Classic appends `#<sha1>` to the registry tarball URL it fetches."""
    base, separator, fragment = url.partition("#")
    if separator and _YARN_CLASSIC_SHA1_FRAGMENT_RE.fullmatch(fragment) is None:
        return False
    return _tarball_url_matches(base, name, version)


_FETCH_MARKER_RE = re.compile(
    # Remote and VCS sources a package manager fetches as-is (a semver range
    # or `npm:` locator never contains one of these). scp-style `git@host:` only where a source starts, so a package named
    # `@changesets/git@^3` is not mistaken for one.
    r"://|github:|gitlab:|bitbucket:|git\+|(?:^|[@\s\"':])git@"
    # a local archive (directories are exempt: they are not releases)
    r"|file:[^\s\"']*\.(?:tgz|tar\.gz|tar)(?![A-Za-z0-9])",
    re.IGNORECASE,
)


def _has_fetch_marker(text: str) -> bool:
    """A remote/VCS/archive source marker, as a URL parser sees the text."""
    return _FETCH_MARKER_RE.search(_canonical_url_text(text)) is not None


def _yarn_fetches_package(
    header: str, body: list[str], package: str
) -> bool:
    """True if a remote/VCS source in another identity's block names `package`.

    Whole lines are checked (not just the `resolved`/`resolution` field) so a
    quoted or otherwise unusual key spelling cannot hide the fetched source.
    """
    return any(
        _has_fetch_marker(line) and _fetch_names_package(line, package)
        for line in (header, *body)
    )


# Fifteen decimal digits keep each component and its next value within JS's
# safe integer range, including the implicit upper bound of a caret or tilde.
_YARN_CLASSIC_RANGE_CORE = re.compile(
    r"(?:0|[1-9][0-9]{0,14})(?:\.(?:0|[1-9][0-9]{0,14})){2}"
)


def _yarn_classic_selector_conflicts(selector: str, version: str, alias: bool) -> bool:
    release = version.partition("+")[0]  # build metadata does not affect precedence
    if selector.startswith(("^", "~")):
        # Classic re-resolves inconsistent direct semver ranges. An npm alias
        # is an exotic selector and does not go through that resolver check.
        if (alias or not _YARN_CLASSIC_RANGE_CORE.fullmatch(selector[1:])
                or not _YARN_CLASSIC_RANGE_CORE.fullmatch(release.partition("-")[0])):
            return False
        # A stable range excludes prereleases, including those of its base.
        return not _yarn_range_selects_version(selector, release)
    # An exact pin names a specific release, even when it belongs to an alias.
    pin = selector.removeprefix("=").lstrip().removeprefix("v")
    return _is_exact_registry_version(pin) and pin.partition("+")[0] != release


def _extract_yarn_classic_version_info(
    lines: list[str], package: str
) -> LockfilePackageVersions:
    versions: set[str] = set()
    other_untrusted = False
    diagnostic = ""
    for header, body in _yarn_top_level_blocks(lines):
        descriptors = header.split(",")
        # An alias descriptor (`local@npm:target@range`) installs `target`;
        # its local name is not an install of a package by that name.
        selectors = []
        for part in descriptors:
            descriptor = part.strip().strip("\"'")
            alias = _yarn_alias_target(descriptor) is not None
            if alias:
                descriptor = descriptor.partition("@npm:")[2]
            if _yarn_descriptor_name(descriptor) == package:
                selector = descriptor[len(package) + 1:].strip()
                selectors.append((selector, alias))
        if not selectors:
            # Yarn fetches `resolved` verbatim: another identity whose tarball
            # names the package is a renamed install, not unrelated metadata.
            if _yarn_fetches_package(header, body, package):
                other_untrusted = True
            continue

        populated = [line for line in body if line.strip()]
        if not populated:
            other_untrusted = True
            continue
        direct_indent = min(
            len(line) - len(line.lstrip(" ")) for line in populated
        )
        prefix = re.escape(" " * direct_indent)
        # Yarn's tokenizer reads `"version"` as the key `version` (hand-edited
        # or converter-written lockfiles may quote every key).
        version_re = re.compile(prefix + r'(?:version|"version")\s+"([^"]+)"\s*$')
        version_values = [
            match.group(1) for line in body if (match := version_re.fullmatch(line))
        ]
        # Yarn's parser also accepts a quoted key and `key: value`.
        resolved_values = [
            _strip_balanced_yaml_scalar(value)
            for line in body
            if line.startswith(" " * direct_indent)
            and not line[direct_indent:direct_indent + 1].isspace()
            and (value := _yarn_field_value(line.strip(), "resolved")) is not None
        ]
        if sum(
            _has_fetch_marker(line)
            for line in body
            if line.startswith(" " * direct_indent)
            and not line[direct_indent:direct_indent + 1].isspace()
        ) > len(resolved_values):
            # A remote source in a field of this block other than the one
            # recognized `resolved` (nested dependency specs may be git URLs).
            other_untrusted = True
            continue
        if len(version_values) != 1 or len(resolved_values) != 1:
            other_untrusted = True
            continue
        version = version_values[0]
        resolved = resolved_values[0]
        if (
            any(_has_fetch_marker(part) or "@file:" in part for part in descriptors)
            or not _is_exact_registry_version(version)
            or resolved is None
            or not _yarn_classic_resolved_matches(resolved, package, version)
        ):
            other_untrusted = True
            continue
        for selector, alias in selectors:
            if _yarn_classic_selector_conflicts(selector, version, alias):
                if not diagnostic:
                    # An exact pin can contain whitespace between '=' and the version.
                    pin = "".join(selector.split())
                    target = "alias target " if alias else ""
                    diagnostic = (f"{target}{package}@{pin} conflicts with locked release {version}. "
                                  "Check package.json for a resolutions override")
                break
        else:
            versions.add(version)
    return LockfilePackageVersions(
        versions=tuple(sorted(versions)), mixed_or_untrusted=other_untrusted or bool(diagnostic),
        diagnostic="" if other_untrusted else diagnostic,
    )


def _strip_balanced_yaml_scalar(value: str) -> str | None:
    value = value.strip()
    if not value:
        return None
    if value[0] in "\"'" or value[-1:] in "\"'":
        if len(value) < 2 or value[0] != value[-1] or value[0] not in "\"'":
            return None
        value = value[1:-1]
    return value


def _yarn_field_value(content: str, key: str) -> str | None:
    """Raw value of a stripped Yarn line that is the field `key`, else None.

    Accepts Classic `key value`, YAML `key: value`, and a quoted key, by plain
    string checks (no backtracking regex over hostile whitespace).
    """
    for spelled in (key, f'"{key}"', f"'{key}'"):
        if not content.startswith(spelled):
            continue
        rest = content[len(spelled):]
        if rest[:1] == ":":
            rest = rest[1:]
        elif not rest[:1].isspace():
            continue
        rest = rest.strip()
        return rest or None
    return None


def _yarn_has_unrecognized_top_level(lines: list[str]) -> bool:
    """A top-level line that is not a `header:` (e.g. `key: # comment`).

    `_yarn_top_level_blocks` would drop it or fold its body into the previous
    block, while Yarn parses it as an ordinary entry.
    """
    return any(
        line
        and not line[0].isspace()
        and not line.startswith("#")
        and not line.rstrip().endswith(":")
        for line in lines
    )


def _yarn_top_level_blocks(lines: list[str]) -> list[tuple[str, list[str]]]:
    blocks: list[tuple[str, list[str]]] = []
    header: str | None = None
    body: list[str] = []
    for line in lines:
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            if header is not None:
                blocks.append((header, body))
            header = line.rstrip()[:-1]
            body = []
        elif header is not None:
            body.append(line)
    if header is not None:
        blocks.append((header, body))
    return blocks


def _yaml_field_pattern(indent: int, key: str) -> re.Pattern[str]:
    """`key:` at exactly `indent`, plain or quoted, optionally spaced (`key :`)."""
    escaped = re.escape(key)
    return re.compile(
        "^" + " " * indent + f"""(?:{escaped}|"{escaped}"|'{escaped}')[ \t]*:(.*)$"""
    )


def _yarn_direct_scalars(body: list[str], key: str) -> list[str | None]:
    populated = [line for line in body if line.strip()]
    if not populated:
        return []
    direct_indent = min(len(line) - len(line.lstrip(" ")) for line in populated)
    pattern = _yaml_field_pattern(direct_indent, key)
    return [
        _strip_balanced_yaml_scalar(match.group(1).strip())
        for line in body
        if (match := pattern.match(line))
    ]


def _yarn_direct_raw_scalars(body: list[str], key: str) -> list[str]:
    populated = [line for line in body if line.strip()]
    if not populated:
        return []
    direct_indent = min(len(line) - len(line.lstrip(" ")) for line in populated)
    pattern = _yaml_field_pattern(direct_indent, key)
    return [
        match.group(1).strip()
        for line in body
        if (match := pattern.match(line))
    ]


def _yarn_npm_locator(value: str | None) -> tuple[str, str] | None:
    if value is None or "@npm:" not in value:
        return None
    package, version = value.rsplit("@npm:", 1)
    if not package or not _is_exact_registry_version(version):
        return None
    return package, version


def _yarn_range_selects_version(range_spec: str, version: str) -> bool:
    """Compare a numeric release with a three-component exact, caret or tilde selector."""
    match = re.fullmatch(
        r"(?P<operator>[~^]?)(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)",
        range_spec,
    )
    selected = re.fullmatch(
        r"(?P<major>\d+)\.(?P<minor>\d+)\.(?P<patch>\d+)", version
    )
    if match is None or selected is None:
        return False
    base = tuple(int(match.group(name)) for name in ("major", "minor", "patch"))
    current = tuple(
        int(selected.group(name)) for name in ("major", "minor", "patch")
    )
    operator = match.group("operator")
    if operator == "":
        return current == base
    if current < base:
        return False
    if operator == "~":
        return current[:2] == base[:2]
    if base[0] != 0:
        return current[0] == base[0]
    if base[1] != 0:
        return current[:2] == base[:2]
    return current == base


def _is_yarn_builtin_compat_patch(
    header: str, resolution: str, package: str, version: str
) -> bool:
    escaped_package = re.escape(package)
    escaped_version = re.escape(version)
    resolution_match = re.fullmatch(
        escaped_package
        + r"@patch:"
        + escaped_package
        + r"@npm%3A"
        + escaped_version
        + r"#(?P<variant>optional!|~)builtin<compat/"
        + escaped_package
        + r">::version="
        + escaped_version
        + r"&hash=(?P<hash>[A-Za-z0-9]+)",
        resolution,
    )
    if resolution_match is None:
        return False
    if resolution_match.group("variant") == "optional!":
        descriptor_re = re.compile(
            r"^"
            + escaped_package
            + r"@patch:"
            + escaped_package
            + r"@npm%3A(?P<range>[^#]+)#optional!builtin<compat/"
            + escaped_package
            + r">$"
        )
    else:
        descriptor_re = re.compile(
            r"^"
            + escaped_package
            + r"@patch:"
            + escaped_package
            + r"@(?P<range>[^#]+)#~builtin<compat/"
            + escaped_package
            + r">$"
        )
    descriptors = [part.strip().strip("\"'") for part in header.split(",")]
    matches = [descriptor_re.fullmatch(part) for part in descriptors]
    return bool(matches) and all(
        match is not None
        and _yarn_range_selects_version(match.group("range"), version)
        for match in matches
    )


def _yarn_berry_local_resolution(resolution: str | None, package: str) -> bool:
    """`<package>@workspace:<dir>` or `<package>@link:<dir>::locator=<workspace>`
    whose folder is inside this tree."""
    in_tree = lambda path: path == "." or _npm_in_tree_folder(path)
    if resolution is None or not resolution.startswith(f"{package}@"):
        return False
    reference = resolution[len(package) + 1:]
    if reference.startswith("workspace:"):
        return in_tree(reference[len("workspace:"):])
    if not reference.startswith("link:"):
        return False
    path, separator, params = reference[len("link:"):].partition("::")
    match = re.fullmatch(r"locator=([^&]+)", params) if separator else None
    if match is None or "#" in path:
        return False  # `source#selector`: Yarn links the selector, not read here
    # Yarn resolves the decoded folder against the parent workspace locator.
    locator = urllib.parse.unquote(match.group(1))
    parent = _yarn_descriptor_name(locator)
    folder = "."
    if parent and locator.startswith(f"{parent}@file:"):
        # Yarn's folder locator is file:<dir>#<dir>::hash=<hash>&locator=<workspace>.
        # LinkFetcher resolves against the original folder on disk.
        file_locator = locator[len(parent) + len("@file:"):]
        directory = re.fullmatch(
            r"([^#:%]+)#\1::hash=[0-9a-f]{6}&locator=([^&]+)", file_locator
        )
        if directory is None or not in_tree(directory[1]) or not (
            _is_local_directory_resolution("file:" + directory[1])
        ):
            return False
        folder = directory[1]
        locator = urllib.parse.unquote(directory[2])
        parent = _yarn_descriptor_name(locator)
    if not parent or not locator.startswith(f"{parent}@workspace:"):
        return False
    workspace = locator[len(parent) + len("@workspace:"):]
    path = urllib.parse.unquote(path)
    if not in_tree(workspace) or not path or path.startswith(("/", "~")) or "\\" in path or ":" in path:
        return False
    return in_tree(posixpath.normpath(posixpath.join(workspace, folder, path)))


def _extract_yarn_berry_version_info(
    blocks: list[tuple[str, list[str]]], package: str
) -> LockfilePackageVersions:
    versions: set[str] = set()
    untrusted = False
    local_seen = False
    relevant: list[tuple[str, list[str | None], list[str | None]]] = []
    direct_candidates: set[str] = set()

    for header, body in blocks:
        if header.strip().strip("\"'") == "__metadata":
            continue
        resolutions = _yarn_direct_scalars(body, "resolution")
        descriptors = header.split(",")
        header_match = (
            package in {_yarn_descriptor_name(part) for part in descriptors}
            or package in {_yarn_alias_target(part) for part in descriptors}
        )
        resolution_match = any(
            (locator := _yarn_npm_locator(value)) is not None
            and locator[0] == package
            for value in resolutions
        )
        resolution_name_match = any(
            value is not None and value.startswith(f"{package}@")
            for value in resolutions
        )
        if not (header_match or resolution_match or resolution_name_match):
            # Another identity whose resolution fetches the package (a URL or
            # git source) is a renamed install, not unrelated metadata.
            if _yarn_fetches_package(header, body, package):
                untrusted = True
            continue
        if len(resolutions) == 1 and _yarn_berry_local_resolution(
            resolutions[0], package
        ):
            # A workspace (the root is `workspace:.`) or an in-tree `link:`
            # folder of this project: Yarn links it, and every descriptor of
            # the entry resolves to it (a registry range such as `npm:2.23.1`
            # bound to a workspace is a transparent-workspace binding).
            local_seen = True
            continue
        version_values = _yarn_direct_scalars(body, "version")
        relevant.append((header, version_values, resolutions))
        if len(version_values) == 1 and len(resolutions) == 1:
            version = version_values[0]
            locator = _yarn_npm_locator(resolutions[0])
            if (
                version is not None
                and _is_exact_registry_version(version)
                and locator == (package, version)
            ):
                direct_candidates.add(version)

    for header, version_values, resolutions in relevant:
        if len(version_values) != 1 or len(resolutions) != 1:
            untrusted = True
            continue
        version = version_values[0]
        resolution = resolutions[0]
        if version is None or not _is_exact_registry_version(version) or resolution is None:
            untrusted = True
            continue
        locator = _yarn_npm_locator(resolution)
        if locator == (package, version):
            versions.add(version)
            continue
        if version in direct_candidates and _is_yarn_builtin_compat_patch(
            header, resolution, package, version
        ):
            continue
        untrusted = True
    return LockfilePackageVersions(
        versions=tuple(sorted(versions)), mixed_or_untrusted=untrusted,
        local=local_seen,
    )


def _extract_yarn_lock_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    try:
        if text is None:
            text = lockfile.read_text(encoding="utf-8", errors="strict")
        lines = text.splitlines()
    except (OSError, UnicodeError):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    if _yarn_has_unrecognized_top_level(lines):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    metadata_key_re = re.compile(
        r"^(?:__metadata|\"__metadata\"|'__metadata')\s*:"
    )
    metadata_present = any(metadata_key_re.match(line) for line in lines)
    if not metadata_present:
        return _extract_yarn_classic_version_info(lines, package)
    blocks = _yarn_top_level_blocks(lines)
    metadata = [
        (header, body)
        for header, body in blocks
        if header.strip().strip("\"'") == "__metadata"
    ]
    if len(metadata) != 1:
        return LockfilePackageVersions(mixed_or_untrusted=True)
    metadata_versions = _yarn_direct_raw_scalars(metadata[0][1], "version")
    if len(metadata_versions) != 1:
        return LockfilePackageVersions(mixed_or_untrusted=True)
    generation = metadata_versions[0]
    if generation not in _YARN_BERRY_METADATA_VERSIONS:
        value = _strip_balanced_yaml_scalar(generation) or ""
        detail = (f"unsupported Yarn Berry lockfile version {value}"
                  if re.fullmatch(r"[0-9]{1,32}", value) else "")
        return LockfilePackageVersions(mixed_or_untrusted=True, diagnostic=detail)
    # Berry's exact `package@npm:version` locator is the dependency identity we
    # compare with registry-version advisories. The parser above rejects
    # duplicate, malformed, ambiguous, and incompatible patch records before a
    # locator can be treated as exact.
    return _extract_yarn_berry_version_info(blocks, package)


@dataclass(frozen=True)
class _YamlMappingNode:
    key: str
    value: str
    indent: int
    parent: int | None


@dataclass(frozen=True)
class _YamlMappingIndex:
    nodes: tuple[_YamlMappingNode, ...]
    roots: tuple[int, ...]
    children: Mapping[int, tuple[int, ...]]
    unsupported_structure: bool = False


def _join_flow_lines(lines: list[str]) -> list[str]:
    """Fold Prettier's `key:` + `{` ... `}` lines back onto the key line.

    The subset gate only admits a multi-line flow collection in that shape;
    joining it gives the index the one-line `key: {...}` pnpm itself writes.
    """
    joined: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if (
            line.strip()[:1] in ("{", "[")
            and joined
            and joined[-1].rstrip().endswith(":")
            and len(line) - len(line.lstrip()) > len(joined[-1]) - len(joined[-1].lstrip())
        ):
            parts = [joined[-1].rstrip(), line.strip()]
            depth = 0
            quote = None
            while True:
                text = parts[-1]
                position = 0
                while position < len(text):
                    char = text[position]
                    if quote == '"' and char == "\\":
                        position += 2  # `\\` or `\"`, the only escapes admitted
                        continue
                    if quote:
                        if char == quote:
                            quote = None
                    elif char == "#" and (position == 0 or text[position - 1] in " \t"):
                        # A comment: drop it so its brackets are not counted.
                        parts[-1] = text[:position].rstrip()
                        break
                    elif char in "\"'":
                        quote = char
                    elif char in "[{":
                        depth += 1
                    elif char in "]}":
                        depth -= 1
                    position += 1
                if depth <= 0 or index + 1 >= len(lines):
                    break
                index += 1
                parts.append(lines[index].strip())
            joined[-1] = " ".join(parts)
        else:
            joined.append(line)
        index += 1
    return joined


def _yaml_mapping_index(lines: list[str]) -> _YamlMappingIndex:
    """Index the mapping-only pnpm subset once, in linear time."""
    lines = _join_flow_lines(lines)
    nodes: list[_YamlMappingNode] = []
    roots: list[int] = []
    mutable_children: dict[int, list[int]] = {}
    stack: list[int] = []
    unsupported_structure = False

    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if "\t" in line[:len(line) - len(line.lstrip())]:
            unsupported_structure = True
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line[indent:].rstrip()
        while stack and nodes[stack[-1]].indent >= indent:
            stack.pop()
        parent = stack[-1] if stack else None
        structural_parents = {
            "packages", "snapshots", "importers", "dependencies",
            "devDependencies", "optionalDependencies",
        }
        if content.startswith("- "):
            if parent is None or nodes[parent].key in structural_parents:
                unsupported_structure = True
            continue
        if content[:1] in {"'", '"'}:
            quote = content[0]
            closing = content.find(quote, 1)
            if closing < 0 or not content[closing + 1:].lstrip().startswith(":"):
                unsupported_structure = True
                continue
            key = content[1:closing]
            value = content[closing + 1:].lstrip()[1:].strip()
        else:
            separator = re.search(r":(?=[ \t]|$)", content)
            if separator is None:
                if parent is None or nodes[parent].key in structural_parents:
                    unsupported_structure = True
                continue
            key = content[:separator.start()].strip()
            value = content[separator.end():].strip()
        if not key:
            unsupported_structure = True
            continue
        idx = len(nodes)
        nodes.append(_YamlMappingNode(key, value, indent, parent))
        if parent is None:
            roots.append(idx)
        else:
            mutable_children.setdefault(parent, []).append(idx)
        stack.append(idx)

    return _YamlMappingIndex(
        nodes=tuple(nodes),
        roots=tuple(roots),
        children={key: tuple(value) for key, value in mutable_children.items()},
        unsupported_structure=unsupported_structure,
    )


def _yaml_child_values(
    index: _YamlMappingIndex, parent: int, key: str
) -> list[tuple[int, str]]:
    return [
        (child, index.nodes[child].value)
        for child in index.children.get(parent, ())
        if index.nodes[child].key == key
    ]


def _yaml_has_duplicate_child_keys(index: _YamlMappingIndex, parent: int) -> bool:
    keys = [index.nodes[child].key for child in index.children.get(parent, ())]
    return len(keys) != len(set(keys))


def _pnpm_specifier_is_registry_like(specifier: str | None) -> bool:
    if specifier is None:
        return False
    lowered = specifier.strip().lower().strip("'\"")
    if not lowered:
        return False
    return not lowered.startswith(
        ("file:", "git", "http:", "https:", "link:", "workspace:")
    )


def _parse_yaml_flow_mapping(value: str) -> dict[str, str] | None:
    """Parse pnpm's one-line `{key: value, ...}`; None when ambiguous."""
    value = value.strip()
    if not (value.startswith("{") and value.endswith("}")):
        return None
    inner = value[1:-1].strip()
    fields: dict[str, str] = {}
    if not inner:
        return fields
    items = inner.split(",")
    if len(items) > 1 and not items[-1].strip():
        items.pop()  # a trailing comma (Prettier)
    for item in items:
        key, separator, raw = item.partition(":")
        key = _strip_balanced_yaml_scalar(key) or ""  # `"tarball": ...`
        scalar = _strip_balanced_yaml_scalar(raw)
        if (
            not separator
            or not key
            or key in fields
            or scalar is None
            or any(char in scalar for char in "{}[]")
        ):
            return None
        fields[key] = scalar
    return fields


def _pnpm_resolution(
    index: _YamlMappingIndex, package_node: int
) -> tuple[list[str], dict[str, str] | None]:
    """(every raw value, parsed fields or None) of a package's `resolution`."""
    entries = _yaml_child_values(index, package_node, "resolution")
    if not entries:
        return [], {}
    raw: list[str] = []
    stack = [node for node, _ in entries]
    while stack:
        node = stack.pop()
        raw.append(index.nodes[node].value)
        stack.extend(index.children.get(node, ()))
    if len(entries) != 1:
        return raw, None
    node, value = entries[0]
    children = index.children.get(node, ())
    if value:
        return raw, None if children else _parse_yaml_flow_mapping(value)
    fields: dict[str, str] = {}
    for child in children:
        key = index.nodes[child].key
        scalar = _strip_balanced_yaml_scalar(index.nodes[child].value)
        if index.children.get(child) or key in fields or scalar is None:
            return raw, None
        fields[key] = scalar
    return raw, fields


# pnpm (11's TypeScript reader and 12's Rust one, `yaml_documents.rs`) splits
# a lockfile that starts with `---\n` at its first `\n---\n`, after stripping
# a BOM and rewriting CRLF as LF: the env lockfile (configDependencies,
# packageManagerDependencies) before it, the main lockfile, parsed as ONE YAML
# document, after it. With no separator, pnpm 12 reads an env-only file (less
# a closing `---` line) and pnpm 11 reads neither document; scanning that text
# as one document either way can only add records.
_PNPM_DOCUMENT_START = "---\n"
_PNPM_DOCUMENT_SEPARATOR = "\n---\n"
# Anything else a YAML parser could read as a document boundary or directive.
_YAML_DOCUMENT_MARKER_RE = re.compile(r"(?:---|\.\.\.)(?:[ \t]|$)|%")


def _split_pnpm_yaml_documents(text: str) -> list[str] | None:
    """Split a pnpm lockfile into its documents as pnpm does; None if ambiguous.

    A file without a leading `---\\n` is one document, unchanged. An empty main
    document (nothing after the separator but blanks or comments) installs
    nothing and is dropped. Any other marker-like line (`---` or `...` starting
    a line, or a `%` directive), which pnpm's split ignores but a YAML parser
    would honour or reject, fails closed.
    """
    normalized = text.removeprefix("\ufeff").replace("\r\n", "\n")
    if not normalized.startswith(_PNPM_DOCUMENT_START):
        documents = [text]
    else:
        rest = normalized[len(_PNPM_DOCUMENT_START):]
        separator = rest.find(_PNPM_DOCUMENT_SEPARATOR)
        if separator < 0:
            documents = [rest.removesuffix("\n---")]
        else:
            main = rest[separator + len(_PNPM_DOCUMENT_SEPARATOR):]
            documents = [rest[:separator + 1]]
            if any(
                line.strip() and not line.lstrip().startswith("#")
                for line in _YAML_LINE_BREAK_RE.split(main)
            ):
                documents.append(main)
    for document in documents:
        if any(
            _YAML_DOCUMENT_MARKER_RE.match(line)
            # pnpm strips a BOM, so a marker right after one is still a marker.
            for line in _YAML_LINE_BREAK_RE.split(document.removeprefix("\ufeff"))
        ):
            return None
    return documents


def _extract_pnpm_lock_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    try:
        if text is None:
            text = lockfile.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeError):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    documents = _split_pnpm_yaml_documents(text)
    if documents is None:
        return LockfilePackageVersions(mixed_or_untrusted=True)
    # pnpm installs from both documents, so the versions are their union and
    # either one being untrusted taints the file.
    versions: set[str] = set()
    untrusted = False
    local = False
    for document in documents:
        info = _extract_pnpm_document_version_info(document.splitlines(), package)
        versions.update(info.versions)
        untrusted = untrusted or info.mixed_or_untrusted
        local = local or info.local
    return LockfilePackageVersions(
        versions=tuple(sorted(versions)), mixed_or_untrusted=untrusted, local=local
    )


def _pnpm_v6_dep_path_to_v5(path: str) -> str:
    """pnpm 8's `convertLockfileV6DepPathToV5DepPath` (lockfile-file, v8.15)."""
    if "@" not in path[2:] or path.startswith("file:"):
        return path
    index = path.find("@", path.find("/@") + 2)
    if index < 0:
        return path
    if "(" in path:
        peers_at = -1  # dependency-path indexOfPeersSuffix, verbatim
        if path.endswith(")"):
            inside = True
            for i in range(len(path) - 2, -1, -1):
                if path[i] == "(":
                    inside = False
                elif path[i] == ")":
                    if inside:
                        break
                    inside = True
                elif not inside:
                    peers_at = i + 1
                    break
        if index > peers_at:
            return path
    return f"{path[:index]}/{path[index + 1:]}"


def _extract_pnpm_document_version_info(
    lines: list[str], package: str
) -> LockfilePackageVersions:
    index = _yaml_mapping_index(lines)
    nodes = index.nodes
    root_by_key: dict[str, list[int]] = {}
    for node_idx in index.roots:
        root_by_key.setdefault(nodes[node_idx].key, []).append(node_idx)

    generations = root_by_key.get("lockfileVersion", [])
    if len(generations) != 1:
        return LockfilePackageVersions(mixed_or_untrusted=True)
    generation = _strip_balanced_yaml_scalar(nodes[generations[0]].value)
    # 5.1 (pnpm 4-5.0), 5.2 (pnpm 5.x) and 5.3 (pnpm 6) use the same
    # `/name/version` package keys as 5.4 (pnpm 7); 5.1/5.2 write `resolution`
    # as a block mapping, which `_pnpm_resolution` reads like the flow form.
    if generation not in {"5.1", "5.2", "5.3", "5.4", "6.0", "9.0"}:
        return LockfilePackageVersions(mixed_or_untrusted=True)

    versions: set[str] = set()
    local_seen = False
    untrusted = (
        index.unsupported_structure
        or len(index.roots) != len(root_by_key)
    )
    escaped = re.escape(package)
    modern_package_key_re = re.compile(
        r"^/?" + escaped + r"@([^:(\"']+)(?:\(.*\))?$"
    )
    snapshot_key_re = re.compile(
        r"^" + escaped + r"@([^:(\"']+)(?:\(.*\))?$"
    )
    # 5.x/6.0 prefix the path with the registry host when a package came from
    # a registry other than the configured one (`registry.npmmirror.com/x/1.0.0`);
    # pnpm fetches it as that name@version from that host.
    # pnpm's dependency-path parse() (5.x/6.0) takes any first segment of a
    # path that does not start with `/` as the host, `@...` included; 9.0 keys
    # are `name@version`, where a leading `@...` segment is a scope.
    host_segment = r"[^/@][^/]*" if generation == "9.0" else r"[^/]+"
    host = r"(?:" + host_segment + r")?"
    v6_package_key_re = re.compile(
        r"^" + host + r"/" + escaped + r"@([^:(\"']+)(?:\(.*\))?$"
    )
    # 5.x: the version is the next segment cut at its first `_` (resolved
    # peers, e.g. `/debug/4.3.4_supports-color@8.1.1`, or a hash when long);
    # parse() ignores anything after it.
    legacy_package_key_re = re.compile(
        r"^" + host + r"/" + escaped + r"/([^/_]+)(?:[_/].*)?$"
    )
    # A host-prefixed path naming the package, readable or not.
    hosted_key_re = re.compile(r"^" + host_segment + r"/" + escaped + r"[/@]")
    allowed_package_key_re = {
        "5.1": legacy_package_key_re,
        "5.2": legacy_package_key_re,
        "5.3": legacy_package_key_re,
        "5.4": legacy_package_key_re,
        "6.0": v6_package_key_re,
        "9.0": modern_package_key_re,
    }[generation]

    package_sections = root_by_key.get("packages", [])
    direct_package_nodes: set[int] = set()
    if package_sections:
        section = package_sections[0]
        if nodes[section].value not in ("", "{}") or _yaml_has_duplicate_child_keys(
            index, section
        ):
            untrusted = True
        direct_package_nodes.update(index.children.get(section, ()))
    snapshot_sections = root_by_key.get("snapshots", [])
    if len(snapshot_sections) > 1 or (snapshot_sections and generation != "9.0"):
        untrusted = True
    direct_snapshot_nodes: set[int] = set()
    if len(snapshot_sections) == 1 and generation == "9.0":
        snapshot_section = snapshot_sections[0]
        if nodes[snapshot_section].value not in ("", "{}"):
            untrusted = True
        direct_snapshot_nodes.update(index.children.get(snapshot_section, ()))
        if _yaml_has_duplicate_child_keys(index, snapshot_section):
            untrusted = True
    # `overrides:` keys are resolution selectors (`axios@>=0.19.0 <0.34.0`), not
    # installed records; whatever an override selects is in `packages`.
    override_nodes: set[int] = set()
    stack = list(root_by_key.get("overrides", ()))
    while stack:
        idx = stack.pop()
        override_nodes.add(idx)
        stack.extend(index.children.get(idx, ()))
    # A GitHub dependency path in 5.x/6.0 resembles a hosted registry path
    # for its owner. The matching codeload resolution identifies its repository.
    github_records: dict[int, str] = {}
    if generation != "9.0":
        for idx in direct_package_nodes:
            key = nodes[idx].key
            match = re.fullmatch(r"github\.com/([\w.-]+)/([\w.-]+)/([0-9a-f]{40})", key)
            if match and not nodes[idx].value:
                owner, repo, commit = match.groups()
                _, fields = _pnpm_resolution(index, idx)
                tarball = f"https://codeload.github.com/{owner}/{repo}/tar.gz/{commit}"
                if fields == {"tarball": tarball}:
                    github_records[idx] = tarball
    unknown_source = False
    suspect_versions: set[str] = set()
    injected_dirs: set[str] = set()
    injected_refs: set[str] = set()
    snapshot_versions: set[str] = set()
    for idx, node in enumerate(nodes):
        if idx in override_nodes or idx in github_records:
            continue
        match = (
            modern_package_key_re.fullmatch(node.key)
            or v6_package_key_re.fullmatch(node.key)
            or legacy_package_key_re.fullmatch(node.key)
        )
        if match is None:
            continue
        if hosted_key_re.match(node.key) and idx not in direct_package_nodes:
            continue  # e.g. a workspace path `examples/debug/basic` under importers
        if idx in direct_snapshot_nodes:
            snapshot_match = snapshot_key_re.fullmatch(node.key)
            if snapshot_match is None:
                untrusted = True
                continue
            version = snapshot_match.group(1)
            if _is_exact_registry_version(version):
                snapshot_versions.add(version)
            else:
                untrusted = True
            continue
        if idx not in direct_package_nodes:
            untrusted = True
            continue
        allowed_match = allowed_package_key_re.fullmatch(node.key)
        if allowed_match is None:
            untrusted = True
            continue
        version = allowed_match.group(1)
        if not _is_exact_registry_version(version):
            untrusted = True
            continue
        versions.add(version)
    if not snapshot_versions.issubset(versions):
        untrusted = True

    own_key_prefixes = (f"{package}@", f"/{package}@", f"/{package}/")
    for idx in sorted(direct_package_nodes | direct_snapshot_nodes):
        key = nodes[idx].key
        inline = nodes[idx].value
        is_package_node = idx in direct_package_nodes
        if idx in github_records:
            names = _yaml_child_values(index, idx, "name")
            if _fetch_names_package(github_records[idx], package) or any(
                _strip_balanced_yaml_scalar(value) == package for _, value in names
            ):
                unknown_source = True
            continue
        if generation == "9.0" and key.startswith(f"{package}@file:"):
            ref = key[len(package) + 1:]
            directory = ref[len("file:"):].split("(", 1)[0]
            _, fields = _pnpm_resolution(index, idx)
            if _npm_in_tree_folder(directory) and inline in ("", "{}"):
                if is_package_node and ref == f"file:{directory}" and fields == {
                    "type": "directory", "directory": directory
                }:
                    injected_dirs.add(directory)
                    continue
                if not is_package_node and fields == {}:
                    injected_refs.add(ref)
                    continue
            unknown_source = True
            continue
        own_match = (
            allowed_package_key_re if is_package_node else snapshot_key_re
        ).fullmatch(key)
        if ":" in key.split("/", 1)[0] and hosted_key_re.match(key):
            # pnpm encodes a registry port with "+", not ":".
            untrusted = True
            continue
        # pnpm 8 reads a 6.0 key through its v5 form (first `@` after the
        # name position -> `/`), e.g. `host@debug/4.4.2` -> `host/debug/4.4.2`.
        v5_key = _pnpm_v6_dep_path_to_v5(key) if generation == "6.0" else key
        # The package from a tarball/git/file source, or a registry path this
        # generation cannot read: no version to compare.
        unreadable_own = own_match is None and (
            key.startswith(own_key_prefixes)
            or (
                is_package_node
                and (
                    hosted_key_re.match(key) is not None
                    or legacy_package_key_re.fullmatch(v5_key) is not None
                    or hosted_key_re.match(v5_key) is not None
                )
            )
        )
        if inline not in ("", "{}"):
            # An inline mapping (`key: {resolution: ...}`) hides its fields
            # from the line index; pnpm writes records in block style.
            if (
                own_match is not None
                or unreadable_own
                or _mentions_package(inline, package)
            ):
                untrusted = True
            continue
        if own_match is None:
            if unreadable_own:
                unknown_source = True
                continue
            # pnpm merges a snapshot over its package record, so a snapshot's
            # `resolution` is a fetch source too.
            raw, fields = _pnpm_resolution(index, idx)
            if (
                fields is not None
                and fields.get("type") == "directory"
                and set(fields) <= {"directory", "type"}
            ):
                continue  # a local directory, never a fetched release
            # `integrity` is a hash pnpm checks, never a source it fetches: its
            # base64 can spell a short name (`…/8q/…` reads as `8q`).
            sources = (
                [value for key_, value in fields.items() if key_ != "integrity"]
                if fields is not None else raw
            )
            source_key = key.split("(", 1)[0]
            if _has_fetch_marker(source_key):
                # A tarball/git key; peer suffixes (`(...)`, 5.4's `_a+b`)
                # legitimately name other packages and are not sources.
                sources.append(source_key)
            if any(_fetch_names_package(source, package) for source in sources):
                # Another identity whose key or fetched source names the
                # package is a renamed install, not unrelated metadata.
                unknown_source = True
            continue
        _, fields = _pnpm_resolution(index, idx)
        version = own_match.group(1)
        # `registry` only says where pnpm builds the name@version URL from.
        if fields is None or not set(fields) <= {
            "integrity", "tarball", "registry"
        } or (
            "tarball" in fields
            and not _tarball_url_matches(fields["tarball"], package, version)
        ) or (
            "registry" in fields
            and not _pnpm_registry_is_plain(fields["registry"])
        ):
            # pnpm fetches `resolution.tarball` verbatim (the attacker also
            # writes `integrity`), so it must be exactly this release's tarball.
            suspect_versions.add(version)

    # The env document's importer installs configDependencies (which can carry
    # a pnpmfile) and the package manager itself: verify them like the others.
    allowed_maps = {
        "dependencies", "devDependencies", "optionalDependencies",
        "configDependencies", "packageManagerDependencies",
    }
    importer_sections = root_by_key.get("importers", [])
    if len(importer_sections) > 1:
        untrusted = True
    dependency_maps: list[int] = []
    importer_of: dict[int, str] = {}  # dependency map -> its importer's folder
    importer_dirs: set[str] = set()
    if len(importer_sections) == 1:
        importer_section = importer_sections[0]
        if nodes[importer_section].value:
            untrusted = True
        if _yaml_has_duplicate_child_keys(index, importer_section):
            untrusted = True
        for importer in index.children.get(importer_section, ()):
            if _yaml_has_duplicate_child_keys(index, importer):
                untrusted = True
            # A flow value here (`.: {...}`, `dependencies: {...}`) stands in
            # for the block mapping the index reads.
            if nodes[importer].value not in ("", "{}"):
                untrusted = True
            importer_dir = _strip_balanced_yaml_scalar(nodes[importer].key) or ""
            importer_dirs.add(importer_dir)
            for child in index.children.get(importer, ()):
                if nodes[child].key in allowed_maps:
                    dependency_maps.append(child)
                    importer_of[child] = importer_dir
                    if nodes[child].value not in ("", "{}"):
                        untrusted = True
    # file: references are relative to the lockfile, link: to the importer.
    ref_dirs = {ref[len("file:"):].split("(", 1)[0] for ref in injected_refs}
    if ref_dirs != injected_dirs or not injected_dirs.issubset(importer_dirs):
        untrusted = True
    workspace_only = not direct_package_nodes
    if workspace_only and (direct_snapshot_nodes or allowed_maps.intersection(root_by_key)):
        untrusted = True
    direct_dependency_nodes = {
        child
        for dependency_map in dependency_maps
        for child in index.children.get(dependency_map, ())
    }
    def links_workspace(value: str | None, importer_dir: str) -> bool:
        """`link:<path>` to another importer (workspace package) of this tree."""
        if value is None or not value.startswith("link:"):
            return False
        path = value[len("link:"):]
        if not path or path.startswith(("/", "~")) or ":" in path or "\\" in path:
            return False
        if importer_dir != "." and not _npm_in_tree_folder(importer_dir):
            return False
        target = posixpath.normpath(posixpath.join(importer_dir, path))
        return target in importer_dirs and (target == "." or _npm_in_tree_folder(target))

    for dependency_map in dependency_maps:
        if _yaml_has_duplicate_child_keys(index, dependency_map):
            untrusted = True
        importer_dir = importer_of.get(dependency_map, "")
        stack = list(index.children.get(dependency_map, ()))
        while stack:
            idx = stack.pop()
            node = nodes[idx]
            if node.key == package or (workspace_only and idx in direct_dependency_nodes):
                version_fields = _yaml_child_values(index, idx, "version")
                link = _strip_balanced_yaml_scalar(
                    node.value if node.value else
                    version_fields[0][1] if len(version_fields) == 1 else ""
                )
                if idx in direct_dependency_nodes and (
                    links_workspace(link, importer_dir) or link in injected_refs
                ):
                    local_seen |= node.key == package
                elif idx not in direct_dependency_nodes or workspace_only:
                    untrusted = True
                elif link and (_has_fetch_marker(link) or link.startswith(("file:", "link:"))):
                    unknown_source = True
                elif node.value:
                    specifier = _strip_balanced_yaml_scalar(node.value)
                    # 5.x writes a host-prefixed path for such a dependency.
                    host_path = (
                        legacy_package_key_re.fullmatch(specifier)
                        if specifier and not specifier.startswith("/")
                        else None
                    )
                    if host_path is not None:
                        specifier = host_path.group(1)
                    elif specifier and allowed_package_key_re is legacy_package_key_re:
                        specifier = specifier.split("_", 1)[0]  # 5.x peer suffix
                    if not (
                        specifier is not None
                        and _is_exact_registry_version(specifier)
                        and specifier in versions
                    ):
                        untrusted = True
                else:
                    version_fields = _yaml_child_values(index, idx, "version")
                    specifier_fields = _yaml_child_values(index, idx, "specifier")
                    version = (
                        _strip_balanced_yaml_scalar(version_fields[0][1])
                        if len(version_fields) == 1
                        else None
                    )
                    # 6.0 writes a host-prefixed path for a dependency that
                    # came from another registry (a mirror).
                    host_version = (
                        v6_package_key_re.fullmatch(version)
                        if version and not version.startswith("/")
                        else None
                    )
                    if host_version is not None:
                        version = host_version.group(1)
                    if version is not None and version.endswith(")") and "(" in version:
                        # A peer-resolution suffix (`1.7.7(debug@4.3.7)`), as
                        # the package and snapshot keys carry.
                        version = version[: version.index("(")]
                    specifier = (
                        _strip_balanced_yaml_scalar(specifier_fields[0][1])
                        if len(specifier_fields) == 1
                        else None
                    )
                    if (
                        version is None
                        or not _is_exact_registry_version(version)
                        or version not in versions
                        or not _pnpm_specifier_is_registry_like(specifier)
                    ):
                        untrusted = True
            stack.extend(index.children.get(idx, ()))
    if untrusted or (workspace_only and not local_seen):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    return LockfilePackageVersions(
        versions=tuple(sorted(versions - suspect_versions)),
        mixed_or_untrusted=unknown_source or bool(suspect_versions),
        local=local_seen,
    )


def _composer_version_key(version: object) -> tuple[int, ...] | None:
    """Composer normalizes stable numeric tags to four components."""
    if not isinstance(version, str) or len(version) > 128 or not re.fullmatch(
        r"v?[0-9]{1,5}(?:\.[0-9]+){0,3}", version
    ):
        return None
    parts = tuple(int(part) for part in version.removeprefix("v").split("."))
    return parts + (0,) * (4 - len(parts))


def _extract_go_sum_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    text = _read_lockfile_text(lockfile, text, strict=True)
    if text is None or "\ufffd" in text:
        return LockfilePackageVersions(mixed_or_untrusted=True)
    versions: set[str] = set()
    untrusted = False
    for line in text.split("\n"):
        fields = line.split()
        if not fields:
            continue
        if len(fields) != 3 or not re.fullmatch(r"h1:[a-zA-Z0-9+/]{43}=", fields[2]):
            untrusted = True
            continue
        if fields[0] != package:
            continue
        version = fields[1].removesuffix("/go.mod")
        if _is_exact_registry_version(version, "Go"):
            versions.add(version)
        else:
            untrusted = True
    return LockfilePackageVersions(tuple(sorted(versions)), untrusted)


def _composer_fetch_matches(field: str, fetch: object, package: str, version: str) -> bool:
    """A supported fetch explicitly names this repository and numeric release tag."""
    if not isinstance(fetch, dict) or "mirrors" in fetch:
        return False
    url = fetch.get("url")
    if not isinstance(url, str) or not url.isascii():
        return False
    key = _composer_version_key(version)
    if field == "source":
        return (
            fetch.get("type") == "git"
            and url.lower().removesuffix(".git") == f"https://github.com/{package}"
            and _composer_version_key(fetch.get("reference")) == key
        )
    if fetch.get("type") != "zip":
        return False
    base, _, tag = url.rpartition("/")
    if base.lower() == f"https://github.com/{package}/archive/refs/tags" and tag.endswith(".zip"):
        tag = tag[:-4]
    elif base.lower() != f"https://api.github.com/repos/{package}/zipball":
        return False
    return (
        _composer_version_key(tag) == key
        and ("reference" not in fetch or _composer_version_key(fetch["reference"]) == key)
    )


def _composer_repo_names(value: str):
    """Yield vendor/package pairs from a fetch URL, including hosted git URLs."""
    for form in _percent_decodings(value):
        form = form.lower()
        previous = None
        for part in re.finditer(r"[a-z0-9_.-]+", form):
            if previous and form[previous.end():part.start()] == "/":
                yield previous.group() + "/" + part.group().removesuffix(".git")
            previous = part


def _extract_composer_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    text = _read_lockfile_text(lockfile, text, strict=True)
    try:
        data, duplicate = _load_json(text) if text is not None else (None, False)
    except (ValueError, RecursionError):
        data, duplicate = None, False
    if duplicate or not isinstance(data, dict) or not isinstance(data.get("packages"), list):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    versions: set[str] = set()
    untrusted = False
    for section in ("packages", "packages-dev"):
        rows = data.get(section, [])
        if not isinstance(rows, list):
            return LockfilePackageVersions(mixed_or_untrusted=True)
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("name"), str):
                untrusted = True
                continue
            fetches = [(field, row[field]) for field in ("source", "dist") if field in row]
            if row["name"].lower() != package:
                # Mirrors can name a different repository too. Only walk
                # install sources here, never support URLs or funding links.
                stack = [fetch for _, fetch in fetches]
                while stack:
                    value = stack.pop()
                    if isinstance(value, dict):
                        stack.extend(value.values())
                    elif isinstance(value, list):
                        stack.extend(value)
                    elif (isinstance(value, str) and ("/" in value or "%" in value)
                          and package in _composer_repo_names(value)):
                        untrusted = True
                        break
                continue
            version = row.get("version")
            key = _composer_version_key(version)
            if (key is None or not fetches or row.get("transport-options")
                    or _composer_version_key(row.get("version_normalized", version)) != key
                    or not all(_composer_fetch_matches(field, fetch, package, version)
                               for field, fetch in fetches)):
                untrusted = True
            else:
                versions.add(version)
    return LockfilePackageVersions(tuple(sorted(versions)), untrusted)


def _extract_cargo_lock_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    try:
        if text is None:
            text = lockfile.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeError):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    if _CARGO_INVALID_LINE_BREAK_RE.search(text):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    # Cargo's TOML reader skips one leading byte-order mark.
    lines = text.removeprefix("\ufeff").replace("\r\n", "\n").split("\n")
    versions: set[str] = set()
    untrusted = False
    local_seen = False
    blocks: list[list[str]] = []
    current: list[str] | None = None
    for line in lines:
        if _CARGO_PACKAGE_HEADER_RE.fullmatch(line):
            if current is not None:
                blocks.append(current)
            current = []
            continue
        if _CARGO_TABLE_HEADER_RE.fullmatch(line):
            if current is not None:
                blocks.append(current)
                current = None
            continue
        if current is not None:
            current.append(line)
    if current is not None:
        blocks.append(current)

    for block in blocks:
        fields: dict[str, list[str]] = {"name": [], "version": [], "source": []}
        invalid_identity = False
        for line in block:
            if _CARGO_QUOTED_KEY_RE.match(line.lstrip()) is not None:
                invalid_identity = True  # TOML reads `"source" =` as `source =`
                continue
            if re.match(r"^[ \t]*(?:name|version|source)[ \t]*=", line) is None:
                continue
            match = _CARGO_IDENTITY_ASSIGNMENT_RE.fullmatch(line)
            if match is None:
                invalid_identity = True
                continue
            key, double, single = match.groups()
            value = double if double is not None else single
            assert value is not None
            fields[key].append(value)
        names, version_values, sources = (
            fields["name"], fields["version"], fields["source"]
        )
        if package not in names:
            if names and any(source.startswith("git+") and _fetch_names_package(source, package)
                   for source in sources):
                untrusted = True
            continue
        if (
            not sources
            and not invalid_identity
            and len(names) == 1
            and len(version_values) == 1
            and _is_exact_registry_version(version_values[0], "crates.io")
        ):
            # No source: the root package, a workspace member or a path crate
            # (Cargo omits `source` only for path SourceIds). Not a release.
            local_seen = True
            continue
        if (
            invalid_identity
            or len(names) != 1
            or len(version_values) != 1
            or not _is_exact_registry_version(version_values[0], "crates.io")
            or len(sources) > 1
            or (sources and not sources[0].startswith(_CARGO_REGISTRY_SOURCE_PREFIXES))
        ):
            untrusted = True
        else:
            versions.add(version_values[0])
    return LockfilePackageVersions(
        versions=tuple(sorted(versions)), mixed_or_untrusted=untrusted,
        local=local_seen,
    )


# Bundler `Gemfile.lock` (released grammar through 4.1.1, lib/bundler/lockfile_parser.rb).
_GEMFILE_LOCK_SOURCES = frozenset({"GEM", "GIT", "PATH", "PLUGIN SOURCE"})
_GEMFILE_LOCK_SECTIONS = _GEMFILE_LOCK_SOURCES | {
    "PLATFORMS", "DEPENDENCIES", "CHECKSUMS", "RUBY VERSION", "BUNDLED WITH",
    "CONTENT ADDRESSES", "RUBY ABIS", "OVERRIDES",
}
_GEMFILE_LOCK_OPTION_RE = re.compile(r"  [A-Za-z_]+: .*")
_GEMFILE_LOCK_SPEC_RE = re.compile(r"    ([^ ()!]+) \((.+)\)")
_GEMFILE_LOCK_DEPENDENCY_RE = re.compile(r"      [^ ].*")
_GEMFILE_LOCK_PLATFORM_RE = re.compile(r"[A-Za-z0-9_.-]+")
_GEMFILE_LOCK_MERGE_MARKER_RE = re.compile(r"<<<<<<<|=======|>>>>>>>|\|\|\|\|\|\|\|")
_GEM_VERSION_RE = re.compile(r"[0-9]+(?:\.[0-9A-Za-z]+)*")


def _gem_version_key(version: str) -> tuple[object, ...] | None:
    """Gem::Version equality key (`canonical_segments`); None if not a release.

    `1.1.3.0` == `1.1.3`, `1.0.a` == `1.a`, `1.0.rc1.0` == `1.0.rc1`.
    """
    if len(version) > 128 or _GEM_VERSION_RE.fullmatch(version) is None:
        return None
    canonical = re.sub(r"(?<=[A-Za-z.])[.0]+\Z", "", version)
    if re.search(r"[A-Za-z]", version):
        canonical = re.sub(
            r"(?:(?<=\.)|\A)[0.]+(?=[A-Za-z])", "", canonical, count=1
        )
    return tuple(
        int(segment) if segment[0] in "0123456789" else segment
        for segment in re.findall(r"[0-9]+|[A-Za-z]+", canonical)
    )


def _extract_gemfile_lock_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    untrusted = LockfilePackageVersions(mixed_or_untrusted=True)
    if text is None:
        try:
            # Bytes, not read_text(): universal newlines would hide a bare CR.
            text = lockfile.read_bytes().decode("utf-8", errors="replace")
        except OSError:
            return untrusted
    if (
        _CARGO_INVALID_LINE_BREAK_RE.search(text)
        or any(char in text for char in ("\ufffd", "\ufeff", "\x00"))
        or _GEMFILE_LOCK_MERGE_MARKER_RE.search(text)
    ):
        # Invalid UTF-8, a BOM, a line break Bundler does not split on, or a
        # merge conflict Bundler refuses: what it would install is unproven.
        return untrusted
    text = text.replace("\r\n", "\n")
    versions: set[str] = set()
    section: str | None = None
    untrusted_spec = False
    in_specs = False
    seen_spec = False
    local_seen = False
    remotes: list[str] = []  # `remote:` options of the current source block
    globs: list[str] = []    # `glob:` options (gemspec search) of that block
    other_options = False    # any other option (e.g. `root_path`) of that block
    for line in text.split("\n"):
        if not line.strip(" \t"):
            continue
        if line[0] not in " \t":
            if section in _GEMFILE_LOCK_SOURCES and not in_specs:
                return untrusted  # a source block that never listed its specs
            if line not in _GEMFILE_LOCK_SECTIONS:
                return untrusted  # Bundler silently skips unknown sections
            section, in_specs, remotes, globs, other_options = line, False, [], [], False
            continue
        if section is None:
            return untrusted  # rows before any section: not a Bundler lockfile
        if section not in _GEMFILE_LOCK_SOURCES:
            continue  # metadata rows never resolve a version
        if not in_specs:
            if line == "  specs:":
                in_specs = True
            elif not _GEMFILE_LOCK_OPTION_RE.fullmatch(line):
                return untrusted
            elif line.startswith("  remote: "):
                remotes.append(line[len("  remote: "):])
            elif line.startswith("  glob: "):
                globs.append(line[len("  glob: "):])
            else:
                other_options = True
            continue
        if _GEMFILE_LOCK_DEPENDENCY_RE.fullmatch(line):
            if not seen_spec:
                return untrusted  # Bundler has no spec to attach it to
            continue
        match = _GEMFILE_LOCK_SPEC_RE.fullmatch(line)
        if match is None:
            return untrusted
        seen_spec = True
        if match.group(1) != package:
            continue
        version, dash, platform = match.group(2).partition("-")
        well_formed = _gem_version_key(version) is not None and (
            not dash or _GEMFILE_LOCK_PLATFORM_RE.fullmatch(platform) is not None
        )
        if (
            section == "PATH"
            and well_formed
            and len(remotes) == 1
            and (remotes[0] == "." or _npm_in_tree_folder(remotes[0].rstrip("/")))
            and all(glob == _BUNDLER_DEFAULT_GEMSPEC_GLOB for glob in globs)
            and not other_options  # only the options Bundler writes for PATH
        ):
            # A gem of this project (`remote: .` is its own gemspec): Bundler
            # loads it from the tree, never from a gem server.
            local_seen = True
            continue
        if section != "GEM" or not well_formed:
            # One unresolved spec does not invalidate other registry specs.
            untrusted_spec = True
            continue
        versions.add(version)
    if section in _GEMFILE_LOCK_SOURCES and not in_specs:
        return untrusted
    return LockfilePackageVersions(versions=tuple(sorted(versions)),
                                  mixed_or_untrusted=untrusted_spec, local=local_seen)


_BUNDLER_DEFAULT_GEMSPEC_GLOB = "{,*,*/*}.gemspec"  # Bundler::Source::Path::DEFAULT_GLOB


def _jsonc_to_json(text: str) -> str:
    """Strip JSONC comments and trailing commas outside strings (bun.lock).

    Anything else non-standard is left for the strict JSON parser to reject, so
    input Bun might accept but we cannot read fails closed rather than open.
    Output is streamed in spans with O(1) bookkeeping, so memory stays a small
    multiple of the input even for hostile token-dense files.
    """
    out = io.StringIO()
    previous = ""            # last significant character written
    pending_comma = False    # a comma not yet known to be trailing
    before_comma = ""        # significant character preceding that comma
    i = 0
    length = len(text)

    def emit(chunk: str) -> None:
        nonlocal previous, pending_comma
        if pending_comma:
            # Only a comma that follows a value is a trailing comma; `[,]`
            # and `{,}` keep theirs so the strict parser rejects them.
            if not (chunk[0] in "}]" and before_comma not in ("", "[", "{", ",")):
                out.write(",")
            pending_comma = False
        out.write(chunk)
        previous = chunk[-1]

    while i < length:
        char = text[i]
        if char == '"':
            j = i + 1
            while True:
                close = text.find('"', j)
                if close == -1:
                    raise ValueError("unterminated string")
                k = close - 1
                while k > i and text[k] == "\\":
                    k -= 1
                if (close - 1 - k) % 2 == 0:
                    break
                j = close + 1
            emit(text[i:close + 1])
            i = close + 1
        elif text.startswith("//", i):
            # Bun ends a line comment at any of these; ending only at "\n"
            # would let a crafted lockfile show us a different document.
            match = _JSONC_LINE_COMMENT_END_RE.search(text, i)
            i = length if match is None else match.start()
        elif text.startswith("/*", i):
            close = text.find("*/", i + 2)
            if close == -1:
                raise ValueError("unterminated comment")
            out.write(" ")
            i = close + 2
        elif char == ",":
            if pending_comma:
                out.write(",")
                previous = ","
            before_comma = previous
            pending_comma = True
            i += 1
        elif char in "[]{}":
            emit(char)
            i += 1
        elif char.isspace():
            match = _JSONC_WHITESPACE_RE.match(text, i)
            assert match is not None
            out.write(match.group())
            i = match.end()
        else:
            match = _JSONC_PLAIN_RE.match(text, i)
            stop = match.end() if match is not None else i + 1
            emit(text[i:stop])
            i = stop
    if pending_comma:
        out.write(",")
    return out.getvalue()


def _load_json(text: str) -> tuple[object, bool]:
    """Return strict JSON data and whether any key was duplicated."""
    duplicate_key = False

    def object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        nonlocal duplicate_key
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                duplicate_key = True
            result[key] = value
        return result

    def reject_constant(value: str) -> object:
        raise ValueError(f"non-standard JSON constant: {value}")

    data = json.loads(
        text,
        object_pairs_hook=object_pairs,
        parse_constant=reject_constant,
    )
    return data, duplicate_key


def _load_jsonc(text: str) -> tuple[object, bool]:
    return _load_json(_jsonc_to_json(text))


def _plain_http_url_path(url: str) -> str | None:
    """The path of a plain http(s) URL; None if a query, fragment, credentials,
    encoding, backslash, control character or dot segment could make a fetcher
    read it differently."""
    if "?" in url or "#" in url or "%" in url or "\\" in url:
        return None
    if any(char <= " " or char == "\x7f" for char in url):
        return None  # URL parsers drop or trim these: not a plain URL
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if (
        parts.scheme not in ("http", "https")
        or not parts.netloc
        or "@" in parts.netloc
    ):
        return None
    if any(segment in (".", "..") for segment in parts.path.split("/")):
        return None
    return parts.path


def _pnpm_registry_is_plain(url: str) -> bool:
    """pnpm builds `registry + name/-/name-version.tgz` by string concatenation
    when a record has no `tarball`, so only a plain base ending in `/` keeps
    the fetched release the one the key names."""
    return url.endswith("/") and _plain_http_url_path(url) is not None


def _cnpm_query_names_release(query: str, name: str, version: str) -> bool:
    """cnpm/Taobao-era lockfiles record `?cache=0&sync_timestamp=<n>&other_urls=<url>`;
    accept that query only, with every `other_urls` the same release's tarball."""
    if "#" in query:
        return False
    try:
        fields = urllib.parse.parse_qs(
            query, keep_blank_values=True, strict_parsing=True
        )
    except ValueError:
        return False
    if not set(fields) <= {"cache", "sync_timestamp", "other_urls"}:
        return False
    if any(
        not value.isdigit()
        for key in ("cache", "sync_timestamp")
        for value in fields.get(key, ())
    ):
        return False
    return all(
        "?" not in other and _tarball_url_matches(other, name, version)
        for other in fields.get("other_urls", ())
    )


def _tarball_url_matches(url: str, name: str, version: str) -> bool:
    """True only for a plain registry tarball URL of exactly name@version.

    Bun downloads a recorded tarball URL verbatim, so a URL that disagrees with
    the parsed identity (or hides a different file behind a fragment,
    credentials, encoding, or dot segments) cannot vouch for that version.
    """
    base, has_query, query = url.partition("?")
    if has_query and not _cnpm_query_names_release(query, name, version):
        return False
    path = _plain_http_url_path(base)
    if path is None:
        return False
    basename = name.rsplit("/", 1)[-1]
    # cnpm/npmmirror also serve `/<name>/download/<name>-<version>.tgz`.
    return path.endswith(
        (f"/{name}/-/{basename}-{version}.tgz", f"/{name}/download/{name}-{version}.tgz")
    )


_URL_IGNORED_CHARS_RE = re.compile("[\t\n\r]")
# WHATWG accepts special schemes with any run of `/` or `\` (even none):
# `https:/u@host/x`, `https:host/x`, and `https:\\host/x` all fetch host/x.
_SPECIAL_SCHEME_SLASHES_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])(https?|wss?|ftp):[/\\]*", re.IGNORECASE
)


def _canonical_url_text(value: str) -> str:
    """`value` as a WHATWG parser reads its URLs: tab/CR/LF dropped and each
    special scheme followed by exactly `//`."""
    return _SPECIAL_SCHEME_SLASHES_RE.sub(
        lambda match: match.group(1) + "://", _URL_IGNORED_CHARS_RE.sub("", value)
    )


def _percent_decodings(value: str) -> list[str]:
    """`value` plus the forms a URL parser and registry may see in it.

    WHATWG URL parsing drops tab/CR/LF anywhere (`ke\tyv` -> `keyv`) and
    accepts `https:/x` or `https:x` for `https://x`, and registries
    percent-decode paths (`%6beyv` -> `keyv`).
    """
    bases = [value]
    canonical = _canonical_url_text(value)
    if canonical != value:
        bases.append(canonical)
    forms: list[str] = []
    for base in bases:
        forms.append(base)
        for _ in range(3):
            if "%" not in forms[-1]:
                break
            decoded = urllib.parse.unquote(forms[-1])
            if decoded == forms[-1]:
                break
            forms.append(decoded)
    return forms


def _url_path_identities(value: str) -> set[str]:
    """Package identities named by the path/query/fragment of any URL in value.

    The generic tokenizer reads an `@` as a version separator, so URL
    credentials (`https://user@host/keyv/-/...`) would truncate the path away.
    Here everything after the authority is split on URL delimiters instead,
    keeping `@scope/name` pairs together.
    """
    identities: set[str] = set()
    for form in _percent_decodings(value):
        scheme_end = form.find("://")
        while scheme_end != -1:
            # Each URL spans only up to the next `://`, which is handled on its
            # own, so a run of URLs costs linear rather than quadratic work.
            next_scheme = form.find("://", scheme_end + 3)
            rest = form[scheme_end + 3:next_scheme if next_scheme != -1 else None]
            slash = rest.find("/")
            if slash != -1:
                # A pip comment or marker may follow the URL after a space or tab, so
                # the path is read both whole and cut there: the cut only ADDS what the
                # trailing text hid (a URL parser encodes a raw space and keeps going).
                full = rest[slash:]
                # A raw `"` never occurs in a URL: it ends a quoted lockfile value (a Yarn
                # Classic descriptor `"<name>@git+ssh://…/<repo>.git":`). `'` is a legal
                # path character, so it does not end the path.
                cut = re.split(r"[ \t\"]", full, maxsplit=1)[0]
                # A repository URL `.../owner/<name>.git` (before any ?query / #ref
                # or pip `@ref`) also names `<name>`; a registry or mirror path never ends so.
                path = re.split(r"[?#]", cut, maxsplit=1)[0]
                # A closing YAML single quote can follow the repository stem.
                # Keep the whole reading too, since apostrophes are legal in URLs.
                path = re.sub(r"'[:,}\]]*$", "", path)
                repo_path, _, _ref = path.rpartition("@")  # pip splits `@<ref>` (may hold `/`) last
                if repo_path[-4:].lower() == ".git":
                    path = repo_path
                segments = [seg for seg in path.split("/") if seg]
                if len(segments) >= 2 and segments[-1][-4:].lower() == ".git" and len(segments[-1]) > 4:
                    identities.add(segments[-1][:-4])
                # Each reading is paired on its own, so a scope never spans the two.
                for reading in ((full, cut) if cut != full else (full,)):
                    parts = [part for part in _URL_PATH_SPLIT_RE.split(reading) if part]
                    index = 0
                    while index < len(parts):
                        part = parts[index]
                        if part.startswith("@") and index + 1 < len(parts):
                            # Keep `@scope/name` whole: `@types/keyv` must not
                            # read as `keyv` (same scope rule as `_candidates`).
                            scoped = parts[index + 1]
                            identities.add(f"{part}/{scoped}")
                            if "@" in scoped:
                                identities.add(f"{part}/{scoped.split('@', 1)[0]}")
                            index += 2
                            continue
                        identities.add(part)

                        if "@" in part[1:]:
                            identities.update(piece for piece in part.split("@") if piece)
                        index += 1
            scheme_end = next_scheme
    return identities


def _mentions_package(value: str, package: str) -> bool:
    """True if the name gate would derive `package` from `value`, from its
    percent-decoded form, or from any URL path inside it."""
    return package in _url_path_identities(value) or any(
        candidate == package
        for form in _percent_decodings(value)
        for token in _TOKEN_RE.findall(form)
        for candidate in _candidates(token)
    )


# The owner (user / organization) segment of a hosted-git reference names an
# account, not a package: `github:chalk/chalk-pipe` fetches `chalk-pipe`. Only
# well-formed references are masked; anything else keeps the full check.
_GIT_HOST_OWNER_RE = re.compile(
    # Only where the host introduces the source: a shorthand or scp form at
    # the start of a value, or a URL authority right after its scheme.
    r"(?i)("
    r"(?<![^\s\"'@])(?:github|gitlab|bitbucket):"
    r"|(?<![^\s\"'@])(?:git\+)?(?:https?|ssh|git):"
    r"//(?:[A-Za-z0-9._~-]+@)?(?:codeload\.)?(?:github\.com|gitlab\.com|bitbucket\.org)"
    r"(?::[0-9]{1,5})?/"
    r"|(?<![^\s\"'@+])git@(?:github\.com|gitlab\.com|bitbucket\.org):"
    r")[A-Za-z0-9._-]{1,100}(?=/)"
)


def _fetch_names_package(source: str, package: str) -> bool:
    """`_mentions_package` for a fetched source, ignoring hosted-git owners.

    The repository segment still counts, also without its `.git` suffix
    (`owner/chalk.git` names `chalk`, from the path readers).
    """
    return _mentions_package(_GIT_HOST_OWNER_RE.sub(r"\1_", source), package)


def _is_local_directory_resolution(resolution: str) -> bool:
    """workspace:/link:/directory file: resolutions never fetch a release."""
    if resolution.startswith(("workspace:", "link:")):
        return True
    # npm classifies archives case-insensitively (`payload.TGZ` is a file).
    return resolution.startswith("file:") and not resolution.lower().endswith(
        (".tgz", ".tar.gz", ".tar")
    )


def _bun_identity(identity: str) -> tuple[str, str] | None:
    """Split a bun.lock `name@resolution` identity; None if malformed."""
    split_at = identity.find("@", 1 if identity.startswith("@") else 0)
    if split_at <= 0 or split_at == len(identity) - 1:
        return None
    return identity[:split_at], identity[split_at + 1:]


def _bun_lock_key_package(key: str) -> str:
    """Return the installed package name at the end of a bun.lock path key."""
    parts = key.split("/")
    if len(parts) >= 2 and parts[-2].startswith("@"):
        return f"{parts[-2]}/{parts[-1]}"
    return parts[-1]


def _bun_lock_declares(
    dependencies: object, package: str, *, untrusted_on_malformed: bool = True
) -> bool | None:
    """True if a dependency map installs `package` (by name or npm alias).

    Returns None for a malformed map so the caller can refuse to clear.
    """
    if dependencies is None:
        return False
    if not isinstance(dependencies, dict):
        return None if untrusted_on_malformed else False
    for name, spec in dependencies.items():
        if name == package:
            return True
        parsed = _npm_alias_target(spec)
        if parsed is not None and parsed[0] == package:
            return True
    return False


def _extract_bun_lock_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    try:
        if text is None:
            # Decode bytes ourselves: text-mode reads translate a bare "\r",
            # which would make us parse a different document than ioc_grep.
            with lockfile.open("rb") as stream:
                raw = stream.read(_LOCKFILE_SIZE_LIMIT + 1)
            if len(raw) > _LOCKFILE_SIZE_LIMIT:
                return LockfilePackageVersions(mixed_or_untrusted=True)
            text = raw.decode("utf-8", errors="strict")
        data, duplicate_key = _load_jsonc(text)
    except (OSError, UnicodeError, ValueError, RecursionError):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    if duplicate_key or not isinstance(data, dict):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    lockfile_version = data.get("lockfileVersion")
    packages = data.get("packages")
    if (
        type(lockfile_version) is not int
        or lockfile_version not in _BUN_LOCK_VERSIONS
        or not isinstance(packages, dict)
    ):
        return LockfilePackageVersions(mixed_or_untrusted=True)

    versions: set[str] = set()
    untrusted = False
    declared = False
    local_seen = False
    workspace_record = False
    workspaces = data.get("workspaces", {})
    workspace_dirs = set(workspaces) if isinstance(workspaces, dict) else set()
    for key, value in packages.items():
        key_package = _bun_lock_key_package(key)
        identity = None
        if isinstance(value, list) and value and isinstance(value[0], str):
            identity = _bun_identity(value[0])
        if identity is None:
            if key_package == package:
                untrusted = True
            continue
        name, resolution = identity
        tarball = value[1] if len(value) >= 2 and isinstance(value[1], str) else ""
        if (
            name == package
            and key_package == package
            and resolution.startswith("workspace:")
            and resolution[len("workspace:"):] in workspace_dirs
            and _npm_in_tree_folder(resolution[len("workspace:"):])
        ):
            local_seen = workspace_record = True  # Bun links this workspace
            continue
        if name != package:
            fetches = not _is_local_directory_resolution(resolution)
            if key_package == package or (fetches and (
                _fetch_names_package(tarball, package)
                or _fetch_names_package(resolution, package)
            )):
                # The key or the fetched tarball names the package while the
                # record installs another identity: never let an alias or a
                # renamed tarball stand in for the real release.
                untrusted = True
            continue
        # npm records are [identity, registry/tarball URL, metadata, integrity];
        # Bun writes "" for the default registry and downloads any other value
        # verbatim, so it must be this exact release's tarball. Any other
        # resolution (workspace:, link:, file:, git, tarball URL) has no
        # registry version to compare with the denylist.
        if (
            _is_exact_registry_version(resolution)
            and len(value) >= 2
            and isinstance(value[1], str)
            and (not tarball or _tarball_url_matches(tarball, package, resolution))
        ):
            versions.add(resolution)
        else:
            untrusted = True
    if not isinstance(workspaces, dict):
        untrusted = True
    else:
        for workspace in workspaces.values():
            if not isinstance(workspace, dict):
                untrusted = True
                continue
            if workspace.get("name") == package:
                local_seen = True  # the root project or a workspace package
            for field_name in (
                "dependencies", "devDependencies", "optionalDependencies"
            ):
                result = _bun_lock_declares(workspace.get(field_name), package)
                if result is None:
                    untrusted = True
                elif result:
                    declared = True
    for value in packages.values():
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    for field_name in ("dependencies", "optionalDependencies"):
                        if _bun_lock_declares(
                            item.get(field_name), package,
                            untrusted_on_malformed=False,
                        ):
                            declared = True
    if declared and not versions and not workspace_record:
        # A dependency is declared but no install record establishes which
        # release Bun would fetch (a root or workspace that merely shares the
        # name is no such record); that cannot be certified as a safe version.
        untrusted = True
    return LockfilePackageVersions(
        versions=tuple(sorted(versions)), mixed_or_untrusted=untrusted,
        local=local_seen
    )


@dataclass(frozen=True)
class _BunLockbPackage:
    name: str
    resolution_tag: int
    version: str | None  # exact registry version, npm resolutions only
    url: str


@dataclass(frozen=True)
class _BunLockbDependency:
    name: str
    behavior: int
    literal: str


@dataclass(frozen=True)
class _BunLockb:
    packages: tuple[_BunLockbPackage, ...]
    dependencies: tuple[_BunLockbDependency, ...]


def _parse_bun_lockb(data: bytes) -> _BunLockb | None:
    """Parse the package and dependency tables of a binary bun.lockb.

    Every offset, length, column size, and buffer annotation is validated; any
    deviation returns None so the caller fails closed instead of guessing.
    """
    header_len = len(_BUN_LOCKB_HEADER)
    if not data.startswith(_BUN_LOCKB_HEADER) or len(data) < header_len + 84:
        return None
    (format_version,) = struct.unpack_from("<I", data, header_len)
    version_size = _BUN_LOCKB_VERSION_SIZES.get(format_version)
    if version_size is None:
        return None
    pos = header_len + 4 + 32  # format + meta hash
    (total_end,) = struct.unpack_from("<Q", data, pos)
    pos += 8
    if total_end > len(data):
        return None
    count, alignment, field_count, begin, end = struct.unpack_from(
        "<QQQQQ", data, pos
    )
    pos += 40
    resolution_size = 16 + version_size
    package_size = 8 + 8 + resolution_size + sum(_BUN_LOCKB_TAIL_COLUMN_SIZES)
    if (
        alignment != 8
        or field_count != 8
        or count == 0
        or begin != (pos + 7) // 8 * 8
        or end != begin + count * package_size
        or end > total_end
    ):
        return None

    buffers: list[bytes] = []
    pos = end
    for element_size in _BUN_LOCKB_BUFFER_SIZES:
        if pos + 16 > total_end:
            return None
        start, stop = struct.unpack_from("<QQ", data, pos)
        annotation = _BUN_LOCKB_ANNOTATION_RE.match(data, pos + 16)
        if annotation is None or int(annotation.group(1)) != element_size:
            return None
        annotation_end = annotation.end()
        if not (
            annotation_end <= start <= stop <= total_end
            and start - annotation_end < 16
            and (stop - start) % element_size == 0
        ):
            return None
        buffers.append(data[start:stop])
        pos = stop
    dependency_bytes, string_bytes = buffers[3], buffers[5]

    # Pointers may repeat or overlap, so a small file could otherwise decode
    # into an enormous volume of strings. Real lockfiles decode to well under
    # their own size; anything far beyond that fails closed.
    decode_budget = max(
        _BUN_LOCKB_DECODE_FACTOR * len(data), _BUN_LOCKB_DECODE_FLOOR
    )
    decoded: dict[bytes, str] = {}

    def string_at(raw: bytes) -> str:
        nonlocal decode_budget
        cached = decoded.get(raw)
        if cached is not None:
            return cached
        if raw[7] & 0x80 == 0:
            value = raw.split(b"\0", 1)[0]
        else:
            offset, size = struct.unpack("<II", raw)
            size &= 0x7FFFFFFF
            if offset + size > len(string_bytes):
                raise ValueError("string out of bounds")
            decode_budget -= size
            if decode_budget < 0:
                raise ValueError("string decode budget exceeded")
            value = string_bytes[offset:offset + size]
        text = value.decode("utf-8", errors="strict")
        decoded[raw] = text
        return text

    names_at = begin
    resolutions_at = begin + 16 * count
    packages: list[_BunLockbPackage] = []
    dependencies: list[_BunLockbDependency] = []
    try:
        for index in range(count):
            name = string_at(data[names_at + 8 * index:names_at + 8 * index + 8])
            record = resolutions_at + resolution_size * index
            tag = data[record]
            url = string_at(data[record + 8:record + 16])
            if tag in (_BUN_RESOLUTION_GITHUB, _BUN_RESOLUTION_GIT):
                # Repository stores the owner first, then the repo name or URL.
                url = string_at(data[record + 16:record + 24])
                if not url:
                    return None
            version: str | None = None
            if tag == _BUN_RESOLUTION_NPM:
                at = record + 16
                if format_version == 3:
                    major, minor, patch = struct.unpack_from("<QQQ", data, at)
                    tag_at = at + 24
                else:
                    major, minor, patch = struct.unpack_from("<III", data, at)
                    tag_at = at + 16
                pre = string_at(data[tag_at:tag_at + 8])
                build = string_at(data[tag_at + 16:tag_at + 24])
                candidate = f"{major}.{minor}.{patch}"
                if pre:
                    candidate += f"-{pre}"
                if build:
                    candidate += f"+{build}"
                if _is_exact_registry_version(candidate):
                    version = candidate
            if index == 0 and tag != _BUN_RESOLUTION_ROOT:
                return None
            packages.append(_BunLockbPackage(name, tag, version, url))
        for offset in range(0, len(dependency_bytes), 26):
            raw = dependency_bytes[offset:offset + 26]
            dependencies.append(_BunLockbDependency(
                name=string_at(raw[0:8]),
                behavior=raw[16],
                literal=string_at(raw[18:26]),
            ))
    except (ValueError, UnicodeError, struct.error):
        return None
    return _BunLockb(tuple(packages), tuple(dependencies))


def _bun_lockb_registry_version(package: _BunLockbPackage) -> str | None:
    """Exact registry version of an npm resolution, cross-checked with its URL."""
    if package.resolution_tag != _BUN_RESOLUTION_NPM or package.version is None:
        return None
    if package.url and not _tarball_url_matches(
        package.url, package.name, package.version
    ):
        return None
    return package.version


def _bun_lockb_lines(parsed: _BunLockb) -> list[str]:
    """Distinct identity-bearing strings of a parsed bun.lockb (name gate)."""
    lines: dict[str, None] = {}
    for package in parsed.packages:
        lines[package.name] = None
        if package.url:
            lines[package.url] = None
    for dependency in parsed.dependencies:
        lines[dependency.name] = None
        lines[dependency.literal] = None
    # A GitHub record carries a bare repository name; the ordinary path
    # tokenizer only strips .git when an owner/path component precedes it.
    for repo in {p.url for p in parsed.packages if p.resolution_tag == _BUN_RESOLUTION_GITHUB}:
        if repo[-4:].lower() == ".git":
            lines[repo[:-4]] = None
    return list(lines)


def _extract_bun_lockb_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    try:
        if text is not None:
            data = text.encode("latin-1")  # ioc_grep decodes bun.lockb losslessly
        else:
            with lockfile.open("rb") as stream:
                data = stream.read(_LOCKFILE_SIZE_LIMIT + 1)
            if len(data) > _LOCKFILE_SIZE_LIMIT:
                return LockfilePackageVersions(mixed_or_untrusted=True)
    except (OSError, UnicodeError):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    parsed = _parse_bun_lockb(data)
    if parsed is None:
        return LockfilePackageVersions(mixed_or_untrusted=True)
    versions: set[str] = set()
    untrusted = False
    local_seen = workspace_record = False
    checked_urls: set[str] = set()
    for record in parsed.packages:
        if record.name == package and record.resolution_tag in (
            _BUN_RESOLUTION_ROOT, _BUN_RESOLUTION_WORKSPACE
        ):
            local_seen = True  # the root project or one of its workspaces
            workspace_record |= record.resolution_tag == _BUN_RESOLUTION_WORKSPACE
            continue
        if record.name != package:
            if (record.resolution_tag == _BUN_RESOLUTION_GITHUB
                    and len(record.url) == len(package) + 4
                    and record.url.startswith(package)
                    and record.url[-4:].lower() == ".git"):
                untrusted = True
            if (
                record.resolution_tag not in _BUN_LOCAL_RESOLUTIONS
                and record.url not in checked_urls
            ):
                # Rows may share one (possibly huge) URL string: inspect each
                # distinct URL once so shared pointers cannot amplify work.
                checked_urls.add(record.url)
                if _fetch_names_package(record.url, package):
                    # Another identity whose fetched tarball/source names the
                    # package: a renamed install cannot clear the name hit.
                    untrusted = True
            continue
        version = _bun_lockb_registry_version(record)
        if version is None:
            untrusted = True
        else:
            versions.add(version)
    declared = any(
        (dependency.name == package and not dependency.behavior & _BUN_DEPENDENCY_PEER)
        or (
            (alias := _npm_alias_target(dependency.literal)) is not None
            and alias[0] == package
        )
        for dependency in parsed.dependencies
    )
    if declared and not versions and not workspace_record:
        untrusted = True
    return LockfilePackageVersions(
        versions=tuple(sorted(versions)), mixed_or_untrusted=untrusted,
        local=local_seen,
    )


# pip's archive extensions (a `.tar` prefix also covers .tar.gz/.tar.bz2/...).
_SDIST_SUFFIXES = (".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".tar.xz", ".txz",
                   ".tlz", ".tar.lz", ".tar.lzma", ".tar", ".zip")


def _pypi_artifact_identity(filename: str) -> tuple[str, str] | None:
    """(name, version) recorded in a wheel or sdist filename, else None.

    Wheels are `{name}-{ver}(-{build})?-{py}-{abi}-{plat}.whl`; sdists are
    `{name}-{ver}` plus an archive suffix, split at the last `-` of the stem.
    """
    if not filename or "/" in filename or "\\" in filename:
        return None
    lowered = filename.lower()
    if lowered.endswith(".whl"):
        parts = filename[:-4].split("-")
        if len(parts) not in (5, 6) or not all(parts):
            return None
        return parts[0], parts[1]
    for suffix in _SDIST_SUFFIXES:
        if lowered.endswith(suffix):
            name, sep, version = filename[: -len(suffix)].rpartition("-")
            if not sep or not name or not version:
                return None
            return name, version
    return None


def _pypi_artifact_matches(filename: str, package: str, version: str) -> bool:
    """True when an artifact filename records exactly package@version."""
    identity = _pypi_artifact_identity(filename)
    if identity is None:
        return False
    key = _pep440_key(identity[1])
    return (
        _pep503(identity[0]) == _pep503(package)
        and key is not None
        and key == _pep440_key(version)
    )


def _pypi_url_basename(url: object) -> str | None:
    """Final path segment of a plain artifact URL, else None.

    The same plain-URL rules as `_tarball_url_matches`: no query, fragment,
    percent-encoding, backslash, whitespace/control, credentials, or dot
    segments, so the filename checked is the one an installer fetches.
    """
    if not isinstance(url, str):
        return None
    if "?" in url or "#" in url or "%" in url or "\\" in url:
        return None
    if any(char <= " " or char == "\x7f" for char in url):
        return None
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return None
    if (
        parts.scheme not in ("http", "https")
        or not parts.netloc
        or "@" in parts.netloc
    ):
        return None
    segments = parts.path.split("/")
    if any(segment in (".", "..") for segment in segments):
        return None
    return segments[-1] or None


_TOML_PARSE_CACHE: dict[int, tuple[str, object]] = {}


def _parse_toml(text: str) -> object | None:
    """Parse a TOML lockfile once per text; None when malformed or unavailable.

    Extraction can run several times per lockfile, so the parsed document is
    cached by the identity of the bounded text `ioc_grep` already read.
    """
    if tomllib is None:
        return None
    cached = _TOML_PARSE_CACHE.get(id(text))
    if cached is not None and cached[0] is text:
        return cached[1]
    try:
        data: object = tomllib.loads(text)
    except (ValueError, RecursionError):
        data = None
    if len(_TOML_PARSE_CACHE) >= 8:
        _TOML_PARSE_CACHE.clear()
    _TOML_PARSE_CACHE[id(text)] = (text, data)
    return data


def _read_lockfile_text(lockfile: Path, text: str | None, *, strict: bool) -> str | None:
    if text is not None:
        return text
    try:
        return lockfile.read_text(
            encoding="utf-8", errors="strict" if strict else "replace"
        )
    except (OSError, UnicodeError):
        return None


# These are fields an installer can use to locate a distribution. A registry
# index locates the registry itself; its path is not a package identity.
_PYPI_FETCH_FIELDS = {
    "Pipfile.lock": ("file", "path", "git", "hg", "svn", "bzr"),
    "pdm.lock": ("files", "url", "path", "git", "hg", "svn", "bzr"),
    "pylock.toml": ("wheels", "sdist", "archive", "directory", "vcs"),
    "uv.lock": ("wheels", "sdist", "source"),
    "poetry.lock": ("files", "source"),
}


def _python_lock_records(kind: str, data: object) -> list[tuple[str, dict]] | None:
    """Return package declarations only for a recognized lockfile layout."""
    if not isinstance(data, dict):
        return None
    if kind == "Pipfile.lock":
        meta = data.get("_meta")
        if not isinstance(meta, dict) or type(meta.get("pipfile-spec")) is not int or meta["pipfile-spec"] != 6:
            return None
        records = []
        for category, entries in data.items():
            if category == "_meta":
                continue
            if not isinstance(entries, dict):
                return None
            records.extend(entries.items())
    else:
        metadata = data.get("metadata", {})
        if not isinstance(metadata, dict):
            return None
        if kind == "uv.lock" and (type(data.get("version")) is not int or data["version"] != 1):
            return None
        if kind in ("poetry.lock", "pdm.lock"):
            poetry = kind == "poetry.lock"
            generation = metadata.get("lock-version" if poetry else "lock_version")
            pattern = r"2\.[0-9]+" if poetry else r"4\.[0-9]+\.[0-9]+"
            if not isinstance(generation, str) or not re.fullmatch(pattern, generation):
                return None
        if kind == "pylock.toml" and data.get("lock-version") != "1.0":
            return None
        rows = data.get("packages" if kind == "pylock.toml" else "package", [])
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            return None
        records = [(row.get("name"), row) for row in rows]
    if any(not isinstance(row, dict) or not isinstance(name, str)
           or not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", name)
           for name, row in records):
        return None
    return records


def _python_fetch_strings(kind: str, row: dict):
    stack = []
    for key in _PYPI_FETCH_FIELDS[kind]:
        value = row.get(key)
        if key == "source" and isinstance(value, dict) and value.get("type") == "legacy":
            continue  # Poetry's registry URL and label are not package identities.
        stack.append(value)
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            if kind == "pylock.toml":
                # Revisions, hashes and tool metadata do not name packages.
                stack.extend(value[k] for k in ("url", "path", "name", "subdirectory") if k in value)
            else:
                stack.extend(v for k, v in value.items() if k not in ("hash", "hashes", "registry"))
        elif isinstance(value, list):
            stack.extend(value)
        elif isinstance(value, str):
            yield value


def _python_local_dir(path: object) -> bool:
    if not isinstance(path, str) or "$" in path or "%" in path:
        return False
    return path in (".", "./") or _npm_in_tree_folder(path.removeprefix("./"))


def _python_local_record(kind: str, row: dict) -> bool:
    source = row.get("source")
    if kind == "uv.lock":
        if not isinstance(source, dict) or len(source) != 1:
            return False
        source_kind, path = next(iter(source.items()))
        return (
            source_kind in {"directory", "virtual", "editable"} and _python_local_dir(path)
            and row.get("wheels", []) == [] and "sdist" not in row
        )
    if kind == "poetry.lock":
        return (
            isinstance(source, dict) and set(source) == {"type", "url"}
            and source["type"] == "directory" and _python_local_dir(source["url"])
            and row.get("files", []) == []
        )
    # Pipenv's editable path is a directory; a plain path could be an archive.
    return (kind == "Pipfile.lock" and row.get("editable") is True
            and set(row) <= {"path", "editable", "extras", "markers"}
            and _python_local_dir(row.get("path")))


def _pypi_index_url(url: object) -> bool:
    if not isinstance(url, str) or any(ch.isspace() for ch in url):
        return False
    try:
        address = urllib.parse.urlsplit(url)
        return address.scheme in ("https", "http") and bool(address.hostname)
    except ValueError:
        return False


def _pipfile_indexes(meta: dict) -> set[str]:
    indexes: set[str] = set()
    sources = meta.get("sources")
    if not isinstance(sources, list):
        return set()
    for source in sources:
        if not isinstance(source, dict):
            return set()
        name, url = source.get("name"), source.get("url")
        if not isinstance(name, str) or not name or name in indexes or not _pypi_index_url(url):
            return set()
        indexes.add(name)
    return indexes


def _python_locked_version(kind: str, name: str, row: dict, indexes: set[str]) -> str | None:
    """Exact registry version, only after this row's source and files agree."""
    version = row.get("version")
    if kind == "Pipfile.lock":
        index = row.get("index")
        if (
            not indexes or ("index" in row and (not isinstance(index, str) or index not in indexes))
            or not isinstance(version, str) or not version.startswith("==")
            or set(row) - {"version", "hashes", "markers", "extras", "index"}
        ):
            return None
        version = version[2:]
        return version if _pep440_key(version) is not None else None
    if _pep440_key(version) is None:
        return None
    source = row.get("source")
    if kind == "uv.lock" and not (
        isinstance(source, dict) and set(source) == {"registry"} and _pypi_index_url(source["registry"])
    ):
        return None
    if kind == "poetry.lock" and source is not None and not (
        isinstance(source, dict) and source.get("type") == "legacy" and _pypi_index_url(source.get("url"))
    ):
        return None
    if kind == "pdm.lock" and set(row).intersection(
        {"path", "url", "git", "hg", "svn", "bzr", "editable", "ref", "revision", "subdirectory"}
    ):
        return None
    if kind == "pylock.toml" and set(row).intersection({"directory", "vcs", "archive"}):
        return None

    if kind in ("pylock.toml", "uv.lock"):
        wheels = row.get("wheels", [])
        if not isinstance(wheels, list):
            return None
        files = wheels if "sdist" not in row else [row["sdist"], *wheels]
    else:
        files = row.get("files")
    if not isinstance(files, list) or not files:
        return None
    for entry in files:
        if not isinstance(entry, dict) or "path" in entry:
            return None
        if kind == "poetry.lock" and "file" not in entry:
            return None
        filename = entry.get("name" if kind == "pylock.toml" else "file")
        if "url" in entry:
            basename = _pypi_url_basename(entry["url"])
            if basename is None or (filename is not None and basename != filename):
                return None
            filename = basename
        elif kind in ("uv.lock", "pylock.toml"):
            return None
        if not isinstance(filename, str) or not _pypi_artifact_matches(filename, name, version):
            return None
    return version


def _python_lock_document(kind: str, text: str) -> object | None:
    if kind != "Pipfile.lock":
        return _parse_toml(text)
    try:
        data, duplicate = _load_json(text)
    except (ValueError, RecursionError):
        return None
    return None if duplicate else data


def _extract_python_lock_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    kind = _lockfile_kind(lockfile)
    text = _read_lockfile_text(lockfile, text, strict=True)
    if text is None or kind not in _PYPI_FETCH_FIELDS:
        return LockfilePackageVersions(mixed_or_untrusted=True)
    data = _python_lock_document(kind, text)
    records = _python_lock_records(kind, data)
    if records is None:
        return LockfilePackageVersions(mixed_or_untrusted=True)
    indexes = _pipfile_indexes(data["_meta"]) if kind == "Pipfile.lock" else set()
    target = _pep503(package)
    versions: set[str] = set()
    untrusted = local = False
    for name, row in records:
        if _pep503(name) != target:
            if any(target in _pypi_line_identities(s) for s in _python_fetch_strings(kind, row)):
                untrusted = True
        elif _python_local_record(kind, row):
            local = True
        else:
            version = _python_locked_version(kind, name, row, indexes)
            if version is None:
                untrusted = True
            else:
                versions.add(version)
    return LockfilePackageVersions(tuple(sorted(versions)), untrusted, local)


_REQUIREMENT_NAME_RE = re.compile(
    r"(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\s*\[[A-Za-z0-9._,\s-]*\])?"
)
_REQUIREMENT_HASH_RE = re.compile(r"--hash=[A-Za-z0-9]+:[0-9A-Fa-f]+")


def _strip_pip_comment(line: str) -> str:
    """Linear equivalent of pip's `COMMENT_RE.sub("", line).strip()`.

    pip's `(^|\\s+)#.*$` cuts at the first `#` that starts the line or follows
    whitespace; the regex itself backtracks quadratically on whitespace runs.
    """
    start = 0
    while (index := line.find("#", start)) != -1:
        if index == 0 or line[index - 1].isspace():
            return line[:index].strip()
        start = index + 1
    return line.strip()


_REQUIREMENTS_CACHE: dict[int, tuple[str, list[tuple[int, str, frozenset[str]]]]] = {}


def _pip_index_options(line: str) -> tuple[str, list[str]]:
    """Remove recognized index settings from the install-bearing text of a pip line."""
    # Like pip's break_args_options, shell-split only the option suffix.
    if "-i" not in line and "--extra-index-url" not in line:
        return line, []
    start = re.search(r"(?:^| )(?=-)", line)
    if start is None:
        return line, []
    try:
        words = iter(_shell_split(line[start.end():]))
        kept = [line[:start.start()]]
        urls = []
        for word in words:
            flag, equals, value = word.partition("=")
            if flag in ("--index-url", "--extra-index-url", "-i", "--trusted-host"):
                argument = value if equals else next(words)
                if flag != "--trusted-host":
                    urls.append(argument)
            elif word.startswith("-i") and len(word) > 2:
                urls.append(word[2:])
            else:
                kept.append(word)
                # Preserve an install source or include and its entire argument,
                # even when that argument happens to look like an index option.
                if word in ("-e", "--editable", "-f", "--find-links", "-r", "--requirement",
                            "-c", "--constraint", "--config-settings", "--hash"):
                    kept.append(next(words))
    except (ValueError, StopIteration):
        return line, []
    return (" ".join(kept).strip(), urls) if urls else (line, [])


def _requirements_index(text: str) -> list[tuple[int, str, frozenset[str]]]:
    """Logical lines with the PEP 503 identities each could install, per text."""
    cached = _REQUIREMENTS_CACHE.get(id(text))
    if cached is not None and cached[0] is text:
        return cached[1]
    index = []
    for line_no, line in _pip_logical_lines(text):
        requirement, _ = _pip_index_options(line)
        if requirement:
            index.append((line_no, requirement, frozenset(_pypi_line_identities(requirement))))
    if len(_REQUIREMENTS_CACHE) >= 8:
        _REQUIREMENTS_CACHE.clear()
    _REQUIREMENTS_CACHE[id(text)] = (text, index)
    return index


def _pip_logical_lines(text: str) -> list[tuple[int, str]]:
    """requirements.txt logical lines exactly as pip's `preprocess` builds them.

    `str.splitlines()` line breaking, pip's `join_lines` (a trailing `\\`
    continues a line, a full-line comment never does), then comment stripping.
    """
    if text.startswith("\ufeff"):
        text = text[1:]
    joined: list[tuple[int, str]] = []
    pending: list[str] = []
    first = 0
    for line_no, line in enumerate(text.splitlines(), start=1):
        is_comment = line.lstrip().startswith("#")
        if not line.endswith("\\") or is_comment:
            if is_comment:
                line = " " + line
            if pending:
                pending.append(line)
                joined.append((first, "".join(pending)))
                pending = []
            else:
                joined.append((line_no, line))
        else:
            if not pending:
                first = line_no
            pending.append(line.strip("\\"))
    if pending:
        joined.append((first, "".join(pending)))
    logical: list[tuple[int, str]] = []
    for line_no, line in joined:
        line = _strip_pip_comment(line)
        if line:
            logical.append((line_no, line))
    return logical


def _pypi_artifact_names(value: str) -> set[str]:
    """PEP 503 names of wheel/sdist files a URL or path in `value` points at.

    Read from whole (percent-decoded) words before the package tokenizer, which
    would split credentials (`user:pass@host`) or `+local` / `1!` versions
    apart and lose the filename.
    """
    names: set[str] = set()
    # URL parsers drop tab/CR/LF (`.wh\tl` is `.whl`): prefilter every base form.
    bases = {value, _canonical_url_text(value)}
    if not any(
        "%" in base
        or any(suffix in base.lower() for suffix in (".whl", *_SDIST_SUFFIXES))
        for base in bases
    ):
        return names  # no artifact filename can be spelled here
    for base in bases:
        for word in re.split(r"[\s\"'<>,;()\[\]{}]+", base):
            # Like pip's `Link.filename`: cut query/fragment on the RAW text (a
            # decoded `%23` / `%3F` is part of the path, not a delimiter), then
            # percent-decode the path, drop trailing slashes (`….whl/`, `%2F`),
            # take the basename, and decode that again.
            path = word.split("#", 1)[0].split("?", 1)[0]
            for decoded in _percent_decodings(path):
                basename = re.split(r"[/\\=]", decoded.rstrip("/\\"))[-1]
                for candidate in _percent_decodings(basename):
                    identity = _pypi_artifact_identity(candidate)
                    if identity is not None:
                        names.add(_pep503(identity[0]))
    return names


def _pypi_line_identities(line: str) -> set[str]:
    """PEP 503 names a requirements line could install, as discovery sees them."""
    names = _pypi_artifact_names(line)
    if ":" in line:  # a VCS / direct URL: its path names the repository
        names.update(_pep503(name) for name in _url_path_identities(line))
    for form in _percent_decodings(line):
        for token in _TOKEN_RE.findall(form):
            for candidate in _candidates(token):
                names.add(_pep503(candidate))
    return names


def _pyproject_dependencies(document: dict) -> tuple[list[str], list[str]]:
    """Read static dependency declarations and index URLs from their tables."""
    project = document.get("project", {})
    tools = document.get("tool", {})
    uv = tools.get("uv", {})
    pdm = tools.get("pdm", {})
    poetry = tools.get("poetry", {})
    arrays = [
        project.get("dependencies", []),
        document.get("build-system", {}).get("requires", []),
        *project.get("optional-dependencies", {}).values(),
        *document.get("dependency-groups", {}).values(),
        *pdm.get("dev-dependencies", {}).values(),
        *(uv.get(field, []) for field in (
            "dev-dependencies", "override-dependencies", "constraint-dependencies",
            "build-constraint-dependencies",
        )),
    ]
    declarations = []
    for group in arrays:
        if not isinstance(group, list):
            raise ValueError("expected dependency array")
        for item in group:
            if isinstance(item, str):
                declarations.append(item.strip())
            elif not (isinstance(item, dict) and set(item) == {"include-group"}
                      and isinstance(item["include-group"], str)):
                raise ValueError("invalid dependency declaration")
            # All declared groups are scanned, including every include-group target.

    maps = [
        poetry.get("dependencies", {}), poetry.get("dev-dependencies", {}),
        *(group.get("dependencies", {}) for group in poetry.get("group", {}).values()),
    ]
    maps = [(mapping, "poetry") for mapping in maps]
    maps.extend(((pdm.get("resolution", {}).get("overrides", {}), "pdm"),
                 (uv.get("sources", {}), "uv")))
    for mapping, manager in maps:
        for name, entries in mapping.items():
            if name == "python" and manager == "poetry":
                continue  # Poetry's interpreter constraint
            for item in entries if isinstance(entries, list) else [entries]:
                if isinstance(item, dict):
                    sources = [item[key] for key in ("git", "url", "path", "file") if key in item]
                    if sources:
                        declarations.extend(f"{name} @ {source}" for source in sources)
                        continue
                    if manager == "uv" and ("index" in item or item.get("workspace") is True):
                        continue  # index selection and workspace bindings do not declare a release
                    item = item.get("version", "")
                spec = item.strip() if isinstance(item, str) else ""
                if _pep440_key(spec) is not None:
                    spec = "==" + spec
                declarations.append(f"{name} {spec}".strip())
    indexes = [
        source["url"]
        for table, field in ((pdm, "source"), (poetry, "source"), (uv, "index"))
        for source in table.get(field, [])
        if isinstance(source, dict) and isinstance(source.get("url"), str)
    ]
    return declarations, indexes


def _project_requirement_identity(line: str) -> str:
    """A named requirement installs its distribution; a URL may rename an artifact."""
    match = _REQUIREMENT_NAME_RE.match(line)
    if match:
        rest = line[match.end():].strip()
        if rest.startswith("@"):
            # PEP 508 delimits a URL with whitespace. A semicolon inside the
            # URL belongs to the source; extras and a following marker do not.
            url = rest[1:].lstrip().split(maxsplit=1)
            return f"{match['name']} @ {url[0]}" if url else match["name"]
        if not rest or rest.startswith((";", "=", "<", ">", "!", "~", "(", "^", "*")):
            return match["name"]
    return line


def _extract_pyproject_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    text = _read_lockfile_text(lockfile, text, strict=True)
    document = _parse_toml(text) if text is not None else None
    if not isinstance(document, dict):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    try:
        declarations, _ = _pyproject_dependencies(document)
    except (AttributeError, TypeError, ValueError):
        return LockfilePackageVersions(mixed_or_untrusted=True)
    return _requirement_versions(package, (
        (0, line, _pypi_line_identities(_project_requirement_identity(line)))
        for line in declarations
    ))


def _extract_requirements_version_info(
    lockfile: Path, package: str, text: str | None = None
) -> LockfilePackageVersions:
    text = _read_lockfile_text(lockfile, text, strict=False)
    if text is None or "\ufffd" in text:
        # Not valid UTF-8: pip falls back to the locale codec, whose line
        # breaks (latin-1 `\x85` is NEL) can differ from what was read here.
        return LockfilePackageVersions(mixed_or_untrusted=True)
    return _requirement_versions(package, _requirements_index(text))


def _requirement_versions(package: str, declarations) -> LockfilePackageVersions:
    target = _pep503(package)
    versions: set[str] = set()
    ranges: set[str] = set()
    untrusted = False
    for _line_no, line, identities in declarations:
        if target not in identities:
            continue
        match = _REQUIREMENT_NAME_RE.match(line)
        if match is None or "${" in line or _pep503(match["name"]) != target:
            untrusted = True
            continue
        rest = line[match.end():]
        option = re.search(r"(?:^|\s)--?[A-Za-z]", rest)
        if option:
            hashes = rest[option.start():].split()
            if not all(_REQUIREMENT_HASH_RE.fullmatch(v) for v in hashes):
                untrusted = True
                continue
            rest = rest[:option.start()]
        spec = rest.partition(";")[0].strip()
        if spec.startswith("(") and spec.endswith(")"):
            spec = spec[1:-1].strip()
        pin = spec[2:].strip() if spec.startswith("==") else None
        if _pep440_key(pin) is not None:
            versions.add(pin)
        elif (spec.startswith(("<", ">", "!", "=", "~")) and len(spec) <= 512
              and len(ranges) < _VERSION_EXTRACTION_LIMIT_PER_LOCKFILE):
            # Bound the later cross-product with the denied releases.
            ranges.add(spec)
        else:
            untrusted = True
    return LockfilePackageVersions(
        tuple(sorted(versions)), untrusted, ranges=tuple(sorted(ranges))
    )


def _pep440_suffix_order(pre, post, dev) -> tuple:
    # 1.devN < 1aN < 1bN < 1rcN < 1 < 1.postN. A dev suffix
    # on any of the latter release types sorts before the same type without it.
    if pre is None:
        stage = -1 if post is None and dev is not None else 3
        number = 0
    else:
        stage = {"a": 0, "b": 1, "rc": 2}[pre[0]]
        number = pre[1]
    return stage, number, -1 if post is None else post, float("inf") if dev is None else dev


def _pypi_range_excludes(spec: str, denied: str) -> bool:
    """Prove exclusion by a PEP 440 conjunction of ordinary release bounds.

    Compare public versions with zero padding; a strict bound conservatively
    admits any same-base pre/post release that passes the ordinary ordering.
    Unsupported clauses keep the whole declaration unverified.
    """
    candidate = _pep440_parts(denied)
    if candidate is None:
        return False
    excluded = False
    for clause in spec.split(","):
        match = re.fullmatch(r"(==|!=|~=|<=|>=|<|>)\s*(\S+)", clause.strip())
        if match is None:
            return False
        op, value = match.groups()
        prefix = value.endswith(".*")
        bound = _pep440_parts(value[:-2] if prefix else value)
        if bound is None:
            return False
        epoch, release, pre, post, dev = bound
        length = max(len(release), len(candidate[1]))
        left = (candidate[0], candidate[1] + (0,) * (length - len(candidate[1])))
        right = (epoch, release + (0,) * (length - len(release)))
        left += (_pep440_suffix_order(*candidate[2:]),)
        right += (_pep440_suffix_order(pre, post, dev),)
        same = left == right
        if prefix:
            if op not in {"==", "!="} or (pre, post, dev) != (None, None, None):
                return False
            same = left[0] == epoch and left[1][:len(release)] == release
        if op == "==":
            excluded |= not same
        elif op == "!=":
            excluded |= same
        elif op in ("<", "<="):
            excluded |= left > right or (same and op == "<")
        elif op in (">", ">="):
            excluded |= left < right or (same and op == ">")
        else:  # ~= X.Y.Z implies >= X.Y.Z and == X.Y.*
            if len(release) < 2:
                return False
            excluded |= (
                left < right or left[0] != epoch
                or left[1][:len(release) - 1] != release[:-1]
            )
    return excluded


def _env_builds_directive(line: str) -> bool:
    """True when a pip `${VAR}` reference could expand into option syntax.

    pip expands variables before splitting a line into a requirement and its
    options, so a line starting `${LINE}` or an option named `--${OPT}=x` can
    become `-r x`. A reference inside a value (`git+https://${TOKEN}@host/…`,
    `-e ${DIR}/pkg`, `--extra-index-url https://${TOKEN}@host/simple`) is left
    alone: whitespace in such a value could still add an option, but that value
    is outside the scanned files and refusing it would break ordinary
    private-index lines (documented residual).
    """
    if "${" not in line:
        return False
    tokens = line.split()
    if tokens and tokens[0].startswith("${"):
        return True
    return any(
        token.startswith("-") and _PIP_ENV_VAR_RE.search(token.split("=", 1)[0])
        for token in tokens
    )


def _shell_split(text: str) -> list[str]:
    """`shlex.split(text)` (POSIX mode) in linear time.

    shlex grows each token one character at a time, which is quadratic in the
    token's length; a single huge word must not stall the host. Raises
    ValueError where shlex does (an unclosed quote or a trailing escape).
    """
    words: list[str] = []
    buffer: list[str] = []
    in_word = False
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if char in " \t\r\n":
            if in_word:
                words.append("".join(buffer))
                buffer, in_word = [], False
            index += 1
            continue
        in_word = True
        if char == "\\":
            if index + 1 >= length:
                raise ValueError("No escaped character")
            buffer.append(text[index + 1])
            index += 2
        elif char == "'":
            close = text.find("'", index + 1)
            if close == -1:
                raise ValueError("No closing quotation")
            buffer.append(text[index + 1 : close])
            index = close + 1
        elif char == '"':
            index += 1
            while True:
                if index >= length:
                    raise ValueError("No closing quotation")
                char = text[index]
                if char == '"':
                    index += 1
                    break
                if char == "\\":
                    if index + 1 >= length:
                        raise ValueError("No escaped character")
                    if text[index + 1] in '"\\':
                        buffer.append(text[index + 1])
                        index += 2
                        continue
                buffer.append(char)
                index += 1
        else:
            buffer.append(char)
            index += 1
    if in_word:
        words.append("".join(buffer))
    return words


def _line_include_targets(line: str, *, plain_split: bool = False) -> list[str]:
    """`-r` / `-c` targets on one logical line, as a deliberate superset of pip.

    pip follows only the first include of a line without a requirement; this
    reads every spelling optparse could accept (`-r X`, `-rX`, `--requirement X`,
    `--requirement=X`, unambiguous long-option prefixes) anywhere in the options
    part. An extra target only adds a scan or a refusal; it cannot hide one.
    `plain_split` also reads whitespace-split words: for a file pip may decode
    with another codec, a `\\` that codec absorbs into a multibyte character
    must not escape a space and merge `-r` into a neighbouring word.
    """
    tokens = line.split(" ")
    # pip's break_args_options: the requirement part ends at the first option.
    start = next(
        (index for index, token in enumerate(tokens) if token.startswith("-")),
        len(tokens),
    )
    options = " ".join(tokens[start:])
    # shlex only deletes quote/escape characters, so any `-r` / `-c` / `--r…`
    # / `--c…` it can produce is already adjacent once they are deleted.
    bare = options.translate(_SHELL_QUOTING)
    if "-r" not in bare and "-c" not in bare:
        return []
    try:
        words = _shell_split(options)  # pip: shlex.split
    except ValueError:
        words = options.split()
    targets: list[str] = []
    if plain_split:
        words = [*words, "", *options.split()]
    for index, word in enumerate(words):
        following = words[index + 1] if index + 1 < len(words) else None
        if word in ("-r", "-c"):
            value = following
        elif word.startswith(("-r", "-c")) and not word.startswith("--"):
            value = word[2:]
        elif word.startswith("--"):
            name, equals, rest = word[2:].partition("=")
            if not name or not (
                "requirement".startswith(name) or "constraint".startswith(name)
            ):
                continue
            value = rest if equals else following
        else:
            continue
        if value:
            targets.append(value)
    return targets


def _requirements_include_lines(
    text: str, raw: bytes
) -> tuple[list[tuple[int, str]], list[tuple[int, str]], bool]:
    """Lines whose includes pip could follow, over every decoding pip might use.

    Returns (lines, locale_lines, utf8). `lines` are the logical lines of the
    UTF-8 view. pip decodes invalid UTF-8 — and, before pip 25.0, every file —
    with the install host's locale codec, which can break lines (latin-1
    `\\x85`), swallow a continuation `\\` (GBK, cp932), or produce whitespace
    where the UTF-8 view does not; so a file with any byte >= 0x80 also yields
    `locale_lines` from latin-1 views and every comment-stripped physical line.
    `utf8` says whether the bytes were valid UTF-8.
    """
    lines = list(_pip_logical_lines(text))
    try:
        raw.decode("utf-8")
        utf8 = True
    except UnicodeDecodeError:
        utf8 = False
    locale_lines: list[tuple[int, str]] = []
    if raw.isascii():
        return lines, locale_lines, utf8
    latin = raw.decode("latin-1")
    # A multibyte sequence can decode to whitespace (U+3000 in GBK, cp932,
    # cp949) or a line break (U+2028 in GB18030), and its trail bytes may
    # be ASCII (cp932 `\\x81@`, GB18030 `\\x816\\xa65`). No CJK trail byte
    # is `-`, so reading each high-byte run (with and without the ASCII
    # trail bytes it may absorb) as a space, and again as a line break,
    # exposes any option those decodings could.
    views = [latin] + [
        pattern.sub(separator, latin)
        for pattern in _NON_ASCII_RUN_RES
        for separator in (" ", "\n")
    ]
    for view in views:
        locale_lines.extend(_pip_logical_lines(view))
    for view in (text, *views):
        for line_no, line in enumerate(view.splitlines(), start=1):
            stripped = _strip_pip_comment(line.rstrip("\\"))
            if stripped:
                locale_lines.append((line_no, stripped))
    return lines, locale_lines, utf8


def _non_utf8_include_text(raw: bytes) -> bool:
    """True when invalid-UTF-8 bytes may hold an include in some locale decoding.

    A deliberately blunt superset: delete every character that pip's
    continuation joining or shlex can remove between `-` and the option letter
    (quotes, escapes, line breaks) and every high-byte run, alone or with the
    ASCII trail bytes a multibyte sequence may absorb (GB18030 `\\x816\\xa65`
    is U+2028); then any `-r` / `-c` (which `--requirement` / `--constraint`
    contain) counts. No word-boundary test, so no neighbouring text can mask
    one; names such as `pre-commit` therefore also refuse in such files.
    """
    latin = raw.decode("latin-1")
    for view in (latin, *(pattern.sub("", latin) for pattern in _NON_ASCII_RUN_RES)):
        squashed = view.translate(_INCLUDE_GAP_CHARS)
        if "-r" in squashed or "-c" in squashed:
            return True
    return False


def _include_display(target: str) -> str:
    """A display-safe include target: a URL shows only its scheme and host."""
    if _PIP_SCHEME_RE.match(target):
        scheme = target.split(":", 1)[0].lower()
        rest = target.split(":", 1)[1]
        if rest.startswith("//"):
            host = _HOST_RE.match(rest[2:].split("/", 1)[0].rsplit("@", 1)[-1])
            return f"{scheme}://{_display_safe(host.group().lower()) or '(no host)'}"
        return f"{scheme}:"
    return _display_safe(target)


def _include_spelling_refusal(target: str) -> str | None:
    """Why a target cannot be resolved from its text alone, or None.

    Checked before any path normalization or caching: `x\\foo/../base.in`
    normalizes to `base.in` here but is `x/base.in` to Windows pip.
    """
    if _PIP_SCHEME_RE.match(target):
        return "remote include (not fetched)"
    if "${" in target:
        return "environment-dependent include"
    if "\\" in target or ":" in target or any(
        part.endswith((".", " ")) and part not in (".", "..")
        for part in target.split("/")
    ):
        # Windows pip reads `dir\file`, `C:…`, and trailing-dot/space names as
        # other files; a committed decoy with the literal name must not stand
        # in for them.
        return "include path spelled for another OS"
    return None


_INCLUDE_MISSING = (
    "include target missing — an uninitialized submodule (fetch with "
    "--submodules) or a generated file is the usual benign cause"
)


def _resolve_include(
    root: Path,
    including: Path,
    target: str,
    listings: _DirectoryListings | None = None,
) -> tuple[str, str, str | None]:
    """Resolve one include target as pip would, without following symlinks.

    Returns (outcome, reason, path): outcome "follow" (path is an in-tree
    regular file), "note" (a directory pip cannot install from), or "refused".
    Resolution is lexical, like pip's `abspath(join(dirname(file), target))`;
    every component is `lstat`ed so a symlink anywhere refuses, and must appear
    with exactly that spelling in its parent's listing: on a case-insensitive
    or normalizing volume `EVIL.txt` would otherwise open a different committed
    file (`evil.txt`) than a case-sensitive installer reads. `listings` caches
    directory listings across calls; every entry examined counts against one
    `_DISCOVERY_ENTRY_LIMIT` budget, so includes into a huge (skipped)
    directory cannot force repeated or unbounded listings.
    """
    if listings is None:
        listings = _DirectoryListings()
    refusal = _include_spelling_refusal(target)
    if refusal is not None:
        return "refused", refusal, None
    root_text = os.path.normpath(str(root))
    try:
        path = os.path.normpath(os.path.join(os.path.dirname(str(including)), target))
        inside = os.path.commonpath([root_text, path]) == root_text
    except ValueError:
        return "refused", "unresolvable include path", None
    if not inside:
        return "refused", "include outside the scanned tree", None
    if ".." in target.split("/"):
        # pip < 24.3 opens the joined path without normalizing it, so the OS
        # walks `venv/..` through `venv` itself: every raw prefix must also be
        # an in-tree directory reached without a symlink.
        current = os.path.dirname(str(including)) if not os.path.isabs(target) else os.sep
        for part in target.split("/"):
            if part in ("", "."):
                continue
            current = os.path.dirname(current) if part == ".." else os.path.join(current, part)
            if part == ".." or os.path.commonpath([root_text, current]) == current:
                continue  # `..` itself, or an ancestor of the root (absolute)
            if os.path.commonpath([root_text, current]) != root_text:
                return "refused", "include outside the scanned tree", None
            try:
                mode = os.lstat(current).st_mode
            except (FileNotFoundError, NotADirectoryError):
                return "refused", _INCLUDE_MISSING, None
            except (OSError, ValueError):
                return "refused", "include target unreadable", None
            if stat.S_ISLNK(mode):
                return "refused", "include reached through a symlink", None
    current = root_text
    relative = os.path.relpath(path, root_text)
    parts = [] if relative == os.curdir else relative.split(os.sep)
    mode = 0
    try:
        mode = os.lstat(current).st_mode
        for part in parts:
            if current not in listings.names:
                names: set[str] = set()
                with os.scandir(current) as entries:
                    for entry in entries:
                        names.add(entry.name)
                        listings.examined += 1
                        if listings.examined > _DISCOVERY_ENTRY_LIMIT:
                            listings.names[current] = None
                            break
                    else:
                        listings.names[current] = frozenset(names)
            listed = listings.names[current]
            if listed is None:
                return "refused", "include limit exceeded", None
            if part not in listed:
                # The installer's filesystem may resolve a spelling this host
                # cannot (`dir\file`, a trailing dot, another letter case), so
                # a missing target is not evidence that nothing is installed.
                return "refused", _INCLUDE_MISSING, None
            current = os.path.join(current, part)
            mode = os.lstat(current).st_mode
            if stat.S_ISLNK(mode):
                return "refused", "include reached through a symlink", None
    except (FileNotFoundError, NotADirectoryError):
        return "refused", _INCLUDE_MISSING, None
    except (OSError, ValueError):
        return "refused", "include target unreadable", None
    if stat.S_ISDIR(mode):
        return "note", "include target is a directory", None
    if not stat.S_ISREG(mode):
        return "refused", "include target is not a regular file", None
    return "follow", "", path


def _read_lockfile_bytes(path: Path, limit: int) -> bytes:
    """Read at most `limit` bytes, refusing symlinks and non-regular files.

    `O_NONBLOCK` keeps a FIFO from blocking the open; `fstat` then rejects it.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError(f"not a regular file: {path}")
        return stream.read(limit)


_ECOSYSTEM_VERSION_KEYS = {
    "PyPI": _pep440_key, "RubyGems": _gem_version_key, "Packagist": _composer_version_key,
}


_LOCKFILE_VERSION_EXTRACTORS: dict[
    str, Callable[[Path, str, str | None], LockfilePackageVersions]
] = {
    "package-lock.json": _extract_package_lock_version_info,
    "yarn.lock": _extract_yarn_lock_version_info,
    "pnpm-lock.yaml": _extract_pnpm_lock_version_info,
    "bun.lock": _extract_bun_lock_version_info,
    "bun.lockb": _extract_bun_lockb_version_info,
    "Cargo.lock": _extract_cargo_lock_version_info,
    "go.sum": _extract_go_sum_version_info,
    "composer.lock": _extract_composer_version_info,
    **{kind: _extract_python_lock_version_info for kind in _PYPI_FETCH_FIELDS},
    "pyproject.toml": _extract_pyproject_version_info,
    "requirements.txt": _extract_requirements_version_info,
    "Gemfile.lock": _extract_gemfile_lock_version_info,
}
assert set(_LOCKFILE_VERSION_EXTRACTORS) == set(_LOCKFILE_POLICY_ECOSYSTEMS)
# Formats whose extractor recognizes the project's own records (`local`); only
# these are re-parsed for a package-wide hit.
_OWN_PACKAGE_LOCKFILE_KINDS = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb",
    "Cargo.lock", "Gemfile.lock", "uv.lock", "poetry.lock", "Pipfile.lock",
})
_IOC_VERSION_ECOSYSTEMS = frozenset(_LOCKFILE_POLICY_ECOSYSTEMS.values())


def _extract_lockfile_version_info(
    lockfile: Path,
    package: str,
    text: str | None = None,
    kind: str | None = None,
) -> LockfilePackageVersions:
    extractor = _LOCKFILE_VERSION_EXTRACTORS.get(kind or _lockfile_kind(lockfile) or "")
    if extractor is None:
        return LockfilePackageVersions(mixed_or_untrusted=True)
    return extractor(lockfile, package, text)


# Each npm release below has independent evidence against one revision of one
# advisory. A revised advisory or another record in the same response still gates.
_DISPUTED_NPM_OSV_RELEASES = {
    # Pre-incident npm archives contain no campaign install hook or dropper.
    # https://archive.softwareheritage.org/api/1/directory/4c15b9c34fca05c991d4b43a678f3cdcccf7221c/
    # https://safedep.io/ti/packages/npm/%40antv/li-sam-assets/
    "@antv/li-sam-assets": ("MAL-2026-4064", "2026-05-20T19:16:39.262663843Z", ("0.1.4",)),
    # The maintainer identifies two November 2025 publishes. Both March 2024
    # registry tarballs lack the worm files and install hooks.
    # https://www.asyncapi.com/blog/shai-hulud-postmortem
    "@asyncapi/studio": ("MAL-2025-190863", "2025-11-26T00:08:02.120184Z", ("0.20.1", "0.20.2")),
    # The archived 2023 release matches the preceding release's JS and Solidity.
    # https://github.com/github/advisory-database/issues/10743
    "@ensdomains/buffer": ("MAL-2025-190866", "2025-11-26T00:08:10.790441Z", ("0.1.1",)),
    # The archived npm release's JS and manifest match the maintainer's 2017 tree.
    # https://archive.softwareheritage.org/api/1/directory/3a8c24450880ad5094354d1e7405f8c0ef6d246d/
    # https://github.com/trashify/hyperterm-hipster/tree/dfba1cc8c74bdaf7a7e066ca2bc599e435647429
    "hyperterm-hipster": ("MAL-2025-190967", "2025-11-26T00:09:39.191208Z", ("1.0.3",)),
    # Both registry tarballs match these five maintainer files apart from the
    # 0.45.4 manifest version. Neither contains the advisory's hook or ELF.
    # https://github.com/weavedb/weavedb/tree/2000ca3c1faf6bbe8d1a742221a18f3aa4a7ea36/sdk/base
    "weavedb-base": ("MAL-2026-4715", "2026-07-08T19:46:49.267166126Z", ("0.45.2", "0.45.4")),
}


def _has_malicious_osv_family(
    vulns: list[dict], *, ecosystem: str = "", package: str = "", version: str = ""
) -> bool:
    """Return true when OSV identifies malicious code in the package/version."""
    malicious_markers = {"malicious-code", "malicious code"}

    disputed_revision = None
    if ecosystem == "npm" and package in _DISPUTED_NPM_OSV_RELEASES:
        advisory, modified, releases = _DISPUTED_NPM_OSV_RELEASES[package]
        if version in releases:
            disputed_revision = (advisory, modified)
    for vuln in vulns:
        if (vuln.get("id"), vuln.get("modified")) == disputed_revision:
            continue
        identifiers = [vuln.get("id")]
        aliases = vuln.get("aliases")
        if isinstance(aliases, list):
            identifiers.extend(aliases)
        if any(
            isinstance(identifier, str) and identifier.startswith("MAL-")
            for identifier in identifiers
        ):
            return True
        for field_name in ("database_specific", "ecosystem_specific"):
            stack = [vuln.get(field_name)]
            seen_containers: set[int] = set()
            visited = 0
            while stack and visited < _OSV_MARKER_NODE_LIMIT:
                value = stack.pop()
                visited += 1
                if isinstance(value, str):
                    normalized = value.strip().lower().replace("_", "-")
                    if normalized in malicious_markers:
                        return True
                elif isinstance(value, (list, dict)):
                    identity = id(value)
                    if identity in seen_containers:
                        continue
                    seen_containers.add(identity)
                    stack.extend(value if isinstance(value, list) else value.values())
    return False


def _is_bounded_osv_marker_tree(value: object) -> bool:
    """Return false if a consumed advisory subtree exceeds its work budget."""
    stack = [value]
    seen_containers: set[int] = set()
    visited = 0
    while stack:
        node = stack.pop()
        visited += 1
        if visited > _OSV_MARKER_NODE_LIMIT:
            return False
        if isinstance(node, (list, dict)):
            identity = id(node)
            if identity in seen_containers:
                continue
            seen_containers.add(identity)
            stack.extend(node if isinstance(node, list) else node.values())
    return True


def _is_schema_valid_osv_vuln(vuln: dict[object, object]) -> bool:
    """Validate every OSV field consumed by malicious-package classification."""
    vuln_id = vuln.get("id")
    if not isinstance(vuln_id, str) or not vuln_id or len(vuln_id) > 512:
        return False
    aliases = vuln.get("aliases", [])
    if not isinstance(aliases, list) or any(
        not isinstance(alias, str) or not alias or len(alias) > 512
        for alias in aliases
    ):
        return False
    for field_name in ("database_specific", "ecosystem_specific"):
        value = vuln.get(field_name, {})
        if not isinstance(value, dict) or not _is_bounded_osv_marker_tree(value):
            return False
    return True


def query_osv_api(
    package: str,
    version: str | None = None,
    *,
    ecosystem: str,
) -> OsvApiClassification:
    """Query OSV for an exact version; failure means fallback is unavailable."""
    payload: dict[str, object] = {
        "package": {"name": package, "ecosystem": ecosystem}
    }
    if version is not None:
        payload["version"] = version
    try:
        request = urllib.request.Request(
            _OSV_API,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": "coldclone-ioc-scan",
            },
        )
        with urllib.request.urlopen(
            request, timeout=_OSV_TIMEOUT_SECONDS
        ) as response:
            raw = response.read(_OSV_RESPONSE_LIMIT + 1)
        if len(raw) > _OSV_RESPONSE_LIMIT:
            return OsvApiClassification(
                status="failed", diagnostic="response-too-large"
            )
        duplicate_key = False

        def object_pairs(
            pairs: list[tuple[str, object]],
        ) -> dict[str, object]:
            nonlocal duplicate_key
            result: dict[str, object] = {}
            for key, value in pairs:
                if key in result:
                    duplicate_key = True
                result[key] = value
            return result

        def reject_constant(value: str) -> object:
            raise ValueError(f"non-standard JSON constant: {value}")

        data = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=object_pairs,
            parse_constant=reject_constant,
        )
        if duplicate_key:
            return OsvApiClassification(
                status="failed", diagnostic="duplicate-response-key"
            )
        if not isinstance(data, dict):
            return OsvApiClassification(
                status="failed", diagnostic="malformed-response"
            )
        vulns = data.get("vulns", [])
        if not isinstance(vulns, list) or any(
            not isinstance(vuln, dict) or not _is_schema_valid_osv_vuln(vuln)
            for vuln in vulns
        ):
            return OsvApiClassification(
                status="failed", diagnostic="malformed-vulns"
            )
        return OsvApiClassification(status="success", vulns=vulns)
    except urllib.error.URLError as exc:
        return OsvApiClassification(
            status="failed", diagnostic=f"urlerror:{exc.reason}"
        )
    except (
        OSError, UnicodeError, ValueError, RecursionError,
    ) as exc:
        return OsvApiClassification(
            status="failed", diagnostic=f"{type(exc).__name__}:{exc}"
        )


def _yaml_has_unsupported_quoting(text: str, *, yarn_classic: bool) -> bool:
    """True when yarn/pnpm text leaves the plain subset lockfile writers emit.

    Rejected: a quoted scalar with an escape (other than `\\\\`/`\\"`) or one
    spanning lines; a tag `!`, anchor `&`, alias `*`, block scalar `|`/`>`,
    explicit key `?`, or merge key `<<`; an unbalanced flow collection; and
    any line outside a flow collection that is not a comment, a `- item`, or a
    `key:`/`key: value` entry (Yarn Classic: or `key value`), i.e. a continued
    plain scalar. (Flow collections may span lines: Prettier formats pnpm
    lockfiles that way.)
    Each can spell, move, or hide an identity or URL (`ke\\u0079v`, a folded
    or literal line break, `!!str "..."`, `*payload`) where the line-based gate
    and extractors cannot see it. A quote or indicator counts only where YAML
    starts a node (line start, after `:`/`-`/`?` plus whitespace, inside a flow
    collection, or right after a quoted key's colon; Yarn Classic quotes also
    after whitespace), so `don't` or `workspace:*` in plain text are fine.
    One linear pass per line.
    """
    flow_depth = 0
    flow_key_indent = 0  # indent of the line whose value is the open flow
    last_content = None  # previous non-blank, non-comment line content
    last_indent = 0
    for line in _YAML_LINE_BREAK_RE.split(text):
        quote = None
        previous = ""  # last non-space character outside quotes
        in_flow = flow_depth > 0
        content_end = len(line)
        stripped = line.strip()
        if last_content is None and stripped and not stripped.startswith("#"):
            if line[:1].isspace():
                return True  # an indented root mapping
        if (
            in_flow
            and stripped
            and not stripped.startswith("#")
            and len(line) - len(line.lstrip()) <= flow_key_indent
        ):
            return True  # a flow continuation line dedented out of its key
        index = 0
        while index < len(line):
            char = line[index]
            if quote == '"':
                if char == "\\":
                    if line[index + 1:index + 2] not in ("\\", '"'):
                        return True
                    index += 2
                    continue
                if char == '"':
                    quote = None
                    previous = '"'
                index += 1
                continue
            if quote == "'":
                if char == "'":
                    if line[index + 1:index + 2] == "'":
                        index += 2
                        continue
                    quote = None
                    previous = "'"
                index += 1
                continue
            if char == "#" and (index == 0 or line[index - 1] in " \t"):
                content_end = index
                break  # comment
            at_node_start = (
                index == 0
                or (
                    previous in ("", "[", "{", ",", ":", "-", "?")
                    and line[index - 1] in " \t"
                )
                or (previous in ("[", "{", ",") and line[index - 1] == previous)
                or (line[index - 1] == ":" and line[index - 2:index - 1] in ("'", '"'))
            )
            if at_node_start and (
                char in "!&*|>"
                or (char == "?" and line[index + 1:index + 2] in ("", " ", "\t"))
                or (char == "<" and line.startswith("<<", index))
            ):
                return True
            if char in "\"'" and (
                previous in ("", ":", "-", "[", "{", ",")
                or (yarn_classic and line[index - 1] in " \t")
            ):
                quote = char
            elif char in "[{" and (flow_depth or at_node_start):
                if not flow_depth and not (
                    previous in (":", "-")  # an inline value: `key: {...}`
                    or (
                        # Prettier: `key:` then the flow value on the next,
                        # more indented line.
                        previous == ""
                        and last_content is not None
                        and last_content.endswith(":")
                        and len(line) - len(line.lstrip()) > last_indent
                    )
                ):
                    return True  # a flow collection standing in for keys
                if not flow_depth:
                    flow_key_indent = (
                        len(line) - len(line.lstrip())
                        if previous in (":", "-")
                        else last_indent
                    )
                flow_depth += 1
                in_flow = True
            elif char in "]}" and flow_depth:
                flow_depth -= 1
            if char not in " \t":
                previous = char
            index += 1
        if quote is not None:
            return True
        content = line[:content_end].strip()
        if content and not in_flow:
            last_content = content
            last_indent = len(line) - len(line.lstrip())
        elif content:
            last_content = content
        if content and not in_flow and not (
            content == "-"
            or content.startswith("- ")
            or content.endswith(":")
            or ": " in content
            or ":\t" in content
            # Yarn Classic writes `key value` pairs.
            or (yarn_classic and len(content.split(None, 1)) == 2)
        ):
            return True  # a continued plain scalar or other construct
    return flow_depth > 0


_PEP263_CODING_RE = re.compile(rb"coding[:=]\s*([-\w.]+)")


def _requirements_foreign_codec(raw: bytes) -> bool:
    """True when pip would decode requirements.txt as something other than UTF-8.

    pip honours UTF-16/32 byte-order marks and a PEP 263 `coding:` cookie in the
    first two lines; read as UTF-8 such a file can hide every identity.
    """
    if raw.startswith((
        codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE,
        codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE,
    )):
        return True
    for line in raw.split(b"\n")[:2]:
        if line[:1] == b"#" and (match := _PEP263_CODING_RE.search(line)):
            # pip decodes with the first cookie it finds.
            return match.group(1).decode("ascii", "replace").lower().replace(
                "_", "-"
            ) not in ("utf-8", "utf8", "ascii", "us-ascii")
    return False


def _has_unsupported_identity_encoding(lockfile_name: str, text: str) -> bool:
    """Reject encodings our bounded exact extractors cannot safely interpret."""
    if lockfile_name in _YAML_LOCKFILES and _YAML_SPLITLINES_ONLY_BREAK_RE.search(
        text
    ):
        # The extractors' and the line grep's `str.splitlines()` break on these
        # where this gate does not (js-yaml reads `\x85`/U+2028/U+2029 as line
        # content and rejects the rest), so a quoted value can look closed
        # here and swallow later records there.
        return True
    if lockfile_name == "pnpm-lock.yaml":
        documents = _split_pnpm_yaml_documents(text)
        return documents is None or any(
            _yaml_has_unsupported_quoting(document, yarn_classic=False)
            for document in documents
        )
    if lockfile_name in _YAML_LOCKFILES:
        return _yaml_has_unsupported_quoting(
            text,
            yarn_classic=lockfile_name == "yarn.lock"
            and _YARN_BERRY_METADATA_RE.search(text) is None,
        )
    if lockfile_name == "pyproject.toml" and tomllib is None:
        # A Unicode/hex escape or a multiline join can spell an identity with
        # no raw token to match. Ordinary literal regexes need no decoding.
        return re.search(r"\\(?:[uUx]|[ \t]*(?:\r?\n|$))", text) is not None
    if lockfile_name in _TOML_LOCKFILES:
        # Without tomllib, only raw text is scanned. Any escape that can spell
        # a letter (`\u`, `\U`, TOML 1.1 `\x`) or a line-ending backslash
        # (multi-line continuation, even before trailing spaces) could hide an
        # identity; the routine `\"` / `\\` / `\n` escapes cannot.
        return tomllib is None and any(
            not escaped or escaped not in '"\\bfnrt'
            for escaped in re.findall(r"\\(.|$)", text, re.DOTALL | re.MULTILINE)
        )
    if lockfile_name != "Cargo.lock":
        return False
    if _CARGO_INVALID_LINE_BREAK_RE.search(text):
        return True
    in_package = False
    preamble = True
    for line in text.removeprefix("\ufeff").replace("\r\n", "\n").split("\n"):
        loose = line.strip()
        if not loose.startswith("#") and ('"""' in line or "'''" in line):
            # Cargo never writes a multi-line string; one can hold a header
            # line that ends a package block early for a line-based reader.
            return True
        if _CARGO_PACKAGE_HEADER_RE.fullmatch(line):
            in_package = True
            preamble = False
            continue
        if preamble and not loose.startswith("["):
            if _CARGO_PREAMBLE_LINE_RE.fullmatch(line) is None:
                # A top-level `package = [{...}]` / `root = {...}` is a
                # package list no block-based reader sees.
                return True
            continue
        preamble = False
        if loose.startswith("[") and _CARGO_TABLE_HEADER_RE.fullmatch(line) is None:
            # Only ASCII space/tab are TOML structural whitespace. A malformed
            # boundary must not terminate a package block and hide identities.
            return True
        if loose.startswith("[[") and "package" in loose:
            # A package-table-like header outside the supported TOML grammar
            # can otherwise make following identity fields look like metadata.
            return True
        if _CARGO_TABLE_HEADER_RE.fullmatch(line):
            if re.sub(r"[ \t]|#.*", "", line) not in _CARGO_LOCK_HEADERS:
                # A value-shaped "header" (`[1]`, `[true]`) inside a
                # multi-line array would end the block here; Cargo reads on.
                return True
            in_package = False
            continue
        if (
            in_package
            and (
                _CARGO_QUOTED_KEY_RE.match(line.lstrip()) is not None
                or (
                    _CARGO_IDENTITY_LIKE_RE.match(line)
                    and _CARGO_IDENTITY_ASSIGNMENT_RE.fullmatch(line) is None
                )
            )
        ):
            return True
    return False


def _display_safe(text: str) -> str:
    """Escape control and non-ASCII characters before printing hostile text,
    so escape sequences, lookalikes, or bidi characters cannot rewrite or
    disguise what the operator sees."""
    return "".join(
        char if " " <= char < "\x7f" and char != "\\"
        else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def _yaml_scalar_text(value: str) -> str:
    """A one-line YAML value without quotes or a trailing ` #` comment."""
    value = value.strip()
    if value[:1] in ("'", '"'):
        return _strip_balanced_yaml_scalar(value) or ""
    comment = value.find(" #")
    return value if comment == -1 else value[:comment].rstrip()


def _remote_fetch_source(
    value: str, default_hosts: frozenset[str] = _DEFAULT_NPM_REGISTRY_HOSTS
) -> tuple[str, str] | None:
    """(host label, url) when a fetch field's URL is outside the default
    registries.

    `value` is one fetch field (a `resolved`/`tarball`/`repo`/... value), so
    it holds one URL: everything after its first `://` is that URL, and a
    URL-shaped query value is never read as another source. After dropping
    tab/CR/LF (as URL parsers do), the host is shown only when the authority
    ends at `/`, `?`, `#` or `\\`, and only the part after its last `@`:
    userinfo may hold a token and is never echoed, and an authority cut short
    (a comma, quote, or space) could still be userinfo.
    """
    value = _canonical_url_text(value)
    marker = value.find("://")
    if marker == -1:
        return None
    scheme_start = marker
    while scheme_start > 0 and value[scheme_start - 1] in _URL_SCHEME_CHARS:
        scheme_start -= 1
    while scheme_start < marker and not value[scheme_start].isalpha():
        scheme_start += 1
    if scheme_start == marker:
        return None
    scheme = value[scheme_start:marker].lower()
    after = marker + 3
    authority_end = _URL_AUTHORITY_END_RE.search(value, after)
    stop = authority_end.start() if authority_end else len(value)
    # `\\` ends the authority only for WHATWG special schemes; elsewhere
    # (`git+ssh`) it can sit inside userinfo, so the host is withheld.
    terminated = authority_end is not None and (
        value[stop] in "/?#"
        or (value[stop] == "\\" and scheme in _URL_SPECIAL_SCHEMES)
    )
    host = _HOST_RE.match(value[after:stop].rsplit("@", 1)[-1]).group().lower()
    if terminated and scheme == "https" and host in default_hosts:
        return None
    label = (_display_safe(host) or "(no host)") if terminated else "(host not shown)"
    if scheme != "https":
        label = f"{_display_safe(scheme)}://{label}"
    return label, value[scheme_start:]


def ioc_grep(
    lockfiles: list[Path],
    iocs: Mapping[str, IocEntry],
    remote_sources: dict[str, dict[Path, set[str]]] | None = None,
    *,
    root: Path,
    includes: list[RequirementsInclude] | None = None,
) -> tuple[list[IocHit], list[Path]]:
    """Scan each lockfile line-by-line and return (IocHit records, unreadable).

    Hits carry the matched identity, lockfile/policy lines, and structured
    version evidence for later conservative classification. `unreadable` lists
    discovered lockfiles that could not be read; the caller FAILS CLOSED on
    those because an unscanned lockfile prevents certifying the repo clean.
    When `remote_sources` is given, it is filled with PyPI index and npm-family fetch
    URLs on non-default hosts ({host label: {lockfile: {url}}}) for the
    non-gating registry-host advisory.

    Requirements-file `-r` / `-c` includes are followed to in-tree files under
    `root`, which join the scan as requirements whatever their name. An include
    that cannot be inspected lists its requirements file in `unreadable`; when
    `includes` is given, it receives a record per directive (capped per outcome).
    """
    # Normalized view of the IoC set for PyPI matching (built once). A multimap:
    # names that normalize alike are each classified, none overwrites another.
    iocs_pep503: dict[str, list[str]] = {}
    for name in iocs:
        iocs_pep503.setdefault(_pep503(name), []).append(name)
    hits: list[IocHit] = []
    unreadable: list[Path] = []
    total_bytes = 0
    aggregate_limit_reached = False
    # (path, kind) work items. Strict items — discovered files and includes
    # from lines pip reads — are all scanned before speculative ones: targets
    # that only a pip < 25.0 locale view of valid UTF-8 exposes, resolved only
    # once the strict graph is complete (so a file reached both ways is always
    # strict). A speculative file's hits count, its own coverage gaps do not,
    # so ordinary UTF-8 comments cannot fail a clean repo closed.
    work = [(lf, _lockfile_kind(lf, root) or lf.name) for lf in lockfiles]
    speculative_work: list[tuple[Path, str]] = []
    queued = {(os.path.normpath(str(lf)), kind) for lf, kind in work}
    resolved_targets: dict[str, tuple[str, str, str | None]] = {}
    listings = _DirectoryListings()
    record_counts: dict[str, int] = {}
    current_speculative = False
    deferred_targets: list[tuple[Path, int, str]] = []

    def record_include(record: RequirementsInclude) -> None:
        # Followed records are bounded by `_LOCKFILE_COUNT_LIMIT` (one per new
        # work item) and keep the scanned count exact; others are capped.
        if current_speculative and record.outcome != "followed":
            return
        count = record_counts.get(record.outcome, 0)
        record_counts[record.outcome] = count + 1
        if includes is not None and (
            record.outcome == "followed" or count < _INCLUDE_RECORD_LIMIT
        ):
            includes.append(record)

    def refuse(lf: Path, line_no: int, target: str, reason: str) -> None:
        record_include(RequirementsInclude(lf, line_no, target, "refused", reason))
        if lf not in unreadable:
            unreadable.append(lf)

    def enqueue(path: str, speculative: bool) -> bool:
        key = (path, "requirements.txt")
        if key in queued:
            return False
        if len(work) + len(speculative_work) >= _LOCKFILE_COUNT_LIMIT:
            marker = root / ".coldclone-lockfile-limit-exceeded"
            if not speculative and marker not in unreadable:
                unreadable.append(marker)
            return False
        queued.add(key)
        if speculative:
            speculative_work.append((Path(path), "requirements.txt"))
        else:
            work.append((Path(path), "requirements.txt"))
        return True

    def follow_includes(lf: Path, text: str, raw: bytes) -> None:
        primary, locale_lines, utf8 = _requirements_include_lines(text, raw)
        if not utf8 and _non_utf8_include_text(raw):
            # pip decodes invalid UTF-8 with the install host's locale codec,
            # whose multibyte sequences can join, split, or hide lines and
            # words; which include that yields cannot be settled here. The
            # views below still follow what they can, so a hit surfaces first.
            refuse(
                lf, 0, "(not valid UTF-8)",
                "include in a requirements file pip decodes with the install "
                "host's locale codec",
            )
        # For valid UTF-8 the locale views model only pip < 25.0 on a non-UTF-8
        # host locale: their targets are followed when they resolve to an
        # in-tree file, speculatively, and never refuse (documented residual).
        # They wait until every strict include is scanned, so they can never
        # take queue or cache capacity a genuine include needs.
        strict_count = len(primary) if utf8 else None
        seen: set[tuple[str, bool]] = set()
        for position, (line_no, line) in enumerate([*primary, *locale_lines]):
            best_effort = strict_count is not None and position >= strict_count
            if (line, best_effort) in seen:
                continue  # the views repeat most lines verbatim
            seen.add((line, best_effort))
            if not best_effort and _env_builds_directive(line):
                refuse(lf, line_no, "(line with ${…})", "environment-dependent directive")
                continue
            for target in _line_include_targets(line, plain_split=best_effort or not utf8):
                if best_effort and not current_speculative:
                    # Bounded like the resolution cache; excess best-effort
                    # targets are dropped, never refused.
                    if len(deferred_targets) < _INCLUDE_TARGET_LIMIT:
                        deferred_targets.append((lf, line_no, target))
                    continue
                follow_target(lf, line_no, target, best_effort=best_effort)

    def follow_target(lf: Path, line_no: int, target: str, *, best_effort: bool) -> None:
        refusal = _include_spelling_refusal(target)
        if refusal is not None and best_effort:
            return
        key = os.path.join(os.path.dirname(str(lf)), target)
        if ".." not in target.split("/"):
            # A `..` spelling is checked raw (see `_resolve_include`), so it
            # must not share an answer with the normalized path it names.
            key = os.path.normpath(key)
        resolved = (
            ("refused", refusal, None) if refusal is not None
            else resolved_targets.get(key)
        )
        if resolved is None:
            if len(resolved_targets) >= _INCLUDE_TARGET_LIMIT:
                if best_effort:
                    return
                # Bound memory and lstat work; an unresolved include is
                # incomplete coverage.
                resolved = ("refused", "include limit exceeded", None)
            else:
                resolved = _resolve_include(root, lf, target, listings)
                resolved_targets[key] = resolved
        outcome, reason, path = resolved
        display = _include_display(target)
        if outcome != "follow" or path is None:
            if best_effort:
                return
            if outcome == "refused":
                refuse(lf, line_no, display, reason)
            else:
                record_include(
                    RequirementsInclude(lf, line_no, display, outcome, reason)
                )
            return
        if enqueue(path, current_speculative or best_effort):
            record_include(RequirementsInclude(lf, line_no, display, "followed"))

    index = speculative_index = 0
    trim_from: int | None = None
    while True:
        if trim_from is not None:
            # Coverage gaps of a speculative file are not coverage gaps.
            del unreadable[trim_from:]
            trim_from = None
        if index < len(work):
            lf, kind = work[index]
            index += 1
            current_speculative = False
        elif deferred_targets:
            current_speculative = True
            pending, deferred_targets[:] = list(deferred_targets), []
            for source, line_no, target in pending:
                follow_target(source, line_no, target, best_effort=True)
            continue
        elif speculative_index < len(speculative_work):
            lf, kind = speculative_work[speculative_index]
            speculative_index += 1
            current_speculative = True
            trim_from = len(unreadable)
        else:
            break
        if aggregate_limit_reached:
            unreadable.append(lf)
            continue
        try:
            remaining_bytes = _LOCKFILE_TOTAL_SIZE_LIMIT - total_bytes
            read_limit = min(_LOCKFILE_SIZE_LIMIT + 1, remaining_bytes + 1)
            raw = _read_lockfile_bytes(lf, read_limit)
            total_bytes += len(raw)
            if total_bytes > _LOCKFILE_TOTAL_SIZE_LIMIT:
                aggregate_limit_reached = True
                unreadable.append(lf)
                continue
            if len(raw) > _LOCKFILE_SIZE_LIMIT:
                unreadable.append(lf)
                continue
            if kind == "bun.lockb":
                # Binary: latin-1 is a lossless bytes<->str mapping, so the
                # exact extractor can recover the original bytes later.
                text = raw.decode("latin-1")
            else:
                strict = kind in _JSON_LOCKFILES or kind in _JSONC_LOCKFILES or kind in _TOML_LOCKFILES
                text = raw.decode("utf-8", errors="strict" if strict else "replace")
        except (OSError, UnicodeError):
            unreadable.append(lf)
            continue
        scope_ecosystem = _LOCKFILE_POLICY_ECOSYSTEMS.get(kind)
        is_pypi = scope_ecosystem == "PyPI"
        is_npm = scope_ecosystem == "npm"
        foreign_codec = kind == "requirements.txt" and _requirements_foreign_codec(raw)
        recorded_in_file: set[str] = set()
        if kind == "requirements.txt" and not foreign_codec:
            follow_includes(lf, text, raw)

        def note_sources(value: str) -> None:
            """Record one fetch field's URL for the registry-host advisory."""
            if (
                remote_sources is None
                or not (is_npm or is_pypi)
                or "://" not in _canonical_url_text(value)
            ):
                return
            source = _remote_fetch_source(
                value, frozenset({"pypi.org"}) if is_pypi else _DEFAULT_NPM_REGISTRY_HOSTS
            )
            if source is not None:
                label, url = source
                remote_sources.setdefault(label, {}).setdefault(lf, set()).add(url)

        def record_candidates(value: str, line_no: int, *, exact=()) -> None:
            # npm-family managers download recorded tarball URLs verbatim and
            # registries percent-decode paths, so `%6beyv` must still surface
            # `keyv`, and URL credentials must not hide the path.
            # Python installers percent-decode artifact URLs too.
            forms = _percent_decodings(value) if is_npm or is_pypi else (value,)
            candidates = (
                cand
                for form in forms
                for tok in _TOKEN_RE.findall(form)
                for cand in _candidates(tok)
            )
            if is_pypi:
                # A bare wheel/sdist URL or path installs the distribution its
                # filename names: `litellm-1.0-py3-none-any.whl` -> `litellm`.
                candidates = itertools.chain(
                    candidates, sorted(_pypi_artifact_names(value))
                )
            cargo_git = kind == "Cargo.lock" and "git+" in value
            if (is_npm or is_pypi or cargo_git) and ":" in value:
                # `_url_path_identities` checks each normalized form (a tab
                # inside `https:\t//` is dropped by URL parsers); a pip VCS URL's
                # credentials or port must not hide its repository either.
                candidates = itertools.chain(
                    candidates, sorted(_url_path_identities(
                        _GIT_HOST_OWNER_RE.sub(r"\1_", value) if cargo_git else value
                    ))
                )
            if kind == "composer.lock":
                exact = (name for name in exact if name in iocs and
                         "Packagist" in iocs[name].version_evidence)
            for cand in itertools.chain(candidates, exact):
                matches = [cand] if cand in iocs else []
                if is_pypi:
                    matches.extend(
                        name for name in iocs_pep503.get(_pep503(cand), ())
                        if name != cand
                    )
                for matched in matches:
                    if matched in recorded_in_file:
                        continue
                    entry = iocs[matched]
                    if entry.scope is not None and scope_ecosystem not in entry.scope:
                        continue  # a VERSION-only entry of another ecosystem
                    hits.append(IocHit(
                        lockfile=lf,
                        ioc=entry.name,
                        lockfile_line_no=line_no,
                        ioc_line_no=entry.line_no,
                        version_evidence=entry.version_evidence,
                        affected_set_complete=entry.affected_set_complete,
                        lockfile_text=text,
                        lockfile_kind=kind,
                        version_unverified=bool(unsupported_encoding and entry.version_evidence.get(scope_ecosystem)),
                    ))
                    recorded_in_file.add(matched)

        unsupported_encoding = foreign_codec or _has_unsupported_identity_encoding(kind, text)
        if kind == "bun.lockb":
            parsed = _parse_bun_lockb(raw)
            if parsed is None:
                # Surface any raw identity first, but an unparsed binary
                # lockfile cannot be certified clean.
                for line in text.splitlines():
                    record_candidates(line, 0)
                unreadable.append(lf)
                continue
            # Tokenize parsed identities, not raw bytes: the string buffer is
            # unseparated, so raw runs can merge adjacent names.
            for line in _bun_lockb_lines(parsed):
                record_candidates(line, 0)
            # Rows may share one URL string: inspect each distinct URL once.
            for url in dict.fromkeys(
                package.url
                for package in parsed.packages
                if package.resolution_tag not in _BUN_LOCAL_RESOLUTIONS
            ):
                note_sources(url)
            continue

        if kind in _PYPI_FETCH_FIELDS and (kind == "Pipfile.lock" or tomllib is not None):
            document = _python_lock_document(kind, text)
            records = _python_lock_records(kind, document)
            precise = kind in ("Pipfile.lock", "pylock.toml", "pdm.lock")
            if records is None:
                # Fall through to the raw/decoded scan for any identifiable hits.
                if precise and document is not None:
                    unreadable.append(lf)
            else:
                if kind == "Pipfile.lock":
                    sources = document["_meta"].get("sources")
                    if isinstance(sources, list):
                        for source in sources:
                            if isinstance(source, dict) and isinstance(source.get("url"), str):
                                note_sources(source["url"])
                for name, row in records:
                    source = row.get("source")
                    url = row.get("index") if kind == "pylock.toml" else None
                    if isinstance(source, dict):
                        if kind == "uv.lock":
                            url = source.get("registry")
                        elif kind == "poetry.lock" and source.get("type") == "legacy":
                            url = source.get("url")
                    if isinstance(url, str):
                        note_sources(url)
                    if precise:
                        record_candidates(name, 0)
                        for value in _python_fetch_strings(kind, row):
                            record_candidates(value, 0)
                if precise:
                    continue
        if kind == "pyproject.toml" and tomllib is not None:
            document = _parse_toml(text)
            if not isinstance(document, dict) or "\ufffd" in text:
                unreadable.append(lf)
                continue
            try:
                declarations, indexes = _pyproject_dependencies(document)
            except (AttributeError, TypeError, ValueError):
                unreadable.append(lf)
                continue
            for line in declarations:
                record_candidates(_project_requirement_identity(line), 0)
            for url in indexes:
                note_sources(url)
            continue
        if kind == "requirements.txt" and not unsupported_encoding and "\ufffd" not in text:
            # An index option names a repository, never a distribution. Includes
            # were already followed above, from the unfiltered logical lines.
            for line_no, line in _pip_logical_lines(text):
                requirement, indexes = _pip_index_options(line)
                if requirement:
                    record_candidates(requirement, line_no)
                for index_url in indexes:
                    note_sources(index_url)
            continue
        for line_no, line in enumerate(text.splitlines(), start=1):
            # Go module paths are whole, case-sensitive fields. A tokenizer
            # for npm paths can split a valid '~' or trim 'node_modules/'.
            module = line.split(maxsplit=1)[:1] if kind == "go.sum" else ()
            record_candidates(line, line_no, exact=module)
            if kind == "pyproject.toml" and tomllib is None and "\\" in line:
                # A basic-string escape can create a boundary before the name
                # (e.g. a leading escaped tab). Keep the literal reading above.
                record_candidates(re.sub(r"\\[btnfre]", " ", line), line_no)
            if (
                kind == "yarn.lock"
                and not unsupported_encoding
                and ":" in line
                and line[:1].isspace()
            ):
                # Only a fetch field, read as one URL; comments and other
                # text are never fetch sources.
                content = line.strip()
                for key in ("resolved", "resolution"):
                    value = _yarn_field_value(content, key)
                    if value is not None:
                        note_sources(_yaml_scalar_text(value))
        if kind == "requirements.txt" and "\\" in text:
            # pip joins `\` continuations first: `lite\` + `llm==1.0` installs
            # `litellm`, which no single raw line spells. (Without a backslash
            # every logical line is a substring of a raw line already scanned.)
            for line_no, line in _pip_logical_lines(text):
                record_candidates(line, line_no)
        if kind == "pnpm-lock.yaml" and not unsupported_encoding:
            for node in _yaml_mapping_index(text.splitlines()).nodes:
                if "://" not in _canonical_url_text(node.value):
                    continue
                # A flow mapping spread over lines leaves `{ tarball` keys
                # and `url,` values in the line index.
                key = node.key.lstrip("{[, \t")
                if key in ("tarball", "repo"):
                    note_sources(_yaml_scalar_text(node.value.rstrip(",]} \t")))
                elif key == "resolution":
                    fields = _parse_yaml_flow_mapping(node.value)
                    for field_name in ("tarball", "repo"):
                        if fields is not None and field_name in fields:
                            note_sources(fields[field_name])
                    if fields is None and remote_sources is not None:
                        # A remote resolution we cannot split into fields:
                        # flag it without echoing any of its text.
                        remote_sources.setdefault(
                            "(unparsed resolution)", {}
                        ).setdefault(lf, set()).add(node.value)

        if unsupported_encoding:
            # Raw matches still surface first, but an encoded identity invisible
            # to the textual gate cannot be certified clean by a partial parser.
            unreadable.append(lf)
            continue

        if kind in _TOML_LOCKFILES and tomllib is not None:
            document = _parse_toml(text)
            if document is None:
                # Malformed TOML (duplicate keys included) cannot be certified
                # clean: escaped identifiers may be invisible in raw text.
                unreadable.append(lf)
                continue
            stack = [document]
            while stack:
                value = stack.pop()
                if isinstance(value, dict):
                    stack.extend(value.values())
                    strings = value.keys()
                elif isinstance(value, list):
                    stack.extend(value)
                    continue
                elif isinstance(value, str):
                    strings = (value,)
                else:
                    continue
                for string in strings:
                    # Decoded TOML may reveal `lite\u006clm` as `litellm`.
                    record_candidates(string, 0)

        if kind in _JSON_LOCKFILES or kind in _JSONC_LOCKFILES:
            try:
                if kind in _JSONC_LOCKFILES:
                    decoded, duplicate_key = _load_jsonc(text)
                else:
                    decoded, duplicate_key = _load_json(text)
            except (ValueError, RecursionError):
                # Raw scanning still gets to surface a definitive hit first, but
                # malformed structured input cannot be certified clean: escaped
                # JSON identifiers may otherwise be invisible in serialized text.
                unreadable.append(lf)
                continue
            if duplicate_key:
                unreadable.append(lf)
                continue
            stack = [decoded]
            while stack:
                value = stack.pop()
                if isinstance(value, dict):
                    stack.extend(value.values())
                    strings = value.keys()
                    if kind == "package-lock.json":
                        # package-lock: only fetch fields, not funding/repo
                        # metadata URLs.
                        for field_name in ("resolved", "version"):
                            field = value.get(field_name)
                            if isinstance(field, str):
                                note_sources(field)
                elif isinstance(value, list):
                    stack.extend(value)
                    continue
                elif isinstance(value, str):
                    strings = (value,)
                    if kind in _JSONC_LOCKFILES:
                        note_sources(value)
                else:
                    continue
                for string in strings:
                    # Decoded JSON may reveal `ke\u0079v` as `keyv`. Only add
                    # aggregate evidence for identities raw text did not expose.
                    exact = ()
                    if kind == "composer.lock":
                        # Composer lowercases package names. Its source/dist
                        # URLs can also name a repository under an alias.
                        exact = (string.lower(),)
                        if "/" in string or "%" in string:
                            exact = itertools.chain(exact, _composer_repo_names(string))
                    record_candidates(string, 0, exact=exact)
    return hits, unreadable


def classify_ioc_hits(
    hits: list[IocHit], *, use_osv: bool = False,
    own_packages: list[IocHit] | None = None,
) -> list[IocHit]:
    """Apply package-wide or exact-version malicious-package policy.

    A plain-only entry blocks every version. Once VERSION records exist for an
    ecosystem, only trusted exact intersections block locally. OSV is an
    opportunistic supplement: an exact malicious-code advisory adds a hit, but
    a clean response or unavailable API leaves the locally disjoint version
    safe. Structurally ambiguous version evidence remains a hit because no safe
    exact version was established; integrity metadata is not part of the
    package-version identity, and the extractors only trust a recorded
    tarball URL that is exactly that release's.

    A lockfile's own project (root package, workspace or local path package)
    is not a dependency: when the exact extractor finds no registry install of
    a listed name and saw it only as such a local record, the hit is dropped
    and appended to `own_packages` for a non-gating note.
    """
    classified: list[IocHit] = []
    own_checked: dict[tuple[Path, str], bool] = {}

    own_noted: set[tuple[Path, str]] = set()

    def note_own(hit: IocHit) -> None:
        if own_packages is not None and (hit.lockfile, hit.ioc) not in own_noted:
            own_noted.add((hit.lockfile, hit.ioc))
            own_packages.append(hit)
    processed_version_aware: set[tuple[Path, str, str, str]] = set()
    extraction_counts: dict[Path, int] = {}
    osv_cache: dict[tuple[str, str, str], OsvApiClassification] = {}
    osv_query_count = 0

    def query(package: str, ecosystem: str, version: str) -> OsvApiClassification:
        nonlocal osv_query_count
        key = (ecosystem, package, version)
        if key not in osv_cache:
            if osv_query_count >= _OSV_QUERY_LIMIT:
                osv_cache[key] = OsvApiClassification(
                    status="failed", diagnostic="per-scan-query-budget-exhausted"
                )
            else:
                osv_query_count += 1
                osv_cache[key] = query_osv_api(
                    package, version, ecosystem=ecosystem
                )
        return osv_cache[key]

    for hit in hits:
        kind = hit.lockfile_kind or _lockfile_kind(hit.lockfile)
        ecosystem = _LOCKFILE_POLICY_ECOSYSTEMS.get(kind or "")
        evidence = hit.version_evidence.get(ecosystem or "", ())
        if not evidence:
            if kind in _OWN_PACKAGE_LOCKFILE_KINDS:
                key = (hit.lockfile, hit.ioc)
                if key not in own_checked:
                    extraction_count = extraction_counts.get(hit.lockfile, 0) + 1
                    extraction_counts[hit.lockfile] = extraction_count
                    info = (
                        _extract_lockfile_version_info(
                            hit.lockfile, hit.ioc, hit.lockfile_text, kind
                        )
                        if extraction_count <= _VERSION_EXTRACTION_LIMIT_PER_LOCKFILE
                        else LockfilePackageVersions(mixed_or_untrusted=True)
                    )
                    # Only the project itself: no registry install record.
                    own_checked[key] = (
                        info.local and not info.mixed_or_untrusted and not info.versions
                    )
                if own_checked[key]:
                    note_own(hit)
                    continue
            classified.append(hit)
            continue

        aggregate_key = (hit.lockfile, kind or "", hit.ioc, ecosystem or "")
        if aggregate_key in processed_version_aware:
            continue
        processed_version_aware.add(aggregate_key)

        extraction_count = extraction_counts.get(hit.lockfile, 0) + 1
        extraction_counts[hit.lockfile] = extraction_count
        if extraction_count > _VERSION_EXTRACTION_LIMIT_PER_LOCKFILE:
            # Refuse rather than perform attacker-amplified reparsing or clear a
            # candidate whose exact version was not established within budget.
            classified.append(replace(hit, version_unverified=True, ecosystem=ecosystem))
            continue

        version_info = _extract_lockfile_version_info(
            hit.lockfile, hit.ioc, hit.lockfile_text, kind
        )
        # PEP 440 / Gem::Version equality where the ecosystem defines it:
        # `1.82.7.0` is the denied PyPI 1.82.7, `1.1.3.0` the denied gem 1.1.3.
        version_key = _ECOSYSTEM_VERSION_KEYS.get(ecosystem, str)
        locked = {version_key(version) for version in version_info.versions}
        matched = [
            (version, line_no)
            for version, line_no in evidence
            if version_key(version) in locked
        ]
        if matched and not hit.version_unverified:
            for version, line_no in matched:
                classified.append(replace(
                    hit,
                    lockfile_line_no=0,
                    ioc_line_no=line_no,
                    versions=(version,),
                    ecosystem=ecosystem,
                    verification="ioc-list-version-match",
                    whole_file_kind="curated-version-pair",
                ))
            continue

        unresolved = version_info.mixed_or_untrusted or (hit.version_unverified and bool(matched)) or any(
            not _pypi_range_excludes(spec, version)
            for spec in version_info.ranges for version, _ in evidence
        )
        if not unresolved and version_info.local and not version_info.versions and not version_info.ranges:
            note_own(hit)

        if use_osv and not hit.version_unverified:
            for version in version_info.versions:
                if ecosystem == "PyPI":
                    # Query the canonical spelling, not the lockfile's.
                    version = _pep440_canonical(version) or version
                query_version = version
                if ecosystem in ("Go", "Packagist"):
                    query_version = version.removeprefix("v")
                result = query(hit.ioc, ecosystem or "", query_version)
                if result.status == "success" and _has_malicious_osv_family(
                    result.vulns, ecosystem=ecosystem or "", package=hit.ioc,
                    version=query_version,
                ):
                    unresolved = False
                    classified.append(replace(
                        hit,
                        lockfile_line_no=0,
                        versions=(version,),
                        ecosystem=ecosystem,
                        verification="osv-malicious-version-match",
                        whole_file_kind="osv-version-pair",
                    ))
        if unresolved:
            classified.append(replace(hit, version_unverified=True, ecosystem=ecosystem,
                                      diagnostic=version_info.diagnostic))
    return classified


def _display_path(repo: Path, path: Path) -> str:
    """Root-relative, display-safe path; never raises for a path outside `repo`."""
    try:
        return _display_safe(str(path.relative_to(repo)))
    except ValueError:
        return _display_safe(str(path))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("repo", type=Path, help="path to the cloned repo to scan")
    ap.add_argument("--ioc-list", type=Path, default=_DEFAULT_IOC_LIST,
                    help=f"IoC list file (default: {_DEFAULT_IOC_LIST})")
    ap.add_argument(
        "--offline",
        action="store_true",
        help=(
            "disable opportunistic exact-version OSV malicious-package lookups"
        ),
    )
    args = ap.parse_args()

    repo = args.repo.resolve()
    if not repo.is_dir():
        print(f"error: not a directory: {repo}", file=sys.stderr)
        return 3  # config error -> FAIL CLOSED (the caller must HALT, not proceed)

    try:
        iocs, stale_days = load_ioc_list(args.ioc_list)
    except IocListError as e:
        print(f"error: invalid IoC list: {e}", file=sys.stderr)
        return 3  # the gate cannot run without its denylist -> FAIL CLOSED, never
                  # exit 1 (which the caller treats as "proceed"): a missing/
                  # unreadable/invalid list must HALT, not disable the gate.

    # An empty (truncated/corrupt) denylist cannot check anything -> FAIL CLOSED,
    # never report clean. A repo with no lockfiles, by contrast, is legitimately
    # clean (nothing to scan) and proceeds.
    if not iocs:
        print(f"error: IoC list {args.ioc_list} is empty — the gate cannot run; "
              f"refusing to certify clean", file=sys.stderr)
        return 3

    try:
        lockfiles, symlinked, traversal_errors = discover_lockfiles(repo)
        remote_sources: dict[str, dict[Path, set[str]]] = {}
        includes: list[RequirementsInclude] = []
        name_hits, unreadable = ioc_grep(
            lockfiles, iocs, remote_sources, root=repo, includes=includes
        )
        own_packages: list[IocHit] = []
        hits = classify_ioc_hits(
            name_hits, use_osv=not args.offline, own_packages=own_packages
        )
    except Exception as exc:
        print(
            f"error: IoC scan failed unexpectedly ({type(exc).__name__}: {exc}) "
            "— cannot certify clean; failing closed",
            file=sys.stderr,
        )
        return 3

    if remote_sources:
        # Non-gating: a denylist cannot judge what an arbitrary host serves.
        print(
            "ioc_scan: NOTE (non-gating) — dependency sources outside the default "
            "npm or PyPI registries. The IoC list cannot vouch "
            "for what these hosts serve, and a hand-edited lockfile can point "
            "any package at them; confirm each host is expected before "
            "installing:",
            file=sys.stderr,
        )
        ranked = sorted(
            remote_sources.items(),
            key=lambda item: (-sum(len(urls) for urls in item[1].values()), item[0]),
        )
        for label, by_lockfile in ranked[:_REMOTE_SOURCE_DISPLAY_LIMIT]:
            count = sum(len(urls) for urls in by_lockfile.values())
            files = sorted(_display_path(repo, lf) for lf in by_lockfile)
            shown = ", ".join(files[:3]) + (
                f", +{len(files) - 3} more" if len(files) > 3 else ""
            )
            print(f"  {label}: {count} URL(s) in {shown}", file=sys.stderr)
        if len(ranked) > _REMOTE_SOURCE_DISPLAY_LIMIT:
            print(
                f"  … and {len(ranked) - _REMOTE_SOURCE_DISPLAY_LIMIT} more host(s)",
                file=sys.stderr,
            )

    if own_packages:
        print(
            "ioc_scan: NOTE (non-gating) — a lockfile names its own project or "
            "workspace package like a listed malicious package. It is not "
            "installed from a registry, so it is not a hit; if this repo is "
            "that package's source, treat it as hostile:",
            file=sys.stderr,
        )
        for hit in own_packages[:_REMOTE_SOURCE_DISPLAY_LIMIT]:
            print(
                f"  {_display_safe(hit.ioc)}  in  {_display_path(repo, hit.lockfile)}",
                file=sys.stderr,
            )
        if len(own_packages) > _REMOTE_SOURCE_DISPLAY_LIMIT:
            print(
                f"  … and {len(own_packages) - _REMOTE_SOURCE_DISPLAY_LIMIT} more",
                file=sys.stderr,
            )

    noted = [record for record in includes if record.outcome == "note"]
    if noted:
        print(
            "ioc_scan: NOTE (non-gating) — requirements includes pip cannot "
            "install from:",
            file=sys.stderr,
        )
        for record in noted[:_REMOTE_SOURCE_DISPLAY_LIMIT]:
            print(
                f"  {_display_path(repo, record.source)}:{record.line_no}  "
                f"{record.target}  ({record.reason})",
                file=sys.stderr,
            )

    scanned_count = len(lockfiles) + sum(
        record.outcome == "followed" for record in includes
    )

    # A definitive HIT is the most informative outcome — report it first (still a
    # HALT). Both exit 2 (hit) and exit 3 (couldn't fully scan) stop prep.
    if hits:
        print("=" * 72, file=sys.stderr)
        if all(hit.version_unverified for hit in hits):
            print("DEPENDENCY VERSION UNVERIFIED — DO NOT PROCEED", file=sys.stderr)
        else:
            print("MALICIOUS DEPENDENCY DETECTED — DO NOT PROCEED", file=sys.stderr)
        print("Treat the repo as hostile; do not open it before going on.",
              file=sys.stderr)
        print("=" * 72, file=sys.stderr)
        for hit in hits:
            rel = _display_path(repo, hit.lockfile)
            if hit.lockfile_kind and hit.lockfile_kind != _lockfile_kind(
                hit.lockfile, repo
            ):
                rel += " (read as pip requirements)"
            if hit.whole_file_kind == "curated-version-pair":
                version = hit.versions[0]
                print(
                    f"  HIT: {hit.ioc}@{version}  in  {rel}:whole-file "
                    "(curated exact-version match)",
                    file=sys.stderr,
                )
                print(
                    f"       policy: {args.ioc_list}:{hit.ioc_line_no}  "
                    f"ecosystem: {hit.ecosystem}  verification: "
                    f"{hit.verification}",
                    file=sys.stderr,
                )
            elif hit.whole_file_kind == "osv-version-pair":
                version = hit.versions[0]
                print(
                    f"  HIT: {hit.ioc}@{version}  in  {rel}:whole-file "
                    "(OSV malicious-version match)",
                    file=sys.stderr,
                )
                print(
                    f"       source: OSV API  ecosystem: {hit.ecosystem}  "
                    f"verification: {hit.verification}",
                    file=sys.stderr,
                )
            else:
                label = "UNVERIFIED" if hit.version_unverified else "HIT"
                print(
                    f"  {label}: {hit.ioc}  in  {rel}:{hit.lockfile_line_no}",
                    file=sys.stderr,
                )
                if hit.versions or hit.verification != "name-only":
                    versions = ", ".join(hit.versions) or "unparsed"
                    print(
                        f"       locked versions: {versions}  "
                        f"ecosystem: {hit.ecosystem or 'unknown'}  "
                        f"verification: {hit.verification}",
                        file=sys.stderr,
                    )
                if hit.version_unverified:
                    listed = ", ".join(v for v, _ in hit.version_evidence[hit.ecosystem])
                    reason = _display_safe(hit.diagnostic) or "could not verify the recorded release"
                    print(f"       VERSION UNVERIFIED: {reason}. Listed {hit.ecosystem} "
                          f"releases: {listed}", file=sys.stderr)
        return 2

    # Discovered lockfiles we could not actually scan (unreadable, or a symlink we
    # refuse to follow) were NOT scanned -> FAIL CLOSED.
    unscanned = unreadable + symlinked
    if unscanned or traversal_errors:
        print(
            "error: lockfile coverage was incomplete — cannot certify clean; "
            "failing closed:",
            file=sys.stderr,
        )
        refused = [record for record in includes if record.outcome == "refused"]
        refused_sources = {record.source for record in refused}
        for lf in unscanned:
            if lf in symlinked:
                kind = "symlink"
            elif lf in refused_sources:
                kind = "incomplete-includes"
            else:
                kind = "unreadable"
            print(f"  {kind}: {_display_path(repo, lf)}", file=sys.stderr)
        for record in refused[:_REMOTE_SOURCE_DISPLAY_LIMIT]:
            print(
                f"  include: {_display_path(repo, record.source)}:{record.line_no}  "
                f"{record.target}  ({record.reason})",
                file=sys.stderr,
            )
        if len(refused) > _REMOTE_SOURCE_DISPLAY_LIMIT:
            print(
                f"  … and {len(refused) - _REMOTE_SOURCE_DISPLAY_LIMIT} more include(s)",
                file=sys.stderr,
            )
        for path in traversal_errors:
            print(f"  traversal-error: {_display_path(repo, path)}", file=sys.stderr)
        return 3

    if stale_days is None or stale_days < 0:
        # Missing/malformed LAST_REFRESHED (None) OR a future date (negative delta,
        # e.g. a typo'd year): the denylist still works, but freshness — load-bearing
        # for this drift-prone bundled copy — cannot be trusted. Warn and proceed
        # (exit 1); never silently certify fresh-clean off an invalid header.
        reason = ("no valid LAST_REFRESHED header" if stale_days is None
                  else "a future-dated LAST_REFRESHED header")
        print(f"ioc_scan: clean ({scanned_count} lockfile(s) scanned), but the IoC "
              f"list {args.ioc_list} has {reason} — freshness could not be "
              f"established; refresh/repair it", file=sys.stderr)
        return 1
    if stale_days > _STALE_DAYS:
        print(f"ioc_scan: clean ({scanned_count} lockfile(s) scanned), but the "
              f"IoC list is {stale_days} days stale (>{_STALE_DAYS}d) — refresh it",
              file=sys.stderr)
        return 1

    print(f"ioc_scan: clean — no malicious dependencies in {scanned_count} "
          f"lockfile(s) under {repo}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
