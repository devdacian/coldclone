"""Check a proposed policy against a maintainer's paired Socket and OSV snapshots."""

import argparse
from collections import defaultdict
from pathlib import Path
import re

from ioc_scan import (
    _ECOSYSTEM_VERSION_KEYS,
    _IOC_VERSION_ECOSYSTEMS,
    _is_policy_package_identity,
    _load_json,
    _pep503,
    load_ioc_list,
)


def json_object(text, source):
    value, duplicate = _load_json(text)
    if duplicate or not isinstance(value, dict):
        raise ValueError(f"{source}: expected a JSON object with unique keys")
    return value


def releases(value, source):
    if not isinstance(value, list) or any(
        not isinstance(v, str) or not v or any(c.isspace() for c in v) for v in value
    ):
        raise ValueError(f"{source}: expected an array of version strings")
    if len(set(value)) != len(value):
        raise ValueError(f"{source}: duplicate release")
    return set(value)


def keyed_releases(eco, versions):
    key_for = _ECOSYSTEM_VERSION_KEYS.get(eco, str)
    # Feed rows can hold branch names and other unsupported values. Keep each distinct.
    result = {}
    for version in versions:
        key = key_for(version)
        result[version if key is None else key] = version
    return result


def placeholder(version):
    return version == "0.0.0-stage" or version.endswith("-security") or version == "security"


def identity(eco, name):
    if (eco not in _IOC_VERSION_ECOSYSTEMS or not isinstance(name, str)
            or not _is_policy_package_identity(name, eco)):
        raise ValueError(f"invalid package identity {eco!r}|{name!r}")
    return eco, name


def screened_rows(directory):
    rows = {}
    with (directory / "socket-uncovered.tsv").open(encoding="utf-8") as feed, (
        directory / "screen.jsonl"
    ).open(encoding="utf-8") as screen:
        for line in feed:
            eco, name, missing, count, camps, pub, partial = line.rstrip("\n").split("\t")
            if eco not in _IOC_VERSION_ECOSYSTEMS:
                continue
            key = identity(eco, name)
            row = json_object(next(screen, "{}"), key)
            actual = [row.get(f) for f in ("eco", "name", "missing", "camps", "pub", "partial")]
            if key in rows or actual != [eco, name, missing.split(","), camps, pub, partial]:
                raise ValueError(f"{key}: missing, duplicate or mismatched screen row")
            flagged = releases(row["missing"], key)
            if not camps or int(count) < len(flagged) or partial not in ("partial", "none"):
                raise ValueError(f"{key}: invalid feed row")
            status = row["own"]["status"]
            expected = {
                "Go": ("n/a",), "Packagist": ("n/a",), "crates.io": ("live", "removed"),
                "npm": ("live", "placeholder", "unpublished", "empty", 404),
            }.get(eco, ("live", "removed", 404))
            namesakes = row["namesakes"]
            other = {"npm", "RubyGems", "PyPI", "crates.io"} - {eco}
            if eco in ("Go", "Packagist") or "/" in name or name.startswith("@"):
                other.clear()
            if status not in expected or not isinstance(namesakes, dict) or set(namesakes) != other:
                raise ValueError(f"{key}: incomplete or invalid registry screen")
            for registry, result in namesakes.items():
                valid = (result in ("none", "live") if registry != "npm" else
                         result in (404, "placeholder", "unpublished", "empty") or
                         re.fullmatch(r"live:[1-9][0-9]*", str(result)))
                if not valid:
                    raise ValueError(f"{key}: unknown {registry} namesake status {result!r}")
            if eco == "npm" and status == "live" and not releases(row["own"]["versions"], key):
                raise ValueError(f"{key}: live npm screen without releases")
            live_namesakes = {r for r, result in namesakes.items() if str(result).startswith("live")}
            rows[key] = flagged, status, partial, live_namesakes
        if next(screen, None) is not None:
            raise ValueError("extra screen row after the last supported feed row")
    return rows


def check(directory, adjudications, candidate):
    policy, _ = load_ioc_list(candidate)
    pypi_plain = {_pep503(entry.name) for entry in policy.values()
                  if entry.scope is None and not entry.version_evidence.get("PyPI")}
    screen = screened_rows(directory)
    flagged = defaultdict(set, {key: vs.copy() for key, (vs, _, _, _) in screen.items()})
    osv = directory / "osv-missing.json"
    for label, groups in json_object(osv.read_text(encoding="utf-8"), osv).items():
        key = identity(*label.split("|"))
        if not isinstance(groups, list) or not groups:
            raise ValueError(f"{key}: missing OSV groups")
        for group in groups:
            if not isinstance(group, list) or len(group) != 2 or not re.fullmatch(r"MAL-\d+-\d+", group[0]):
                raise ValueError(f"{key}: invalid OSV advisory group")
            versions = releases(group[1], key)
            if not versions:
                raise ValueError(f"{key}: empty OSV release list")
            flagged[key].update(versions)

    decisions = json_object(adjudications.read_text(encoding="utf-8"), adjudications)["decisions"]
    if not isinstance(decisions, list):
        raise ValueError("expected an array of decisions")
    reviewed = {}
    for d in decisions:
        key = identity(d["ecosystem"], d["name"])
        action = d["decision"]
        if key in reviewed or key not in flagged:
            raise ValueError(f"{key}: duplicate decision or no corresponding evidence")
        if (action not in ("hold", "version-records", "package-wide")
                or d["class"] not in ("unclear", "attacker-owned", "compromised-legit")
                or d["confidence"] not in ("low", "medium", "high")
                or not isinstance(d["evidence"], str) or not re.search(r"https?://[^\s)]+", d["evidence"])):
            raise ValueError(f"{key}: invalid decision or missing evidence URL")
        chosen = releases(d["versions"], key)
        excluded = d.get("excluded", {})
        if not isinstance(excluded, dict) or any(
            not isinstance(reason, str) or not reason.strip() for reason in excluded.values()
        ):
            raise ValueError(f"{key}: invalid decision exclusion reason")
        if (chosen.intersection(excluded) or (action == "version-records") != bool(chosen)
                or any(placeholder(v) for v in chosen) or (excluded and action != "version-records")):
            raise ValueError(f"{key}: invalid decision versions or exclusions")
        reviewed[key] = action, keyed_releases(key[0], chosen).keys(), keyed_releases(key[0], excluded).keys()

    held = []
    for (eco, name), reported in sorted(flagged.items()):
        key = eco, name
        action, chosen, excluded = reviewed.get(key, (None, set(), set()))
        _, status, partial, live_namesakes = screen.get(key, (None, None, None, ()))
        needs_decision = eco in ("Go", "Packagist") or (eco == "npm" and status == "live")
        if key in screen and needs_decision and not action:
            raise ValueError(f"{key}: missing adjudication")
        real = keyed_releases(eco, (v for v in reported if not placeholder(v)))
        entry = policy.get(name)
        evidence = entry.version_evidence.get(eco, ()) if entry else ()
        listed = keyed_releases(eco, (v for v, _ in evidence)).keys()
        python_plain = _pep503(name) in pypi_plain
        broad = python_plain if eco == "PyPI" else entry is not None and entry.scope is None and not listed
        if (live_namesakes and entry and entry.scope is None) or ("PyPI" in live_namesakes and python_plain):
            raise ValueError(f"{key}: plain policy entry with live namesakes in {sorted(live_namesakes)}")
        if listed & keyed_releases(eco, (v for v in reported if placeholder(v))).keys():
            raise ValueError(f"{key}: registry placeholder appears as a policy release")
        if action in ("version-records", "hold") and partial == "none" and entry and entry.scope is None:
            raise ValueError(f"{key}: scoped or held decision acquired a package-wide entry")
        if action == "hold":
            published = sorted(real[k] for k in real.keys() & listed)
            if broad or published:
                raise ValueError(f"{key}: candidate publishes a held identity or release {published}")
            held.append(key)
            continue
        if action == "version-records":
            if broad or not chosen <= listed or not excluded <= real.keys() or excluded & listed:
                raise ValueError(f"{key}: candidate disagrees with selected or excluded releases")
            missing = real.keys() - chosen - excluded
        else:
            if action == "package-wide" and not broad:
                raise ValueError(f"{key}: package-wide decision missing from candidate")
            missing = set() if broad else real.keys() - listed
        if missing:
            raise ValueError(f"{key}: unaccounted releases {sorted(real[k] for k in missing)}")
        if not broad and not real:
            held.append(key)
    return held


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence_dir", type=Path)
    parser.add_argument("decisions", type=Path)
    parser.add_argument("candidate_policy", type=Path)
    args = parser.parse_args()
    try:
        for eco, name in check(args.evidence_dir, args.decisions, args.candidate_policy):
            print(f"held\t{eco}\t{name}")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        parser.exit(1, f"refresh preflight failed: {exc}\n")
