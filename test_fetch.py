"""Exercise checkout verification using inert commits, including names the host FS merges."""

import json
import os
from pathlib import Path
import subprocess

import pytest

import checkout_paths

WRAPPER = Path(__file__).with_name("coldclone.sh")


@pytest.fixture(autouse=True)
def isolate_git(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("COLDCLONE_SCRATCH", str(tmp_path / "scratch"))
    monkeypatch.setenv("COLDCLONE_STATE", str(tmp_path / "state"))


def git(repo, *args, data=None):
    return subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True,
                          check=True).stdout.strip()


def origin(tmp, name="origin"):
    repo = tmp / (name + ".git")
    repo.mkdir()
    git(repo, "init", "--bare", "-b", "main")
    return repo


def commit(repo, files, branch="main", gitlink=None):
    # fast-import lets both spellings exist in Git independently of the host.
    batch = f"commit refs/heads/{branch}\ncommitter Test <t@example.test> 1 +0000\ndata 4\ntest\n".encode()
    for path, contents in files.items():
        name = json.dumps(path, ensure_ascii=False).encode()
        batch += b"M 100644 inline " + name + b"\ndata %d\n" % len(contents) + contents + b"\n"
    if gitlink:
        batch += b"M 160000 " + gitlink + b" notes\n"
    git(repo, "-c", "core.ignorecase=false", "fast-import", "--quiet", data=batch + b"\n")
    return git(repo, "rev-parse", branch)


def wrapper(repo, *args, prep=False):
    return subprocess.run([str(WRAPPER), "prep" if prep else "fetch", str(repo), *args],
                          text=True, capture_output=True)


@pytest.mark.parametrize("paths,aliases", [
    (("Docs/a.txt", "docs/b.txt"), ("Docs", "docs")),
    (("Report", "report/summary"), ("Report", "report")),
    (("notes/É.TXT", "notes/e\u0301.txt"), ("notes/É.TXT", "notes/e\u0301.txt")),
    (("Straße\n", "STRASSE\n"), ("Straße\n", "STRASSE\n")),
])
def test_colliding_paths_halt(tmp_path, paths, aliases):
    repo = origin(tmp_path)
    commit(repo, {p: b"inert" for p in paths})
    for prep in (False, True):
        result = wrapper(repo, prep=prep)
        assert result.returncode == 2 and "committed path collision" in result.stderr
        assert all(ascii(p) in result.stderr for p in aliases)
        assert "REPO_DIR=" not in result.stdout and not (tmp_path / "scratch/origin").exists()


@pytest.mark.parametrize("kind", ["branch", "tag", "commit"])
def test_selected_ref_only_and_branch_tracking(tmp_path, kind):
    repo = origin(tmp_path)
    commit(repo, {"Docs": b"wanted", "docs": b"different"})
    tip = commit(repo, {"Docs": b"wanted", "nested/docs": b"clean sibling"}, "feature")
    git(repo, "tag", "release", tip)
    ref = {"branch": "feature", "tag": "release", "commit": tip.decode()}[kind]
    result = wrapper(repo, "--ref", ref)
    dest = tmp_path / "scratch/origin"
    assert result.returncode == 0 and f"REPO_DIR={dest}" in result.stdout
    assert git(dest, "rev-parse", "HEAD") == tip
    if kind == "branch":
        assert git(dest, "symbolic-ref", "--short", "HEAD") == b"feature"
    assert (dest / "Docs").read_bytes() == b"wanted"
    assert (dest / "nested/docs").read_bytes() == b"clean sibling"


def test_requested_ref_collision(tmp_path):
    repo = origin(tmp_path)
    commit(repo, {"Readme": b"clean"})
    commit(repo, {"docs/A": b"a", "docs/a": b"b"}, "feature")
    result = wrapper(repo, "--ref", "feature", prep=True)
    assert result.returncode == 2 and "committed path collision" in result.stderr
    assert not (tmp_path / "scratch/origin").exists()


def test_empty_unborn_and_missing_default(tmp_path):
    empty = origin(tmp_path, "empty")
    assert wrapper(empty).returncode == 0
    repo = origin(tmp_path)
    commit(repo, {"not-a-ref": b"ordinary file"}, "feature")
    assert wrapper(repo).returncode == 2
    assert wrapper(repo, "--ref", "not-a-ref").returncode == 1
    assert wrapper(repo, "--ref", "feature").returncode == 0


def test_preserves_existing_destination(tmp_path):
    repo = origin(tmp_path)
    existing = tmp_path / "scratch/origin/important"
    existing.parent.mkdir(parents=True)
    existing.write_text("operator owned")
    assert wrapper(repo).returncode == 1
    assert existing.read_text() == "operator owned"


def test_path_listing_bounds(tmp_path, monkeypatch):
    repo = origin(tmp_path)
    commit(repo, {"a": b"", "b": b""})
    for limit in ("MAX_PATH_BYTES", "MAX_PATHS"):
        with monkeypatch.context() as patch:
            patch.setattr(checkout_paths, limit, 1)
            assert "exceeds" in checkout_paths.check_checkout(repo)


@pytest.mark.parametrize("failure", ["child-update", "nested-collision", ""])
def test_pinned_submodule_gate(tmp_path, monkeypatch, failure):
    repo = origin(tmp_path, "root")
    child = origin(tmp_path, "child")
    leaf = origin(tmp_path, "leaf")
    files = {"Readme": b"inert"}
    if failure == "nested-collision":
        files["readme"] = b"more notes"
    tip = commit(leaf, files)
    for parent, target in ((child, "leaf"), (repo, "child")):
        modules = f'[submodule "notes"]\n path = notes\n url = fixture:{target}.git\n'.encode()
        tip = commit(parent, {".gitmodules": modules}, gitlink=tip)
    # Host-owned SSH fixture serves just these two local Git object stores.
    ssh = tmp_path / "ssh"
    ssh.write_text('#!/bin/sh\ncase "$*" in\n'
                   ' *leaf.git*) exec git upload-pack "$FIXTURE_DIR/leaf.git" ;;\n'
                   ' *child.git*) exec git upload-pack "$FIXTURE_DIR/child.git" ;;\n'
                   ' *) exit 1 ;;\nesac\n')
    ssh.chmod(0o700)
    monkeypatch.setenv("GIT_SSH_VARIANT", "ssh")
    monkeypatch.setenv("GIT_SSH", str(ssh))
    monkeypatch.setenv("FIXTURE_DIR", str(tmp_path / "missing" if failure == "child-update" else tmp_path))
    result = wrapper(repo, "--submodules", prep=bool(failure))
    dest = tmp_path / "scratch/root"
    if failure:
        assert result.returncode == 2 and "REPO_DIR=" not in result.stdout
        assert not dest.exists()
        if failure == "nested-collision":
            assert "'Readme'" in result.stderr and "'readme'" in result.stderr
    else:
        assert result.returncode == 0 and (dest / "notes/notes/Readme").is_file()
        assert git(dest / "notes/notes", "config", "core.symlinks") == b"false"
