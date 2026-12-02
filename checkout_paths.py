"""Check committed path spellings in a clone created by coldclone fetch."""

import subprocess
import sys
import unicodedata


MAX_PATH_BYTES = 32 * 1024 * 1024
MAX_PATHS = 500_000


def check_checkout(repo, *, allow_empty=False):
    git = ["git", "-C", str(repo)]
    # -t also lists directories, including a directory whose children all have
    # distinct names from those of its alias. -z preserves the original bytes.
    with subprocess.Popen(git + ["ls-tree", "-rtz", "--name-only", "HEAD"],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as tree:
        paths = tree.stdout.read(MAX_PATH_BYTES + 1)
        tree.stdout.close()
        if len(paths) > MAX_PATH_BYTES or paths.count(b"\0") > MAX_PATHS:
            return "committed path listing exceeds the checkout safety limit"
        if tree.wait():
            # A fresh empty clone has an unborn branch and no refs. A remote
            # with commits and a missing default branch needs an explicit --ref.
            if (allow_empty and not paths
                    and subprocess.run(git + ["symbolic-ref", "-q", "HEAD"],
                                       stdout=subprocess.DEVNULL).returncode == 0
                    and subprocess.run(git + ["show-ref", "--head", "--quiet"]).returncode == 1):
                return None
            return "could not read the selected Git tree (check the remote HEAD or select --ref)"

    seen = {}
    for raw in paths.split(b"\0"):
        if raw:
            path = raw.decode("utf-8", "surrogateescape")
            key = unicodedata.normalize("NFC", unicodedata.normalize("NFC", path).casefold())
            previous = seen.setdefault(key, path)
            if path != previous:
                return f"committed path collision: {ascii(previous)} and {ascii(path)}"
    return None


if __name__ == "__main__":
    problem = check_checkout(sys.argv[1], allow_empty=sys.argv[2:] == ["--allow-empty"])
    if problem:
        print(f"coldclone: REFUSE: {problem} in {ascii(sys.argv[1])}", file=sys.stderr)
        sys.exit(2)
