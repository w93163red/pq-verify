"""Fetch pinned upstream sources listed in sources.json. Safe to rerun.

usage: python3 -I fetch/sources.py [--list] [NAME ...]

Each source is fetched at its pinned commit with a shallow, blob-filtered clone
and a sparse checkout, into $PQ_VERIFY_SOURCES/<name> (default: ~/.cache/pq-verify/sources/<name>).
No name fetches everything. Only git runs; nothing inside a fetched tree is
executed. Prints one line per source: name, commit, files checked out.
"""
import json
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
MANIFEST = json.loads((HERE / "sources.json").read_text())
DEST = pathlib.Path(os.environ.get("PQ_VERIFY_SOURCES") or pathlib.Path(os.environ.get("PQ_VERIFY_CACHE") or pathlib.Path.home() / ".cache" / "pq-verify") / "sources")


def git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def fetch(src):
    d = DEST / src["name"]
    if not (d / ".git").exists():
        d.mkdir(parents=True, exist_ok=True)
        git("init", "-q", cwd=d)
        git("remote", "add", "origin", src["url"], cwd=d)
        git("config", "remote.origin.promisor", "true", cwd=d)
        git("config", "remote.origin.partialclonefilter", "blob:none", cwd=d)
    if src.get("full"):
        git("sparse-checkout", "disable", cwd=d)
    else:
        patterns = src.get("only") or MANIFEST["default_sparse"] + src.get("extra", [])
        git("sparse-checkout", "set", "--no-cone", *patterns, cwd=d)
    have = subprocess.run(["git", "cat-file", "-e", src["sha"] + "^{commit}"], cwd=d, capture_output=True)
    if have.returncode != 0:
        git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", src["sha"], cwd=d)
    git("checkout", "-q", "--detach", src["sha"], cwd=d)
    head = git("rev-parse", "HEAD", cwd=d)
    if head != src["sha"]:
        raise SystemExit(f"{src['name']}: HEAD {head} is not the pinned {src['sha']}")
    files = sum(1 for line in git("ls-files", "-t", cwd=d).splitlines() if line.startswith("H "))
    return f"{src['name']}\t{head}\t{files} files\t{d}"


def main(argv):
    if "--list" in argv:
        for s in MANIFEST["sources"]:
            print(f"{s['name']}\t{s['url']}\t{s['sha']}")
        return 0
    known = {s["name"]: s for s in MANIFEST["sources"]}
    unknown = [n for n in argv if n not in known]
    if unknown:
        raise SystemExit(f"unknown source(s): {unknown}; see --list")
    for s in [known[n] for n in argv] if argv else MANIFEST["sources"]:
        print(fetch(s), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
