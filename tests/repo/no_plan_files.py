#!/usr/bin/env python3
"""Refuse planning files in this repo: plans, decision logs and progress logs are kept elsewhere.

  python3 tests/repo/no_plan_files.py               # exit 1 and name the files if a tracked file is one
  python3 tests/repo/no_plan_files.py --self-test   # each kind of file is refused, ordinary files are not

What a user of the packages needs to know belongs in `docs/`, written for them.
"""
import os
import re
import subprocess
import sys
import tempfile

PLANNING = re.compile(
    r"^((docs/)?(external-)?plans(-archive)?/|docs/exec-plans/|docs/history/)"
    r"|(^|/)(PROGRESS|ASSUMPTIONS|DEFERRED|CHARTER|HANDOFF[^/]*|DECISIONS)\.md$")
SKIP = re.compile(r"(^|/)(node_modules|target|\.git|\.next|\.venv)/")

REFUSED = ["plans/new.md", "plans/archive/old.md", "docs/plans/new.md", "docs/plans-archive/a.md", "external-plans/a.md",
           "docs/exec-plans/a.md", "docs/history/a/b.json", "docs/history/with — dash.md", "DECISIONS.md",
           "sdk/ts/DECISIONS.md", "PROGRESS.md", "sdk/python/PROGRESS.md", "ASSUMPTIONS.md", "DEFERRED.md",
           "CHARTER.md", "HANDOFF-x.md"]
ALLOWED = ["README.md", "docs/design-notes.md", "docs/spec/branchpoint-v1.md", "src/plans.py", "docs/decisions-api.md",
           "sdk/ts/node_modules/x/DECISIONS.md"]


def planning_files(root):
    # The whole repo, also when started in a subfolder.
    top = subprocess.run(["git", "-C", root, "rev-parse", "--show-toplevel"], check=True, capture_output=True,
                         text=True).stdout.removesuffix("\n")
    out = subprocess.run(["git", "-C", top, "ls-files", "-z"], check=True, capture_output=True).stdout.decode()
    files = [f for f in out.split("\0") if f]
    if not files:
        sys.exit("error: no tracked files found, so nothing was checked")
    return [f for f in files if PLANNING.search(f) and not SKIP.search(f)]


def check(root):
    bad = planning_files(root)
    for f in bad:
        print(f"::error::{f}: planning files (plans, decision, progress and similar logs) are not kept in this repo. "
              "Put what users need in docs/ and remove the file.")
    return 1 if bad else 0


def self_test():
    """Run this script as CI does, on a scratch repo: clean first, then with one planning file at a time."""
    def git(*a):
        subprocess.run(["git", "-C", root, *a], check=True, capture_output=True)

    def add(f):
        os.makedirs(os.path.dirname(os.path.join(root, f)), exist_ok=True)
        with open(os.path.join(root, f), "w") as o:
            o.write("x\n")
        git("add", "-f", "--", f)

    def run(folder=""):
        return subprocess.run([sys.executable, os.path.abspath(__file__)], cwd=os.path.join(root, folder), capture_output=True, text=True)

    failed = []
    with tempfile.TemporaryDirectory() as root:
        git("init", "-q")
        for f in ALLOWED:
            add(f)
        r = run()
        if r.returncode != 0:
            failed.append(f"ordinary files refused: {r.stdout}{r.stderr}")
        for f in REFUSED:
            add(f)
            for folder in ("", "docs"):
                r = run(folder)
                if r.returncode != 1 or f"::error::{f}:" not in r.stdout:
                    failed.append(f"not refused from /{folder}: {f} (exit {r.returncode}) {r.stderr}")
            git("rm", "-q", "-f", "--", f)
    print(*failed or [f"self-test: {len(REFUSED)} planning files refused, {len(ALLOWED)} ordinary files accepted"], sep="\n")
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--self-test"]):
        sys.exit(__doc__)
    sys.exit(self_test() if sys.argv[1:] else check(os.getcwd()))
