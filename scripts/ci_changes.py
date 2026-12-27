#!/usr/bin/env python3
"""Which CI jobs a change can leave out. Today: the two 8-vCPU perf gates, when only documents changed.

  python3 scripts/ci_changes.py                  # in CI: prints `perf=skip` or `perf=run` for this pull request or queue entry
  python3 scripts/ci_changes.py hide-documents   # in CI: removes every document a skipped job was skipped for

A document is `docs/**/*.md`. Anything else, an empty list and any error give `perf=run`: this never guesses.
`contract gate` runs on every change, so a test there may read any document. A document that a perf gate reads belongs in
READ_BY_PERF. The perf gates run `hide-documents` first, so one that reads a document missing from the list fails in the
pull request that adds the read (that one changes code, so the perf gates run).
Test: scripts/test_ci_changes.py.
"""
import os
import re
import subprocess
import sys

# Documents that a perf gate reads: a change to one of them runs the perf gates. None does today.
READ_BY_PERF: frozenset[str] = frozenset()

DOCUMENT = re.compile(r"docs/(?:[^/]+/)*[^/]+\.md", re.DOTALL)


def perf_can_skip(path, read=READ_BY_PERF):
    return DOCUMENT.fullmatch(path) is not None and path not in read


def decide(files, read=READ_BY_PERF):
    return "skip" if files and all(perf_can_skip(f, read) for f in files) else "run"


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout.decode("utf-8", "surrogateescape")


def changed_files(env):
    """Both sides of a rename are listed (--no-renames): code that becomes a document is still a change of code."""
    head = git("rev-parse", "HEAD").strip()
    if head != env["GITHUB_SHA"]:
        raise ValueError(f"the checkout is {head}, not the commit of this run")
    if env["GITHUB_EVENT_NAME"] == "pull_request":
        # The checkout is GitHub's merge of the pull request into its base, so the first parent is exactly that base.
        parents = git("rev-list", "--parents", "-n", "1", "HEAD").split()[1:]
        if len(parents) != 2:
            raise ValueError(f"{head} is not the merge commit of this pull request")
        base = parents[0]
    elif env["GITHUB_EVENT_NAME"] == "merge_group":
        base = env["QUEUE_BASE"]
        if not re.fullmatch(r"[0-9a-f]{40}", base):
            raise ValueError("the queue entry has no base commit")
        git("fetch", "--no-tags", "--depth=1", "origin", base)
    else:
        raise ValueError(f"no filter for {env['GITHUB_EVENT_NAME']}")
    return [f for f in git("diff", "--no-renames", "--name-only", "-z", base, head).split("\0") if f]


def main():
    try:
        files = changed_files(os.environ)
        for f in files:
            print(ascii(f))
        result = decide(files)
    except Exception as e:  # whatever went wrong, the full set runs
        print(f"::warning::could not tell what changed, so everything runs: {e!r}")
        result = "run"
    print(f"perf={result}")
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            out.write(f"perf={result}\n")


def hide_documents():
    if os.environ.get("GITHUB_ACTIONS") != "true":
        sys.exit("hide-documents deletes files; it only runs in CI")
    os.chdir(git("rev-parse", "--show-toplevel").removesuffix("\n"))
    hidden = [f for f in git("ls-files", "-z").split("\0") if perf_can_skip(f)]
    if not hidden:
        sys.exit("::error::no document found to hide, so this check proves nothing")
    for f in hidden:
        os.remove(f)
    print(f"{len(hidden)} documents hidden: a test that reads one must list it in READ_BY_PERF (scripts/ci_changes.py)")


if __name__ == "__main__":
    if sys.argv[1:] == ["hide-documents"]:
        hide_documents()
    elif not sys.argv[1:]:
        main()
    else:
        sys.exit(__doc__)
