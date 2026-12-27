# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml>=6"]
# ///
"""The CI path filter: scripts/ci_changes.py and how .github/workflows/ci.yml uses it.

    uv run --script scripts/test_ci_changes.py
    uv run --script scripts/test_ci_changes.py --workflow OLD.yml   # another ci.yml over the same filter

Each case makes a real pull request or queue entry in a scratch repo and runs the filter on it as CI does. Then it asks
ci.yml which jobs start, by evaluating their `if:`.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_changes  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FILTER = ROOT / "scripts" / "ci_changes.py"
REQUIRED = {"contract gate", "perf gate (python)", "perf gate (ts)"}  # required checks on main
LARGE_VCPU = 8

if sys.argv[1:] and (len(sys.argv) != 3 or sys.argv[1] != "--workflow"):
    sys.exit(__doc__)
JOBS = yaml.safe_load(Path(sys.argv[2] if sys.argv[1:] else ROOT / ".github/workflows/ci.yml").read_text())["jobs"]

failed = []


def check(name, ok, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'} {name}" + ("" if ok else f": {detail}"))
    if not ok:
        failed.append(name)


def vcpu(job):
    return int(re.search(r"-(\d+)vcpu-", job["runs-on"])[1])


def starts(job, event, result, output):
    """Would this job start? Only the operators ci.yml uses are known; anything else is an error here."""
    needs = job.get("needs") or []
    needs = [needs] if isinstance(needs, str) else needs
    if not set(needs) <= {"changes"}:
        raise ValueError(f"needs not understood: {needs}")
    cond = str(job.get("if", "true"))
    # Without a status function in its `if:`, a job starts only when everything it needs succeeded.
    if needs and result != "success" and not re.search(r"\b(?:cancelled|always|failure|success)\(\)", cond):
        return False
    if cond == "true":
        return True
    # A job that does not need `changes` sees nothing of it.
    result, output = (result, output) if needs else ("", "")
    known = {"github.event_name": event, "needs.changes.result": result, "needs.changes.outputs.perf": output}

    def value(m):
        # An output that nobody set is an empty string, as on GitHub. Any other unknown name is an error.
        return repr("" if m[0].startswith("needs.changes.outputs.") and m[0] not in known else known[m[0]])

    expr = re.sub(r"\b(?:github|needs)\.[\w.]+", value, cond)
    expr = expr.replace("!cancelled()", "True").replace("&&", " and ").replace("||", " or ")
    expr = " ".join(expr.split())
    if not re.fullmatch(r"(?:'[\w ]*'|True|and|or|==|!=|[() ])+", expr):
        raise ValueError(f"condition not understood: {cond}")
    return bool(eval(expr, {"__builtins__": {}}))


def started(event, result, output):
    return {j["name"] for j in JOBS.values() if j["name"] in REQUIRED and starts(j, event, result, output)}


class Scratch:
    """A repo with a main branch; `change` commits a pull request to it and merges it the way GitHub does."""

    def __init__(self, tmp):
        self.dir = Path(tempfile.mkdtemp(dir=tmp))
        self.git("init", "-q", "-b", "main")
        self.git("remote", "add", "origin", str(self.dir))
        self.git("config", "uploadpack.allowAnySHA1InWant", "true")
        for f in ("docs/a.md", "docs/deep/er/b.md", "docs/table.json", "sdk/x.py", "README.md"):
            self.write(f, f"{f}\n" * 20)
        self.commit()

    def git(self, *args):
        who = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        return subprocess.run(["git", *who, *args], cwd=self.dir, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, f, text):
        p = self.dir / f
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "x")

    def change(self, edit, main_moves=None):
        self.git("switch", "-q", "-c", "pr")
        edit(self)
        self.commit()
        self.git("switch", "-q", "main")
        if main_moves:
            main_moves(self)
            self.commit()
        self.base = self.git("rev-parse", "HEAD")
        self.git("merge", "-q", "--no-ff", "-m", "merge", "pr")
        return self

    def run(self, event, **env):
        out = self.dir / ".git" / "output"
        out.write_text("")
        base = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_") and k != "QUEUE_BASE"}
        base |= {"GITHUB_EVENT_NAME": event, "GITHUB_SHA": self.git("rev-parse", "HEAD"), "GITHUB_OUTPUT": str(out),
                 "QUEUE_BASE": self.base if event == "merge_group" else ""} | env
        r = subprocess.run([sys.executable, str(FILTER)], cwd=self.dir, env=base, capture_output=True, text=True)
        m = re.fullmatch(r"perf=(\w+)\n", out.read_text())
        return ("success" if r.returncode == 0 else "failure"), m[1] if m else ""


def edits(*files):
    return lambda s: [s.write(f, "changed\n") for f in files]


def main():
    large = {j["name"] for j in JOBS.values() if vcpu(j) >= LARGE_VCPU}
    check("the large jobs are the two perf gates", large == {"perf gate (python)", "perf gate (ts)"}, large)
    check("every required check is a job of ci.yml", {j["name"] for j in JOBS.values()} >= REQUIRED)

    changes = JOBS["changes"]
    asked = {e for e in ("pull_request", "merge_group", "workflow_dispatch") if starts(changes, e, "", "")}
    check("the filter runs for pull requests and the queue", asked == {"pull_request", "merge_group"}, asked)
    step = next((s for s in changes["steps"] if s.get("run", "").strip() == "python3 scripts/ci_changes.py"), {})
    check("ci.yml passes the filter's answer on", step.get("id") and changes.get("outputs") ==
          {"perf": "${{ steps.%s.outputs.perf }}" % step["id"]}, changes.get("outputs"))
    check("ci.yml gives the filter the queue's base",
          step.get("env") == {"QUEUE_BASE": "${{ github.event.merge_group.base_sha }}"}, step.get("env"))
    check("the filter's checkout has the parents of the merge commit",
          any(s.get("with", {}).get("fetch-depth") == 2 for s in changes["steps"]))

    with tempfile.TemporaryDirectory() as tmp:
        for event in ("pull_request", "merge_group"):
            def case(name, edit, want, main_moves=None):
                got = started(event, *Scratch(tmp).change(edit, main_moves).run(event))
                check(f"{event}: {name}", got == want, f"started {sorted(got)}")

            small = REQUIRED - large
            case("OPS-1 docs-only starts no large build, contract gate still runs", edits("docs/a.md", "docs/deep/er/b.md"), small)
            case("a new document", edits("docs/new — dash.md"), small)
            case("a deleted document", lambda s: (s.dir / "docs/a.md").unlink(), small)
            case("a document, while main moved on in code", edits("docs/a.md"), small, main_moves=edits("sdk/x.py"))
            for f in ("sdk/x.py", "docs/table.json", "docs/run.md.py", "README.md", "sdk/ts/README.md", "sdk/docs/a.md",
                      ".github/workflows/ci.yml", "scripts/ci_changes.py", "unknown", "docs/upper.MD"):
                case(f"a document and {f} run everything", edits("docs/a.md", f), REQUIRED)
            case("code renamed to a document runs everything", lambda s: s.git("mv", "sdk/x.py", "docs/x.md"), REQUIRED)
            case("a change of nothing runs everything", lambda s: None, REQUIRED)

        other = Scratch(tmp).change(edits("docs/a.md"))
        check("a queue checkout of another commit runs everything", other.run("merge_group", GITHUB_SHA="0" * 40) == ("success", "run"))
        s = Scratch(tmp).change(edits("docs/a.md"))
        for name, got in (
            ("a checkout that is not this pull request", s.run("pull_request", GITHUB_SHA="0" * 40)),
            ("a queue entry without a base", s.run("merge_group", QUEUE_BASE="")),
            ("a queue base that can't be fetched", s.run("merge_group", QUEUE_BASE="1" * 40)),
            ("an unknown event", s.run("push")),
        ):
            check(f"{name} runs everything", got == ("success", "run"), got)
        s.git("switch", "-q", "pr")
        check("a commit that is no merge runs everything", s.run("pull_request") == ("success", "run"))

        # hide-documents: what a perf gate reads without listing it is gone when it runs.
        s = Scratch(tmp)
        hide = [sys.executable, str(FILTER), "hide-documents"]
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_ACTIONS"}
        r = subprocess.run(hide, cwd=s.dir, env=env, capture_output=True)
        check("hide-documents refuses outside CI", r.returncode != 0 and (s.dir / "docs/a.md").exists())
        r = subprocess.run(hide, cwd=s.dir / "sdk", env=env | {"GITHUB_ACTIONS": "true"}, capture_output=True, text=True)
        left = {f for f in s.git("ls-files").split("\n") if (s.dir / f).exists()}
        check("hide-documents removes the documents and nothing else",
              r.returncode == 0 and left == {"docs/table.json", "sdk/x.py", "README.md"}, f"{left} {r.stderr}")
        r = subprocess.run(hide, cwd=s.dir, env=env | {"GITHUB_ACTIONS": "true"}, capture_output=True)
        check("hide-documents fails when a document is gone already", r.returncode != 0)
        s = Scratch(tmp)
        listing = s.dir / ".git" / "ci_changes.py"  # the filter with one document listed
        text, n = re.subn(r"(?m)^READ_BY_PERF: .*$", 'READ_BY_PERF = frozenset({"docs/a.md"})', FILTER.read_text())
        listing.write_text(text)
        hide_listed = [sys.executable, str(listing), "hide-documents"]
        r = subprocess.run(hide_listed, cwd=s.dir, env=env | {"GITHUB_ACTIONS": "true"}, capture_output=True)
        check("hide-documents keeps a listed document", n == 1 and r.returncode == 0 and (s.dir / "docs/a.md").exists()
              and not (s.dir / "docs/deep/er/b.md").exists())
        s.git("rm", "-q", "-r", "--cached", "docs")
        r = subprocess.run(hide, cwd=s.dir, env=env | {"GITHUB_ACTIONS": "true"}, capture_output=True, text=True)
        check("hide-documents fails when there is nothing to hide", r.returncode != 0 and "proves nothing" in r.stderr, r.stderr)

    check("a listed document runs everything", ci_changes.decide(["docs/a.md"], {"docs/a.md"}) == "run")
    tracked = set(filter(None, subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True, text=True).stdout.split("\0")))
    check("every listed document exists", ci_changes.READ_BY_PERF <= tracked, ci_changes.READ_BY_PERF - tracked)

    # ci.yml: only a clear `skip` skips, and a gated job proves that it reads no unlisted document.
    for result, output in (("failure", ""), ("cancelled", ""), ("skipped", ""), ("success", ""), ("success", "run"), ("failure", "skip")):
        got = started("pull_request", result, output)
        check(f"filter {result} with output {output!r} runs everything", got == REQUIRED, f"started {sorted(got)}")
    check("a run by hand runs everything", started("workflow_dispatch", "skipped", "") == REQUIRED)
    for j in JOBS.values():
        if j["name"] in REQUIRED and "if" in j:
            runs = [s.get("run", "") for s in j["steps"]]
            first = next(r for r in runs if r)
            check(f"{j['name']} hides the documents before anything else", first.strip() == "python3 scripts/ci_changes.py hide-documents", first)

    print(f"{len(failed)} failed" if failed else "all passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
