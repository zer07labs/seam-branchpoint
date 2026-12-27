# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml>=6"]
# ///
"""Every key in our workflows stands only where it is listed here, with exactly the rights it needs.

    uv run --script scripts/test_bot_tokens.py

The rules run over all workflow files, so a new token, or a new use of a key that writes, fails here until it is in the
lists below. Offline: it reads files and asks GitHub nothing.
"""

import copy
import os
import re
import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
MINT = "actions/create-github-app-token"
PINNED = re.compile(r"@[0-9a-f]{40}$")
REPO = re.compile(r"[A-Za-z0-9._-]+")
APP, BOT_KEY, CLOUDSMITH = "SEAM_BOT_APP_ID", "SEAM_BOT_PRIVATE_KEY", "CLOUDSMITH_PUBLISH_API_KEY"

# The job's own token: its rights are the `permissions` of the workflow. Every other name counts as a key that writes.
READ = {"GITHUB_TOKEN"}

# Each token our workflows make: its repos, its exact rights, and the steps that run after it.
TOKENS = {
    # contents: write is the smallest right GitHub accepts for repository_dispatch.
    "golden-dispatch.yml notify-hub": ("seam", {"contents": "write"}, ["Ask the hub to re-run the cross-repo gate"]),
}

# Each job that holds a key that writes: which keys, in which steps.
WRITERS = {
    "golden-dispatch.yml notify-hub": {
        "Gate on the org bot App": {APP},
        "Mint a dispatch token from the org bot App": {APP, BOT_KEY},
    },
    "release.yml publish": {
        "Python - refuse a version that exists": {CLOUDSMITH},
        "npm - refuse a version that exists": {CLOUDSMITH},
        "Python - upload": {CLOUDSMITH},
        "npm - upload": {CLOUDSMITH},
        "Fetch the releases back": {CLOUDSMITH},
    },
}

# Every step of the job that uploads, in order: whatever runs there runs beside the key.
PUBLISH = [
    "Refuse a commit that is no longer the head of main",
    "actions/checkout",
    "astral-sh/setup-uv",
    "actions/setup-node",
    "actions/download-artifact",
    "The built files are this package in this version",
    "Install twine",
    "Python - refuse a version that exists",
    "npm - refuse a version that exists",
    "Python - upload",
    "npm - upload",
    "Fetch the releases back",
    "actions/upload-artifact",
]

# The environment that gives each of these jobs its keys.
ENVIRONMENTS = {"golden-dispatch.yml notify-hub": "bot", "release.yml publish": "cloudsmith"}

# What starts a workflow in which a job holds a key that writes.
TRIGGERS = {
    "golden-dispatch.yml": {"push": {"branches": ["main"]}, "workflow_dispatch": None},
    "release.yml": {"workflow_dispatch": None},
}

# The actions that a job with such a key, and every job it needs, may use, with the only inputs they may get. ANY: any
# value; another value here is the one that must be set.
ANY = object()
ACTIONS = {
    "actions/checkout": {},  # no inputs: the commit of this run
    MINT: {"app-id": ANY, "private-key": ANY, "repositories": ANY},  # and permission-*
    "actions/upload-artifact": {"name": ANY, "path": ANY, "if-no-files-found": ANY, "retention-days": ANY},
    "actions/download-artifact": {"name": ANY, "path": ANY},  # no run-id: an artifact of this run
    "actions/setup-node": {"node-version": ANY, "package-manager-cache": False},
    "astral-sh/setup-uv": {"enable-cache": False},
}

# GitHub reads names in expressions, and the inputs of an action, without regard to case.
SECRET = re.compile(r"\bsecrets\s*(?:\.\s*([A-Za-z0-9_-]+)|\[\s*(['\"])([A-Za-z0-9_-]+)\2\s*\])", re.I)
# `secrets` left in an expression once the plain names are out, such as toJSON(secrets) or secrets[x], can be any key.
WHOLE = re.compile(r"\$\{\{.*\bsecrets\b", re.I | re.S)
# Whether the key is there, and nothing of it.
IS_SET = re.compile(r"\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*!=\s*''\s*\}\}", re.I)
EVERY = "EVERY SECRET"


def load():
    files = {p.name: yaml.safe_load(p.read_text()) for p in sorted((ROOT / ".github/workflows").glob("*.y*ml"))}
    # An action of our own can make a token too.
    for p in sorted((ROOT / ".github").glob("actions/**/action.y*ml")):
        steps = (yaml.safe_load(p.read_text()).get("runs") or {}).get("steps", [])
        files[str(p.relative_to(ROOT))] = {"permissions": {}, "jobs": {"action": {"steps": steps}}}
    return files


def jobs(files):
    return [(file, doc, name, job) for file, doc in files.items() for name, job in doc["jobs"].items()]


def names(node):
    """The secrets named anywhere under `node`."""
    if isinstance(node, dict):
        return set().union(*(names(k) | names(v) for k, v in node.items()))
    if isinstance(node, list):
        return set().union(*map(names, node))
    if not isinstance(node, str):
        return set()
    text = IS_SET.sub("", node)
    found = {(m[1] or m[3]).upper() for m in SECRET.finditer(text)}
    return found | ({EVERY} if WHOLE.search(SECRET.sub("", text)) else set())


def without(node, *keys):
    return {k: v for k, v in node.items() if k not in keys}


def inputs_of(step):
    return {k.lower(): v for k, v in (step.get("with") or {}).items()}


def action(step):
    return step.get("uses", "").lower().split("@")[0]


def rights(step):
    return {k.removeprefix("permission-").replace("-", "_"): v for k, v in inputs_of(step).items() if k.startswith("permission-")}


def repos(step):
    """The repos a token names, or none when one is not plain text: an empty list means every repo of the owner."""
    listed = [r.strip() for r in re.split(r"[,\n]", str(inputs_of(step).get("repositories") or "")) if r.strip()]
    return listed if all(REPO.fullmatch(r) for r in listed) else []


def label(step, number, seen=()):
    """The step's name; with its number when an earlier step has the same one, so that neither hides the other."""
    name = step.get("name") or f"step {number}"
    return f"{name} (step {number})" if name in seen else name


def tokens(files):
    """Every token step, in the form of TOKENS."""
    found = []
    for file, _, name, job in jobs(files):
        steps = job.get("steps", [])
        for i, step in enumerate(steps):
            if action(step) == MINT:
                after = [label(s, n) for n, s in enumerate(steps[i + 1 :], i + 2)]
                found.append((f"{file} {name}", (",".join(repos(step)), rights(step), after)))
    return found


def writers(files):
    """Every use of a key that writes, in the form of WRITERS."""
    held = {}
    for file, _, name, job in jobs(files):
        places = [(job["uses"], names(job.get("secrets")))] if job.get("uses") else []
        for number, step in enumerate(job.get("steps", []), 1):
            places.append((label(step, number, [p for p, _ in places]), names(step)))
        for place, keys in places:
            if keys - READ:
                held.setdefault(f"{file} {name}", {})[place] = keys - READ
    return held


def token_writes(doc, job):
    """Whether the job's own token may write. Without `permissions` the setting of the repo decides, so that counts too."""
    p = job.get("permissions", doc.get("permissions"))
    return p is None or (p != "read-all" if isinstance(p, str) else "write" in p.values())


def triggers(files):
    """What starts each workflow in which a job holds a key that writes or its own token may write, in the form of TRIGGERS."""
    started = {}
    for file in {where.split()[0] for where in writers(files)} | {f for f, doc, _, job in jobs(files) if token_writes(doc, job)}:
        on = files[file].get(True, files[file].get("on"))  # YAML 1.1 reads the key `on` as true, and "on" as text
        on = on if isinstance(on, dict) else dict.fromkeys([on] if isinstance(on, str) else on or [])
        started[file] = {k: None if k == "workflow_dispatch" else v for k, v in on.items()}
    return started


def key_faults(files):
    """A key that reaches more than the step that uses it, or a token that asks for more than it says."""
    found = []
    for file, doc in files.items():
        if names(without(doc, "jobs")):
            found.append(f"{file}: a key at the top reaches every job; name it in the step that uses it")
    for file, _, name, job in jobs(files):
        where = f"{file} {name}"
        if job.get("secrets"):
            found.append(f"{where}: hands keys to another workflow")
        if names(without(job, "steps", "secrets")):
            found.append(f"{where}: a key on the job reaches every step; name it in the step that uses it")
        for number, step in enumerate(job.get("steps", []), 1):
            at, inputs = f"{where}, {label(step, number)}", inputs_of(step)
            if action(step) != MINT:
                if BOT_KEY in names(step):
                    found.append(f"{at}: the bot's key goes only into {MINT}")
                if step.get("uses") and names(step):
                    found.append(f"{at}: hands a key to an action")
                elif names(without(step, "env")):
                    found.append(f"{at}: a key stands in the command; name it in the env of the step")
                continue
            if BOT_KEY in names(without(step, "with")) | names(without(inputs, "private-key")):
                found.append(f"{at}: the bot's key goes only into private-key")
            if not PINNED.search(step["uses"]):
                found.append(f"{at}: the token action is not pinned to a commit")
            if not repos(step):
                found.append(f"{at}: the token names no repos")
            if not rights(step):
                found.append(f"{at}: the token names no permission-*, so it gets all the App has")
            elif not all(v in ("read", "write") for v in rights(step).values()):
                found.append(f"{at}: a permission is neither read nor write")
    return found


def source_faults(files):
    """What a job with a key that writes, or a job it needs, takes from anywhere but this commit and its own run."""
    found, held = [], writers(files)
    for file, doc in files.items():
        todo = [n for n, job in doc["jobs"].items() if f"{file} {n}" in held or token_writes(doc, job)]
        seen = set()
        while todo:
            name = todo.pop()
            if name in seen:
                continue
            seen.add(name)
            job = doc["jobs"][name]
            if job.get("uses"):
                found.append(f"{file} {name}: runs another workflow ({job['uses']})")
            needs = job.get("needs", [])
            todo += [needs] if isinstance(needs, str) else needs
            for number, step in enumerate(job.get("steps", []), 1):
                if not step.get("uses"):
                    continue
                at = f"{file} {name}, {label(step, number)}: {step['uses']}"
                if not PINNED.search(step["uses"]):
                    found.append(f"{at} is not pinned to a commit")
                if action(step) not in ACTIONS:
                    found.append(f"{at} is not in ACTIONS")
                    continue
                given, allowed = inputs_of(step), ACTIONS[action(step)]
                if action(step) == MINT:
                    given = {k: v for k, v in given.items() if not k.startswith("permission-")}
                found += [f"{at} gets `{key}`, which is not in ACTIONS" for key in given if key not in allowed]
                found += [f"{at} needs `{key}: {str(value).lower()}`" for key, value in allowed.items()
                          if value is not ANY and given.get(key) is not value]
    return found


class OurWorkflows(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.files = load()

    def test_each_key_reaches_only_its_step(self):
        self.assertEqual(key_faults(self.files), [])

    def test_each_token_has_exactly_its_repos_and_rights(self):
        self.assertEqual(tokens(self.files), list(TOKENS.items()))

    def test_each_key_that_writes_stands_only_where_it_is_listed(self):
        self.assertEqual(writers(self.files), WRITERS)

    def test_each_job_with_a_key_takes_it_from_its_environment_and_no_other_job_names_one(self):
        self.assertEqual({f"{file} {name}": job["environment"] for file, _, name, job in jobs(self.files) if "environment" in job},
                         ENVIRONMENTS)
        self.assertEqual(ENVIRONMENTS.keys(), WRITERS.keys())

    def test_jobs_with_a_key_take_only_the_listed_actions_and_no_cache(self):
        self.assertEqual(source_faults(self.files), [])

    def test_no_job_has_a_token_of_its_own_that_writes(self):
        self.assertEqual([f"{file} {name}" for file, doc, name, job in jobs(self.files) if token_writes(doc, job)], [])

    def test_no_pull_request_starts_a_job_with_a_key(self):
        self.assertEqual(triggers(self.files), TRIGGERS)

    def test_publish_waits_for_guard_and_runs_only_the_listed_steps(self):
        publish = self.files["release.yml"]["jobs"]["publish"]
        self.assertEqual(publish["needs"], ["guard", "build"])
        self.assertNotIn("if", publish)  # always() would run it after a guard that refused
        self.assertEqual([step.get("name") or action(step) for step in publish["steps"]], PUBLISH)

    def test_no_push_cancels_the_golden_dispatch_of_another(self):
        """Each run looks only at its own push. A concurrency group keeps one waiting run and cancels the others."""
        doc = self.files["golden-dispatch.yml"]
        self.assertEqual([n for n in (doc, *doc["jobs"].values()) if "concurrency" in n], [])

    def test_golden_dispatch_fails_without_its_key(self):
        """Without the key nobody would tell the hub, and a green run would hide that."""
        job = self.files["golden-dispatch.yml"]["jobs"]["notify-hub"]
        self.assertNotIn("if", job)
        self.assertFalse([n for n in (job, *job["steps"]) if "continue-on-error" in n])
        gate = next(s for s in job["steps"] if s.get("name") == "Gate on the org bot App")
        self.assertNotIn("if", gate)
        self.assertEqual(gate["env"].get("KEY_IS_SET"), "${{ secrets.SEAM_BOT_PRIVATE_KEY != '' }}")
        for app, key, passes in (("1", "true", True), ("", "true", False), ("1", "false", False), ("", "false", False)):
            with self.subTest(app=app, key=key):
                run = subprocess.run(["bash", "-e", "-c", gate["run"]], capture_output=True, text=True,
                                     env={"PATH": os.environ["PATH"], "APP_ID": app, "KEY_IS_SET": key})
                self.assertEqual((run.returncode == 0, "::error" in run.stdout), (passes, not passes))


class TheRules(unittest.TestCase):
    """Each rule finds what it is for."""

    def one(self, faults, words):
        self.assertEqual([words in line for line in faults], [True], faults)

    def test_a_token_that_forgets_one_is_found(self):
        good = {"uses": f"{MINT}@{'a' * 40}", "with": {
            "app-id": "1", "private-key": "${{ secrets.SEAM_BOT_PRIVATE_KEY }}", "repositories": "seam", "permission-contents": "read"}}

        def check(change):
            step = copy.deepcopy(good)
            change(step)
            return key_faults({"new.yml": {"jobs": {"j": {"steps": [step]}}}})

        self.assertEqual(check(lambda s: None), [])
        for words, change in {
            "names no permission": lambda s: s["with"].pop("permission-contents"),
            "names no repos": lambda s: s["with"].pop("repositories"),
            "token names no repos": lambda s: s["with"].update(repositories="${{ vars.REPOS }}"),
            "not pinned": lambda s: s.update(uses=f"{MINT}@v3"),
            "neither read nor write": lambda s: s["with"].update({"permission-contents": ""}),
            "only into private-key": lambda s: s.update(env={"K": "${{ secrets.SEAM_BOT_PRIVATE_KEY }}"}),
        }.items():
            with self.subTest(words):
                self.one(check(change), words)

    def test_a_key_outside_its_step_is_found(self):
        key, bot = {"T": "Bearer ${{ secrets.NEW }}"}, {"K": "${{ secrets['seam_bot_private_key'] }}"}
        for words, doc in {
            "at the top": {"env": key, "jobs": {}},
            "on the job": {"jobs": {"j": {"env": key}}},
            "goes only into": {"jobs": {"j": {"steps": [{"run": "x", "env": bot}]}}},
            "to an action": {"jobs": {"j": {"steps": [{"uses": "a/b@v1", "with": key}]}}},
            "in the command": {"jobs": {"j": {"steps": [{"run": "up ${{ secrets.NEW }}"}]}}},
            "another workflow": {"jobs": {"j": {"uses": "a/b/.github/workflows/c.yml@v1", "secrets": "inherit"}}},
        }.items():
            with self.subTest(words):
                self.one(key_faults({"new.yml": doc}), words)

    def test_a_new_use_of_a_key_is_seen(self):
        for run, keys in {
            "echo ${{ SECRETS.new_key }}": {"NEW_KEY"},
            "echo '${{ toJSON(secrets) }}'": {EVERY},
            "echo ${{ secrets[matrix.k] }}": {EVERY},
            "echo ${{ secrets['' || 'NEW_KEY'] }}": {EVERY},
            "echo ${{ secrets.NEW_KEY != '' && secrets.NEW_KEY }}": {"NEW_KEY"},
            "echo ${{ secrets.GITHUB_TOKEN }}": None,
            "echo ${{ secrets.NEW_KEY != '' }}": None,
        }.items():
            with self.subTest(run):
                self.assertEqual(writers({"n.yml": {"jobs": {"j": {"steps": [{"run": run}]}}}}),
                                 {"n.yml j": {"step 1": keys}} if keys else {})

    def test_two_steps_with_one_name_are_both_seen(self):
        steps = [{"name": "up", "run": "echo ${{ secrets.ONE }}"}, {"name": "up", "run": "echo ${{ secrets.TWO }}"}]
        self.assertEqual(writers({"n.yml": {"jobs": {"j": {"steps": steps}}}}), {"n.yml j": {"up": {"ONE"}, "up (step 2)": {"TWO"}}})

    def test_another_source_is_found_in_the_job_and_in_what_it_needs(self):
        sha = "a" * 40
        holder = {"needs": "build", "steps": [{"run": "echo ${{ secrets.NEW }}"}]}
        for words, step in {
            "not in ACTIONS": {"uses": f"useblacksmith/checkout@{sha}"},
            "is not in ACTIONS": {"uses": f"actions/cache@{sha}"},
            "not pinned": {"uses": "actions/checkout@v5"},
            "enable-cache: false": {"uses": f"astral-sh/setup-uv@{sha}"},
            "package-manager-cache: false": {"uses": f"actions/setup-node@{sha}"},
            "gets `cache`": {"uses": f"actions/setup-node@{sha}", "with": {"package-manager-cache": False, "cache": "npm"}},
            "gets `ref`": {"uses": f"actions/checkout@{sha}", "with": {"ref": "topic"}},
            "gets `run-id`": {"uses": f"actions/download-artifact@{sha}", "with": {"Run-Id": 1}},
            "gets `owner`": {"uses": f"{MINT}@{sha}", "with": {"owner": "a", "permission-contents": "read"}},
        }.items():
            with self.subTest(words):
                doc = {"permissions": {"contents": "read"}, "jobs": {"build": {"steps": [step]}, "up": holder}}
                self.one(source_faults({"n.yml": doc}), words)
                self.assertEqual(source_faults({"n.yml": {**doc, "jobs": {"build": {"steps": [step]}}}}), [])

    def test_another_workflow_is_found_in_what_the_job_needs(self):
        doc = {"permissions": {}, "jobs": {"b": {"uses": f"a/b/.github/workflows/c.yml@{'a' * 40}"},
                                           "up": {"needs": ["b"], "steps": [{"run": "x", "env": {"K": "${{ secrets.NEW }}"}}]}}}
        self.one(source_faults({"n.yml": doc}), "runs another workflow")

    def test_what_starts_a_new_job_with_a_key_or_a_token_that_writes_is_seen(self):
        for on, seen in (("pull_request", {"pull_request": None}), (["push", "merge_group"], {"push": None, "merge_group": None}),
                         ({"pull_request_target": {"types": ["opened"]}}, {"pull_request_target": {"types": ["opened"]}})):
            with self.subTest(on=on):
                key = {True: on, "permissions": {}, "jobs": {"j": {"steps": [{"run": "x", "env": {"K": "${{ secrets.NEW }}"}}]}}}
                token = {"on": on, "permissions": {"contents": "write"}, "jobs": {"j": {"steps": []}}}
                plain = {True: on, "permissions": {"contents": "read"}, "jobs": {"j": {"steps": []}}}
                self.assertEqual(triggers({"key.yml": key, "token.yml": token, "plain.yml": plain}), {"key.yml": seen, "token.yml": seen})

    def test_a_job_whose_own_token_writes_counts_as_one_with_a_key(self):
        job = {"steps": [{"uses": f"useblacksmith/checkout@{'a' * 40}"}]}
        for top, own, counts in (({"contents": "read"}, None, False), ("read-all", None, False), ({}, None, False), (None, None, True),
                                 ("write-all", None, True), ({"contents": "read"}, {"id-token": "write"}, True)):
            with self.subTest(top=top, own=own):
                doc = {**({} if top is None else {"permissions": top}), "jobs": {"j": {**job, **({"permissions": own} if own else {})}}}
                self.assertEqual(len(source_faults({"n.yml": doc})), int(counts))


if __name__ == "__main__":
    unittest.main()
