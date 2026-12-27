# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml>=6"]
# ///
"""Dry run of the release: the workflow's own steps, against a stand-in for Cloudsmith. Nothing is published.

    uv run --script tests/compat/test_release.py
    uv run --script tests/compat/test_release.py --workflow OLD.yml     # another workflow over the same tree
    uv run --script tests/compat/test_release.py --keep DIR             # leave what `Fetch the releases back` wrote

Every `run:` step of every job before `compat` is executed as written, each job in a fresh copy of the tree and with
only the artifacts it downloads. Only the four Cloudsmith addresses are replaced, by a local server that asks for the
key, refuses a second upload and answers like the package API. Every other connection goes through a proxy that notes
the host; for a step that has a secret it also refuses it, so an upload that aims at any other registry is seen.
Needs uv, Node >= 22.18, and the network for build tools (PyPI, npm).
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import email
import email.policy
import hashlib
import importlib
import io
import json
import os
import re
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/release.yml"
KEY = "test-" + secrets.token_hex(16)
PY, TS = ("python", "seam-branchpoint"), ("npm", "@zer07labs/seam-branchpoint")
PACKAGES = (PY, TS, ("python", "seam-sdk"), ("npm", "@zer07labs/seam-sdk"))
REPO = "/zer07labs/internal/"
HOSTS = {"api": "api.cloudsmith.io", "files": "dl.cloudsmith.io", "py": "python.cloudsmith.io", "npm": "npm.cloudsmith.io"}
SECRET = re.compile(r"\bsecrets\b(?:\.\w+)?|github\.token")  # any use of the secrets context, also toJSON(secrets)
SUBSTITUTED = ("tests/compat/cloudsmith.py", "sdk/ts/package.json")


def serve(handler: type, **state) -> ThreadingHTTPServer:
    s = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    s.daemon_threads = True
    s.__dict__.update(state)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


class Cloudsmith(BaseHTTPRequestHandler):
    """The private repository: rows (what is stored), writes (accepted uploads), mode (a way to answer badly)."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, code: int, body: bytes = b"{}", **headers):
        self.send_response(code)
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), str(v))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def store(self, fmt: str, name: str, version: str, filename: str, blob: bytes) -> None:
        s = self.server
        if any((r["format"], r["name"], r["version"], r["filename"]) == (fmt, name, version, filename) for r in s.rows):
            return self.reply(409)
        port = s.server_address[1]
        s.blobs[filename] = blob
        s.writes.append((self.path, filename))
        s.rows.append(row(fmt, name, version, filename, hashlib.sha256(blob).hexdigest(), f"http://127.0.0.1:{port}/files/{filename}"))
        self.reply(201)

    def do_GET(self):
        s, url = self.server, urllib.parse.urlsplit(self.path)
        if url.path.startswith("/cdn/"):  # signed storage: a request that also carries a key is refused
            return self.reply(400 if self.headers["X-Api-Key"] else 200, list(s.blobs.values())[int(url.path.rpartition("/")[2])])
        key = self.headers["X-Api-Key"]
        if key != KEY:
            return self.reply(401 if key else 404)
        if url.path.startswith("/files/"):
            return self.reply(302, Location=f"/cdn/{list(s.blobs).index(url.path.rpartition('/')[2])}")
        if url.path != "/api/v1/packages" + REPO:
            return self.reply(404)
        if s.mode == "error":
            return self.reply(503)
        q = urllib.parse.parse_qs(url.query)
        asked = [p for p in PACKAGES if f"name:^{p[1]}$ AND format:{p[0]}" == q["query"][0]]
        if not asked:
            return self.reply(400)
        rows = [r for r in s.rows if (r["format"], r["name"]) == asked[0]]
        size, page = int(q["page_size"][0]), int(q["page"][0])
        n = {"X_Pagination_Count": len(rows) + (s.mode == "short"), "X_Pagination_PageTotal": max(1, -(-len(rows) // size))}
        self.reply(200, json.dumps(rows[(page - 1) * size:page * size]).encode(), **({} if s.mode == "no count" else n))

    def do_POST(self):  # twine
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.headers["Authorization"] != "Basic " + base64.b64encode(f"token:{KEY}".encode()).decode():
            return self.reply(401)
        if self.path != "/py" + REPO:
            return self.reply(404)
        msg = email.message_from_bytes(b"Content-Type: " + self.headers["Content-Type"].encode() + b"\r\n\r\n" + body,
                                       policy=email.policy.HTTP)
        f = {p.get_param("name", header="content-disposition"): p for p in msg.iter_parts()}
        text = {k: f[k].get_payload(decode=True).decode().strip() for k in (":action", "name", "version")}
        if text[":action"] != "file_upload":
            return self.reply(400)
        self.store("python", text["name"], text["version"], f["content"].get_filename(), f["content"].get_payload(decode=True))

    def do_PUT(self):  # npm publish
        doc = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers["Authorization"] != f"Bearer {KEY}":
            return self.reply(401)
        if urllib.parse.unquote(self.path) != f"/npm{REPO}{TS[1]}":
            return self.reply(404)
        (version,), (att,) = doc["versions"], doc["_attachments"].values()
        self.store("npm", doc["name"], version, f"seam-branchpoint-{version}.tgz", base64.b64decode(att["data"]))


def row(fmt, name, version, filename, sha="0" * 64, url="") -> dict:
    return {"format": fmt, "name": name, "version": version, "filename": filename, "checksum_sha256": sha, "cdn_url": url,
            "status_str": "Completed", "is_downloadable": True}


class Proxy(BaseHTTPRequestHandler):
    """Notes every host; passes the connection on only while `open` is set."""

    def log_message(self, *a):
        pass

    def do_CONNECT(self):
        host, _, port = self.path.rpartition(":")
        self.server.seen.append(host)
        if not self.server.open:
            return self.send_error(403)
        with socket.create_connection((host, int(port)), timeout=60) as up:
            self.send_response(200)
            self.end_headers()
            while True:
                for a in select.select([self.connection, up], [], [], 120)[0] or [None]:
                    data = a.recv(65536) if a else b""
                    if not data:
                        self.close_connection = True
                        return
                    (up if a is self.connection else self.connection).sendall(data)

    def refuse(self):
        self.server.seen.append(self.path)
        self.send_error(403)

    do_GET = do_POST = do_PUT = refuse


class Run:
    """One dispatch of the workflow. `cs` and the proxy outlive it, so a second dispatch meets what the first left."""

    def __init__(self, workflow: Path, cs, proxy, tmp: Path, key: str = KEY, ref: str = "refs/heads/main",
                 sha: str = ""):
        self.cs, self.proxy, self.key, self.ref = cs, proxy, key, ref
        self.tmp = Path(tempfile.mkdtemp(dir=tmp))
        self.text = self.replace(workflow.read_text()).replace("--wait 600", "--wait 0")  # the stand-in is never slow
        self.jobs = yaml.safe_load(self.text)["jobs"]
        self.out: dict[str, str] = {}
        self.log = ""
        self.leaks: list[str] = []
        files = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT, check=True,
                               capture_output=True, text=True).stdout.split("\0")
        self.files = [f for f in files if f and (ROOT / f).is_file()]
        self.env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "TMPDIR")}
        for name, cmd in (("UV_CACHE_DIR", ["uv", "cache", "dir"]), ("UV_PYTHON_INSTALL_DIR", ["uv", "python", "dir"])):
            self.env[name] = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()
        home, runner = self.tmp / "home", self.tmp / "runner"
        home.mkdir()
        runner.mkdir()
        p = f"http://127.0.0.1:{proxy.server_address[1]}"
        self.env |= {"HOME": str(home), "RUNNER_TEMP": str(runner), "CI": "true", "GITHUB_ACTIONS": "true", "NO_PROXY": "127.0.0.1",
                     "no_proxy": "127.0.0.1", **{v: p for v in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy")}}
        self.env |= {"GITHUB_SERVER_URL": f"file://{tmp}", "GITHUB_REPOSITORY": "server", "GITHUB_SHA": sha or main_head(tmp)}
        self.env["PATH"] = f"{home}/.local/bin:{self.env['PATH']}"

    def replace(self, text: str) -> str:
        at = f"127.0.0.1:{self.cs.server_address[1]}"
        for path, host in HOSTS.items():
            text = text.replace(f"https://{host}", f"http://{at}/{path}").replace(f"//{host}", f"//{at}/{path}")
        return text

    def expr(self, v: object) -> str:
        def one(m: re.Match) -> str:
            e = m[1]
            if e.startswith("secrets."):
                return self.key
            known = {"github.ref": self.ref, "runner.temp": self.env["RUNNER_TEMP"], "needs.guard.outputs.version": self.out.get("version", "")}
            return known[e]  # an expression this file does not know is an error
        return re.sub(r"\$\{\{\s*(.*?)\s*\}\}", one, str(v))

    def tree(self) -> Path:
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        for f in self.files:
            (d / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / f, d / f)
        for f in SUBSTITUTED:
            if (d / f).exists():
                (d / f).write_text(self.replace((d / f).read_text()))
        return d

    def step(self, step: dict, cwd: Path, job_env: dict, **extra: str) -> bool:
        raw = {**job_env, **step.get("env", {})}
        self.proxy.open = not SECRET.search(json.dumps([raw, step["run"]]))
        self.proxy.seen.clear()
        gh = self.tmp / "output"
        gh.write_text("")
        env = {**self.env, **{k: self.expr(v) for k, v in raw.items()}, "GITHUB_OUTPUT": str(gh), **extra}
        p = subprocess.run(["bash", "-e", "-c", self.expr(step["run"])], cwd=cwd / step.get("working-directory", "."), env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=600)
        self.last = p.stdout
        self.log += f"--- {step.get('name')}: exit {p.returncode}\n{p.stdout}"
        self.out |= dict(x.split("=", 1) for x in gh.read_text().splitlines())
        if not self.proxy.open:
            self.leaks += [f"{step.get('name')}: {h}" for h in self.proxy.seen]
        return p.returncode == 0

    def dispatch(self, target: str, dist: Path | None = None, version: str = "") -> bool:
        """Every job before `compat`, in file order (each needs the one before). False at the first red step.
        With `dist`: only `publish`, with these built files, as when only the failed job runs again."""
        art = self.tmp / "artifacts"
        if dist:
            shutil.copytree(dist, art / "dist")
            self.out["version"] = version
        for name, job in self.jobs.items():
            if name == "compat" or not chosen(job, target) or (dist and name != "publish"):
                continue
            self.cwd = self.tree()
            for s in job["steps"]:
                if not chosen(s, target):
                    continue
                w = s.get("with", {})
                if "run" in s:
                    if not self.step(s, self.cwd, job.get("env", {})):
                        return False
                elif "/upload-artifact@" in s["uses"]:
                    shutil.copytree(self.cwd / w["path"], art / w["name"], ignore=shutil.ignore_patterns(".*"))
                elif "/download-artifact@" in s["uses"]:
                    shutil.copytree(art / w["name"], self.cwd / w["path"])
        return True


def git(repo: Path, *a: str) -> str:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *a],
                          check=True, capture_output=True, text=True).stdout.strip()


def main_head(tmp: Path) -> str:
    """The repository on GitHub: two commits on main. Returns its head."""
    repo = tmp / "server"
    if not repo.exists():
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
        for m in ("old", "new"):
            git(repo, "commit", "-q", "--allow-empty", "-m", m)
    return git(repo, "rev-parse", "main")


def altered(dist: Path, dest: Path, file: str, member: str, old: str, new: str) -> Path:
    """A copy of the built files in which one file says something else inside."""
    shutil.copytree(dist, dest)
    path = dest / file
    if file.endswith(".whl"):
        with zipfile.ZipFile(path) as z:
            items = [(i, z.read(i)) for i in z.infolist()]
        with zipfile.ZipFile(path, "w") as z:
            for i, data in items:
                z.writestr(i, data.replace(old.encode(), new.encode()) if i.filename.endswith(member) else data)
    else:
        with tarfile.open(path) as t:
            entries = [(m, t.extractfile(m).read() if m.isfile() else b"") for m in t.getmembers()]
        with tarfile.open(path, "w:gz") as t:
            for m, data in entries:
                if m.name.endswith(member):
                    data = data.replace(old.encode(), new.encode())
                    m.size = len(data)
                t.addfile(m, io.BytesIO(data))
    return dest


def chosen(node: dict, target: str) -> bool:
    targets = re.findall(r"inputs\.target == '(\w+)'", str(node.get("if", "")))
    return not targets or target in targets


RESULTS: list[bool] = []


def check(what: str, ok: object, detail: object = "") -> None:
    RESULTS.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'} {what}" + (f"\n     {detail}" if not ok and detail else ""))


def static(workflow: Path) -> None:
    doc = yaml.safe_load(workflow.read_text())
    used = {name: set(SECRET.findall(json.dumps(job))) for name, job in doc["jobs"].items()}
    check("the only secret is the Cloudsmith key, in the one job that names the environment",
          {k: v for k, v in used.items() if v} == {"publish": {"secrets.CLOUDSMITH_PUBLISH_API_KEY"}}
          and [n for n, j in doc["jobs"].items() if "environment" in j] == ["publish"], used)
    perms = [doc.get("permissions")] + [j["permissions"] for j in doc["jobs"].values() if "permissions" in j]
    check("no job can ask for an identity token (publishing without a key)", perms == [{"contents": "read"}], perms)


def later_public_version_fails() -> None:
    sys.path.insert(0, str(Path(__file__).parent))
    old = importlib.import_module("old_readers")
    py = {"packagetype": "bdist_wheel", "digests": {"sha256": "0"}, "url": "", "filename": "x.whl"}
    npm = {"dist": {"integrity": "sha512-", "tarball": ""}}
    old.fetch = lambda url: json.dumps({"releases": {"0.3.0": [py], "0.3.1": [py]}, "versions": {"0.3.0": npm, "0.3.1": npm}}).encode()
    got = {(t["port"], t["version"]): "error" in t for t in old.py_published() + old.ts_published()}
    check("the reader check refuses a later version that turns up on PyPI or npm",
          got == {(p, v): v == "0.3.1" for p in ("python", "ts") for v in ("0.3.0", "0.3.1")}, got)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--workflow", type=Path, default=WORKFLOW)
    ap.add_argument("--keep", metavar="DIR", type=Path)
    a = ap.parse_args()
    version = json.loads((ROOT / "sdk/ts/package.json").read_text())["version"]
    wheel, sdist, tgz = (f"seam_branchpoint-{version}-py3-none-any.whl", f"seam_branchpoint-{version}.tar.gz", f"seam-branchpoint-{version}.tgz")
    cached = [row(*PY, v, f"seam_branchpoint-{v}-py3-none-any.whl") for v in ("0.1.0", "0.1.1")]
    known = [row("python", "seam-sdk", "0.1.0", "a.whl"), row("npm", "@zer07labs/seam-sdk", "0.1.0", "a.tgz")]
    proxy = serve(Proxy, seen=[], open=True)

    def cloudsmith(rows=(), mode=""):
        return serve(Cloudsmith, rows=[] if mode == "empty" else [*known, *cached, *rows], blobs={}, writes=[], mode=mode)

    with contextlib.ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="bp-release-", ignore_cleanup_errors=True)))
        static(a.workflow)
        later_public_version_fails()

        probe = Run(a.workflow, cloudsmith(), proxy, tmp)
        probe.step({"run": "curl -sS -H 'X: ${{ secrets.CLOUDSMITH_PUBLISH_API_KEY }}' https://example.com/ || true"}, probe.tmp, {})
        check("this test sees a secret that a command sends elsewhere", probe.leaks == ["None: example.com"], probe.leaks)

        cs = cloudsmith()
        r = Run(a.workflow, cs, proxy, tmp)
        ok = r.dispatch("both")
        check("no step that has a secret reaches any host but Cloudsmith", not r.leaks, r.leaks)
        check(f"both packages build as {version}, install from the built files, and are uploaded", ok, r.log[-3000:])
        want = [("/py" + REPO, wheel), ("/py" + REPO, sdist), (f"/npm{REPO}{TS[1]}", tgz)]
        got = [(urllib.parse.unquote(p), f) for p, f in cs.writes]
        check("exactly the wheel, the sdist and the tarball arrive, at zer07labs/internal", got == want, got)
        if ok:
            kept = {m["file"] for m in json.loads((r.cwd / "published/manifest.json").read_text())}
            check("the release is fetched back; cached copies of older versions are not",
                  kept == {f"python-{version}/{wheel}", f"ts-{version}/{tgz}"}, kept)
            if a.keep:
                shutil.copytree(r.cwd / "published", a.keep)
        holders = [str(p) for p in r.tmp.rglob("*") if p.is_file() and KEY.encode() in p.read_bytes()]
        check("the key is in no file and no output", not holders and KEY not in r.log, holders)
        if not ok or "publish" not in r.jobs:
            print("\nthe rest needs a publish job that went through")
            return 1

        dist, leaks = r.tmp / "artifacts/dist", []
        def attempt(target: str, cs, dist: Path = dist, version: str = version, **kw) -> tuple[bool, "Run"]:
            """The publish job by itself, with files that were built before."""
            one = Run(a.workflow, cs, proxy, tmp, **kw)
            done = one.dispatch(target, dist, version)
            leaks.extend(one.leaks)
            return done, one

        def refused(what: str, target: str, cs, say: str, **kw) -> None:
            before = len(cs.writes)
            done, one = attempt(target, cs, **kw)
            check(f"{target}: {what} stops it, nothing uploaded", not done and len(cs.writes) == before and say in one.last, one.last[-800:])

        for t in ("python", "npm"):
            refused("a version that exists", t, cs, f"{version} is already on Cloudsmith")
            refused("an error answer", t, cloudsmith(mode="error"), "503")
            refused("an answer without a count", t, cloudsmith(mode="no count"), "unexpected answer")
            refused("a short answer", t, cloudsmith(mode="short"), "incomplete answer")
            refused("an empty listing", t, cloudsmith(mode="empty"), "proves nothing")
            refused("a wrong key", t, cloudsmith(), "401", key="wrong")
            refused("no key", t, cloudsmith(), "empty or not set", key="")
        refused("a version that exists only on npm", "both", cloudsmith([x for x in cs.rows if x["format"] == "npm" and x["version"] == version]),
                f"{TS[1]} {version} is already on Cloudsmith")
        for v, say in (("0.3.0", "not newer than 0.3.0"), ("0.4.0rc1", "not a plain X.Y.Z")):
            got = [subprocess.run([sys.executable, str(ROOT / "tests/compat/cloudsmith.py"), "absent", "--port", p, "--version", v],
                                  env={**os.environ, "CLOUDSMITH_API_KEY": ""}, capture_output=True, text=True) for p in ("python", "ts")]
            check(f"{v} can't be published", all(p.returncode == 1 and say in p.stdout for p in got), got)

        for file, member, name in ((f"python/{wheel}", ".dist-info/METADATA", "Name: seam-branchpoint"), (f"python/{sdist}", "/PKG-INFO", "Name: seam-branchpoint"),
                                   (f"npm/zer07labs-{tgz}", "package/package.json", '"name": "@zer07labs/seam-branchpoint"')):
            for what, old, new in (("version", version, "9.9.9"), ("name", name, name.replace("branchpoint", "other"))):
                bad = altered(dist, Path(tempfile.mkdtemp(dir=tmp)) / "dist", file, member, old, new)
                refused(f"another {what} inside {file}", "both", cloudsmith(), " inside, expected ", dist=bad)
        extra = Path(tempfile.mkdtemp(dir=tmp)) / "dist"
        shutil.copytree(dist, extra)
        (extra / "python/other-1.0-py3-none-any.whl").write_bytes(b"")
        refused("a file that does not belong", "both", cloudsmith(), "the built files are", dist=extra)

        old_commit = git(tmp / "server", "rev-parse", "main~1")
        refused("an old commit, when only this job runs again,", "both", cloudsmith(), "dispatch a new run", sha=old_commit)
        for what, say, kw in (("another ref than main", "must be dispatched from main", {"ref": "refs/heads/topic"}),
                              ("a tag", "must be dispatched from main", {"ref": "refs/tags/main"}),
                              ("a commit that is not the head of main", "dispatch a new run", {"sha": old_commit})):
            one = Run(a.workflow, cloudsmith(), proxy, tmp, **kw)
            check(f"{what} is refused by the first step", not one.dispatch("both") and one.log.count("--- ") == 1 and say in one.last, one.log[-800:])
        check("those attempts reached no other host either", not leaks, leaks)

        cs2 = cloudsmith()
        r2 = Run(a.workflow, cs2, proxy, tmp)
        check("target `check` uploads nothing, and fails while the release is not there",
              not r2.dispatch("check") and not cs2.writes and "is not ready on Cloudsmith for: python, ts" in r2.last, r2.last[-800:])
        cs3 = cloudsmith([{**x, "status_str": "Failed"} if x["filename"] == sdist else x for x in cs.rows if x["version"] == version])
        r3 = Run(a.workflow, cs3, proxy, tmp)
        check("a release whose sdist did not arrive is not accepted",
              not r3.dispatch("check") and "for: python sdist" in r3.last, r3.last[-800:])
        half = row(*PY, "0.3.99", "seam_branchpoint-0.3.99.tar.gz")  # any other version after the last public one
        r4 = Run(a.workflow, cloudsmith([half, *(x for x in cs.rows if x["version"] == version)]), proxy, tmp)
        check("another version that never became complete stops the release, and the message says what to do",
              not r4.dispatch("check") and "0.3.99 is on Cloudsmith but can't be fetched" in r4.last and "README" in r4.last, r4.last[-800:])

    print(f"\n{'PASS' if all(RESULTS) else 'FAIL'}: {sum(RESULTS)} of {len(RESULTS)} checks")
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
