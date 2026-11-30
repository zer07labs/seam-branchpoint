# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Old-reader check (IP r10.1 §4.4, L1-D barrier): every PUBLISHED reader, and HEAD as it would ship, refuses an
experiment whose assigner is `decision_api` — fail-closed, never assigned, no receipt — in every SDK port.

    uv run --script tests/compat/old_readers.py               # all published versions + HEAD; exit 1 on any failure
    uv run --script tests/compat/old_readers.py --self-test   # the probes must be able to fail: exit 0 only if EVERY row fails
    uv run --script tests/compat/old_readers.py --no-head --require 0.3.0   # after a release (release.yml)

Needs network (PyPI, npm), uv and Node >= 22.18; run from the repo root. Versions come from the registries, so a new
release is covered without editing this file. Placeholders (no reader in them) are skipped by name; any other version
that cannot be fetched, verified or installed FAILS. A yanked version is still in the field and is probed. Each
artifact's registry digest is printed with its rows. Downloaded code runs only through the probes in this directory
(Python with `-I`, in an isolated uv environment; npm tarballs extracted into a fresh temp dir, integrity-checked
first, lifecycle scripts never run). Nothing here needs a credential.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
CASES = HERE / "cases.json"
PYPI = "https://pypi.org/pypi/seam-branchpoint/json"
NPM = "https://registry.npmjs.org/@zer07labs%2fseam-branchpoint"
PLACEHOLDERS = {"python": {"0.0.0"}, "ts": {"0.0.0-stage"}}  # name reservations: empty packages, no reader
LAYERS = ("core", "receipt_gate", "client", "openfeature", "document")
OPENFEATURE_PY = "openfeature-sdk==0.8.1"  # the version CLAUDE.md's OpenFeature gate pins
UA = {"User-Agent": "seam-branchpoint-compat-check"}


class CheckError(Exception):
    """A version that cannot be resolved, fetched, verified or run: always a failure, never a skip."""


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers=UA)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()
    except Exception as e:  # re-raised typed, with the URL
        raise CheckError(f"fetch {url}: {e}") from e


def vkey(v: str) -> tuple:
    """Sort key for semver (`0.1.0-stage`) and PEP 440 (`0.3.0rc1`, `0.3.0.dev0`) strings: release before its suffix-less
    successor is not needed here, only a total, crash-free order."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)(.*)", v)
    if not m:
        return (-1, -1, -1, v)
    return (int(m[1]), int(m[2]), int(m[3]), (1, "") if not m[4] else (0, m[4]))


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)


def py_published() -> list[dict]:
    meta = json.loads(fetch(PYPI))
    out = []
    for v, files in meta["releases"].items():
        if v in PLACEHOLDERS["python"]:
            out.append({"port": "python", "version": v, "skip": "placeholder (name reservation, no reader)"})
            continue
        wheels = [f for f in files if f["packagetype"] == "bdist_wheel"]
        if not wheels:
            out.append({"port": "python", "version": v, "error": "no wheel published"})
            continue
        w = wheels[0]
        out.append({"port": "python", "version": v, "digest": f"sha256:{w['digests']['sha256']}", "url": w["url"],
                    "filename": w["filename"], "yanked": bool(w.get("yanked"))})
    return out


def ts_published() -> list[dict]:
    meta = json.loads(fetch(NPM))
    out = []
    for v, m in meta["versions"].items():
        if v in PLACEHOLDERS["ts"]:
            out.append({"port": "ts", "version": v, "skip": "placeholder (name reservation, no reader)"})
            continue
        out.append({"port": "ts", "version": v, "digest": m["dist"]["integrity"], "tarball": m["dist"]["tarball"],
                    "deprecated": bool(m.get("deprecated"))})
    return out


def head_versions() -> tuple[str, str]:
    py = next(line.split('"')[1] for line in (ROOT / "sdk/python/pyproject.toml").read_text().splitlines()
              if line.startswith("version = "))
    ts = json.loads((ROOT / "sdk/ts/package.json").read_text())["version"]
    return py, ts


def parse_rows(proc: subprocess.CompletedProcess, want_version: str) -> list[dict]:
    lines = [json.loads(x) for x in proc.stdout.splitlines() if x.startswith("{")]
    if not lines:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-3:]
        raise CheckError(f"probe produced no output (exit {proc.returncode}): {' | '.join(tail)}")
    head, rows = lines[0], lines[1:]
    if head.get("version") != want_version:
        raise CheckError(f"probe imported {head.get('version')} from {head.get('file')}, expected {want_version}")
    if [r["layer"] for r in rows] != list(LAYERS):
        raise CheckError(f"probe layers {[r['layer'] for r in rows]}, expected {list(LAYERS)}")
    return rows


def probe_python(spec: str, version: str, self_test: bool) -> list[dict]:
    cmd = ["uv", "run", "--quiet", "--isolated", "--no-project", "--python", "3.12", "--no-build",
           "--with", spec, "--with", OPENFEATURE_PY, "python", "-I", str(HERE / "probe_py.py"), str(CASES)]
    proc = run(cmd + (["--self-test"] if self_test else []))
    return parse_rows(proc, version)


def probe_ts(pkg: Path, version: str, self_test: bool) -> list[dict]:
    cmd = ["node", str(HERE / "probe_ts.mjs"), str(CASES), str(pkg)]
    proc = run(cmd + (["--self-test"] if self_test else []))
    return parse_rows(proc, version)


def extract(tgz: bytes, dest: Path) -> Path:
    dest.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(tgz), mode="r:gz") as t:
        t.extractall(dest, filter="data")  # refuses absolute paths, links out of dest and special files
    pkg = dest / "package"
    if not (pkg / "package.json").is_file():
        raise CheckError("tarball has no package/package.json")
    return pkg


def verify_integrity(blob: bytes, integrity: str) -> None:
    algo, _, b64 = integrity.partition("-")
    if algo != "sha512":
        raise CheckError(f"unsupported integrity {algo}")
    if base64.b64encode(hashlib.sha512(blob).digest()).decode() != b64:
        raise CheckError("tarball integrity mismatch")


def install_ts_peers(work: Path) -> None:
    dev = json.loads((ROOT / "sdk/ts/package.json").read_text())["devDependencies"]
    peers = [f"{n}@{dev[n]}" for n in ("@openfeature/server-sdk", "@openfeature/core", "@opentelemetry/api")]
    (work / "package.json").write_text('{"private": true}\n')
    proc = run(["npm", "install", "--no-save", "--ignore-scripts", "--no-audit", "--no-fund", *peers], cwd=work)
    if proc.returncode != 0:
        raise CheckError(f"npm install peers: {proc.stderr.strip().splitlines()[-1:]}")


def build_head_python(work: Path) -> Path:
    out = work / "wheel"
    proc = run(["uv", "build", "--quiet", "--wheel", "--out-dir", str(out)], cwd=ROOT / "sdk/python")
    wheels = list(out.glob("*.whl"))
    if proc.returncode != 0 or len(wheels) != 1:
        raise CheckError(f"uv build: {proc.stderr.strip().splitlines()[-1:]}")
    return wheels[0]


def build_head_ts(work: Path) -> Path:
    ts = ROOT / "sdk/ts"
    if not (ts / "node_modules").is_dir():
        proc = run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=ts)
        if proc.returncode != 0:
            raise CheckError("npm ci in sdk/ts failed")
    proc = run(["npm", "run", "build"], cwd=ts)
    if proc.returncode != 0:
        raise CheckError(f"npm run build: {proc.stdout.strip().splitlines()[-1:]}")
    proc = run(["npm", "pack", "--json", "--pack-destination", str(work)], cwd=ts)
    if proc.returncode != 0:
        raise CheckError("npm pack failed")
    name = json.loads(proc.stdout)[0]["filename"]
    return extract((work / name).read_bytes(), work / "head-ts")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--self-test", action="store_true", help="expect every row to fail (probes must be able to fail)")
    ap.add_argument("--no-head", action="store_true", help="published versions only")
    ap.add_argument("--require", metavar="VERSION", help="fail unless VERSION is published in both registries")
    ap.add_argument("--wait", metavar="SECONDS", type=int, default=0,
                    help="with --require: poll the registries up to this long for VERSION to appear (publish lag)")
    ap.add_argument("--json", metavar="PATH", help="also write the summary as JSON")
    a = ap.parse_args()

    errors: list[str] = []
    deadline = time.monotonic() + max(a.wait, 0)
    while True:
        try:
            targets: list[dict] = py_published() + ts_published()
        except CheckError as e:
            print(f"FAIL registry: {e}")
            return 1
        missing = [p for p in ("python", "ts") if a.require and not any(
            t["port"] == p and t["version"] == a.require and "error" not in t for t in targets)]
        if not missing or time.monotonic() >= deadline:
            break
        time.sleep(15)
    errors += [f"{p} {a.require} is not published" for p in missing]
    if not a.no_head:
        hp, ht = head_versions()
        targets += [{"port": "python", "version": hp, "head": True}, {"port": "ts", "version": ht, "head": True}]
    targets.sort(key=lambda t: (t["port"], vkey(t["version"]), t.get("head", False)))

    results: list[dict] = []
    work = Path(tempfile.mkdtemp(prefix="bp-compat-"))
    try:
        peers_ready = False
        for t in targets:
            label = f"{t['port']:<6} {t['version'] + (' (HEAD)' if t.get('head') else ''):<14}"
            if "skip" in t:
                print(f"SKIP {label} {t['skip']}")
                results.append({**t, "status": "SKIP"})
                continue
            try:
                if "error" in t:
                    raise CheckError(t["error"])
                if t["port"] == "python":
                    if t.get("head"):
                        spec = str(build_head_python(work))
                    else:  # install the exact bytes whose registry digest was checked, not a name uv resolves
                        blob = fetch(t["url"])
                        if f"sha256:{hashlib.sha256(blob).hexdigest()}" != t["digest"]:
                            raise CheckError("wheel sha256 mismatch")
                        whl = work / "py" / t["version"] / Path(t["filename"]).name
                        whl.parent.mkdir(parents=True)
                        whl.write_bytes(blob)
                        spec = str(whl)
                    rows = probe_python(spec, t["version"], a.self_test)
                else:
                    if not peers_ready:
                        install_ts_peers(work)
                        peers_ready = True
                    if t.get("head"):
                        pkg = build_head_ts(work)
                    else:
                        blob = fetch(t["tarball"])
                        verify_integrity(blob, t["digest"])
                        pkg = extract(blob, work / f"ts-{t['version']}")
                    rows = probe_ts(pkg, t["version"], a.self_test)
            except (CheckError, subprocess.TimeoutExpired, OSError) as e:
                print(f"FAIL {label} {e}")
                results.append({**t, "status": "ERROR", "error": str(e)})
                errors.append(f"{label.strip()}: {e}")
                continue
            for r in rows:
                note = "; ".join(r["fails"]) if r["fails"] else ("; ".join(r["gaps"]) and f"expected-gap: {'; '.join(r['gaps'])}")
                print(f"{r['status']} {label} {r['layer']:<13} {note}".rstrip())
            if t.get("digest"):
                print(f"     {label} digest {t['digest']}{' (yanked)' if t.get('yanked') else ''}")
            results.append({**{k: v for k, v in t.items() if k not in ("tarball", "url", "filename")}, "rows": rows})
    finally:
        shutil.rmtree(work, ignore_errors=True)

    rows = [r for x in results for r in x.get("rows", [])]
    probed = [x for x in results if "rows" in x]
    for port in ("python", "ts"):  # a registry answering 200 with no releases must not pass as "nothing to check"
        if not any(x["port"] == port and not x.get("head") for x in results if "skip" not in x):
            errors.append(f"{port}: the registry lists no published reader")
    if a.self_test:
        # every row must fail, and on the control: a crash or an unrelated failure proves nothing about the probe
        ok = bool(rows) and not errors and all(
            r["status"] == "FAIL" and any(f.startswith("control:") for f in r["fails"]) for r in rows)
        verdict = "self-test PASS: every row failed" if ok else "self-test FAIL: some row passed or errored"
    else:
        ok = bool(probed) and not errors and all(r["status"] == "PASS" for r in rows)
        verdict = "PASS" if ok else "FAIL"
    summary = {"verdict": verdict, "self_test": a.self_test, "errors": errors,
               "probed": [{"port": x["port"], "version": x["version"], "head": x.get("head", False),
                           "digest": x.get("digest"), "layers": {r["layer"]: r["status"] for r in x["rows"]}}
                          for x in probed],
               "skipped": [{"port": x["port"], "version": x["version"], "why": x["skip"]} for x in results if "skip" in x]}
    if a.json:
        Path(a.json).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(f"\n{verdict}: {len(probed)} readers probed, {len(rows)} rows, {len(summary['skipped'])} placeholders skipped"
          + (f", {len(errors)} errors" if errors else ""))
    for e in errors:
        print(f"  error: {e}")
    return 0 if ok else 1


if __name__ == "__main__":
    os.environ.setdefault("NO_UPDATE_NOTIFIER", "1")
    sys.exit(main())
