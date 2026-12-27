"""Check the built files, ask Cloudsmith about this package, and fetch it from there. Standard library only.

    python3 tests/compat/cloudsmith.py built --dir dist --version 0.3.1       # what is in the files; needs no key
    python3 tests/compat/cloudsmith.py absent --port python --version 0.3.1   # exit 0 only if it is surely not there
    python3 tests/compat/cloudsmith.py fetch --dir DIR --require 0.3.1 --wait 600

Each version has ONE source. Up to LAST_PUBLIC that is PyPI or npm; every later one is on Cloudsmith only. The
Cloudsmith repository also passes public packages through, so its copies of older versions are ignored here.

`absent` and `fetch` need CLOUDSMITH_API_KEY. This is the only file that sees the key besides the upload tools. It never runs package
code: `fetch` leaves checked files and a manifest that `old_readers.py --cloudsmith DIR` reads without a key.
Any answer other than a complete one (an error, a missing count, a short list) stops with exit 1.
"""

from __future__ import annotations

import argparse
import email
import hashlib
import json
import os
import re
import sys
import tarfile
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

API = "https://api.cloudsmith.io/v1/packages/zer07labs/internal/"
FILES = "https://dl.cloudsmith.io/"  # the only host, besides API, that is ever sent the key
PACKAGES = {"python": ("python", "seam-branchpoint"), "ts": ("npm", "@zer07labs/seam-branchpoint")}
LAST_PUBLIC = "0.3.0"
CONTROL = {"python": "seam-sdk", "ts": "@zer07labs/seam-sdk"}  # surely there: an answer without it proves nothing
PAGE = 100


class CloudsmithError(Exception):
    """No complete answer: always a stop, never read as "not there"."""


def vkey(v: str) -> tuple:
    """Sort key for semver (`0.1.0-stage`) and PEP 440 (`0.3.0rc1`, `0.3.0.dev0`) strings: total and crash-free, a
    pre-release before its release."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)(.*)", v)
    if not m:
        return (-1, -1, -1, (0, v))
    return (int(m[1]), int(m[2]), int(m[3]), (1, "") if not m[4] else (0, m[4]))


def get(url: str) -> tuple[bytes, dict]:
    key = os.environ.get("CLOUDSMITH_API_KEY", "")
    if not key:
        raise CloudsmithError("CLOUDSMITH_API_KEY is empty or not set")
    if not url.startswith((API, FILES)):
        raise CloudsmithError(f"refusing to send the key to {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "seam-branchpoint-release"})
    req.add_unredirected_header("X-Api-Key", key)  # a redirect target never gets it
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            if r.status != 200:
                raise CloudsmithError(f"{url}: status {r.status}")
            return r.read(), {k.lower(): v for k, v in r.headers.items()}
    except (OSError, ValueError) as e:  # URLError and HTTPError are OSErrors; the message holds no header
        raise CloudsmithError(f"{url}: {e}") from None


def stored(port: str) -> list[dict]:
    """Every file of this package on Cloudsmith, whatever its state. The same question about CONTROL must find it."""
    fmt, name = PACKAGES[port]
    if not listing(fmt, CONTROL[port], first_page_only=True):
        raise CloudsmithError(f"the listing does not even show {CONTROL[port]}, so it proves nothing")
    return listing(fmt, name)


def listing(fmt: str, name: str, first_page_only: bool = False) -> list[dict]:
    query = urllib.parse.quote(f"name:^{name}$ AND format:{fmt}")
    out: list[dict] = []
    page = 1
    while True:
        body, headers = get(f"{API}?query={query}&page_size={PAGE}&page={page}")
        try:
            rows = json.loads(body)
            total, pages = int(headers["x-pagination-count"]), int(headers["x-pagination-pagetotal"])
            if not isinstance(rows, list) or any(r["name"] != name or r["format"] != fmt or not r["version"] for r in rows):
                raise ValueError("rows of another package")
        except (KeyError, TypeError, ValueError) as e:
            raise CloudsmithError(f"unexpected answer for {name}: {e!r}") from None
        out += rows
        if first_page_only:
            return out
        if page >= pages:
            break
        page += 1
    if len(out) != total:
        raise CloudsmithError(f"incomplete answer for {name}: {len(out)} of {total}")
    return out


def built(folder: Path, version: str) -> None:
    """The folder holds exactly the three files of this version, and each says so inside. Nothing is unpacked or run."""
    stem = f"seam_branchpoint-{version}"
    wheel, sdist = folder / f"python/{stem}-py3-none-any.whl", folder / f"python/{stem}.tar.gz"
    tgz = folder / f"npm/zer07labs-seam-branchpoint-{version}.tgz"
    found = {p for d in ("python", "npm") for p in (folder / d).glob("*")}
    if found != {wheel, sdist, tgz}:
        raise CloudsmithError(f"the built files are {sorted(str(p.relative_to(folder)) for p in found)}")
    try:
        with zipfile.ZipFile(wheel) as z:
            (name,) = [n for n in z.namelist() if n.endswith(".dist-info/METADATA")]
            meta = {wheel: email.message_from_bytes(z.read(name))}
        for path, inside in ((sdist, f"{stem}/PKG-INFO"), (tgz, "package/package.json")):
            with tarfile.open(path, "r:gz") as t:
                (member,) = [m for m in t.getmembers() if m.name == inside]
                body = t.extractfile(member).read()
            meta[path] = json.loads(body) if path == tgz else email.message_from_bytes(body)
        said = {p: (m["name"], m["version"]) for p, m in meta.items()}
    except (AttributeError, KeyError, TypeError, ValueError, OSError, tarfile.TarError, zipfile.BadZipFile) as e:
        raise CloudsmithError(f"a built file can't be read: {e!r}") from None
    for path, got in said.items():
        want = (PACKAGES["ts" if path == tgz else "python"][1], version)
        if got != want:
            raise CloudsmithError(f"{path.name} says {got[0]} {got[1]} inside, expected {want[0]} {want[1]}")


def absent(port: str, version: str) -> None:
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise CloudsmithError(f"{version} is not a plain X.Y.Z version")
    if vkey(version) <= vkey(LAST_PUBLIC):
        raise CloudsmithError(f"{version} is not newer than {LAST_PUBLIC}, the last public release")
    if any(r["version"] == version for r in stored(port)):
        raise CloudsmithError(f"{PACKAGES[port][1]} {version} is already on Cloudsmith")


def later_files(port: str) -> dict[str, dict]:
    """version → its installable file (wheel or npm tarball), for every version newer than LAST_PUBLIC."""
    out: dict[str, dict] = {}
    for r in stored(port):
        if vkey(r["version"]) <= vkey(LAST_PUBLIC):
            continue
        out.setdefault(r["version"], {})
        if r["filename"].endswith(".whl" if port == "python" else ".tgz"):
            out[r["version"]] = r
    return out


def ready(row: dict | None) -> bool:
    return bool(row and row.get("status_str") == "Completed" and row.get("is_downloadable"))


def fetch(dest: Path, require: str, wait: int) -> None:
    deadline = time.monotonic() + wait
    while True:
        found = {port: later_files(port) for port in PACKAGES}
        missing = [port for port in PACKAGES if not ready(found[port].get(require))]
        sdists = [r for r in stored("python") if r["version"] == require and r["filename"].endswith(".tar.gz")]
        if not any(ready(r) for r in sdists):
            missing.append("python sdist")
        if not missing:
            break
        if time.monotonic() >= deadline:
            raise CloudsmithError(f"{require} is not ready on Cloudsmith for: {', '.join(missing)}")
        time.sleep(15)
    manifest = []
    for port, versions in found.items():
        for version, row in versions.items():
            if not ready(row):
                raise CloudsmithError(f"{port} {version} is on Cloudsmith but can't be fetched: see "
                                      "`When a release stops halfway` in tests/compat/README.md")
            blob, _ = get(row["cdn_url"])
            sha = hashlib.sha256(blob).hexdigest()
            if sha != row["checksum_sha256"]:
                raise CloudsmithError(f"{port} {version}: sha256 mismatch")
            name = f"{port}-{version}/{Path(row['filename']).name}"
            (dest / name).parent.mkdir(parents=True)
            (dest / name).write_bytes(blob)
            manifest.append({"port": port, "version": version, "file": name, "digest": f"sha256:{sha}"})
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"fetched {', '.join(m['port'] + ' ' + m['version'] for m in manifest)}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("built", help="exit 0 only if DIR holds the three files of VERSION, by name and by content")
    b.add_argument("--dir", type=Path, required=True)
    b.add_argument("--version", required=True)
    a = sub.add_parser("absent", help="exit 0 only if VERSION is surely not published yet")
    a.add_argument("--port", choices=PACKAGES, required=True)
    a.add_argument("--version", required=True)
    f = sub.add_parser("fetch", help=f"download every version newer than {LAST_PUBLIC}")
    f.add_argument("--dir", type=Path, required=True, help="a new or empty folder")
    f.add_argument("--require", metavar="VERSION", required=True, help="wait for VERSION in both packages")
    f.add_argument("--wait", metavar="SECONDS", type=int, default=0)
    args = ap.parse_args()
    try:
        if args.cmd == "built":
            built(args.dir, args.version)
            print(f"the three built files are {args.version}")
        elif args.cmd == "absent":
            absent(args.port, args.version)
            print(f"{PACKAGES[args.port][1]} {args.version} is not published yet")
        else:
            fetch(args.dir, args.require, args.wait)
    except CloudsmithError as e:
        print(f"::error::{e}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
