#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The two checks of spec CTR-PQZ-0049 on a Cargo workspace that builds the vendored Aerie (and the Aerie workspace itself).

aerie_lock_check.py sources <workspace dir>
    `cargo metadata --locked --offline --all-features` of the workspace: refuses any `akita-*` package with a git source
    (AKITA_FROM_GIT); the Aerie patch points every Akita crate at vendor/akita-e023b6a.
aerie_lock_check.py lock <Cargo.lock> [--vendored <aerie-49b6c21.VENDORED.md>]
    every crates.io and git package that an `aerie-*` or `akita-*` package of the lock reaches must be the upstream
    lock's (vendor/aerie-49b6c21's commit, read from its .git), version and source for version and source, except
    the rows of the two lists of VENDORED.md: "Lock moves" (a release ARCH-POS-0030 takes at once: name, upstream
    version, ours) and "Only in our lock" (name, version, the feature that brings it). Prints each allowed difference;
    exit 1 on any other (LOCK_DIFFERS / NOT_UPSTREAM).
"""

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AERIE = os.path.join(ROOT, "vendor", "aerie-49b6c21")
VENDORED = os.path.join(ROOT, "vendor", "aerie-49b6c21.VENDORED.md")


def sources(ws):
    env = dict(os.environ, RUSTUP_TOOLCHAIN=os.environ.get("RUSTUP_TOOLCHAIN", "1.100.1"))
    out = subprocess.run(
        # every feature: a workspace whose Aerie is behind a feature (pqz-ffi's `fndsa-multi`) is checked with it on
        ["cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features"],
        cwd=ws,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    pk = json.loads(out)["packages"]
    akita = [p for p in pk if p["name"].startswith("akita-")]
    bad = [p for p in akita if (p.get("source") or "").startswith("git+")]
    for p in bad:
        print(f"AKITA_FROM_GIT: {p['name']} {p['version']} {p['source']}")
    print(f"sources: {len(akita)} akita-* packages, {len(bad)} from git")
    return 1 if bad or not akita else 0


def table(md, heading):
    """the rows (cells) of the first markdown table under `## <heading>`"""
    rows, on = [], False
    for line in Path(md).read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            on = line[3:].strip().lower().startswith(heading.lower())
            continue
        if on and line.startswith("|"):
            cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
            if cells[0] and not set(cells[0]) <= set("-: ") and cells[0].lower() != "package":
                rows.append(cells)
    return rows


def pkgs(lock_text):
    return tomllib.loads(lock_text)["package"]


def lock(path, md):
    upstream = pkgs(
        subprocess.run(
            ["git", "-C", AERIE, "show", "HEAD:Cargo.lock"], check=True, capture_output=True, text=True
        ).stdout
    )
    ours = pkgs(Path(path).read_text(encoding="utf-8"))
    moves = {(r[0], r[2]): r[1] for r in table(md, "Lock moves")}
    extra = {(r[0], r[1]): r[2] for r in table(md, "Only in our lock")}
    up = {(p["name"], p["version"], p.get("source")) for p in upstream}
    up_names = {}
    for p in upstream:
        up_names.setdefault(p["name"], set()).add(p["version"])

    # the packages that an aerie-* or akita-* package reaches (a dependency entry is "name", "name version" or
    # "name version (source)")
    by_name = {}
    for p in ours:
        by_name.setdefault(p["name"], []).append(p)

    def resolve(dep):
        f = dep.split(" ")
        cands = by_name.get(f[0], [])
        if len(f) > 1:
            cands = [p for p in cands if p["version"] == f[1]]
        if len(cands) != 1:
            sys.exit(f"LOCK_UNREADABLE: {dep}")
        return cands[0]

    seen, todo = set(), [p for p in ours if p["name"].startswith(("aerie", "akita-"))]
    while todo:
        p = todo.pop()
        k = (p["name"], p["version"])
        if k in seen:
            continue
        seen.add(k)
        todo += [resolve(d) for d in p.get("dependencies", [])]

    bad = 0
    for p in sorted(ours, key=lambda p: (p["name"], p["version"])):
        k = (p["name"], p["version"])
        src = p.get("source")
        if k not in seen or src is None:
            continue  # not below Aerie or Akita; or a path package (the sources check covers akita-*)
        if (p["name"], p["version"], src) in up:
            continue
        if k in moves and moves[k] in up_names.get(p["name"], ()):
            print(f"allowed (lock move): {p['name']} {moves[k]} -> {p['version']}")
        elif k in extra and p["name"] not in up_names:
            print(f"allowed (only in our lock): {p['name']} {p['version']} ({extra[k]})")
        elif p["name"] in up_names:
            print(f"LOCK_DIFFERS: {p['name']} {p['version']} ({src}); upstream {sorted(up_names[p['name']])}")
            bad = 1
        else:
            print(f"NOT_UPSTREAM: {p['name']} {p['version']} ({src}), on neither list")
            bad = 1
    print(f"lock: {len(seen)} packages below aerie-* / akita-* in {path}; {'FAIL' if bad else 'ok'}")
    return bad


def main(a):
    if len(a) == 2 and a[0] == "sources":
        return sources(a[1])
    if len(a) in (2, 4) and a[0] == "lock":
        md = a[3] if len(a) == 4 and a[2] == "--vendored" else VENDORED
        return lock(a[1], md)
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
