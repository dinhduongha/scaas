#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The ARCH-POS-0030 check: every direct dependency on the newest stable release that is at least 14 days old.

  python3 scripts/deps_current.py [--cache DIR] [--today YYYY-MM-DD] [-v]

Lists the direct dependencies of every committed manifest outside legacy/, runs/, vendor/, lib/, node_modules/ and
target/: Cargo (with the nearest Cargo.lock), npm (package-lock.json), pub (pubspec.lock), Go modules, PyPI
(requirements*.txt, pyproject.toml, ruff's required-version), NuGet, CMake FetchContent, GitHub Actions, the pins of
scripts/vendor.sh, and the toolchains (rust-toolchain.toml, foundry.toml's solc, the workflows' Foundry, .NET target
frameworks, Ubuntu (runners, Docker bases), Node.js, Java and the Android NDK of the workflows and Dockerfiles). Each is
compared with the newest release that is stable, not yanked (unlisted, retracted) and published at least 14 days
before today. Where the upstream publishes an LTS line (owner 2026-11-29: .NET, Node.js, Java, Ubuntu, the Android NDK;
LTS_KEYS below), the target is the newest LTS release instead, a newer non-LTS release is no target, and a version on a
line that is not LTS fails (NON-LTS) unless it is behind anyway. Written exceptions: scripts/deps_exceptions.toml
(format in that file).

Exit 0: nothing behind, or only a patch behind (WARN). Exit 1: a major or minor behind (a 0.x minor and a 0.0.x patch
count as major) or a pre-release pin without an exception (FAIL), or an exception past its review date (EXPIRED).
Exit 2: a row could not be checked (UNCHECKED: a registry did not answer); never a silent green.
Registries: crates.io (1 request a second), registry.npmjs.org, pub.dev, proxy.golang.org, pypi.org, api.nuget.org,
the .NET release index, api.github.com (GITHUB_TOKEN if set). User-Agent `scaas-deps-check`; nothing else is sent.
"""

import argparse
import datetime as dt
import fnmatch
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXCLUDED = {"legacy", "runs", "vendor", "lib", "node_modules", "target"}
UA = "scaas-deps-check"
MIN_AGE = dt.timedelta(days=14)


class Row:
    """One direct dependency: ecosystem, manifest path, package name, the version in use, and the registry key."""

    def __init__(self, eco, manifest, name, current, key=None, note=""):
        self.eco, self.manifest, self.name, self.current = eco, manifest, name, current
        self.key = key or name  # what the registry is asked for (a crate name, owner/repo, ...)
        self.note = note
        self.status, self.target, self.exc, self.level = "OK", None, None, None

    def __repr__(self):
        return f"Row({self.eco}, {self.manifest}, {self.name}, {self.current})"


# ---------------------------------------------------------------------------------------------------- versions


def vparts(v):
    """The numeric release of a version string: 'v1.2.3-rc.1' -> (1, 2, 3); None when there is no number."""
    m = re.search(r"(\d+(?:\.\d+)*)", v or "")
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def is_pre(v):
    """A pre-release: semver `-...` (Cargo, npm, pub, NuGet, Go, tags) or PEP 440 a / b / rc / dev."""
    s = re.sub(r"^[^\d]*", "", v or "").split("+")[0]  # without a tag prefix (v, llvmorg-) and build metadata
    return "-" in s or bool(re.search(r"(?i)\d(a|b|c|rc|alpha|beta|pre|preview|dev)\d*$|\.dev\d*$", s))


def level(cur, tgt):
    """How far `cur` is behind `tgt` (numeric parts): None (not behind), 'major', 'minor' or 'patch'. A 0.x minor and a
    0.0.x patch count as major. A floating ref (v7) compares only the parts it has."""
    n = len(cur)
    t = tuple(tgt) + (0,) * max(0, n - len(tgt))
    if tuple(cur) >= t[:n]:
        return None
    if cur[0] != t[0]:
        return "major"
    if n == 1:
        return None
    if cur[1] != t[1]:
        return "major" if cur[0] == 0 else "minor"
    if cur[0] == 0 and cur[1] == 0:
        return "major"
    return "patch"


def target(releases, today):
    """The newest stable, not yanked release published at least 14 days before today: (version, date) or None.
    `releases` holds (version, date or None, yanked) rows; a release without a date is taken as old enough."""
    best = None
    for v, d, yanked in releases:
        p = vparts(v)
        if yanked or p is None or is_pre(v) or (d is not None and today - d < MIN_AGE):
            continue
        if best is None or p > vparts(best[0]):
            best = (v, d)
    return best


def date_of(s):
    return dt.date.fromisoformat(s[:10]) if s else None


# ---------------------------------------------------------------------------------------------------- manifests


def tracked(root):
    out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True).stdout.decode()
    return sorted(f for f in out.split("\0") if f and not EXCLUDED & set(f.split("/")[:-1]))


def read(root, f):
    with open(os.path.join(root, f), encoding="utf-8") as h:
        return h.read()


def nearest(root, f, name):
    """The nearest `name` (a lock file) in f's directory or above it, inside root."""
    d = os.path.dirname(f)
    while True:
        p = os.path.join(d, name)
        if os.path.isfile(os.path.join(root, p)):
            return p
        if not d:
            return None
        d = os.path.dirname(d)


def line_of(p):
    """The compatible line of a numeric version: (major,) or (0, minor) or (0, 0, patch)."""
    if p[0]:
        return p[:1]
    if len(p) > 1 and p[1]:
        return p[:2]
    return p[:3]


def cargo_rows(root, f, locks):
    m = tomllib.loads(read(root, f))
    lock = nearest(root, f, "Cargo.lock")
    if lock and lock not in locks:
        try:
            pk = tomllib.loads(read(root, lock)).get("package", [])
        except (OSError, tomllib.TOMLDecodeError):
            pk = []
        locks[lock] = {}
        for p in pk:
            locks[lock].setdefault(p["name"], []).append(p["version"])
    locked = locks.get(lock, {})
    tables = [m.get("workspace", {}).get("dependencies", {})]
    for t in [m] + list(m.get("target", {}).values()):
        tables += [t.get(k, {}) for k in ("dependencies", "dev-dependencies", "build-dependencies")]
    rows = []
    for t in tables:
        for dep, spec in t.items():
            spec = {"version": spec} if isinstance(spec, str) else spec
            if spec.get("workspace") or "path" in spec and "version" not in spec:
                continue
            name = spec.get("package", dep)
            if "git" in spec:
                rows.append(Row("cargo", f, name, spec.get("rev") or spec.get("tag") or "git", note="git"))
                continue
            req = spec.get("version", "")
            base = re.search(r"\d[\w.+-]*", req)
            if not base:
                continue
            cur = base.group(0)
            bp = vparts(cur)
            same = [v for v in locked.get(name, []) if vparts(v) and line_of(vparts(v)) == line_of(bp)]
            if same and not req.strip().startswith("="):
                cur = max(same, key=lambda v: (vparts(v), not is_pre(v)))
            rows.append(Row("cargo", f, name, cur))
    return rows


def npm_rows(root, f):
    m = json.loads(read(root, f))
    lock = os.path.join(os.path.dirname(f), "package-lock.json")
    pk = json.loads(read(root, lock)).get("packages", {}) if os.path.isfile(os.path.join(root, lock)) else {}
    rows = []
    for k in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, req in m.get(k, {}).items():
            key = name
            if req.startswith("npm:"):  # an alias: npm:<package>@<range>
                key, _, req = req[4:].rpartition("@")
            if not re.match(r"^[\^~>=<\s]*\d", req):
                continue  # file:, git, link:, workspace:, a dist-tag
            cur = pk.get(f"node_modules/{name}", {}).get("version") or re.search(r"\d[\w.+-]*", req).group(0)
            rows.append(Row("npm", f, name, cur, key=key))
    return rows


def yaml_section(text, section):
    """name -> scalar value (or '' for a nested map) of a top-level YAML section with two-space keys (pubspec)."""
    out, inside, name = {}, False, None
    for ln in text.splitlines():
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        if not ln.startswith(" "):
            inside = ln.split(":")[0].strip() == section
            continue
        if inside:
            m = re.match(r"^  ([A-Za-z0-9_]+):\s*(.*)$", ln)
            if m:
                name = m.group(1)
                out[name] = m.group(2).strip().strip("'\"")
            elif name and ln.startswith("    "):
                out[name] += " " + ln.strip()
    return out


def pub_rows(root, f):
    text = read(root, f)
    lockf = os.path.join(os.path.dirname(f), "pubspec.lock")
    locked = {}
    if os.path.isfile(os.path.join(root, lockf)):
        for name, body in yaml_section(read(root, lockf), "packages").items():
            v = re.search(r'version: "?([\w.+-]+)', body)
            if v:
                locked[name] = v.group(1)
    rows = []
    for sec in ("dependencies", "dev_dependencies"):
        for name, val in yaml_section(text, sec).items():
            if re.search(r"\b(sdk|path|git):", val):
                continue
            base = re.search(r"\d[\w.+-]*", val)
            cur = locked.get(name) or (base.group(0) if base else None)
            if cur:
                rows.append(Row("pub", f, name, cur))
    return rows


def go_rows(root, f):
    rows, block = [], False
    for ln in read(root, f).splitlines():
        s = ln.strip()
        if s.startswith("require ("):
            block = True
            continue
        if block and s == ")":
            block = False
            continue
        if s.startswith("require ") and not s.endswith("("):
            s, block1 = s[len("require ") :], True
        else:
            block1 = block
        if block1 and "// indirect" not in s:
            parts = s.split()
            if len(parts) >= 2:
                rows.append(Row("go", f, parts[0], parts[1]))
    return rows


def pep508(spec):
    """(name, exact-or-compatible version) of a requirement, or None when it is unpinned (>=, no specifier)."""
    m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(===|==|~=)\s*([\w.!+-]+)", spec)
    return (m.group(1), m.group(4)) if m else None


def py_rows(root, f):
    rows = []
    if f.endswith(".txt"):
        reqs = [ln.split("#")[0].split(";")[0] for ln in read(root, f).splitlines()]
        reqs = [r for r in reqs if r.strip() and not r.strip().startswith("-")]
    else:
        m = tomllib.loads(read(root, f))
        p = m.get("project", {})
        reqs = list(p.get("dependencies", [])) + list(m.get("build-system", {}).get("requires", []))
        for extra in p.get("optional-dependencies", {}).values():
            reqs += extra
        rv = m.get("tool", {}).get("ruff", {}).get("required-version")
        if rv:
            reqs.append("ruff" + rv)
    for r in reqs:
        nv = pep508(r)
        if nv:
            rows.append(Row("pypi", f, nv[0].lower(), nv[1]))
    return rows


def nuget_rows(root, f):
    rows = []
    for el in ET.fromstring(read(root, f)).iter():
        tag = el.tag.split("}")[-1]
        if tag in ("PackageReference", "PackageVersion") and el.get("Version"):
            rows.append(Row("nuget", f, el.get("Include") or el.get("Update"), el.get("Version")))
        if tag in ("TargetFramework", "TargetFrameworks") and el.text:
            for tfm in el.text.split(";"):
                m = re.match(r"^net(\d+\.\d+)", tfm.strip())
                if m:
                    rows.append(Row("dotnet", f, "net", m.group(1), key="dotnet"))
    return rows


def gh_repo(url):
    m = re.match(r"https://github\.com/([^/]+/[^/.]+?)(?:\.git)?/?$", url)
    return m.group(1) if m else None


def cmake_rows(root, f):
    rows = []
    text = re.sub(r"#.*", "", read(root, f))
    for m in re.finditer(r"FetchContent_Declare\s*\(([^)]*)\)", text):
        a = m.group(1).split()
        kv = {a[i]: a[i + 1] for i in range(len(a) - 1)}
        repo = gh_repo(kv.get("GIT_REPOSITORY", ""))
        tag = kv.get("GIT_TAG")
        if repo and tag:
            if re.fullmatch(r"[0-9a-f]{40}", tag):
                rows.append(Row("cmake", f, repo, tag, note="commit"))
            else:
                rows.append(Row("cmake", f, repo, tag))
    return rows


def actions_rows(root, f):
    rows = []
    for ln in read(root, f).splitlines():
        m = re.match(r"^\s*(?:-\s+)?uses:\s*([\w.-]+/[\w.-]+)(?:/[\w./-]*)?@([\w.-]+)\s*(?:#\s*(v?\d[\w.-]*))?", ln)
        if not m:
            continue
        repo, ref, comment = m.groups()
        if re.fullmatch(r"[0-9a-f]{40}", ref):
            rows.append(Row("actions", f, repo, comment or ref, note="" if comment else "commit"))
        elif vparts(ref):
            rows.append(Row("actions", f, repo, ref))
        else:
            rows.append(Row("actions", f, repo, ref, note="branch"))
    # the Foundry the workflows install: `version: vX.Y.Z` under foundry-toolchain or the local action (.github/actions/foundry)
    for m in re.finditer(
        r"(?:foundry-rs/foundry-toolchain@\S+|\./\.github/actions/foundry)[^\n]*\n(?:\s+[^\n]*\n)*?\s+version:\s*(v?\d[\w.]*)",
        read(root, f),
    ):
        rows.append(Row("toolchain", f, "foundry", m.group(1), key="gh:foundry-rs/foundry"))
    return rows + lts_rows(f, read(root, f))


# the LTS-line toolchains a workflow or a Dockerfile names (a matrix expression or `ubuntu-latest` is no version)
LTS_PATTERNS = [
    ("ubuntu", r"^\s*runs-on:\s*ubuntu-(\d+\.\d+)\s*$"),
    ("ubuntu", r"^\s*FROM\s+(?:docker\.io/(?:library/)?)?ubuntu:(\d+\.\d+)\b"),
    ("node", r"^\s*node-version:\s*[\"']?(\d[\d.]*)[\"']?\s*(?:#.*)?$"),
    ("node", r"^\s*ARG\s+NODE_VERSION=(\d[\d.]*)\s*$"),
    ("java", r"^\s*java-version:\s*[\"']?(\d+)[\"']?\s*(?:#.*)?$"),
    ("ndk", r"^\s*ANDROID_NDK_VERSION:\s*[\"']?(\d[\d.]*)[\"']?\s*(?:#.*)?$"),
]


def lts_rows(f, text):
    return [
        Row("toolchain", f, name, m.group(1), key=name)
        for name, rx in LTS_PATTERNS
        for m in re.finditer(rx, text, re.M)
    ]


def vendor_rows(root, f):
    text = read(root, f)
    m = re.search(r"^PINS='\n(.*?)^'", text, re.S | re.M)
    rows = []
    for ln in m.group(1).splitlines() if m else []:
        c = ln.split("|")
        if len(c) < 7:
            continue
        _, d, kind, pkg, ver = c[:5]
        if kind == "crate":
            rows.append(Row("cargo", f, pkg, ver, note=f"vendor/{d}"))
        elif kind == "git" and gh_repo(pkg):
            rows.append(Row("vendor", f, d, ver, key=gh_repo(pkg), note="commit"))
    return rows


def toolchain_rows(root, f):
    if f.endswith("rust-toolchain.toml"):
        ch = tomllib.loads(read(root, f)).get("toolchain", {}).get("channel", "")
        return [Row("toolchain", f, "rust", ch, key="gh:rust-lang/rust")] if vparts(ch) else []
    if f.endswith("foundry.toml"):
        p = tomllib.loads(read(root, f)).get("profile", {}).get("default", {})
        v = p.get("solc_version") or p.get("solc")
        return [Row("toolchain", f, "solc", v, key="gh:argotorg/solidity")] if v and vparts(v) else []
    return []


def collect(root):
    rows, locks = [], {}
    for f in tracked(root):
        b = os.path.basename(f)
        try:
            if b == "Cargo.toml":
                rows += cargo_rows(root, f, locks)
            elif b == "package.json":
                rows += npm_rows(root, f)
            elif b == "pubspec.yaml":
                rows += pub_rows(root, f)
            elif b == "go.mod":
                rows += go_rows(root, f)
            elif re.fullmatch(r"requirements[\w.-]*\.txt|pyproject\.toml", b):
                rows += py_rows(root, f)
            elif b.endswith(".csproj") or b in ("Directory.Build.props", "Directory.Packages.props"):
                rows += nuget_rows(root, f)
            elif b == "CMakeLists.txt":
                rows += cmake_rows(root, f)
            elif f.startswith(".github/workflows/") and b.endswith((".yml", ".yaml")):
                rows += actions_rows(root, f)
            elif f == "scripts/vendor.sh":
                rows += vendor_rows(root, f)
            elif b in ("rust-toolchain.toml", "foundry.toml"):
                rows += toolchain_rows(root, f)
            elif re.fullmatch(r"(?:[\w.-]+\.)?Dockerfile(?:\.[\w-]+)?", b) and not b.endswith("dockerignore"):
                rows += lts_rows(f, read(root, f))
        except (OSError, ValueError, ET.ParseError, tomllib.TOMLDecodeError) as e:
            rows.append(Row("manifest", f, b, "-", note=f"unreadable: {e}"))
    seen = set()  # one row per manifest, name and version (target tables and repeated steps say it again)
    return [
        r
        for r in rows
        if not ((r.eco, r.manifest, r.name, r.current) in seen or seen.add((r.eco, r.manifest, r.name, r.current)))
    ]


# ---------------------------------------------------------------------------------------------------- registries


class Net:
    """GET with a fixed User-Agent, an optional on-disk cache (one file per URL) and crates.io's one request a second."""

    def __init__(self, cache=None):
        self.cache, self.last = cache, {}

    def fetch(self, url):
        path = os.path.join(self.cache, hashlib.sha256(url.encode()).hexdigest()) if self.cache else None
        if path and os.path.exists(path):
            with open(path, "rb") as h:
                return h.read()
        host = urllib.parse.urlparse(url).hostname
        wait = (1.0 if host == "crates.io" else 0.2) - (time.monotonic() - self.last.get(host, 0))
        if wait > 0:
            time.sleep(wait)
        hdr = {"User-Agent": UA}
        if host == "api.github.com" and os.environ.get("GITHUB_TOKEN"):
            hdr["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
        with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=60) as r:
            body = r.read()
        self.last[host] = time.monotonic()
        if body[:2] == b"\x1f\x8b":
            body = gzip.decompress(body)
        if path:
            os.makedirs(self.cache, exist_ok=True)
            with open(path, "wb") as h:
                h.write(body)
        return body

    def get(self, url):
        return json.loads(self.fetch(url))

    def text(self, url):
        return self.fetch(url).decode()


def go_escape(mod):
    return re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), mod)


def releases(net, eco, key, today):
    """(version, date, yanked) rows of one package, from its registry."""
    q = urllib.parse.quote
    if eco == "cargo":
        d = net.get(f"https://crates.io/api/v1/crates/{q(key)}/versions?per_page=100&sort=semver")
        return [(v["num"], date_of(v["created_at"]), v["yanked"]) for v in d["versions"]]
    if eco == "npm":
        d = net.get("https://registry.npmjs.org/" + q(key, safe="@"))
        t = d.get("time", {})
        # an unpublished version leaves `versions`; a deprecated one stays installable and counts
        return [(v, date_of(t.get(v)), False) for v in d.get("versions", {})]
    if eco == "pub":
        d = net.get(f"https://pub.dev/api/packages/{q(key)}")
        return [(v["version"], date_of(v.get("published")), bool(v.get("retracted"))) for v in d["versions"]]
    if eco == "pypi":
        d = net.get(f"https://pypi.org/pypi/{q(key)}/json")
        out = []
        for v, files in d["releases"].items():
            if files:
                out.append((v, date_of(min(x["upload_time_iso_8601"] for x in files)), all(x["yanked"] for x in files)))
        return out
    if eco == "nuget":
        d = net.get(f"https://api.nuget.org/v3/registration5-gz-semver2/{q(key.lower())}/index.json")
        out = []
        for page in d["items"]:
            items = page["items"] if "items" in page else net.get(page["@id"])["items"]
            for it in items:
                e = it["catalogEntry"]
                out.append((e["version"], date_of(e.get("published")), not e.get("listed", True)))
        return out
    if eco == "go":
        mod = go_escape(key)
        vs = net.text(f"https://proxy.golang.org/{mod}/@v/list").split()
        stable = sorted((v for v in vs if vparts(v) and not is_pre(v)), key=vparts, reverse=True)
        out = []
        for v in stable:  # newest first, until one is old enough
            d = date_of(net.get(f"https://proxy.golang.org/{mod}/@v/{v}.info")["Time"])
            out.append((v, d, False))
            if today - d >= MIN_AGE:
                break
        return out
    if eco == "dotnet":
        d = net.get("https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/releases-index.json")
        out = []
        for c in d["releases-index"]:
            if c.get("support-phase") in ("preview", "go-live") or c.get("release-type") != "lts":
                continue  # LTS only (owner 2026-11-29): an STS channel is no target
            # ponytail: the channel's GA date is known only when its latest release is X.Y.0; a later patch means
            # GA was a month or more before, taken as old enough
            ga = date_of(c["latest-release-date"]) if c["latest-release"] == c["channel-version"] + ".0" else None
            out.append((c["channel-version"], ga, False))
        return out
    if eco == "toolchain" and key in LTS_KEYS:
        return lts_releases(net, key)
    if eco in ("actions", "cmake", "vendor", "toolchain"):
        repo = key[3:] if key.startswith("gh:") else key
        rel = net.get(f"https://api.github.com/repos/{repo}/releases?per_page=100")
        out = [
            (r["tag_name"], date_of(r["published_at"]), False) for r in rel if not r["draft"] and not r["prerelease"]
        ]
        if not out:  # a project that only tags: the newest numeric tag, dated by its commit
            tags = [
                t
                for t in net.get(f"https://api.github.com/repos/{repo}/tags?per_page=100")
                if vparts(t["name"]) and not is_pre(t["name"])
            ]
            tags.sort(key=lambda t: vparts(t["name"]), reverse=True)
            for t in tags[:3]:
                c = net.get(t["commit"]["url"])
                out.append((t["name"], date_of(c["commit"]["committer"]["date"]), False))
        return out
    raise ValueError(f"no registry for {eco}")


# Upstreams that publish an LTS line (owner 2026-11-29): only their LTS releases are targets. The line of a version:
# its first two numbers for .NET and Ubuntu (10.0, 26.04), its major for the others.
LTS_KEYS = {"dotnet", "ubuntu", "node", "java", "ndk"}


def lts_line(key, v):
    p = vparts(v) or ()
    return p[:2] if key in ("dotnet", "ubuntu") else p[:1]


def lts_releases(net, key):
    """(version, date, yanked) of the LTS releases of one LTS-line toolchain."""
    if key == "ubuntu":  # Launchpad's series: an LTS is an even year's .04, released
        d = net.get("https://api.launchpad.net/1.0/ubuntu/series")
        return [
            (e["version"], date_of(e["datereleased"]), False)
            for e in d["entries"]
            if e.get("datereleased") and re.fullmatch(r"\d*[02468]\.04", e["version"])
        ]
    if key == "node":  # nodejs.org's index: `lts` names the line's codename, false before it enters LTS
        return [
            (e["version"], date_of(e["date"]), False)
            for e in net.get("https://nodejs.org/dist/index.json")
            if e.get("lts")
        ]
    if key == "java":  # Adoptium (Temurin, the distribution setup-java takes here): the LTS feature releases
        d = net.get("https://api.adoptium.net/v3/info/available_releases")
        return [(str(v), None, False) for v in d["available_lts_releases"]]
    if key == "ndk":  # the NDK wiki names each supported LTS (`### NDK r30 (2026 LTS)`); rNNx -> NN.(x - a)
        lts = {int(n) for n in re.findall(r"^### NDK r(\d+)\w* \(\d{4} LTS\)", net.text(NDK_WIKI), re.M)}
        out = []
        for r in net.get("https://api.github.com/repos/android/ndk/releases?per_page=100"):
            m = re.fullmatch(r"r(\d+)([a-z]?)", r["tag_name"])
            if m and int(m.group(1)) in lts and not r["draft"] and not r["prerelease"]:
                minor = ord(m.group(2)) - ord("a") if m.group(2) else 0
                out.append((f"{m.group(1)}.{minor}", date_of(r["published_at"]), False))
        return out
    raise ValueError(f"no LTS source for {key}")


NDK_WIKI = "https://raw.githubusercontent.com/wiki/android/ndk/Home.md"


def commit_behind(net, repo, pin, today):
    """A vendored git commit against the newest release (or, for a project without releases, its default branch):
    (status, target) with status None (current) or 'commit'."""
    rel = [
        r
        for r in net.get(f"https://api.github.com/repos/{repo}/releases?per_page=100")
        if not r["draft"] and not r["prerelease"] and today - date_of(r["published_at"]) >= MIN_AGE
    ]
    if rel:
        rel.sort(key=lambda r: vparts(r["tag_name"]) or (), reverse=True)
        ref = rel[0]["tag_name"]
    else:
        ref = net.get(f"https://api.github.com/repos/{repo}")["default_branch"]
    c = net.get(f"https://api.github.com/repos/{repo}/compare/{q_ref(ref)}...{pin}")
    return (None if c["status"] in ("identical", "ahead") else "commit"), f"{ref} ({c['behind_by']} commits)"


def q_ref(ref):
    return urllib.parse.quote(ref, safe="")


# ---------------------------------------------------------------------------------------------------- exceptions


def load_exceptions(path):
    if not os.path.exists(path):
        return []
    with open(path, "rb") as h:
        rows = tomllib.load(h).get("exception", [])
    need = ("name", "ecosystem", "line", "reason", "ends", "review")
    for e in rows:
        miss = [k for k in need if not str(e.get(k, "")).strip()]
        if miss:
            raise ValueError(f"exception {e.get('name')!r}: missing {', '.join(miss)}")
        e["review"] = e["review"] if isinstance(e["review"], dt.date) else dt.date.fromisoformat(str(e["review"]))
        e["used"] = False
    return rows


def find_exception(exceptions, row):
    for e in exceptions:
        if (
            e["ecosystem"] == row.eco
            and fnmatch.fnmatchcase(row.name, e["name"])
            and row.current.lstrip("v").startswith(str(e["line"]).lstrip("v"))
            and row.manifest.startswith(e.get("path", ""))
        ):
            return e
    return None


# ---------------------------------------------------------------------------------------------------- check


def check(rows, net, exceptions, today):
    cache = {}
    for r in rows:
        if r.note in ("branch", "git") or r.eco == "manifest":
            r.status = "SKIP" if r.eco != "manifest" else "UNCHECKED"
            continue
        try:
            if r.note == "commit":
                if r.eco not in ("vendor", "cmake", "actions"):
                    r.status = "SKIP"
                    continue
                key = ("commit", r.key, r.current)
                if key not in cache:
                    cache[key] = commit_behind(net, r.key, r.current, today)
                lv, r.target = cache[key]
            else:
                eco = "toolchain" if r.key.startswith("gh:") else r.eco
                key = (eco, r.key)
                if key not in cache:
                    cache[key] = releases(net, eco, r.key, today)
                t = target(cache[key], today)
                if t is None:
                    r.status, r.note = "UNCHECKED", "no stable release at least 14 days old"
                    continue
                r.target = t[0]
                cur = vparts(r.current)
                lv = "pre-release" if is_pre(r.current) and not (cur and vparts(t[0]) > cur) else None
                lv = lv or (level(cur, vparts(t[0])) if cur else None)
                if lv is None and r.key in LTS_KEYS:  # not behind the newest LTS, but on a line that is not LTS
                    lines = {lts_line(r.key, v) for v, _, _ in cache[key]}
                    lv = None if lts_line(r.key, r.current) in lines else "non-LTS"
        except (urllib.error.URLError, OSError, KeyError, ValueError, TypeError) as e:
            r.status, r.note = "UNCHECKED", f"{type(e).__name__}: {e}"
            continue
        if lv is None:
            continue
        r.level = lv
        e = find_exception(exceptions, r)
        if e:
            e["used"] = True
            r.status, r.exc = "HELD", e
        else:
            r.status = "WARN" if lv == "patch" else "FAIL"
    return rows


def report(rows, exceptions, today, verbose=False, out=sys.stdout):
    order = {"FAIL": 0, "UNCHECKED": 1, "WARN": 2, "HELD": 3, "SKIP": 4, "OK": 5}
    for r in sorted(rows, key=lambda r: (order[r.status], r.eco, r.name, r.manifest)):
        if r.status in ("OK", "SKIP") and not verbose:
            continue
        s = f"{r.status:9} {r.eco:9} {r.name} {r.current}"
        if r.target:
            s += f" -> {r.target}"
        if r.level:
            s += f" ({r.level})"
        s += f"  {r.manifest}"
        if r.exc:
            s += f"  [{r.exc['reason']}; ends {r.exc['ends']}; review {r.exc['review']}]"
        elif r.note:
            s += f"  [{r.note}]"
        print(s, file=out)
    expired = [e for e in exceptions if e["review"] < today]
    for e in expired:
        print(f"EXPIRED   {e['ecosystem']:9} {e['name']} {e['line']}: review date {e['review']} has passed", file=out)
    for e in exceptions:
        if not e["used"] and e not in expired:
            print(f"STALE     {e['ecosystem']:9} {e['name']} {e['line']}: no row behind is held by it", file=out)
    n = {k: sum(r.status == k for r in rows) for k in order}
    print(
        f"deps_current: {len(rows)} rows: "
        + ", ".join(f"{v} {k.lower()}" for k, v in n.items())
        + f", {len(expired)} expired exception(s)",
        file=out,
    )
    if n["FAIL"] or expired:
        return 1
    return 2 if n["UNCHECKED"] else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=ROOT)
    ap.add_argument("--exceptions", default=os.path.join(ROOT, "scripts", "deps_exceptions.toml"))
    ap.add_argument("--cache", help="keep each registry answer in DIR and reuse it (local runs)")
    ap.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today())
    ap.add_argument("-v", "--verbose", action="store_true", help="also list the rows that are current or skipped")
    a = ap.parse_args(argv)
    exceptions = load_exceptions(a.exceptions)
    rows = check(collect(a.root), Net(a.cache), exceptions, a.today)
    return report(rows, exceptions, a.today, a.verbose)


if __name__ == "__main__":
    sys.exit(main())
