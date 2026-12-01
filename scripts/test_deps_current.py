#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""Offline tests of scripts/deps_current.py: fixture manifests in a temporary git tree, fixture registry answers in the
shape each registry sends, and positive controls (a row behind fails, then the exception holds it, then a passed review
date fails again). Run: python3 scripts/test_deps_current.py"""

import datetime as dt
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import deps_current as dc  # noqa: E402

TODAY = dt.date(2026, 11, 29)
OLD = "2026-10-01T00:00:00Z"  # older than 14 days
NEW = "2026-11-25T00:00:00Z"  # younger than 14 days

FILES = {
    "Cargo.toml": """
[workspace]
members = ["a"]
[workspace.dependencies]
serde = "1.0"
""",
    "Cargo.lock": """
version = 4
[[package]]
name = "serde"
version = "1.0.200"
[[package]]
name = "rand"
version = "0.8.5"
[[package]]
name = "rand"
version = "0.9.1"
""",
    "a/Cargo.toml": """
[package]
name = "a"
[dependencies]
serde = { workspace = true }
local = { path = "../local" }
rand = "0.8"
exact = "=2.0.0"
gitdep = { git = "https://example.invalid/x", rev = "abc" }
[target.'cfg(unix)'.dev-dependencies]
rnd = { package = "rand", version = "0.9" }
""",
    "legacy/Cargo.toml": '[dependencies]\nancient = "0.1"\n',
    "web/package.json": json.dumps(
        {"dependencies": {"left": "^1.2.0", "loc": "file:../x"}, "devDependencies": {"al": "npm:real@^3.0.0"}}
    ),
    "web/package-lock.json": json.dumps({"packages": {"node_modules/left": {"version": "1.4.0"}}}),
    "dart/pubspec.yaml": "name: x\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  ffi: ^2.1.0\n  flutter:\n"
    "    sdk: flutter\ndev_dependencies:\n  test: 1.25.0\n",
    "dart/pubspec.lock": 'packages:\n  ffi:\n    dependency: "direct main"\n    source: hosted\n    version: "2.1.3"\n',
    "go/go.mod": "module x\n\ngo 1.25.0\n\nrequire (\n\tgolang.org/x/crypto v0.52.0\n\tgithub.com/Foo/bar v1.1.0 // indirect\n)\n"
    "require filippo.io/edwards25519 v1.1.1\n",
    "py/requirements.txt": "pycryptodome==3.19.1  # pin\nloose>=1.0\n-r other.txt\n",
    "pyproject.toml": '[project]\ndependencies = ["py_ecc==6.0.0"]\n[tool.ruff]\nrequired-version = "==0.16.4"\n',
    "cs/B.csproj": "<Project><PropertyGroup><TargetFramework>net11.0</TargetFramework></PropertyGroup></Project>",
    ".github/workflows/lts.yml": 'jobs:\n  a:\n    runs-on: ubuntu-26.04\n    env:\n      ANDROID_NDK_VERSION: "30.0.16248370"\n'
    "    steps:\n      - uses: actions/setup-node@v7\n        with:\n          node-version: 26.8.1\n"
    "      - uses: actions/setup-node@v7\n        with:\n          node-version: 26.13.1 # the newest LTS\n"
    '      - uses: actions/setup-java@v6\n        with:\n          java-version: "17"\n'
    "      - uses: actions/setup-java@v6\n        with:\n          java-version: 25\n"
    "  b:\n    runs-on: ${{ matrix.os }}\n  c:\n    runs-on: ubuntu-latest\n",
    "img/Dockerfile": "FROM ubuntu:24.04@sha256:" + "a" * 64 + "\nARG NODE_VERSION=27.2.0\n",
    "img/Dockerfile.dockerignore": "FROM ubuntu:20.04\n",
    "cs/A.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework>'
    '</PropertyGroup><ItemGroup><PackageReference Include="NUnit" Version="4.3.2" /></ItemGroup></Project>',
    "cpp/CMakeLists.txt": "FetchContent_Declare(json GIT_REPOSITORY https://github.com/nlohmann/json.git GIT_TAG v3.11.3)\n"
    "# FetchContent_Declare(no GIT_REPOSITORY https://github.com/a/b GIT_TAG 1.0)\n",
    ".github/workflows/w.yml": "jobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n"
    "      - uses: taiki-e/install-action@" + "c" * 40 + " # v2.90.3 (pinned)\n"
    "      - uses: dtolnay/rust-toolchain@master\n"
    "      - uses: foundry-rs/foundry-toolchain@v1\n        with:\n          version: v1.8.5\n",
    "scripts/vendor.sh": "PINS='\ncore|falcon-rs-0.3.1|crate|falcon-rs|0.3.1|sha|tree\n"
    "kat|lazer-3330e48|git|https://github.com/lazer-crypto/lazer|" + "3" * 40 + "|sha|tree\n'\n",
    "rust-toolchain.toml": '[toolchain]\nchannel = "1.97.1"\n',
    "evm/foundry.toml": '[profile.default]\nsolc_version = "0.8.37"\n',
}


def gh(tag, when=OLD, pre=False):
    return {"tag_name": tag, "published_at": when, "draft": False, "prerelease": pre}


def crate(*vs):
    return {"versions": [{"num": v, "created_at": w, "yanked": y} for v, w, y in vs], "meta": {}}


REG = {
    "https://crates.io/api/v1/crates/rand/versions?per_page=100&sort=semver": crate(
        ("0.10.0", NEW, False), ("0.9.2", OLD, False), ("0.9.1", OLD, False), ("0.8.5", OLD, False)
    ),
    "https://crates.io/api/v1/crates/exact/versions?per_page=100&sort=semver": crate(
        ("2.1.0", OLD, True), ("2.0.1", OLD, False), ("2.0.0", OLD, False)
    ),
    "https://crates.io/api/v1/crates/serde/versions?per_page=100&sort=semver": crate(
        ("1.0.201-rc.1", OLD, False), ("1.0.200", OLD, False)
    ),
    "https://crates.io/api/v1/crates/falcon-rs/versions?per_page=100&sort=semver": crate(
        ("0.4.0", OLD, False), ("0.3.1", OLD, False)
    ),
    "https://registry.npmjs.org/left": {
        "versions": {"1.4.0": {}, "1.5.0": {"deprecated": "x"}},
        "time": {"1.4.0": OLD, "1.5.0": OLD},
    },
    "https://registry.npmjs.org/real": {"versions": {"3.0.0": {}}, "time": {"3.0.0": OLD}},
    "https://pub.dev/api/packages/ffi": {
        "versions": [{"version": "2.1.3", "published": OLD}, {"version": "2.2.0", "published": OLD, "retracted": True}]
    },
    "https://pub.dev/api/packages/test": {
        "versions": [{"version": "1.25.0", "published": OLD}, {"version": "1.26.0", "published": OLD}]
    },
    "https://proxy.golang.org/golang.org/x/crypto/@v/list": "v0.52.0\nv0.59.0\nv0.60.0\n",
    "https://proxy.golang.org/golang.org/x/crypto/@v/v0.60.0.info": {"Time": NEW},
    "https://proxy.golang.org/golang.org/x/crypto/@v/v0.59.0.info": {"Time": OLD},
    "https://proxy.golang.org/filippo.io/edwards25519/@v/list": "v1.1.1\nv1.2.0-rc.1\n",
    "https://proxy.golang.org/filippo.io/edwards25519/@v/v1.1.1.info": {"Time": OLD},
    "https://pypi.org/pypi/pycryptodome/json": {
        "releases": {
            "3.19.1": [{"upload_time_iso_8601": OLD, "yanked": False}],
            "3.24.1": [{"upload_time_iso_8601": OLD, "yanked": False}],
            "4.0.0b1": [{"upload_time_iso_8601": OLD, "yanked": False}],
        }
    },
    "https://pypi.org/pypi/py_ecc/json": {
        "releases": {
            "6.0.0": [{"upload_time_iso_8601": OLD, "yanked": False}],
            "8.0.0": [{"upload_time_iso_8601": OLD, "yanked": True}],
        }
    },
    "https://pypi.org/pypi/ruff/json": {
        "releases": {
            "0.16.4": [{"upload_time_iso_8601": OLD, "yanked": False}],
            "0.17.6": [{"upload_time_iso_8601": NEW, "yanked": False}],
        }
    },
    "https://api.nuget.org/v3/registration5-gz-semver2/nunit/index.json": {
        "items": [{"@id": "page1", "lower": "4.0.0", "upper": "5.0.0"}]
    },
    "page1": {
        "items": [
            {"catalogEntry": {"version": "4.3.2", "published": OLD, "listed": True}},
            {"catalogEntry": {"version": "5.0.0", "published": OLD, "listed": False}},
            {"catalogEntry": {"version": "4.4.0", "published": OLD}},
        ]
    },
    "https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/releases-index.json": {
        "releases-index": [
            {
                "channel-version": "12.0",
                "latest-release": "12.0.0-preview.1",
                "latest-release-date": "2026-11-01",
                "support-phase": "preview",
                "release-type": "lts",
            },
            {
                "channel-version": "11.0",
                "latest-release": "11.0.0",
                "latest-release-date": "2026-11-10",
                "support-phase": "active",
                "release-type": "sts",
            },
            {
                "channel-version": "10.0",
                "latest-release": "10.0.15",
                "latest-release-date": "2026-11-10",
                "support-phase": "active",
                "release-type": "lts",
            },
        ]
    },
    # LTS lines (owner 2026-11-29): each source with a newer non-LTS release that must not become the target
    "https://api.launchpad.net/1.0/ubuntu/series": {
        "entries": [
            {"version": "27.04", "datereleased": None},  # in development
            {"version": "26.10", "datereleased": "2026-10-09T00:00:00Z"},  # interim, not LTS
            {"version": "26.04", "datereleased": "2026-04-23T00:00:00Z"},
            {"version": "24.04", "datereleased": "2024-04-25T00:00:00Z"},
        ]
    },
    "https://nodejs.org/dist/index.json": [
        {"version": "v27.2.0", "date": "2026-10-20", "lts": False},  # Current, not LTS
        {"version": "v26.13.1", "date": "2026-11-11", "lts": "Lithium"},
        {"version": "v26.8.1", "date": "2026-08-01", "lts": False},  # line 26 before it entered LTS
        {"version": "v24.12.0", "date": "2026-10-01", "lts": "Krypton"},
    ],
    "https://api.adoptium.net/v3/info/available_releases": {
        "available_lts_releases": [8, 11, 17, 21, 25],
        "available_releases": [8, 11, 17, 21, 25, 26],
    },
    "https://raw.githubusercontent.com/wiki/android/ndk/Home.md": "## Releases\n\n### NDK r31 Beta 1\n\n### NDK r30 (2026 LTS)\n",
    "https://api.github.com/repos/android/ndk/releases?per_page=100": [
        gh("r31", OLD),  # a stable release that is not LTS
        gh("r31-beta1", pre=True),
        gh("r30", OLD),
        gh("r29", OLD),
    ],
    "https://api.github.com/repos/nlohmann/json/releases?per_page=100": [gh("v3.12.0"), gh("v3.11.3")],
    "https://api.github.com/repos/actions/checkout/releases?per_page=100": [
        gh("v8.0.0", pre=True),
        gh("v7.0.1"),
        gh("v4.4.0"),
    ],  # a release GitHub marks pre-release
    "https://api.github.com/repos/taiki-e/install-action/releases?per_page=100": [gh("v2.90.11", NEW), gh("v2.90.4")],
    "https://api.github.com/repos/foundry-rs/foundry-toolchain/releases?per_page=100": [gh("v1.9.2")],
    "https://api.github.com/repos/foundry-rs/foundry/releases?per_page=100": [
        gh("nightly", pre=True),
        gh("v1.10.1", NEW),
        gh("v1.9.0"),
    ],
    "https://api.github.com/repos/rust-lang/rust/releases?per_page=100": [gh("1.99.1"), gh("1.97.1")],
    "https://api.github.com/repos/argotorg/solidity/releases?per_page=100": [gh("v0.8.38"), gh("v0.8.37")],
    "https://api.github.com/repos/lazer-crypto/lazer/releases?per_page=100": [],
    "https://api.github.com/repos/lazer-crypto/lazer": {"default_branch": "main"},
    "https://api.github.com/repos/lazer-crypto/lazer/compare/main..." + "3" * 40: {"status": "behind", "behind_by": 2},
}


class FakeNet:
    def __init__(self, reg, fail=()):
        self.reg, self.fail, self.urls = reg, set(fail), []

    def get(self, url):
        self.urls.append(url)
        if url in self.fail:
            raise urllib.error.URLError("offline")
        return self.reg[url]

    def text(self, url):
        return self.get(url)


EXC = """
[[exception]]
name = "rand"
ecosystem = "cargo"
line = "0.8"
reason = "upstream: x@1 requires rand 0.8"
ends = "x 2"
review = "{review}"
"""


class Tree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = cls.tmp.name
        for f, body in FILES.items():
            p = os.path.join(cls.root, f)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as h:
                h.write(body)
        subprocess.run(["git", "init", "-q", cls.root], check=True)
        subprocess.run(["git", "-C", cls.root, "add", "-A"], check=True)
        cls.rows = dc.collect(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def found(self):
        return {(r.eco, r.name, r.current) for r in self.rows}

    def exc_file(self, review):
        p = os.path.join(self.root, "exc.toml")
        with open(p, "w") as h:
            h.write(EXC.format(review=review))
        return p

    def run_check(self, exceptions=(), net=None):
        rows = dc.collect(self.root)
        dc.check(rows, net or FakeNet(REG), list(exceptions), TODAY)
        out = io.StringIO()
        rc = dc.report(rows, list(exceptions), TODAY, out=out)
        return rc, {(r.eco, r.name, r.current): r for r in rows}, out.getvalue()

    # ------------------------------------------------------------------------------------------- manifests

    def test_cargo_rows(self):
        f = self.found()
        self.assertIn(("cargo", "serde", "1.0.200"), f)  # the workspace row, resolved from the lock
        self.assertIn(("cargo", "rand", "0.8.5"), f)  # locked in the 0.8 line, not 0.9.1
        self.assertIn(("cargo", "rand", "0.9.1"), f)  # renamed (package = "rand"), target table
        self.assertIn(("cargo", "exact", "2.0.0"), f)
        names = {r.name for r in self.rows if r.eco == "cargo"}
        self.assertNotIn("local", names)  # path
        self.assertNotIn("ancient", names)  # legacy/
        self.assertEqual([r.note for r in self.rows if r.name == "gitdep"], ["git"])

    def test_other_manifests(self):
        f = self.found()
        for row in [
            ("npm", "left", "1.4.0"),
            ("npm", "al", "3.0.0"),
            ("pub", "ffi", "2.1.3"),
            ("pub", "test", "1.25.0"),
            ("go", "golang.org/x/crypto", "v0.52.0"),
            ("go", "filippo.io/edwards25519", "v1.1.1"),
            ("pypi", "pycryptodome", "3.19.1"),
            ("pypi", "py_ecc", "6.0.0"),
            ("pypi", "ruff", "0.16.4"),
            ("nuget", "NUnit", "4.3.2"),
            ("dotnet", "net", "10.0"),
            ("cmake", "nlohmann/json", "v3.11.3"),
            ("actions", "actions/checkout", "v4"),
            ("actions", "taiki-e/install-action", "v2.90.3"),
            ("toolchain", "foundry", "v1.8.5"),
            ("toolchain", "rust", "1.97.1"),
            ("toolchain", "solc", "0.8.37"),
            ("cargo", "falcon-rs", "0.3.1"),
            ("vendor", "lazer-3330e48", "3" * 40),
        ]:
            self.assertIn(row, f)
        names = {r.name for r in self.rows}
        for absent in ("loc", "flutter", "github.com/Foo/bar", "loose", "a/b"):
            self.assertNotIn(absent, names)
        ubuntu = sorted(r.current for r in self.rows if r.name == "ubuntu")
        self.assertEqual(ubuntu, ["24.04", "26.04"])  # not the .dockerignore, a matrix expression or ubuntu-latest

    # ------------------------------------------------------------------------------------------- versions

    def test_levels(self):
        L = dc.level
        self.assertEqual(L((1, 2, 3), (1, 3, 0)), "minor")
        self.assertEqual(L((1, 2, 3), (1, 2, 4)), "patch")
        self.assertEqual(L((1, 2, 3), (2, 0, 0)), "major")
        self.assertEqual(L((0, 3, 1), (0, 4, 0)), "major")  # a 0.x minor
        self.assertEqual(L((0, 3, 1), (0, 3, 2)), "patch")
        self.assertEqual(L((0, 0, 1), (0, 0, 2)), "major")  # a 0.0.x patch
        self.assertIsNone(L((7,), (7, 1, 0)))  # a floating major tag
        self.assertEqual(L((7,), (8, 0, 0)), "major")
        self.assertIsNone(L((1, 3, 0), (1, 2, 9)))  # ahead
        self.assertIsNone(L((10, 0), (10, 0)))

    def test_pre_releases(self):
        for v in ("1.0.0-rc.1", "v4.5.0-rc.1", "4.0.0b1", "1.0a1", "2.0.dev3", "12.0.0-preview.1"):
            self.assertTrue(dc.is_pre(v), v)
        for v in ("1.2.3", "v1.9.0", "1.2.3+spec-1.1.0", "llvmorg-23.1.5", "1.0.post1", "26.3"):
            self.assertFalse(dc.is_pre(v), v)

    def test_target_rules(self):
        rel = [
            ("2.0.0", TODAY - dt.timedelta(days=13), False),
            ("1.9.0", TODAY - dt.timedelta(days=14), False),
            ("1.10.0", TODAY, True),
            ("1.9.5-rc.1", None, False),
        ]
        self.assertEqual(dc.target(rel, TODAY)[0], "1.9.0")  # too new, yanked, pre-release all skipped

    # ------------------------------------------------------------------------------------------- the check

    def test_verdicts(self):
        rc, r, out = self.run_check()
        self.assertEqual(rc, 1, out)
        expect = {
            ("cargo", "rand", "0.8.5"): ("FAIL", "0.9.2", "major"),  # 0.10.0 too new
            ("cargo", "rand", "0.9.1"): ("WARN", "0.9.2", "patch"),
            ("cargo", "exact", "2.0.0"): ("WARN", "2.0.1", "patch"),  # 2.1.0 yanked
            ("cargo", "serde", "1.0.200"): ("OK", "1.0.200", None),  # rc ignored
            ("cargo", "falcon-rs", "0.3.1"): ("FAIL", "0.4.0", "major"),
            ("npm", "left", "1.4.0"): ("FAIL", "1.5.0", "minor"),  # deprecated still counts
            ("npm", "al", "3.0.0"): ("OK", "3.0.0", None),  # the alias asks for `real`
            ("pub", "ffi", "2.1.3"): ("OK", "2.1.3", None),  # 2.2.0 retracted
            ("pub", "test", "1.25.0"): ("FAIL", "1.26.0", "minor"),
            ("go", "golang.org/x/crypto", "v0.52.0"): ("FAIL", "v0.59.0", "major"),
            ("go", "filippo.io/edwards25519", "v1.1.1"): ("OK", "v1.1.1", None),
            ("pypi", "pycryptodome", "3.19.1"): ("FAIL", "3.24.1", "minor"),  # 4.0.0b1 pre-release
            ("pypi", "py_ecc", "6.0.0"): ("OK", "6.0.0", None),  # 8.0.0 yanked
            ("pypi", "ruff", "0.16.4"): ("OK", "0.16.4", None),  # 0.17.6 too new
            ("nuget", "NUnit", "4.3.2"): ("FAIL", "4.4.0", "minor"),  # 5.0.0 unlisted
            ("dotnet", "net", "10.0"): ("OK", "10.0", None),  # 11.0 is STS, 12.0 a preview
            ("dotnet", "net", "11.0"): ("FAIL", "10.0", "non-LTS"),
            ("toolchain", "ubuntu", "26.04"): ("OK", "26.04", None),  # 26.10 interim, 27.04 unreleased
            ("toolchain", "ubuntu", "24.04"): ("FAIL", "26.04", "major"),
            ("toolchain", "node", "26.13.1"): ("OK", "v26.13.1", None),  # Node 27 is newer, not LTS
            ("toolchain", "node", "26.8.1"): ("FAIL", "v26.13.1", "minor"),
            ("toolchain", "node", "27.2.0"): ("FAIL", "v26.13.1", "non-LTS"),
            ("toolchain", "java", "17"): ("FAIL", "25", "major"),
            ("toolchain", "java", "25"): ("OK", "25", None),  # 26 is not LTS
            ("toolchain", "ndk", "30.0.16248370"): ("OK", "30.0", None),  # r31 is not LTS
            ("cmake", "nlohmann/json", "v3.11.3"): ("FAIL", "v3.12.0", "minor"),
            ("actions", "actions/checkout", "v4"): ("FAIL", "v7.0.1", "major"),
            ("actions", "taiki-e/install-action", "v2.90.3"): ("WARN", "v2.90.4", "patch"),
            ("actions", "foundry-rs/foundry-toolchain", "v1"): ("OK", "v1.9.2", None),
            ("actions", "dtolnay/rust-toolchain", "master"): ("SKIP", None, None),
            ("toolchain", "foundry", "v1.8.5"): ("FAIL", "v1.9.0", "minor"),
            ("toolchain", "rust", "1.97.1"): ("FAIL", "1.99.1", "minor"),
            ("toolchain", "solc", "0.8.37"): ("WARN", "v0.8.38", "patch"),
            ("vendor", "lazer-3330e48", "3" * 40): ("FAIL", "main (2 commits)", "commit"),
            ("cargo", "gitdep", "abc"): ("SKIP", None, None),
        }
        for k, (status, tgt, lv) in expect.items():
            self.assertEqual((r[k].status, r[k].target, r[k].level), (status, tgt, lv), k)

    def test_lts_positive_control(self):
        # the same answers without the LTS rule would make Node 27 / .NET 11 / Ubuntu 26.10 / NDK r31 the targets
        node = REG["https://nodejs.org/dist/index.json"]
        everything = [(e["version"], dc.date_of(e["date"]), False) for e in node]
        self.assertEqual(dc.target(everything, TODAY)[0], "v27.2.0")
        net = FakeNet(REG)
        for key, newest_lts in (("node", "v26.13.1"), ("ubuntu", "26.04"), ("ndk", "30.0"), ("java", "25")):
            self.assertEqual(dc.target(dc.lts_releases(net, key), TODAY)[0], newest_lts, key)
        rows = [dc.Row("toolchain", "w.yml", "node", "26.13.1", key="node")]
        dc.check(rows, net, [], TODAY)
        self.assertEqual((rows[0].status, rows[0].target), ("OK", "v26.13.1"))  # not FAIL against 27.2.0
        rows = [dc.Row("toolchain", "w.yml", "node", "27.2.0", key="node")]
        dc.check(rows, net, [], TODAY)
        self.assertEqual((rows[0].status, rows[0].level), ("FAIL", "non-LTS"))
        # an NDK patch letter is its minor (r30b = 30.1.x): r30b behind is a minor behind
        reg = dict(REG)
        reg["https://api.github.com/repos/android/ndk/releases?per_page=100"] = [gh("r30b"), gh("r30")]
        rows = [dc.Row("toolchain", "w.yml", "ndk", "30.0.16248370", key="ndk")]
        dc.check(rows, FakeNet(reg), [], TODAY)
        self.assertEqual((rows[0].status, rows[0].target, rows[0].level), ("FAIL", "30.1", "minor"))

    def test_positive_control_exception_holds_then_expires(self):
        only = {k: v for k, v in REG.items() if "/rand/" in k}
        net = FakeNet(only)
        rows = [dc.Row("cargo", "a/Cargo.toml", "rand", "0.8.5")]

        def verdict(exc):
            rs = [dc.Row(r.eco, r.manifest, r.name, r.current) for r in rows]
            dc.check(rs, net, exc, TODAY)
            out = io.StringIO()
            return dc.report(rs, exc, TODAY, out=out), rs[0].status, out.getvalue()

        self.assertEqual(verdict([])[:2], (1, "FAIL"))  # behind, no exception: red
        rc, st, out = verdict(dc.load_exceptions(self.exc_file("2027-02-28")))
        self.assertEqual((rc, st), (0, "HELD"), out)  # the same row, held: green
        self.assertIn("upstream: x@1 requires rand 0.8", out)
        rc, st, out = verdict(dc.load_exceptions(self.exc_file("2026-11-28")))
        self.assertEqual(rc, 1, out)  # review date passed: red again
        self.assertIn("EXPIRED", out)

    def test_exception_line_and_path_scope(self):
        exc = dc.load_exceptions(self.exc_file("2027-02-28"))
        self.assertIsNone(dc.find_exception(exc, dc.Row("cargo", "a/Cargo.toml", "rand", "0.9.1")))  # other line
        self.assertIsNone(dc.find_exception(exc, dc.Row("npm", "a/package.json", "rand", "0.8.5")))  # other ecosystem
        exc[0]["path"] = "b/"
        self.assertIsNone(dc.find_exception(exc, dc.Row("cargo", "a/Cargo.toml", "rand", "0.8.5")))  # other path
        exc[0]["path"], exc[0]["name"] = "a/", "ra*"
        self.assertIsNotNone(dc.find_exception(exc, dc.Row("cargo", "a/Cargo.toml", "rand", "0.8.5")))

    def test_stale_exception_reported(self):
        exc = dc.load_exceptions(self.exc_file("2027-02-28"))
        exc[0]["name"] = "nothing-here"
        out = io.StringIO()
        dc.report([], exc, TODAY, out=out)
        self.assertIn("STALE", out.getvalue())

    def test_exception_needs_every_field(self):
        p = os.path.join(self.root, "bad.toml")
        with open(p, "w") as h:
            h.write('[[exception]]\nname = "x"\necosystem = "cargo"\nline = "1"\nends = "y"\nreview = "2027-01-01"\n')
        with self.assertRaises(ValueError):
            dc.load_exceptions(p)

    def test_patch_only_warns(self):
        net = FakeNet({k: v for k, v in REG.items() if "/rand/" in k})
        rs = [dc.Row("cargo", "a/Cargo.toml", "rand", "0.9.1")]
        dc.check(rs, net, [], TODAY)
        self.assertEqual((dc.report(rs, [], TODAY, out=io.StringIO()), rs[0].status), (0, "WARN"))

    def test_registry_down_is_never_green(self):
        url = "https://crates.io/api/v1/crates/rand/versions?per_page=100&sort=semver"
        rs = [dc.Row("cargo", "a/Cargo.toml", "rand", "0.9.2")]  # current: would be OK if checked
        dc.check(rs, FakeNet(REG, fail=[url]), [], TODAY)
        self.assertEqual((dc.report(rs, [], TODAY, out=io.StringIO()), rs[0].status), (2, "UNCHECKED"))

    def test_one_request_per_package(self):
        net = FakeNet(REG)
        rows = [dc.Row("cargo", m, "rand", v) for m, v in (("a", "0.8.5"), ("b", "0.9.1"), ("c", "0.9.2"))]
        dc.check(rows, net, [], TODAY)
        self.assertEqual(len(net.urls), 1)

    def test_foundry_of_the_local_action(self):
        w = os.path.join(self.root, ".github", "workflows", "l.yml")
        os.makedirs(os.path.dirname(w), exist_ok=True)
        with open(w, "w") as h:
            h.write(
                "      - uses: ./.github/actions/foundry\n        if: x\n        with:\n          version: v1.9.0 # pin\n"
            )
        rows = [(r.eco, r.name, r.current) for r in dc.actions_rows(self.root, ".github/workflows/l.yml")]
        self.assertEqual(rows, [("toolchain", "foundry", "v1.9.0")])

    def test_seeded_exceptions_parse(self):
        exc = dc.load_exceptions(os.path.join(dc.ROOT, "scripts", "deps_exceptions.toml"))
        self.assertTrue(exc)
        self.assertTrue(all(isinstance(e["review"], dt.date) for e in exc))


if __name__ == "__main__":
    unittest.main()
