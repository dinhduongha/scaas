#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""No test feature in a production artifact (ARCH-POS-0013; spec no-decryption-oracle §4.8, Codex C1 and C7; ua-rs-sign T15c2).

Cargo unifies features: any crate that turns on `vectors` or `hazmat` of `scaas-ua`, `zether-prover` or `pqz-ffi` hands every
build beside it the raw decrypt commands; `scaas-ct`'s `vectors` records every ladder's secret scalar (T15l, Fable P3-4). Two checks, each with its positive control (a check that cannot fail proves
nothing), exit 1 on any finding:

1. manifests: no tracked `Cargo.toml` (outside `legacy/`) enables one of those features outside `[dev-dependencies]` or a
   test-only crate (TEST_ONLY): not in a dependency's `features`, not forwarded by a feature that is not itself a test
   feature, and no crate's `default` reaches a test feature through its own feature table.
2. graphs: `cargo tree -e features,normal,build -i <crate>` of each production artifact (ARTIFACTS: the resolved feature
   graph without dev edges, every feature with what enabled it, transitive defaults included) shows none of them.

  python3 scripts/check_test_features.py        (from the repository root; cargo honours CARGO_NET_OFFLINE)
UNAUDITED."""

import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUARDED = ("scaas-ua", "zether-prover", "pqz-ffi", "scaas-ct", "scaas-sdk", "scaas-profile", "zether-pool")
TEST = ("vectors", "hazmat", "test-hooks", "test-fixtures")


def is_test(f):
    """A test feature: `vectors`, `hazmat`, `test-hooks` (user-profiles spec §7.5: the test KDF set and hooks),
    `test-fixtures` (chain-uid-derived T6: the SDK's checkpoint opener of the vector-pinned suites), or a
    `xcheck-<family>` (plan T42: a chain crate as a third cross-check, tests and
    CI only, never default, never in a release build)."""
    return f in TEST or f.startswith("xcheck-")


# test-only crates, each named with its reason: the fuzz harness of ua-rs (its targets reach the facades through `vectors`);
# the wasm32 Falcon gate's runner (CLI-UAL-0066, tests/fndsa/wasm/run.sh: publish = false, its own workspace and lockfile, a
# cdylib loaded only by run.cjs; tests/fndsa/sign.rs signs through the `vectors` hooks `vectors_with_secret` and
# `vectors_sign_ua_msg`, so the feature is what it tests, never a build beside a shipped artifact); the Nethermind plugin's
# fault library (P6f Task 2: pqz-ffi's `test-hooks` for the fault child process only, publish = false, its own workspace,
# never in the image, which build-image.sh scans); its fresh-proofs (the calibration's prover: the pool's statement fixtures
# exist only under `test-hooks`; publish = false, its own workspace; its output alone enters the calib image)
# the one production enabler of a guarded test feature, by owner ruling: CLI-UAL-0042 (owner 2026-11-06) gates pqz-core's raw
# decryption (`pqzl` `decrypt_raw*`, `dec`, `dec_win`; pqz-ffi's `dec`, `dec_win`, `try_dec_win`) behind `hazmat`, which `scaas-ua`'s
# private decrypt path enables, so it is in every ua-rs + pqz binary (the command set is the boundary). (manifest, enabler
# package, guarded package, feature)
ALLOWED = {("clients/ua-rs/Cargo.toml", "scaas-ua", "pqz-ffi", "hazmat")}
TEST_ONLY = {
    "clients/ua-rs/fuzz/Cargo.toml",
    "clients/ua-rs/tests/fndsa/wasm/Cargo.toml",
    "pqz-core/nethermind/fault-hooks/Cargo.toml",
    "pqz-core/nethermind/fresh-proofs/Cargo.toml",
}
# the production artifacts: (directory, extra cargo tree arguments); the bindings' cores and zether-read-balance
ARTIFACTS = [
    ("clients/ua-c", []),
    ("clients/ua-cxx", []),
    ("clients/ua-qt", []),
    ("clients/ua-dart-frb/rust", []),
    ("clients/zether-prover", []),  # zether-read-balance, zether-cli and the wasm library: the package's features
    ("scaas-node", []),  # the node (scaas-ua for the UA formats; T15l, Fable P3-4)
    ("pqz-core/ffi/wasm", []),  # pqz-ffi's wasm32 library (T15l, Fable P3-4)
    ("clients/ua-rs", []),  # pqz-read, the PQZ reference reading layer (T15m): the package's default features
    (
        "clients/scaas-rpc",
        ["--all-features"],
    ),  # the network crate (scaas-ua for its depth scan), every feature it ships
    # the SDK apps call (scaas-sdk plan T1): every feature it ships, its own test feature `vectors` excepted (pqchat-core T1);
    # the reference library of its binding tests
    ("clients/scaas-sdk", "shipped"),
    # T41.evm step 0: the SDK without its EVM part (`evm`), account, wallet and every non-EVM family
    (
        "clients/scaas-sdk",
        [
            "--no-default-features",
            "--features",
            "vault,account,wallet,file-store,mlock,near,algorand,cosmos,aptos,solana,soroban,sui,ton,native-networks,raw-native",
        ],
    ),
    ("clients/scaas-sdk/ffi", []),
    # the CLI `scaas` (plan T22): every feature it ships (dev-chain-profiles included); the SDK's `vectors` never reaches it
    ("clients/scaas-cli", "shipped"),
    # the terminal front-end: every feature it ships, its own `test-hooks` excepted (scaas-tui review 2026-12-31, C-11)
    ("clients/scaas-tui", "shipped"),
    # PqVault's app core (plan V10): every feature it ships; its own test feature `vectors` excepted
    ("clients/pqvault-core", "shipped"),
    # the profile store (owner 2026-11-27): every feature it ships, its own test feature `test-hooks` excepted
    ("clients/scaas-profile", "shipped"),
    # the Matrix client crate and its trait crate (CLI-MTX-0001): no guarded crate in their graphs at all
    ("clients/scaas-matrix", []),
    ("clients/pqchat-transport", []),
]


def shipped(cwd):
    """`--features` with every feature of the crate in `cwd` but its test features."""
    m = tomllib.loads((ROOT / cwd / "Cargo.toml").read_text(encoding="utf-8"))
    return ["--features", ",".join(f for f in m.get("features", {}) if not is_test(f) and f != "default")]


DEP_TABLES = ("dependencies", "build-dependencies")


def dep_tables(m):
    """The non-dev dependency tables of a parsed manifest: top level and per target."""
    for t in DEP_TABLES:
        yield t, m.get(t, {})
    for cfg, tm in m.get("target", {}).items():
        for t in DEP_TABLES:
            yield f"target.{cfg}.{t}", tm.get(t, {})


def check_manifest(rel, text):
    """The findings of one manifest (`rel`, its text)."""
    if rel in TEST_ONLY:
        return []
    m, out = tomllib.loads(text), []
    names = {}  # dependency key -> package name, non-dev tables only
    for where, deps in dep_tables(m):
        for key, d in deps.items():
            pkg = d.get("package", key) if isinstance(d, dict) else key
            names[key] = pkg
            feats = d.get("features", []) if isinstance(d, dict) else []
            out += [
                f"{rel}: [{where}] {key} enables {pkg}/{f}"
                for f in feats
                if pkg in GUARDED and is_test(f) and (rel, m.get("package", {}).get("name"), pkg, f) not in ALLOWED
            ]
    features = m.get("features", {})
    for f, enables in features.items():
        for e in enables:
            dep, _, feat = e.partition("/")
            dep = dep.rstrip("?")
            if is_test(feat) and names.get(dep, dep) in GUARDED and not is_test(f):
                out.append(f"{rel}: [features] {f} = {e} (only a test feature may forward to one)")
    seen, todo = set(), ["default"]
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        todo += [e for e in features.get(f, []) if "/" not in e and ":" not in e]
    out += [f"{rel}: [features] default reaches the test feature {f}" for f in sorted(x for x in seen if is_test(x))]
    return out


def check_manifests():
    files = subprocess.run(
        ["git", "ls-files", "*Cargo.toml"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.split()
    files = [f for f in files if "/legacy/" not in f and not f.startswith("legacy/")]
    out = [x for f in files for x in check_manifest(f, (ROOT / f).read_text(encoding="utf-8"))]
    return len(files), out


LINE = re.compile(r"^(\d+)(.*?)(?: \(\*\))?$")
FEATURE = re.compile(r'^(\S+) feature "([^"]+)"')


def tree(cwd, pkg, extra):
    """`cargo tree -i pkg` of the artifact in `cwd` as (depth, node) lines, or None if `pkg` is not in its graph."""
    cmd = [
        "cargo",
        "tree",
        "--locked",
        "-e",
        "features,normal,build",
        "-f",
        "{p}",
        "--prefix",
        "depth",
        "-i",
        pkg,
        *extra,
    ]
    r = subprocess.run(cmd, cwd=ROOT / cwd, capture_output=True, text=True)
    if r.returncode != 0:
        if "did not match any packages" in r.stderr:
            return None
        raise SystemExit(f"{cwd}: {' '.join(cmd)} failed:\n{r.stderr}")
    return [(int(m.group(1)), m.group(2)) for m in map(LINE.match, r.stdout.splitlines()) if m]


def check_graph(cwd, extra):
    """The guarded crates' test features in the artifact's resolved graph, each with the chain that enabled it."""
    out = []
    for pkg in GUARDED:
        lines = tree(cwd, pkg, extra)
        for i, (depth, node) in enumerate(lines or []):
            f = FEATURE.match(node)
            if depth == 1 and f and f.group(1) == pkg and is_test(f.group(2)):
                chain, d = [node], depth  # the enablers below it, down to the root's feature
                direct = set()  # the packages that enable it directly (depth 2)
                for dd, n in lines[i + 1 :]:
                    if dd <= depth:
                        break
                    if dd == depth + 1:
                        direct.add(n.split()[0])
                    if dd == d + 1:
                        chain.append(n)
                        d = dd
                allowed = {(e, p, x) for _, e, p, x in ALLOWED}
                if direct and all((e, pkg, f.group(2)) in allowed for e in direct):
                    continue
                out.append(f"{cwd}{' ' + ' '.join(extra) if extra else ''}: {' <- '.join(chain)}")
    return out


def main():
    bad = []
    n, found = check_manifests()
    print(f"manifests: {n} Cargo.toml checked, {len(found)} findings")
    bad += found
    # positive control 1: `vectors` in [dependencies] and a `hazmat` forwarded from `default` are found, [dev-dependencies] not
    dep = 'scaas-ua = { path = "x", features = ["vectors"] }\n'
    head = '[package]\nname = "scratch"\n'
    fwd = (
        head
        + '[dependencies]\nzether-prover = { path = "x" }\n[features]\ndefault = ["x"]\nx = ["zether-prover/hazmat"]\n'
    )
    ok = (
        check_manifest("scratch", head + "[dependencies]\n" + dep) != []
        and check_manifest("scratch", fwd) != []
        and check_manifest("scratch", head + "[dev-dependencies]\n" + dep) == []
    )
    ok = (
        ok
        and check_manifest("scratch", head + '[dependencies]\nscaas-ct = { path = "x", features = ["vectors"] }\n')
        != []
    )
    # plan T42: a chain crate's cross-check feature in [dependencies] and in a crate's `default` is found too
    xdep = 'scaas-ua = { path = "x", features = ["xcheck-near"] }\n'
    ok = (
        ok
        and check_manifest("scratch", head + "[dependencies]\n" + xdep) != []
        and check_manifest("scratch", head + "[dev-dependencies]\n" + xdep) == []
    )
    # user-profiles spec §7.5: `test-hooks` (the test KDF set, the forced out-of-memory hook) is found as `vectors` is
    tdep = 'scaas-ua = { path = "x", features = ["test-hooks"] }\n'
    ok = (
        ok
        and check_manifest("scratch", head + "[dependencies]\n" + tdep) != []
        and check_manifest("scratch", head + "[dev-dependencies]\n" + tdep) == []
    )
    print(
        f"positive control (manifests): vectors, xcheck-near and test-hooks in [dependencies] (scaas-ua, scaas-ct) and a forwarded hazmat "
        f"found, [dev-dependencies] not: {ok}"
    )
    bad += [] if ok else ["positive control (manifests) failed"]
    for cwd, extra in ARTIFACTS:
        found = check_graph(cwd, shipped(cwd) if extra == "shipped" else extra)
        print(f"graph {cwd}: {len(found)} findings")
        bad += found
    # positive control 2: the same graph with `vectors` forced is found (and, through it, zether-prover's `hazmat`)
    forced = check_graph("clients/ua-c", ["--features", "scaas-ua/vectors"])
    ok = any('scaas-ua feature "vectors"' in x for x in forced) and any(
        'zether-prover feature "hazmat"' in x for x in forced
    )
    print(
        f"positive control (graph): ua-c with scaas-ua/vectors forced: {len(forced)} findings, both crates found: {ok}"
    )
    bad += [] if ok else ["positive control (graph) failed"]
    # T15l (Fable P3-4): the new rows are seen too: scaas-ct's `vectors` forced into zether-prover's graph (its dev-dependency
    # enables it for the tests only) is found; the node's graph holds scaas-ua and the wasm library's pqz-ffi, so neither row is
    # vacuous, and both are rows of ARTIFACTS (forcing scaas-ua/vectors in the node does not resolve: its serde_json pin; pqz-ffi's `hazmat` is CLI-UAL-0042's)
    ct = check_graph("clients/zether-prover", ["--features", "scaas-ct/vectors"])
    rows = [r[0] for r in ARTIFACTS]
    node = "scaas-node" in rows and tree("scaas-node", "scaas-ua", []) is not None
    wasm = "pqz-core/ffi/wasm" in rows and tree("pqz-core/ffi/wasm", "pqz-ffi", []) is not None
    ok = any('scaas-ct feature "vectors"' in x for x in ct) and node and wasm
    print(
        f"positive control (graph): scaas-ct/vectors forced in zether-prover: {len(ct)} findings; scaas-ua in scaas-node's "
        f"graph {node}, pqz-ffi in pqz-core/ffi/wasm's {wasm}: {ok}"
    )
    bad += [] if ok else ["positive control (graph, T15l rows) failed"]
    # pqchat-core T1: the SDK row is not vacuous: its own `vectors` forced is found, in the SDK and in scaas-ua
    forced = check_graph("clients/scaas-sdk", ["--features", "vectors"])
    ok = (
        "vectors" not in shipped("clients/scaas-sdk")[1].split(",")
        and "evm" in shipped("clients/scaas-sdk")[1].split(",")
        and any('scaas-sdk feature "vectors"' in x for x in forced)
        and any('scaas-ua feature "vectors"' in x for x in forced)
    )
    print(
        f"positive control (graph): clients/scaas-sdk with vectors forced: {len(forced)} findings, both crates found: {ok}"
    )
    bad += [] if ok else ["positive control (graph, scaas-sdk row) failed"]
    # user-profiles UP4: the SDK's `test-hooks` forced is found, in the SDK, in scaas-profile (owner 2026-11-27) and in scaas-ua;
    # `user-profile` ships
    forced = check_graph("clients/scaas-sdk", ["--features", "test-hooks"])
    sdk = shipped("clients/scaas-sdk")[1].split(",")
    ok = (
        "test-hooks" not in sdk
        and "user-profile" in sdk
        and any('scaas-sdk feature "test-hooks"' in x for x in forced)
        and any('scaas-profile feature "test-hooks"' in x for x in forced)
        and any('scaas-ua feature "test-hooks"' in x for x in forced)
    )
    print(
        f"positive control (graph): clients/scaas-sdk with test-hooks forced: {len(forced)} findings, the three crates found: {ok}"
    )
    bad += [] if ok else ["positive control (graph, scaas-sdk test-hooks) failed"]
    # chain-uid-derived T6: the SDK's `test-fixtures` (the vector-pinned suites' checkpoint opener) ships in no artifact, and
    # forced it is found in the SDK
    forced = check_graph("clients/scaas-sdk", ["--features", "test-fixtures"])
    ok = "test-fixtures" not in shipped("clients/scaas-sdk")[1].split(",") and any(
        'scaas-sdk feature "test-fixtures"' in x for x in forced
    )
    print(
        f"positive control (graph): clients/scaas-sdk with test-fixtures forced: {len(forced)} findings, the SDK found: {ok}"
    )
    bad += [] if ok else ["positive control (graph, scaas-sdk test-fixtures) failed"]
    # zether-pool L3 Task 1: the pool crate (feature `zether` of scaas-ua) is guarded: its `test-hooks` (the seeded SRS, the
    # fixed prover seed, the forged fixtures) in [dependencies] is found, in [dev-dependencies] not, and forced into ua-rs's
    # graph it is found
    pdep = 'zether-pool = { path = "x", features = ["test-hooks"] }\n'
    forced = check_graph("clients/ua-rs", ["--features", "zether-pool/test-hooks"])
    ok = (
        check_manifest("scratch", head + "[dependencies]\n" + pdep) != []
        and check_manifest("scratch", head + "[dev-dependencies]\n" + pdep) == []
        and any('zether-pool feature "test-hooks"' in x for x in forced)
    )
    print(f"positive control (zether-pool): test-hooks in [dependencies] found, forced in ua-rs {len(forced)}: {ok}")
    bad += [] if ok else ["positive control (zether-pool) failed"]
    # T15m: the ua-rs row is not vacuous: its own `vectors` forced is found
    forced = check_graph("clients/ua-rs", ["--features", "vectors"])
    ok = "clients/ua-rs" in rows and any('scaas-ua feature "vectors"' in x for x in forced)
    print(f"positive control (graph): clients/ua-rs with vectors forced: {len(forced)} findings, scaas-ua found: {ok}")
    bad += [] if ok else ["positive control (graph, ua-rs row) failed"]
    # CLI-UAL-0042 (M7, core L0 review 2026-12-02): the exception is that one enabler only; pqz-ffi's `hazmat` in another
    # manifest, or under another package name in ua-rs's, is found, and so is pqz-ffi's `hazmat` forced into the wasm library
    hz = '[dependencies]\npqz-ffi = { path = "x", features = ["hazmat"] }\n'
    ua = '[package]\nname = "scaas-ua"\n' + hz
    ok = (
        check_manifest("scratch", head + hz) != []
        and check_manifest("clients/ua-rs/Cargo.toml", head + hz) != []
        and check_manifest("clients/ua-rs/Cargo.toml", ua) == []
    )
    forced = check_graph("pqz-core/ffi/wasm", ["--features", "pqz-ffi/hazmat"])
    ok = ok and any('pqz-ffi feature "hazmat"' in x for x in forced)
    print(
        f"positive control (CLI-UAL-42): pqz-ffi/hazmat outside scaas-ua found, forced in the wasm library {len(forced)}: {ok}"
    )
    bad += [] if ok else ["positive control (CLI-UAL-42) failed"]
    for b in bad:
        print(f"FINDING: {b}")
    print(f"check_test_features: {'FAIL' if bad else 'ok'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
