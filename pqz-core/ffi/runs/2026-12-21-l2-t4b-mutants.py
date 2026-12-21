#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ L2 plan's Task 4b mutants (the pool hash of all three sets in every build, PQP-0126): each named test kills its
mutant. One mutant per run on a clean tree, its test run at the build it names, every file restored byte for byte after
it; a mutant that does not compile or runs no test kills nothing; a mutant that passes is a finding (exit 1).
  python3 -I pqz-core/ffi/runs/2026-12-21-l2-t4b-mutants.py [first last]   (from the worktree root, foreground)
  python3 -I pqz-core/ffi/runs/2026-12-21-l2-t4b-mutants.py check           (every replacement found once, no run)
A hung run is killed at its deadline (scripts/mutant_guard.py, ARCH-POS-0023)."""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scripts"))
import mutant_guard as guard  # noqa: E402

FFI = "pqz-core/ffi/"
PH = FFI + "src/pool_hash.rs"
CT = [os.path.abspath("scripts/capped"), "cargo", "test", "--release", "--offline"]
FEAT = ["--features", "prove,test-hooks,fndsa-multi"]
# the blocking pqz job's line for the build without PQZH (ci.yml; review A-2), exactly
N2816 = ["--no-default-features", "--features", "pqzl-rust,set-n2816-kmax65536"]


def suite(test, build=FEAT):
    return (CT + build + ["--test", "pool_hash", test, "--", "--exact"], FFI)


M = [
    (
        "hash-one-set-only: the build carries its own set's constants only",
        [
            (
                PH,
                "    match (set, m) {\n",
                '    assert!(set.name() == pqz_stmt::SET, "the build\'s set only");\n    match (set, m) {\n',
            )
        ],
        suite("all_sets_hash_in_every_build"),
    ),
    (
        "hash-behind-pqzh: the constants and the hash compiled only under the feature pqzh",
        [
            (
                PH,
                "    match (set, m) {\n",
                '    assert!(cfg!(feature = "pqzh"), "compiled under pqzh only");\n    match (set, m) {\n',
            )
        ],
        suite("no_ligero_build_carries_pool_hash", N2816),
    ),
    (
        "export-ignores-set: the export answers with the build's own set whatever set is named",
        [
            (
                PH,
                "    match (set, m) {\n",
                "    let set = PoolSet::ALL.into_iter().find(|s| s.name() == pqz_stmt::SET).unwrap_or(set);\n"
                "    match (set, m) {\n",
            )
        ],
        suite("export_hash_equals_set_constants"),
    ),
    (
        "export-as-c-symbol: the hash also offered through the C ABI",
        [
            (
                PH,
                "/// the generated constants of `set` and matrix `m`\n",
                '/// the mutant\'s C entry\n#[no_mangle]\npub extern "C" fn pqz_pool_hash() -> u64 {\n'
                "    constants(PoolSet::N2304Kmax4096, PoolMatrix::Mds).q\n}\n\n"
                "/// the generated constants of `set` and matrix `m`\n",
            )
        ],
        suite("export_adds_no_c_symbol"),
    ),
]

if sys.argv[1:] == ["check"]:
    for name, reps, _ in M:
        for f, a, _ in reps:
            assert open(f, encoding="utf-8").read().count(a) == 1, (name, a)
    print(f"{len(M)} mutants, every replacement found once")
    raise SystemExit(0)
bad = 0
lo, hi = (int(sys.argv[1]), int(sys.argv[2])) if len(sys.argv) == 3 else (1, len(M))
guard.refuse_dirty([f for _, reps, _ in M[lo - 1 : hi] for f, _, _ in reps], ".")
for n, (name, reps, (cmd, cwd)) in enumerate(M[lo - 1 : hi], lo):
    lim, saved = guard.limit(cmd, cwd=cwd), {f: open(f, "rb").read() for f, _, _ in reps}
    new = {f: open(f, encoding="utf-8").read() for f, _, _ in reps}
    for f, a, b in reps:
        assert new[f].count(a) == 1, (name, a)
        new[f] = new[f].replace(a, b)
    print(f"[mutants] M{n} {name}: running", flush=True)
    try:
        for f, s in new.items():
            open(f, "w", encoding="utf-8").write(s)
        r = guard.run(cmd, lim, capture_output=True, text=True, cwd=cwd)
    finally:
        guard.restore(saved)
    out = r.stdout + r.stderr
    ran = sum(int(p) + int(f) for p, f in re.findall(r"^test result: \w+\. (\d+) passed; (\d+) failed", out, re.M))
    loaded = "could not compile" not in out and ran > 0
    failed = sorted(set(re.findall(r"^---- (.+?) stdout ----", out, re.M)))
    msg = sorted(set(re.findall(r"panicked at .*\n(.*)", out)))[:2]
    survived = not r.timeout and (r.returncode == 0 or not loaded)
    bad += survived
    verdict = guard.outcome(r, "SURVIVED" if r.returncode == 0 else "NO-LOAD " if not loaded else "killed  ")
    print(
        f"{verdict} | M{n} {name} | rc={r.returncode} | failed: {', '.join(failed)} | {' / '.join(msg)[:300]}",
        flush=True,
    )
print(f"mutants M{lo}-M{hi} of {len(M)}, survived or not loaded: {bad}")
raise SystemExit(1 if bad else 0)
