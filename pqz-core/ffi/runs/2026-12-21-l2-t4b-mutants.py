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


# the constant-time check (runs/ct-pool-hash.sh, memcheck): killed when it reports a secret-dependent branch or address
CTG = ([os.path.abspath("scripts/capped"), FFI + "runs/ct-pool-hash.sh", "mutant"], ".")


def compiles_not(msg):
    """a mutant the build refuses: killed when the compile error carries `msg` (a const assertion of the module)"""
    return (CT + ["--test", "pool_hash", "--no-run"], FFI, msg)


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
    # review E-1 / E-2 (the fix's own mutants)
    # (mask without black_box: equivalent at the current codegen, ct-pool-hash 0 reports; the barrier stays, the ct::mask
    # idiom; the run record)
    (
        "refuse-by-branch: compress refuses a non-canonical word by a per-word early exit (E-2's leak of its index)",
        [
            (
                PH,
                "    let k = constants(set, m);\n    let mut ok = u64::MAX;\n    let mut s = [0u64; 16];\n    for (x, &w)",
                "    let k = constants(set, m);\n    if l.iter().chain(r).any(|&w| w >= k.q) {\n"
                "        return refuse(out, HashError::NotCanonical);\n    }\n"
                "    let mut ok = u64::MAX;\n    let mut s = [0u64; 16];\n    for (x, &w)",
            )
        ],
        CTG,
    ),
    (
        "refusal-keeps-out: a NotCanonical refusal leaves the hash words in `out`",
        [(PH, "    for w in out.iter_mut() {\n        *w &= ok;\n    }\n", "")],
        suite("export_refuses_non_canonical"),
    ),
    # review F-1, F-2, F-3, E-3, E-4 (the P3 rows' checks)
    (
        "add-edge: the field sum wrong at q - 1 + q - 1 only (a reduction bound broken near q - 1)",
        [
            (
                PH,
                "        self.csub(a + b)\n",
                "        if a + b == 2 * self.q - 2 {\n            0\n        } else {\n            self.csub(a + b)\n        }\n",
            )
        ],
        suite("export_equals_plain_reference"),
    ),
    (
        "tag-ivk-wrong: the export's TAG_IVK not pqzh-ligero's",
        [(PH, "pub const TAG_IVK: u64 = 14;\n", "pub const TAG_IVK: u64 = 15;\n")],
        suite("key_chain_tags_equal_ligero"),
    ),
    (
        "path-other-set: n2560-kmax16384's Cauchy file taken from n2048-kmax1024",
        [
            (
                PH,
                '#[path = "../../params/sets/n2560-kmax16384/rust/pool_hash_mds.rs"]',
                '#[path = "../../params/sets/n2048-kmax1024/rust/pool_hash_mds.rs"]',
            )
        ],
        compiles_not("n2560-kmax16384: both files, one q"),
    ),
    (
        "matrix-from-u8-default: an unknown hashMatrix byte taken as Poseidon2's",
        [(PH, "            _ => None,\n", "            _ => Some(PoolMatrix::P2),\n")],
        suite("set_and_matrix_from_token_data"),
    ),
    (
        "export-unprefixed-c-symbol: the hash offered through the C ABI under a name without pqz_",
        [
            (
                PH,
                "/// the generated constants of `set` and matrix `m`\n",
                '/// the mutant\'s C entry\n#[no_mangle]\npub extern "C" fn pool_hash_compress() -> u64 {\n'
                "    constants(PoolSet::N2304Kmax4096, PoolMatrix::Mds).q\n}\n\n"
                "/// the generated constants of `set` and matrix `m`\n",
            )
        ],
        suite("export_adds_no_c_symbol"),
    ),
    # review A-5 (the named tests' own assertions)
    (
        "matrix-ignored: Poseidon2's matrix answered with the Cauchy constants",
        [(PH, "    match (set, m) {\n", "    let m = PoolMatrix::Mds;\n    match (set, m) {\n")],
        suite("export_hash_equals_set_constants"),
    ),
    (
        "canon-keeps-ok: a non-canonical word masked to 0 but not refused",
        [(PH, "        *ok &= v;\n", "")],
        suite("export_refuses_non_canonical"),
    ),
    (
        "tag-check-dropped: the sponge hashes a tag at or above q",
        [
            (
                PH,
                "    if tag >= k.q {\n        return refuse(out, HashError::Tag);\n    }\n    let mut ok = u64::MAX;\n"
                "    let mut s = [0u64; 16];\n    capacity(k, tag, msg.len()",
                "    let mut ok = u64::MAX;\n    let mut s = [0u64; 16];\n    capacity(k, tag, msg.len()",
            )
        ],
        suite("export_refuses_non_canonical"),
    ),
    (
        "path-other-matrix: n2304-kmax4096's Cauchy module reads its Poseidon2 file (one q, so it compiles)",
        [
            (
                PH,
                '#[path = "../../params/sets/n2304-kmax4096/rust/pool_hash_mds.rs"]',
                '#[path = "../../params/sets/n2304-kmax4096/rust/pool_hash_p2.rs"]',
            )
        ],
        suite("all_sets_hash_in_every_build"),
    ),
    # re-review R1-3: the refused pass with r and dom non-canonical (the capacity path under memcheck)
    (
        "capacity-dom-unchecked: dom enters the capacity without its canonicality check",
        [(PH, "        *ci = k.f.add(iv, k.f.canon(d, ok));\n", "        *ci = k.f.add(iv, d);\n")],
        CTG,
    ),
    # re-review R1-codex-E-2: the no-C-symbol test reads cargo's artifact of the unit, never the uplifted copy
    (
        "selection-reads-uplift: the uplifted libpqz_ffi.so is a candidate too",
        [
            (
                FFI + "tests/pool_hash.rs",
                '        .map(|e| e.path().join("out/libpqz_ffi.so"))\n'
                '        .filter(|so| so.is_file() && so.with_file_name("libpqz_ffi.rlib").is_file())\n',
                '        .map(|e| e.path().join("out/libpqz_ffi.so"))\n'
                '        .chain([prof.join("libpqz_ffi.so")])\n'
                "        .filter(|so| so.is_file())\n",
            )
        ],
        suite("export_adds_no_c_symbol", []),
    ),
]

guard.takes(("check",), span=len(M))
if sys.argv[1:] == ["check"]:
    for name, reps, _ in M:
        for f, a, _ in reps:
            assert open(f, encoding="utf-8").read().count(a) == 1, (name, a)
    print(f"{len(M)} mutants, every replacement found once")
    raise SystemExit(0)
bad = 0
lo, hi = (int(sys.argv[1]), int(sys.argv[2])) if len(sys.argv) == 3 else (1, len(M))
guard.refuse_dirty([f for _, reps, _ in M[lo - 1 : hi] for f, _, _ in reps], ".")
for n, (name, reps, run) in enumerate(M[lo - 1 : hi], lo):
    cmd, cwd, want_err = run if len(run) == 3 else (*run, None)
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
    ran += len(re.findall(r"^ct-pool-hash: \d+ calls", out, re.M))
    loaded = "could not compile" not in out and ran > 0
    if want_err is not None:  # killed only by the named compile error
        loaded = want_err in out
    failed = sorted(set(re.findall(r"^---- (.+?) stdout ----", out, re.M)))
    msg = sorted(set(re.findall(r"panicked at .*\n(.*)", out)))[:2] + re.findall(
        r"^ct-pool-hash mutant: .*$", out, re.M
    )
    if want_err is not None and loaded:
        msg.append(want_err)
    survived = not r.timeout and (r.returncode == 0 or not loaded)
    bad += survived
    verdict = guard.outcome(r, "SURVIVED" if r.returncode == 0 else "NO-LOAD " if not loaded else "killed  ")
    print(
        f"{verdict} | M{n} {name} | rc={r.returncode} | failed: {', '.join(failed)} | {' / '.join(msg)[:300]}",
        flush=True,
    )
print(f"mutants M{lo}-M{hi} of {len(M)}, survived or not loaded: {bad}")
raise SystemExit(1 if bad else 0)
