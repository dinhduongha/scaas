#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The early audit's fixes (2026-12-02, units pqz-core-pqzl and pqz-core-pqzh-stmt-ffi; the adjudication's work order): each
fix's test catches its removal. One mutant per run on a clean tree (one or more replacements), its suite run, every file
restored byte for byte after it; a mutant that does not compile kills nothing; a mutant that passes is a finding (exit 1).
The browser loader's mutants of PQH-1 / PQH-6 are pqz-core/ffi/wallet-wasm/mutants.py's (J7, J8, J9).
  python3 -I pqz-core/ffi/runs/2026-12-02-audit-fixes-mutants.py [first last]   (from the worktree root, foreground)
  python3 -I pqz-core/ffi/runs/2026-12-02-audit-fixes-mutants.py check           (every replacement found once, no run)
A hung run: past its deadline (3 x the unmutated baseline, at least 10 min, or `--timeout N`) its process group is killed and
it reads `killed (timeout N s)`; a target file that differs from HEAD refuses the run; the restore holds on SIGINT / SIGTERM
(scripts/mutant_guard.py, ARCH-POS-23)."""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scripts"))
import mutant_guard as guard  # noqa: E402

FFI = "pqz-core/ffi/"
UA = "clients/ua-rs/"
OPN, RB, CB, H = FFI + "src/opening.rs", FFI + "src/pqzl/rust.rs", FFI + "src/pqzl/c.rs", UA + "src/pqz3k/handle.rs"
FX, KEYS = FFI + "src/fixture.rs", "pqz-core/pqzl/src/pqz_keys.c"
PR = "pqz-core/pqzl/rust/"
CAPPED = os.path.abspath("scripts/capped")
CT = [CAPPED, "cargo", "test", "-j2", "--release", "--offline"]
FAULT = (CT + ["--features", "prove,test-hooks", "--test", "fault"], FFI)
FAULT_C = (
    CT + ["--no-default-features", "--features", "pqzl-c,set-n2304-kmax4096,prove,test-hooks", "--test", "fault"],
    FFI,
)
WIT = (CT + ["--features", "prove,test-hooks", "--lib", "witness"], FFI)
UB = ([CAPPED, "pqz-core/pqzl/test/ub_test.sh", "mutant"], ".")
WIPE = (CT + ["--features", "test-hooks", "--test", "wipe"], PR)
HANDLE = ([CAPPED, "cargo", "test", "-j2", "--locked", "--offline", "--test", "pqz3k", "--", "handle::"], UA)
# item 3 (d), the sendCounter word (owner 2026-12-02): the memo key, seed_enc and ownTag take the 32-byte word
MEMO = (CT + ["--features", "prove,hazmat", "--test", "recover_versions", "memo_key_takes_the_counter_word"], FFI)
# item 3 (c), M19 (Codex C-2): memo::open refuses M over 203 before the keystream
MEMO_OPEN = (CT + ["--features", "prove,hazmat", "--test", "recover_versions", "memo_open"], FFI)
UA_T = [CAPPED, "cargo", "test", "-j2", "--locked", "--offline", "--test"]
# the seed_enc check of transfer_and_disclosures_verify needs feature vectors (without it the test is filtered out)
FACADE = (UA_T + ["facade_pqz", "--features", "vectors", "transfer_and_disclosures_verify"], UA)
STATE = (UA_T + ["facade_pqz_state"], UA)
P3K = (UA_T + ["pqz3k"], UA)
# item 3 (b), M8: the evaluation-row cheating proofs, the four verifiers (Rust and C, generic and specialised)
EVAL = (CT + ["--features", "c-oracle,test-hooks", "--test", "eval_cheat"], PR)
# item 3 (a), M7 (CLI-UAL-42): the compile_fail doctests without hazmat; the feature check's one exception
DOC_L = (CT + ["--doc"], PR)
DOC_F = (CT + ["--doc"], FFI)
FEATS = (["python3", "-I", "scripts/check_test_features.py"], ".")
LIG = "pqz-core/pqzh/ligero/"
# item 5 (a), early Fable PQH-4 and core L0 review B-6: the compensating-blind cheat, the masks
BLINDPAY = (CT + ["--test", "attacks", "blind_cannot_pay_for_a_constraint"], LIG)
MASKS = (CT + ["--test", "attacks", "masks_are_present"], LIG)
KATP = "smartcontracts/vectors/pqz/pqz_kat.py"
# item 5 (a), early PQH-2 / Codex PQH-4: the independent checker against the regenerated vectors (n2304-kmax4096)
KAT = (["python3", "-I", KATP, "--check"], ".")
# item 5, early Fable PQL-1 (d) / PQL-2: each norm check of the four verifiers red on its own committed fixture
SVD = (CT + ["--test", "sv_diff", "cheating_rejected"], PR)
VEC = (CT + ["--features", "hazmat", "--test", "vectors", "cheating_proofs_reject"], PR)
ORC = (CT + ["--features", "c-oracle,test-hooks", "--test", "oracle_verify", "cheating_eq_c"], PR)
JS = (["node", "--test", "test/pqz-proofpath.test.js", "test/pqz-three-keys.test.js"], "clients/clientkeys")
# PQH-2 (Fable): Ligero runs/ct.sh and the wasm32 division count, as gate.sh's step cth runs them (at the default set)
CTH = ([CAPPED, "runs/ct.sh", "mutant", "4095", "1", "n2304-kmax4096"], LIG)
WDIV = (
    [
        CAPPED,
        "sh",
        "-c",
        "W=target/wdiv-mutant && CARGO_TARGET_DIR=$W cargo clean -p pqzh-ligero --release --target wasm32-unknown-unknown"
        " && CARGO_TARGET_DIR=$W cargo rustc -j2 --release --offline --no-default-features"
        " --features set-n2304-kmax4096 --lib --target wasm32-unknown-unknown -- --emit=asm"
        " && python3 -I runs/wasm_div.py $(find $W/wasm32-unknown-unknown -name 'pqzh_ligero-*.s' | head -n 1) --check",
    ],
    LIG,
)
# PQL-1 (Fable) (a), (b), (c), (e): the bound fixtures, Rust and C verifiers (tests/bound_cheat.rs)
BND = (CT + ["--features", "c-oracle,test-hooks,bench", "--test", "bound_cheat"], PR)
# PQL-2 (Fable): z34poc.sh's verdicts asserted by check_tbox_fixes.sh (P6-Z34), after a fresh native build
TBOX = ([CAPPED, "sh", "-c", "./build.sh native >/dev/null 2>&1 && ./check_tbox_fixes.sh"], "pqz-core/pqzl")
TB, SVR, LT, SVC = (
    PR + "src/proof/tbox.rs",
    PR + "src/sv.rs",
    "pqz-core/pqzl/lazer/lnp-tbox.c",
    "pqz-core/pqzl/src/pqz_sv.c",
)
M = [
    # PQH-1: a check that did not run is an error, never the skip
    (
        "PQH-1 verify_leg: a fault read as a failed expansion (skip)",
        [
            (
                OPN,
                "seed_leg)? else {\n        return Ok(None);",
                "seed_leg).ok().flatten() else {\n        return Ok(None);",
            )
        ],
        FAULT,
    ),
    (
        "PQH-1 Rust backend: Error::Memory / Internal in Enc read as the verdict",
        [(RB, "Err(::pqzl::Error::Memory | ::pqzl::Error::Internal) => Err(NodeFault),", "Err(_) => Ok(None),")],
        FAULT,
    ),
    (
        "PQH-1 C backend: a node fault in Enc read as the verdict",
        [
            (
                CB,
                "    })?;\n    match rc {\n        0 => Ok(Some(c)),",
                "    }).unwrap_or(PQZ_ERR_INPUT);\n    match rc {\n        0 => Ok(Some(c)),",
            )
        ],
        FAULT_C,
    ),
    (
        "PQH-1 ua-rs handle: a check that did not run read as a skip",
        [(H, "            .map_err(|_| Refused::Input(NOT_CHECKED))", "            .or(Ok(None))")],
        HANDLE,
    ),
    # the core batch: PQH-3, Codex PQL-4, Codex PQL-3
    (
        "PQH-3 wit_debit grows from the key's buffer",
        [
            (
                FX,
                "Vec::with_capacity(6 * pqzl::N + 32 * c.e2.len() + 16 * digit_vecs.len());",
                "Vec::with_capacity(3 * pqzl::N);",
            )
        ],
        WIT,
    ),
    (
        "PQH-3 wit_multi grows from the key's buffer",
        [
            (
                FX,
                "    let mut w = Vec::with_capacity(\n        3 * pqzl::N * (1 + c.groups.len())",
                "    let mut w = Vec::with_capacity(\n        3 * pqzl::N + 0 * (1 + c.groups.len())",
            )
        ],
        WIT,
    ),
    (
        "Codex PQL-4 an input check's exit skips the output wipe",
        [
            (
                KEYS,
                "            goto out;\n        /* review 3w u3-4",
                "            return PQZ_ERR_INPUT;\n        /* review 3w u3-4",
            )
        ],
        UB,
    ),
    (
        "Codex PQL-3 Poly::urandom_bnd's IntVec not wiped",
        [
            (
                PR + "src/arith/poly.rs",
                "let mut v = crate::Wiped(IntVec::new(D, 1)?);",
                "let mut v = IntVec::new(D, 1)?;",
            )
        ],
        WIPE,
    ),
    (
        "Codex PQL-3 evaleq's R2 s not wiped",
        [
            (
                PR + "src/proof/tbox.rs",
                "let mut tmp = crate::Wiped(PolyVec::new(s.len())?);\n        crate::name_buf(&tmp.0 .0);",
                "let mut tmp = PolyVec::new(s.len())?;\n        crate::name_buf(&tmp.0);",
            )
        ],
        WIPE,
    ),
    (
        "Codex PQL-3 sample_i32's stream bits not wiped",
        [
            (
                PR + "src/rand/grandom.rs",
                "    let mut out = crate::Wiped(Vec::new());",
                "    let mut out = Vec::new();",
            ),
            (
                PR + "src/rand/grandom.rs",
                "    crate::name_buf(&*out);\n    let mut st",
                "    crate::name_buf(&out);\n    let mut st",
            ),
        ],
        WIPE,
    ),
    (
        "Codex PQL-3 urandom_i64: no wipe before a shorter refill",
        [
            (
                PR + "src/rand/urandom.rs",
                "        crate::wipe(&mut out[..]);\n        out.clear();",
                "        out.clear();",
            )
        ],
        WIPE,
    ),
    # item 3 (d): sendCounter enters the three derivations as the 32-byte statement word, no bound
    (
        "sendCounter: the memo key takes the word's low 4 bytes (be4)",
        [(FFI + "src/memo.rs", "        &header[H_SEND_COUNTER],", "        &header[H_SEND_COUNTER][28..],")],
        MEMO,
    ),
    (
        "sendCounter: seed_enc takes be4 of the counter",
        [
            (
                UA + "src/facade/pqz.rs",
                "        &u64_word(send_counter),\n",
                "        &(send_counter as u32).to_be_bytes(),\n",
            )
        ],
        FACADE,
    ),
    (
        "sendCounter: the facade's ownTag takes the word's low 4 bytes",
        [(UA + "src/facade/pqz.rs", "        &w(H_SEND_COUNTER)?[..],", "        &w(H_SEND_COUNTER)?[28..],")],
        STATE,
    ),
    (
        "sendCounter: the handle's ownTag takes be8, not the word",
        [
            (
                UA + "src/pqz3k.rs",
                "&[[0u8; 24].as_slice(), &send_counter.to_be_bytes()].concat(),",
                "&send_counter.to_be_bytes(),",
            )
        ],
        P3K,
    ),
    (
        "sendCounter: the handle's gate refuses lastDebit - 1 >= 2^32 again",
        [
            (
                H,
                "                Some(n - 1)\n",
                '                Some(u64::from(u32::try_from(n - 1).map_err(|_| Refused::Input("2^32"))?))\n',
            )
        ],
        P3K,
    ),
    (
        "sendCounter: clientkeys' ownTag takes the counter mod 2^32",
        [
            (
                "clients/clientkeys/src/evm.js",
                "word(sendCounter), ct)",
                "word(BigInt(sendCounter) & 0xffffffffn), ct)",
            )
        ],
        JS,
    ),
    (
        "sendCounter: clientkeys' withSecretDebit refuses lastDebit - 1 >= 2^32 again",
        [
            (
                "clients/clientkeys/src/pqzopen.js",
                '        refuse("EmptyDebit: no own part, no window entry and no shieldIn");\n',
                '        refuse("EmptyDebit: no own part, no window entry and no shieldIn");\n'
                '      if (own && last - 1n >= 1n << 32n) refuse("Input: 2^32");\n',
            )
        ],
        JS,
    ),
    # item 3 (b), M8: each verifier without "h's coefficients 0 and d/2 are zero" accepts the false evaluation rows
    (
        "M8 Rust verify: no h coefficient check",
        [
            (
                PR + "src/proof/tbox.rs",
                "        if !(h.get_coeff(0).eqzero() && h.get_coeff(D / 2).eqzero()) {",
                "        if false && !(h.get_coeff(0).eqzero() && h.get_coeff(D / 2).eqzero()) {",
            )
        ],
        EVAL,
    ),
    (
        "M8 Rust verify_fast: no h coefficient check",
        [
            (
                PR + "src/sv.rs",
                "        if hc[DEG * i] != 0 || hc[DEG * i + DEG / 2] != 0 {",
                "        if false && (hc[DEG * i] != 0 || hc[DEG * i + DEG / 2] != 0) {",
            )
        ],
        EVAL,
    ),
    (
        "M8 C pqz_verify (lnp_tbox_verify): no h coefficient check",
        [
            (
                "pqz-core/pqzl/lazer/lnp-tbox.c",
                "      coeff = poly_get_coeff (poly, 0);\n      if (int_eqzero (coeff) != 1)\n        goto ret;\n"
                "      coeff = poly_get_coeff (poly, d / 2);\n      if (int_eqzero (coeff) != 1)\n        goto ret;",
                "      coeff = poly_get_coeff (poly, 0);\n      (void) coeff;\n"
                "      coeff = poly_get_coeff (poly, d / 2);\n      (void) coeff;",
            )
        ],
        EVAL,
    ),
    (
        "M8 C pqz_verify_fast: no h coefficient check",
        [
            (
                "pqz-core/pqzl/src/pqz_sv.c",
                "    if (hc[DEG * i] != 0 || hc[DEG * i + DEG / 2] != 0)\n      return 0;\n  /* round over tg */",
                "    if (0 && (hc[DEG * i] != 0 || hc[DEG * i + DEG / 2] != 0))\n      return 0;\n  /* round over tg */",
            )
        ],
        EVAL,
    ),
    # item 3 (a), M7: the hazmat gate removed (the non-hazmat arm pub), the feature check's exception widened
    (
        "M7 pqzl: decrypt_raw*, dec, dec_win pub without hazmat",
        [
            (
                PR + "src/lib.rs",
                "        #[allow(dead_code)]\n        $(#[$m])*\n        pub(crate) fn $($t)*",
                "        #[allow(dead_code)]\n        $(#[$m])*\n        pub fn $($t)*",
            )
        ],
        DOC_L,
    ),
    (
        "M7 pqz-ffi: pqzl::dec, dec_win pub without hazmat",
        [
            (
                FFI + "src/lib.rs",
                "        #[allow(dead_code)]\n        $(#[$m])*\n        pub(crate) fn $($t)*",
                "        #[allow(dead_code)]\n        $(#[$m])*\n        pub fn $($t)*",
            )
        ],
        DOC_F,
    ),
    (
        "M7 check_test_features: any enabler of a guarded test feature allowed",
        [
            (
                "scripts/check_test_features.py",
                "if direct and all((e, pkg, f.group(2)) in allowed for e in direct):",
                "if direct:",
            )
        ],
        FEATS,
    ),
    # item 3 (c), M19: the bound removed (the keystream of an oversized memo allocated, then HKDF refuses)
    (
        "M19 memo::open: no M <= 203 bound before the keystream",
        [(FFI + "src/memo.rs", "        || memo.len() > memo_len(203)\n", "")],
        MEMO_OPEN,
    ),
    # item 5 (c), M16 (Fable A-3): gen_set.py's s_aud bound by the hint study's record
    (
        "M16 gen_set.py: s_aud above the hint study's largest passing s accepted",
        [("pqz-core/params/sets/gen_set.py", "return (s_aud <= int(m[1]) and 4 <= int(m[2])) or", "return True or")],
        (["python3", "-I", "pqz-core/params/sets/gen_set.py", "--all", "--check"], "."),
    ),
    (
        "PQH-4 (Fable) cs.rs: the linear test's first weight exponent 0",
        [(LIG + "src/cs.rs", "        next: 1,\n        oom: false,", "        next: 0,\n        oom: false,")],
        BLINDPAY,
    ),
    (
        "B-6 ligero.rs: the mask u_0 left zero",
        [(LIG + "src/ligero.rs", "from_fn(|_| take(rng.vec(d2))));", "from_fn(|_| vec![Fq::ZERO; d2]));")],
        MASKS,
    ),
    (
        "B-6 ligero.rs: the witness rows' k - l padding points zero",
        [(LIG + "src/ligero.rs", "v.extend((ell..k).map(|_| rng.fq()));", "v.extend((ell..k).map(|_| Fq::ZERO));")],
        MASKS,
    ),
    (
        "PQH-2 pqz_kat.py: the bundle R in the unpacked form",
        [
            (
                KATP,
                'return salt16 + pack_stored(u) + pack_stored(v_t) + (pack_stored(v_a) if v_a else b"") + word(to_ua)',
                'return salt16 + u + v_t + (v_a or b"") + word(to_ua)',
            )
        ],
        KAT,
    ),
    (
        "PQH-4 (Codex) pqz_kat.py: the op 7 memoHash without ownTag",
        [(KATP, 'keccak256(mm + bytes.fromhex(r["memo"]["own_tag"]))', "keccak256(mm)")],
        KAT,
    ),
    (
        "PQL-2 (Fable) Rust verify_fast: no z1 norm check",
        [(PR + "src/sv.rs", "    if !l2_le(&zc[..DEG * mq], s.z1bnd) {", "    if false {")],
        SVD,
    ),
    (
        "PQL-2 (Fable) Rust verify_fast: no z3 norm check",
        [(PR + "src/sv.rs", "    if !l2_le(&z3c, s.bz3sqr) {", "    if false {")],
        SVD,
    ),
    (
        "PQL-2 (Fable) Rust verify_fast: no z4 norm check",
        [(PR + "src/sv.rs", "    if z4c.iter().any(|x| x.unsigned_abs() > s.bz4) {", "    if false {")],
        SVD,
    ),
    (
        "PQL-2 (Fable) Rust verify_fast: no ||(z21, w - gamma w1)|| check",
        [(PR + "src/sv.rs", "    if s21 > s.bsq || !l2_le(&wl, s.bsq - s21) {", "    if false {")],
        SVD,
    ),
    (
        "PQL-2 (Fable) Rust verify: no z1 norm check",
        [
            (
                PR + "src/proof/quad.rs",
                "    ok &= polyvec::l2sqr(&mut **z1).le(&bnd);",
                "    ok &= true || polyvec::l2sqr(&mut **z1).le(&bnd);",
            )
        ],
        VEC,
    ),
    (
        "PQL-2 (Fable) Rust verify: no ||(z21, w - gamma w1)|| check",
        [(PR + "src/proof/quad.rs", "    ok &= l2.le(&p.bsqr);", "    ok &= true || l2.le(&p.bsqr);")],
        VEC,
    ),
    (
        "PQL-2 (Fable) Rust verify: no z3 norm check",
        [
            (
                PR + "src/proof/tbox.rs",
                "if polyvec::l2sqr(&mut **z3).gt(&p.bz3sqr) {",
                "if false && polyvec::l2sqr(&mut **z3).gt(&p.bz3sqr) {",
            )
        ],
        VEC,
    ),
    (
        "PQL-2 (Fable) Rust verify: no z4 norm check",
        [
            (
                PR + "src/proof/tbox.rs",
                "if polyvec::linf(&mut **z4).gt(&p.bz4) {",
                "if false && polyvec::linf(&mut **z4).gt(&p.bz4) {",
            )
        ],
        VEC,
    ),
    (
        "PQL-1 (Fable) (d) C pqz_verify_fast: no z1 norm check",
        [("pqz-core/pqzl/src/pqz_sv.c", "  if (!l2_le (W.zc, DEG * mq, S->z1bnd))", "  if (0)")],
        ORC,
    ),
    (
        "PQH-2 (Fable) ct.sh: Fq::from_i64 picks its sign mask by a secret index",
        [
            (
                LIG + "src/fq.rs",
                "let s = (v >> 63) as u64; // all ones if v < 0",
                "let s = [0u64, u64::MAX][(v as u64 >> 63) as usize]; // all ones if v < 0",
            )
        ],
        CTH,
    ),
    (
        "PQH-2 (Fable) wasm_div: Ring::modq by a 64-bit rem",
        [
            (
                LIG + "src/ring.rs",
                "let r = crate::fq::Fq::from_i64(v).0 as i64;",
                "let r = v.rem_euclid(Q as i64);",
            )
        ],
        WDIV,
    ),
    (
        "PQL-1 (Fable) (a) Rust verify: no h coefficient-0 check",
        [
            (
                TB,
                "if !(h.get_coeff(0).eqzero() && h.get_coeff(D / 2).eqzero()) {",
                "if !(true && h.get_coeff(D / 2).eqzero()) {",
            )
        ],
        BND,
    ),
    (
        "PQL-1 (Fable) (a) Rust verify_fast: no h coefficient-d/2 check",
        [(SVR, "if hc[DEG * i] != 0 || hc[DEG * i + DEG / 2] != 0 {", "if hc[DEG * i] != 0 {")],
        BND,
    ),
    (
        "PQL-1 (Fable) (a) C pqz_verify: no h coefficient-0 check",
        [
            (
                LT,
                "      coeff = poly_get_coeff (poly, 0);\n      if (int_eqzero (coeff) != 1)\n        goto ret;\n"
                "      coeff = poly_get_coeff (poly, d / 2);",
                "      coeff = poly_get_coeff (poly, d / 2);",
            )
        ],
        BND,
    ),
    (
        "PQL-1 (Fable) (a) C pqz_verify_fast: no h coefficient-d/2 check",
        [(SVC, "    if (hc[DEG * i] != 0 || hc[DEG * i + DEG / 2] != 0)", "    if (hc[DEG * i] != 0)")],
        BND,
    ),
    (
        "PQL-1 (Fable) (c) Rust verify_fast: z4 refused at Bz4",
        [
            (
                SVR,
                "if z4c.iter().any(|x| x.unsigned_abs() > s.bz4) {",
                "if z4c.iter().any(|x| x.unsigned_abs() >= s.bz4) {",
            )
        ],
        BND,
    ),
    (
        "PQL-1 (Fable) (c) C pqz_verify_fast: z4 accepted at Bz4 + 1",
        [(SVC, "    if (uabs64 (z4c[j]) > S->Bz4)", "    if (uabs64 (z4c[j]) > S->Bz4 + 1)")],
        BND,
    ),
    (
        "PQL-1 (Fable) (c) Rust verify_fast: z3 bound 2^-9 looser",
        [(SVR, "if !l2_le(&z3c, s.bz3sqr) {", "if !l2_le(&z3c, s.bz3sqr + (s.bz3sqr >> 9)) {")],
        BND,
    ),
    (
        "PQL-1 (Fable) (c) C pqz_verify_fast: z3 bound 2^-9 tighter",
        [(SVC, "  if (!l2_le (z3c, JLR, S->Bz3sqr))", "  if (!l2_le (z3c, JLR, S->Bz3sqr - (S->Bz3sqr >> 9)))")],
        BND,
    ),
    (
        "PQL-1 (Fable) (c) Rust verify: z1 bound 400 / 399 looser",
        [(PR + "src/proof/quad.rs", "let mut tmp = Int::from_i64(1, 400);", "let mut tmp = Int::from_i64(1, 399);")],
        BND,
    ),
    (
        "PQL-1 (Fable) (c) C pqz_verify_fast: z1 bound 2^-9 tighter",
        [
            (
                SVC,
                "  if (!l2_le (W.zc, DEG * mq, S->z1bnd))",
                "  if (!l2_le (W.zc, DEG * mq, S->z1bnd - (S->z1bnd >> 9)))",
            )
        ],
        BND,
    ),
    (
        "PQL-2 (Fable) C pqz_verify_fast: Bz3sqr x 64 (z34poc's patch lines untouched)",
        [
            (
                SVC,
                "    ok &= int_u64 (&S->Bz3sqr, P->Bz3sqr) & int_u64 (&S->Bz4, P->Bz4) & int_u64 (&S->Bsq, qm->Bsqr);",
                "    ok &= int_u64 (&S->Bz3sqr, P->Bz3sqr) & int_u64 (&S->Bz4, P->Bz4) & int_u64 (&S->Bsq, qm->Bsqr);\n"
                "    S->Bz3sqr <<= 6;",
            )
        ],
        TBOX,
    ),
    (
        "PQL-2 (Fable) C pqz_verify: ||z4||_inf read as 0 (z34poc's patch lines untouched)",
        [(LT, "      polyvec_linf (linf, z4);", "      polyvec_linf (linf, z4);\n      int_set_i64 (linf, 0);")],
        TBOX,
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
for n, (name, reps, (suite, cwd)) in enumerate(M[lo - 1 : hi], lo):
    orig = {f: open(f, encoding="utf-8").read() for f, _, _ in reps}
    lim, saved = guard.limit(suite, cwd=cwd), {f: open(f, "rb").read() for f in orig}
    new = dict(orig)
    for f, a, b in reps:
        assert new[f].count(a) == 1, (name, a)
        new[f] = new[f].replace(a, b)
    print(f"[mutants] M{n} {name}: running", flush=True)
    try:
        for f, s in new.items():
            open(f, "w", encoding="utf-8").write(s)
        r = guard.run(suite, lim, capture_output=True, text=True, cwd=cwd)
    finally:
        guard.restore(saved)
    out = r.stdout + r.stderr
    # a cargo suite that ran no test (a filter or a missing required feature) has not loaded the mutant
    ran = sum(int(p) + int(f) for p, f in re.findall(r"^test result: \w+\. (\d+) passed; (\d+) failed", out, re.M))
    loaded = "could not compile" not in out and ("cargo" not in suite or ran > 0)
    failed = sorted(set(re.findall(r"^---- (.+?) stdout ----", out, re.M)))
    msgs = sorted(
        set(
            re.findall(
                r"^(?:assertion .*|.*PQH-\d.*|.*not rejected.*|a bound cheat with the wrong verdict.*|ct mutant: .*|wasm_div: .*|z34 .*|checks: .*)$",
                out,
                re.M,
            )
        )
    )[:3]
    survived = not r.timeout and (r.returncode == 0 or not loaded)
    bad += survived
    verdict = guard.outcome(r, "SURVIVED" if r.returncode == 0 else "NO-LOAD " if not loaded else "killed  ")
    where = ", ".join(sorted({f for f, _, _ in reps}))
    print(
        f"{verdict} | M{n} {name} | {where} | rc={r.returncode} | failed: {', '.join(failed)} | {' / '.join(msgs)[:600]}",
        flush=True,
    )
print(f"mutants M{lo}-M{hi} of {len(M)}, survived or not loaded: {bad}")
raise SystemExit(1 if bad else 0)
