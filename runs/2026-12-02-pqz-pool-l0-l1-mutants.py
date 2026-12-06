# SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
"""The PQZ pool L0 / L1 plan's mutants (docs/superpowers/plans/2026-12-02-pqz-anonymity-l0-l1.md, Global Constraints):
one list per task, selected by POOL_TASK=<n>, on runs/mutants_lib.py (scripts/mutant_guard.py: deadline, restore, a
dirty target refused); each mutant names the test that must kill it (`expect`: that test's failure text), so `killed
elsewhere` counts as a survivor. Record: runs/2026-12-02-pqz-pool-<n>-mutants.txt.
  POOL_TASK=<n> python3 -I runs/2026-12-02-pqz-pool-l0-l1-mutants.py check | run [name...]"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from mutants_lib import main

GEN = "pqz-core/params/sets/gen_pool_hash.py"
T1 = "python3 -I pqz-core/params/sets/test_gen_pool_hash.py"
HASH = "pqz-core/pqzh/ligero/src/pool/hash.rs"
# R-ligero at the design set
LIG = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path pqz-core/pqzh/ligero/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096,test-hooks"
)
T2 = LIG + " --test pool_hash"
SOL = "smartcontracts/evm/src/pqz/pool/PqzPoolPermMds.sol"
LANES = "smartcontracts/evm/script/pqz/lanes.sh"
GS = "pqz-core/params/sets/gen_set.py"
T4 = "python3 -I pqz-core/params/sets/gen_set.py --all --check"
# the pool digest row's hash line (Task 4's mutants of it, one at a time)
LINE = "    return hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()"
POOL = "pqz-core/stmt/src/pool.rs"
# R-stmt at the design set
T5 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path pqz-core/stmt/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096 pool::"
)

# Task 19: clientkeys stage typed (R-ck); the one EIP-712 encoder
CKE = "clients/clientkeys/src/evm.js"
T19 = "cd clients/clientkeys && node --test test/pqz-pool-typed.test.js"
# Task 18: pqz-core stage notes (R-ffi --test pool_vectors)
VBIN = "pqz-core/ffi/src/bin/pqz-pool-vectors.rs"
T18 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path pqz-core/ffi/Cargo.toml --release"
    " --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks --test pool_vectors"
)
# Task 20: pqz-core stage proofs (R-ffi --test pool_vectors, the selection test alone)
T20 = T18 + " proof_rows_follow_selection"
FXC = "pqz-core/pqzh/ligero/src/pool/fixture/cheats.rs"
T20C = T18 + " cheats_refused"
# step1.json: step1_rows reads the committed file; proofs_check regenerates it (a generator mutant differs there)
T20D = T18 + " -- step1_rows proofs_check"
# Task 21: the pool self-test digest (R-ffi --test ffi, the pool self-test tests)
SELF = "pqz-core/ffi/src/selftest.rs"
T21 = T18.replace("--test pool_vectors", "--test ffi") + " pool_selftest"
# Task 20e: pqz_kat.py --check --pool over a generator stage written into a temp copy of the set's pool inputs (pqz/
# linked beside it), so a generator mutant reaches the Python check; the temp directory is made at run time
GEN20 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo run --manifest-path pqz-core/ffi/Cargo.toml --release"
    " --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks --bin pqz-pool-vectors --"
)


def kat_pool(stage, s="n2304-kmax4096"):
    return (
        f'T=$(mktemp -d) && mkdir -p "$T/pqz-pool/{s}" && for f in hash-mds hash-p2 derive notes typed stmts step1; do'
        f' cp "smartcontracts/vectors/pqz-pool/{s}/$f.json" "$T/pqz-pool/{s}/" || exit 1; done'
        f' && ln -s "$PWD/smartcontracts/vectors/pqz" "$T/pqz" && {GEN20} {stage} --dir "$T/pqz-pool"'
        f' && python3 -I smartcontracts/vectors/pqz/pqz_kat.py --check --pool {s} --dir "$T/pqz-pool/{s}";'
        ' rc=$?; rm -rf "$T"; exit $rc'
    )


# Task 17: clientkeys stage derive (R-ck)
CKP = "clients/clientkeys/src/pqz-pool.js"
CKV = "clients/clientkeys/scripts/pqz-pool-vectors.mjs"
T17 = "cd clients/clientkeys && node --test 'test/pqz-pool*.test.js'"
# Task 16: pqz-ffi's one pool dispatch (R-ffi at the design set)
FFIP = "pqz-core/ffi/src/pool.rs"
T16 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path pqz-core/ffi/Cargo.toml --release"
    " --offline -j2 --no-default-features --features pqzl-rust,set-n2304-kmax4096,prove,test-hooks --test pool"
)
# the relation picked from the length table alone: the first variant of the op at the statement's length, its opTag
# written over the statement's before the decode (the transcript keeps the original bytes)
BY_LEN = (
    "    let Ok(s) = pqz_stmt::pool::decode_pool(op, &{ let mut b = stmt.to_vec(); if let Some(&(n, f)) ="
    " pqz_stmt::pool::OP_TAGS.iter().find(|(n, f)| n.op() == op && pqz_stmt::pool::stmt_len(*n, *f) == stmt.len())"
    " { b[..32].copy_from_slice(&pqz_stmt::pool::op_tag(n, f)); } b }) else {"
)
# Task 15: max_proof_len per relation, set and matrix
MODF = "pqz-core/pqzh/ligero/src/pool/mod.rs"
T15 = LIG + " --test pool_bounds"
# Task 14: op 12 ragequit, op 14 the link
T14 = LIG + " --test pool_ragequit_link"
# Task 13: op 10 merged hidden withdraw, op 11 R_NOTE_OUT
T13 = LIG + " --test pool_hidden"
# Task 12: op 8, R_NOTE_IN
T12 = LIG + " --test pool_note_in"
# Task 11: CREATOR on op 9
T11 = LIG + " --test pool_creator"
# Task 10: op 9 under C0 (pool/rel.rs)
RF = "pqz-core/pqzh/ligero/src/pool/rel.rs"
T10 = LIG + " --test pool_withdraw"
# Task 9: the pool gadgets
GF = "pqz-core/pqzh/ligero/src/pool/gadgets.rs"
T9 = LIG + " --test pool_gadgets"
# Task 8: the pool constraint builder
CSF = "pqz-core/pqzh/ligero/src/pool/cs.rs"
T8 = LIG + " --test pool_cs"
# Task 7: Ligero generic over the circuit
LIGF = "pqz-core/pqzh/ligero/src/ligero.rs"
TRF = "pqz-core/pqzh/ligero/src/transcript.rs"
T7 = LIG + " --test circuit_generic"
# Task 6: the canonical decoder (R-stmt at the design set)
T6 = (
    "CARGO_INCREMENTAL=0 CAPPED_MEM=3G scripts/capped cargo test --manifest-path pqz-core/stmt/Cargo.toml"
    " --release --offline -j2 --features set-n2304-kmax4096 --test pool_decode"
)
# Task R0: the set generator's pool controls (controller call 28)
TR0 = "python3 -I pqz-core/params/sets/test_gen_set.py 'pool:'"

TGS = "pqz-core/params/sets/test_gen_set.py"
TGS_RUN = "python3 -I pqz-core/params/sets/test_gen_set.py"
TJS = "cd clients/clientkeys && node --test test/pqz-pool.test.js"

TASKS = {
    # L0 review fixes (scratchpad STATUS.md): rv-ci the test_gen_set CI control (CI run 47623108083, Codex V-2)
    "rv-ci": [
        (
            "tgs-no-pool-selftest-copy",
            [(TGS, "    paths |= {g.pool_selftest_file(s) for s in g.sets()}\n", "")],
            # the single-set control (CI's red at eb0356815): the untouched --all --check exceeds the 60 s bound under
            # local load (gen_pool_hash.py --check's derive), the single-set one does not
            TGS_RUN + " 'pool: a single-set --check'",
            "no pool self-test digest",
        ),
        (
            "gs-ids-mismatch-silent",
            [(GS, '        return stale("a pool self-test of other pool ids (PQP-51)")', "        return d")],
            "python3 -I pqz-core/params/sets/gen_set.py n2304-kmax4096 --check",
            "a preimage with another pool id not stale",
        ),
    ],
    # group 11: the JS hash's input shapes and values (Codex C-9 / X-3 / V-7, E-11; Fable C-2)
    "rv11": [
        (
            "ck-sponge-any-length",
            [(CKP, '    if (m.length < 1 || m.length > 19) throw new RangeError("pqz-pool: sponge message: 1 to 19 words");\n', "")],
            TJS,
            "an empty message",
        ),
        (
            "ck-word-reduced",
            [(CKP, "      if (w < 0n || w >= q) throw", "      if (false) throw")],
            TJS,
            "sponge ",
        ),
        (
            "ck-q-unbounded",
            [(CKP, '  if (q < 2n || q >= 1n << 64n) throw new RangeError("pqz-pool: q outside [2, 2^64)");\n', "")],
            TJS,
            "q = 0",
        ),
        (
            "ck-depth-any",
            [(CKP, "  if (kat.tree?.depth !== DEPTH) throw", "  if (false) throw")],
            TJS,
            "depth 33",
        ),
    ],
    "20": [
        (
            "v-select-c1-ragequit",
            [(VBIN, "        .max_by_key(|&(n, f)| cost(n, f))", "        .max_by_key(|&(n, f)| { let c = cost(n, f); (c.0, c.1, usize::from(f.c), c.2) })")],
            T20,
            "proof_rows_follow_selection",
        ),
        (
            "v-skip-cheat-row",
            [(FXC, '    add("cheat_owner2", wd::PUB, Some(Cheat::Owner2), wd::T::Honest);', "")],
            T20C,
            "cheats_refused",
        ),
        (
            "v-step1-memo-unfolded",
            [(VBIN, "        word(&mut st, H_MEMO_HASH, &unhex32(&folded[2..]));", "")],
            T20D,
            "step1.json differs",
        ),
        (
            "v-proofs-ctx-zero",
            [(VBIN, "            x.stmt.header.ctx = ctx_of(&typed, n.name(), &fl, mname)?;", "            x.stmt.header.ctx = [0; 32];")],
            kat_pool("proofs"),
            "ctx = typed.json's",
        ),
        (
            "v-notes-label-depositno",
            [(VBIN, '                    r.push(("depositNo", N_IN.to_string()));', '                    r.push(("depositNo", (N_IN + 1).to_string()));')],
            kat_pool("notes"),
            "label = H_6(depositNo; pi)",
        ),
        (
            "v-step1-chainuid-kept",
            [(VBIN, "        word(&mut st, H_CHAIN_UID, &CHAIN);", "")],
            kat_pool("proofs"),
            "R_TX words",
        ),
    ],
    "21": [
        (
            "st-order-p2-first",
            [(SELF, "    for m in [PoolMatrix::Mds, PoolMatrix::P2] {", "    for m in [PoolMatrix::P2, PoolMatrix::Mds] {")],
            T21,
            "pool_selftest_vector",
        ),
        (
            "st-drop-ids",
            [(SELF, "    [&pool_kat[..], ids[0], ids[1], &results.map(u8::from)].concat()", "    [&pool_kat[..], &results.map(u8::from)].concat()")],
            T21,
            "pool_selftest_binds_ids",
        ),
    ],
    "19": [
        ("ck-type-sort", [(CKE, "  return [...deps].sort();", "  return [...deps];")], T19, "typehashes pinned"),
        (
            "ck-fold-tag",
            [
                (
                    CKP,
                    '        ["bytes32", "bytes32", "(uint256,uint256)", "bytes32"],\n        [m1, POOL_DEPOSIT_TAG, [commitment.w0, commitment.w1], d],',
                    '        ["bytes32", "(uint256,uint256)", "bytes32"],\n        [m1, [commitment.w0, commitment.w1], d],',
                )
            ],
            T19,
            "fold pinned",
        ),
    ],
    "18": [
        (
            "v-notes-skip-input-hash",
            [(VBIN, "            Ok(b) if sha256(&b) == want => {}", "            Ok(_) => {}")],
            T18,
            "notes_refuse_stale_derive",
        ),
    ],
    "17": [
        (
            "ck-dom-mask",
            [(CKP, "  const mask = (1n << BigInt((q - 1n).toString(2).length)) - 1n;", "  const mask = (1n << BigInt((q - 1n).toString(2).length + 1)) - 1n;")],
            T17,
            "derive rows reproduce",
        ),
        (
            "ck-no-input-check",
            [(CKV, "      if (!existsSync(`${DIR}/${set}/${f}`) || sha(`${DIR}/${set}/${f}`) !== h) bad.push(`STALE_INPUT ${f} (${set})`);", "      void h;")],
            T17,
            "check refuses stale input",
        ),
    ],
    "16": [
        (
            "ffi-dispatch-by-length",
            [(FFIP, "    let Ok(s) = pqz_stmt::pool::decode_pool(op, stmt) else {", BY_LEN)],
            T16,
            "dispatch_by_tag_not_length",
        ),
        (
            "ffi-matrix-default-mds",
            [
                (
                    FFIP,
                    "    let m = pqzh_ligero::pool::rel::matrix(psid)?;",
                    "    let _ = pqzh_ligero::pool::rel::matrix(psid)?;\n    let m = pqzh_ligero::pool::PoolMatrix::Mds;",
                )
            ],
            T16,
            "p2_proof_verifies",
        ),
        (
            "ffi-seed-no-stmt",
            [(TRF, "        v.extend_from_slice(stmt);\n", "        if !matches!(self, Seed::Pool) {\n            v.extend_from_slice(stmt);\n        }\n")],
            T16,
            "retarget_refused",
        ),
        (
            "b-seed-fixed-in-release",
            [(FFIP, '    getrandom::getrandom(&mut rnd).map_err(|_| crate::ProveError::Pqzh("OS randomness"))?;', "    let _ = &mut rnd;")],
            T16,
            "fresh_differs",
        ),
    ],
    "15": [
        ("b-max-off-by-matrix", [(MODF, "    let s = rel::zero_stmt(n, f, m);\n", "    let s = rel::zero_stmt(n, f, PoolMatrix::Mds);\n")], T15, "max_len_exact_per_matrix"),
        (
            "b-max-outer-cap",
            [(MODF, "    rel::build(&s, None, p.ell).map_or(0, |b| p.max_len_rows(b.m()))\n", "    let _ = (s, p);\n    pqz_stmt::MAX_PROOF_PQZH\n")],
            T15,
            "max_len_exact_per_matrix",
        ),
    ],
    "14": [
        ("rq-drop-leaf", [(RF, "    eq_pub8(b, &cm, &d8(&rq.cm));\n", "    let _ = &cm;\n")], T14, "cheat_rq_leaf"),
        ("rq-drop-nf", [(RF, "    eq_pub8(b, &nf, &d8(&rq.nf));\n", "    let _ = &nf;\n")], T14, "cheat_rq_nf"),
        ("rq-drop-ak", [(RF, "    let x = spend_image(b, m, &askv);\n    eq8(b, &akv, &x);\n", "    let _ = &askv;\n")], T14, "cheat_rq_ak"),
        ("rq-drop-ivk", [(RF, "    let x = ivk(b, m, &akv, &nkv);\n    eq8(b, &ov, &x);\n", "")], T14, "cheat_rq_ivk"),
        ("rq-drop-addr", [(RF, "    let x = addr(b, m, &ov, &dkv);\n    eq8(b, &av, &x);\n", "    let _ = (&ov, &dkv);\n")], T14, "cheat_rq_addr"),
        ("rq-drop-nf-nk", [(RF, "            eq8(b, &nkr, &nkv);\n", "")], T14, "cheat_rq_nf_nk"),
        (
            "rq-drop-payout",
            [(RF, "            b.eq_pub(&vq[0], Fq(x & M32));\n            b.eq_pub(&vq[1], Fq(x >> 32));\n", "            let _ = x;\n")],
            T14,
            "cheat_rq_payout_value",
        ),
        ("rq-drop-enc", [(RF, "            enc_leg(b, &pkq, &vdq, &rv, &o.e2_r, &dg);\n", "            let _ = (&pkq, &vdq, &o.e2_r);\n")], T14, "cheat_rq_enc"),
        (
            "rq-drop-va",
            [(RF, "                enc_leg(b, &polys_of(qa), &polys_of(qv)[0], &rv, e2q, &dg);\n", "                let _ = (qa, qv, e2q);\n")],
            T14,
            "cheat_rq_va_digits",
        ),
        (
            "rq-two-r",
            [
                (
                    RF,
                    "                enc_leg(b, &polys_of(qa), &polys_of(qv)[0], &rv, e2q, &dg);\n",
                    "                let ra = b.long(&{ let mut y = o.r.clone(); if cheat!(SharedR) { y[0] += 1; } y }, BETA_S);\n"
                    "                enc_leg(b, &polys_of(qa), &polys_of(qv)[0], &ra, e2q, &dg);\n",
                )
            ],
            T14,
            "cheat_rq_shared_r",
        ),
        ("ln-drop-high-digits", [(RF, "    for d in &dg[8..] {\n        b.eq_pub(d, Fq::ZERO);\n    }\n", "")], T14, "cheat_link_digit8"),
        ("ln-drop-commit", [(RF, "    eq_pub8(b, &c, &d8(&s.link_commit));\n", "    let _ = &c;\n")], T14, "cheat_link_commit"),
        ("ln-drop-enc", [(RF, "    enc_leg(b, &pkl, &vl, &rv, &x.e2, &dg);\n", "    let _ = (&pkl, &vl, &x.e2);\n")], T14, "cheat_link_enc"),
    ],
    "13": [
        (
            "h-two-r",
            [
                (
                    RF,
                    "                enc_v(b, &polys_of(pa), &polys_of(va)[0], &rv, &e2v, &dg);\n",
                    "                let ra = b.long(&{ let mut y = o.r.clone(); if cheat!(SharedR) { y[0] += 1; } y }, BETA_S);\n"
                    "                enc_v(b, &polys_of(pa), &polys_of(va)[0], &ra, &e2v, &dg);\n",
                )
            ],
            T13,
            "cheat_shared_r",
        ),
        ("h-drop-va", [(RF, "                enc_v(b, &polys_of(pa), &polys_of(va)[0], &rv, &e2v, &dg);\n", "                let _ = (pa, va, &e2v);\n")], T13, "cheat_va_digits"),
        (
            "no-two-r",
            [
                (
                    RF,
                    "        enc_leg(b, &polys_of(pa), &polys_of(va)[0], &rv, e2a, &dg);\n",
                    "        let ra = b.long(&{ let mut y = o.r.clone(); if cheat!(SharedR) { y[0] += 1; } y }, BETA_S);\n"
                    "        enc_leg(b, &polys_of(pa), &polys_of(va)[0], &ra, e2a, &dg);\n",
                )
            ],
            T13,
            "cheat_shared_r",
        ),
        ("no-drop-va", [(RF, "        enc_leg(b, &polys_of(pa), &polys_of(va)[0], &rv, e2a, &dg);\n", "        let _ = (pa, va, e2a);\n")], T13, "cheat_va_digits"),
        (
            "h-drop-w-conserve",
            [
                (
                    RF,
                    "            lhs.push(dl);\n",
                    "            lhs.push(limbs(b, o.digits.iter().enumerate().map(|(i, x)| x << (4 * i)).sum::<u64>() - u64::from(cheat!(WConserve))));\n",
                )
            ],
            T13,
            "cheat_w_digits_conservation",
        ),
        ("no-drop-cw", [(RF, "    eq_pub8(b, &c, &d8(&s.cw));\n", "    let _ = &c;\n")], T13, "cheat_noteout_cw"),
        (
            "h-drop-enc",
            [(RF, "            enc_leg(b, &pkh, &vh, &rv, &o.e2_r, &dg);\n", "            let _ = (&pkh, &vh, &o.e2_r);\n")],
            T13,
            "cheat_h_enc",
        ),
        (
            "no-drop-enc",
            [(RF, "    enc_leg(b, &pko, &vo, &rv, &o.e2_r, &dg);\n", "    let _ = (&pko, &vo, &o.e2_r);\n")],
            T13,
            "cheat_noteout_enc",
        ),
        ("h-drop-e2a-norm", [(RF, "                b.norm(&sq, e2a, BETA_2);\n", "                let _ = &sq;\n")], T13, "cheat_e2a_norm"),
        (
            "h-drop-rest",
            [(CSF, "                for &z in &g.rest {\n                    acc[z].add(&w, Fq::ONE);\n                }\n", "")],
            T13,
            "cheat_l3_remainder",
        ),
        ("h-drop-ak", [(RF, "    let x = spend_image(b, m, &askv);\n    eq8(b, &akv, &x);\n", "    let _ = &askv;\n")], T13, "cheat_h_ak"),
        ("h-drop-ivk", [(RF, "    let x = ivk(b, m, &akv, &nkv);\n    eq8(b, &ov, &x);\n", "")], T13, "cheat_h_ivk"),
        ("h-drop-addr", [(RF, "    let x = addr(b, m, &ov, &dkv);\n    eq8(b, &av, &x);\n", "    let _ = (&ov, &dkv);\n")], T13, "cheat_h_addr"),
        ("h-drop-nf-nk", [(RF, "        eq8(b, &nk_nf, &nkv);\n", "")], T13, "cheat_h_nf_nk"),
    ],
    "12": [
        ("ni-drop-c", [(RF, "    eq_pub8(b, &c, &d8(&s.c));\n", "    let _ = &c;\n")], T12, "cheat_c_p"),
        ("ni-drop-beta-bool", [(RF, "        b.bit(Fq(n.beta))\n", "        b.free(Fq(n.beta))\n")], T12, "cheat_beta_two"),
        (
            "ni-drop-cm-digits",
            [
                (
                    RF,
                    "    let cm = leaf(b, m, &pi, &l, &beta, &label, &pv);\n",
                    "    let l = limbs(b, value_of(&n.digits) + u64::from(cheat!(CmValue)));\n"
                    "    let cm = leaf(b, m, &pi, &l, &beta, &label, &pv);\n",
                ),
                (RF, "fn polys_of(", "fn value_of(d: &[u64; 16]) -> u64 { d.iter().enumerate().map(|(i, x)| x << (4 * i)).sum() }\nfn polys_of("),
            ],
            T12,
            "cheat_cm_value",
        ),
        (
            "ni-drop-beta-const",
            [(RF, "        b.bit(Fq(n.beta))\n    } else {\n        V::konst(Fq::ZERO)\n", "        b.bit(Fq(n.beta))\n    } else {\n        b.free(Fq(n.beta))\n")],
            T12,
            "cheat_beta_c0",
        ),
        (
            "ni-drop-r-range",
            [(RF, "    let rv = b.long(&n.r, BETA_S);\n", "    let rv = b.frees(&n.r.iter().map(|&x| Fq::from_i64(x)).collect::<Vec<_>>());\n")],
            T12,
            "cheat_r_norm",
        ),
        (
            "ni-drop-e1-range",
            [(RF, "    let e1v = b.long(&n.e1, BETA_E);\n", "    let e1v = b.frees(&n.e1.iter().map(|&x| Fq::from_i64(x)).collect::<Vec<_>>());\n")],
            T12,
            "cheat_e1_norm",
        ),
        ("ni-drop-digit-range", [(RF, "    let l = digits16(b, &dg);\n", "    let l = super::gadgets::digit_limbs(&dg);\n")], T12, "cheat_ni_digit_16"),
        ("ni-drop-enc", [(RF, "    enc_leg(b, &pk, &vt, &rv, &n.e2, &dg);\n", "    let _ = (&pk, &vt);\n")], T12, "cheat_ni_enc"),
    ],
    "11": [
        ("c-drop-beta-bool", [(RF, "        b.bit(Fq(w.beta))\n", "        b.free(Fq(w.beta))\n")], T11, "cheat_beta_not_boolean"),
        ("c-drop-x-bool", [(RF, "    let x = b.bit(Fq(xw));\n", "    let x = b.free(Fq(xw));\n")], T11, "cheat_x_not_boolean"),
        ("c-drop-beta-prime-rule", [(RF, "    b.eq(&beta2, &sp.beta.add(&x));\n", "")], T11, "cheat_beta_prime_flag"),
        (
            "c-drop-kept-owner",
            [(RF, "        let d = b.mul(&a2[j].sub(&sp.a[j]), &nx);\n        b.eq_pub(&d, Fq::ZERO);\n", "        let _ = (&a2[j], &nx);\n")],
            T11,
            "cheat_passed_twice",
        ),
        ("c-drop-no-second-pass", [(RF, "    b.eq_pub(&xb, Fq::ZERO);\n", "    let _ = xb;\n")], T11, "cheat_second_pass"),
        (
            "c-drop-rho-next",
            [(RF, "        let d = b.mul(&rho2[j].sub(&h8[j]), &beta2);\n        b.eq_pub(&d, Fq::ZERO);\n", "        let _ = (&rho2[j], &h8[j]);\n")],
            T11,
            "cheat_rho_next",
        ),
        ("c-drop-vmemo", [(RF, "        b.eq_pub(&c2[j].add(&pad[j]), Fq(memo[j]));\n", "        let _ = (&c2[j], &pad[j], memo);\n")], T11, "cheat_vmemo_pad"),
        ("c-pad-no-salt", [(RF, "    pd[0] = pd[0].addc(salt[0]);\n    pd[1] = pd[1].addc(salt[1]);\n", "")], T11, "cheat_pad_bare_pi"),
        (
            "c-pad-free-nf",
            [
                (
                    RF,
                    "    let pad = tcompress(b, m, TAG_PAD, &pd, &rho2, sp.nf);\n",
                    "    let pn = frees8(b, &if cheat!(PadNf) { h::sponge(m, super::hash::TAG_NF, &h::nf_dom(pid, w.idx + 1), &w.rho) } else { vals(sp.nf) });\n"
                    "    let pad = tcompress(b, m, TAG_PAD, &pd, &rho2, &pn);\n",
                )
            ],
            T11,
            "cheat_pad_domain",
        ),
        ("c-drop-nf", [(RF, "    eq_pub8(b, &nf, &d8(s.nf));\n", "    let _ = &nf;\n")], T11, "cheat_nf_creator_uses_nk"),
        (
            "c-h8-no-salt",
            [(RF, "    hd[0] = hd[0].add(&x.scale(salt[0]));\n    hd[1] = hd[1].add(&x.scale(salt[1]));\n", "")],
            T11,
            "cheat_first_pass_bare_pi",
        ),
        ("c-drop-ak", [(RF, "    let x = spend_image(b, m, &askv);\n    eq8(b, &akv, &x);\n", "    let _ = &askv;\n")], T11, "cheat_c1_ak"),
        ("c-drop-ivk", [(RF, "    let x = ivk(b, m, &akv, &nkv);\n    eq8(b, &ov, &x);\n", "")], T11, "cheat_c1_ivk"),
        ("c-drop-addr", [(RF, "    let x = addr(b, m, &ov, &dkv);\n    eq8(b, &av, &x);\n", "    let _ = (&ov, &dkv);\n")], T11, "cheat_c1_addr"),
    ],
    "10": [
        ("w-drop-ak", [(RF, "    let x = spend_image(b, m, &askv);\n    eq8(b, &akv, &x);\n", "    let _ = &askv;\n")], T10, "cheat_ak"),
        ("w-drop-ivk", [(RF, "    let x = ivk(b, m, &akv, &nkv);\n    eq8(b, &ov, &x);\n", "")], T10, "cheat_ivk"),
        ("w-drop-addr", [(RF, "    let x = addr(b, m, &ov, &dkv);\n    eq8(b, &av, &x);\n", "    let _ = (&ov, &dkv);\n")], T10, "cheat_addr"),
        ("w-drop-nf-nk", [(RF, "        eq8(b, &nk_nf, &nkv);\n", "")], T10, "cheat_nf_nk"),
        ("w-drop-root", [(RF, "    eq_pub8(b, &root, &d8(s.root));\n", "    let _ = root;\n")], T10, "cheat_root"),
        (
            "w-drop-asp-leaf-hash",
            [(RF, "        let al = sponge(b, m, TAG_ASP, &pi, &labelv);\n", "        let al = labelv.clone();\n")],
            T10,
            "cheat_asp_leaf_raw_label",
        ),
        ("w-drop-asp-bit", [(RF, "            b.bit(Fq(x))\n", "            b.free(Fq(x))\n")], T10, "cheat_asp_bit"),
        ("w-drop-asp-root", [(RF, "        eq_pub8(b, &r, &d8(ar));\n", "        let _ = (r, ar);\n")], T10, "cheat_asp_root"),
        ("w-drop-nf", [(RF, "    eq_pub8(b, &nf, &d8(s.nf));\n", "    let _ = nf;\n")], T10, "cheat_nf"),
        (
            "w-drop-idx",
            [
                (
                    RF,
                    "        nf_lineage(b, m, &pi, &bits, &rhov, &nk_nf)\n",
                    "        let fb: [V; DEPTH] = std::array::from_fn(|i| b.free(Fq(u64::from(((w.idx + u32::from(cheat!(NfIdx))) >> i) & 1))));\n"
                    "        nf_lineage(b, m, &pi, &fb, &rhov, &nk_nf)\n",
                )
            ],
            T10,
            "cheat_nf_free_idx",
        ),
        (
            "w-drop-owner",
            [(RF, "        let a2 = av.clone();\n", "        let a2 = frees8(b, &if cheat!(Owner2) { bump(&a) } else { a });\n")],
            T10,
            "cheat_owner2",
        ),
        (
            "w-drop-beta-prime",
            [(RF, "        let beta2 = V::konst(Fq::ZERO);\n", "        let beta2 = b.free(Fq(u64::from(cheat!(BetaPrimeOne))));\n")],
            T10,
            "cheat_beta_prime_one",
        ),
        (
            "w-drop-change-p",
            [(RF, "    let x = precommit(b, m, &pi, &a2, &rho2v);\n    eq8(b, &p2v, &x);\n", "    let _ = (&a2, &rho2v);\n")],
            T10,
            "cheat_change_p",
        ),
        ("w-drop-spent-p", [(RF, "    let x = precommit(b, m, &pi, &av, &rhov);\n    eq8(b, &pv, &x);\n", "")], T10, "cheat_spent_p"),
        ("w-drop-link-label", [(RF, "        eq8(b, &labelv, &x);\n", "        let _ = x;\n")], T10, "cheat_link_label"),
        ("w-drop-link-commit", [(RF, "        eq_pub8(b, &c, &d8(lc));\n", "        let _ = (c, lc);\n")], T10, "cheat_link_commit"),
        ("w-drop-cw", [(RF, "            eq_pub8(b, &c, &d8(cw));\n", "            let _ = (c, cw);\n")], T10, "cheat_cw"),
        (
            "w-carry-bits-2",
            [(GF, "    usize::BITS - (m - 1).leading_zeros()\n", "    if usize::BITS - (m - 1).leading_zeros() > 2 { 2 } else { usize::BITS - (m - 1).leading_zeros() }\n")],
            T10,
            "carry_max_linked_step_a",
        ),
        (
            "w-drop-carry-range",
            [
                (
                    GF,
                    "    b.range(k, carry_bits(m));\n    b.range(&k.scale(-Fq::ONE).addc(Fq(m as u64 - 1)), carry_bits(m));\n",
                    "    let _ = (b, k, m);\n",
                )
            ],
            T10,
            "cheat_carry_field",
        ),
    ],
    "9": [
        ("g-drop-bit", [(GF, "    std::array::from_fn(|i| b.bit(v[i]))", "    std::array::from_fn(|i| b.free(v[i]))")], T9, "cheat_path_bit_two"),
        ("g-drop-sel", [(GF, "        b.eq(&sel, bit);\n", "")], T9, "cheat_path_sel"),
        ("g-drop-limb-range", [(GF, "    let v = b.free(x);\n    b.range(&v, 32);\n    v\n", "    b.free(x)\n")], T9, "cheat_limb_2_pow_32"),
        (
            "g-drop-carry-range",
            [
                (
                    GF,
                    "    b.range(k, carry_bits(m));\n    b.range(&k.scale(-Fq::ONE).addc(Fq(m as u64 - 1)), carry_bits(m));\n",
                    "    let _ = (b, k, m);\n",
                )
            ],
            T9,
            "cheat_carry_m",
        ),
        ("g-drop-hi", [(GF, "    b.eq(&hi.add(&k), &rhs[1]);\n", "    let _ = hi;\n")], T9, "cheat_high_limb_off"),
        ("g-drop-lo", [(GF, "    b.eq(&lo, &rhs[0].add(&k.scale(Fq(1 << 32))));\n", "    let _ = lo;\n")], T9, "cheat_low_limb_off"),
        ("g-drop-digit-range", [(GF, "    for d in dg {\n        b.range(d, 4);\n    }\n", "")], T9, "cheat_digit_16"),
        ("g-drop-e2-norm", [(GF, "    b.norm(&sq, e2, BETA_2);\n", "    let _ = sq;\n")], T9, "cheat_enc_e2_over_beta2"),
    ],
    "R1": [
        (
            "gen-tag3-sponge",
            [(GEN, "SPONGE_CASES = [(1, 19), (2, 8), (4, 10),", "SPONGE_CASES = [(1, 19), (2, 8), (3, 8), (4, 10),")],
            T1,
            "test_rows_cross_checked",
        ),
        (
            "gen-keychain-dom-pi",
            [
                (
                    GEN,
                    """        14: ("incoming viewing key o = C_14(ak, nk), no domain (PQP-11's key chain)", [0] * 6, None),""",
                    """        14: ("incoming viewing key o = C_14(ak, nk), no domain (PQP-11's key chain)", pool, None),""",
                )
            ],
            T1,
            "test_key_chain_rows_dom_zero",
        ),
        (
            "gen-lineage-old-order",
            [(GEN, '        "nf": tcompress(10, nf, rho, nk, h),', '        "nf": tcompress(10, nf, nk, rho, h),')],
            T1,
            "test_lineage_rows_restated",
        ),
        ("hash-tag-ivk-13", [(HASH, "pub const TAG_IVK: u64 = 14;", "pub const TAG_IVK: u64 = 13;")], T2, "key_chain_tags_have_rows"),
    ],
    "4a": [
        (
            "gen-merged-in-digest",
            [
                (
                    GS,
                    '"kmlwe_min": t.get("kmlwe_min"), "max_input": mi}',
                    '"kmlwe_min": t.get("kmlwe_min"), "max_input": mi, "mw": t.get("pool_merged_withdraw")}',
                )
            ],
            T4,
            "pool_merged_withdraw_contract_only",
        ),
        (
            "gen-merged-not-written",
            [
                (
                    GS,
                    '        f"    bool internal constant POOL_MERGED_WITHDRAW = {\'true\' if mw else \'false\'};"',
                    '        f"    // POOL_MERGED_WITHDRAW not written ({mw})"',
                )
            ],
            T4,
            "pool_merged_withdraw_contract_only",
        ),
    ],
    "8": [
        ("cs-sbox-square", [(CSF, "        let z = x.v * x.v * x.v;", "        let z = x.v * x.v;")], T8, "perm_gadget_matches_reference"),
        (
            "cs-range-bits-minus-one",
            [(CSF, "        self.range_off(x, bits as usize, 0);", "        self.range_off(x, bits as usize - 1, 0);")],
            T8,
            "range_refuses_2_pow_32",
        ),
        ("cs-pool-weight-exp-0", [(CSF, "        let mut w = rho;", "        let mut w = F4::ONE;")], T8, "pool_compensated_blind_refused"),
    ],
    "7": [
        (
            "lig-seed-op",
            [(TRF, "        v.push(op);\n", "        if self == Seed::Pqzh {\n            v.push(op);\n        }\n")],
            T7,
            "pool_seed_pinned",
        ),
        (
            "lig-len-check-late",
            [
                (
                    LIGF,
                    "    if !(1..=p.max_len_rows(c.m)).contains(&proof.len()) {\n        return Ok(Some(Why::Malformed));\n    }\n    let (n, k, ell, m) = (p.n, p.k, p.ell, c.m);",
                    "    let (n, k, ell, m) = (p.n, p.k, p.ell, c.m);",
                ),
                (
                    LIGF,
                    "    // linear test: sum over H_k of q = k (q_0 + q_k) = r^T b\n",
                    "    if !(1..=p.max_len_rows(c.m)).contains(&proof.len()) {\n        return Ok(Some(Why::Malformed));\n    }\n    // linear test: sum over H_k of q = k (q_0 + q_k) = r^T b\n",
                ),
            ],
            T7,
            "max_len_is_first_check",
        ),
    ],
    "6": [
        ("dec-word-le-q", [(POOL, "            if *o >= crate::Q {", "            if *o > crate::Q {")], T6, "refuses_field_word_q"),
        ("dec-skip-token-pad", [(POOL, "    if tw[..12] != [0; 12] {", "    if false {")], T6, "refuses_token_leading_byte"),
        (
            "dec-idx-64",
            [(POOL, "u32::try_from(r.be8()).map_err(|_| Reject::Index)?", "r.be8() as u32")],
            T6,
            "refuses_idx_2_pow_32",
        ),
    ],
    "R0": [
        (
            "gs-skip-pool-check-on-check",
            [(GS, "    if check and not pool_check():", "    if False and not pool_check():")],
            TR0,
            "BAD  pool: a hash output edited: gen_set.py --all --check refuses",
        ),
        (
            "gs-skip-pool-check-on-write",
            [
                (
                    GS,
                    "    if not check and pool_rows and not pool_check():",
                    "    if False and pool_rows and not pool_check():",
                )
            ],
            TR0,
            "BAD  pool: a hash output edited and a pool row absent from id-digests.json: the write refuses",
        ),
        (
            "gs-pool-check-every-write",
            [
                (
                    GS,
                    "    if not check and pool_rows and not pool_check():",
                    "    if not check and not pool_check():",
                )
            ],
            TR0,
            "BAD  pool: a write that touches no pool row runs no hash check",
        ),
        (
            "gs-pool-check-all-sets",
            [
                (
                    GS,
                    '        if all(gen_pool_hash.main(["--check", "--set", s]) == 0 for s in names):',
                    '        if gen_pool_hash.main(["--check"]) == 0:',
                )
            ],
            TR0,
            "BAD  pool: a single-set --check covers no set it was not asked for",
        ),
    ],
    "1": [
        (
            "gen-rc-index",
            [
                (
                    GEN,
                    '    o.append("    " + row(c["RC_FULL"][k]) + ",\\n")',
                    '    o.append("    " + row(c["RC_FULL"][(k + 1) % c["RF"]]) + ",\\n")',
                )
            ],
            T1,
            "FAIL: test_rows_cross_checked",
        ),
        (
            "gen-skip-irreducible",
            [
                (
                    GEN,
                    "        m = [[pow((a + b) % Q, Q - 2, Q) for b in y] for a in x]\n        if minpoly_ok(m, upto)[0]:",
                    "        m = [[pow((a + b) % Q, Q - 2, Q) for b in y] for a in x]\n        if True:",
                ),
                (
                    GEN,
                    "        m = [[(1 + (mu[i] if i == j else 0)) % Q for j in range(T)] for i in range(T)]\n        if minpoly_ok(m, upto)[0]:",
                    "        m = [[(1 + (mu[i] if i == j else 0)) % Q for j in range(T)] for i in range(T)]\n        if True:",
                ),
            ],
            T1,
            "FAIL: test_design_set_rounds",
        ),
    ],
    "2": [
        (
            "hash-capacity-len",
            [(HASH, "        1 => Fq(len as u64),", "        1 => Fq(0),")],
            T2,
            "rows_match_mds",
        ),
        (
            "hash-tcompress-shift-x",
            [
                (
                    HASH,
                    "    compress(m, x, &std::array::from_fn(|i| y[i] + kappa[i]))",
                    "    compress(m, &std::array::from_fn(|i| x[i] + kappa[i]), y)",
                )
            ],
            T2,
            "nf_lineage_shift",
        ),
        (
            "hash-tree-full",
            [(HASH, "        let fits = self.next < 1u64 << DEPTH;", "        let fits = self.next <= 1u64 << DEPTH;")],
            T2,
            "tree_full_at_2_pow_32",
        ),
    ],
    "3": [
        (
            "sol-perm-sbox",
            [
                (
                    SOL,
                    "            { let x := add(mload(add(t, 0x0)), 0x3459a8bddabd) mstore(add(t, 0x0), mod(mul(mul(x, x), x), q)) }",
                    "            { let x := add(mload(add(t, 0x0)), 0x3459a8bddabd) mstore(add(t, 0x0), addmod(mul(mul(x, x), x), 1, q)) }",
                )
            ],
            # the mutants lane takes the work tree's src/pqz/pool/ copy (the default set's)
            'sh smartcontracts/evm/script/pqz/at-set.sh mutants "$PWD/scripts/capped" forge test --match-path "test/pqz/pool/*"',
            "test_permutationRows_mds",
        ),
        (
            # the install dropped: no exclude, no copy, so the lane keeps the work tree's default-set library
            "lanes-no-install",
            [
                (LANES, "    XP=--exclude=/src/pqz/pool/PqzPoolPerm*.sol\n", "    XP=\n"),
                (
                    LANES,
                    '            cp "$L/pqz-core/params/sets/$S/$f" "$LE/src/pqz/pool/$f"\n',
                    "            true\n",
                ),
            ],
            'sh smartcontracts/evm/script/pqz/at-set.sh n2560-kmax16384 test --match-path "test/pqz/pool/*"',
            "test_permutationRows_mds",
        ),
    ],
    "4": [
        (
            "gen-digest-skip-hash",
            [
                (
                    GS,
                    "    return hashlib.sha256(json.dumps(d, sort_keys=True).encode()).hexdigest()",
                    '    return hashlib.sha256(json.dumps({k: v for k, v in d.items() if k != "hash"}, sort_keys=True).encode()).hexdigest()',
                )
            ],
            T4,
            "pool_digest_row_moves",
        ),
        (
            "gen-label-matrix",
            [
                (
                    GS,
                    "-n{p['n']}k{p['k']}t{p['t']}-{m}-keccak256-zk-proven/v1\"",
                    "-n{p['n']}k{p['k']}t{p['t']}-mds-keccak256-zk-proven/v1\"",
                )
            ],
            T4,
            "pool_ids_are_labels_keccak",
        ),
        (
            "gen-digest-skip-layout",
            [(GS, LINE, '    return hashlib.sha256(json.dumps({k: v for k, v in d.items() if k != "layout"}, sort_keys=True).encode()).hexdigest()')],
            T4,
            "pool_digest_row_layout_swap",
        ),
        (
            "gen-digest-skip-iv",
            [(GS, LINE, '    return hashlib.sha256(json.dumps(d | {"hash": {k: v for k, v in d["hash"].items() if k != "IV"}}, sort_keys=True).encode()).hexdigest()')],
            T4,
            "pool_digest_row_iv_word",
        ),
        (
            "gen-digest-skip-limits",
            [(GS, LINE, '    return hashlib.sha256(json.dumps({k: v for k, v in d.items() if k not in ("max_input", "max_proof")}, sort_keys=True).encode()).hexdigest()')],
            T4,
            "pool_digest_row_limits",
        ),
    ],
    "5": [
        (
            "stmt-c1-ragequit",
            [
                (
                    POOL,
                    "PoolName::RagequitPub => 32 + PI + BE8 + 3 * DIGEST + BE8,",
                    "PoolName::RagequitPub => 32 + PI + BE8 + 3 * DIGEST + BE8 + memo,",
                )
            ],
            T5,
            "shared_lengths",
        ),
        (
            "stmt-letter-not-varying",
            [
                (
                    POOL,
                    "flags(f.a && v.a, f.c && v.c, f.l && v.l, f.u && v.u)",
                    "flags(f.a && v.a, f.c && v.c, f.l && v.l, f.u)",
                )
            ],
            T5,
            "thirty_one_tags",
        ),
    ],
}

if __name__ == "__main__":
    task = os.environ.get("POOL_TASK", "")
    if task not in TASKS:
        sys.exit(f"POOL_TASK must be one of {sorted(TASKS)}")
    main(task, TASKS[task], prefix="2026-12-02-pqz-pool")
