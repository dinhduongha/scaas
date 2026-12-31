// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The precompile's pool path (pqz-pool L1 Task 22; PQP-0050, PQP-0051, PQP-0119): ops 8-12 and 14 through `verify_input`'s
//! pre-checks (the `opTag` belongs to the op, the id is one of this set's pool ids, the length is the variant's, every
//! field word `< q`, `1 <= len(proof) <= MAX_PROOF_PQZH`), then the one pool verify; op 15 exactly `u8(15) ‖ be32(0)`
//! answers the pool self-test digest (op 13 until the owner's numbering of 2026-12-08). Ops 1-7 refuse a pool id, ops 8-12 and 14 every other id. Each negative has its
//! positive control first. Mutants `POOL_TASK=22`. UNAUDITED.

mod pool_common;
#[cfg(feature = "pqzh")]
mod pool_op17;

use std::collections::BTreeSet;

use pool_common::*;
use pqz_ffi::{decode, precompile, INVALID, VALID};
use pqz_stmt::pool::{
    self as sp, PoolName, HAS_POOL, PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2, PQZH_POOL_TAX_ID_MDS,
    PQZH_POOL_TAX_ID_P2,
};
use pqz_stmt::{Reject, MAX_PROOF_PQZH, SET};

/// the positive rows of this set that store their proof
fn positives() -> Vec<Pos> {
    positives_of(SET)
}

/// every op of a pool relation, from the statement crate's names: at a set without a pool too, whose tables of variants are
/// empty
fn pool_ops() -> BTreeSet<u8> {
    let names = PoolName::ALL.iter().chain(&PoolName::TAX);
    let names = names.chain(&PoolName::AUD2).chain(&PoolName::TAX_AUD2);
    names.map(|n| n.op()).collect()
}

/// the ops of `ps`
fn ops_of(ps: &[Pos]) -> BTreeSet<u8> {
    ps.iter().map(|p| p.1).collect()
}

/// the positive row `relation flags matrix`
fn row(name: &str) -> (u8, Vec<u8>, Vec<u8>) {
    let (_, op, st, pf) = positives()
        .into_iter()
        .find(|p| p.0 == name)
        .unwrap_or_else(|| panic!("no positive {name}"));
    (op, st, pf)
}

fn answer(inp: &[u8]) -> [u8; 32] {
    precompile(inp).expect("a 32-byte answer")
}

/// the refusal `decode` names for `inp`, after the positive control `ok` answered `…01`
fn refused(ok: &[u8], inp: &[u8]) -> Option<Reject> {
    assert_eq!(answer(ok), VALID, "the positive control");
    assert_eq!(answer(inp), INVALID);
    decode(inp).err()
}

/// the common row of the negative tests: stored at every pool set (review cx L-2 = E-6: the design set's 45 proofs are
/// not the other sets' 16), a field word at bytes 192..200 (`word_not_below_q`)
const W: &str = "WITHDRAW-COMMIT A1C1L1U0 mds";

#[test]
fn pool_valid_rows() {
    if !HAS_POOL {
        return;
    }
    let ps = positives();
    assert!(ps.len() >= 16, "the stored positives: {}", ps.len());
    assert_eq!(ops_of(&ps), pool_ops(), "a stored positive of every op");
    for (name, op, st, pf) in &ps {
        assert_eq!(answer(&input(*op, st, pf)), VALID, "{name}");
    }
}

/// every other op byte over a positive: `…00`, refused by the decoder before any verify
#[test]
fn op_byte_changed() {
    if !HAS_POOL {
        return;
    }
    for (name, op, st, pf) in positives() {
        let ok = input(op, &st, &pf);
        assert_eq!(answer(&ok), VALID, "{name}: the positive control");
        for o in (0..=u8::MAX).filter(|&o| o != op) {
            let inp = input(o, &st, &pf);
            assert_eq!(answer(&inp), INVALID, "{name} as op {o}");
            assert!(decode(&inp).is_err(), "{name} as op {o} decodes");
        }
    }
}

/// a positive under the other matrix's pool id decodes (both are this set's) and fails the verify
#[test]
fn other_matrix_pool_id() {
    if !HAS_POOL {
        return;
    }
    for (name, op, mut st, pf) in positives() {
        let ok = input(op, &st, &pf);
        let ids = [
            [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2],
            [PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2],
            [sp::PQZH_POOL_AUD2_ID_MDS, sp::PQZH_POOL_AUD2_ID_P2],
            [sp::PQZH_POOL_TAX_AUD2_ID_MDS, sp::PQZH_POOL_TAX_AUD2_ID_P2],
        ];
        let own = ids.iter().find(|p| p.iter().any(|id| st[32..64] == *id));
        let own = own.expect("an id of the pool");
        let other = own[usize::from(st[32..64] == own[0])];
        st[32..64].copy_from_slice(&other);
        let inp = input(op, &st, &pf);
        assert_eq!(refused(&ok, &inp), None, "{name}: decodes");
    }
}

/// Op 17 (PPX-0011, PPX-0014): every variant of the set under its tax pool id, each decoder negative by its name, each foreign
/// id, and what only the verify refuses
#[cfg(feature = "pqzh")]
#[test]
fn pool_tax_rows() {
    for (name, op, st, pf) in pool_op17::positives() {
        let ok = input(*op, st, pf);
        assert_eq!(answer(&ok), VALID, "{name}");
        for o in (0..=u8::MAX).filter(|o| o != op) {
            let inp = input(o, st, pf);
            assert_eq!(answer(&inp), INVALID, "{name} as op {o}");
            assert!(decode(&inp).is_err(), "{name} as op {o} decodes");
        }
    }
    for (name, inp, by) in pool_op17::negatives() {
        let got = match decode(&inp) {
            Err(e) => pool_op17::By::Decode(e),
            Ok(_) => pool_op17::By::Verify,
        };
        assert_eq!(got, by, "{name}");
        assert_eq!(answer(&inp), INVALID, "{name}");
    }
}

fn pool_op_under(id: &[u8; 32]) {
    for (name, op, mut st, pf) in positives() {
        let ok = input(op, &st, &pf);
        st[32..64].copy_from_slice(id);
        assert_eq!(
            refused(&ok, &input(op, &st, &pf)),
            Some(Reject::Id),
            "{name}"
        );
    }
}

#[test]
fn pool_op_under_pqzh_id() {
    if HAS_POOL {
        pool_op_under(&pqz_ffi::PQZH_ID);
    }
}

#[test]
fn pool_op_under_pqzl_id() {
    if HAS_POOL {
        pool_op_under(&pqz_ffi::PQZL_ID);
    }
}

/// controller call 33: op 3 (and op 7) under each pool id is the decoder's own `Err(ProofSystemId)`, not only `…00`
#[test]
fn op3_under_each_pool_id() {
    if !HAS_POOL {
        return;
    }
    let cases = pqz_ffi::fixture::cases(&pqz_ffi::PQZL_ID).expect("the PQZL fixture");
    let c = cases.iter().find(|c| c.op() == 3).expect("an op-3 form");
    let ok = input(3, &c.stmt, &[1]);
    assert!(decode(&ok).is_ok(), "the control: op 3 under PQZL decodes");
    for id in [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2] {
        let mut st = c.stmt.clone();
        st[32..64].copy_from_slice(&id);
        let inp = input(3, &st, &[1]);
        assert_eq!(decode(&inp).err(), Some(Reject::ProofSystemId));
        assert_eq!(answer(&inp), INVALID);
    }
}

#[test]
fn op7_under_each_pool_id() {
    if !HAS_POOL {
        return;
    }
    let m = pqz_ffi::fixture::multi_cases(&pqz_ffi::PQZL_ID, 1).expect("the op-7 fixture");
    let ok = input(7, &m[0].stmt, &[1]);
    assert!(decode(&ok).is_ok(), "the control: op 7 under PQZL decodes");
    for id in [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2] {
        let mut st = m[0].stmt.clone();
        st[32..64].copy_from_slice(&id);
        let inp = input(7, &st, &[1]);
        assert_eq!(decode(&inp).err(), Some(Reject::ProofSystemId));
        assert_eq!(answer(&inp), INVALID);
    }
}

/// forced.json (Task 15): another variant's circuit over this statement's opTag, both directions, `…00`
#[test]
fn forced_circuit_refused() {
    if !HAS_POOL {
        return;
    }
    let (op, st, pf) = row(W);
    let ok = input(op, &st, &pf);
    let fs = rows(SET, "forced.json", "\"circuit\":");
    assert_eq!(fs.len(), 4);
    for r in &fs {
        let inp = input(
            num(r, "op") as u8,
            &unhex(field(r, "stmt")),
            &unhex(field(r, "proof")),
        );
        assert_eq!(refused(&ok, &inp), None, "{}", field(r, "circuit"));
    }
}

/// PQP-0053: the variants that share `(op, stmtLen)` each answer `…01` with their own proof. Where the set stores no
/// such pair (n2048-kmax1024, n2560-kmax16384 store 16 proofs, review cx L-2 = E-6), the test proves
/// `RAGEQUIT-PUB A0C1L0U0 mds` (honest fixture), the length of the stored `RAGEQUIT-PUB A0C0L0U0 mds`.
#[test]
fn shared_length_pairs_positive() {
    if !HAS_POOL {
        return;
    }
    use std::collections::BTreeMap;
    #[allow(unused_mut)]
    let mut ps = positives();
    #[cfg(feature = "pqzh")]
    if !ps.iter().any(|p| p.0 == "RAGEQUIT-PUB A0C1L0U0 mds") {
        use pqz_stmt::pool::{Flags, PoolName};
        use pqzh_ligero::pool::{fixture::honest, PoolMatrix};
        let f = Flags {
            a: false,
            c: true,
            l: false,
            u: false,
        };
        let x = honest(PoolName::RagequitPub, f, PoolMatrix::Mds);
        let st = x.bytes();
        let pf = pqzh_ligero::pool::rel::prove(
            x.op,
            &st,
            &x.wit,
            [7; 32],
            &pqzh_ligero::Params::proven(),
        )
        .expect("the honest proof");
        ps.push(("RAGEQUIT-PUB A0C1L0U0 mds".into(), x.op, st, pf));
    }
    let mut by: BTreeMap<(String, u8, usize), Vec<&Pos>> = BTreeMap::new();
    for p in &ps {
        let m = p.0.rsplit(' ').next().unwrap().to_string();
        by.entry((m, p.1, p.2.len())).or_default().push(p);
    }
    let shared: Vec<_> = by.values().filter(|v| v.len() > 1).collect();
    assert!(!shared.is_empty(), "stored pairs that share a length");
    for v in shared {
        for (name, op, st, pf) in v.iter().copied() {
            assert_eq!(answer(&input(*op, st, pf)), VALID, "{name}");
        }
    }
}

/// the pre-checks (PQP-0050), each the decoder's own refusal
#[test]
fn tag_of_other_op() {
    if !HAS_POOL {
        return;
    }
    let (op, mut st, pf) = row(W);
    let ok = input(op, &st, &pf);
    let (_, rq, _) = row("RAGEQUIT-PUB A0C0L0U0 mds");
    st[..32].copy_from_slice(&rq[..32]);
    assert_eq!(refused(&ok, &input(op, &st, &pf)), Some(Reject::OpTag));
}

#[test]
fn wrong_length() {
    if !HAS_POOL {
        return;
    }
    let (op, st, pf) = row(W);
    let ok = input(op, &st, &pf);
    for n in [st.len() - 1, st.len() + 1, st.len() + 32] {
        let mut s = st.clone();
        s.resize(n, 0);
        assert_eq!(
            refused(&ok, &input(op, &s, &pf)),
            Some(Reject::Length),
            "{n}"
        );
    }
}

#[test]
fn word_not_below_q() {
    if !HAS_POOL {
        return;
    }
    let (op, mut st, pf) = row(W);
    let ok = input(op, &st, &pf);
    // the body's first field word (π's first) after the six header words
    st[192..200].copy_from_slice(&pqz_stmt::Q.to_be_bytes());
    assert_eq!(
        refused(&ok, &input(op, &st, &pf)),
        Some(Reject::NonCanonical)
    );
}

#[test]
fn proof_empty() {
    if !HAS_POOL {
        return;
    }
    let (op, st, pf) = row(W);
    let ok = input(op, &st, &pf);
    assert_eq!(
        refused(&ok, &input(op, &st, &[])),
        Some(Reject::ProofLength)
    );
}

/// Fable FP-4: a proof over `MAX_PROOF_PQZH` is the outer pre-check's own `ProofLength`; one byte over the variant's
/// inner bound (below `MAX_PROOF_PQZH`) decodes and is refused by the verify (the control: both answer `…00`)
#[test]
fn proof_over_max_pqzh() {
    if !HAS_POOL {
        return;
    }
    let (op, st, pf) = row(W);
    let ok = input(op, &st, &pf);
    let h = pqz_stmt::pool::decode_pool(op, &st).unwrap().header;
    let inner = pqz_ffi::pool::max_proof_len(op, &h.op_tag, &h.psid).unwrap();
    assert!(inner < MAX_PROOF_PQZH, "{inner} < {MAX_PROOF_PQZH}");
    let mut p = pf.clone();
    p.resize(inner + 1, 0);
    assert_eq!(refused(&ok, &input(op, &st, &p)), None, "the inner tier");
    p.resize(MAX_PROOF_PQZH, 0);
    assert_eq!(refused(&ok, &input(op, &st, &p)), None, "at MAX_PROOF_PQZH");
    p.resize(MAX_PROOF_PQZH + 1, 0);
    assert_eq!(refused(&ok, &input(op, &st, &p)), Some(Reject::ProofLength));
}

/// a `"key": "value"` field of a multi-line JSON file
fn json_str<'a>(s: &'a str, key: &str) -> &'a str {
    let k = format!("\"{key}\": \"");
    let at = s.find(&k).unwrap() + k.len();
    &s[at..at + s[at..].find('"').unwrap()]
}

/// op 15 (PQP-0051; owner 2026-12-08: the self-test moved from op 13, which the Merkle hash takes): exactly
/// `[15, 0, 0, 0, 0]` answers selftest.json's digest; one byte more or another length `…00`; `[13, 0, 0, 0, 0]` is no
/// longer the self-test (`…00` until op 13 is built)
#[test]
fn selftest_moved_to_op15() {
    if !HAS_POOL {
        return;
    }
    let s = std::fs::read_to_string(vectors().join(SET).join("selftest.json")).unwrap();
    let want = unhex(json_str(&s, "digest"));
    assert_ne!(want, [0; 32], "the fixture digest is not the zero word");
    assert_eq!(
        answer(&[15, 0, 0, 0, 0]).to_vec(),
        want,
        "op 15 answers the digest"
    );
    for inp in [
        &[15, 0, 0, 0, 1][..],
        &[15, 0, 0, 0, 0, 0],
        &[15, 0, 0, 0, 1, 0],
        &[15, 0, 0, 0],
        &[15],
        &[13, 0, 0, 0, 0],
    ] {
        assert_eq!(answer(inp), INVALID, "{inp:?}");
    }
}

/// a set without a pool (`n2816-kmax65536`): ops 8-12, 14, 17 and 20-22 answer `…00`, op 15 the zero word too; the inputs are
/// n2304-kmax4096's positives (this set has no pool vectors). At a pool set the test has nothing to check.
#[test]
fn n2816_pool_ops_zero() {
    if HAS_POOL {
        return;
    }
    let ps = positives_of("n2304-kmax4096");
    for (name, op, st, pf) in &ps {
        assert_eq!(answer(&input(*op, st, pf)), INVALID, "{name}");
    }
    assert_eq!(ops_of(&ps), pool_ops(), "every op of the pool");
    assert_eq!(answer(&[15, 0, 0, 0, 0]), INVALID);
    assert_eq!(answer(&[13, 0, 0, 0, 0]), INVALID);
}

/// PQP-0119 kind (a): every negatives.json byte mutation answers `…00` through the precompile
#[test]
fn negatives_answer_zero() {
    if !HAS_POOL {
        return;
    }
    let ps = positives_in(SET, "stmts.json"); // stmts-aud2.json's: offchain/tests/pool_aud2.rs, both paths
    let ns = rows(SET, "negatives.json", "\"edits\":");
    assert!(ns.len() >= 16 * ps.len());
    let mut seen = std::collections::BTreeSet::new();
    for r in &ns {
        let name = format!(
            "{} {} {}",
            field(r, "relation"),
            field(r, "flags"),
            field(r, "matrix")
        );
        let (_, op0, st0, pf0) = ps.iter().find(|p| p.0 == name).expect("its positive");
        if seen.insert(name.clone()) {
            let ok = input(*op0, st0, pf0);
            assert_eq!(answer(&ok), VALID, "{name}: the positive control");
        }
        let (mut op, mut st, mut pf) = (*op0, st0.clone(), pf0.clone());
        apply_edits(r, &mut op, &mut st, &mut pf);
        assert_eq!(
            answer(&input(op, &st, &pf)),
            INVALID,
            "{}",
            field(r, "name")
        );
    }
}
