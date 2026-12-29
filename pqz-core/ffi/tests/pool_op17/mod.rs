// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Op 17's inputs (spec 2026-12-22-pqz-pool-taxed-payment; plan Task PA6) for the two entries that serve it: the precompile's
//! (tests/pool_precompile.rs) and `pqz-offchain`'s (offchain/tests/pool_tax.rs). A fixture and a proof of its own per variant
//! and matrix, and one change of one of them per negative. A build with a pool and `test-hooks` only. UNAUDITED.
use pqz_ffi::pool::{self, fixture::honest, PoolMatrix};
use pqz_ffi::stmt::pool::{self as sp, Flags, PoolName, OP_POOL_NOTE_OUT_TAX};
use pqz_ffi::stmt::{input, tax, Reject, MAX_PROOF_PQZH, PQZL_SPLIT_ID, Q};
use pqz_ffi::{PQZH_ID, PQZL_ID};
use std::sync::OnceLock;

/// `(name, op, stmt, proof)`
pub type Pos = (String, u8, Vec<u8>, Vec<u8>);

/// what refuses a negative
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    /// the decoder, with this name
    Decode(Reject),
    /// it decodes, and the verify refuses it
    Verify,
}

fn prove(n: PoolName, f: Flags, m: PoolMatrix) -> Pos {
    let x = honest(n, f, m);
    let st = x.bytes();
    let pf = pool::prove_seeded(x.op, &st, &x.wit, [17; 32]).expect("the honest prover");
    (format!("{} A{} {m:?}", n.name(), f.u as u8), x.op, st, pf)
}

/// one honest input per variant of op 17 at this set and per matrix
pub fn positives() -> &'static [Pos] {
    static P: OnceLock<Vec<Pos>> = OnceLock::new();
    P.get_or_init(|| {
        let both = [PoolMatrix::Mds, PoolMatrix::P2];
        sp::tax_variants()
            .flat_map(|(n, f)| both.map(|m| prove(n, f, m)))
            .collect()
    })
}

/// One change of an op 17 input each, but the last three: another op's input changed towards op 17
pub fn negatives() -> Vec<(String, Vec<u8>, By)> {
    use By::{Decode, Verify};
    let mut v = Vec::new();
    for (name, op, st, pf) in positives() {
        let mut add = |what: &str, st: &[u8], pf: &[u8], by: By| {
            v.push((format!("{name}: {what}"), input(*op, st, pf), by));
        };
        let with = |at: usize, b: &[u8]| {
            let mut s = st.clone();
            s[at..at + b.len()].copy_from_slice(b);
            s
        };
        for (what, id) in [
            ("a pool id, mds", sp::PQZH_POOL_ID_MDS),
            ("a pool id, p2", sp::PQZH_POOL_ID_P2),
            ("PQZH's id", PQZH_ID),
            ("PQZL's id", PQZL_ID),
            ("PQZL's split id", PQZL_SPLIT_ID),
            ("PQZL's tax id", tax::PQZL_TAX_ID),
            ("PQZL's split tax id", tax::PQZL_TAX_SPLIT_ID),
        ] {
            add(what, &with(32, &id), pf, Decode(Reject::Id));
        }
        let (n, f) = sp::from_op_tag(*op, st[..32].try_into().unwrap()).expect("a variant");
        let at = |field: &str| {
            let to = sp::layout(n, f).iter().take_while(|x| x.0 != field);
            to.map(|x| x.1).sum::<usize>()
        };
        let mds = st[32..64] == sp::PQZH_POOL_TAX_ID_MDS;
        let other = if mds {
            sp::PQZH_POOL_TAX_ID_P2
        } else {
            sp::PQZH_POOL_TAX_ID_MDS
        };
        add(
            "the other matrix's tax pool id",
            &with(32, &other),
            pf,
            Verify,
        );
        let tag = sp::op_tag(PoolName::NoteOut, sp::OP_TAGS[0].1);
        add(
            "another op's tag",
            &with(0, &tag),
            pf,
            Decode(Reject::OpTag),
        );
        for n in [st.len() - 1, st.len() + 1, st.len() + 32] {
            let mut s = st.clone();
            s.resize(n, 0);
            add(
                &format!("{n} statement bytes"),
                &s,
                pf,
                Decode(Reject::Length),
            );
        }
        let q = Q.to_be_bytes();
        // a field word is NonCanonical, a coefficient of a key or a ciphertext Coefficient, as at every pool op
        for (what, at, by) in [
            ("pi", at("pi"), Reject::NonCanonical),
            ("cw", at("cw"), Reject::NonCanonical),
            ("the first key", at("envHash") + 32, Reject::Coefficient),
            ("the last v", st.len() - 8, Reject::Coefficient),
        ] {
            add(
                &format!("a word of {what} is q"),
                &with(at, &q),
                pf,
                Decode(by),
            );
        }
        // the block's fourth word, `taxRateLo`, far above its range
        let r = Decode(Reject::TaxWord("taxRateLo"));
        add(
            "a rate word out of its range",
            &with(at("taxRateLo"), &[0xFF]),
            pf,
            r,
        );
        add(
            "another ctx",
            &with(at("ctx"), &[st[at("ctx")] ^ 1]),
            pf,
            Verify,
        );
        let mut long = pf.clone();
        let max = pool::max_proof_len(
            *op,
            st[..32].try_into().unwrap(),
            st[32..64].try_into().unwrap(),
        );
        for (n, by) in [
            (0, Decode(Reject::ProofLength)),
            (max.expect("a relation") + 1, Verify),
            (MAX_PROOF_PQZH + 1, Decode(Reject::ProofLength)),
        ] {
            long.resize(n, 0);
            add(&format!("{n} proof bytes"), st, &long, by);
        }
    }
    // the other pool ops take no tax pool id, and op 17 none of their tags
    let (name, op, st, pf) = prove(PoolName::Withdraw, sp::OP_TAGS[0].1, PoolMatrix::Mds);
    for (what, id) in [
        ("mds", sp::PQZH_POOL_TAX_ID_MDS),
        ("p2", sp::PQZH_POOL_TAX_ID_P2),
    ] {
        let mut s = st.clone();
        s[32..64].copy_from_slice(&id);
        v.push((
            format!("{name} under the tax pool id, {what}"),
            input(op, &s, &pf),
            Decode(Reject::Id),
        ));
    }
    let x = input(OP_POOL_NOTE_OUT_TAX, &st, &pf);
    v.push((format!("{name} as op 17"), x, Decode(Reject::OpTag)));
    v
}
