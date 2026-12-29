// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Ops 20, 21 and 22, the pool's payouts with the second auditor (spec 2026-12-27-second-auditor SAU-0026, SAU-0028), on both
//! paths: `verify_offchain` serves every tag of the set, the precompile every tag but op 22's opening-only ones, which it refuses by
//! the tag. UNAUDITED.
use pqz_ffi::pool::fixture::honest;
use pqz_ffi::pool::{self, PoolMatrix};
use pqz_ffi::stmt::pool::{self as sp, aud2_variants, opening_only, stmt_len, HAS_POOL};
use pqz_ffi::stmt::{input, SET};
use pqz_ffi::{precompile, INVALID, VALID};
use pqz_offchain::{pool_selftest_digest, verify_offchain};

#[test]
fn pool_aud2_answers() {
    pool_selftest_digest().expect("the start-up");
    let (mut opening, mut served) = (vec![], vec![]);
    for (n, f) in aud2_variants() {
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            let name = format!("{} U{} {m:?}", n.name(), f.u as u8);
            let x = honest(n, f, m);
            let st = x.bytes();
            let pf = pool::prove_seeded(x.op, &st, &x.wit, [17; 32]).expect("the honest prover");
            let only = opening_only(&sp::op_tag(n, f));
            let i = input(x.op, &st, &pf);
            println!("{name}: statement {} B, proof {} B", st.len(), pf.len());
            assert_eq!(verify_offchain(&i), Ok(true), "{name}");
            let want = if only { INVALID } else { VALID };
            assert_eq!(precompile(&i), Ok(want), "{name}");
            if only { &mut opening } else { &mut served }.push(st.len());
            // each id of the pool but this matrix's: the decoder refuses the wrong op's, the verifier the other matrix's
            for id in ids() {
                if st[32..64] == id {
                    continue;
                }
                let mut s = st.clone();
                s[32..64].copy_from_slice(&id);
                let i = input(x.op, &s, &pf);
                assert_eq!(verify_offchain(&i), Ok(false), "{name}: another id");
                assert_eq!(precompile(&i), Ok(INVALID), "{name}: another id");
            }
            let mut p = pf.clone();
            p[pf.len() / 2] ^= 8;
            let i = input(x.op, &st, &p);
            assert_eq!(verify_offchain(&i), Ok(false), "{name}: a proof bit");
        }
    }
    let two = SET == "n2048-kmax1024";
    assert_eq!(opening.len(), if two { 4 } else { 0 }, "SAU-0021's list");
    // a served split shape has the length of an opening-only one, so the refusal cannot be by a length
    assert_eq!(opening.iter().any(|n| served.contains(n)), two);
    assert_eq!(served.is_empty(), !HAS_POOL);
}

fn ids() -> [[u8; 32]; 8] {
    [
        sp::PQZH_POOL_ID_MDS,
        sp::PQZH_POOL_ID_P2,
        sp::PQZH_POOL_TAX_ID_MDS,
        sp::PQZH_POOL_TAX_ID_P2,
        sp::PQZH_POOL_AUD2_ID_MDS,
        sp::PQZH_POOL_AUD2_ID_P2,
        sp::PQZH_POOL_TAX_AUD2_ID_MDS,
        sp::PQZH_POOL_TAX_AUD2_ID_P2,
    ]
}

/// the exported price table holds every served length and no row of an opening-only tag alone
#[test]
fn opening_only_tags_have_no_price_row() {
    let rows = pool::rows();
    for (n, f) in aud2_variants() {
        let mine = |g: bool| {
            let mut v = aud2_variants().filter(|&(a, b)| opening_only(&sp::op_tag(a, b)) == g);
            v.any(|(a, b)| a.op() == n.op() && stmt_len(a, b) == stmt_len(n, f))
        };
        let row = rows
            .iter()
            .filter(|r| r.op == n.op() && r.stmt_len == stmt_len(n, f));
        let want = if mine(false) { 2 } else { 0 };
        assert_eq!(row.count(), want, "{} U{}", n.name(), f.u as u8);
    }
}

/// every row of `negatives-aud2.json`, rebuilt from its positive and its edits, is refused on both paths; every stored positive is
/// accepted off chain
#[test]
fn pool_aud2_vectors() {
    use sha3::{Digest, Sha3_256};
    let dir = format!(
        "{}/../../../smartcontracts/vectors/pqz-pool/{SET}/",
        env!("CARGO_MANIFEST_DIR")
    );
    if !HAS_POOL {
        assert!(!std::path::Path::new(&dir).join("stmts-aud2.json").exists());
        return;
    }
    pool_selftest_digest().expect("the start-up");
    let read = |f: &str| -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}{f}")).expect(f)).unwrap()
    };
    let hx = |v: &serde_json::Value| -> Vec<u8> {
        let s = v.as_str().unwrap().trim_start_matches("0x");
        let byte = |i| u8::from_str_radix(&s[i..i + 2], 16).unwrap();
        (0..s.len()).step_by(2).map(byte).collect()
    };
    let mut base = std::collections::HashMap::new();
    let stmts = read("stmts-aud2.json");
    let rows = stmts["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2 * aud2_variants().count());
    for r in rows.iter().filter(|r| !r["proofFile"].is_null()) {
        let file = r["proofFile"].as_str().unwrap();
        let (op, st, pf) = (r["op"].as_u64().unwrap() as u8, hx(&r["stmt"]), read(file));
        let pf = hx(&pf["proof"]);
        assert_eq!(verify_offchain(&input(op, &st, &pf)), Ok(true), "{file}");
        base.insert(file.to_string(), (op, st, pf));
    }
    let neg = read("negatives-aud2.json");
    let mut n = 0;
    for r in neg["rows"].as_array().unwrap() {
        let name = r["name"].as_str().unwrap();
        let (mut op, mut s, mut p) = base[r["proofFile"].as_str().unwrap()].clone();
        for e in r["edits"].as_array().unwrap() {
            let (k, v) = e.as_object().unwrap().iter().next().unwrap();
            let at = |i: usize| v[i].as_u64().unwrap() as usize;
            match k.as_str() {
                "op" => op = v.as_u64().unwrap() as u8,
                "stmt_set" => {
                    let b = hx(&v[1]);
                    s[at(0)..at(0) + b.len()].copy_from_slice(&b);
                }
                "stmt_resize" => s.resize(v.as_u64().unwrap() as usize, 0),
                "proof_resize" => p.resize(v.as_u64().unwrap() as usize, 0),
                "stmt_flip" => s[at(0)] ^= 1 << at(1),
                "proof_flip" => p[at(0)] ^= 1 << at(1),
                _ => panic!("{name}: edit {k}"),
            }
        }
        let i = input(op, &s, &p);
        assert_eq!(
            Sha3_256::digest(&i).to_vec(),
            hx(&r["inputSha3"]),
            "{name}: the input"
        );
        assert_eq!(verify_offchain(&i), Ok(false), "{name}");
        assert_eq!(precompile(&i), Ok(INVALID), "{name}");
        n += 1;
    }
    assert!(n >= 15 * base.len(), "{n} negatives");
}
