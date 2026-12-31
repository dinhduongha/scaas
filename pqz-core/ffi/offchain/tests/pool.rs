// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `verify_offchain` on the anonymity pool (pqz-pool L1 Task 23; PQP-0050, PQP-0052): the pool ids are not OFFCHAIN-only, so
//! every pool input gets the precompile's answer (the one dispatch, `pqz_ffi::pool::verify`, after the one decode);
//! `pool_selftest_digest` is op 15's answer (op 13 until the owner's numbering of 2026-12-08) for a caller's start-up compare with `PqzSet.POOL_SELFTEST` (PQP-0051).
//! Mutants `POOL_TASK=23`. UNAUDITED.
use pqz_ffi::stmt::pool::{PoolName, HAS_POOL, PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2};
use pqz_ffi::stmt::{self as st, PQZL_SPLIT_ID};
use pqz_ffi::{precompile, INVALID, PQZH_ID, PQZL_ID, VALID};
use pqz_offchain::{pool_selftest_digest, verify_offchain};
use serde_json::Value;
use std::collections::BTreeSet;

fn dir() -> String {
    format!(
        "{}/../../../smartcontracts/vectors/pqz-pool/{}",
        env!("CARGO_MANIFEST_DIR"),
        st::SET
    )
}

fn json(file: &str) -> Value {
    let t = std::fs::read_to_string(format!("{}/{file}", dir()))
        .unwrap_or_else(|e| panic!("{file}: {e}"));
    serde_json::from_str(&t).unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
    let h = v.as_str().unwrap().strip_prefix("0x").unwrap();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn key(r: &Value) -> String {
    format!(
        "{} {} {}",
        r["relation"].as_str().unwrap(),
        r["flags"].as_str().unwrap(),
        r["matrix"].as_str().unwrap()
    )
}

/// a stored positive: `(relation flags matrix, op, stmt, proof)`
type Pos = (String, u8, Vec<u8>, Vec<u8>);

/// those of stmts.json and of stmts-aud2.json (ops 20 to 22), but op 22's opening-only tags, which the two entries answer apart
/// (tests/pool_aud2.rs)
fn positives() -> Vec<Pos> {
    let files = [json("stmts.json"), json("stmts-aud2.json")];
    files
        .iter()
        .flat_map(|j| j["rows"].as_array().unwrap())
        .filter(|r| r["openingOnly"] != true)
        .filter_map(|r| {
            let f = r["proofFile"].as_str()?;
            let pf = unhex(&json(f)["proof"]);
            Some((
                key(r),
                r["op"].as_u64().unwrap() as u8,
                unhex(&r["stmt"]),
                pf,
            ))
        })
        .collect()
}

/// Task 22's inputs but the other op bytes (the test's own loop): every stored positive, each under every other id, the pre-check
/// negatives, the forced rows, op 15's inputs (and op 13's former one) and every negatives.json row
fn inputs() -> Vec<(String, Vec<u8>)> {
    let ps = positives();
    let mut v = Vec::new();
    for (n, op, s, pf) in &ps {
        v.push((n.clone(), st::input(*op, s, pf)));
        for id in [
            PQZH_POOL_ID_MDS,
            PQZH_POOL_ID_P2,
            PQZH_ID,
            PQZL_ID,
            PQZL_SPLIT_ID,
        ]
        .into_iter()
        .filter(|id| s[32..64] != id[..])
        {
            let mut s2 = s.clone();
            s2[32..64].copy_from_slice(&id);
            v.push((
                format!("{n} under {:02x}{:02x}", id[0], id[1]),
                st::input(*op, &s2, pf),
            ));
        }
        let mut long = s.clone();
        long.push(0);
        v.push((format!("{n} length + 1"), st::input(*op, &long, pf)));
        let mut q = s.clone();
        q[192..200].copy_from_slice(&st::Q.to_be_bytes());
        v.push((format!("{n} first body word = q"), st::input(*op, &q, pf)));
        let h = st::pool::decode_pool(*op, s).unwrap().header;
        let inner = pqz_ffi::pool::max_proof_len(*op, &h.op_tag, &h.psid).unwrap();
        for len in [0, inner + 1, st::MAX_PROOF_PQZH, st::MAX_PROOF_PQZH + 1] {
            let mut p = pf.clone();
            p.resize(len, 0);
            v.push((format!("{n} proof length {len}"), st::input(*op, s, &p)));
        }
    }
    for r in json("forced.json")["rows"].as_array().unwrap() {
        let op = r["op"].as_u64().unwrap() as u8;
        v.push((
            format!("forced {}", r["circuit"]),
            st::input(op, &unhex(&r["stmt"]), &unhex(&r["proof"])),
        ));
    }
    for inp in [
        &[15, 0, 0, 0, 0][..],
        &[15, 0, 0, 0, 1],
        &[15, 0, 0, 0, 0, 0],
        &[13, 0, 0, 0, 0],
    ] {
        v.push((format!("{inp:?}"), inp.to_vec()));
    }
    for r in json("negatives.json")["rows"].as_array().unwrap() {
        let (_, op0, s0, p0) = ps.iter().find(|p| p.0 == key(r)).expect("its positive");
        let (mut op, mut s, mut pf) = (*op0, s0.clone(), p0.clone());
        for e in r["edits"].as_array().unwrap() {
            let (k, x) = e.as_object().unwrap().iter().next().unwrap();
            let u = |i: usize| x[i].as_u64().unwrap() as usize;
            match k.as_str() {
                "op" => op = x.as_u64().unwrap() as u8,
                "stmt_set" => {
                    let b = unhex(&x[1]);
                    s[u(0)..u(0) + b.len()].copy_from_slice(&b);
                }
                "stmt_resize" => s.resize(x.as_u64().unwrap() as usize, 0),
                "stmt_flip" => s[u(0)] ^= 1 << u(1),
                "proof_resize" => pf.resize(x.as_u64().unwrap() as usize, 0),
                "proof_flip" => pf[u(0)] ^= 1 << u(1),
                other => panic!("unknown edit {other}"),
            }
        }
        v.push((
            r["name"].as_str().unwrap().to_string(),
            st::input(op, &s, &pf),
        ));
    }
    v
}

#[test]
fn same_answers_as_precompile() {
    if !HAS_POOL {
        return;
    }
    // the start-up call (builds the pool circuit cache); before it a pool input is a node fault (tests/pool_start.rs)
    pool_selftest_digest().expect("the start-up");
    let (mut valid, mut ops) = (0, BTreeSet::new());
    for (name, x) in inputs() {
        let pc = precompile(&x).expect("a 32-byte answer") == VALID;
        assert_eq!(verify_offchain(&x).unwrap(), pc, "{name}");
        if pc {
            valid += 1;
            ops.insert(x[0]);
        }
    }
    let ps = positives();
    // every other op byte, one input at a time: 255 of each positive are gigabytes
    for (name, op, s, pf) in &ps {
        let mut x = st::input(*op, s, pf);
        for o in (0..=u8::MAX).filter(|o| o != op) {
            x[0] = o;
            assert_eq!(precompile(&x), Ok(INVALID), "{name} as op {o}");
            assert_eq!(verify_offchain(&x), Ok(false), "{name} as op {o}");
        }
    }
    assert_eq!(
        valid,
        ps.len(),
        "the stored positives, and nothing else, accepted"
    );
    // the ops from the statement crate's names, so that the next one is missed here
    let names = PoolName::ALL.iter().chain(&PoolName::TAX);
    let names = names.chain(&PoolName::AUD2).chain(&PoolName::TAX_AUD2);
    assert_eq!(ops, names.map(|n| n.op()).collect());
}

/// PQP-0119's stored cheat proofs (the design set's 101, and the second auditor's 22) framed: both entries answer an ordinary refusal (final review
/// B-6; pqz-ffi's tests/pool_vectors.rs gives them to the pool verify below the frame)
#[test]
fn cheats_refused_by_both_entries() {
    if st::SET != "n2304-kmax4096" {
        assert!(!std::path::Path::new(&format!("{}/cheat.json", dir())).exists());
        return;
    }
    pool_selftest_digest().expect("the start-up");
    let j = json("cheat.json");
    let j2 = json("cheat-aud2.json");
    let rows = [&j, &j2].map(|j| j["rows"].as_array().unwrap());
    for r in rows.into_iter().flatten() {
        let file = r["proofFile"].as_str().map(json);
        let pf = unhex(&file.as_ref().unwrap_or(r)["proof"]);
        let x = st::input(r["op"].as_u64().unwrap() as u8, &unhex(&r["stmt"]), &pf);
        assert_eq!(precompile(&x), Ok([0; 32]), "{}", r["name"]);
        assert_eq!(verify_offchain(&x), Ok(false), "{}", r["name"]);
    }
    assert_eq!(rows.map(Vec::len), [101, 22], "the cheat rows");
}

/// op 15 (owner 2026-12-08: the self-test moved from op 13): `pool_selftest_digest()` is the native word for
/// `0f00000000`, the fixture digest at a pool set and the zero word without a pool; `0d00000000` answers the zero word;
/// the off-chain entry answers `Ok(false)` for both probes
#[test]
fn selftest_digest_exposed() {
    let d = pool_selftest_digest().expect("the pool self-test");
    assert_eq!(precompile(&[15, 0, 0, 0, 0]), Ok(d));
    if HAS_POOL {
        assert_eq!(d.to_vec(), unhex(&json("selftest.json")["digest"]));
        assert_ne!(d, [0; 32]);
    } else {
        assert_eq!(d, [0; 32]);
    }
    assert_eq!(precompile(&[13, 0, 0, 0, 0]), Ok([0; 32]));
    for probe in [[15u8, 0, 0, 0, 0], [13, 0, 0, 0, 0]] {
        assert_eq!(verify_offchain(&probe), Ok(false), "{probe:?}");
    }
}

/// the Merkle hash plan, Task 2 (PQP-0054): op 13 computes hashes, it is no verdict: `verify_offchain` answers a valid
/// and a refused op 13 input `Ok(false)`, while the precompile answers the valid one with its result (the control: 128
/// bytes at a pool set; the zero word without a pool, controller call 6)
#[test]
fn merkle_hash_is_not_a_verdict() {
    let mut valid = vec![13u8, 0, 0];
    valid.extend([0u8; 93]);
    let mut refused = valid.clone();
    refused[3] = 1;
    let want = if HAS_POOL { 128 } else { 32 };
    assert_eq!(
        pqz_ffi::precompile_bytes(&valid).map(|b| b.len()),
        Ok(want),
        "the control"
    );
    assert_eq!(pqz_ffi::precompile_bytes(&refused), Ok(vec![0; 32]));
    for inp in [valid, refused] {
        assert_eq!(verify_offchain(&inp), Ok(false));
    }
}
