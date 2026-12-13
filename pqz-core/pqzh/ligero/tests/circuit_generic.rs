// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Ligero generic over the circuit (pqz-pool L0 Task 7, PQP-0052): PQZH's proofs unchanged byte for byte through the
//! generic path, the pool's transcript seed, and the length as the generic verifier's first check. UNAUDITED.
#![cfg(feature = "test-hooks")]
mod common;

use common::parse;
use pqzh_ligero::cs::Comb;
use pqzh_ligero::fq::{Fq, F4, Q};
use pqzh_ligero::ligero::{prove_circuit, verify_circuit, Circuit, Why};
use pqzh_ligero::merkle::keccak;
use pqzh_ligero::transcript::{seeds_hashed, Seed, Tr};
use pqzh_ligero::{prove, verify, Params};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// this build's `smartcontracts/vectors/pqz/` directory (n2048-kmax1024's files sit in the unsuffixed one)
fn vec_dir() -> std::path::PathBuf {
    let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../smartcontracts/vectors/pqz");
    match pqzh_ligero::set::NAME {
        "n2048-kmax1024" => d,
        s => d.join(s),
    }
}

/// every PQZH (Ligero) row of the set's `proof_pqzh.json` (never `proof_pqzl*.json`) proves to its stored bytes with
/// its `rnd32` and verifies: the generic path changed no proof (Codex Z-5); 21 rows at each pool set
#[test]
fn existing_proofs_byte_identical() {
    let dir = vec_dir();
    let d = parse(&std::fs::read_to_string(dir.join("proof_pqzh.json")).expect("proof_pqzh.json"));
    let psid = unhex(d.get("proof_system_id").str());
    // the statements by keccak: every `"stmt": "<hex>"` of the referenced files, the id word set to PQZH's
    let mut stmts = std::collections::HashMap::new();
    let mut files: Vec<&str> = d
        .get("rows")
        .arr()
        .iter()
        .map(|r| r.get("statement").get("file").str())
        .collect();
    files.sort_unstable();
    files.dedup();
    for f in files {
        let t = std::fs::read_to_string(dir.join(f)).expect("statement file");
        for part in t.split("\"stmt\": \"").skip(1) {
            let mut s = unhex(&part[..part.find('"').unwrap()]);
            s[32..64].copy_from_slice(&psid);
            stmts.insert(hex(&keccak(&[&s])), s);
        }
    }
    let p = Params::proven();
    let mut n = 0;
    for r in d.get("rows").arr() {
        let s = &stmts[r.get("stmt_keccak").str()];
        let op = r.get("op").u64() as u8;
        let rnd: [u8; 32] = unhex(r.get("rnd32").str()).try_into().unwrap();
        let want = unhex(r.get("proof").str());
        let got = prove(op, s, &unhex(r.get("wit").str()), rnd, &p).expect("proves");
        assert!(
            got == want,
            "{}: the proof's bytes moved",
            r.get("form").str()
        );
        assert!(verify(op, s, &want, &p), "{}", r.get("form").str());
        n += 1;
    }
    assert_eq!(n, 21, "rows replayed");
}

/// a toy circuit of three rows: row 0 times row 1 is row 2; no linear constraint
fn toy() -> (Vec<(usize, usize, usize)>, Vec<Vec<Fq>>) {
    let ell = Params::proven().ell;
    let a: Vec<Fq> = (0..ell).map(|i| Fq((i as u64 * 7 + 3) % Q)).collect();
    let b: Vec<Fq> = (0..ell).map(|i| Fq((i as u64 * 11 + 5) % Q)).collect();
    let c: Vec<Fq> = a.iter().zip(&b).map(|(&x, &y)| x * y).collect();
    (vec![(0, 1, 2)], vec![a, b, c])
}

fn no_linear(_: F4) -> Result<Comb, pqzh_ligero::Oom> {
    Ok(Comb {
        own: vec![None; 3],
        beta: vec![F4::ZERO; 3],
        ones: vec![F4::ZERO; 3],
        rhs: F4::ZERO,
        nweights: 1,
    })
}

#[test]
fn pool_seed_differs() {
    let p = Params::proven();
    let (tri, rows) = toy();
    let c = Circuit {
        m: 3,
        triples: &tri,
        comb: Box::new(no_linear),
    };
    let stmt = b"a pool statement";
    let pool = prove_circuit(&c, Seed::Pool, 9, stmt, &rows, [7; 32], &p, true).expect("proves");
    let pqzh = prove_circuit(&c, Seed::Pqzh, 9, stmt, &rows, [7; 32], &p, true).expect("proves");
    assert_ne!(pool, pqzh);
    let v = |s, pf: &[u8]| verify_circuit(&c, s, 9, stmt, pf, &p).expect("memory");
    assert_eq!(v(Seed::Pool, &pool), None);
    assert_eq!(v(Seed::Pqzh, &pqzh), None);
    assert!(
        v(Seed::Pqzh, &pool).is_some(),
        "a pool proof under PQZH's seed"
    );
    assert!(
        v(Seed::Pool, &pqzh).is_some(),
        "a PQZH proof under the pool's seed"
    );
}

/// the pool seed's preimage and state, against an encoding written out here (Codex V-11)
#[test]
fn pool_seed_pinned() {
    let stmt = [0xabu8; 300];
    let mut want = b"SCAAS-PQZH-POOL-LIGERO-V1".to_vec();
    want.push(11);
    want.extend_from_slice(&[0x00, 0x00, 0x01, 0x2c]); // be32(300)
    want.extend_from_slice(&stmt);
    assert_eq!(Seed::Pool.preimage(11, &stmt), want);
    assert_eq!(Tr::seeded(Seed::Pool, 11, &stmt).state(), keccak(&[&want]));
    let mut old = b"SCAAS-PQZH-LIGERO-V1".to_vec();
    old.push(11);
    old.extend_from_slice(&[0x00, 0x00, 0x01, 0x2c]);
    old.extend_from_slice(&stmt);
    assert_eq!(Tr::new(11, &stmt).state(), keccak(&[&old]));
}

/// `len > max_len_rows(m)` is refused before any hash: no transcript seeded; the control (`max` bytes) seeds one
#[test]
fn max_len_is_first_check() {
    let p = Params::proven();
    let (tri, _) = toy();
    let c = Circuit {
        m: 3,
        triples: &tri,
        comb: Box::new(no_linear),
    };
    let max = p.max_len_rows(3);
    let before = seeds_hashed();
    let r = verify_circuit(&c, Seed::Pool, 9, b"s", &vec![0; max + 1], &p).expect("memory");
    assert_eq!(r, Some(Why::Malformed));
    assert_eq!(seeds_hashed(), before, "a hash before the length check");
    let r = verify_circuit(&c, Seed::Pool, 9, b"s", &vec![0; max], &p).expect("memory");
    assert!(r.is_some());
    assert!(
        seeds_hashed() > before,
        "the control reached the transcript"
    );
}
