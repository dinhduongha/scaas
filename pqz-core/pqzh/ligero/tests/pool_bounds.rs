// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `max_proof_len` per relation, set and matrix (pqz-pool L0 Task 15, PQP-0052, Q4): every variant's bound at the set's
//! preset is `max_len_exact` of the row count Tasks 10-14 recorded (runs/2026-12-02-pqz-pool-rows.txt, read here, not
//! recomputed by the code under test; ops 17 and 20 to 22 came later: theirs is the committed vectors' `maxProofLen`), within the precompile's outer `MAX_PROOF_PQZH`. The honest proofs' lengths are
//! checked against it where each relation's tests prove (pool_withdraw, pool_creator, pool_note_in, pool_hidden,
//! pool_ragequit_link); the forced-circuit and seeded proofs are pool_withdraw's. Mutants `POOL_TASK=15`. UNAUDITED.
#![cfg(feature = "test-hooks")]

use pqz_stmt::pool::{variants, Flags, PoolName, OP_TAGS};
use pqz_stmt::{MAX_PROOF_PQZH, SET};
use pqzh_ligero::pool::{max_proof_len, PoolMatrix};
use pqzh_ligero::Params;

const ROWS: &str = include_str!("../../../../runs/2026-12-02-pqz-pool-rows.txt");
const SETS: [&str; 3] = ["n2304-kmax4096", "n2048-kmax1024", "n2560-kmax16384"];
const MATRICES: [(PoolMatrix, &str); 2] = [(PoolMatrix::Mds, "mds"), (PoolMatrix::P2, "p2")];

/// `<name> A.C.L.U. <matrix>`, a variant's name in the records
fn key_of(n: PoolName, f: Flags, m: &str) -> String {
    let [a, c, l, u] = [f.a, f.c, f.l, f.u].map(u8::from);
    format!("{} A{a}C{c}L{l}U{u} {m}", n.name())
}

/// the recorded row count of `n`'s variant `f` over the matrix named `m` at this set
fn recorded(n: PoolName, f: Flags, m: &str) -> usize {
    let col = SETS.iter().position(|s| *s == SET).expect("a pool set");
    let key = key_of(n, f, m);
    let row = ROWS
        .lines()
        .find(|l| l.split(" | ").next() == Some(key.as_str()))
        .unwrap_or_else(|| panic!("no recorded row for {key}"));
    row.split(" | ").nth(1 + col).unwrap().parse().unwrap()
}

/// `(key, maxProofLen)` of every row of this set's max-proof-len.json (ops 8 to 17) and stmts-aud2.json (ops 20 to 22), one
/// JSON object a line
fn vector_bounds() -> Vec<(String, usize)> {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../smartcontracts/vectors/pqz-pool"
    );
    let mut v = Vec::new();
    for file in ["max-proof-len.json", "stmts-aud2.json"] {
        let s = std::fs::read_to_string(format!("{dir}/{SET}/{file}")).expect(file);
        for l in s.lines().filter(|l| l.contains("\"relation\":")) {
            let after = |k: &str| l.split_once(&format!("\"{k}\":")).expect(k).1;
            let text = |k: &str| after(k)[1..].split('"').next().unwrap();
            let key = [text("relation"), text("flags"), text("matrix")].join(" ");
            let max = after("maxProofLen").split([',', '}']).next().unwrap();
            v.push((key, max.parse().unwrap()));
        }
    }
    v
}

/// the committed vectors' bounds are the code's, row for row: each variant of the set under both matrices has its one row and no
/// row is over, so a variant neither record knows is missed here
#[test]
fn bounds_are_the_vectors() {
    let mut want = vector_bounds();
    let mut got: Vec<(String, usize)> = variants()
        .flat_map(|(n, f)| MATRICES.map(|(m, name)| (key_of(n, f, name), max_proof_len(n, f, m))))
        .collect();
    want.sort();
    got.sort();
    assert!(got.len() > 2 * OP_TAGS.len(), "ops 17 and 20 to 22");
    assert_eq!(got.len(), want.len(), "one row a variant and matrix");
    // the rows that differ alone, the code's first: two whole lists would name every variant in any failure
    let over = |a: &[(String, usize)], b: &[(String, usize)]| -> Vec<(String, usize)> {
        a.iter().filter(|x| !b.contains(x)).cloned().collect()
    };
    assert_eq!((over(&got, &want), over(&want, &got)), (vec![], vec![]));
}

#[test]
fn every_proof_within_max() {
    for (n, f) in variants() {
        for (m, _) in MATRICES {
            let x = max_proof_len(n, f, m);
            assert!((1..=MAX_PROOF_PQZH).contains(&x), "{n:?} {f:?} {m:?}: {x}");
        }
    }
}

#[test]
fn max_len_exact_per_matrix() {
    let p = Params::proven();
    for (n, f) in OP_TAGS {
        for (m, name) in MATRICES {
            let want = p.max_len_rows(recorded(n, f, name));
            assert_eq!(max_proof_len(n, f, m), want, "{n:?} {f:?} {name}");
        }
    }
    // a variant whose two matrices differ: each matrix returns its own
    let f = Flags {
        a: false,
        c: false,
        l: false,
        u: false,
    };
    let (mds, p2) = (
        max_proof_len(PoolName::Withdraw, f, PoolMatrix::Mds),
        max_proof_len(PoolName::Withdraw, f, PoolMatrix::P2),
    );
    assert!(recorded(PoolName::Withdraw, f, "mds") != recorded(PoolName::Withdraw, f, "p2"));
    assert!(mds != p2);
}

/// L0+L1 review cx R-10: the bound of a token's flags (letters the relation does not vary on set) is the normalised
/// variant's, never 0
#[test]
fn max_proof_len_normalises_flags() {
    for (n, f) in variants() {
        for (m, _) in MATRICES {
            let want = max_proof_len(n, f, m);
            assert!(want > 0, "the control: {n:?} {f:?}");
            let token = Flags {
                a: f.a || !n.varies().a,
                c: f.c || !n.varies().c,
                l: f.l || !n.varies().l,
                u: f.u || !n.varies().u,
            };
            assert_eq!(max_proof_len(n, token, m), want, "{n:?} {token:?}");
        }
    }
}
