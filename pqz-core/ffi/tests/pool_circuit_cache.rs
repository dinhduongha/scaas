// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool circuit cache (owner 2026-12-07): the pool verifier over its variants' cached circuits against the path before it (a circuit
//! built from the zero witness per call). Every statement row of this set's vectors gives the same combination both
//! ways at two challenges, and every row with a proof (honest, cheat, forced, negative) the same answer, the expected
//! one. Under each provider (pqz-ffi `pool-circuit-cache-{preload,on-demand,file}`; off compares nothing). Since spike
//! C's port (owner 2026-12-07) the cached side's combination takes the ring rows by the recurrence and skips the
//! zero-sum slots, and the full build's is the per-row reference (`B::comb_reference`); every answer runs with
//! pqzh-ligero's verify-options cross-check on (each opened column against the pre-option linear test). UNAUDITED.
#![cfg(feature = "pqzh")]

mod pool_common;

use std::collections::BTreeSet;
use std::fs;

use pool_common::{apply_edits, field, num, unhex, vectors};
use pqz_ffi::pqzh::PARAMS;
use pqz_stmt::SET;
use pqzh_ligero::fq::{Fq, F4, Q};
use pqzh_ligero::pool::rel;

/// the file's rows; a file the set must hold and does not is an error, never no rows (final review F-3)
fn lines(file: &str, key: &str) -> Vec<String> {
    let p = vectors().join(SET).join(file);
    if !pqz_stmt::pool::HAS_POOL {
        assert!(!p.exists(), "{file}: a set without a pool");
        return vec![];
    }
    fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
        .lines()
        .filter(|l| l.contains(key))
        .map(str::to_string)
        .collect()
}

/// `<name>.json`'s and `<name>-aud2.json`'s (ops 20 to 22, the second auditor's)
fn both_files(name: &str, key: &str) -> Vec<String> {
    let new = lines(&format!("{name}-aud2.json"), key);
    assert!(!new.is_empty() || !pqz_stmt::pool::HAS_POOL);
    [lines(&format!("{name}.json"), key), new].concat()
}

/// a stored proof file's bytes
fn proof_file(line: &str) -> Option<Vec<u8>> {
    let k = "\"proofFile\":\"";
    let at = line.find(k)? + k.len();
    let f = &line[at..at + line[at..].find('"').unwrap()];
    let j = fs::read_to_string(vectors().join(SET).join(f)).unwrap();
    let k = "\"proof\": \"";
    let at = j.find(k).unwrap() + k.len();
    Some(unhex(&j[at..at + j[at..].find('"').unwrap()]))
}

/// the cached circuits of this build's provider made once (preload: built; file: this set's generator bytes, loaded under
/// their own digest, as no set pins a file yet; on-demand: made per variant on use). `false` under off (nothing to compare)
fn make() -> bool {
    use pqzh_ligero::pool::circuit_cache;
    static DONE: std::sync::Once = std::sync::Once::new();
    DONE.call_once(|| {
        #[cfg(feature = "pool-circuit-cache-file")]
        {
            let b = circuit_cache::serialise(
                &circuit_cache::build_all(PARAMS.ell).unwrap(),
                PARAMS.ell,
            );
            eprintln!("pool_circuit_cache {SET}: file {} bytes", b.len());
            assert_eq!(
                circuit_cache::load(&b, PARAMS.ell).err(),
                Some(circuit_cache::CircuitCacheError::FileUnpinned),
                "no set pins a file yet"
            );
            let mut bad = b.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert_eq!(
                circuit_cache::load_pinned(&bad, PARAMS.ell, &circuit_cache::digest(&b)).err(),
                Some(circuit_cache::CircuitCacheError::FileDigest)
            );
            // final review B-2: with no pin the named path is never opened (a FIFO would block here for ever, and a
            // file would be read whole); the fault comes first
            let d = std::env::temp_dir().join(format!("pqz-circuit-{}", std::process::id()));
            assert!(std::process::Command::new("mkfifo")
                .arg(&d)
                .status()
                .unwrap()
                .success());
            std::env::set_var("PQZ_POOL_CIRCUIT_FILE", &d);
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || tx.send(pqz_ffi::pool::init()));
            let r = rx.recv_timeout(std::time::Duration::from_secs(20));
            std::fs::remove_file(&d).unwrap();
            assert_eq!(
                r,
                Ok(Err(pqz_ffi::NodeFault)),
                "an unpinned set opens no file"
            );
            circuit_cache::load_pinned(&b, PARAMS.ell, &circuit_cache::digest(&b)).unwrap();
        }
        #[cfg(not(feature = "pool-circuit-cache-file"))]
        circuit_cache::init(PARAMS.ell).unwrap();
    });
    circuit_cache::MODE != "off"
}

/// a row's variant: (relation, flags, matrix)
fn variant(r: &str) -> (String, String, String) {
    let f = |k| field(r, k).to_string();
    (f("relation"), f("flags"), f("matrix"))
}

/// the answer both ways; they must agree
fn both(name: &str, op: u8, st: &[u8], pf: &[u8]) -> bool {
    let cached = rel::try_verify(op, st, pf, &PARAMS).unwrap();
    let old = rel::try_verify_rebuild(op, st, pf, &PARAMS).unwrap();
    assert_eq!(cached, old, "{name}: cached {cached}, rebuild {old}");
    cached
}

#[test]
fn cached_combination_is_the_full_build() {
    if !make() {
        return;
    }
    let rows = both_files("stmts", "\"relation\":");
    assert!(!rows.is_empty());
    let rhos = [
        F4([Fq(3), Fq(5), Fq(7), Fq(11)]),
        // below q at every set (final review F-2)
        F4([0x1234_5678_9abc, 1, 0, 0x0fed_cba9_8765].map(|x| Fq(x % Q))),
    ];
    assert!(rhos.iter().flat_map(|r| r.0).all(|x| x.0 < Q), "canonical");
    let mut salted = 0;
    for r in &rows {
        let (op, st) = (num(r, "op") as u8, unhex(field(r, "stmt")));
        let name = format!(
            "{} {} {}",
            field(r, "relation"),
            field(r, "flags"),
            field(r, "matrix")
        );
        for rho in rhos {
            let (full, cached) = rel::comb_pair(op, &st, PARAMS.ell, rho)
                .unwrap_or_else(|| panic!("{name}: no pair"));
            assert!(full == cached, "{name}: the combinations differ");
        }
        salted += usize::from(field(r, "flags").contains("C1") && (op == 9 || op == 10));
    }
    assert!(salted > 0, "the rows include salted statements");
}

#[test]
fn cached_answers_are_the_rebuild_answers() {
    make();
    pqzh_ligero::ligero::hooks::CROSS.store(true, std::sync::atomic::Ordering::Relaxed);
    let (mut pos, mut neg, mut cheats, mut forced) = (0, 0, 0, 0);
    // the variants proved and the variants mutated: every positive's group present (re-review X-5)
    let (mut proved, mut mutated) = (BTreeSet::new(), BTreeSet::new());
    for r in both_files("stmts", "\"relation\":") {
        let Some(pf) = proof_file(&r) else { continue };
        let (op, st) = (num(&r, "op") as u8, unhex(field(&r, "stmt")));
        let name = format!(
            "{} {} {}",
            field(&r, "relation"),
            field(&r, "flags"),
            field(&r, "matrix")
        );
        assert!(both(&name, op, &st, &pf), "{name}: the honest proof");
        proved.insert(variant(&r));
        pos += 1;
    }
    // PQP-0119: the cheat proofs at the design set only
    let design = SET == "n2304-kmax4096";
    let cheat_rows = if design {
        both_files("cheat", "\"name\":")
    } else {
        assert!(!vectors().join(SET).join("cheat.json").exists());
        vec![]
    };
    for r in cheat_rows {
        let pf = proof_file(&r).unwrap_or_else(|| unhex(field(&r, "proof")));
        assert!(!both(
            field(&r, "name"),
            num(&r, "op") as u8,
            &unhex(field(&r, "stmt")),
            &pf
        ));
        cheats += 1;
    }
    for r in lines("forced.json", "\"circuit\":") {
        let (op, st, pf) = (
            num(&r, "op") as u8,
            unhex(field(&r, "stmt")),
            unhex(field(&r, "proof")),
        );
        assert!(!both(field(&r, "circuit"), op, &st, &pf));
        forced += 1;
    }
    let stmts = both_files("stmts", "\"relation\":");
    for r in both_files("negatives", "\"edits\":") {
        let key = format!("\"proofFile\":\"{}\"", field(&r, "proofFile"));
        let p = stmts
            .iter()
            .find(|p| p.contains(&key))
            .expect("the row's positive");
        let (mut op, mut st, mut pf) = (
            num(p, "op") as u8,
            unhex(field(p, "stmt")),
            proof_file(p).unwrap(),
        );
        apply_edits(&r, &mut op, &mut st, &mut pf);
        assert!(!both(field(&r, "name"), op, &st, &pf));
        mutated.insert(variant(p));
        neg += 1;
    }
    eprintln!(
        "pool_circuit_cache {SET}: {pos} positives, {cheats} cheats, {forced} forced, {neg} mutated, cached and rebuild alike"
    );
    if pqz_stmt::pool::HAS_POOL {
        assert!(pos > 0, "positives");
        assert_eq!(mutated, proved, "each positive mutated");
        assert_eq!(cheats, if design { 101 + 22 } else { 0 }, "the cheat rows");
        assert_eq!(forced, 4, "the forced rows");
    }
}
