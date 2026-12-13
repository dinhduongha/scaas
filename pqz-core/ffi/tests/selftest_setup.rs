// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! core-l0 F-CPZ-2: the self-test builds the specialised verifier's tables of every relation, so a relation whose
//! `setup` refuses (which `verify_fast` folds into the verdict false for every proof of that relation, a silent `…00`)
//! fails the self-test: no report, `selftest()` a node fault, not cached. A test binary of its own: the hook disturbs
//! every verification of that relation in the process. Rust backend only (the C core builds a relation's tables at its
//! first `pqz_verify_fast` and has no entry that reports a refusal).
#![cfg(all(feature = "test-hooks", feature = "pqzl-rust"))]
use std::sync::atomic::Ordering::Relaxed;

use pqz_ffi::*;

/// the committed OP_SELFTEST word of the built set (selftest.json `hash`, its last key)
fn committed() -> String {
    let set = if stmt::SET == "n2048-kmax1024" {
        String::new()
    } else {
        format!("{}/", stmt::SET)
    };
    let p = format!(
        "{}/../../smartcontracts/vectors/pqz/{set}selftest.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let t = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"));
    // the file's last key (no JSON dependency here)
    let h = &t[t.rfind("\"hash\": \"").expect("hash") + 9..];
    h[..h.find('"').unwrap()]
        .trim_start_matches("0x")
        .to_string()
}

fn hex(w: &[u8]) -> String {
    w.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_relation_whose_setup_refuses_fails_the_selftest() {
    // control: no hook, the committed word
    let good = selftest::report().expect("control: the self-test passes");
    assert_eq!(
        hex(&good.hash),
        committed(),
        "control: the committed SELFTEST word"
    );
    // R_REG (the relation the self-test proves), R_TX, R_TXM M = 8 with the auditor (0x70 | 1 << 3 | 3) and the last
    // relation of RELS (R_TXM M = 8 without, 0x73), one at a time
    for code in [3u8, 1, 0x7B, 0x73] {
        ::pqzl::TEST_SETUP_REFUSE.store(code, Relaxed);
        pqzl::drop_ctx(); // a passing run keeps the tables in the Ctx: start from none
        assert!(
            selftest::report().is_none(),
            "relation {code:#04x}: a setup that refuses fails the self-test"
        );
        assert_eq!(
            selftest::selftest(),
            Err(NodeFault),
            "relation {code:#04x}: a node fault, not cached"
        );
    }
    ::pqzl::TEST_SETUP_REFUSE.store(0, Relaxed);
    pqzl::drop_ctx();
    assert_eq!(
        selftest::report().expect("after the hook"),
        good,
        "no pin moves"
    );
    assert_eq!(
        selftest::selftest().map(|w| hex(&w)),
        Ok(committed()),
        "cached once it passes"
    );
}
