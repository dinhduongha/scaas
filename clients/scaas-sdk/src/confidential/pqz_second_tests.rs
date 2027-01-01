// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! SAU-0021, SAU-0040, SAU-0070: what the payer of a PQZ payment is told of its second auditor, and the calldata its fit prices. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
use super::*;

const C: W = [7; 32];

fn told(
    class: TokenKeyClass,
    logged: bool,
    form: Form,
    pay_id: Option<W>,
) -> Vec<(String, String)> {
    let second = Second {
        ua: C,
        version: 4,
        class,
        logged,
    };
    let of = second.told(form, pay_id).into_iter();
    of.map(|f| (f.name, f.value)).collect()
}

fn line<'a>(of: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let name = format!("secondAuditor.{name}");
    of.iter().find(|f| f.0 == name).map(|f| &*f.1)
}

const SHARED: TokenKeyClass = TokenKeyClass::OffchainShared;
const OPENED: TokenKeyClass = TokenKeyClass::OffchainToken { opening: true };
const PLAIN: TokenKeyClass = TokenKeyClass::OffchainToken { opening: false };

/// SAU-0040: who C is, under which version of its key, that it is public, and what it reads: every leg of a transfer, the tax leg on a
/// token with the opening alone.
#[test]
fn every_statement_is_said() {
    use TokenKeyClass::Registry;
    for class in [Registry, SHARED, OPENED, PLAIN] {
        let t = told(class, false, Form::Transfer(1), Some([0; 32]));
        assert_eq!(line(&t, "ua"), Some(&*hex(&C)));
        assert_eq!(line(&t, "keyVersion"), Some("4"));
        assert_eq!(line(&t, "public"), Some(PUBLIC));
        assert_eq!(line(&t, "payId"), Some(NO_REFERENCE));
        assert!(!line(&t, "reads").unwrap().contains("EVERY"));
        let tax = told(class, false, Form::Taxed, None);
        assert_eq!(line(&tax, "payId"), None);
        assert_eq!(
            line(&tax, "reads").unwrap().contains("the TAX"),
            class.opening()
        );
        for steps in [false, true] {
            let of = |taxed| told(class, false, Form::Pool { steps, taxed }, Some([3; 32]));
            let (pool, taxed) = (of(false), of(true));
            assert_eq!(line(&pool, "payId"), Some(&*hex(&[3; 32])));
            assert_eq!(line(&pool, "cost"), Some(POOL_COST));
            assert_eq!(line(&pool, "private"), Some(POOL_PRIVATE));
            assert_eq!(line(&pool, "after"), steps.then_some(AFTER_STEP_A));
            assert!(line(&pool, "reads").unwrap().contains("not who paid"));
            assert_eq!(
                line(&taxed, "reads").unwrap().contains("the TAX"),
                class.opening()
            );
        }
        // a payment from a balance says nothing of the pool
        assert_eq!(line(&t, "cost"), None);
        assert_eq!(line(&t, "after"), None);
    }
    for m in [2, 4, 8] {
        let t = told(Registry, false, Form::Transfer(m), Some([0; 32]));
        assert!(line(&t, "reads").unwrap().contains("EVERY payee"), "{m}");
    }
}

/// The excepted class alone is told that its verifier can read with C's key and that C needs the proof; from whom, by what the token
/// logs, and always from the payer of a pool's payout.
#[test]
fn the_excepted_class_is_told() {
    for class in [TokenKeyClass::Registry, SHARED, OPENED] {
        let t = told(class, true, Form::Transfer(1), None);
        assert_eq!(
            (line(&t, "exposure"), line(&t, "proof")),
            (None, None),
            "{class:?}"
        );
    }
    let pool = Form::Pool {
        steps: true,
        taxed: false,
    };
    for (form, logged, from) in [
        (Form::Transfer(1), false, PROOF_FROM_YOU),
        (Form::Transfer(1), true, PROOF_LOGGED),
        (Form::Taxed, false, PROOF_FROM_YOU),
        (Form::Taxed, true, PROOF_LOGGED),
        (pool, false, PROOF_FROM_YOU),
        (pool, true, PROOF_FROM_YOU),
    ] {
        let t = told(PLAIN, logged, form, None);
        assert_eq!(line(&t, "exposure"), Some(EXPOSED));
        assert_eq!(line(&t, "proof"), Some(from), "{form:?} {logged}");
    }
}

/// The one refusal of a token whose verdicts are its verifier's, and its control.
#[test]
fn a_verdict_with_a_second_auditor_is_refused_by_name() {
    assert!(matches!(
        verdict_form(true),
        Err(SdkError::PoolReleaseUnsupported)
    ));
    assert!(verdict_form(false).is_ok());
}

/// The names of a transfer's gas rows: a token's path and its opening are in them, so that no row stands in for another.
#[test]
fn a_transfers_row_is_named_by_its_token() {
    let of = |opening, offchain| {
        let (legs, audited, commit) = (1, true, false);
        TransferForm {
            legs,
            audited,
            commit,
            opening,
            offchain,
        }
        .variant()
    };
    assert_eq!(of(false, None), "legs-1.audited.inline");
    assert_eq!(of(false, Some(true)), "legs-1.audited.inline.offchain");
    assert_eq!(
        of(false, Some(false)),
        "legs-1.audited.inline.offchain-hash"
    );
    assert_eq!(
        of(true, Some(true)),
        "legs-1.opening.audited.inline.offchain"
    );
}

/// The length the fit prices is the builder's, for each number of payees, with and without the token's auditor, in both modes.
#[test]
fn the_calldata_is_the_builders() {
    for legs in [1, 2, 4, 8] {
        for (audited, commit) in [(false, false), (false, true), (true, false), (true, true)] {
            let f = TransferForm {
                legs,
                audited,
                commit,
                opening: false,
                offchain: None,
            };
            for proof in [0, 1, MAX_PROOF_PQZL] {
                assert_eq!(f.calldata_at(proof), encoded(&f, proof), "{f:?} {proof}");
            }
        }
    }
}

fn encoded(f: &TransferForm, proof: usize) -> usize {
    let z = |on: bool, n: usize| hex(&vec![0u8; if on { n } else { 0 }]);
    let w = z(true, 32);
    let none = json!({"mlkemCt": "0x", "x25519Eph": w, "sealedSeed": "0x"});
    let u = vec![z(true, pqz_set().pk_len); f.groups()];
    let leg = json!({"ua": w, "v": z(true, V_BYTES), "vAuditor": z(f.audited, V_BYTES)});
    let args = json!({
        "p": "0", "validUntilBlock": "0", "shieldIn": "0", "fromUA": w, "keyVersion": "0", "beneficiaryUA": w, "decoyFee": "0",
        "salt": z(true, 16), "ownTag": w, "u": u, "legs": vec![leg; f.legs], "vFrom": z(true, V_BYTES),
        "sealedMemo": z(f.commit, 2 + 40 * f.legs),
    });
    let second = json!({
        "auditorUA": w, "auditorKeyVersion": "0", "auditorCheck": 0, "secondAuditorUA": w, "secondAuditorKeyVersion": "0",
        "vSecondAuditor": vec![z(true, V_BYTES); f.legs], "uFrom": "0x", "openingTo": none, "openingAuditor": none,
        "openingSecondAuditor": none, "payId": w, "recordMode": 0,
    });
    let zero = hex(&[0; 20]);
    let message = json!({
        "from": w, "args": args, "second": second, "proof": z(true, proof), "accHint": "0x", "batch": "0", "nonce": "0",
        "validUntil": "0", "mode": 0, "relayer": zero, "fee": "0", "feeRecipient": zero,
    });
    let sig = json!({"keyData": "0x", "signature": "0x", "members": []});
    let extra = json!({"pqzAuth": sig, "pqzVerdict": no_verdict()});
    let built =
        scaas_ua::wallet::entries::entry(NAME, "pqz", &[1; 20], &message, &extra, &sig).unwrap();
    built.calldata.len()
}
