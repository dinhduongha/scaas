// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PTX-0041 over rows of the tests' own (the reference table's are in `op::gas`).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
use super::*;
use crate::{GasBase, GasLine, GasRows, GasVerify, SdkError};

const FNDSA512: u16 = 0x0132;
const MLDSA87: u16 = 0x0134;

fn base(kind: &str, regular: u64, state: u64) -> GasBase {
    GasBase {
        variant: None,
        entry: ENTRY.into(),
        kind: kind.into(),
        fresh: true,
        gas: regular + state,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        per_item_also: None,
        regular: Some(regular),
    }
}

fn verify(signer: u16, gas: u64) -> GasVerify {
    GasVerify {
        signer,
        gas,
        sig_bytes: 0,
        margin: 0,
        per_item: None,
        line: GasLine::default(),
    }
}

/// Form `(1,1,1)` 12 M regular and 40 M state; its sealed reference 1 M of each; the other parts small.
fn chain() -> GasRows {
    let mut tx = base("evm", 0, 0);
    tx.entry = "transaction".into();
    tx.fresh = false;
    // the parts' own sums below: a transaction of no cost and no calldata (its own test is `tax_fit_is_a_transactions`)
    (tx.gas, tx.regular) = (0, None);
    tx.per_byte = Some(crate::GasPerByte {
        input: "calldata".into(),
        gas: 64,
        regular: None,
        measured_max: None,
    });
    let rows = vec![
        tx,
        base("pqz.111", 12_000_000, 48_000_000),
        base("pqz.101", 9_000_000, 30_000_000),
        base("pqz.000", 6_000_000, 20_000_000),
        base("pqz.reference", 1_000_000, 1_000_000),
        base("pqz.envelope", 500_000, 3_000_000),
        base("pqz.log", 2_000_000, 0),
        base("pqz.epoch", 0, 200_000),
        base("pqz.credit", 300_000, 0),
        base("pqz.materialised", 700_000, 0),
    ];
    GasRows {
        base: rows,
        verify: vec![
            verify(0, 0),
            verify(FNDSA512, 1_000_000),
            verify(MLDSA87, 3_000_000),
        ],
    }
}

const FULL: TaxForm = TaxForm {
    second: false,
    opening: true,
    offchain: true,
    hidden_fee: true,
    audited: true,
    envelopes: 0,
    reference: true,
    proof_store: 0,
    auditor_word: false,
    signer: 0,
    credits: 0,
    materialised: false,
    memo: false,
    version: false,
    public_fee: false,
};

fn run(p: &GasRows, f: &TaxForm, cap: Option<u64>, block: u64) -> Result<(), SdkError> {
    let t = Tables {
        entry: ENTRY,
        calldata: |_| 0,
        rows: p,
        opt_in: &[],
        registry: None,
        tables: &[],
        precompiled: &[FNDSA512, MLDSA87],
        verdict: (0, 0),
    };
    fits(&t, f, cap, block)
}

fn refused(r: Result<(), SdkError>) -> TaxFit {
    match r {
        Err(SdkError::TxExceedsChainLimit(f)) => *f,
        x => panic!("{x:?}"),
    }
}

/// The same payment on two chains that differ only in their block gas limit.
#[test]
fn tax_fit_two_limits() {
    let p = chain();
    let cap = Some(1 << 24);
    let r = run(&p, &FULL, cap, 60_000_000);
    assert_eq!(r.as_ref().unwrap_err().code(), "TX_EXCEEDS_CHAIN_LIMIT");
    let f = refused(r);
    assert_eq!((f.regular_gas, f.total_gas), (13_000_000, 62_000_000));
    assert_eq!((f.regular_cap, f.block_gas_limit), (cap, 60_000_000));
    // 60 M without the reference: exactly the limit, so it fits
    assert_eq!(
        f.fits,
        [TaxFitOffer::WithoutHiddenFee, TaxFitOffer::WithoutReference]
    );
    assert!(run(&p, &FULL, cap, 100_000_000).is_ok());
    assert!(run(&p, &FULL, cap, 62_000_000).is_ok());
    refused(run(&p, &FULL, cap, 61_999_999));
}

/// The per-transaction cap holds the regular gas alone, and is the chain's.
#[test]
fn tax_fit_cap_read() {
    let p = chain();
    assert_eq!(
        refused(run(&p, &FULL, Some(12_999_999), 100_000_000)).fits,
        [TaxFitOffer::WithoutHiddenFee, TaxFitOffer::WithoutReference]
    );
    assert!(run(&p, &FULL, Some(13_000_000), 100_000_000).is_ok());
    assert!(run(&p, &FULL, None, 100_000_000).is_ok());
    // nothing fits: no offer is invented
    assert!(refused(run(&p, &FULL, Some(1), 100_000_000))
        .fits
        .is_empty());
}

/// Two payments of one form differ by the buyer's kind and by everything else that costs gas.
#[test]
fn tax_fit_signer_at_the_boundary() {
    let p = chain();
    let cap = Some(1 << 24);
    let by = |signer| TaxForm { signer, ..FULL };
    assert!(run(&p, &by(FNDSA512), cap, 64_000_000).is_ok());
    refused(run(&p, &by(MLDSA87), cap, 64_000_000));
    let more = [
        TaxForm {
            proof_store: 1,
            ..FULL
        },
        TaxForm {
            auditor_word: true,
            ..FULL
        },
        TaxForm { credits: 1, ..FULL },
        TaxForm {
            materialised: true,
            ..FULL
        },
    ];
    for f in more {
        refused(run(&p, &f, cap, 62_000_000));
    }
    let two = TaxForm {
        reference: false,
        envelopes: 2,
        ..FULL
    };
    assert_eq!(
        refused(run(&p, &two, cap, 66_000_000)).total_gas,
        67_000_000
    );
}

/// No row of the form: no answer and no refusal. A form row without the row of a part, or of the signer: refused, never guessed.
#[test]
fn tax_fit_missing_rows() {
    let mut p = chain();
    let plain = TaxForm {
        opening: false,
        offchain: false,
        hidden_fee: false,
        audited: true,
        reference: false,
        ..FULL
    };
    assert!(run(&p, &plain, Some(1), 1).is_ok());
    let code = |r: Result<(), SdkError>| r.map_or_else(|e| e.code(), |_| "Ok");
    p.base.retain(|b| b.kind != "pqz.reference");
    assert_eq!(code(run(&p, &FULL, None, u64::MAX)), "GasUnquoted");
    assert_eq!(
        code(run(
            &chain(),
            &TaxForm {
                signer: 0x0133,
                ..FULL
            },
            None,
            u64::MAX
        )),
        "GasUnquoted"
    );
}

/// The one sum the fit and the quote read: the form and each part as often as the payment has it, a public fee's and a derived buyer's
/// additions once each, the coarsest source, and neither a check of the buyer's key nor calldata.
#[test]
fn tax_execution_is_the_form_and_its_parts() {
    use crate::op::gas::GasFrom;
    let mut p = chain();
    let form = p.base.iter_mut().find(|b| b.kind == "pqz.111").unwrap();
    (form.fee_extra, form.ua_extra) = (Some(7), Some(1_100));
    let of = |p: &GasRows, f: &TaxForm| execution(p, &[], &[], ENTRY, f).map(|x| x.map(|x| x.0));
    let f = TaxForm {
        credits: 3,
        envelopes: 2,
        auditor_word: true,
        ..FULL
    };
    let sum = (
        12_000_000 + 3 * 300_000 + 2 * 500_000 + 1_000_000,
        60_000_000 + 900_000 + 7_000_000 + 2_200_000,
    );
    assert_eq!(of(&p, &f).unwrap(), Some(sum));
    let public_fee = TaxForm {
        public_fee: true,
        ..f
    };
    assert_eq!(of(&p, &public_fee).unwrap(), Some((sum.0 + 7, sum.1 + 7)));
    let derived = TaxForm {
        signer: FNDSA512,
        ..f
    };
    assert_eq!(
        of(&p, &derived).unwrap(),
        Some((sum.0 + 1_100, sum.1 + 1_100))
    );
    // no row of the form: no answer; none of a part: `GasUnquoted`; a counted row answers nothing
    let other = TaxForm {
        audited: false,
        ..f
    };
    assert_eq!(of(&p, &other).unwrap(), None);
    let mut q = p.clone();
    q.base.retain(|b| b.kind != "pqz.credit");
    assert!(matches!(of(&q, &f), Err(SdkError::GasUnquoted)));
    // a part another table gives names the sum by that table
    let tables = [crate::GasTable {
        name: "m".into(),
        family: "evm".into(),
        rows: p.clone(),
    }];
    let from = |own: &GasRows| {
        let ((_, total), from) = execution(own, &["m".into()], &tables, ENTRY, &f)
            .unwrap()
            .unwrap();
        (total, from)
    };
    assert_eq!(from(&p), (sum.1, GasFrom::Chain));
    assert_eq!(from(&q), (sum.1, GasFrom::Module("m".into())));
}

/// Every form of the payment: its opening, hidden fee and auditor's copy, its envelopes and reference.
fn forms() -> impl Iterator<Item = TaxForm> {
    let bits = |n: u32| (n & 1 == 1, n & 2 == 2, n & 4 == 4, n & 8 == 8);
    (0..16).flat_map(move |n| {
        let (opening, hidden_fee, audited, reference) = bits(n);
        (0..=2).map(move |envelopes| TaxForm {
            opening,
            offchain: opening,
            hidden_fee,
            audited,
            reference,
            envelopes,
            ..FULL
        })
    })
}

/// The entry's calldata as the builder encodes it, its arguments of the lengths the form gives them.
fn encoded(f: &TaxForm, proof: usize) -> usize {
    use scaas_ua::facade::pqz::lengths::{ENVELOPE, SEALED_REF};
    use scaas_ua::facade::pqz::lengths::{MLKEM_CT, SEALED};
    use scaas_ua::facade::pqz::{pqz_set, V_BYTES};
    use serde_json::json;
    let z = |on: bool, n: usize| crate::op::hex(&vec![0u8; if on { n } else { 0 }]);
    let (s, fee, a) = (f.opening, f.hidden_fee, f.audited);
    let (u, w) = (pqz_set().pk_len, z(true, 32));
    let opening =
        |on: bool| json!({"mlkemCt": z(on, MLKEM_CT), "x25519Eph": w, "sealedSeed": z(on, SEALED)});
    let args = json!({
        "p": "0", "validUntilBlock": "0", "shieldIn": "0", "fromUA": w, "keyVersion": "0", "beneficiaryUA": w,
        "salt": z(true, 16), "ownTag": w, "vFrom": z(true, V_BYTES), "uFrom": z(s, u),
        "sealedMemo": z(true, 2 + 40 * (2 + usize::from(fee))), "payee": w, "taxAccount": w, "feePayee": w,
        "taxClass": "0", "taxRateLo": "0", "taxFloor": "0", "taxRateHi": "0", "taxCap": "0", "minAmt": "0",
        "feeRateLo": "0", "feeFloor": "0", "payId": w,
        "envelopePayee": z(f.envelopes > 0, ENVELOPE), "kemVersionPayee": "0",
        "envelopeTax": z(f.envelopes > 1, ENVELOPE), "kemVersionTax": "0", "sealedRef": z(f.reference, SEALED_REF),
        "uPay": z(true, u), "vNet": z(true, V_BYTES), "vTax": z(true, V_BYTES),
        "vNetAuditor": z(a, V_BYTES), "vTaxAuditor": z(a, V_BYTES),
        "uFee": z(fee, u), "vFee": z(fee, V_BYTES), "vFeeAuditor": z(fee && a, V_BYTES),
        "openingPayee": opening(s), "openingTax": opening(s), "openingAuditor": opening(s && a),
        "openingFeePayee": opening(s && fee), "openingFeeAuditor": opening(s && fee && a),
    });
    let zero = "0x0000000000000000000000000000000000000000";
    let message = json!({
        "from": w, "args": args, "auditorUA": w, "auditorKeyVersion": "0", "auditorCheck": 0, "proof": z(true, proof),
        "accHint": "0x", "batch": "0", "nonce": "0", "validUntil": "0", "mode": 0, "relayer": zero, "fee": "0",
        "feeRecipient": zero,
    });
    let sig = json!({"keyData": "0x", "signature": "0x", "members": []});
    let extra = json!({"pqzAuth": sig, "pqzVerdict": crate::confidential::no_verdict()});
    let mut message = message;
    let mut name = "UAPqzPayWithTax";
    if f.second {
        name = "UAPqzPayWithTaxSecondAuditor";
        // the tax leg's own group, where the set parts it from the payee's and no fee's group holds it (SAU-0024)
        let apart = a && !s && !fee && &*pqz_set().name == "n2048-kmax1024";
        let second = json!({"auditorUA": w, "auditorKeyVersion": "0", "auditorCheck": 0, "secondAuditorUA": w,
            "secondAuditorKeyVersion": "0", "vNetSecondAuditor": z(true, V_BYTES), "uTax": z(apart, u),
            "openingSecondAuditor": opening(s)});
        let m = message.as_object_mut().unwrap();
        for k in ["auditorUA", "auditorKeyVersion", "auditorCheck"] {
            m.remove(k);
        }
        m.insert("second".into(), second);
    }
    let built = scaas_ua::wallet::entries::entry(name, "pqz", &[1; 20], &message, &extra, &sig);
    built.unwrap().calldata.len()
}

/// CLI-SDK-0009, ruling (d) of 2026-12-27: the length the fit prices is the builder's, for each form and at any proof, the longest
/// proof the verifier takes at the fit.
#[test]
fn tax_fit_calldata_is_the_builders() {
    use scaas_ua::facade::pqz::lengths::MAX_PROOF_PQZL;
    let twins = forms().map(|f| TaxForm { second: true, ..f });
    for f in forms().chain(twins) {
        for proof in [0, 1, 70_000, MAX_PROOF_PQZL] {
            assert_eq!(f.calldata_at(proof), encoded(&f, proof), "{f:?} {proof}");
        }
        assert_eq!(f.calldata(), f.calldata_at(MAX_PROOF_PQZL));
    }
}

/// The tests' rows with a transaction's own: its intrinsic gas, 64 a byte of the floor and 16 of the standard side.
fn whole_chain() -> GasRows {
    let mut p = chain();
    p.base[0].gas = 21_000;
    let mut standard = p.base[0].clone();
    standard.entry = "transaction.standard".into();
    standard.per_byte.as_mut().unwrap().gas = 16;
    p.base.push(standard);
    for v in &mut p.verify {
        v.sig_bytes = 100;
    }
    p
}

/// CLI-SDK-0009's Change of 2026-12-27: the fit is of the transaction, its calldata at the longest proof: at its own figures it passes,
/// one gas under either is refused, on each side of the regular figure.
#[test]
fn tax_fit_is_a_transactions() {
    fn t(rows: &GasRows, verdict: (u64, u64)) -> Tables<'_> {
        Tables {
            entry: ENTRY,
            calldata: TaxForm::calldata,
            rows,
            opt_in: &[],
            registry: None,
            tables: &[],
            precompiled: &[FNDSA512, MLDSA87],
            verdict,
        }
    }
    // two checks of the buyer's key and two signatures of 100 bytes: its envelope's and its statement's
    const PAID: TaxForm = TaxForm {
        signer: MLDSA87,
        ..FULL
    };
    let p = whole_chain();
    // and what a token's verifier adds: its signatures' checks and bytes
    let sides = [(false, false), (true, true)];
    let cases = sides.map(|s| [(0, 0), (50_000, 3_309)].map(|v| (s, v)));
    for ((light, by_floor), v) in cases.into_iter().flatten() {
        let mut p = p.clone();
        if light {
            for b in p.base.iter_mut().filter(|b| b.entry == ENTRY) {
                (b.gas, b.regular) = (b.gas - b.regular.unwrap(), Some(0));
            }
        }
        let n = PAID.calldata() as u64 + 2 * 100 + v.1;
        let exec = if light { 0 } else { 13_000_000 } + 2 * 3_000_000 + v.0;
        let state = 49_000_000;
        let (floor, standard) = (21_000 + 64 * n, 21_000 + 16 * n + exec);
        assert_eq!(floor > standard, by_floor);
        let regular = floor.max(standard);
        assert_eq!(
            t(&p, v).cost(&PAID).unwrap(),
            Some((regular, regular + state))
        );
        let at = |cap, block| fits(&t(&p, v), &PAID, Some(cap), block);
        assert!(at(regular, regular + state).is_ok());
        let f = refused(at(regular - 1, regular + state));
        assert_eq!((f.regular_gas, f.regular_cap), (regular, Some(regular - 1)));
        let f = refused(at(regular, regular + state - 1));
        assert_eq!(f.total_gas, regular + state);
    }
}

/// Equal for equal length, fit >= quote otherwise: the fit before the proof is the quote's own figure at the longest proof, and never
/// below the quote of the payment as it was built.
#[test]
fn tax_fit_is_the_quotes_figure() {
    use crate::op::gas::{quoted, with_margin, Calldata, OpGas};
    use scaas_ua::facade::pqz::lengths::MAX_PROOF_PQZL;
    let mut p = whole_chain();
    // the quote reads the entry's one row, by the token's kind: here the form's own
    for f in forms().filter(|f| f.envelopes == 0 && !f.reference) {
        let form = format!(
            "pqz.{}{}{}",
            u8::from(f.opening),
            u8::from(f.hidden_fee),
            u8::from(f.audited)
        );
        for execution in [0, 9_000_000] {
            p.base.retain(|b| b.entry != ENTRY);
            p.base.push(base(&form, execution, 30_000_000));
            let t = Tables {
                entry: ENTRY,
                calldata: TaxForm::calldata,
                rows: &p,
                opt_in: &[],
                registry: None,
                tables: &[],
                precompiled: &[],
                verdict: (0, 0),
            };
            let fit = t.cost(&f).unwrap().unwrap();
            for proof in [MAX_PROOF_PQZL, 60_000] {
                let len = Calldata::Unsigned(f.calldata_at(proof));
                let key = (ENTRY, form.as_str(), 0, true);
                let of = OpGas {
                    statement: crate::op::gas::statement(ENTRY, &form),
                    ..OpGas::PLAIN
                };
                let q = quoted(&p, &[], &[], None, key, len, &of);
                let q = q.unwrap().unwrap();
                assert_eq!(q.gas, with_margin(q.whole));
                if proof == MAX_PROOF_PQZL {
                    assert_eq!((q.regular, q.whole), fit);
                } else {
                    assert!(q.regular < fit.0 && q.whole < fit.1);
                }
            }
        }
    }
}
