// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool taxed payment's rules over rows, blobs and records of the tests' own.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#[allow(clippy::duplicate_mod)]
#[path = "../../../tests/common/fake_chain.rs"]
mod fake_chain;

use super::*;
use crate::tax::fit::TaxFitOffer;
use crate::{GasBase, GasLine, GasRows};
use serde_json::json;

fn row(entry: &str, kind: &str, regular: u64, state: u64) -> GasBase {
    GasBase {
        variant: None,
        entry: entry.into(),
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

fn chain() -> GasRows {
    let mut tx = row("transaction", "evm", 0, 0);
    tx.fresh = false;
    (tx.gas, tx.regular) = (0, None);
    tx.per_byte = Some(crate::GasPerByte {
        input: "calldata".into(),
        gas: 64,
        regular: None,
        measured_max: None,
    });
    GasRows {
        base: vec![
            tx,
            row(ENTRY, "pqz.111", 14_000_000, 50_000_000),
            row(ENTRY, "pqz.101", 10_000_000, 36_000_000),
            row(ENTRY, "pqz.envelope", 500_000, 6_000_000),
            row(ENTRY_SECOND, "pqz.111", 14_000_000, 50_000_000),
            row(ENTRY_SECOND, "pqz.101", 10_000_000, 36_000_000),
        ],
        verify: vec![GasLine::default()]
            .into_iter()
            .map(|line| crate::GasVerify {
                signer: 0,
                gas: 0,
                sig_bytes: 0,
                margin: 0,
                per_item: None,
                line,
            })
            .collect(),
    }
}

const FULL: TaxForm = TaxForm {
    opening: true,
    offchain: true,
    hidden_fee: true,
    audited: true,
    envelopes: 0,
    reference: false,
    proof_store: 0,
    auditor_word: false,
    signer: 0,
    public_fee: false,
    credits: 0,
    materialised: false,
    memo: false,
    version: false,
    second: false,
};
const OTHERS: Others = Others {
    step_a: (9_000_000, 20_000_000),
    link: None,
    untaxed_step_b: (8_000_000, 30_000_000),
};
const CAP: Option<u64> = Some(1 << 24);

fn run(f: &TaxForm, o: &Others, cap: Option<u64>, block: u64) -> Result<bool, SdkError> {
    let rows = chain();
    let t = Tables {
        entry: if f.second { ENTRY_SECOND } else { ENTRY },
        // its execution alone (its length is `pool_tax_calldata_is_the_builders`)
        calldata: |_| 0,
        rows: &rows,
        opt_in: &[],
        registry: None,
        tables: &[],
        precompiled: &[],
        verdict: (200_000, 0),
    };
    operation_fits(&t, f, o, cap, block)
}

fn refused(r: Result<bool, SdkError>) -> TaxFit {
    match r {
        Err(SdkError::TxExceedsChainLimit(f)) => *f,
        x => panic!("{x:?}"),
    }
}

#[test]
fn pool_tax_fit_before_step_a() {
    // two chains that differ in their block limit alone
    let f = refused(run(&FULL, &OTHERS, CAP, 60_000_000));
    assert_eq!((f.total_gas, f.block_gas_limit), (64_200_000, 60_000_000));
    assert_eq!(f.fits, [TaxFitOffer::WithoutHiddenFee]);
    assert!(run(&FULL, &OTHERS, CAP, 100_000_000).unwrap());
    // the cap alone
    let f = refused(run(&FULL, &OTHERS, Some(14_000_000), 100_000_000));
    assert_eq!(
        (f.regular_gas, f.regular_cap),
        (14_200_000, Some(14_000_000))
    );
    // the same form without an envelope and with two
    let two = TaxForm {
        envelopes: 2,
        ..FULL
    };
    assert!(run(&FULL, &OTHERS, CAP, 70_000_000).is_ok());
    assert_eq!(
        refused(run(&two, &OTHERS, CAP, 70_000_000)).total_gas,
        77_200_000
    );
    // a form without a row is not guessed: after step A nothing takes the amount back
    let bare = TaxForm {
        audited: false,
        ..FULL
    };
    assert_eq!(
        run(&bare, &OTHERS, CAP, u64::MAX).unwrap_err().code(),
        "GasUnquoted"
    );
}

#[test]
fn pool_tax_fit_link() {
    let with = |link| Others {
        link: Some(link),
        ..OTHERS
    };
    assert!(run(&FULL, &with((5_000_000, 9_000_000)), CAP, 70_000_000).unwrap());
    let f = refused(run(&FULL, &with((5_000_000, 71_000_000)), CAP, 70_000_000));
    assert_eq!((f.total_gas, f.fits.len()), (71_000_000, 0));
    let big = Others {
        step_a: (9_000_000, 71_000_000),
        ..OTHERS
    };
    assert_eq!(
        refused(run(&FULL, &big, CAP, 70_000_000)).total_gas,
        71_000_000
    );
}

#[test]
fn pool_tax_warns_of_the_ways_out() {
    let small = TaxForm {
        hidden_fee: false,
        ..FULL
    };
    let untaxed = |total| Others {
        untaxed_step_b: (8_000_000, total),
        ..OTHERS
    };
    let v = Verifier {
        offchain: true,
        fixed: false,
        admin: [1; 32],
    };
    let none = Verifier {
        offchain: false,
        ..v
    };
    let fits = |t| run(&small, &untaxed(t), CAP, 60_000_000).unwrap();
    assert_eq!(lines(fits(60_000_001), &none, false), [ONLY_TAXED_FITS]);
    let named = lines(fits(60_000_001), &none, true);
    assert_eq!(named, [ONLY_TAXED_FITS_SECOND]);
    assert!(named[0].1.contains("no payout without the second auditor"));
    assert!(lines(fits(60_000_000), &none, true).is_empty());
    assert_eq!(lines(true, &v, false), [VERIFIER_REVOCABLE]);
    assert!(lines(true, &Verifier { fixed: true, ..v }, false).is_empty());
    assert!(lines(
        true,
        &Verifier {
            admin: [0; 32],
            ..v
        },
        false
    )
    .is_empty());
}

/// SAU-0070, the anchor `fee-fit`: a hidden fee beside a second auditor that does not fit is refused with the figures of the public one that
/// does, and by the chain's limit alone where neither does; the form is never changed here.
#[test]
fn pool_tax_fit_second() {
    let named = TaxForm {
        second: true,
        ..FULL
    };
    let small = Others {
        untaxed_step_b: (1, 1),
        step_a: (1, 1),
        ..OTHERS
    };
    assert!(run(&named, &small, CAP, 70_000_000).unwrap());
    match run(&named, &small, CAP, 60_000_000) {
        Err(SdkError::HiddenFeeUnfit(f)) => {
            assert_eq!(f.hidden.total_gas, 64_200_000);
            assert_eq!(f.hidden.fits, [TaxFitOffer::WithoutHiddenFee]);
            let public = (f.public_regular_gas, f.public_total_gas);
            assert_eq!(public, (10_200_000, 46_200_000));
        }
        x => panic!("{x:?}"),
    }
    assert!(refused(run(&named, &small, CAP, 40_000_000))
        .fits
        .is_empty());
    // no row of a payment without one stands in
    let other = TaxForm {
        audited: false,
        ..named
    };
    let e = run(&other, &small, CAP, 70_000_000).unwrap_err();
    assert_eq!(e.code(), "GasUnquoted");
}

/// The length the fit prices is the builder's, for each form and at any proof.
#[test]
fn pool_tax_calldata_is_the_builders() {
    use scaas_ua::facade::pqz::lengths::{ENVELOPE, MLKEM_CT, SEALED, SEALED_REF};
    let z = |on: bool, n: usize| crate::op::hex(&vec![0u8; if on { n } else { 0 }]);
    let (w, zero) = (z(true, 32), z(true, 20));
    let b = json!({"chainUid": w, "token": zero, "nullifier": {"w0": w, "w1": w}, "salt": z(true, 16), "taxAccount": w,
        "feePayee": w, "payeeKeyVersion": "0", "taxKeyVersion": "0", "feeKeyVersion": "0", "taxClass": 0, "taxRateLo": 0,
        "taxFloor": "0", "taxRateHi": 0, "taxCap": "0", "minAmt": "0", "feeRateLo": 0, "feeFloor": "0", "payId": w,
        "openingsHash": w, "relayer": zero, "feeRecipient": w, "validUntilBlock": "0"});
    for n in 0..48u8 {
        let [s, fee, a, reference] = [1, 2, 4, 8].map(|m| n & m != 0);
        let f = TaxForm {
            opening: s,
            offchain: s,
            hidden_fee: fee,
            audited: a,
            reference,
            envelopes: n / 16,
            ..FULL
        };
        let o = |on: bool| json!({"mlkemCt": z(on, MLKEM_CT), "x25519Eph": w, "sealedSeed": z(on, SEALED)});
        let v = |on: bool| z(on, VP);
        let out = json!({"uPay": z(true, PKP), "vNet": v(true), "vTax": v(true), "vNetAuditor": v(a), "vTaxAuditor": v(a),
            "vFee": v(fee), "vFeeAuditor": v(fee && a), "uFee": z(fee, PKP), "openingPayee": o(s), "openingTax": o(s),
            "openingAuditor": o(s && a), "openingFee": o(s && fee), "openingFeeAuditor": o(s && fee && a),
            "envPayee": z(f.envelopes > 0, ENVELOPE), "envPayeeKemVersion": "0", "envTax": z(f.envelopes > 1, ENVELOPE),
            "envTaxKemVersion": "0", "sealedRef": z(reference, SEALED_REF)});
        let named = TaxForm { second: true, ..f };
        for proof in [0, 1, 70_000, MAX_PROOF_PQZL] {
            let (mut b, mut out) = (b.clone(), out.clone());
            b.as_object_mut().unwrap().remove("payId");
            b["secondAuditorKeyVersion"] = "0".into();
            out["vNetSecondAuditor"] = v(true).into();
            out["openingSecondAuditor"] = o(s);
            // the tax leg's group: its own, or the one a hidden fee's leg is in
            out["uTax"] = z(named.apart(), PKP).into();
            out["uFee"] = z(fee && !named.apart(), PKP).into();
            let args = json!({"b": b, "out": out, "proof": z(true, proof), "pqzVerdict": crate::confidential::no_verdict()});
            let e = scaas_ua::wallet::entries::unsigned_entry(
                "PqzPoolPayWithTaxSecondAuditor",
                &[0; 20],
                &args,
            );
            assert_eq!(
                calldata_at(&named, proof),
                e.unwrap().calldata.len(),
                "{named:?} {proof}"
            );
        }
        for proof in [0, 1, 70_000, MAX_PROOF_PQZL] {
            let args = json!({"b": b, "out": out, "proof": z(true, proof), "pqzVerdict": crate::confidential::no_verdict()});
            let e = scaas_ua::wallet::entries::unsigned_entry("PqzPoolPayWithTax", &[0; 20], &args);
            assert_eq!(
                calldata_at(&f, proof),
                e.unwrap().calldata.len(),
                "{f:?} {proof}"
            );
        }
        assert_eq!(calldata(&f), calldata_at(&f, MAX_PROOF_PQZL));
    }
}

fn kept(auditor_epoch: u64, block: u64) -> Kept {
    let w = |b: u8| vec![b; 32];
    serde_json::from_value(serde_json::json!({
        "chain": "local", "token": vec![3u8; 20], "chain_uid": w(1), "registry": vec![4u8; 20],
        "served": "NamedOrDefault", "block": block, "verify_mode": 0, "own_key": false, "opening": false, "payee": w(5),
        "tax_account": w(6), "auditor_mode": 1, "auditor": w(7), "auditor_epoch": auditor_epoch, "proof_store": 0,
        "classes": [], "min_amt": 0, "fee_rate_lo": 0, "fee_floor": 0, "shield_scale": "1", "parties": [], "kems": [],
    }))
    .unwrap()
}

#[test]
fn pool_tax_auditor_replaced_before_landing() {
    assert!(serves(&kept(4, 9), 4).is_ok());
    for landed in [3, 5] {
        let e = serves(&kept(4, 9), landed).unwrap_err();
        assert_eq!(e.code(), "TaxReadUnconfirmed");
    }
    assert!(as_late(&kept(4, 9), 9).is_ok());
    assert!(as_late(&kept(4, 9), 10).is_err());
}

#[test]
fn pool_scan_unknown_spend_event_refused() {
    use SpendEvent::*;
    let all: Vec<_> = (1..=10).map(|e| spend_event(e).unwrap()).collect();
    let built = [Withdraw, Ragequit, StepA, Link, StepB, TaxedStepB];
    let second = [SecondStepA, SecondStepB, SecondMerged, SecondTaxedStepB];
    assert_eq!(all, [&built[..], &second].concat());
    for e in [0, 11, 255] {
        assert_eq!(spend_event(e).unwrap_err().code(), "PoolSpendEventUnknown");
    }
}

const NONE: TaxedBlob = TaxedBlob {
    part: 1,
    pool: true,
    fee_shared: false,
    opening: false,
    auditor_on: true,
    fee_leg: true,
    envelope0: false,
    envelope1: true,
    sealed_ref: false,
    tax_class: 1,
    auditor_epoch: 2,
    auditor_ua: [9; 32],
    other: [0; 20],
};

/// A payout's main blob: the parties 5 (payee), 6 (tax account), 8 (a shared fee's) and the versions given.
fn blob(r: &TaxedBlob, kv: &[u64]) -> Vec<u8> {
    let mut b = vec![0u8; 1 + 16 + PKP];
    for ua in [Some(5), Some(6), r.fee_shared.then_some(8)]
        .into_iter()
        .flatten()
    {
        b.extend(vec![0; 2 * VP]);
        b.extend([ua; 32]);
    }
    b.extend([0; 32 + 44]);
    if r.envelope1 {
        b.extend(vec![0; 1568 + 32 + 80]);
        b.extend(3u64.to_be_bytes());
    }
    b.extend([0; 32]);
    versions(b, kv)
}

fn versions(mut b: Vec<u8>, kv: &[u64]) -> Vec<u8> {
    b.extend(kv.iter().flat_map(|v| v.to_be_bytes()));
    b.extend([[0x4e; 64].as_slice(), &[2]].concat()); // its origin (PFS-0003)
    b.push(kv.len() as u8);
    b
}

/// PFS-0003: a blob of the built layout, which had no origin, and one of a kind nobody writes name no key version.
#[test]
fn a_blob_without_its_origin_names_no_version() {
    let versions = super::super::pages::blob_versions;
    let head = vec![0u8; 1 + 16 + PKP + VP + 32 + VP + 32];
    let of = |origin: &[u8], n: u8| {
        let kv = [7u64, 9].map(u64::to_be_bytes).concat();
        versions(&[&head[..], &kv, origin, &[n]].concat())
    };
    let (balance, pool) = ([&[1; 40][..], &[1]].concat(), [&[1; 64][..], &[2]].concat());
    for origin in [&balance, &pool] {
        assert_eq!(of(origin, 2), Some(vec![7, 9]));
    }
    let other = [&[1; 64][..], &[3]].concat();
    for origin in [&[][..], &other] {
        assert_eq!(of(origin, 2), None);
    }
}

/// The reads follow from the page's bytes alone, whoever scans, and hold every party of both blobs.
#[test]
fn pool_tax_reads_of_a_page() {
    let set = |v: &[(u8, u64)]| {
        v.iter()
            .map(|(b, n)| ([*b; 32], *n))
            .collect::<BTreeSet<_>>()
    };
    let shared = TaxedBlob {
        fee_shared: true,
        ..NONE
    };
    let got = page_reads((&blob(&shared, &[1, 2, 3, 4]), &shared), None).unwrap();
    assert_eq!(got.keys, set(&[(5, 1), (6, 2), (8, 3), (9, 4)]));
    assert_eq!(got.kems, set(&[(6, 3)]));
    // the fee leg in a blob of its own, the auditor at another version there
    let main = TaxedBlob {
        other: [2; 20],
        ..NONE
    };
    let own = TaxedBlob {
        part: 2,
        envelope1: false,
        other: [1; 20],
        ..NONE
    };
    let mut fee = vec![0u8; 1 + PKP + 2 * VP];
    fee.extend([8; 32]);
    let fee = versions(fee, &[7, 6]);
    let code = blob(&main, &[1, 2, 4]);
    let got = page_reads((&code, &main), Some((&fee, &own))).unwrap();
    assert_eq!(got.keys, set(&[(5, 1), (6, 2), (8, 7), (9, 4), (9, 6)]));
    // a fee blob the record names is never left out
    assert_eq!(
        page_reads((&code, &main), None),
        Err(BlobRefusal::Malformed)
    );
}

/// The taxed step B's job names its contract; the same job without it is refused.
#[tokio::test(flavor = "multi_thread")]
async fn the_job_names_its_contract() {
    use scaas_rpc::node::{NodeClient, NodeOutcome};
    let url = fake_chain::serve(fake_chain::fake()).await;
    let node = NodeClient::new(scaas_rpc::NodeList::from_urls(&[url]).unwrap()).unwrap();
    let op = job(&format!("0x{}", "a3".repeat(20)), json!({}));
    assert_eq!(op["contract"], "pqz");
    let r = node.submit_op_at(0, 31337, &op).await.unwrap();
    assert!(matches!(r, NodeOutcome::Queued { .. }), "{r:?}");
    let mut bare = op;
    bare.as_object_mut().unwrap().remove("contract");
    let r = node.submit_op_at(0, 31337, &bare).await.unwrap();
    assert!(
        matches!(&r, NodeOutcome::Refused(scaas_rpc::RpcError::NodeRefused { code, .. }) if code == "ENTRY_AMBIGUOUS"),
        "{r:?}"
    );
}
