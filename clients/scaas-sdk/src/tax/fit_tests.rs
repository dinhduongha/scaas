// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PTX-0041 over rows of the tests' own (the entry is unmeasured until its forge rows exist).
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
    (tx.gas, tx.regular) = (21_000, None);
    tx.per_byte = Some(crate::GasPerByte {
        input: "calldata".into(),
        gas: 64,
    });
    let rows = vec![
        tx,
        base("pqz.111", 12_000_000, 48_000_000),
        base("pqz.101", 9_000_000, 30_000_000),
        base("pqz.000", 6_000_000, 20_000_000),
        base("pqz.reference", 1_000_000, 1_000_000),
        base("pqz.envelope", 500_000, 3_000_000),
        base("pqz.log", 2_000_000, 0),
        base("pqz.fee-slot", 0, 200_000),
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
    opening: true,
    hidden_fee: true,
    audited: true,
    envelopes: 0,
    reference: true,
    proof_store: 0,
    auditor_word: false,
    signer: 0,
    credits: 0,
    materialised: false,
    verdicts: 0,
};

fn run(p: &GasRows, f: &TaxForm, cap: Option<u64>, block: u64) -> Result<(), SdkError> {
    let t = Tables {
        entry: ENTRY,
        rows: p,
        opt_in: &[],
        registry: None,
        tables: &[],
        precompiled: &[FNDSA512, MLDSA87],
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
            proof_store: 2,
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
