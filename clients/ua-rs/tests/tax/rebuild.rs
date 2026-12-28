// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A past taxed statement out of its six inputs (PTX-0034, PTX-0035, R28): equal to the verified one byte for byte, whatever the
//! token's state is now; one wrong input at a time gives another statement, which the proof does not fit. UNAUDITED.
use super::reading::{land, slot_of, Landed, FINAL};
use super::*;
use pqz_chain::pack;
use scaas_ua::facade::pqz::{
    FeeSource, HeaderFrom, KeyAt, LandedFee, LoggedHeader, MainBlob, PendingAt, Predecessor,
    RebuildRefusal, Rebuilt, TaxCall, TaxRebuild,
};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use scaas_ua::pqz3k::{AuditorKeys, Checked, LandingAuditor, LegKeys, Own, TaxCredit, WindowEntry};

/// A wide debit record's words.
fn record(prev: bool, p: u64, dp: u16, mode: u8, shield: u64, version: u64) -> [Word; 2] {
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    if prev {
        a[..20].fill(0xB1);
    }
    a[20..28].copy_from_slice(&p.to_be_bytes());
    a[28..30].copy_from_slice(&dp.to_be_bytes());
    (a[30], a[31]) = (mode, 3);
    b[..8].copy_from_slice(&shield.to_be_bytes());
    b[8..16].copy_from_slice(&version.to_be_bytes());
    [a, b]
}
/// The call of the payment, every word of it the test's own terms.
fn call<'a>(l: &'a Landed, beneficiary_ua: Word, binding: Word) -> TaxCall<'a> {
    let t = terms();
    TaxCall {
        beneficiary_ua,
        valid_until_block: 5000,
        binding,
        mode: Mode::Hash,
        sealed_memo: &l.memo,
        tax: t.classes[0].words,
        min_amt: t.min_amt,
        fee_rate_lo: t.fee_rate_lo,
        fee_floor: t.fee_floor,
    }
}
/// The keys of `read()`'s parties at version 1 and the sender's at `version`.
type Keys = Vec<(Word, u64, Vec<u8>)>;
fn keys(r: &BuildRead, from: Word, version: u64, pk: Vec<u8>) -> Keys {
    let mut k: Keys = r
        .parties
        .iter()
        .map(|p| (p.ua, 1, p.key.clone().unwrap()))
        .collect();
    k.push((from, version, pk));
    k
}
fn at(k: &Keys) -> Vec<KeyAt<'_>> {
    k.iter()
        .map(|(ua, version, pk)| KeyAt {
            ua: *ua,
            version: *version,
            pk,
        })
        .collect()
}
fn terms_of(counter: u64, p_last: u64, beneficiary_ua: Word, binding: Word) -> DebitTerms {
    DebitTerms {
        chain_id: CHAIN_ID,
        registry: REG,
        send_counter: counter,
        p_last,
        beneficiary_ua,
        confidential_fee: 2,
        verifier_fee: 7,
        valid_until_block: 5000,
        envelope_binding: binding,
    }
}
fn first(amount: u64) -> Debit<'static> {
    Debit {
        token: TOKEN,
        last_debit: 0,
        own: None,
        window: &[],
        shield_in: amount,
    }
}
fn prove(h: &PqzKeyHandle, d: &Debit, t: &DebitTerms, r: &BuildRead, p: &TaxPayment) -> ProvenTax {
    h.prove_tax_payment(d, t, r, p, Mode::Hash, &mut KeyCache::default())
        .unwrap()
}
fn sealed_payment() -> TaxPayment {
    TaxPayment {
        reference: sealed(SealTo::PaymentGroup),
        ..payment()
    }
}
/// The first debit of an account on an offchain token, from everything a reader finds.
fn rebuild_first<'a>(
    l: &'a Landed,
    from_ua: Word,
    keys: &'a [KeyAt<'a>],
    header: HeaderFrom<'a>,
    mode: u8,
) -> TaxRebuild<'a> {
    TaxRebuild {
        chain_id: CHAIN_ID,
        chain_uid: UID,
        registry: REG,
        token: TOKEN,
        offchain: true,
        from_ua,
        send_counter: 0,
        header,
        record: record(false, 0, 0, mode, 5000, 0),
        predecessor: None,
        window: &[],
        keys,
        main: (&l.main, &l.rec),
        fee: Some((&l.fee, &l.fee_rec)),
    }
}
/// The rebuilt statement is `p`'s and the proof is of it.
fn same(r: Result<Rebuilt, RebuildRefusal>, p: &ProvenTax, source: FeeSource) {
    let r = r.unwrap();
    let off = r.stmt().chunks(32).zip(p.stmt().chunks(32));
    let off: Vec<_> = off.enumerate().filter(|(_, (a, b))| a != b).collect();
    let off: Vec<_> = off.iter().map(|x| x.0).collect();
    assert!(
        r.stmt() == p.stmt(),
        "the verified statement: words {off:?}"
    );
    assert_eq!((r.source(), r.proves(p.proof())), (source, Ok(true)));
}
/// Another statement: the proof does not fit it.
fn another(what: &str, r: &TaxRebuild, p: &ProvenTax) {
    let r = r.build().unwrap_or_else(|e| panic!("{what}: {e:?}"));
    assert!(r.stmt() != p.stmt(), "{what}");
    assert_ne!(r.proves(p.proof()), Ok(true), "{what}");
}

/// Under `LOG`, after the class, `minAmt`, the floors and the auditor changed and with no calldata: the logged 1,024 bytes hold
/// the words of the landing. A log of 640 bytes leaves the reader without them; the op tag tells the two lengths.
#[test]
fn tax_statement_from_log_after_terms_changed() {
    let b = buyer(1);
    let (h, r) = (b.handle(SHARED), read(SHARED));
    let t = terms_of(0, 0, [0xBE; 32], [0; 32]);
    let p = prove(&h, &first(5000), &t, &r, &sealed_payment());
    let l = land(&p, [1; 4]);
    let logged = &p.stmt()[..HEADER_BYTES + TAX_BLOCK_BYTES];
    assert_eq!(logged.len(), 1024);
    let mut k = keys(&r, b.ua, 0, h.pk());
    k.push(([0x7E; 32], 1, vec![1; st::PK_BYTES])); // the auditor now
    let k = at(&k);
    let of = |header| rebuild_first(&l, b.ua, &k, HeaderFrom::Log(header), 1).build();
    same(of(logged), &p, FeeSource::Log);
    assert_eq!(of(&logged[..HEADER_BYTES]), Err(RebuildRefusal::Header));
    assert_eq!(of(&logged[..1023]), Err(RebuildRefusal::Header));
    // the words in force now in place of the logged ones
    let mut now = logged.to_vec();
    now[HEADER_BYTES + 32 * 7 + 30] ^= 1;
    another(
        "minAmt of today",
        &rebuild_first(&l, b.ua, &k, HeaderFrom::Log(&now), 1),
        &p,
    );
    // a log of another debit, or of another payment's blobs
    for i in [H_SALT, st::H_SEND_COUNTER, 20, 21, 22, 30, 31] {
        let mut x = logged.to_vec();
        x[32 * i + 31] ^= 1;
        assert_eq!(of(x.leak()), Err(RebuildRefusal::Header), "{i}");
    }
    // the two lengths of a log
    let taxed = LoggedHeader::parse(logged).unwrap();
    assert_eq!(taxed.block, Some(parse_tax(p.stmt()).unwrap().block));
    let mut op1 = logged.to_vec();
    op1[..32].copy_from_slice(&st::Form::Transfer.op_tag());
    assert_eq!(LoggedHeader::parse(&op1), None);
    let debit = LoggedHeader::parse(&op1[..640]).unwrap();
    assert_eq!((debit.block, debit.header[1]), (None, taxed.header[1]));
}

/// One sender on an opening token, two taxed debits, the second over a window of two credits, one of them marked skipped, with a
/// shielded amount; then its key moves on. Each statement comes back from the inputs alone, and each wrong input gives another.
#[test]
fn tax_statement_rebuild_chain() {
    let b = buyer(1);
    let (h, r) = (b.handle(SHARED), read(SHARED));
    let direct = |counter, p_last| terms_of(counter, p_last, [0; 32], [0; 32]);
    let p0 = prove(&h, &first(5000), &direct(0, 0), &r, &sealed_payment());
    let l0 = land(&p0, [1; 4]);

    // two credits to the sender, as the payee of another's payments
    let other =
        PqzKeyHandle::vectors_from_secrets(&[0x51; 32], &[0x51; 96], &scope(SHARED, [0x51; 32], 0))
            .unwrap();
    let mut to_us = r.clone();
    to_us.parties[0].ua = b.ua;
    (to_us.parties[0].key, to_us.parties[0].open_kem) = (Some(h.pk()), Some(h.open_kem_pk()));
    to_us.parties[0].record.as_mut().unwrap().version = 0;
    let credits = [0, 1].map(|c| {
        let pay = TaxPayment {
            payee: b.ua,
            ..payment()
        };
        let t = terms_of(c, 0, [0; 32], [0; 32]);
        let p = match c {
            0 => prove(&other, &first(5000), &t, &to_us, &pay),
            // its predecessor is no input of the credit: any first debit of the payer's gives one
            _ => prove(
                &other,
                &first(6000),
                &terms_of(0, 0, [1; 32], [0; 32]),
                &to_us,
                &pay,
            ),
        };
        land(&p, [0, 1, 1, 1])
    });
    let good = slot_of(0, 2);
    let mut marked = good;
    marked[24] |= 0x80;
    let party = |i: usize| {
        let p = &r.parties[i];
        (p.key.clone().unwrap(), p.open_kem.clone().unwrap())
    };
    let (tax, aud) = (party(1), party(3));
    let c = h
        .check_tax(&TaxCredit {
            token: TOKEN,
            index: 0,
            slot: good,
            code: &credits[0].main,
            record: &credits[0].rec,
            other: Some(LegKeys {
                pk: &tax.0,
                kem_pk: &tax.1,
            }),
            auditor: Some(LandingAuditor {
                version: 1,
                keys: AuditorKeys {
                    ua: AUD,
                    pk: &aud.0,
                    kem_pk: &aud.1,
                },
            }),
            reads: FINAL,
        })
        .unwrap();
    let Checked::Accepted(accepted, 1000) = &c.outcome else {
        panic!("the credit")
    };
    let entry = |index: u64, slot, accepted| WindowEntry {
        token: TOKEN,
        index,
        slot,
        code: Some(&credits[index as usize].main),
        accepted,
    };
    let window = [entry(0, good, Some(accepted)), entry(1, marked, None)];
    let m0 = MainBlob::parse(&l0.main, &l0.rec).unwrap();
    let d1 = Debit {
        token: TOKEN,
        last_debit: 1,
        own: Some(Own {
            pu: m0.pu_f.unwrap(),
            pvf: m0.pv_f.unwrap(),
            own_tag: m0.tail.own_tag,
            by_proof: None,
        }),
        window: &window,
        shield_in: 40,
    };
    let p1 = prove(&h, &d1, &direct(1, 0), &r, &sealed_payment());
    assert!(valid(&p1));
    let l1 = land(&p1, [1; 4]);

    let now = b.w.pqz_scoped_key(&scope(SHARED, b.ua, 1)).unwrap();
    let mut k = keys(&r, b.ua, 0, h.pk());
    k.push((b.ua, 1, now.pk()));
    let k = at(&k);
    let event = |l| {
        let fee = LandedFee::Event {
            fee: 7,
            beneficiary: [0; 32],
            confidential_fee: 2,
        };
        HeaderFrom::Call(call(l, [0; 32], [0; 32]), fee)
    };
    let r0 = rebuild_first(&l0, b.ua, &k, event(&l0), 0);
    same(r0.build(), &p0, FeeSource::Event);

    let pending = |index: u64, slot| PendingAt {
        index,
        slot,
        code: Some(&credits[index as usize].main[..]),
    };
    let state = [
        pending(0, good),
        PendingAt {
            code: None, // a marked entry adds nothing, so nothing of it is read
            ..pending(1, marked)
        },
    ];
    let base = TaxRebuild {
        send_counter: 1,
        record: record(true, 2, 2, 0, 40, 0),
        predecessor: Some(Predecessor {
            code: &l0.main,
            record: Some(&l0.rec),
        }),
        window: &state,
        main: (&l1.main, &l1.rec),
        fee: Some((&l1.fee, &l1.fee_rec)),
        ..rebuild_first(&l1, b.ua, &k, event(&l1), 0)
    };
    same(base.build(), &p1, FeeSource::Event);

    // one input wrong at a time
    let empty = TaxRebuild {
        record: record(true, 2, 0, 0, 40, 0),
        window: &[],
        ..base
    };
    another("the window taken empty", &empty, &p1);
    let unmarked = [pending(0, good), pending(1, good)];
    let x = TaxRebuild {
        window: &unmarked,
        ..base
    };
    another("the skip mark ignored", &x, &p1);
    let x = TaxRebuild {
        record: record(true, 2, 2, 0, 0, 0),
        ..base
    };
    another("shieldIn left out", &x, &p1);
    // `u_f` of the predecessor's blob replaced by its `u_pay`
    let mut u_pay = l0.main.clone();
    let from = l0.main.len() - (1 + 41 + 24 + 32) - 3 * pqz_ffi::opening::OPENING - VP - PKP;
    assert_eq!(&l0.main[from..from + PKP], m0.pu_f.unwrap());
    u_pay[from..from + PKP].copy_from_slice(m0.pu_pay);
    let x = TaxRebuild {
        predecessor: Some(Predecessor {
            code: &u_pay,
            record: Some(&l0.rec),
        }),
        ..base
    };
    another("the predecessor's u_pay for its u_f", &x, &p1);
    let x = TaxRebuild {
        record: record(true, 2, 2, 0, 40, 1),
        ..base
    };
    another("the sender's current key", &x, &p1);

    // inputs that do not fit the record or are not there rebuild nothing
    let refused = |e, x: TaxRebuild| assert_eq!(x.build().unwrap_err(), e);
    refused(
        RebuildRefusal::Record,
        TaxRebuild {
            window: &state[..1],
            ..base
        },
    );
    refused(
        RebuildRefusal::Record,
        TaxRebuild {
            predecessor: None,
            ..base
        },
    );
    let no_code = [
        PendingAt {
            code: None,
            ..state[0]
        },
        state[1],
    ];
    refused(
        RebuildRefusal::Window,
        TaxRebuild {
            window: &no_code,
            ..base
        },
    );
    // the predecessor read without its record: its tail is not where an op 1's is
    refused(
        RebuildRefusal::Window,
        TaxRebuild {
            predecessor: Some(Predecessor {
                code: &l0.main,
                record: None,
            }),
            ..base
        },
    );
    refused(
        RebuildRefusal::Key,
        TaxRebuild {
            keys: &k[1..],
            ..base
        },
    );
    let e = TaxRebuild { fee: None, ..base }.build().unwrap_err();
    assert_eq!(e.name(), "TAX_BLOB_MALFORMED");
    // the blob of the payer's debit before this one, or after it
    let mut moved = l1.main.clone();
    let counter = moved.len() - 3;
    moved[counter] ^= 1;
    let moved = TaxRebuild {
        main: (&moved, &l1.rec),
        ..base
    };
    assert_eq!(moved.build().unwrap_err().name(), "TAX_BLOB_ORIGIN");
    let swapped = TaxRebuild {
        main: (&l1.fee, &l1.fee_rec),
        ..base
    };
    assert_eq!(swapped.build().unwrap_err().name(), "TAX_FEE_BLOB");
}

/// The same on a token without the opening, verified by the precompile: the predecessor's `u` is its `u_pay`, the first debit's
/// window a public credit.
#[test]
fn tax_statement_rebuild_chain_without_the_opening() {
    let b = buyer(5000);
    let r = read(TokenKeyClass::Registry);
    // a raw debit takes the envelope word itself: the relayed binding folded with the mode
    let binding = [0x44; 32];
    let envelope = bind_mode(&binding, Mode::Hash, Verification::Precompile);
    let raw = merge(b.debit(7), json!({"envelopeBinding": hx(&envelope)}));
    let c = &mut KeyCache::default();
    let p0 =
        b.k.prove_tax_payment(raw.to_string().as_bytes(), &r, &payment(), Mode::Hash, c)
            .unwrap();
    let l0 = land(&p0, [1; 4]);
    let k = keys(&r, b.ua, 0, b.k.pk());
    let k = at(&k);
    // the model's chain pays a public fee of 7 to a beneficiary
    let fee = LandedFee::State {
        fee: 7,
        verifier_fee: 0,
    };
    let word = |i| u64::from_be_bytes(word(p0.stmt(), i)[24..].try_into().unwrap());
    let from = |l| TaxCall {
        valid_until_block: word(st::H_VALID_UNTIL),
        binding,
        ..call(l, [0xBE; 32], [0; 32])
    };
    let mut trivial = [0u8; 32];
    trivial[12..20].copy_from_slice(&5000u64.to_be_bytes());
    trivial[31] = 9;
    let window = [PendingAt {
        index: 0,
        slot: trivial,
        code: None,
    }];
    let base = TaxRebuild {
        offchain: false,
        record: record(false, 1, 1, 2, 0, 0),
        window: &window,
        ..rebuild_first(&l0, b.ua, &k, HeaderFrom::Call(from(&l0), fee), 2)
    };
    same(base.build(), &p0, FeeSource::State);

    let t = parse_tax(p0.stmt()).unwrap();
    let mut raw = raw;
    let raw = {
        // the second debit over what the first left, its `T` that ciphertext itself
        let mut v = json!({"proofSystemId": hx(&PQZL_ID), "memoHash": hx(&[0; 32]),
            "T": hx(&[t.u_pay, t.v_f].concat()), "chainId": CHAIN_ID, "fee": 7, "sendCounter": 1,
            "p": 1, "shieldIn": 0, "fromUA": hx(&b.ua), "beneficiaryUA": hx(&[0xBE; 32]),
            "chainUid": hx(&UID), "token": hx(&TOKEN), "registry": hx(&REG)});
        for k in ["validUntilBlock", "envelopeBinding"] {
            v[k] = raw[k].take();
        }
        v
    };
    let draw = Draw::vectors([7; 32], None, None, None);
    let p1 =
        b.k.vectors_prove_tax(
            raw.to_string().as_bytes(),
            &r,
            &payment(),
            Mode::Hash,
            c,
            &draw,
        )
        .unwrap();
    let l1 = land(&p1, [1; 4]);
    let base = TaxRebuild {
        offchain: false,
        send_counter: 1,
        record: record(true, 1, 0, 2, 0, 0),
        predecessor: Some(Predecessor {
            code: &l0.main,
            record: Some(&l0.rec),
        }),
        ..rebuild_first(&l1, b.ua, &k, HeaderFrom::Call(from(&l1), fee), 2)
    };
    same(base.build(), &p1, FeeSource::State);
    let u_fee = pack(t.u_fee.unwrap());
    let mut wrong = l0.main.clone();
    wrong[17..17 + PKP].copy_from_slice(&u_fee);
    let x = TaxRebuild {
        predecessor: Some(Predecessor {
            code: &wrong,
            record: Some(&l0.rec),
        }),
        ..base
    };
    another("another u of the predecessor", &x, &p1);
}
/// `NONE` on an offchain token at a verifier fee of 7, then `setVerifierFee(2)`: a direct payment with a beneficiary and a
/// relayed one without come back from their receipts' `fee`; the fee in force now gives another statement.
#[test]
fn tax_statement_rebuild_none_after_fee_change() {
    let b = buyer(1);
    let (h, r) = (b.handle(SHARED), read(SHARED));
    let k = keys(&r, b.ua, 0, h.pk());
    let k = at(&k);
    for (beneficiary, binding, fee) in [([0xBE; 32], [0; 32], 9), ([0; 32], [0x44; 32], 7)] {
        let t = terms_of(0, 0, beneficiary, binding);
        let p = prove(&h, &first(5000), &t, &r, &payment());
        let l = land(&p, [1; 4]);
        let of = |mode, landed| {
            let c = call(&l, beneficiary, binding);
            rebuild_first(&l, b.ua, &k, HeaderFrom::Call(c, landed), mode)
        };
        let event = |fee, beneficiary| LandedFee::Event {
            fee,
            beneficiary,
            confidential_fee: 2,
        };
        same(of(0, event(fee, beneficiary)).build(), &p, FeeSource::Event);
        let state = |fee, verifier_fee| LandedFee::State { fee, verifier_fee };
        same(of(2, state(fee, 7)).build(), &p, FeeSource::State);
        another(
            "the fee in force now",
            &of(0, event(fee - 5, beneficiary)),
            &p,
        );
        if binding == [0; 32] {
            // the direct form folds the verifier fee in: `verifierFee = fee` is not it with a beneficiary
            another("verifierFee = fee", &of(2, state(fee, fee)), &p);
        }
        let e = of(0, event(fee, [1; 32])).build();
        assert_eq!(e, Err(RebuildRefusal::Call), "another payment's event");
        if beneficiary != [0; 32] {
            let e = of(0, event(1, beneficiary)).build();
            assert_eq!(e, Err(RebuildRefusal::Call), "a fee below the relayer's");
        }
    }
}

/// R28: the debit record's mode names the source and the answer repeats it; a source of another mode is refused, whatever the
/// token's mode is now; under mode 0 without a receipt nothing is rebuilt, and the answer says why.
#[test]
fn tax_rebuild_fee_source() {
    let b = buyer(1);
    let (h, r) = (b.handle(SHARED), read(SHARED));
    let t = terms_of(0, 0, [0; 32], [0; 32]);
    let p = prove(&h, &first(5000), &t, &r, &payment());
    let l = land(&p, [1; 4]);
    let k = keys(&r, b.ua, 0, h.pk());
    let k = at(&k);
    let c = call(&l, [0; 32], [0; 32]);
    let sources = [
        (
            FeeSource::Event,
            HeaderFrom::Call(
                c,
                LandedFee::Event {
                    fee: 7,
                    beneficiary: [0; 32],
                    confidential_fee: 2,
                },
            ),
        ),
        (
            FeeSource::Log,
            HeaderFrom::Log(&p.stmt()[..HEADER_BYTES + TAX_BLOCK_BYTES]),
        ),
        (
            FeeSource::State,
            HeaderFrom::Call(
                c,
                LandedFee::State {
                    fee: 7,
                    verifier_fee: 7,
                },
            ),
        ),
    ];
    for mode in 0..3u8 {
        for (i, (source, header)) in sources.iter().enumerate() {
            let x = rebuild_first(&l, b.ua, &k, *header, mode).build();
            if i == usize::from(mode) {
                same(x, &p, *source);
            } else {
                assert_eq!(x, Err(RebuildRefusal::Source), "{mode}: {source:?}");
            }
        }
    }
    let names = sources.map(|(s, _)| s.name());
    assert_eq!(names, ["event", "log", "state"]);
    let none = HeaderFrom::Call(c, LandedFee::Unavailable);
    let e = rebuild_first(&l, b.ua, &k, none, 0).build().unwrap_err();
    assert_eq!(e, RebuildRefusal::NoReceipt);
    assert_eq!(e.name(), "TAX_REBUILD_NO_RECEIPT");
    for x in [
        TaxCall {
            sealed_memo: &l.memo[1..],
            ..c
        },
        TaxCall {
            mode: Mode::Bundle,
            ..c
        },
    ] {
        let header = HeaderFrom::Call(
            x,
            LandedFee::Event {
                fee: 7,
                beneficiary: [0; 32],
                confidential_fee: 2,
            },
        );
        let e = rebuild_first(&l, b.ua, &k, header, 0).build();
        assert_eq!(e, Err(RebuildRefusal::Call));
    }
}
