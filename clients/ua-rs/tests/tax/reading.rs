// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Reading a taxed payment from state (PTX-0016 "Reading", PTX-0022, PTX-0034): the holder check per leg, the reference after it,
//! the auditor of the landing, the sender's own debit after its key moved on. The blobs are laid out here from the built payment,
//! not by the code under test. UNAUDITED.
use super::*;
use pqz_chain::{pack, Ent};
use scaas_ua::facade::pqz::{
    BlobRefusal, FeeBlob, MainBlob, PqzCmd, ReferenceKeys, SentAt, SentTax, TaxedBlob,
};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use scaas_ua::facade::pqz_path;
use scaas_ua::pqz3k::{
    AuditorKeys, Checked, LandingAuditor, LegKeys, Origin, Reads, RollEntry, RollOver, RollShown,
    TaxChecked, TaxCredit, VersionedKeys, WindowEntry, NOT_CHECKED,
};

const OPENING: TokenKeyClass = TokenKeyClass::OffchainToken { opening: true };
pub(super) const FINAL: Reads = Reads {
    block: 90,
    finalized: true,
    strict_majority: true,
};
const PAY_NO: (Word, Word) = ([0x5A; 32], [0x9A; 32]);

/// A landed payment: the codes of its blobs and their records.
pub(super) struct Landed {
    pub main: Vec<u8>,
    pub fee: Vec<u8>,
    pub rec: TaxedBlob,
    pub fee_rec: TaxedBlob,
    /// The memo's sealed bytes.
    pub memo: Vec<u8>,
}
/// PTX-0034's two blobs of `p`, every key at `versions` (the payee's, the tax account's, the fee payee's, the auditor's).
pub(super) fn land(p: &ProvenTax, versions: [u64; 4]) -> Landed {
    let t = parse_tax(p.stmt()).unwrap();
    let aud = t.pk_a.is_some();
    let split = t.u_f.is_some();
    let [k_payee, k_tax, k_fee, k_aud] = versions;
    let kv = |v: &[u64]| {
        let v = &v[..v.len() - usize::from(!aud)];
        let mut b: Vec<u8> = v.iter().flat_map(|x| x.to_be_bytes()).collect();
        // PFS-0003: `fromUA ‖ be8(sendCounter) ‖ 1`
        b.extend(word(p.stmt(), H_FROM));
        b.extend([&word(p.stmt(), H_SEND_COUNTER)[24..], &[1]].concat());
        b.push(v.len() as u8);
        b
    };
    let leg = |i: usize| {
        let mut b = pack(t.v(i));
        if aud {
            b.extend(pack(t.v_a(i).unwrap()));
        }
        b
    };
    let o = p.openings();
    let mut main = vec![0];
    main.extend(&word(p.stmt(), H_SALT)[16..]);
    main.extend(pack(t.u_pay));
    main.extend([leg(0), t.block.payee.to_vec()].concat());
    main.extend([leg(1), t.block.tax_account.to_vec()].concat());
    main.extend(t.block.pay_id);
    for e in p.envelopes() {
        main.extend([&e.bytes[..], &e.kem_version.to_be_bytes()].concat());
    }
    main.extend(p.sealed_ref().unwrap_or_default());
    if let Some(u) = t.u_f {
        main.extend(pack(u));
    }
    main.extend(pack(t.v_f));
    let n = 2 + usize::from(aud);
    if split {
        main.extend(o[..n].concat());
    }
    main.extend(p.own_tag());
    main.extend(kv(&[k_payee, k_tax, k_aud]));
    let mut fee = vec![0];
    if let Some(u) = t.u_fee {
        fee.extend(pack(u));
        fee.extend([leg(2), t.block.fee_payee.to_vec()].concat());
        if split {
            fee.extend(o[n..].concat());
        }
        fee.extend(kv(&[k_fee, k_aud]));
    }
    let has = |role| p.envelopes().iter().any(|e| e.role == role);
    let rec = TaxedBlob {
        part: 1,
        pool: false,
        fee_shared: false,
        opening: split,
        auditor_on: aud,
        fee_leg: t.u_fee.is_some(),
        envelope0: has(0),
        envelope1: has(1),
        sealed_ref: p.sealed_ref().is_some(),
        tax_class: 1,
        auditor_epoch: 1,
        auditor_ua: if aud { AUD } else { [0; 32] },
        other: [0xB2; 20],
    };
    let fee_rec = TaxedBlob {
        part: 2,
        envelope0: false,
        envelope1: false,
        sealed_ref: false,
        other: [0xB1; 20],
        ..rec
    };
    Landed {
        main,
        fee,
        rec,
        fee_rec,
        memo: p.memo()[16..].to_vec(),
    }
}
fn slot(u_off: usize, v_off: usize) -> Word {
    let mut w = [0xB1; 32];
    w[20..22].copy_from_slice(&(u_off as u16).to_be_bytes());
    w[22..24].copy_from_slice(&(v_off as u16).to_be_bytes());
    w[24..].copy_from_slice(&9u64.to_be_bytes());
    w
}

/// The four readers of an opening token's payment, the payee's and the tax account's wallet restored from its words.
struct Readers {
    seller: Wallet,
    /// The payee's UA key, which signs its rollover.
    key: UaKey,
    /// The payee, the tax account, the fee payee, the auditor.
    h: [PqzKeyHandle; 4],
}
fn readers(class: TokenKeyClass) -> Readers {
    let seller = wallet(SELLER);
    let key = seller.ua_key(KIND, 0, 0).unwrap();
    let ua = [ua_of(&key), ua_of(&seller.ua_key(KIND, 0, 1).unwrap())];
    let own = |i: usize| {
        let s = Scope {
            index: i as u32,
            ..scope(class, ua[i], 1)
        };
        seller.pqz_scoped_key(&s).unwrap()
    };
    let of = |ua, b: u8| {
        PqzKeyHandle::vectors_from_secrets(&[b; 32], &[b; 96], &scope(class, ua, 1)).unwrap()
    };
    let h = [own(0), own(1), of(FEE, 0x62), of(AUD, 0x63)];
    Readers { seller, key, h }
}
impl Readers {
    fn ua(&self, i: usize) -> Word {
        [
            ua_of(&self.key),
            ua_of(&self.seller.ua_key(KIND, 0, 1).unwrap()),
            FEE,
            AUD,
        ][i]
    }
    fn read(&self, class: TokenKeyClass) -> BuildRead<'static> {
        let mut r = read(class);
        for (i, p) in r.parties.iter_mut().enumerate() {
            p.ua = self.ua(i);
            (p.key, p.open_kem) = (Some(self.h[i].pk()), Some(self.h[i].open_kem_pk()));
        }
        r.tax_account = Some(self.ua(1));
        r
    }
    fn pay(&self, reference: PayReference) -> TaxPayment {
        TaxPayment {
            payee: self.ua(0),
            reference,
            ..payment()
        }
    }
    /// Reader `leg`'s check of its credit of `l`, as state gives it.
    fn check(&self, l: &Landed, leg: usize, reads: Reads) -> Result<TaxChecked, Refused> {
        self.check_with(l, leg, reads, |_| ())
    }
    fn check_with(
        &self,
        l: &Landed,
        leg: usize,
        reads: Reads,
        change: impl FnOnce(&mut TaxCredit),
    ) -> Result<TaxChecked, Refused> {
        let keys: Vec<_> = self.h.iter().map(|h| (h.pk(), h.open_kem_pk())).collect();
        let copies = 1 + usize::from(l.rec.auditor_on);
        let fee = leg == 2;
        let mut c = TaxCredit {
            token: TOKEN,
            index: 1,
            slot: slot_of(leg, copies),
            code: if fee { &l.fee } else { &l.main },
            record: if fee { &l.fee_rec } else { &l.rec },
            other: (!fee).then(|| VersionedKeys {
                version: 1,
                keys: LegKeys {
                    pk: &keys[1 - leg].0,
                    kem_pk: &keys[1 - leg].1,
                },
            }),
            auditor: l.rec.auditor_on.then(|| LandingAuditor {
                version: 1,
                keys: AuditorKeys {
                    ua: AUD,
                    pk: &keys[3].0,
                    kem_pk: &keys[3].1,
                },
            }),
            reads,
        };
        change(&mut c);
        self.h[leg].check_tax(&c)
    }
}
pub(super) fn slot_of(leg: usize, copies: usize) -> Word {
    match leg {
        0 => slot(16, 16 + PKP),
        1 => slot(16, 48 + PKP + copies * VP),
        _ => slot(0, PKP),
    }
}
fn accepted(c: &TaxChecked) -> Option<u64> {
    match c.outcome {
        Checked::Accepted(_, x) => Some(x),
        Checked::Skip(_) => None,
    }
}
fn reference(c: &TaxChecked) -> Option<(Word, Word)> {
    c.reference.map(|r| (r.salt, r.pay_no))
}
fn opening_payment(class: TokenKeyClass) -> (Readers, PqzKeyHandle, ProvenTax, Landed) {
    let (b, r) = (buyer(1), readers(class));
    let h = b.handle(class);
    let p = pay_opening(
        &h,
        5000,
        &r.read(class),
        &r.pay(sealed(SealTo::PaymentGroup)),
        &mut KeyCache::default(),
    )
    .unwrap();
    let l = land(&p, [1; 4]);
    (r, h, p, l)
}

/// Each reader checks its own leg, on both classes with the opening, with the auditor and without: its amount, the other leg of
/// the group, the reference and the payment's id; no PQZ secret is used. The auditor reads both legs and the reference.
#[test]
fn tax_credit_checked_on_its_own_leg() {
    for class in [SHARED, OPENING] {
        let (r, _, p, l) = opening_payment(class);
        let id = Some(p.shown().pay_id);
        for (leg, n, other, no, id) in [
            (0, 1000, Some(100), Some(PAY_NO), id),
            (1, 100, Some(1000), Some(PAY_NO), id),
            (2, 13, None, None, None),
        ] {
            let c = r.check(&l, leg, FINAL).unwrap();
            assert_eq!((accepted(&c), c.leg), (Some(n), leg as u8));
            assert_eq!((c.other, reference(&c), c.pay_id), (other, no, id));
            assert_eq!(r.h[leg].secret_loads(), 0);
            assert_eq!(format!("{c:?}"), "TaxChecked");
        }
        let keys: Vec<_> = r.h.iter().map(|h| (h.pk(), h.open_kem_pk())).collect();
        let of = |i: usize| VersionedKeys {
            version: 1,
            keys: LegKeys {
                pk: &keys[i].0,
                kem_pk: &keys[i].1,
            },
        };
        let audit = |i: usize, code: &[u8]| r.h[i].audit_tax(&TOKEN, code, &l.rec, &[of(0), of(1)]);
        let a = audit(3, &l.main).unwrap().unwrap();
        assert_eq!(a.legs, [(Some(1000), true), (Some(100), true)]);
        assert_eq!(a.reference.map(|r| (r.salt, r.pay_no)), Some(PAY_NO));
        assert_eq!(audit(0, &l.main).err(), Some(Refused::NotThisHandle));
        // the auditor's own opening does not open: unreadable
        let mut bad = l.main.clone();
        let at = bad.len() - 1 - 41 - 3 * 8 - 32 - 1; // before the origin (PFS-0003)
        bad[at] ^= 1;
        assert_eq!(audit(3, &bad), Ok(None));
        // PTX-0034: and the hidden fee, in its own blob
        let fee = |i: usize, code: &[u8], keys: &[VersionedKeys]| {
            r.h[i].audit_tax(&TOKEN, code, &l.fee_rec, keys)
        };
        let a = fee(3, &l.fee, &[of(2)]).unwrap().unwrap();
        assert_eq!((a.legs, a.reference), (vec![(Some(13), true)], None));
        assert_eq!(fee(2, &l.fee, &[of(2)]).err(), Some(Refused::NotThisHandle));
        let mut bad = l.fee.clone();
        let at = bad.len() - 1 - 41 - 2 * 8 - 1;
        bad[at] ^= 1;
        assert_eq!(fee(3, &bad, &[of(2)]), Ok(None));
        for keys in [&[][..], &[of(2), of(2)]] {
            assert!(matches!(fee(3, &l.fee, keys), Err(Refused::Input(_))));
        }
        assert_eq!(r.h[3].secret_loads(), 0);
    }
    // with the auditor off the tax account's slot moves with the layout
    let r = readers(SHARED);
    let mut read = r.read(SHARED);
    read.auditor = Some(AuditorRead::Off);
    let b = buyer(1);
    let h = b.handle(SHARED);
    let pay = TaxPayment {
        audited: false,
        ..r.pay(PayReference::None)
    };
    let p = pay_opening(&h, 5000, &read, &pay, &mut KeyCache::default()).unwrap();
    let l = land(&p, [1; 4]);
    for (leg, n) in [(0, 1000), (1, 100), (2, 13)] {
        let c = r.check(&l, leg, FINAL).unwrap();
        assert_eq!((accepted(&c), reference(&c)), (Some(n), None));
    }
}

/// A check whose inputs are not this credit's is refused, never a skip; a credit whose own bytes are wrong is a skip with
/// nothing read out of it; another leg's bytes change nothing.
#[test]
fn tax_credit_refused_or_skipped() {
    let (r, _, _, l) = opening_payment(SHARED);
    type Change = fn(&mut TaxCredit);
    let input: [(&str, usize, Change); 11] = [
        ("an op 1 slot for the tax account", 1, |c| {
            c.slot = slot_of(0, 2)
        }),
        ("the tax account's slot for the payee", 0, |c| {
            c.slot = slot_of(1, 2)
        }),
        ("the offsets of a token without auditor", 1, |c| {
            c.slot = slot_of(1, 1)
        }),
        ("a TRIVIAL slot", 0, |c| c.slot = [0; 32]),
        ("no other party", 0, |c| c.other = None),
        ("no auditor", 0, |c| c.auditor = None),
        ("another auditor", 2, |c| {
            c.auditor.as_mut().unwrap().keys.ua[0] ^= 1
        }),
        ("the other party's short key", 0, |c| {
            c.other.as_mut().unwrap().keys.pk = &[0; 8]
        }),
        ("the other party's key out of range", 0, |c| {
            c.other.as_mut().unwrap().keys.pk = &[0xff; st::PK_BYTES]
        }),
        ("the other party's KEM key", 0, |c| {
            c.other.as_mut().unwrap().keys.kem_pk = &[2; 1601]
        }),
        ("the auditor's KEM key", 2, |c| {
            c.auditor.as_mut().unwrap().keys.kem_pk = &[1; 1600]
        }),
    ];
    for (what, leg, f) in input {
        let e = r.check_with(&l, leg, FINAL, f);
        assert!(matches!(e, Err(Refused::Input(_))), "{what}: {e:?}");
    }
    // the record decides the layout: one flag off, another blob's, a token's without the opening
    let with = |f: fn(&mut TaxedBlob)| {
        let mut rec = l.rec;
        f(&mut rec);
        let e = r.check_with(&l, 0, FINAL, |c| {
            c.record = leaked(rec);
        });
        e.unwrap_err()
    };
    assert!(matches!(with(|r| r.part = 0), Refused::Input(_)));
    assert!(matches!(with(|r| r.part = 2), Refused::Input(_)));
    assert!(matches!(with(|r| r.sealed_ref = false), Refused::Input(_)));
    assert!(matches!(with(|r| r.auditor_on = false), Refused::Input(_)));
    assert!(matches!(with(|r| r.envelope0 = true), Refused::Input(_)));
    assert_eq!(with(|r| r.opening = false), Refused::NoOpening);
    // another holder's credit, another version's
    let e = r.h[2].check_tax(&TaxCredit {
        token: TOKEN,
        index: 1,
        slot: slot_of(0, 2),
        code: &l.main,
        record: &l.rec,
        other: Some(VersionedKeys {
            version: 1,
            keys: LegKeys {
                pk: &r.h[1].pk(),
                kem_pk: &r.h[1].open_kem_pk(),
            },
        }),
        auditor: None,
        reads: FINAL,
    });
    assert_eq!(e, Err(Refused::NotThisHandle));

    // the bytes of the legs, from the blob's start: salt, u_pay, then per leg v, v_a and the UA
    let (v_net, v_tax) = (1 + 16 + PKP, 1 + 48 + PKP + 2 * VP);
    let o = l.main.len() - (1 + 24 + 32) - 3 * pqz_ffi::opening::OPENING;
    let flip = |at: usize| {
        let mut x = land_again(&l);
        x.main[at] ^= 1;
        x
    };
    for (what, at) in [
        ("u_pay", 1 + 16 + PKP - 1),
        ("its v", v_net + VP - 1),
        ("the auditor's copy of it", v_net + 2 * VP - 1),
        ("its opening", o + 100),
        (
            "the auditor's opening",
            o + 2 * pqz_ffi::opening::OPENING + 100,
        ),
    ] {
        let c = r.check(&flip(at), 0, FINAL).unwrap();
        assert_eq!(accepted(&c), None, "{what}");
        assert_eq!((c.other, reference(&c)), (None, None), "{what}");
    }
    let c = r.check(&flip(v_tax + VP - 1), 0, FINAL).unwrap();
    assert_eq!((accepted(&c), reference(&c)), (Some(1000), Some(PAY_NO)));
    let c = r
        .check(&flip(o + pqz_ffi::opening::OPENING + 100), 0, FINAL)
        .unwrap();
    assert_eq!((accepted(&c), c.other), (Some(1000), Some(100)));
    assert!(r.h.iter().all(|h| h.secret_loads() == 0));
}
/// A value that outlives the closure it is changed in.
fn leaked<T>(r: T) -> &'static T {
    Box::leak(Box::new(r))
}
fn land_again(l: &Landed) -> Landed {
    Landed {
        main: l.main.clone(),
        fee: l.fee.clone(),
        memo: l.memo.clone(),
        ..*l
    }
}

/// MOK-0006: what cannot tell an honest credit is no skip, since a group's skip can become a mark and the credit is then lost: the
/// auditor's keys of another version than the blob names, and for a group's handle a read of one node or of the head.
#[test]
fn tax_credit_not_checked_is_no_skip() {
    let (r, _, _, l) = opening_payment(SHARED);
    let not = Some(Refused::Input(NOT_CHECKED));
    for leg in 0..3 {
        let x = r.check_with(&l, leg, FINAL, |c| c.auditor.as_mut().unwrap().version = 2);
        assert_eq!(x.err(), not, "{leg}: the auditor's rotated key");
    }
    for leg in 0..2 {
        let x = r.check_with(&l, leg, FINAL, |c| c.other.as_mut().unwrap().version = 2);
        assert_eq!(x.err(), not, "{leg}: the other party's rotated key");
    }
    // nor does an auditor say of a good leg that its recipient cannot read it
    let keys: Vec<_> = r.h.iter().map(|h| (h.pk(), h.open_kem_pk())).collect();
    let of = |i: usize, version| VersionedKeys {
        version,
        keys: LegKeys {
            pk: &keys[i].0,
            kem_pk: &keys[i].1,
        },
    };
    let audit =
        |code: &[u8], rec, keys: &[VersionedKeys]| r.h[3].audit_tax(&TOKEN, code, rec, keys);
    for keys in [[of(0, 2), of(1, 1)], [of(0, 1), of(1, 2)]] {
        assert_eq!(audit(&l.main, &l.rec, &keys).err(), not);
    }
    assert_eq!(audit(&l.fee, &l.fee_rec, &[of(2, 2)]).err(), not);
    // a group's handle over the payee's own keys
    let s = Scope {
        kind: 0x0120,
        ..scope(SHARED, FEE, 1)
    };
    let g = PqzKeyHandle::vectors_from_secrets(&[0x62; 32], &[0x62; 96], &s).unwrap();
    let (pk, kem_pk) = (r.h[3].pk(), r.h[3].open_kem_pk());
    let run = |reads| {
        g.check_tax(&TaxCredit {
            token: TOKEN,
            index: 1,
            slot: slot_of(2, 2),
            code: &l.fee,
            record: &l.fee_rec,
            other: None,
            auditor: Some(LandingAuditor {
                version: 1,
                keys: AuditorKeys {
                    ua: AUD,
                    pk: &pk,
                    kem_pk: &kem_pk,
                },
            }),
            reads,
        })
    };
    assert_eq!(accepted(&run(FINAL).unwrap()), Some(13), "control");
    let head = Reads {
        finalized: false,
        ..FINAL
    };
    let one = Reads {
        strict_majority: false,
        ..FINAL
    };
    assert_eq!((run(head).err(), run(one).err()), (not, not));
}

/// PTX-0016: the outcome of the holder check is final before the reference is read. Equal states but for the reference (good, a
/// flipped tag, another payment's, garbage) give equal outcomes and equal rollovers but for the entry's hash; a bad opening, the
/// control, is a skip and a mark.
#[test]
fn tax_sealedref_failure_same_decisions() {
    let (r, _, p, l) = opening_payment(SHARED);
    let other = opening_payment(SHARED).2;
    let at = l
        .main
        .windows(80)
        .position(|w| w == p.sealed_ref().unwrap())
        .unwrap();
    let with = |s: &[u8]| {
        let mut x = land_again(&l);
        x.main[at..at + 80].copy_from_slice(s);
        x
    };
    let mut tag = p.sealed_ref().unwrap().to_vec();
    tag[79] ^= 1;
    let states = [
        land_again(&l),
        with(&tag),
        with(other.sealed_ref().unwrap()),
        with(&[0x5A; 80]),
    ];
    let slot = slot_of(0, 2);
    let mut slot0 = [0x11u8; 32];
    slot0[..2].fill(0);
    (slot0[9], slot0[7], slot0[6]) = (1, 0, 1);
    let roll = |code: &[u8], outcome: &Checked, marks: &[u64]| {
        let entries = [RollEntry {
            index: 1,
            slot,
            code: Some(code),
            outcome: Some(outcome),
        }];
        let o = RollOver {
            token: TOKEN,
            token_slot0: slot0,
            chain_id: CHAIN_ID,
            roll_seq: 0,
            rolled: 1,
            n: 1,
            marks,
            entries: &entries,
            valid_until_block: 5000,
            reads: FINAL,
        };
        let shown = RollShown {
            n: 1,
            mark_count: marks.len() as u64,
            marks,
        };
        r.h[0].sign_roll_over(&o, &shown, &r.key).map(|_| ())
    };
    let checked = states.each_ref().map(|s| r.check(s, 0, FINAL).unwrap());
    for (i, c) in checked.iter().enumerate() {
        assert_eq!((accepted(c), c.other), (Some(1000), Some(100)), "{i}");
        let want = (i == 0).then_some(PAY_NO);
        assert_eq!(reference(c), want, "{i}: no reference");
        assert_eq!(roll(&states[i].main, &c.outcome, &[]), Ok(()), "{i}");
        // never a mark, and no other state's outcome serves
        let unaccounted = Err(Refused::Unaccounted(1));
        assert_eq!(roll(&states[i].main, &c.outcome, &[1]), unaccounted);
        let next = &checked[(i + 1) % 4].outcome;
        assert_eq!(roll(&states[i].main, next, &[]), unaccounted);
        let t = r.check(&states[i], 1, FINAL).unwrap();
        assert_eq!((accepted(&t), reference(&t)), (Some(100), want), "{i}");
    }
    let mut bad = land_again(&l);
    let o = bad.main.len() - (1 + 24 + 32) - 3 * pqz_ffi::opening::OPENING;
    bad.main[o] ^= 1;
    let c = r.check(&bad, 0, FINAL).unwrap();
    assert_eq!((accepted(&c), reference(&c)), (None, None));
    let unaccounted = Err(Refused::Unaccounted(1));
    assert_eq!(roll(&bad.main, &c.outcome, &[]), unaccounted);
    assert_eq!(roll(&bad.main, &c.outcome, &[1]), Ok(()));
}

/// The credits of a taxed payment are summed by their holders' next debits at their own legs' offsets.
#[test]
fn tax_credits_spent_at_their_own_offsets() {
    let (r, _, _, l) = opening_payment(SHARED);
    for (leg, n) in [(0, 1000), (1, 100), (2, 13)] {
        let c = r.check(&l, leg, FINAL).unwrap();
        let Checked::Accepted(a, _) = &c.outcome else {
            panic!("{leg}: skipped")
        };
        let entry = |slot| WindowEntry {
            token: TOKEN,
            index: 1,
            slot,
            code: Some(if leg == 2 { &l.fee[..] } else { &l.main }),
            accepted: Some(a),
        };
        let open = |slot| {
            let window = [entry(slot)];
            let d = Debit {
                token: TOKEN,
                last_debit: 0,
                own: None,
                window: &window,
                shield_in: 5,
            };
            r.h[leg].open_debit(&d).map(|o| o.balance)
        };
        assert_eq!(open(slot_of(leg, 2)), Ok(n + 5), "{leg}");
        assert!(open(slot_of((leg + 1) % 3, 2)).is_err(), "{leg}: another");
        assert_eq!(r.h[leg].secret_loads(), 1);
    }
}

/// PTX-0016: the payee and the tax account's holder, restored from words and state, open the reference of a payment after the
/// token's auditor was replaced twice: the auditor is the record's. With the token's current one there is no read of it.
#[test]
fn tax_reference_after_auditor_replaced() {
    let (_, _, _, l) = opening_payment(OPENING);
    let r = readers(OPENING);
    let now = PqzKeyHandle::vectors_from_secrets(
        &[0x65; 32],
        &[0x65; 96],
        &scope(OPENING, [0x7E; 32], 1),
    )
    .unwrap();
    let (pk, kem_pk) = (now.pk(), now.open_kem_pk());
    let current = LandingAuditor {
        version: 1,
        keys: AuditorKeys {
            ua: [0x7E; 32],
            pk: leaked(pk),
            kem_pk: leaked(kem_pk),
        },
    };
    for leg in [0, 1] {
        let c = r.check(&l, leg, FINAL).unwrap();
        assert_eq!(reference(&c), Some(PAY_NO));
        // the control reader: refused, and a record that names the current auditor reads no credit at all
        let e = r.check_with(&l, leg, FINAL, |c| c.auditor = Some(current));
        assert!(matches!(e, Err(Refused::Input(_))), "{e:?}");
        let rec = TaxedBlob {
            auditor_ua: current.keys.ua,
            ..l.rec
        };
        let c = r
            .check_with(&l, leg, FINAL, |c| {
                (c.auditor, c.record) = (Some(current), leaked(rec))
            })
            .unwrap();
        assert_eq!((accepted(&c), reference(&c)), (None, None));
    }
}

/// A fee blob ends as an op blob's tail does and is no own debit: refused by name with its record; the main blob of the same
/// payment gives its `ownTag`.
#[test]
fn tail_reader_refuses_fee_blob() {
    let (_, _, p, l) = opening_payment(SHARED);
    let m = MainBlob::parse(&l.main, &l.rec).unwrap();
    assert_eq!(m.tail.own_tag, p.own_tag());
    assert_eq!(m.tail.kv, [1, 1, 1]);
    assert_eq!(m.pay_id, p.shown().pay_id);
    let f = FeeBlob::parse(&l.fee, &l.fee_rec).unwrap();
    assert_eq!((f.fee_payee, &f.kv[..]), (FEE, &[1u64, 1][..]));
    let e = MainBlob::parse(&l.fee, &l.fee_rec).unwrap_err();
    assert_eq!((e, e.name()), (BlobRefusal::FeeBlob, "TAX_FEE_BLOB"));
    assert_eq!(FeeBlob::parse(&l.main, &l.rec), Err(BlobRefusal::MainBlob));
    let none = TaxedBlob { part: 0, ..l.rec };
    assert_eq!(MainBlob::parse(&l.main, &none), Err(BlobRefusal::NotTaxed));
    assert_eq!(FeeBlob::parse(&l.fee, &none), Err(BlobRefusal::NotTaxed));
    // the payment's sender and counter, of each blob (PFS-0003)
    let of = |o: &Origin| o.entry_ref(CHAIN_ID, &UID, &TOKEN);
    let from = word(p.stmt(), H_FROM);
    let own = pqz_path::entry_ref(CHAIN_ID, &UID, &TOKEN, &from, 0);
    assert_eq!([of(&m.tail.origin.unwrap()), of(&f.origin)], [own; 2]);
    // every cut and one byte more
    for n in [0, 1, 16, 17 + PKP, l.main.len() - 1] {
        assert!(MainBlob::parse(&l.main[..n], &l.rec).is_err(), "{n}");
    }
    // the built layout, which had none, another kind, and the pool's on a payment from a balance: by name, whoever reads it
    for (code, rec) in [(&l.main, &l.rec), (&l.fee, &l.fee_rec)] {
        let read = |code: &[u8]| match rec.part {
            1 => MainBlob::parse(code, rec).err(),
            _ => FeeBlob::parse(code, rec).err(),
        };
        let (n, count) = (code.len(), code[code.len() - 1]);
        let with = |origin: &[u8]| [&code[..n - 42], origin, &[count]].concat();
        let pool = [&[0x4e; 64][..], &[2]].concat();
        let other = [&code[n - 42..n - 2], &[3]].concat();
        // none: the last key version, 1, is taken for the kind and the length then refuses it
        let none = read(&with(&[]));
        assert_eq!(none, Some(BlobRefusal::Malformed), "no origin");
        for x in [&pool[..], &other] {
            let e = read(&with(x)).unwrap();
            assert_eq!((e, e.name()), (BlobRefusal::Origin, "TAX_BLOB_ORIGIN"));
        }
        assert_eq!(read(&with(&code[n - 42..n - 1])), None, "the control");
    }
    for (code, rec) in [(&l.main, &l.rec), (&l.fee, &l.fee_rec)] {
        // one byte more after the key versions
        let at = code.len() - 42;
        let long = [&code[..at], &[0], &code[at..]].concat();
        let e = match rec.part {
            1 => MainBlob::parse(&long, rec).err(),
            _ => FeeBlob::parse(&long, rec).err(),
        };
        assert_eq!(e, Some(BlobRefusal::Malformed));
    }
}

/// `auditRead`, `proveDisclose` and `openMemo` on a leg of a taxed payment are NOT BUILT in `ua-rs`: they take an entry's legs from
/// its blob's length, which an op 16 blob's never fits (`payId` stands after the legs; its legs are found by its record, PTX-0034).
/// The entry is sound: its record's reader takes it, and `Argument` here says nothing of the blob. The pointer word is read right
/// (PFS-0011: the numbers of the landing above the address): the control, the same blob without `payId` under the same word, is
/// taken by each of the three, and the payee's leg opens.
#[test]
fn taxed_entry_commands_are_not_built() {
    let (mut b, seller) = (buyer(5000), wallet(SELLER));
    let ua = ua_of(&seller.ua_key(KIND, 0, 0).unwrap());
    let k = seller.pqz_key(0, 0).unwrap();
    let mut r = read(TokenKeyClass::Registry);
    r.parties[0] = PartyRead {
        key: Some(k.pk()),
        ..party(ua, 0x60, 0)
    };
    let of = TaxPayment {
        payee: ua,
        ..payment()
    };
    let p = b.pay(&r, &of).unwrap();
    let l = land(&p, [0; 4]);
    assert_eq!(MainBlob::parse(&l.main, &l.rec).unwrap().payee, ua);
    b.c.register(ua, &k.pk());
    b.c.auditor = Some(AUD);
    let at = 1 + 16 + PKP + 2 * (2 * VP + 32);
    assert_eq!(l.main[at..at + 32], p.shown().pay_id);
    let without = [&l.main[..at], &l.main[at + 32..]].concat();
    let er = pqz_chain::entry_ref(&b.ua, 0);
    let mut words = |main: &[u8]| {
        let (ptr, from) = (b.c.put(main[1..].to_vec()), b.ua);
        let e = Ent {
            ptr,
            from,
            ctr: 0,
            memo: vec![],
        };
        b.c.entries.insert(er, e);
        let mut word = [0u8; 32];
        // the public fee's flag, then the four numbers, the address
        word[3..12].copy_from_slice(&[1, 0, 4, 0, 3, 0, 2, 0, 1]);
        word[12..].copy_from_slice(&ptr);
        merge(b.c.entry(&er, &ua), json!({"entryPtr": hx(&word)}))
    };
    let (taxed, plain) = (words(&l.main), words(&without));
    let leg = json!({"ua": hx(&ua), "leg": 0});
    let mut memo = l.main[1..17].to_vec();
    memo.resize(pqz_ffi::memo::memo_len(2), 0);
    let disclose = json!({"kind": "RECEIVER_X", "registry": hx(&REG)});
    let audit = merge(b.c.auditor_words(2), json!({"ua": hx(&AUD), "leg": 0}));
    for (cmd, more) in [
        ("auditRead", audit),
        ("proveDisclose", merge(leg.clone(), disclose.clone())),
        ("openMemo", json!({"memo": hx(&memo)})),
    ] {
        let of = |v: &Value| {
            let v = merge(v.clone(), more.clone()).to_string();
            PqzCmd::from_json(cmd, v.as_bytes()).map(|_| ())
        };
        assert_eq!(of(&taxed), Err(Error::Argument), "{cmd}: not built");
        assert_eq!(of(&plain), Ok(()), "{cmd}: the control");
    }
    let v = merge(merge(plain, leg), disclose).to_string();
    let got = k.call("proveDisclose", v.as_bytes()).unwrap();
    let got: Value = serde_json::from_str(&got).unwrap();
    assert_eq!(got["amount"], 1000);
}

// ------------------------------------------------------------------------------------------------ the sender

/// A wide debit record's words (`debitRec`) with key version `v`, no predecessor.
fn record_of(v: u64) -> pqz_path::Record {
    let (mut w0, mut w1) = ([0u8; 32], [0u8; 32]);
    (w0[31], w0[30]) = (3, 1);
    w1[8..16].copy_from_slice(&v.to_be_bytes());
    pqz_path::record(&w0, &w1, 0).unwrap()
}
pub(super) fn sent<'a>(l: &'a Landed, from_ua: Word, reference: ReferenceKeys<'a>) -> SentAt<'a> {
    SentAt {
        chain_uid: UID,
        token: TOKEN,
        from_ua,
        send_counter: 0,
        code: &l.main,
        record: &l.rec,
        fee_payee: l
            .rec
            .fee_leg
            .then(|| FeeBlob::parse(&l.fee, &l.fee_rec).unwrap().fee_payee),
        sealed_memo: Some(&l.memo),
        reference,
    }
}
type Sent<'a> = (u64, Option<&'a [u64]>, Option<(Word, Word)>);
fn all_of(s: &SentTax) -> Sent<'_> {
    let r = s.reference.map(|r| (r.salt, r.pay_no));
    (s.balance, s.amounts.as_deref(), r)
}

/// PTX-0034, the sender: a wallet restored from its words finds a debit of a token with the opening and of one without, made
/// under a key version that is no longer current: the version comes from the debit record, `ownTag` verifies under that
/// version's seed, and the balance, the amounts and the reference open. The current version's key is refused before any use.
#[test]
fn tax_restore_after_key_rotation() {
    let amounts: &[u64] = &[1000, 100, 13];
    // S = 1: the reference reopens from the group
    let (r, _, _, l) = opening_payment(OPENING);
    let w = wallet(BUYER);
    let ua = ua_of(&w.ua_key(KIND, 0, 0).unwrap());
    let (pk_payee, pk_tax) = (r.h[0].pk(), r.h[1].pk());
    let keys = ReferenceKeys::Group {
        pk_payee: &pk_payee,
        pk_tax: &pk_tax,
    };
    let at = sent(&l, ua, keys);
    let version = record_of(0).key_version;
    let old = w.pqz_scoped_key(&scope(OPENING, ua, version)).unwrap();
    let new = w.pqz_scoped_key(&scope(OPENING, ua, 1)).unwrap();
    let s = old.read_sent_tax(&at).unwrap();
    assert_eq!(all_of(&s), (5000 - 1118, Some(amounts), Some(PAY_NO)));
    assert_eq!(format!("{s:?}"), "SentTax");
    let argument = Err(Refused::Wallet(Error::Argument));
    assert_eq!(new.read_sent_tax(&at), argument);
    assert_eq!((old.secret_loads(), new.secret_loads()), (1, 0));
    // nothing but its own debit is decrypted: another counter, a changed `v_f`, a tag of another
    let next = SentAt {
        send_counter: 1,
        ..at
    };
    assert_eq!(old.read_sent_tax(&next), argument);
    // the counter is under the tag too: the blob's own origin moved with the request
    let mut moved = land_again(&l);
    let at_counter = l.main.len() - 3;
    moved.main[at_counter] = 1;
    let x = SentAt {
        send_counter: 1,
        ..sent(&moved, ua, keys)
    };
    assert_eq!(old.read_sent_tax(&x), argument);
    let tail = l.main.len() - 1 - 41 - 24;
    for back in [1, 33 + 3 * pqz_ffi::opening::OPENING] {
        let mut x = land_again(&l);
        x.main[tail - back] ^= 1;
        assert_eq!(old.read_sent_tax(&sent(&x, ua, keys)), argument, "{back}");
    }
    let elsewhere = SentAt {
        from_ua: [1; 32],
        ..at
    };
    assert_eq!(old.read_sent_tax(&elsewhere), Err(Refused::NotThisHandle));
    assert_eq!(old.secret_loads(), 1);
    // a wrong key of a party loses the reference, a memo of another debit the amounts, and nothing else
    let swapped = sent(
        &l,
        ua,
        ReferenceKeys::Group {
            pk_payee: &pk_tax,
            pk_tax: &pk_payee,
        },
    );
    let s = old.read_sent_tax(&swapped).unwrap();
    assert_eq!(all_of(&s), (5000 - 1118, Some(amounts), None));
    let memo = vec![0; l.memo.len()];
    let lost = SentAt {
        sealed_memo: Some(&memo),
        ..at
    };
    let s = old.read_sent_tax(&lost).unwrap();
    assert_eq!(all_of(&s), (5000 - 1118, None, Some(PAY_NO)));

    // S = 0, with an envelope: the tail is found from the end
    let b = buyer(5000);
    let (s, t) = (payee(0), payee(1));
    let (read, pay) = envelope_payment(&s, &t);
    let l = land(&b.pay(&read, &pay).unwrap(), [1; 4]);
    let kem = ReferenceKeys::Envelope {
        role: 0,
        kem_pk: &s.kem[0],
    };
    let at = sent(&l, b.ua, kem);
    let w = wallet(BUYER);
    let (old, new) = (
        w.pqz_key_version(0, 0, version).unwrap(),
        w.pqz_key_version(0, 0, 1).unwrap(),
    );
    let got = old.read_sent_tax(&at).unwrap();
    assert_eq!(all_of(&got), (5000 - 1120, Some(amounts), Some(PAY_NO)));
    let before = counters();
    assert_eq!(new.read_sent_tax(&at), Err(Error::Argument));
    let own = scope(OPENING, b.ua, 0);
    let opening = w.pqz_scoped_key(&own).unwrap();
    assert_eq!(opening.read_sent_tax(&at), Err(Refused::NotThisHandle));
    assert_eq!(counters(), before, "the key unused");
}

/// The accepted limit (PTX-0011): the payee's payment KEM record of the sealed version holds other bytes than the payment
/// used: its reference is unavailable, the balance and the amounts are read all the same. The recipient reads its envelope by
/// its own key of the sealed version, and a broken one is "no envelope".
#[test]
fn tax_envelope_reopen_key_replaced() {
    let b = buyer(5000);
    let (s, t) = (payee(0), payee(1));
    let (read, mut pay) = envelope_payment(&s, &t);
    pay.reference = sealed(SealTo::PayeeAndTaxAccount);
    let l = land(&b.pay(&read, &pay).unwrap(), [1; 4]);
    let open = |role, kem_pk: &[u8]| {
        let at = sent(&l, b.ua, ReferenceKeys::Envelope { role, kem_pk });
        let s = b.k.read_sent_tax(&at).unwrap();
        assert_eq!(
            (s.balance, s.amounts),
            (5000 - 1120, Some(vec![1000, 100, 13]))
        );
        s.reference.map(|r| (r.salt, r.pay_no))
    };
    assert_eq!(open(0, &s.kem[0]), Some(PAY_NO));
    assert_eq!(open(1, &t.kem[1]), Some(PAY_NO));
    assert_eq!(open(0, &s.kem[1]), None, "the record replaced");
    assert_eq!(open(0, &[1, 2, 3]), None);
    assert_eq!(open(2, &s.kem[0]), None);

    let m = MainBlob::parse(&l.main, &l.rec).unwrap();
    let key = |p: &Payee, v| p.w.payment_kem_key(p.ua, 2, v).unwrap();
    let read = |p: &Payee, v, m: &MainBlob| {
        key(p, v)
            .open_pay_envelope(&UID, &TOKEN, m)
            .map(|r| r.map(|r| (r.salt, r.pay_no)))
    };
    assert_eq!(read(&s, 1, &m), Ok(Some(PAY_NO)));
    assert_eq!(read(&t, 2, &m), Ok(Some(PAY_NO)));
    assert_eq!(read(&s, 2, &m), Err(Error::Argument), "another version");
    assert_eq!(read(&payee(2), 1, &m), Err(Error::Argument));
    let mut bad = l.main.clone();
    let at = l
        .main
        .windows(8)
        .position(|w| w == &m.envelopes[0].unwrap().bytes[..8])
        .unwrap();
    bad[at + 5] ^= 1;
    let m = MainBlob::parse(&bad, &l.rec).unwrap();
    assert_eq!(read(&s, 1, &m), Ok(None));
    assert_eq!(read(&t, 2, &m), Ok(Some(PAY_NO)));
}
