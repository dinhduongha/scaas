// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The scoped handle's debits on a token with the opening (`pqz3k/handle/debit.rs`): op 1 and the migration, each credit
//! checked by its recipient's own handle, the refusals with the counters unchanged. UNAUDITED.
use super::*;
use pqz_ffi::stmt::{
    self as st, u64_word, Stmt, Word, H_AMOUNT, H_CHAIN_UID, H_ENVELOPE, H_FEE, H_FROM,
    H_MEMO_HASH, H_P, H_RECIPIENT, H_SEND_COUNTER, H_SHIELD_IN, H_TO, PQZL_SPLIT_ID,
};
use scaas_ua::encode_msig;
use scaas_ua::facade::pqz::{bind_mode, unwrap_envelope, Mode, Verification};
use scaas_ua::pqz3k::{
    Action, DebitShown, DebitTerms, ProvenDebit, ReaderKeys, ReaderRecord, RollEntry, RollOver,
    RollShown, Unwrap,
};
use scaas_ua::ua_portable::ScopedKeyRecord;
use scaas_ua::wallet::{
    scaas_purpose, scaas_typed_data, ua_sig, KeyRef, SignRequest, Signer, StoreId, UaKey,
};
use std::sync::atomic::{AtomicU32, Ordering};

const ALICE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
pub(super) const BOB: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
pub(super) const AUDITOR: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const CU: [u8; 32] = [0xC5; 32];
const T1: [u8; 20] = [0xa1; 20];
/// ml-dsa-65, a PQZ holder kind.
pub(super) const KIND: u16 = 0x0131;

fn derive_ua(kind: u16, key_data: &[u8]) -> [u8; 32] {
    scaas_ua::derive_ua(kind, key_data, false).unwrap()
}

/// A single-key holder: its wallet, its UA key and that key's UA.
pub(super) struct Who {
    pub(super) w: Wallet,
    pub(super) key: UaKey,
    pub(super) ua: [u8; 32],
}
pub(super) fn who(words: &str) -> Who {
    unlock();
    let w = Wallet::from_mnemonic(words, "").unwrap();
    let key = w.ua_key(KIND, 0, 0).unwrap();
    let ua = derive_ua(KIND, &key.key_data());
    Who { w, key, ua }
}
impl Who {
    pub(super) fn at(&self, token: Option<[u8; 20]>, version: u64) -> PqzKeyHandle {
        self.w
            .pqz_scoped_key(&scope(self.ua, CU, token, version))
            .unwrap()
    }
    /// The keys of `h` out of a record this holder signed.
    fn keys(&self, h: &PqzKeyHandle) -> ReaderKeys {
        self.read(&record(h, &h.pk(), &h.open_kem_pk()))
    }
    fn read(&self, rec: &ScopedKeyRecord) -> ReaderKeys {
        self.read_at(rec, READ1)
    }
    pub(super) fn read_at(&self, rec: &ScopedKeyRecord, reads: Reads) -> ReaderKeys {
        ReaderKeys::verified(&ReaderRecord {
            ua: self.ua,
            kind: KIND,
            key_data: &self.key.key_data(),
            record: rec,
            sig: &self.sig(rec),
            members: &|_| None,
            at: &|_, _| None,
            accepted: None,
            reads,
        })
        .unwrap()
    }
    fn sig(&self, rec: &ScopedKeyRecord) -> Vec<u8> {
        let p = pqz3k::purpose_pqz_scoped_key();
        ua_sig(&self.key, None, &p, &digest(&self.ua, rec))
            .unwrap()
            .signature
    }
}
pub(super) fn record<'a>(h: &PqzKeyHandle, pk: &'a [u8], kem: &'a [u8]) -> ScopedKeyRecord<'a> {
    ScopedKeyRecord {
        scope: h.scope(),
        chain_uid: CU,
        version: h.version(),
        pqz_key: pk,
        pqz_pop_hash: [7; 32],
        open_kem: kem,
        valid_until_block: 1000,
    }
}
pub(super) fn digest(ua: &[u8; 32], r: &ScopedKeyRecord) -> [u8; 32] {
    pqz3k::scoped_key_record_digest(
        ua,
        if r.scope == [0; 20] { 2 } else { 3 },
        &r.chain_uid,
        &r.scope,
        r.version,
        &scaas_ua::key_hash_of(0x0142, r.pqz_key).unwrap().unwrap(),
        &r.pqz_pop_hash,
        &if r.open_kem.is_empty() {
            [0; 32]
        } else {
            keccak256(r.open_kem)
        },
        r.valid_until_block,
    )
}

/// A direct debit at counter `ctr` from the cut `p_last`: fee word 5 (3 to the verifier, 2 to a beneficiary).
pub(super) fn terms(ctr: u64, p_last: u64) -> DebitTerms {
    DebitTerms {
        chain_id: 22779,
        registry: [0x4e; 20],
        send_counter: ctr,
        p_last,
        beneficiary_ua: [0xbe; 32],
        confidential_fee: 2,
        verifier_fee: 3,
        valid_until_block: 5000,
        envelope_binding: [0; 32],
    }
}
/// A window of the one TRIVIAL entry of 100 at index 0.
pub(super) fn hundred(token: [u8; 20]) -> [WindowEntry<'static>; 1] {
    [we(token, 0, TRIVIAL, None, None)]
}

/// Every counter a refusal must leave as it was: the handle's seed uses, this thread's prover calls and seals.
pub(super) fn counters(h: &PqzKeyHandle) -> (u32, usize, usize) {
    #[cfg(feature = "vectors")]
    return (
        h.secret_loads(),
        scaas_ua::facade::pqz::vectors_prover_calls(),
        scaas_ua::facade::vectors_seals(),
    );
    #[cfg(not(feature = "vectors"))]
    (h.secret_loads(), 0, 0)
}

pub(super) fn verifies(b: &ProvenDebit) -> bool {
    pqzl::verify_fast(b.op(), b.stmt(), b.proof()).unwrap()
}
pub(super) fn parsed(b: &ProvenDebit) -> st::Debit<'_> {
    match st::parse(b.op(), b.stmt()).unwrap() {
        Stmt::Debit(d) => d,
        _ => panic!("a debit"),
    }
}
/// The code of the blob the token stores of an op 1.
pub(super) fn blob(b: &ProvenDebit, kv: &[u64]) -> Vec<u8> {
    let d = parsed(b);
    let o = b.openings();
    let leg = Leg {
        u: d.u.to_vec(),
        v_t: d.v_t.unwrap().to_vec(),
        v_a: d.v_a.map(<[u8]>::to_vec),
        u_f: d.u_f.unwrap().to_vec(),
        v_f: d.v_f.to_vec(),
        o_t: o[0].clone(),
        o_a: o.get(1).cloned(),
    };
    code_of(&d.header[H_TO], kv, &leg)
}
/// The own part of `b` in the stored form.
pub(super) fn own_parts(b: &ProvenDebit) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    let d = parsed(b);
    (op::pack(d.u_f.unwrap_or(d.u)), op::pack(d.v_f), b.own_tag())
}

/// Op 1 on both classes, with and without the auditor's copy: the proof verifies and one changed byte of it or of the
/// statement does not; the header carries the terms, the window's end, the fee word and the binding with the verifier fee;
/// `memoHash` covers the memo, `ownTag` and the openings; the recipient's own `check` accepts the credit and spends it (a new
/// wallet of the mnemonic alone too); the sender's next debit opens on its own part.
#[test]
fn op1_is_accepted_and_spent_by_its_recipient() {
    let (alice, bob, aud) = (who(ALICE), who(BOB), who(AUDITOR));
    for (token, audited, mode) in [(None, true, Mode::Hash), (Some(T1), false, Mode::Bundle)] {
        let (ha, hb, hx) = (alice.at(token, 0), bob.at(token, 0), aud.at(token, 0));
        let (to, ax) = (bob.keys(&hb), aud.keys(&hx));
        let (win, t) = (hundred(T1), terms(0, 0));
        let mut d = deb(T1, 0, None, &win);
        d.shield_in = 7;
        let b = ha
            .prove_transfer(&d, &t, &to, audited.then_some(&ax), 30, mode)
            .unwrap();
        assert!(verifies(&b));
        let (mut s, mut p) = (b.stmt().to_vec(), b.proof().to_vec());
        s[640 + st::PK_BYTES - 1] ^= 1;
        assert_ne!(
            pqzl::verify_fast(1, &s, b.proof()),
            Ok(true),
            "a statement byte"
        );
        p[b.proof().len() / 2] ^= 1;
        assert_ne!(pqzl::verify_fast(1, b.stmt(), &p), Ok(true), "a proof byte");

        let x = parsed(&b);
        assert_eq!(x.header[1], PQZL_SPLIT_ID);
        for (i, w) in [
            (H_FROM, alice.ua),
            (H_TO, bob.ua),
            (H_FEE, u64_word(5)),
            (H_SEND_COUNTER, u64_word(0)),
            (H_P, u64_word(1)),
            (H_SHIELD_IN, u64_word(7)),
            (H_CHAIN_UID, CU),
            (
                H_ENVELOPE,
                bind_mode(&[0; 32], mode, Verification::Offchain { verifier_fee: 3 }),
            ),
        ] {
            assert_eq!(x.header[i], w, "header word {i}");
        }
        assert_eq!(b.p(), 1);
        assert_eq!(b.memo().is_empty(), mode == Mode::Bundle);
        assert_eq!(b.openings().len(), 1 + usize::from(audited));
        let o: Vec<&[u8]> = b.openings().iter().map(|o| &o[..]).collect();
        assert_eq!(
            x.header[H_MEMO_HASH],
            pqz3k::opening_memo_hash(b.memo(), &b.own_tag(), &o)
        );

        // the recipient, and a new wallet of its mnemonic with no local state: each checks for itself, then spends
        let kv = if audited { vec![0, 0] } else { vec![0] };
        let code = blob(&b, &kv);
        let (apk, akem) = (hx.pk(), hx.open_kem_pk());
        let mut c = credit(T1, 0, &code);
        c.auditor = audited.then_some(LandingAuditor {
            version: 0,
            keys: AuditorKeys {
                ua: aud.ua,
                pk: &apk,
                kem_pk: &akem,
            },
        });
        let again = who(BOB);
        for h in [&hb, &again.at(token, 0)] {
            let acc = accepted(h.check(&c), 30);
            let win = [we(T1, 0, SLOT, Some(&code), Some(&acc))];
            let back = alice.keys(&ha);
            let b2 = h
                .prove_transfer(&deb(T1, 0, None, &win), &t, &back, None, 25, mode)
                .unwrap();
            assert!(
                verifies(&b2),
                "the credit is spent whole: 25 and the fee of 5"
            );
        }

        // the sender's next debit: its own part is `(u_f, v_f)` under `ownTag`
        let (pu, pvf, own_tag) = own_parts(&b);
        let own = Own {
            pu: &pu,
            pvf: &pvf,
            own_tag,
            by_proof: None,
        };
        assert_eq!(
            balance(ha.open_debit(&deb(T1, 1, Some(own), &[]))),
            Ok(107 - 30 - 5)
        );
    }
}

/// A migration: a stale version's handle pays the whole account to its own UA at the current version, whose handle accepts
/// it. To an older version, or to its own: refused.
#[test]
fn migration_to_the_new_version() {
    let alice = who(ALICE);
    let (h0, h1) = (alice.at(None, 0), alice.at(None, 1));
    let (win, t) = (hundred(T1), terms(3, 0));
    let d = deb(T1, 0, None, &win);
    let b = h0
        .prove_transfer(&d, &t, &alice.keys(&h1), None, 95, Mode::Hash)
        .unwrap();
    assert!(verifies(&b));
    let code = blob(&b, &[1]);
    accepted(h1.check(&credit(T1, 0, &code)), 95);
    assert_eq!(
        h0.check(&credit(T1, 0, &code)).err(),
        Some(Refused::NotThisHandle)
    );
    for (h, v) in [(&h1, 0), (&h0, 0)] {
        let before = counters(h);
        let r = h.prove_transfer(&d, &t, &alice.keys(&alice.at(None, v)), None, 1, Mode::Hash);
        assert!(matches!(r, Err(Refused::Input(_))), "{r:?}");
        assert_eq!(counters(h), before);
    }
}

/// Two proofs of one debit differ in everything random: the salt, the encryption, the proof.
#[test]
fn two_proofs_of_one_debit_differ() {
    let (alice, bob) = (who(ALICE), who(BOB));
    let (h, to) = (alice.at(None, 0), bob.keys(&bob.at(None, 0)));
    let (win, t) = (hundred(T1), terms(0, 0));
    let d = deb(T1, 0, None, &win);
    let [a, b] = [(), ()].map(|()| {
        h.prove_transfer(&d, &t, &to, None, 1, Mode::Bundle)
            .unwrap()
    });
    let (x, y) = (parsed(&a), parsed(&b));
    assert_eq!(x.t, y.t);
    assert_ne!(
        x.header[st::H_SALT],
        y.header[st::H_SALT],
        "the salts of two transfers"
    );
    assert_ne!(x.u, y.u);
    assert_ne!(x.u_f, y.u_f);
    assert_ne!(a.proof(), b.proof());
    assert_ne!(a.openings(), b.openings());
}

/// A burn, an unwrap (direct and relayed) and a refresh under the split id: the proof verifies, the header carries the amount,
/// the recipient and the binding as given or folded, `memoHash = keccak256(ownTag)`, no memo and no opening; two proofs of one
/// debit differ in their randomness; the holder's next debit opens on `(u′, v_f)`, its `ownTag`. The refresh is a stale version's
/// too. A debit above the balance is refused with no proof.
#[test]
fn burn_unwrap_and_refresh() {
    let alice = who(ALICE);
    let h = alice.at(Some(T1), 0);
    let win = hundred(T1);
    let d = deb(T1, 0, None, &win);
    let mut t = terms(4, 0);
    t.envelope_binding = [0xEB; 32];
    let direct = DebitTerms {
        envelope_binding: [0; 32],
        ..t
    };
    let to = [0x77; 32];
    let u = Unwrap {
        underlying: [0x0D; 20],
        min_out: 9,
    };
    let folded = |t: &DebitTerms| unwrap_envelope(&t.envelope_binding, &u.underlying, u.min_out);
    for (t, unwrap, amount, envelope) in [
        (t, None, Some(40), t.envelope_binding),
        (t, Some(u), Some(40), folded(&t)),
        (direct, Some(u), Some(40), folded(&direct)),
        (t, None, None, t.envelope_binding),
    ] {
        let run = || match amount {
            Some(x) => h.prove_burn(&d, &t, x, to, unwrap),
            None => h.prove_refresh(&d, &t),
        };
        let [b, b2] = [run().unwrap(), run().unwrap()];
        assert!(verifies(&b) && verifies(&b2));
        let (x, y) = (parsed(&b), parsed(&b2));
        assert_eq!((b.op(), b.p()), (2, 1));
        for (i, w) in [
            (1, PQZL_SPLIT_ID),
            (H_AMOUNT, u64_word(amount.unwrap_or(0))),
            (H_RECIPIENT, amount.map_or([0; 32], |_| to)),
            (H_FEE, u64_word(5)),
            (H_SEND_COUNTER, u64_word(4)),
            (H_ENVELOPE, envelope),
            (H_MEMO_HASH, keccak256(&b.own_tag())),
        ] {
            assert_eq!(x.header[i], w, "header word {i}");
        }
        assert!(b.memo().is_empty() && b.openings().is_empty());
        assert_ne!(x.u, y.u, "fresh randomness, never the counter's");
        let (pu, pvf, own_tag) = own_parts(&b);
        let own = Own {
            pu: &pu,
            pvf: &pvf,
            own_tag,
            by_proof: None,
        };
        assert_eq!(
            balance(h.open_debit(&deb(T1, 5, Some(own), &[]))),
            Ok(95 - amount.unwrap_or(0))
        );
    }
    let before = counters(&h);
    let high = DebitTerms {
        verifier_fee: 99,
        ..t
    };
    for r in [
        h.prove_burn(&d, &t, 96, to, None),
        h.prove_burn(&d, &t, u64::MAX, to, None),
        h.prove_refresh(&d, &high),
    ] {
        assert_eq!(r.err(), Some(Refused::Balance));
    }
    assert_eq!(counters(&h).1, before.1, "no proof");
    let gap = [we(T1, 1, TRIVIAL, None, None)];
    let loads = h.secret_loads();
    for r in [
        h.prove_burn(&deb(T1, 0, None, &gap), &t, 1, to, None),
        h.prove_refresh(&deb(T1, 0, None, &gap), &t),
    ] {
        assert_eq!(r.err(), Some(Refused::Window));
    }
    assert_eq!(h.secret_loads(), loads);
}

/// Each refusal, its counters unchanged: no seed use, no seal, no prover call. The control builds.
#[test]
fn refused_before_the_seed_is_used() {
    let (alice, bob) = (who(ALICE), who(BOB));
    let (h, hb) = (alice.at(None, 0), bob.at(None, 0));
    let to = bob.keys(&hb);
    let t = terms(0, 0);
    let good = credit_to(&h, &alice.ua, &CU, &T1, 50, Plant::Honest, 0x61);
    let acc = accepted(h.check(&credit(T1, 1, &good)), 50);
    let theirs = credit_to(&hb, &bob.ua, &CU, &T1, 50, Plant::Honest, 0x62);
    let foreign = accepted(hb.check(&credit(T1, 1, &theirs)), 50);
    let mut changed = good.clone();
    changed[40] ^= 1;
    let e0 = we(T1, 0, TRIVIAL, None, None);
    let e1 = we(T1, 1, SLOT, Some(&good), Some(&acc));
    let before = counters(&h);
    let run = |win: &[WindowEntry], t: &DebitTerms, to: &ReaderKeys, a: Option<&ReaderKeys>| {
        h.prove_transfer(&deb(T1, 0, None, win), t, to, a, 30, Mode::Hash)
            .err()
    };
    for (what, win) in [
        ("unchecked", vec![e0, we(T1, 1, SLOT, Some(&good), None)]),
        (
            "another handle's acceptance",
            vec![e0, we(T1, 1, SLOT, Some(&theirs), Some(&foreign))],
        ),
        ("reordered", vec![e1, e0]),
        ("a gap", vec![e0, we(T1, 2, TRIVIAL, None, None)]),
        ("not from p_last", vec![e1]),
        (
            "changed bytes",
            vec![e0, we(T1, 1, SLOT, Some(&changed), Some(&acc))],
        ),
    ] {
        assert_eq!(run(&win, &t, &to, None), Some(Refused::Window), "{what}");
    }
    let win = [e0, e1];
    let own = alice.keys(&h);
    let mine = bob.read(&record(&h, &h.pk(), &hb.open_kem_pk()));
    for (what, to, a) in [
        ("to the version it debits", &own, None),
        ("another UA with the debited key", &mine, None),
        ("an auditor with the debited key", &to, Some(&mine)),
        ("the auditor is the recipient", &to, Some(&to)),
    ] {
        assert!(
            matches!(run(&win, &t, to, a), Some(Refused::Input(_))),
            "{what}"
        );
    }
    // a record of a token's own scope, for a handle of the shared one
    let other = bob.keys(&bob.at(Some(T1), 0));
    assert_eq!(run(&win, &t, &other, None), Some(Refused::NotThisHandle));
    let mut far = t;
    far.verifier_fee = u64::MAX;
    assert!(matches!(
        run(&win, &far, &to, None),
        Some(Refused::Input(_))
    ));
    assert_eq!(counters(&h), before, "no seed, no seal, no proof");
    // the balance is 150: known only with the seed, refused before a salt or a seal
    for amount in [146, u64::MAX] {
        assert_eq!(
            h.prove_transfer(&deb(T1, 0, None, &win), &t, &to, None, amount, Mode::Hash)
                .err(),
            Some(Refused::Balance)
        );
    }
    let after = counters(&h);
    assert_eq!(
        (after.1, after.2),
        (before.1, before.2),
        "no seal, no proof"
    );
    h.prove_transfer(&deb(T1, 0, None, &win), &t, &to, None, 145, Mode::Hash)
        .expect("control");
}

/// A reader's keys are its verified record's: a record changed after its signature, signed by another, without the opening
/// key, with a malformed one or a non-canonical PQZ key is refused.
#[test]
fn reader_keys_come_from_a_verified_record() {
    let (bob, alice) = (who(BOB), who(ALICE));
    let h = bob.at(None, 0);
    let (pk, kem) = (h.pk(), h.open_kem_pk());
    let kd = bob.key.key_data();
    let run = |rec: &ScopedKeyRecord, sig: &[u8]| {
        ReaderKeys::verified(&ReaderRecord {
            ua: bob.ua,
            kind: KIND,
            key_data: &kd,
            record: rec,
            sig,
            members: &|_| None,
            at: &|_, _| None,
            accepted: None,
            reads: READ1,
        })
        .map(|k| (k.ua(), k.version()))
    };
    let rec = record(&h, &pk, &kem);
    let sig = bob.sig(&rec);
    assert_eq!(run(&rec, &sig), Ok((bob.ua, 0)), "control");
    let unauthorized = Err(Refused::Wallet(Error::Ua(scaas_ua::UAError::Unauthorized)));
    let other = bob.at(None, 1);
    let (pk1, kem1) = (other.pk(), other.open_kem_pk());
    for (what, r) in [
        ("another opening key", record(&h, &pk, &kem1)),
        ("another PQZ key", record(&h, &pk1, &kem)),
        (
            "another version",
            ScopedKeyRecord {
                version: 1,
                ..record(&h, &pk, &kem)
            },
        ),
        (
            "another chain",
            ScopedKeyRecord {
                chain_uid: [1; 32],
                ..record(&h, &pk, &kem)
            },
        ),
    ] {
        assert_eq!(run(&r, &sig), unauthorized, "{what}");
    }
    assert_eq!(run(&rec, &alice.sig(&rec)), unauthorized, "another signer");
    let signed = |r: ScopedKeyRecord| run(&r, &bob.sig(&r));
    assert!(matches!(
        signed(record(&h, &pk, &[])),
        Err(Refused::Input(_))
    ));
    let mut bad = kem.clone();
    bad[0] = 2;
    assert_eq!(
        signed(record(&h, &pk, &bad)),
        Err(Refused::Wallet(Error::KemCheck))
    );
    let mut bad = pk.clone();
    bad[..8].copy_from_slice(&pqz_ffi::stmt::Q.to_be_bytes());
    assert!(matches!(
        signed(record(&h, &bad, &kem)),
        Err(Refused::Input(_))
    ));
}

/// MOK-0011: an `msig` is a recipient and an auditor like a single key, by the record its threshold signed; its record from reads
/// of one node is no reader at all.
#[test]
fn msig_recipient_reaches_its_operator() {
    use scaas_ua::ua_portable::encode_member_sigs;
    use scaas_ua::wallet::{msig_sig, Slot};
    let (alice, bob, m) = (who(ALICE), who(BOB), who(AUDITOR));
    let token = Some(T1);
    let k2 = m.w.ua_key(KIND, 0, 1).unwrap();
    let ids = [m.ua, derive_ua(KIND, &k2.key_data())];
    let kd = encode_msig(2, &[(KIND, ids[0], 1), (KIND, ids[1], 1)]);
    let ua = derive_ua(0x0120, &kd);
    let hm = m.w.pqz_scoped_key(&scope(ua, CU, token, 0)).unwrap();
    let (pk, kem) = (hm.pk(), hm.open_kem_pk());
    let rec = record(&hm, &pk, &kem);
    let slots = [
        Slot::Member {
            index: 0,
            key: &m.key,
        },
        Slot::Member { index: 1, key: &k2 },
    ];
    let p = pqz3k::purpose_pqz_scoped_key();
    let sig = msig_sig(&kd, &|_| None, &p, &digest(&ua, &rec), None, None, &slots).unwrap();
    let sig = encode_member_sigs(&sig.members);
    let keys = |reads| {
        ReaderKeys::verified(&ReaderRecord {
            ua,
            kind: 0x0120,
            key_data: &kd,
            record: &rec,
            sig: &sig,
            members: &|id| {
                let key = [&m.key, &k2][ids.iter().position(|i| *i == id)?];
                Some((KIND, key.key_data()))
            },
            at: &|_, _| None,
            accepted: Some(&|_, _| true),
            reads,
        })
    };
    assert_eq!(keys(READ1).err(), Some(Refused::Unconfirmed));
    let msig = keys(READF).unwrap();
    let h = alice.at(token, 0);
    let single = bob.keys(&bob.at(token, 0));
    let (win, t) = (hundred(T1), terms(0, 0));
    let run = |to: &ReaderKeys, a: Option<&ReaderKeys>| {
        h.prove_transfer(&deb(T1, 0, None, &win), &t, to, a, 30, Mode::Hash)
    };
    for (to, a) in [
        (&single, None),
        (&single, Some(&msig)),
        (&msig, None),
        (&msig, Some(&single)),
    ] {
        assert!(verifies(&run(to, a).unwrap()));
    }
}

#[cfg(feature = "vectors")]
mod vectors {
    use super::*;
    use scaas_ua::facade::pqz::{vectors_own_tag, vectors_pause_in_prove, Draw};

    /// `lock()` waits for the end of each kind of proof, then the handle is revoked.
    #[test]
    fn lock_waits_for_the_proof() {
        let bob = who(BOB);
        let to = bob.keys(&bob.at(None, 0));
        let (win, t) = (hundred(T1), terms(0, 0));
        let d = deb(T1, 0, None, &win);
        for kind in 0..3 {
            let alice = who(ALICE);
            let h = alice.at(None, 0);
            let run = || match kind {
                0 => h.prove_transfer(&d, &t, &to, None, 1, Mode::Hash),
                1 => h.prove_burn(&d, &t, 1, bob.ua, None),
                _ => h.prove_refresh(&d, &t),
            };
            let b = lock_while(&alice.w, |paused, go| {
                vectors_pause_in_prove(move || {
                    paused.send(()).unwrap();
                    go.recv().unwrap();
                });
                run()
            });
            assert!(verifies(&b.unwrap()));
            assert_eq!(run().err(), Some(Refused::KeyRevoked));
        }
    }

    /// One `seed_enc` seals one credit: the same draw for another amount is `PqzSeedReused`, nothing returned.
    #[test]
    fn a_repeated_seed_is_refused() {
        let (alice, bob) = (who(ALICE), who(BOB));
        let (h, to) = (alice.at(None, 0), bob.keys(&bob.at(None, 0)));
        let (win, t) = (hundred(T1), terms(0, 0));
        let draw = Draw::vectors([1; 32], Some([0xE1; 32]), Some([2; 16]), None);
        let run = |amount| {
            let d = deb(T1, 0, None, &win);
            h.vectors_prove_transfer(&d, &t, &to, None, amount, Mode::Hash, &draw, None)
        };
        run(10).expect("control");
        assert_eq!(run(11).err(), Some(Refused::Wallet(Error::PqzSeedReused)));
    }

    /// `proof_pqzl_split.json`: the statement's header and body and the proof of each row, byte for byte, by the handle's own
    /// call at the row's randomness (it pins the witness order). The row's `T` is given as the own part under its `ownTag`. Both
    /// rows have one `seed_enc`, which one process seals once: each runs in a child process of this test binary.
    #[test]
    fn split_rows_are_reproduced() {
        let f = load(&format!("pqz/{}proof_pqzl_split.json", set_dir()));
        let rows = f["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        const NAME: &str = "handle::debit::vectors::split_rows_are_reproduced";
        let Some(row) = std::env::var_os("PQZ3K_SPLIT_ROW") else {
            for i in ["0", "1"] {
                let out = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", NAME, "--test-threads", "1"])
                    .env("PQZ3K_SPLIT_ROW", i)
                    .output()
                    .unwrap();
                let so = String::from_utf8_lossy(&out.stdout);
                assert!(
                    out.status.success() && so.contains("1 passed"),
                    "row {i}: {so}\n{}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            return;
        };
        {
            let r = &rows[usize::from(row == "1")];
            unlock();
            let o = &r["objects"];
            let seed = |k: &str| a::<32>(&o[k]["keygen"]);
            let (stmt, wit) = (b(&r["stmt"]), b(&r["wit"]));
            let Stmt::Debit(s) = st::parse(1, &stmt).unwrap() else {
                panic!("a debit")
            };
            let word = |i: usize| s.header[i];
            let num = |i: usize| u64::from_be_bytes(word(i)[24..].try_into().unwrap());
            let amount = wit[wit.len() - 32..wit.len() - 16]
                .iter()
                .rev()
                .fold(0u64, |x, d| x << 4 | u64::from(*d));
            let (ua, cu, token) = ([0xA0; 32], CU, T1);
            let h = PqzKeyHandle::vectors_from_secrets(
                &seed("pk_f"),
                &[3; 96],
                &scope(ua, cu, None, 0),
            )
            .unwrap();
            let kem = h.open_kem_pk();
            let key = |k: &str, ua: [u8; 32]| {
                let pk = pqzl::keygen(&seed(k)).unwrap().pk.clone();
                ReaderKeys::vectors_of(ua, [0; 20], cu, 0, pk, kem.clone())
            };
            let to = key("pk_t", a(&r["toUA"]));
            let aud = s.pk_a.map(|_| key("pk_a", [0xAA; 32]));
            // the own part: the row's `T`, its tag at counter 0 under the row's key
            let (pu, pvf) = (op::pack(&s.t[..PK_BYTES]), op::pack(&s.t[PK_BYTES..]));
            let msg = [
                &cu[..],
                &token,
                &ua,
                &[0; 32],
                &keccak256(&[&pu[..], &pvf].concat()),
            ]
            .concat();
            let own = Own {
                pu: &pu,
                pvf: &pvf,
                own_tag: vectors_own_tag(&seed("pk_f"), &msg).unwrap().1,
                by_proof: None,
            };
            let mut t = terms(1, 0);
            (t.confidential_fee, t.verifier_fee) = (0, num(H_FEE));
            let draw = Draw::vectors(a(&r["rnd32"]), Some(a(&o["own"]["seed_enc"])), None, None);
            let row: [Word; 20] = s.header;
            let b = h
                .vectors_prove_transfer(
                    &deb(token, 1, Some(own), &[]),
                    &t,
                    &to,
                    aud.as_ref(),
                    amount,
                    Mode::Bundle,
                    &draw,
                    Some(&row),
                )
                .unwrap();
            assert_eq!(b.stmt(), stmt, "{}", r["form"]);
            assert_eq!(b.proof(), super::super::b(&r["proof"]), "{}", r["form"]);
        }
    }

    /// `verifier_fee.json`: the binding word and the fee word of every direct row, in the statement of a debit built for it.
    #[test]
    fn verifier_fee_rows_are_in_the_statement() {
        let (alice, bob) = (who(ALICE), who(BOB));
        let (h, to) = (alice.at(None, 0), bob.keys(&bob.at(None, 0)));
        let win = hundred(T1);
        let f = load("pqz/n2304-kmax4096/verifier_fee.json");
        for r in f["binding"].as_array().unwrap() {
            if r["pqzVerifyMode"] != "OFFCHAIN" || n(&r["verifierFee"]) > 50 {
                continue;
            }
            let mut t = terms(0, 0);
            (t.beneficiary_ua, t.verifier_fee) = ([0; 32], n(&r["verifierFee"]));
            let mode = if r["mode"] == "HASH" {
                Mode::Hash
            } else {
                Mode::Bundle
            };
            let b = h
                .prove_transfer(&deb(T1, 0, None, &win), &t, &to, None, 1, mode)
                .unwrap();
            let x = parsed(&b);
            assert_eq!(x.header[H_ENVELOPE], a::<32>(&r["op1Word544"]), "{r}");
            assert_eq!(x.header[H_FEE], u64_word(n(&r["op1FeeWord"])), "{r}");
        }
    }
}

/// The facade's keys (the registry's, and a held one, which is the same type) run no command on a token with the opening, op 7
/// first (CTR-PQZ-0039): its `psid` is refused before any key use. Control: the plain id goes on to the next missing word.
#[test]
fn the_facade_refuses_an_opening_token() {
    let alice = who(ALICE);
    let plain = alice.w.pqz_key(0, 0).unwrap();
    for cmd in [
        "proveTransferMulti",
        "proveTransfer",
        "proveBurn",
        "proveRefresh",
        "balance",
    ] {
        let run = |id: &[u8; 32]| {
            let req = serde_json::json!({"psid": format!("0x{}", hex::encode(id))});
            plain.call(cmd, req.to_string().as_bytes()).err()
        };
        #[cfg(feature = "vectors")]
        let uses = scaas_ua::facade::pqz::vectors_key_uses();
        assert_eq!(run(&PQZL_SPLIT_ID), Some(Error::PqzSetMismatch), "{cmd}");
        #[cfg(feature = "vectors")]
        assert_eq!(scaas_ua::facade::pqz::vectors_key_uses(), uses);
        assert_eq!(run(&st::PQZL_ID), Some(Error::Argument), "{cmd}: control");
    }
}

/// A signer that counts what it is asked, claims `claim` (else its own key) and `store`, and runs `at` first.
struct Asked<'a> {
    key: &'a UaKey,
    claim: Option<KeyRef>,
    store: Option<StoreId>,
    n: AtomicU32,
    at: &'a (dyn Fn() + Sync),
}
impl<'a> Asked<'a> {
    fn new(key: &'a UaKey) -> Self {
        Self {
            key,
            claim: None,
            store: key.wallet_store(),
            n: AtomicU32::new(0),
            at: &|| {},
        }
    }
    fn n(&self) -> u32 {
        self.n.load(Ordering::SeqCst)
    }
}
impl Signer for Asked<'_> {
    fn key_ref(&self) -> KeyRef {
        self.claim.clone().unwrap_or_else(|| self.key.key_ref())
    }
    fn sign_request(&self, r: &SignRequest) -> scaas_ua::wallet::Result<Vec<u8>> {
        self.n.fetch_add(1, Ordering::SeqCst);
        (self.at)();
        self.key.sign_request(r)
    }
    fn wallet_store(&self) -> Option<StoreId> {
        self.store
    }
}

/// `sig` is `ua`'s `zether-auth` signature of the typed `primary` with `m` on token `T1`.
fn signed(who: &Who, sig: &scaas_ua::ua_portable::UASig, primary: &str, m: &Value) -> bool {
    let td = scaas_typed_data(primary, Some("SCaaS PqzToken"), &T1, 22779, &CU, m).unwrap();
    let msg = scaas_ua::ua_message(
        KIND,
        &scaas_ua::purpose_tag("zether-auth").unwrap(),
        &td.digest().unwrap(),
    )
    .unwrap();
    assert_eq!(
        scaas_purpose(&td).unwrap(),
        scaas_ua::purpose_tag("zether-auth").unwrap()
    );
    sig.members.is_empty()
        && scaas_ua::verify::verify(KIND, &who.key.key_data(), &msg, &sig.signature, false, true)
}

/// Commit 3: a debit's `PqzAuth` is signed over `pqz_auth_message` of the handle's own statement and proof once the terms shown
/// equal the ones built; each term changed alone, an `msig`'s key, a key of another UA, one of another wallet, another handle's
/// debit sign nothing and use no key. The signer runs outside every lease: it locks the wallet itself.
#[test]
fn a_debit_is_signed_as_shown() {
    let (alice, bob, aud) = (who(ALICE), who(BOB), who(AUDITOR));
    let h = alice.at(None, 0);
    let (to, au) = (bob.keys(&bob.at(None, 0)), aud.keys(&aud.at(None, 0)));
    let (win, t) = (hundred(T1), terms(0, 0));
    let d = Debit {
        shield_in: 7,
        ..deb(T1, 0, None, &win)
    };
    let u = Unwrap {
        underlying: [0x0D; 20],
        min_out: 9,
    };
    let base = |action| DebitShown {
        token: T1,
        terms: t,
        p: 1,
        shield_in: 7,
        action,
    };
    let transfer = Action::Transfer {
        to_ua: bob.ua,
        amount: 30,
        mode: Mode::Hash,
        auditor_ua: Some(aud.ua),
    };
    let burn = Action::Burn {
        amount: 30,
        recipient: [0x77; 32],
        unwrap: Some(u),
    };
    let made = [
        (
            h.prove_transfer(&d, &t, &to, Some(&au), 30, Mode::Hash)
                .unwrap(),
            base(transfer),
        ),
        (
            h.prove_burn(&d, &t, 30, [0x77; 32], Some(u)).unwrap(),
            base(burn),
        ),
        (h.prove_refresh(&d, &t).unwrap(), base(Action::Refresh)),
    ];
    let sunk = h
        .prove_burn(&d, &t, 30, scaas_ua::pqz_pool_sink(), None)
        .unwrap();
    let before = counters(&h);
    let key = Asked::new(&alice.key);
    for (i, (b, shown)) in made.iter().enumerate() {
        let sig = h.sign_debit(b, shown, &key).unwrap();
        let m = scaas_ua::facade::pqz::pqz_auth_message(b.op(), b.stmt(), b.proof(), b.auditor())
            .unwrap();
        assert!(signed(&alice, &sig, "PqzAuth", &m), "debit {i}");
        assert_eq!(key.n(), i as u32 + 1);
    }
    let (b, shown) = &made[0];
    type Change = fn(&mut DebitShown);
    let changes: [Change; 12] = [
        |s| s.token[0] ^= 1,
        |s| s.p += 1,
        |s| s.shield_in += 1,
        |s| s.terms.chain_id += 1,
        |s| s.terms.registry[0] ^= 1,
        |s| s.terms.send_counter += 1,
        |s| s.terms.p_last += 1,
        |s| s.terms.beneficiary_ua[0] ^= 1,
        |s| s.terms.confidential_fee += 1,
        |s| s.terms.verifier_fee += 1,
        |s| s.terms.valid_until_block += 1,
        |s| s.terms.envelope_binding[0] ^= 1,
    ];
    let mut wrong: Vec<(&ProvenDebit, DebitShown)> = changes
        .iter()
        .map(|c| {
            let mut s = *shown;
            c(&mut s);
            (b, s)
        })
        .collect();
    let op1 = |to_ua, amount, mode, auditor_ua| {
        base(Action::Transfer {
            to_ua,
            amount,
            mode,
            auditor_ua,
        })
    };
    let op2 = |amount, recipient, unwrap| {
        base(Action::Burn {
            amount,
            recipient,
            unwrap,
        })
    };
    let more = Unwrap { min_out: 8, ..u };
    let other = Unwrap {
        underlying: [0x0E; 20],
        ..u
    };
    wrong.extend([
        (b, op1(aud.ua, 30, Mode::Hash, Some(aud.ua))),
        (b, op1(bob.ua, 31, Mode::Hash, Some(aud.ua))),
        (b, op1(bob.ua, 30, Mode::Bundle, Some(aud.ua))),
        (b, op1(bob.ua, 30, Mode::Hash, None)),
        (b, base(burn)),
        (&made[1].0, op2(31, [0x77; 32], Some(u))),
        (&made[1].0, op2(30, [0x78; 32], Some(u))),
        (&made[1].0, op2(30, [0x77; 32], None)),
        (&made[1].0, op2(30, [0x77; 32], Some(more))),
        (&made[1].0, op2(30, [0x77; 32], Some(other))),
        (&made[2].0, base(burn)),
    ]);
    let key = Asked::new(&alice.key);
    for (i, (b, s)) in wrong.iter().enumerate() {
        assert_eq!(
            h.sign_debit(b, s, &key).err(),
            Some(Refused::NotShown),
            "change {i}"
        );
    }
    assert_eq!(
        alice.at(Some(T1), 0).sign_debit(b, shown, &key).err(),
        Some(Refused::NotThisHandle)
    );
    assert_eq!(key.n(), 0, "nothing signed");
    // PQP-0005: no struct that names the pool's sink but the hidden deposit's own checked call's
    let to_sink = op2(30, scaas_ua::pqz_pool_sink(), None);
    assert_eq!(
        h.sign_debit(&sunk, &to_sink, &key).err(),
        Some(Refused::Wallet(Error::Argument)),
        "the pool's sink"
    );
    assert_eq!(key.n(), 0, "nothing signed");
    let msig = Asked {
        claim: Some(KeyRef::Ua {
            kind: 0x0120,
            key_data: vec![1],
        }),
        ..Asked::new(&alice.key)
    };
    let theirs = Asked::new(&bob.key);
    let native = Asked {
        claim: Some(KeyRef::Native {
            network: scaas_ua::wallet::Network::Evm,
            coin_type: None,
            address: None,
            public_key: vec![2; 33],
        }),
        ..Asked::new(&alice.key)
    };
    // the same phrase in a second open wallet: the same UA, another store
    let twin = who(ALICE);
    let elsewhere = Asked::new(&twin.key);
    for (key, why) in [
        (&msig, Refused::MsigSigner),
        (&theirs, Refused::NotThisUa),
        (&native, Refused::NotThisUa),
        (&elsewhere, Refused::Wallet(Error::Argument)),
    ] {
        assert_eq!(h.sign_debit(b, shown, key).err(), Some(why));
        assert_eq!(key.n(), 0, "{why:?}: nothing signed");
    }
    assert_eq!(counters(&h), before, "no PQZ key use");
    // an external signer (no store) of the UA, which locks the wallet while it signs: a `lock()` that finds a lease in flight on
    // this thread would wait for ever, so it is told before it waits
    #[cfg(feature = "vectors")]
    scaas_ua::wallet::vectors_before_lock_waits(|| panic!("the signer runs under a lease"));
    let external = Asked {
        store: None,
        at: &|| alice.w.lock(),
        ..Asked::new(&twin.key)
    };
    assert!(h.sign_debit(b, shown, &external).is_ok());
    assert_eq!(
        h.sign_debit(b, shown, &external).err(),
        Some(Refused::KeyRevoked)
    );
    assert_eq!(external.n(), 1);
    #[cfg(feature = "vectors")]
    scaas_ua::wallet::vectors_before_lock_waits(|| ());
}

/// A token's slot 0: `pqzVerifyMode`, `pqzOwnKey`, `pqzOpening`, with other modes and an auditor epoch set.
fn slot0(verify: u8, own_key: u8, opening: u8) -> [u8; 32] {
    let mut w = [0x11; 32];
    w[..2].fill(0);
    (w[9], w[7], w[6]) = (verify, own_key, opening);
    w
}

/// Commit 4: a rollover is signed when each of its indexes has its outcome of this handle's own check. Entries: 2 good, 3
/// TRIVIAL, 4 bad, 5 marked before, 6 good, 7 bad; `rolled` 2, `n` 4, marks 4 (inside the range, hashed twice) and 7 (past it).
/// The digest is `roll_over_struct_hash`'s over `entries_hash`; every refusal signs nothing.
#[test]
fn a_rollover_accounts_for_each_index() {
    let (alice, bob) = (who(ALICE), who(BOB));
    let h = alice.at(None, 0);
    let codes: Vec<Vec<u8>> = [Plant::Honest, Plant::Junk, Plant::Junk]
        .into_iter()
        .zip(1..)
        .map(|(p, salt)| credit_to(&h, &alice.ua, &CU, &T1, 9, p, salt))
        .collect();
    let (good, bad, bad7) = (&codes[0][..], &codes[1][..], &codes[2][..]);
    let check = |h: &PqzKeyHandle, token, i, code, reads| {
        h.check(&Credit {
            reads,
            ..credit(token, i, code)
        })
        .unwrap()
    };
    let (g2, g6) = (check(&h, T1, 2, good, READ1), check(&h, T1, 6, good, READ1));
    let (s4, s7) = (check(&h, T1, 4, bad, READF), check(&h, T1, 7, bad7, READF));
    assert!(matches!(
        (&g2, &s4),
        (Checked::Accepted(_, 9), Checked::Skip(_))
    ));
    fn e<'a>(
        index: u64,
        slot: [u8; 32],
        code: Option<&'a [u8]>,
        outcome: Option<&'a Checked>,
    ) -> RollEntry<'a> {
        RollEntry {
            index,
            slot,
            code,
            outcome,
        }
    }
    let all = [
        e(2, SLOT, Some(good), Some(&g2)),
        e(3, TRIVIAL, None, None),
        e(4, SLOT, Some(bad), Some(&s4)),
        e(5, marked(SLOT), Some(bad), None),
        e(6, SLOT, Some(good), Some(&g6)),
        e(7, SLOT, Some(bad7), Some(&s7)),
    ];
    let entries = [all[0], all[1], all[2], all[3], all[5]];
    let base = RollOver {
        token: T1,
        token_slot0: slot0(1, 0, 1),
        chain_id: 22779,
        roll_seq: 3,
        rolled: 2,
        n: 4,
        marks: &[4, 7],
        entries: &entries,
        valid_until_block: 5000,
        reads: READF,
    };
    let key = Asked::new(&alice.key);
    let run = |h: &PqzKeyHandle, r: &RollOver| {
        let shown = RollShown {
            n: r.n,
            mark_count: r.marks.len() as u64,
            marks: r.marks,
        };
        h.sign_roll_over(r, &shown, &key)
    };
    let hash = |i: usize| pqz3k::entry_hash(all[i].index, &all[i].slot, all[i].code);
    // (n, marks, the entries, the hashes in the token's order, how it was read)
    type Row<'a> = (u64, &'a [u64], &'a [RollEntry<'a>], Vec<usize>, Reads);
    let rows: [Row; 5] = [
        (4, &[4, 7], &entries, vec![0, 1, 2, 3, 2, 5], READF),
        (2, &[], &all[..2], vec![0, 1], READ1),
        (0, &[4, 7], &[all[2], all[5]], vec![2, 5], READF),
        (0, &[7], &all[5..], vec![5], READF),
        (3, &[4], &all[..3], vec![0, 1, 2, 2], READF),
    ];
    for (i, (n, marks, entries, order, reads)) in rows.iter().enumerate() {
        let r = RollOver {
            n: *n,
            marks,
            entries,
            reads: *reads,
            ..base
        };
        let eh = pqz3k::entries_hash(&order.iter().map(|i| hash(*i)).collect::<Vec<_>>());
        let sig = run(&h, &r).unwrap();
        let m = serde_json::json!({
            "ua": format!("0x{}", hex::encode(alice.ua)), "keyVersion": 0, "rollSeq": 3,
            "rolled": 2, "n": n, "skip": marks, "entriesHash": format!("0x{}", hex::encode(eh)),
            "validUntilBlock": 5000, "chainUid": format!("0x{}", hex::encode(CU)),
        });
        assert!(signed(&alice, &sig, "PqzRollOver", &m), "rollover {i}");
        let td =
            scaas_typed_data("PqzRollOver", Some("SCaaS PqzToken"), &T1, 22779, &CU, &m).unwrap();
        assert_eq!(
            td.struct_hash().unwrap(),
            pqz3k::roll_over_struct_hash(&alice.ua, 0, 3, 2, *n, marks, &eh, 5000, &CU)
        );
    }
    let signs = key.n();

    let swap = |at: usize, e: RollEntry| {
        let mut v = entries.to_vec();
        v[at] = e;
        run(
            &h,
            &RollOver {
                entries: &v,
                ..base
            },
        )
        .err()
    };
    let g2_of_7 = check(&h, T1, 7, good, READF);
    let s4_once = check(&h, T1, 4, bad, READ1);
    let other = alice.at(None, 1);
    let code1 = credit_to(&other, &alice.ua, &CU, &T1, 9, Plant::Honest, 9);
    let theirs = check(&other, T1, 2, &code1, READ1);
    let t2 = check(&h, [0xa2; 20], 2, good, READ1);
    let unaccounted = |i| Some(Refused::Unaccounted(i));
    // an entry's outcome, one change at a time
    assert_eq!(
        swap(
            0,
            RollEntry {
                outcome: None,
                ..entries[0]
            }
        ),
        unaccounted(2),
        "no outcome"
    );
    assert_eq!(
        swap(
            0,
            RollEntry {
                outcome: Some(&g6),
                ..entries[0]
            }
        ),
        unaccounted(2),
        "of 6"
    );
    assert_eq!(
        swap(
            0,
            RollEntry {
                outcome: Some(&s4),
                ..entries[0]
            }
        ),
        unaccounted(2),
        "a skip"
    );
    assert_eq!(
        swap(
            0,
            RollEntry {
                outcome: Some(&theirs),
                ..entries[0]
            }
        ),
        unaccounted(2)
    );
    assert_eq!(
        swap(
            0,
            RollEntry {
                outcome: Some(&t2),
                ..entries[0]
            }
        ),
        unaccounted(2)
    );
    assert_eq!(
        swap(
            0,
            RollEntry {
                code: Some(bad),
                ..entries[0]
            }
        ),
        unaccounted(2),
        "bytes"
    );
    assert_eq!(
        swap(
            3,
            RollEntry {
                slot: SLOT,
                ..entries[3]
            }
        ),
        unaccounted(5),
        "not marked"
    );
    assert_eq!(
        swap(
            2,
            RollEntry {
                outcome: None,
                ..entries[2]
            }
        ),
        unaccounted(4)
    );
    assert_eq!(
        swap(
            4,
            RollEntry {
                outcome: Some(&g2_of_7),
                ..entries[4]
            }
        ),
        unaccounted(7)
    );
    assert_eq!(
        swap(
            4,
            RollEntry {
                outcome: Some(&s4),
                ..entries[4]
            }
        ),
        unaccounted(7),
        "of 4"
    );
    assert_eq!(
        swap(
            2,
            RollEntry {
                outcome: Some(&s4_once),
                ..entries[2]
            }
        ),
        Some(Refused::Unconfirmed),
        "a skip of one node's reads"
    );
    assert!(matches!(
        swap(
            0,
            RollEntry {
                code: None,
                ..entries[0]
            }
        ),
        Some(Refused::Input(_))
    ));
    assert!(matches!(
        swap(
            0,
            RollEntry {
                index: 1,
                ..entries[0]
            }
        ),
        Some(Refused::Input(_))
    ));
    // the good entry 2 marked with the skip of another handle, one of the wrong index: the same bytes are no credit to its key
    let index1 = Scope {
        index: 1,
        ..scope(alice.ua, CU, None, 0)
    };
    let skip1 = check(
        &alice.w.pqz_scoped_key(&index1).unwrap(),
        T1,
        2,
        good,
        READF,
    );
    assert!(matches!(skip1, Checked::Skip(_)));
    let mut v = entries.to_vec();
    v[0].outcome = Some(&skip1);
    let r = RollOver {
        marks: &[2, 4, 7],
        entries: &v,
        ..base
    };
    let e = run(&h, &r).err();
    assert_eq!(e, unaccounted(2), "another handle's skip");
    // the call's own fields
    let not_final = Reads {
        finalized: false,
        ..READF
    };
    let one_node = Reads {
        strict_majority: false,
        ..READF
    };
    // the bad entry 4 rolled without its mark; the good entry 2 marked
    for (r, why) in [
        (
            RollOver {
                reads: not_final,
                ..base
            },
            Refused::Unconfirmed,
        ),
        (
            RollOver {
                reads: one_node,
                ..base
            },
            Refused::Unconfirmed,
        ),
        (
            RollOver {
                marks: &[7],
                ..base
            },
            Refused::Unaccounted(4),
        ),
        (
            RollOver {
                marks: &[2, 4, 7],
                ..base
            },
            Refused::Unaccounted(2),
        ),
        (
            RollOver {
                token: [0xa2; 20],
                ..base
            },
            Refused::Unaccounted(2),
        ),
        (
            RollOver {
                token_slot0: slot0(1, 0, 0),
                ..base
            },
            Refused::NoOpening,
        ),
        (
            RollOver {
                token_slot0: slot0(0, 0, 1),
                ..base
            },
            Refused::NoOpening,
        ),
        (
            RollOver {
                token_slot0: slot0(1, 1, 1),
                ..base
            },
            Refused::NotThisHandle,
        ),
        (
            RollOver {
                token_slot0: slot0(1, 0, 2),
                ..base
            },
            Refused::Wallet(Error::Argument),
        ),
    ] {
        assert_eq!(run(&h, &r).err(), Some(why));
    }
    for r in [
        RollOver {
            marks: &[7, 4],
            ..base
        },
        RollOver {
            marks: &[4, 4, 7],
            ..base
        },
        RollOver {
            rolled: 5,
            n: 0,
            marks: &[4, 7],
            entries: &[all[2], all[5]],
            ..base
        },
        RollOver {
            n: 0,
            marks: &[],
            entries: &[],
            ..base
        },
        RollOver { n: 5, ..base },
        RollOver {
            n: u64::MAX,
            ..base
        },
        RollOver {
            entries: &entries[..4],
            ..base
        },
    ] {
        assert!(matches!(run(&h, &r), Err(Refused::Input(_))), "{r:?}");
    }
    let shown = RollShown {
        n: 4,
        mark_count: 2,
        marks: &[4, 7],
    };
    for s in [
        RollShown { n: 3, ..shown },
        RollShown {
            mark_count: 1,
            ..shown
        },
        RollShown {
            marks: &[4, 6],
            ..shown
        },
    ] {
        assert_eq!(
            h.sign_roll_over(&base, &s, &key).err(),
            Some(Refused::NotShown)
        );
    }
    assert_eq!(key.n(), signs, "nothing signed");
    let theirs = Asked::new(&bob.key);
    assert_eq!(
        h.sign_roll_over(&base, &shown, &theirs).err(),
        Some(Refused::NotThisUa)
    );
    assert_eq!((theirs.n(), h.secret_loads()), (0, 0));
}

/// A request of `cmd` for `ua`'s first debit on token `T1`: its account holds one TRIVIAL entry of 100, its registered key `pk`.
fn plain_request(cmd: &str, ua: &[u8; 32], pk: &[u8], to: &[u8]) -> Value {
    let x = |b: &[u8]| format!("0x{}", hex::encode(b));
    let word = |at: usize, v: &[u8]| {
        let mut w = [0u8; 32];
        w[32 - at - v.len()..32 - at].copy_from_slice(v);
        x(&w)
    };
    let zero = x(&[0; 32]);
    let ptr = [0x9e; 20];
    let mut r = serde_json::json!({
        "chainUid": x(&CU), "token": x(&T1), "block": 7, "psid": x(&st::PQZL_ID), "pqzVerifyMode": 1,
        "blobs": [{"address": x(&ptr), "code": x(&[&[0u8][..], pk].concat())}],
        "keyRecord": word(0, &ptr), "ua": x(ua),
        "account": [word(0, &1u64.to_be_bytes()), zero, zero, zero],
        "pending": [{"index": 0, "word": x(&TRIVIAL)}], "accWords": [],
        "sendCounterWord": zero, "keyVersion": 0, "keyVersions": zero,
        "chainId": 22779, "registry": x(&[0x4e; 20]), "fee": 0, "validUntilBlock": 5000, "shieldIn": 0,
        "envelopeBinding": x(&[0xEB; 32]),
    });
    let own = match cmd {
        "proveTransfer" => {
            serde_json::json!({"toUA": x(&[0xB0; 32]), "pkT": x(to), "amount": 9, "mode": "BUNDLE"})
        }
        "proveTransferMulti" => serde_json::json!({"mode": "BUNDLE",
            "legs": [{"pk": x(to), "ua": x(&[0xB0; 32]), "amount": 9}]}),
        "proveBurn" => serde_json::json!({"amount": 9, "recipient": x(&[0x77; 32])}),
        _ => serde_json::json!({}),
    };
    r.as_object_mut()
        .unwrap()
        .extend(own.as_object().unwrap().clone());
    r
}

/// Commit 5: the key of a token without the opening proves the facade's debits of its own token under `PQZL_ID`, once the
/// token's raw slot 0 says `OFFCHAIN`, own key, no opening and slot 2 `PQZL_ID`. Each word, the token, the chain and the
/// command changed alone: refused before any key use.
#[test]
fn a_token_key_without_the_opening() {
    use scaas_ua::facade::pqz::{AcceptTokenKeyExposure, PqzTokenKey};
    fn uses() -> usize {
        #[cfg(feature = "vectors")]
        return scaas_ua::facade::pqz::vectors_key_uses();
        #[cfg(not(feature = "vectors"))]
        0
    }
    let (alice, bob) = (who(ALICE), who(BOB));
    let at = |token: &[u8; 20], cu: &[u8; 32]| -> PqzTokenKey {
        alice
            .w
            .pqz_token_key_without_opening(0, 0, cu, token, 0)
            .unwrap()
    };
    let k = at(&T1, &CU);
    assert_eq!(k.pk(), alice.at(Some(T1), 0).pk(), "K3-0002: one seed");
    let to = bob.at(Some(T1), 0).pk();
    let req = |cmd: &str| plain_request(cmd, &alice.ua, &k.pk(), &to);
    let run = |k: &PqzTokenKey, cmd: &str, s0, s2: &[u8; 32], r: &Value| {
        // the holder's word for the token the request names
        let ok = AcceptTokenKeyExposure {
            chain_uid: b(&r["chainUid"]).try_into().unwrap(),
            token: b(&r["token"]).try_into().unwrap(),
        };
        k.call(cmd, &s0, s2, r.to_string().as_bytes(), Some(&ok))
    };
    let s0 = slot0(1, 1, 0);
    for (cmd, op) in [
        ("proveTransfer", 1),
        ("proveTransferMulti", 7),
        ("proveBurn", 2),
        ("proveRefresh", 2),
    ] {
        let out: Value =
            serde_json::from_str(&run(&k, cmd, s0, &st::PQZL_ID, &req(cmd)).unwrap()).unwrap();
        let (stmt, proof) = (b(&out["stmt"]), b(&out["proof"]));
        assert_eq!(stmt[32..64], st::PQZL_ID, "{cmd}");
        assert!(
            matches!(pqzl::verify_fast(op, &stmt, &proof), Ok(true)),
            "{cmd}"
        );
        let again: Value =
            serde_json::from_str(&run(&k, cmd, s0, &st::PQZL_ID, &req(cmd)).unwrap()).unwrap();
        assert_ne!(
            b(&again["stmt"]),
            stmt,
            "{cmd}: two encryptions of one request"
        );
        assert_ne!(
            b(&again["proof"]),
            proof,
            "{cmd}: two proofs of one request"
        );
        let before = uses();
        let r = req(cmd);
        for (s0, why) in [
            (slot0(0, 1, 0), "PRECOMPILE"),
            (slot0(1, 0, 0), "a shared key"),
            (slot0(1, 1, 1), "the opening"),
            (slot0(1, 1, 2), "no flag"),
            ([0; 32], "no word"),
        ] {
            let e = run(&k, cmd, s0, &st::PQZL_ID, &r).err();
            assert_eq!(e, Some(Error::Argument), "{cmd}: {why}");
        }
        let split = run(&k, cmd, s0, &PQZL_SPLIT_ID, &r).err();
        assert_eq!(split, Some(Error::PqzSetMismatch), "{cmd}: slot 2");
        let mut r2 = r.clone();
        r2["psid"] = format!("0x{}", hex::encode(PQZL_SPLIT_ID)).into();
        let split = run(&k, cmd, s0, &st::PQZL_ID, &r2).err();
        assert_eq!(split, Some(Error::PqzSetMismatch), "{cmd}: psid");
        for (field, other) in [("token", vec![0xa2; 20]), ("chainUid", vec![0xC6; 32])] {
            let mut r2 = r.clone();
            r2[field] = format!("0x{}", hex::encode(other)).into();
            let e = run(&k, cmd, s0, &st::PQZL_ID, &r2).err();
            assert_eq!(e, Some(Error::Argument), "{cmd}: another {field}");
        }
        // PQP-0142: the holder's acceptance for this chain and token, given with the call
        let accept = |chain_uid, token| Some(AcceptTokenKeyExposure { chain_uid, token });
        for a in [None, accept(CU, [0xa2; 20]), accept([0xC6; 32], T1)] {
            let e = k.call(cmd, &s0, &st::PQZL_ID, r.to_string().as_bytes(), a.as_ref());
            let not = Some(Error::TokenKeyExposureNotAccepted);
            assert_eq!(e.err(), not, "{cmd}: the acceptance: {a:?}");
        }
        assert_eq!(uses(), before, "{cmd}: refused before any key use");
    }
    // an auditor's read of a well-formed `balance` request: the command alone is refused
    let r = req("proveRefresh");
    let mut read = r.clone();
    read.as_object_mut().unwrap().retain(|k, _| {
        ![
            "chainId",
            "registry",
            "fee",
            "validUntilBlock",
            "shieldIn",
            "envelopeBinding",
        ]
        .contains(&k.as_str())
    });
    read["forOp7"] = false.into();
    let e = run(&k, "auditRead", s0, &st::PQZL_ID, &read).err();
    assert_eq!(e, Some(Error::Argument), "auditRead: not the holder's");
    alice.w.lock();
    let e = run(&k, "proveRefresh", s0, &st::PQZL_ID, &r).err();
    assert_eq!(e, Some(Error::KeyRevoked));
}
