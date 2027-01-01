// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A PQZ transfer with a second auditor as the payer's wallet builds it (SAU-0022, SAU-0023, SAU-0030, SAU-0031): every form's proof
//! verifies over a statement that names the parties of the read, the entry's arguments are the statement's parts under the
//! contract's names, every refusal comes before the key is used, and the signature is over what the wallet showed. UNAUDITED.
#![cfg(feature = "vectors")]
mod pqz_chain;
#[path = "support/pqz_second.rs"]
mod stored;
use pqz_chain::{hx, merge, Chain, CHAIN_ID, REG, TOKEN, UID};
use pqz_ffi::pqzl;
use pqz_ffi::stmt::aud2::{
    parse_aud2, OP_TRANSFER_AUD2, OP_TRANSFER_TAX_AUD2, PQZL_AUD2_ID, PQZL_AUD2_SPLIT_ID,
};
use pqz_ffi::stmt::tax::TAX_BLOCK_BYTES;
use pqz_ffi::stmt::{
    self as st, Word, H_ENVELOPE, H_MEMO_HASH, H_SALT, H_TO, PQZL_ID, PQZL_SPLIT_ID,
};
use scaas_ua::facade::pqz::{
    bind_mode, vectors_key_uses, vectors_prover_calls, AcceptTokenKeyExposure, AuditorRead,
    BuildRead, HiddenFee, KeyAt, KeyCache, KeyRecord, LandedFee, LandedTerms, Mode, PartyRead,
    PayReference, PendingAt, PqzKey, Predecessor, ProvenSecond, ProvenSecondTax, ReferenceKeys,
    SealTo, SecondAt, SecondKey, SecondLanded, SecondOutcome, SecondProof, SecondProven,
    SecondSentAt, SecondTransfer, Served, TaxError, TaxPayment, TermsRead, TokenKeyClass,
    Verification,
};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use scaas_ua::facade::{vectors_seals, vectors_unlock, TestOnly};
use scaas_ua::pay::PayMeta;
use scaas_ua::pqz3k::{
    opening_memo_hash, AuditorKeys, Checked, Debit, DebitTerms, LandingAuditor, LegKeys, Own,
    PqzKeyHandle, Reads, Refused, Scope, SecondCredit, SecondGroup, SecondKeys, VersionedKeys,
    WindowEntry, NOT_CHECKED,
};
use scaas_ua::tax::{StatedTax, TaxClass, TaxRefusal, TaxWords};
use scaas_ua::wallet::{sign_scaas, Error, Expect, UaKey, Wallet};
use scaas_ua::{derive_ua, keccak256, pqz_pool_sink};
use serde_json::{json, Value};

const PAYER: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// ml-dsa-65, a PQZ holder kind, and an msig.
const KIND: u16 = 0x0131;
const MSIG: u16 = 0x0120;
const AUD: Word = [0x7C; 32];
const C: Word = [0x7D; 32];
/// The header word of the proof system, after `opTag`.
const H_PSID: usize = 1;
const PAY_ID: Word = [0x5D; 32];
const OPEN: TokenKeyClass = TokenKeyClass::OffchainToken { opening: true };
const PLAIN: TokenKeyClass = TokenKeyClass::OffchainToken { opening: false };

fn payee(j: usize) -> Word {
    [0x40 + j as u8; 32]
}
fn legs(n: usize) -> Vec<(Word, u64)> {
    (0..n).map(|j| (payee(j), 100 + j as u64)).collect()
}
fn pay(legs: &[(Word, u64)]) -> SecondTransfer<'_> {
    SecondTransfer {
        legs,
        second_auditor: C,
        audited: true,
        pay_id: PAY_ID,
        decoy_fee: 0,
    }
}
fn counters() -> (usize, usize, usize) {
    (vectors_key_uses(), vectors_seals(), vectors_prover_calls())
}

/// A party whose keys come from one byte, as the registry's own verified record.
fn party(ua: Word, b: u8) -> PartyRead {
    PartyRead {
        ua,
        record: Some(KeyRecord {
            kind: KIND,
            version: u64::from(b),
            ptr: [b; 20],
            pop_hash: [0; 32],
            proven: true,
        }),
        key: Some(pqzl::keygen(&[b; 32]).unwrap().pk.to_vec()),
        proof: None,
        open_kem: Some(pqz_ffi::opening::open_kem_pk(&[b; 96]).to_vec()),
    }
}
fn read(class: TokenKeyClass) -> BuildRead<'static> {
    let payees = (0..8).map(|j| party(payee(j), 0x40 + j as u8));
    BuildRead {
        served: Served::NamedOrDefault,
        chain_uid: UID,
        registry: REG,
        token: TOKEN,
        class,
        tax_account: None,
        auditor: Some(AuditorRead::Required { ua: AUD, epoch: 1 }),
        terms: None,
        parties: payees.chain([party(AUD, 0x7C), party(C, 0x7D)]).collect(),
        payment_kem: vec![],
    }
}

struct Payer {
    w: Wallet,
    key: UaKey,
    ua: Word,
    k: PqzKey,
    c: Chain,
}
fn payer(amount: u64) -> Payer {
    vectors_unlock(TestOnly);
    let w = Wallet::from_mnemonic(PAYER, "").unwrap();
    let key = w.ua_key(KIND, 0, 0).unwrap();
    let ua = derive_ua(KIND, &key.key_data(), false).unwrap();
    let k = w.pqz_key(0, 0).unwrap();
    let mut c = Chain::new();
    c.register(ua, &k.pk());
    c.shield(&ua, amount);
    Payer { w, key, ua, k, c }
}
impl Payer {
    fn debit(&self, fee: u64) -> Value {
        merge(
            merge(self.c.own(&self.ua, 16), self.c.debit_fields()),
            json!({"fee": fee, "beneficiaryUA": hx(&[0xBE; 32])}),
        )
    }
    fn build(&self, r: &BuildRead, p: &SecondTransfer) -> Result<ProvenSecond, TaxError> {
        let d = self.debit(7).to_string();
        self.k.prove_transfer_second_auditor(
            d.as_bytes(),
            r,
            p,
            Mode::Hash,
            &mut KeyCache::default(),
        )
    }
    fn handle(&self) -> PqzKeyHandle {
        let scope = Scope {
            account: 0,
            index: 0,
            ua: self.ua,
            kind: 0x0130,
            chain_uid: UID,
            token: Some(TOKEN),
            version: 0,
        };
        self.w.pqz_scoped_key(&scope).unwrap()
    }
}
/// The transfer out of a first debit that shields `amount` itself: a public fee of 5, 3 of it the verifier's.
fn open(
    h: &PqzKeyHandle,
    amount: u64,
    r: &BuildRead,
    p: &SecondTransfer,
    mode: Mode,
) -> Result<ProvenSecond, TaxError> {
    let d = Debit {
        token: TOKEN,
        last_debit: 0,
        own: None,
        window: &[],
        shield_in: amount,
    };
    let t = DebitTerms {
        chain_id: CHAIN_ID,
        registry: REG,
        send_counter: 0,
        p_last: 0,
        beneficiary_ua: [0xBE; 32],
        confidential_fee: 2,
        verifier_fee: 3,
        valid_until_block: 5000,
        envelope_binding: [0; 32],
    };
    h.prove_transfer_second_auditor(&d, &t, r, p, mode, &mut KeyCache::default())
}
fn valid(p: &ProvenSecond) -> bool {
    pqzl::verify_fast(OP_TRANSFER_AUD2, p.stmt(), p.proof()) == Ok(true)
}
fn pk(b: u8) -> Vec<u8> {
    pqzl::keygen(&[b; 32]).unwrap().pk.to_vec()
}
/// The field names of the contract's struct `name` of `IPqzToken.sol` or `IPqzSecondAuditor.sol`, sorted.
fn fields(file: &str, name: &str) -> Vec<String> {
    let at = env!("CARGO_MANIFEST_DIR");
    let s = std::fs::read_to_string(format!("{at}/../../smartcontracts/evm/src/pqz/{file}.sol"));
    let s = s.unwrap();
    let body = s.split(&format!("struct {name} {{")).nth(1).unwrap();
    let mut v: Vec<String> = (body.split('}').next().unwrap().lines())
        .map(|l| l.split("//").next().unwrap().trim())
        .filter_map(|l| l.strip_suffix(';')?.split_whitespace().last())
        .map(String::from)
        .collect();
    v.sort();
    v
}
fn names(v: &Value) -> Vec<String> {
    let mut n: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    n.sort();
    n
}

/// Every form of a registry-key token: the keys stand in leg order, C's last, and the arguments are the statement's parts.
#[test]
fn every_form_proves_and_names_its_parts() {
    let b = payer(5000);
    for (n, aud) in [(1, true), (1, false), (2, true), (4, false), (8, true)] {
        let what = format!("{n} payees, the state's auditor {aud}");
        let mut r = read(TokenKeyClass::Registry);
        if !aud {
            r.auditor = Some(AuditorRead::Optional { ua: AUD, epoch: 1 });
        }
        let l = legs(n);
        let q = SecondTransfer {
            audited: aud,
            decoy_fee: u64::from(n > 1 && n < 8),
            ..pay(&l)
        };
        let p = b.build(&r, &q).unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert!(valid(&p), "{what}");
        let t = parse_aud2(OP_TRANSFER_AUD2, p.stmt()).unwrap();
        assert_eq!((t.legs(), t.pay_id), (n, PAY_ID), "{what}");
        assert_eq!(t.header[H_PSID], PQZL_AUD2_ID, "{what}");
        assert_eq!(t.pk_f, b.k.pk(), "{what}");
        assert_eq!(t.pk_c, pk(0x7D), "{what}");
        assert_eq!(t.pk_a.map(<[u8]>::to_vec), aud.then(|| pk(0x7C)), "{what}");
        let pks: Vec<u8> = (0..n).flat_map(|j| pk(0x40 + j as u8)).collect();
        assert_eq!(t.pks, pks, "{what}");
        let uas: Vec<u8> = l.iter().flat_map(|x| x.0).collect();
        assert_eq!(t.header[H_TO], keccak256(&uas), "{what}");
        let memo = keccak256(&[p.memo(), &p.own_tag()].concat());
        assert_eq!(t.header[H_MEMO_HASH], memo, "{what}");
        assert!(p.openings().is_empty() && t.u_f.is_none(), "{what}");

        let (a, s) = p.args().unwrap();
        assert_eq!(names(&a), fields("IPqzToken", "PqzMultiArgs"), "{what}");
        assert_eq!(
            names(&s),
            fields("IPqzSecondAuditor", "PqzSecondAuditorArgs"),
            "{what}"
        );
        assert_eq!(a["salt"], hx(&t.header[H_SALT][16..]), "{what}");
        assert_eq!(a["vFrom"], hx(t.v_f), "{what}");
        assert_eq!(a["decoyFee"], q.decoy_fee.to_string(), "{what}");
        assert_eq!(s["vSecondAuditor"].as_array().unwrap().len(), n, "{what}");
        for j in 0..n {
            assert_eq!(a["legs"][j]["ua"], hx(&payee(j)), "{what}");
            assert_eq!(a["legs"][j]["v"], hx(t.v(j)), "{what}");
            let v_a = t.v_a(j).unwrap_or_default();
            assert_eq!(a["legs"][j]["vAuditor"], hx(v_a), "{what}");
            assert_eq!(s["vSecondAuditor"][j], hx(t.v_c(j).unwrap()), "{what}");
        }
        assert_eq!(s["secondAuditorUA"], hx(&C), "{what}");
        assert_eq!(s["secondAuditorKeyVersion"], (0x7D).to_string(), "{what}");
        let auditor = if aud { (AUD, 0x7C) } else { ([0; 32], 0) };
        assert_eq!(s["auditorUA"], hx(&auditor.0), "{what}");
        assert_eq!(s["auditorKeyVersion"], auditor.1.to_string(), "{what}");
        assert_eq!(
            (&s["payId"], &s["recordMode"]),
            (&json!(hx(&PAY_ID)), &json!(0))
        );
        let shown = p.shown();
        assert_eq!((&shown.legs, shown.fee), (&l, 7), "{what}");
        assert!(!shown.proof_needed_by_second_auditor, "{what}");
        assert_eq!(format!("{shown:?}{p:?}"), "SecondShownProvenSecond { .. }");
    }
}

/// On a token with the opening: one payee, the openings in the blob's order under the split identifier, each one that role's own.
#[test]
fn an_opening_token_seals_every_reader_its_part() {
    let b = payer(1);
    let (h, l) = (b.handle(), legs(1));
    for (aud, mode) in [(true, Mode::Hash), (false, Mode::Bundle)] {
        let mut r = read(OPEN);
        if !aud {
            r.auditor = Some(AuditorRead::Off);
        }
        let before = vectors_seals();
        let p = open(&h, 5000, &r, &pay(&l), mode).unwrap();
        assert!(valid(&p));
        assert_eq!(p.openings().len(), 2 + usize::from(aud));
        assert_eq!(vectors_seals() - before, p.openings().len());
        let t = parse_aud2(OP_TRANSFER_AUD2, p.stmt()).unwrap();
        assert_eq!(t.header[H_PSID], PQZL_AUD2_SPLIT_ID);
        assert_eq!(t.header[H_TO], payee(0), "the payee itself, no hash");
        let off = Verification::Offchain { verifier_fee: 3 };
        assert_eq!(t.header[H_ENVELOPE], bind_mode(&[0; 32], mode, off));
        let o: Vec<&[u8]> = p.openings().iter().map(|o| &o[..]).collect();
        assert_eq!(
            t.header[H_MEMO_HASH],
            opening_memo_hash(p.memo(), &p.own_tag(), &o)
        );
        assert_eq!(p.memo().is_empty(), mode == Mode::Bundle);
        let (_, s) = p.args().unwrap();
        assert_eq!(s["uFrom"], hx(t.u_f.unwrap()));
        assert_eq!(s["recordMode"], u8::from(mode == Mode::Bundle));
        let keys: &[&str] = if aud {
            &["openingTo", "openingAuditor", "openingSecondAuditor"]
        } else {
            &["openingTo", "openingSecondAuditor"]
        };
        for (o, k) in p.openings().iter().zip(keys) {
            assert_eq!(s[k]["mlkemCt"], hx(&o[..1568]), "{k}");
            assert_eq!(s[k]["x25519Eph"], hx(&o[1568..1600]), "{k}");
            assert_eq!(s[k]["sealedSeed"], hx(&o[1600..]), "{k}");
        }
        if !aud {
            let none = json!({"mlkemCt": "0x", "x25519Eph": hx(&[0; 32]), "sealedSeed": "0x"});
            assert_eq!(s["openingAuditor"], none);
        }
        assert!(!p.shown().proof_needed_by_second_auditor);
        assert!(p.sign(p.shown(), &b.key).is_ok());
    }
    // an msig payee takes no opening credit, and two payees are no form of such a token
    let mut r = read(OPEN);
    r.parties[0].record.as_mut().unwrap().kind = MSIG;
    let before = counters();
    let got = open(&h, 5000, &r, &pay(&l), Mode::Hash);
    assert_eq!(got, Err(TaxError::Sender(Refused::MsigRecipient)));
    let two = legs(2);
    let got = open(&h, 5000, &read(OPEN), &pay(&two), Mode::Hash);
    assert!(matches!(got, Err(TaxError::Sender(Refused::Input(_)))));
    let got = open(
        &h,
        5000,
        &read(TokenKeyClass::Registry),
        &pay(&l),
        Mode::Hash,
    );
    assert_eq!(got, Err(TaxError::Sender(Refused::NotThisHandle)));
    assert_eq!(counters(), before);
}

/// The holder's word on the exposure of its key of this token, and what is none: absent, of another token, of another chain.
const ACCEPT: AcceptTokenKeyExposure = AcceptTokenKeyExposure {
    chain_uid: UID,
    token: TOKEN,
};
fn unaccepted() -> [Option<AcceptTokenKeyExposure>; 3] {
    let (mut chain_uid, mut token) = (UID, TOKEN);
    (chain_uid[0], token[0]) = (!chain_uid[0], !token[0]);
    [
        None,
        Some(AcceptTokenKeyExposure { token, ..ACCEPT }),
        Some(AcceptTokenKeyExposure {
            chain_uid,
            ..ACCEPT
        }),
    ]
}

/// The key of one token without the opening: C reads such a payment only with its proof (SAU-0040), and the payer is told.
#[test]
fn a_token_key_tells_the_payer_that_c_needs_the_proof() {
    let mut b = payer(1);
    let k =
        b.w.pqz_token_key_without_opening(0, 0, &UID, &TOKEN, 0)
            .unwrap();
    b.c = Chain::new();
    b.c.register(b.ua, &k.pk());
    b.c.shield(&b.ua, 5000);
    let debit = merge(b.debit(7), json!({"pqzVerifyMode": 1})).to_string();
    // every party's key is of a verified registration over the token's scope, which this read states as proven
    let r = read(PLAIN);
    let mut slot0 = [0; 32];
    (slot0[9], slot0[7]) = (1, 1);
    let l = legs(2);
    let said = |slot0: &Word, r: &BuildRead, accept: Option<&AcceptTokenKeyExposure>| {
        let c = &mut KeyCache::default();
        k.prove_transfer_second_auditor(
            slot0,
            &PQZL_ID,
            debit.as_bytes(),
            r,
            &pay(&l),
            Mode::Hash,
            c,
            accept,
        )
    };
    let build = |slot0: &Word, r: &BuildRead| said(slot0, r, Some(&ACCEPT));
    let p = build(&slot0, &r).unwrap();
    assert!(valid(&p) && p.openings().is_empty());
    assert!(p.shown().proof_needed_by_second_auditor);
    let before = counters();
    let argument = Err(TaxError::Sender(Refused::Wallet(Error::Argument)));
    assert_eq!(build(&[0; 32], &r), argument);
    for class in [TokenKeyClass::Registry, TokenKeyClass::OffchainShared, OPEN] {
        assert_eq!(build(&slot0, &read(class)), argument, "{class:?}");
    }
    let not = || TaxError::Sender(Refused::Wallet(Error::TokenKeyExposureNotAccepted));
    let taxed = tax_read(PLAIN);
    for a in unaccepted() {
        assert_eq!(said(&slot0, &r, a.as_ref()).err(), Some(not()), "{a:?}");
        let (d, c) = (debit.as_bytes(), &mut KeyCache::default());
        let e = k.prove_tax_payment_second_auditor(
            &slot0,
            &PQZL_ID,
            d,
            &taxed,
            &tax_pay(true),
            &C,
            Mode::Hash,
            c,
            a.as_ref(),
        );
        assert_eq!(e.err(), Some(not()), "{a:?}");
    }
    assert_eq!(counters(), before);
}

/// One field of the payment or of the read changed at a time: refused, and neither the key, the sealer nor the prover was used.
#[test]
fn a_transfer_is_refused_before_the_key() {
    let b = payer(5000);
    let (r, l) = (read(TokenKeyClass::Registry), legs(2));
    let good = pay(&l);
    let before = counters();
    let input = |r: &BuildRead, p: &SecondTransfer, what: &str| {
        let got = b.build(r, p);
        assert!(
            matches!(got, Err(TaxError::Sender(Refused::Input(_)))),
            "{what}: {got:?}"
        );
    };
    for (c, what) in [
        ([0; 32], "no C"),
        (b.ua, "C pays"),
        (payee(1), "C is paid"),
        (AUD, "C is the token's auditor"),
    ] {
        let second_auditor = c;
        input(
            &r,
            &SecondTransfer {
                second_auditor,
                ..good
            },
            what,
        );
    }
    for (ua, what) in [
        ([0; 32], "nobody is paid"),
        (pqz_pool_sink(), "the pool's sink"),
        (b.ua, "the payer is paid"),
    ] {
        let l = [(payee(0), 1), (ua, 1)];
        input(&r, &SecondTransfer { legs: &l, ..good }, what);
    }
    for n in [0, 3, 5] {
        let l = legs(n);
        input(
            &r,
            &SecondTransfer { legs: &l, ..good },
            "a form the relation has not",
        );
    }
    let one = legs(1);
    for (l, decoy_fee) in [(&one, 1), (&l, 4), (&l, u64::MAX)] {
        let p = SecondTransfer {
            legs: l,
            decoy_fee,
            ..good
        };
        input(&r, &p, "a decoy fee");
    }
    let tax = |r: &BuildRead, p: &SecondTransfer, e: TaxRefusal| {
        assert_eq!(b.build(r, p), Err(TaxError::Tax(e)));
    };
    // C has another party's key, and another party has C's
    let mut same = r.clone();
    same.parties[9].key = same.parties[0].key.clone();
    tax(&same, &good, TaxRefusal::EqualKeys);
    let mut own = r.clone();
    own.parties[9].key = Some(b.k.pk());
    tax(&own, &good, TaxRefusal::EqualKeys);
    let mut unread = r.clone();
    unread.auditor = None;
    tax(&unread, &good, TaxRefusal::ReadUnverified);
    let mut absent = r.clone();
    absent.parties.pop();
    assert!(b.build(&absent, &good).is_err(), "C was not read");
    let mut keyless = r.clone();
    keyless.parties[9].record = None;
    assert!(b.build(&keyless, &good).is_err(), "C has no key");
    let mut other = r.clone();
    other.token = [1; 20];
    let argument = Err(TaxError::Sender(Refused::Wallet(Error::Argument)));
    assert_eq!(b.build(&other, &good), argument);
    for class in [PLAIN, OPEN, TokenKeyClass::OffchainShared] {
        assert_eq!(b.build(&read(class), &good), argument, "{class:?}");
    }
    assert_eq!(counters(), before);
    // the balance is the last check and the only one that uses the key
    let l = [(payee(0), 4993)];
    assert!(valid(&b.build(&r, &pay(&l)).unwrap()), "spent whole");
    let l = [(payee(0), 4994)];
    tax(&r, &pay(&l), TaxRefusal::BalanceBelowTotal);
    let l = [(payee(0), u64::MAX), (payee(1), u64::MAX)];
    tax(&r, &pay(&l), TaxRefusal::BalanceBelowTotal);
}

/// The signature is over the statement, the proof, C and its key version, `payId` and the record mode, of the shown payment only.
#[test]
fn the_signature_is_over_what_was_shown() {
    let b = payer(5000);
    let l = legs(1);
    let p = b.build(&read(TokenKeyClass::Registry), &pay(&l)).unwrap();
    let td = p.typed_data().unwrap();
    assert_eq!(td.primary_type(), "PqzSecondAuditorAuth");
    let v = td.to_value();
    let m = &v["message"];
    let word = |i: usize| hx(&p.stmt()[32 * i..32 * i + 32]);
    assert_eq!(m["op"].to_string().trim_matches('"'), "18");
    for (k, want) in [
        ("psid", word(H_PSID)),
        ("from", hx(&b.ua)),
        ("to", word(H_TO)),
        ("memoHash", word(H_MEMO_HASH)),
        ("bodyHash", hx(&keccak256(&p.stmt()[st::HEADER_BYTES..]))),
        ("proofHash", hx(&keccak256(p.proof()))),
        ("auditorUA", hx(&AUD)),
        ("secondAuditorUA", hx(&C)),
        ("payId", hx(&PAY_ID)),
    ] {
        assert_eq!(m[k], want, "{k}");
    }
    assert!(p.sign(p.shown(), &b.key).is_ok());
    for i in 0..6 {
        let mut s = p.shown().clone();
        match i {
            0 => s.second_auditor = [1; 32],
            1 => s.second_auditor_key_version += 1,
            2 => s.pay_id = [1; 32],
            3 => s.legs[0].1 += 1,
            4 => s.fee += 1,
            _ => s.proof_needed_by_second_auditor = true,
        }
        assert_eq!(
            p.sign(&s, &b.key).err(),
            Some(TaxError::Sender(Refused::NotShown)),
            "{i}"
        );
    }
    let another = b.w.ua_key(KIND, 0, 1).unwrap();
    assert!(p.sign(p.shown(), &another).is_err());
    // the signature is this payer's over the digest under the debits' purpose, and no generic route signs the struct
    let purpose = scaas_ua::purpose_tag("zether-auth").unwrap();
    let m = scaas_ua::ua_message(KIND, &purpose, &td.digest().unwrap()).unwrap();
    let sig = p.sign(p.shown(), &b.key).unwrap().signature;
    let kd = b.key.key_data();
    assert!(scaas_ua::verify::verify(KIND, &kd, &m, &sig, false, true));
    let expect = Expect::Op {
        op: "PqzSecondAuditorAuth".into(),
        contract: TOKEN,
        chain_id: CHAIN_ID,
        chain_uid: UID,
        message: v["message"].clone(),
        max_fee: "0".into(),
        fee_recipient: None,
        relayer: None,
        now: 0,
        max_window: 0,
    };
    assert_eq!(sign_scaas(&b.key, &td, expect).err(), Some(Error::Argument));
}

// ------------------------------------------------------------------------------------------------ the taxed payment (SAU-0024)

const TAX: Word = [0x7A; 32];
const FEE: Word = [0x7B; 32];

/// [`read`] with the payee's tax account, a fee payee and the terms: class 1 exactly 10 %, a net of at least 500, a hidden fee of 1 %.
fn tax_read(class: TokenKeyClass) -> BuildRead<'static> {
    let mut r = read(class);
    r.tax_account = Some(TAX);
    r.parties.extend([party(TAX, 0x7A), party(FEE, 0x7B)]);
    r.terms = Some(TermsRead {
        classes: vec![TaxClass {
            id: 1,
            retired: false,
            words: TaxWords {
                rate_lo: 100_000,
                floor: 0,
                rate_hi: 100_000,
                cap: 0,
            },
        }],
        min_amt: 500,
        fee_rate_lo: 10_000,
        fee_floor: 0,
    });
    r
}
/// 1,000 net, 100 tax and, with `fee`, a hidden fee of 13.
fn tax_pay(fee: bool) -> TaxPayment {
    TaxPayment {
        payee: payee(0),
        net: 1000,
        tax: 100,
        stated: StatedTax::Nothing,
        class: Some(1),
        hidden_fee: fee.then_some(HiddenFee {
            payee: FEE,
            amount: 13,
        }),
        audited: true,
        reference: PayReference::None,
    }
}
fn sealed_reference() -> PayReference {
    PayReference::Sealed {
        meta: PayMeta {
            salt: [0x5A; 32],
            pay_no: [0x9A; 32],
            save: false,
            schema: 0,
            body: vec![],
        },
        to: SealTo::PaymentGroup,
    }
}
fn tax_valid(p: &ProvenSecondTax) -> bool {
    pqzl::verify_fast(OP_TRANSFER_TAX_AUD2, p.stmt(), p.proof()) == Ok(true)
}
impl Payer {
    fn build_tax(
        &self,
        r: &BuildRead,
        p: &TaxPayment,
        c: &Word,
    ) -> Result<ProvenSecondTax, TaxError> {
        let (d, cache) = (self.debit(7).to_string(), &mut KeyCache::default());
        self.k
            .prove_tax_payment_second_auditor(d.as_bytes(), r, p, c, Mode::Hash, cache)
    }
}
fn open_tax(
    h: &PqzKeyHandle,
    r: &BuildRead,
    p: &TaxPayment,
    c: &Word,
) -> Result<ProvenSecondTax, TaxError> {
    let d = Debit {
        token: TOKEN,
        last_debit: 0,
        own: None,
        window: &[],
        shield_in: 5000,
    };
    let t = DebitTerms {
        chain_id: CHAIN_ID,
        registry: REG,
        send_counter: 0,
        p_last: 0,
        beneficiary_ua: [0xBE; 32],
        confidential_fee: 2,
        verifier_fee: 3,
        valid_until_block: 5000,
        envelope_binding: [0; 32],
    };
    h.prove_tax_payment_second_auditor(&d, &t, r, p, c, Mode::Hash, &mut KeyCache::default())
}

/// Every form `(S, F, A)`: the proof verifies, the arguments are the statement's parts, each `u` in the field of its group's own.
#[test]
fn every_taxed_form_proves_and_names_its_parts() {
    let b = payer(5000);
    let h = b.handle();
    for i in 0..8 {
        let (split, fee, aud) = (i & 4 != 0, i & 2 != 0, i & 1 != 0);
        let what = format!("opening {split}, fee leg {fee}, the token's auditor {aud}");
        let mut r = tax_read(if split { OPEN } else { TokenKeyClass::Registry });
        if !aud {
            r.auditor = Some(AuditorRead::Off);
        }
        let mut q = tax_pay(fee);
        if split {
            q.reference = sealed_reference();
        }
        let p = if split {
            open_tax(&h, &r, &q, &C)
        } else {
            b.build_tax(&r, &q, &C)
        };
        let p = p.unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert!(tax_valid(&p), "{what}");
        let t = parse_aud2(OP_TRANSFER_TAX_AUD2, p.stmt()).unwrap();
        assert_eq!((t.form.split, t.form.fee, t.form.aud), (split, fee, aud));
        assert_eq!(t.pk_c, pk(0x7D), "{what}");
        let legs: &[u8] = if fee {
            &[0x40, 0x7A, 0x7B]
        } else {
            &[0x40, 0x7A]
        };
        let pks: Vec<u8> = legs.iter().flat_map(|b| pk(*b)).collect();
        assert_eq!(t.pks, pks, "{what}");
        let block = t.block.unwrap();
        assert_eq!((block.payee, block.tax_account), (payee(0), TAX), "{what}");

        let (a, s) = p.args().unwrap();
        assert_eq!(names(&a), fields("IPqzTaxedPayment", "PqzPayWithTaxArgs"));
        let own = fields("IPqzSecondAuditor", "PqzTaxSecondAuditorArgs");
        assert_eq!(names(&s), own);
        assert_eq!(a["uPay"], hx(t.u(0)), "{what}");
        let apart = t.form.place[1].0 != 0;
        assert_eq!(s["uTax"], hx(if apart { t.u(1) } else { &[] }), "{what}");
        let u_fee = if fee && !apart { t.u(2) } else { &[] };
        assert_eq!(a["uFee"], hx(u_fee), "{what}");
        assert_eq!(a["uFrom"], hx(t.u_f.unwrap_or_default()), "{what}");
        assert_eq!(s["vNetSecondAuditor"], hx(t.v_c(0).unwrap()), "{what}");
        assert_eq!(
            (&a["vNet"], &a["vTax"]),
            (&json!(hx(t.v(0))), &json!(hx(t.v(1))))
        );
        assert_eq!(s["secondAuditorUA"], hx(&C), "{what}");
        assert_eq!(s["secondAuditorKeyVersion"], (0x7D).to_string(), "{what}");

        // the openings in the order `memoHash` covers: C's after the payment group's, before the fee's
        let mut o = p.openings().iter();
        for (on, x) in [
            (true, &a["openingPayee"]),
            (true, &a["openingTax"]),
            (aud, &a["openingAuditor"]),
            (true, &s["openingSecondAuditor"]),
            (fee, &a["openingFeePayee"]),
            (fee && aud, &a["openingFeeAuditor"]),
        ] {
            let want = match o.next_if_on(split && on) {
                Some(o) => hx(&o[..1568]),
                None => "0x".into(),
            };
            assert_eq!(x["mlkemCt"], want, "{what}");
        }
        assert!(o.next().is_none(), "{what}");
        let tag = p.own_tag();
        let memo = if split {
            let o: Vec<&[u8]> = p.openings().iter().map(|o| &o[..]).collect();
            opening_memo_hash(p.memo(), &tag, &o)
        } else {
            keccak256(&[p.memo(), &tag].concat())
        };
        assert_eq!(t.header[H_MEMO_HASH], memo, "{what}");

        // whoever holds an opening of the payment group reads the sealed reference, C too
        let readers = [Some(payee(0)), Some(TAX), aud.then_some(AUD), Some(C)];
        let readers: Vec<Word> = readers.into_iter().flatten().collect();
        let want = if split { readers } else { vec![] };
        assert_eq!(p.shown().tax.pay_no_readers, want, "{what}");
        assert_eq!(p.shown().second_auditor_reads_tax, split, "{what}");
        assert_eq!(p.sealed_ref().is_some(), split, "{what}");
        assert!(p.sign(p.shown(), &b.key).is_ok(), "{what}");
    }
}
trait NextIfOn: Iterator {
    fn next_if_on(&mut self, on: bool) -> Option<Self::Item> {
        if on {
            self.next()
        } else {
            None
        }
    }
}
impl<I: Iterator> NextIfOn for I {}

/// C and each party of a taxed payment, their keys and, with a fee leg on an opening token, the opening KEM keys.
#[test]
fn a_taxed_payment_is_refused_before_the_key() {
    let b = payer(5000);
    let r = tax_read(TokenKeyClass::Registry);
    let before = counters();
    for c in [[0; 32], b.ua, payee(0), TAX, FEE, AUD] {
        let got = b.build_tax(&r, &tax_pay(true), &c);
        assert!(
            matches!(got, Err(TaxError::Sender(Refused::Input(_)))),
            "{c:?}: {got:?}"
        );
    }
    for i in [0, 8, 10, 11] {
        let mut same = r.clone();
        same.parties[9].key = same.parties[i].key.clone();
        let got = b.build_tax(&same, &tax_pay(true), &C);
        assert_eq!(got, Err(TaxError::Tax(TaxRefusal::EqualKeys)), "{i}");
    }
    let mut own = r.clone();
    own.parties[9].key = Some(b.k.pk());
    let got = b.build_tax(&own, &tax_pay(true), &C);
    assert_eq!(got, Err(TaxError::Tax(TaxRefusal::EqualKeys)));
    let h = b.handle();
    let mut same = tax_read(OPEN);
    same.parties[9].open_kem = same.parties[11].open_kem.clone();
    let got = open_tax(&h, &same, &tax_pay(true), &C);
    assert_eq!(got, Err(TaxError::Tax(TaxRefusal::EqualOpeningKeys)));
    assert_eq!(counters(), before);
    // without a fee leg nobody of that key is in the payment
    assert!(tax_valid(
        &open_tax(&h, &same, &tax_pay(false), &C).unwrap()
    ));
}

/// The payer's authorization names C and its key version beside the taxed payment's own words, under that payment's purpose.
#[test]
fn a_taxed_payment_is_signed_under_the_tax_purpose() {
    let b = payer(5000);
    let r = tax_read(TokenKeyClass::Registry);
    let p = b.build_tax(&r, &tax_pay(true), &C).unwrap();
    let td = p.typed_data().unwrap();
    assert_eq!(td.primary_type(), "PqzTaxSecondAuditorAuth");
    let v = td.to_value();
    let m = &v["message"];
    let head = st::HEADER_BYTES + TAX_BLOCK_BYTES;
    for (k, want) in [
        ("payee", hx(&payee(0))),
        ("taxAccount", hx(&TAX)),
        ("feePayee", hx(&FEE)),
        ("bodyHash", hx(&keccak256(&p.stmt()[head..]))),
        ("proofHash", hx(&keccak256(p.proof()))),
        ("auditorUA", hx(&AUD)),
        ("secondAuditorUA", hx(&C)),
    ] {
        assert_eq!(m[k], want, "{k}");
    }
    assert_eq!(m["op"].to_string().trim_matches('"'), "19");
    let digest = td.digest().unwrap();
    let sig = p.sign(p.shown(), &b.key).unwrap().signature;
    let verified = |purpose: &Word| {
        let m = scaas_ua::ua_message(KIND, purpose, &digest).unwrap();
        scaas_ua::verify::verify(KIND, &b.key.key_data(), &m, &sig, false, true)
    };
    assert!(verified(&scaas_ua::pqz_tax_auth_purpose_tag()));
    assert!(!verified(&scaas_ua::purpose_tag("zether-auth").unwrap()));
    for i in 0..6 {
        let mut s = p.shown().clone();
        match i {
            0 => s.second_auditor = [1; 32],
            1 => s.second_auditor_key_version += 1,
            2 => s.tax.net += 1,
            3 => s.tax.pay_no_readers.push(C),
            4 => s.second_auditor_reads_tax ^= true,
            _ => s.proof_needed_by_second_auditor = true,
        }
        let not_shown = Some(TaxError::Sender(Refused::NotShown));
        assert_eq!(p.sign(&s, &b.key).err(), not_shown, "{i}");
    }
}

// ------------------------------------------------------------------------------------------------ the entry it leaves

/// The version of a party's keys, one byte that makes its PQZ key and its opening KEM key too ([`party`]).
fn version(ua: &Word) -> u64 {
    let byte = |j: usize| 0x40 + j as u64;
    match ua {
        &AUD => 0x7C,
        &C => 0x7D,
        &TAX => 0x7A,
        &FEE => 0x7B,
        ua => byte((0..8).position(|j| payee(j) == *ua).unwrap()),
    }
}
/// `OFFCHAIN`, the token's own key and the opening.
fn slot0(opening: bool) -> Word {
    let mut w = [0; 32];
    (w[9], w[7], w[6]) = (1, 1, opening.into());
    w
}
/// The party `ua`'s handle of the opening token.
fn holder(ua: Word) -> PqzKeyHandle {
    holder_of(ua, 0x0130)
}
fn holder_of(ua: Word, kind: u16) -> PqzKeyHandle {
    let b = version(&ua) as u8;
    let scope = Scope {
        account: 0,
        index: 0,
        ua,
        kind,
        chain_uid: UID,
        token: Some(TOKEN),
        version: b.into(),
    };
    PqzKeyHandle::vectors_from_secrets(&[b; 32], &[b; 96], &scope).unwrap()
}
fn leg_keys(ua: &Word) -> (Vec<u8>, Vec<u8>) {
    let b = version(ua) as u8;
    (pk(b), pqz_ffi::opening::open_kem_pk(&[b; 96]).to_vec())
}

/// A payment on an opening token, stored as the contract stores it: whoever holds a credit of it accepts its own from its own slot and
/// spends it, the state's auditor reads each group, C the payment and the tax.
#[test]
fn every_reader_takes_what_the_builder_left() {
    let b = payer(1);
    let h = b.handle();
    let uas = [payee(0), TAX, FEE, AUD, C];
    let held: Vec<_> = uas.iter().map(leg_keys).collect();
    let key = |i: usize| {
        Some(VersionedKeys {
            version: version(&uas[i]),
            keys: LegKeys {
                pk: &held[i].0,
                kem_pk: &held[i].1,
            },
        })
    };
    let keys = SecondKeys {
        payee: key(0),
        tax_account: key(1),
        fee_payee: key(2),
        auditor: Some(LandingAuditor {
            version: version(&AUD),
            keys: AuditorKeys {
                ua: AUD,
                pk: &held[3].0,
                kem_pk: &held[3].1,
            },
        }),
        second_auditor: key(4),
    };
    let reads = Reads {
        block: 80,
        finalized: true,
        strict_majority: true,
    };
    for i in 0..6 {
        let (taxed, fee, aud) = (i < 4, i < 2, i % 2 == 0);
        let what = format!("taxed {taxed}, fee leg {fee}, the token's auditor {aud}");
        let mut r = tax_read(OPEN);
        if !aud {
            r.auditor = Some(AuditorRead::Off);
        }
        let landed = |op, stmt: &[u8], legs: &[Word], own_tag, openings: &[Vec<u8>], sealed| {
            let parts = stored::Parts {
                chain_id: CHAIN_ID,
                slot0: slot0(true),
                slot2: PQZL_SPLIT_ID,
                legs,
                auditor: aud.then_some(AUD),
                second_auditor: C,
                version: &version,
                own_tag,
                openings,
                sealed_ref: sealed,
            };
            stored::Landed::of(op, stmt, &parts)
        };
        let memo;
        let (l, amounts) = if taxed {
            let mut q = tax_pay(fee);
            q.reference = sealed_reference();
            let p = open_tax(&h, &r, &q, &C).unwrap();
            let legs = &uas[..if fee { 3 } else { 2 }];
            memo = p.memo()[16..].to_vec();
            let (tag, sealed) = (p.own_tag(), p.sealed_ref());
            let l = landed(
                OP_TRANSFER_TAX_AUD2,
                p.stmt(),
                legs,
                tag,
                p.openings(),
                sealed,
            );
            (l, vec![1000, 100, 13])
        } else {
            let p = open(&h, 5000, &r, &pay(&legs(1)), Mode::Hash).unwrap();
            memo = p.memo()[16..].to_vec();
            let (tag, o) = (p.own_tag(), p.openings());
            let l = landed(OP_TRANSFER_AUD2, p.stmt(), &uas[..1], tag, o, None);
            (l, vec![100])
        };
        let at = l.at();
        let of_legs = if fee {
            3
        } else if taxed {
            2
        } else {
            1
        };
        for j in 0..of_legs {
            let v = [16 + PKP, 48 + PKP + (2 + usize::from(aud)) * VP, PKP][j];
            let u = if j == 2 { 0 } else { 16 };
            let blobs = [[0xB1; 20], [0xB2; 20]];
            let mut slot = [0; 32];
            slot[..20].copy_from_slice(&blobs[j / 2]);
            slot[20..22].copy_from_slice(&(u as u16).to_be_bytes());
            slot[22..24].copy_from_slice(&(v as u16).to_be_bytes());
            slot[31] = 77;
            let c = SecondCredit {
                index: 3,
                slot,
                at: SecondAt {
                    list_word: None,
                    ..at
                },
                blobs,
                reads,
            };
            let own = holder(uas[j]);
            let got = own.check_second_auditor_credit(&c, &keys).expect(&what);
            let Checked::Accepted(a, n) = &got.outcome else {
                panic!("{what}: leg {j} is skipped");
            };
            assert_eq!((*n, usize::from(got.leg)), (amounts[j], j), "{what}");
            assert_eq!(got.second_reads, (j < 2).then_some(true), "{what}");
            let other = [amounts.get(1), amounts.first(), None][j].copied();
            assert_eq!(got.other, other, "{what}");
            assert_eq!(got.reference.is_some(), taxed && j < 2, "{what}");
            assert_eq!(got.named.second_auditor, C, "{what}");
            // the acceptance is of these bytes, and the credit is spent as any other
            let code = if j == 2 {
                l.other.as_deref()
            } else {
                Some(&l.main[..])
            };
            let window = [WindowEntry {
                token: TOKEN,
                index: 3,
                slot,
                code,
                accepted: Some(a),
            }];
            let d = Debit {
                token: TOKEN,
                last_debit: 0,
                own: None,
                window: &window,
                shield_in: 1,
            };
            assert_eq!(
                own.open_debit(&d).unwrap().balance,
                amounts[j] + 1,
                "{what}"
            );
            // a group's audited credit needs final reads of a strict majority: else no outcome (MOK-0006)
            let group = holder_of(uas[j], MSIG);
            let mut loose = c;
            loose.reads.strict_majority = false;
            let got = group.check_second_auditor_credit(&loose, &keys);
            match aud {
                true => assert_eq!(got, Err(Refused::Input(NOT_CHECKED)), "{what}"),
                false => assert!(got.is_ok(), "{what}"),
            }
            let got = group.check_second_auditor_credit(&c, &keys).unwrap();
            assert!(matches!(got.outcome, Checked::Accepted(_, n) if n == amounts[j]));
            // the same credit in the other blob's slot, or without the blob its leg stands in
            let mut moved = c;
            moved.slot[..20].copy_from_slice(&blobs[1 - j / 2]);
            assert!(
                own.check_second_auditor_credit(&moved, &keys).is_err(),
                "{what}"
            );
        }
        let a = holder(AUD);
        for (group, of) in [
            (SecondGroup::Payment, 0..of_legs.min(2)),
            (SecondGroup::Fee, 2..3),
        ] {
            let got = a.audit_second_auditor_entry(&at, &keys, group);
            if !aud {
                assert_eq!(got.err(), Some(Refused::NotThisHandle), "{what}");
            } else if of.start < of_legs {
                let got = got.unwrap().expect(&what);
                let want: Vec<_> = of.map(|j| (Some(amounts[j]), true)).collect();
                assert_eq!(got.legs, want, "{what}");
                let payment = group == SecondGroup::Payment;
                assert_eq!(got.second_reads, payment.then_some(true), "{what}");
                assert_eq!(got.reference.is_some(), payment && taxed, "{what}");
            } else {
                assert!(
                    matches!(got, Err(Refused::Input(_))),
                    "{what}: no such group"
                );
            }
        }
        let got = holder(C)
            .read_second_auditor(&at, &keys)
            .unwrap()
            .expect(&what);
        // a group named as C reads through its operator's wallet, the same (MOK-0004)
        let group = holder_of(C, MSIG).read_second_auditor(&at, &keys).unwrap();
        assert_eq!(group.expect(&what).read, got.read, "{what}");
        assert_eq!(got.read.legs, [(payee(0), Some(amounts[0]))], "{what}");
        assert_eq!(got.tax, amounts.get(1).copied(), "{what}");
        assert_eq!(got.read.payer, Some((b.ua, 0)), "{what}");

        // the payer: the past debit opened again, and the next one from what it left
        let amounts = amounts[..of_legs].to_vec();
        let left = 5000 - 5 - amounts.iter().sum::<u64>();
        let sent = SecondSentAt {
            at,
            sealed_memo: Some(&memo),
            reference: ReferenceKeys::Group {
                pk_payee: &held[0].0,
                pk_tax: &held[1].0,
            },
        };
        let got = h.read_sent_second_auditor(&sent).unwrap();
        assert_eq!((got.balance, got.amounts), (left, Some(amounts)), "{what}");
        assert_eq!(got.reference.is_some(), taxed, "{what}");
        let another = holder(payee(0)).read_sent_second_auditor(&sent).err();
        assert_eq!(another, Some(Refused::Wallet(Error::Argument)), "{what}");
        let own = at.own_part().unwrap();
        let next = Debit {
            token: TOKEN,
            last_debit: 1,
            own: Some(own),
            window: &[],
            shield_in: 9,
        };
        assert_eq!(h.open_debit(&next).unwrap().balance, left + 9, "{what}");
        let other = Own {
            own_tag: [1; 32],
            ..own
        };
        let next = Debit {
            own: Some(other),
            ..next
        };
        assert_eq!(h.open_debit(&next).err(), Some(Refused::OwnTag), "{what}");
    }
}

/// The payer's own past payments of a token without the opening, a transfer to several and a taxed one, by its registry key.
#[test]
fn the_payer_opens_its_past_payments_again() {
    let b = payer(5000);
    let r = tax_read(TokenKeyClass::Registry);
    let l = legs(4);
    let p = b.build(&r, &pay(&l)).unwrap();
    let q = b.build_tax(&r, &tax_pay(true), &C).unwrap();
    let four: Vec<Word> = l.iter().map(|x| x.0).collect();
    for (op, stmt, own_tag, memo, legs, amounts) in [
        (
            OP_TRANSFER_AUD2,
            p.stmt(),
            p.own_tag(),
            p.memo(),
            four,
            vec![100, 101, 102, 103],
        ),
        (
            OP_TRANSFER_TAX_AUD2,
            q.stmt(),
            q.own_tag(),
            q.memo(),
            vec![payee(0), TAX, FEE],
            vec![1000, 100, 13],
        ),
    ] {
        let parts = stored::Parts {
            chain_id: CHAIN_ID,
            slot0: [0; 32],
            slot2: PQZL_ID,
            legs: &legs,
            auditor: Some(AUD),
            second_auditor: C,
            version: &version,
            own_tag,
            openings: &[],
            sealed_ref: None,
        };
        let stored = stored::Landed::of(op, stmt, &parts);
        let sent = SecondSentAt {
            at: stored.at(),
            sealed_memo: Some(&memo[16..]),
            reference: ReferenceKeys::None,
        };
        let got = b.k.read_sent_second_auditor(&sent).unwrap();
        let left = 5000 - 7 - amounts.iter().sum::<u64>();
        assert_eq!((got.balance, got.amounts), (left, Some(amounts)));
        let used = vectors_key_uses();
        let another = b.w.pqz_key(0, 1).unwrap();
        let argument = Some(Error::Argument);
        assert_eq!(another.read_sent_second_auditor(&sent).err(), argument);
        let mut opening = sent;
        opening.at.slot0 = slot0(true);
        assert_eq!(b.k.read_sent_second_auditor(&opening).err(), argument);
        assert_eq!(vectors_key_uses(), used, "nothing decrypted");
    }
}

// ------------------------------------------------------------------------------------------------ the excepted class (SAU-0040)

/// C's key of a token without the opening reads an entry only by the proof of the statement state gives: a transfer, then a taxed payment
/// that starts from what the transfer left. Each word of the source changed alone, and no proof at all, is `ProofUnavailable`; each word of the
/// state changed alone is no answer; C's key is not used for any of them.
#[test]
fn c_reads_a_token_whose_verifier_signs_only_by_the_proof() {
    let mut b = payer(1);
    let w = &b.w;
    let token_key = |i| {
        w.pqz_token_key_without_opening(0, i, &UID, &TOKEN, 0)
            .unwrap()
    };
    let (k, kc) = (token_key(0), token_key(1));
    b.c = Chain::new();
    b.c.register(b.ua, &k.pk());
    let mut r = tax_read(PLAIN);
    r.parties[9].key = Some(kc.pk());
    let l = legs(2);
    let mut keys: Vec<(Word, u64, Vec<u8>)> = [payee(0), payee(1), TAX, FEE, AUD]
        .iter()
        .map(|ua| (*ua, version(ua), leg_keys(ua).0))
        .collect();
    keys.push((b.ua, 0, k.pk()));
    let keys: Vec<KeyAt> = (keys.iter())
        .map(|(ua, version, pk)| KeyAt {
            ua: *ua,
            version: *version,
            pk,
        })
        .collect();
    let pk_c = kc.pk();
    let c = SecondKey {
        ua: C,
        version: version(&C),
        registered: &pk_c,
    };
    let landed = SecondLanded {
        fee: LandedFee {
            fee: 7,
            verifier_fee: 0,
        },
        terms: LandedTerms {
            words: r.terms.as_ref().unwrap().classes[0].words,
            min_amt: 500,
            fee_rate_lo: 10_000,
            fee_floor: 0,
        },
    };
    let mut before: Option<stored::Landed> = None;
    for op in [OP_TRANSFER_AUD2, OP_TRANSFER_TAX_AUD2] {
        b.c.shield(&b.ua, 5000);
        let acct = b.c.acct(&b.ua).clone();
        let (at, slot) = acct
            .pending
            .last_key_value()
            .map(|(i, s)| (*i, *s))
            .unwrap();
        let debit = merge(b.debit(7), json!({"pqzVerifyMode": 1})).to_string();
        let (s0, cache) = (slot0(false), &mut KeyCache::default());
        let (stmt, proof, own_tag, of_legs, amounts) = if op == OP_TRANSFER_AUD2 {
            let p = k.prove_transfer_second_auditor(
                &s0,
                &PQZL_ID,
                debit.as_bytes(),
                &r,
                &pay(&l),
                Mode::Hash,
                cache,
                Some(&ACCEPT),
            );
            let p = p.unwrap();
            let legs = vec![payee(0), payee(1)];
            (
                p.stmt().to_vec(),
                p.proof().to_vec(),
                p.own_tag(),
                legs,
                vec![100, 101],
            )
        } else {
            let p = k.prove_tax_payment_second_auditor(
                &s0,
                &PQZL_ID,
                debit.as_bytes(),
                &r,
                &tax_pay(true),
                &C,
                Mode::Hash,
                cache,
                Some(&ACCEPT),
            );
            let p = p.unwrap();
            let legs = vec![payee(0), TAX, FEE];
            // C has no copy of the tax leg nor of the fee leg
            (
                p.stmt().to_vec(),
                p.proof().to_vec(),
                p.own_tag(),
                legs,
                vec![1000],
            )
        };
        let parts = stored::Parts {
            chain_id: CHAIN_ID,
            slot0: s0,
            slot2: PQZL_ID,
            legs: &of_legs,
            auditor: Some(AUD),
            second_auditor: C,
            version: &version,
            own_tag,
            openings: &[],
            sealed_ref: None,
        };
        let entry = stored::Landed::of(op, &stmt, &parts);
        // the debit as the chain records it
        let t = parse_aud2(op, &stmt).unwrap();
        let num = |i: usize| st::word_u64(&t.header[i]).unwrap();
        let v_f = pqz_chain::pack(t.v_f);
        let v_at = entry
            .main
            .windows(v_f.len())
            .position(|x| x == v_f)
            .unwrap()
            - 1;
        let ptr = b.c.put(entry.main[1..].to_vec());
        let (p, shield_in) = (num(st::H_P), num(st::H_SHIELD_IN));
        b.c.debit(&b.ua, 0, ptr, 16, v_at, p, shield_in);
        let words = b.c.recs[&(b.ua, num(st::H_SEND_COUNTER))];
        let window = [PendingAt {
            index: at,
            slot,
            code: None,
        }];
        let source = SecondProof {
            proof: &proof,
            beneficiary_ua: t.header[st::H_BENEFICIARY],
            fee: 7,
            valid_until_block: num(st::H_VALID_UNTIL),
            memo_hash: t.header[H_MEMO_HASH],
            envelope_binding: t.header[H_ENVELOPE],
        };
        let prev_at = before.as_ref().map(stored::Landed::at);
        let good = SecondProven {
            at: entry.at(),
            registry: REG,
            record: [words.0, words.1],
            predecessor: prev_at.as_ref().map(|at| Predecessor {
                code: at.code,
                record: None,
                second: Some(at),
            }),
            window: &window,
            keys: &keys,
            landed: (op == OP_TRANSFER_TAX_AUD2).then_some(landed),
            source: Some(source),
        };
        let SecondOutcome::Read(got) = kc.read_second_auditor(&good, &c, Some(&ACCEPT)).unwrap()
        else {
            panic!("op {op}: the proof is refused");
        };
        let want: Vec<_> = of_legs
            .iter()
            .copied()
            .zip(amounts.iter().map(|a| Some(*a)))
            .collect();
        assert_eq!(got.legs, want, "op {op}");
        let shown = kc
            .disclose_second_auditor(&good, &c, 0, Some(&ACCEPT))
            .unwrap()
            .unwrap();
        assert_eq!(shown.amount, amounts[0]);

        // the payer's own read of it, on its word too
        let sent = SecondSentAt {
            at: entry.at(),
            sealed_memo: None,
            reference: ReferenceKeys::None,
        };
        assert!(k.read_sent_second_auditor(&sent, Some(&ACCEPT)).is_ok());

        let used = vectors_key_uses();
        let not = Some(Error::TokenKeyExposureNotAccepted);
        for a in unaccepted() {
            let got = kc.read_second_auditor(&good, &c, a.as_ref());
            assert_eq!(got.err(), not, "op {op}: {a:?}");
            let got = kc.disclose_second_auditor(&good, &c, 0, a.as_ref());
            assert_eq!(got.err(), not, "op {op}: {a:?}");
            let got = k.read_sent_second_auditor(&sent, a.as_ref());
            assert_eq!(got.err(), not, "op {op}: {a:?}");
        }
        let unavailable = |what: &str, p: SecondProven| {
            let got = kc.read_second_auditor(&p, &c, Some(&ACCEPT));
            assert_eq!(got, Ok(SecondOutcome::ProofUnavailable), "op {op}: {what}");
            assert_eq!(
                kc.disclose_second_auditor(&p, &c, 0, Some(&ACCEPT)),
                Ok(None),
                "{what}"
            );
        };
        let with = |source| SecondProven {
            source: Some(source),
            ..good
        };
        unavailable(
            "no source",
            SecondProven {
                source: None,
                ..good
            },
        );
        let mut bad = proof.clone();
        bad[proof.len() / 2] ^= 1;
        unavailable(
            "another proof",
            with(SecondProof {
                proof: &bad,
                ..source
            }),
        );
        unavailable(
            "an empty proof",
            with(SecondProof {
                proof: &[],
                ..source
            }),
        );
        let other = [1; 32];
        unavailable(
            "the beneficiary",
            with(SecondProof {
                beneficiary_ua: other,
                ..source
            }),
        );
        unavailable(
            "the memo",
            with(SecondProof {
                memo_hash: other,
                ..source
            }),
        );
        unavailable(
            "the binding",
            with(SecondProof {
                envelope_binding: other,
                ..source
            }),
        );
        let valid_until_block = source.valid_until_block + 1;
        unavailable(
            "the bound",
            with(SecondProof {
                valid_until_block,
                ..source
            }),
        );
        if op == OP_TRANSFER_AUD2 {
            unavailable("the fee", with(SecondProof { fee: 8, ..source }));
        } else {
            // the landing's fee is the state's: what the source says of it is not read
            let more = with(SecondProof { fee: 8, ..source });
            assert!(matches!(
                kc.read_second_auditor(&more, &c, Some(&ACCEPT)),
                Ok(SecondOutcome::Read(_))
            ));
        }
        // a crafted copy for C, which the token's verifier let in: the proof is not of it
        let mut crafted = entry.main.clone();
        let copy = pqz_chain::pack(t.v_c(0).unwrap());
        let i = crafted.windows(copy.len()).position(|x| x == copy).unwrap();
        crafted[i + 9] ^= 1;
        let at = SecondAt {
            code: &crafted,
            ..entry.at()
        };
        unavailable("a crafted copy", SecondProven { at, ..good });
        let mut record = good.record;
        record[0][27] ^= 2;
        let argument = |what: &str, p: SecondProven| {
            let got = kc.read_second_auditor(&p, &c, Some(&ACCEPT));
            assert_eq!(got.err(), Some(Error::Argument), "op {op}: {what}");
        };
        argument("another rolled count", SecondProven { record, ..good });
        argument(
            "no window",
            SecondProven {
                window: &[],
                ..good
            },
        );
        argument(
            "no keys",
            SecondProven {
                keys: &keys[1..],
                ..good
            },
        );
        let at = SecondAt {
            slot0: slot0(true),
            ..entry.at()
        };
        argument("an opening token", SecondProven { at, ..good });
        let at = SecondAt {
            slot0: [0; 32],
            ..entry.at()
        };
        argument("a token the chain verifies", SecondProven { at, ..good });
        let at = SecondAt {
            list_word: None,
            ..entry.at()
        };
        argument("the list", SecondProven { at, ..good });
        let landed = if good.landed.is_some() {
            None
        } else {
            Some(landed)
        };
        argument("another form's landing", SecondProven { landed, ..good });
        if let Some(p) = good.predecessor {
            let another = Predecessor {
                code: &entry.main,
                ..p
            };
            let p = SecondProven {
                predecessor: Some(another),
                ..good
            };
            argument("a predecessor that is not its entry's blob", p);
        }
        let mut spent = window;
        spent[0].slot[19] ^= 1;
        let got = kc.read_second_auditor(
            &SecondProven {
                window: &spent,
                ..good
            },
            &c,
            Some(&ACCEPT),
        );
        assert_eq!(
            got,
            Ok(SecondOutcome::ProofUnavailable),
            "another pending amount"
        );
        let wrong = SecondKey {
            registered: keys[0].pk,
            ..c
        };
        assert_eq!(
            kc.read_second_auditor(&good, &wrong, Some(&ACCEPT)).err(),
            Some(Error::Argument)
        );
        assert_eq!(
            vectors_key_uses() - used,
            usize::from(op == OP_TRANSFER_TAX_AUD2)
        );
        before = Some(entry);
    }
}

/// SAU-0050: on a registry-key token the payer, every payee, the state's auditor and C each open the leg they can read, a transfer's and a
/// taxed payment's, in one blob and in two; nobody opens another's, and no refusal uses a key.
#[test]
fn every_party_opens_its_leg() {
    let b = payer(5000);
    let l = legs(4);
    let four: Vec<Word> = l.iter().map(|x| x.0).collect();
    let taxed = [payee(0), TAX, FEE];
    let key = |ua: &Word| PqzKey::vectors_from_seed32(&[version(ua) as u8; 32]).unwrap();
    let argument = Some(Error::Argument);
    for i in 0..4 {
        let (tax, aud) = (i < 2, i % 2 == 0);
        let mut r = tax_read(TokenKeyClass::Registry);
        let mut transfer = pay(&l);
        if !aud {
            r.auditor = Some(AuditorRead::Off);
            transfer.audited = false;
        }
        let (op, stmt, own_tag, legs, amounts) = if tax {
            let p = b.build_tax(&r, &tax_pay(true), &C).unwrap();
            let stmt = p.stmt().to_vec();
            let amounts = vec![1000, 100, 13];
            (OP_TRANSFER_TAX_AUD2, stmt, p.own_tag(), &taxed[..], amounts)
        } else {
            let p = b.build(&r, &transfer).unwrap();
            let stmt = p.stmt().to_vec();
            let amounts = vec![100, 101, 102, 103];
            (OP_TRANSFER_AUD2, stmt, p.own_tag(), &four[..], amounts)
        };
        let parts = stored::Parts {
            chain_id: CHAIN_ID,
            slot0: [0; 32],
            slot2: PQZL_ID,
            legs,
            auditor: aud.then_some(AUD),
            second_auditor: C,
            version: &version,
            own_tag,
            openings: &[],
            sealed_ref: None,
        };
        let stored = stored::Landed::of(op, &stmt, &parts);
        let at = stored.at();
        let sent = SecondSentAt {
            at,
            sealed_memo: None,
            reference: ReferenceKeys::None,
        };
        let keys: Vec<_> = legs.iter().map(|ua| pk(version(ua) as u8)).collect();
        let (pk_a, pk_c) = (pk(0x7C), pk(0x7D));
        let named = |ua: Word, registered| SecondKey {
            ua,
            version: version(&ua),
            registered,
        };
        let (a, c) = (named(AUD, &pk_a), named(C, &pk_c));
        for (j, ua) in legs.iter().enumerate() {
            let what = format!("taxed {tax}, the token's auditor {aud}, leg {j}");
            let me = named(*ua, &keys[j]);
            let made = [
                b.k.disclose_sent_second_auditor(&sent, &keys[j], &REG, j),
                key(ua).disclose_received_second_auditor(&at, &me, &REG, j),
                key(&AUD).disclose_audited_second_auditor(&at, &a, &REG, j),
                key(&C).disclose_second_auditor(&at, &c, &REG, j),
            ];
            for (kind, got) in made.into_iter().enumerate() {
                // the state's auditor's copies are of every leg or of none, C's of a taxed payment's payee alone
                if (kind == 2 && !aud) || (kind == 3 && tax && j > 0) {
                    assert_eq!(got.err(), argument, "{what}: kind {kind}");
                    continue;
                }
                let d = got.unwrap_or_else(|e| panic!("{what}: kind {kind}: {e:?}"));
                assert_eq!((d.amount, d.kind), (amounts[j], kind as u8), "{what}");
                let of = [ua, ua, &AUD, &C][kind];
                assert_eq!((d.leg, d.key_version), (j, version(of)), "{what}");
                let holds = |stmt: &[u8]| pqzl::verify_fast([4, 5, 5, 5][kind], stmt, &d.proof);
                assert_eq!(holds(&d.statement), Ok(true), "{what}: kind {kind}");
                let word = |w: usize| &d.statement[32 * w..32 * (w + 1)];
                let id = [&PQZL_ID, &PQZL_AUD2_ID][kind / 3];
                assert_eq!((word(1), word(6)), (&id[..], &stored.entry_ref[..]));
                assert!(d.statement[288..].starts_with(&pk(version(of) as u8)));
                let mut more = d.statement.clone();
                more[32 * 8 - 1] ^= 1;
                assert_eq!(
                    holds(&more),
                    Ok(false),
                    "{what}: kind {kind}: another amount"
                );
            }

            let used = vectors_key_uses();
            let next = (j + 1) % legs.len();
            let e = key(ua).disclose_received_second_auditor(&at, &me, &REG, next);
            assert_eq!(e.err(), argument, "{what}: another's leg");
            let old = SecondKey { version: 1, ..me };
            let e = key(ua).disclose_received_second_auditor(&at, &old, &REG, j);
            assert_eq!(e.err(), argument, "{what}: another version");
            let e = key(&C).disclose_received_second_auditor(&at, &me, &REG, j);
            assert_eq!(e.err(), argument, "{what}: another key");
            let mut opening = sent;
            opening.at.slot0 = slot0(true);
            let e =
                b.k.disclose_sent_second_auditor(&opening, &keys[j], &REG, j);
            assert_eq!(e.err(), argument, "{what}: another token class");
            let e = key(ua).disclose_sent_second_auditor(&sent, &keys[j], &REG, j);
            assert_eq!(e.err(), argument, "{what}: another payer");
            assert_eq!(vectors_key_uses(), used, "{what}: no key used");
            let e =
                b.k.disclose_sent_second_auditor(&sent, &keys[next], &REG, j);
            assert_eq!(e.err(), argument, "{what}: another leg's key");
        }
    }
}
