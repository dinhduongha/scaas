// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A PQZ transfer with a second auditor as the payer's wallet builds it (SAU-0022, SAU-0023, SAU-0030, SAU-0031): every form's proof
//! verifies over a statement that names the parties of the read, the entry's arguments are the statement's parts under the
//! contract's names, every refusal comes before the key is used, and the signature is over what the wallet showed. UNAUDITED.
#![cfg(feature = "vectors")]
mod pqz_chain;
use pqz_chain::{hx, merge, Chain, CHAIN_ID, REG, TOKEN, UID};
use pqz_ffi::pqzl;
use pqz_ffi::stmt::aud2::{
    parse_aud2, OP_TRANSFER_AUD2, OP_TRANSFER_TAX_AUD2, PQZL_AUD2_ID, PQZL_AUD2_SPLIT_ID,
};
use pqz_ffi::stmt::tax::TAX_BLOCK_BYTES;
use pqz_ffi::stmt::{self as st, Word, H_ENVELOPE, H_MEMO_HASH, H_SALT, H_TO, PQZL_ID};
use scaas_ua::facade::pqz::{
    bind_mode, vectors_key_uses, vectors_prover_calls, AcceptTokenKeyExposure, AuditorRead,
    BuildRead, HiddenFee, KeyCache, KeyRecord, Mode, PartyRead, PayReference, PqzKey, ProvenSecond,
    ProvenSecondTax, SealTo, SecondTransfer, Served, TaxError, TaxPayment, TermsRead,
    TokenKeyClass, Verification,
};
use scaas_ua::facade::{vectors_seals, vectors_unlock, TestOnly};
use scaas_ua::pay::PayMeta;
use scaas_ua::pqz3k::{opening_memo_hash, Debit, DebitTerms, PqzKeyHandle, Refused, Scope};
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

/// The key of one token without the opening: C reads such a payment only with its proof (SAU-0040), and the payer is told.
#[test]
fn a_token_key_tells_the_payer_that_c_needs_the_proof() {
    let mut b = payer(1);
    let exposed = AcceptTokenKeyExposure;
    let k =
        b.w.pqz_token_key_without_opening(0, 0, &UID, &TOKEN, 0, exposed)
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
    let build = |slot0: &Word, r: &BuildRead| {
        let c = &mut KeyCache::default();
        k.prove_transfer_second_auditor(
            slot0,
            &PQZL_ID,
            debit.as_bytes(),
            r,
            &pay(&l),
            Mode::Hash,
            c,
        )
    };
    let p = build(&slot0, &r).unwrap();
    assert!(valid(&p) && p.openings().is_empty());
    assert!(p.shown().proof_needed_by_second_auditor);
    let before = counters();
    let argument = Err(TaxError::Sender(Refused::Wallet(Error::Argument)));
    assert_eq!(build(&[0; 32], &r), argument);
    for class in [TokenKeyClass::Registry, TokenKeyClass::OffchainShared, OPEN] {
        assert_eq!(build(&slot0, &read(class)), argument, "{class:?}");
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
    for i in 0..5 {
        let mut s = p.shown().clone();
        match i {
            0 => s.second_auditor = [1; 32],
            1 => s.second_auditor_key_version += 1,
            2 => s.tax.net += 1,
            3 => s.tax.pay_no_readers.push(C),
            _ => s.proof_needed_by_second_auditor = true,
        }
        let not_shown = Some(TaxError::Sender(Refused::NotShown));
        assert_eq!(p.sign(&s, &b.key).err(), not_shown, "{i}");
    }
}
