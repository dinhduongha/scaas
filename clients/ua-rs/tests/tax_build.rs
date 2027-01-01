// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed confidential payment in `ua-rs` (op 16; PTX-0011, PTX-0012, PTX-0016, PTX-0020, PTX-0022, PTX-0031 to PTX-0033,
//! PTX-0043): the build read and the key cache, a payment per form against the vector rows, the balance and the parties, the
//! openings and the sealed reference, the envelopes and their KEM records, the single key's signature. Every refusal is checked
//! beside its control with the key-use, seal and prover counters. UNAUDITED.
mod pqz_chain;
/// Reading a payment back (PTX-0016, PTX-0022, PTX-0034).
#[path = "tax/reading.rs"]
mod reading;
/// Rebuilding a past statement (PTX-0034).
#[path = "tax/rebuild.rs"]
mod rebuild;
use pqz_chain::{hx, merge, Chain, CHAIN_ID, REG, TOKEN, UID};
use pqz_ffi::pqzl;
use pqz_ffi::stmt::tax::{parse_tax, TAX_BLOCK_BYTES};
use pqz_ffi::stmt::{
    self as st, Word, HEADER_BYTES, H_FROM, H_MEMO_HASH, H_SALT, H_SEND_COUNTER, PQZL_ID,
};
use pqz_ffi::tax::{open_envelope, EnvelopeAt};
use scaas_ua::facade::pqz::{
    bind_mode, AuditorRead, BuildRead, Draw, HiddenFee, KemLatest, KeyCache, KeyRecord, Mode,
    PartyRead, PayReference, PaymentKemRead, PaymentKemRecord, PqzKey, ProvenTax, ReferenceKeys,
    SealTo, Served, TaxError, TaxPayment, TaxShown, TermsRead, TokenKeyClass, Verification,
};
use scaas_ua::facade::{vectors_seals, vectors_unlock, TestOnly};
use scaas_ua::pay::PayMeta;
use scaas_ua::pqz3k::{opening_memo_hash, Debit, DebitTerms, PqzKeyHandle, Refused, Scope};
use scaas_ua::tax::{StatedTax, TaxClass, TaxRefusal, TaxWords};
use scaas_ua::ua_portable::{
    payment_kem_record_digest, payment_kem_record_message, purpose_payment_kem, MemberSig,
    MsigMember, MsigStructure, UASig,
};
use scaas_ua::wallet::{
    sign_scaas, ua_sig, Error, KeyRef, SignRequest, Signer, StoreId, UaKey, Wallet,
};
use scaas_ua::{derive_ua, keccak256};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};

const BUYER: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SELLER: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
/// ml-dsa-65, a PQZ holder kind.
const KIND: u16 = 0x0131;
const MSIG: u16 = 0x0120;
const TAX: Word = [0x7A; 32];
const FEE: Word = [0x7B; 32];
const AUD: Word = [0x7C; 32];
const PAYEE: Word = [0x79; 32];
const SHARED: TokenKeyClass = TokenKeyClass::OffchainShared;

fn wallet(words: &str) -> Wallet {
    vectors_unlock(TestOnly);
    Wallet::from_mnemonic(words, "").unwrap()
}
fn ua_of(k: &UaKey) -> Word {
    derive_ua(KIND, &k.key_data(), false).unwrap()
}
fn tax<T>(e: TaxRefusal) -> Result<T, TaxError> {
    Err(TaxError::Tax(e))
}
/// What a refusal before the key must leave as it was: the key uses, the seals, the prover calls of this thread.
fn counters() -> (usize, usize, usize) {
    use scaas_ua::facade::pqz::{vectors_key_uses, vectors_prover_calls};
    (vectors_key_uses(), vectors_seals(), vectors_prover_calls())
}

/// A party whose keys come from one byte, as the registry's own verified record.
fn party(ua: Word, b: u8, version: u64) -> PartyRead {
    PartyRead {
        ua,
        record: Some(KeyRecord {
            kind: KIND,
            version,
            ptr: [b; 20],
            pop_hash: [0; 32],
            proven: true,
        }),
        key: Some(pqzl::keygen(&[b; 32]).unwrap().pk.to_vec()),
        proof: None,
        open_kem: Some(pqz_ffi::opening::open_kem_pk(&[b; 96]).to_vec()),
    }
}
/// The terms of the vector rows: class 1 exactly 10 %, a net of at least 500, a hidden fee of at least 1 %.
fn terms() -> TermsRead {
    TermsRead {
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
    }
}
fn read(class: TokenKeyClass) -> BuildRead<'static> {
    BuildRead {
        served: Served::NamedOrDefault,
        chain_uid: UID,
        registry: REG,
        token: TOKEN,
        class,
        tax_account: Some(TAX),
        auditor: Some(AuditorRead::Required { ua: AUD, epoch: 1 }),
        terms: Some(terms()),
        parties: vec![
            party(PAYEE, 0x60, 1),
            party(TAX, 0x61, 1),
            party(FEE, 0x62, 1),
            party(AUD, 0x63, 1),
        ],
        payment_kem: vec![],
    }
}
/// 1,000 net, 100 tax, a hidden fee of 13.
fn payment() -> TaxPayment {
    TaxPayment {
        payee: PAYEE,
        net: 1000,
        tax: 100,
        stated: StatedTax::Nothing,
        class: Some(1),
        hidden_fee: Some(HiddenFee {
            payee: FEE,
            amount: 13,
        }),
        audited: true,
        reference: PayReference::None,
    }
}
fn meta() -> PayMeta {
    PayMeta {
        salt: [0x5A; 32],
        pay_no: [0x9A; 32],
        save: false,
        schema: 0,
        body: vec![],
    }
}
fn sealed(to: SealTo) -> PayReference {
    PayReference::Sealed { meta: meta(), to }
}
fn valid(p: &ProvenTax) -> bool {
    pqzl::verify_fast(16, p.stmt(), p.proof()) == Ok(true)
}
fn word(s: &[u8], i: usize) -> Word {
    s[32 * i..32 * i + 32].try_into().unwrap()
}

/// The buyer: a wallet, its UA key, its registry key on a chain that shielded `amount`.
struct Buyer {
    w: Wallet,
    key: UaKey,
    ua: Word,
    k: PqzKey,
    c: Chain,
}
fn buyer(amount: u64) -> Buyer {
    let w = wallet(BUYER);
    let key = w.ua_key(KIND, 0, 0).unwrap();
    let (ua, k) = (ua_of(&key), w.pqz_key(0, 0).unwrap());
    let mut c = Chain::new();
    c.register(ua, &k.pk());
    c.shield(&ua, amount);
    Buyer { w, key, ua, k, c }
}
impl Buyer {
    fn debit(&self, fee: u64) -> Value {
        merge(
            merge(self.c.own(&self.ua, 16), self.c.debit_fields()),
            json!({"fee": fee, "beneficiaryUA": hx(&[0xBE; 32])}),
        )
    }
    fn pay(&self, r: &BuildRead, p: &TaxPayment) -> Result<ProvenTax, TaxError> {
        self.pay_with(r, p, &mut KeyCache::default())
    }
    fn pay_with(
        &self,
        r: &BuildRead,
        p: &TaxPayment,
        cache: &mut KeyCache,
    ) -> Result<ProvenTax, TaxError> {
        let d = self.debit(7).to_string();
        self.k
            .prove_tax_payment(d.as_bytes(), r, p, Mode::Hash, cache)
    }
    /// The buyer's scoped handle on `class`.
    fn handle(&self, class: TokenKeyClass) -> PqzKeyHandle {
        self.w.pqz_scoped_key(&scope(class, self.ua, 0)).unwrap()
    }
}
fn scope(class: TokenKeyClass, ua: Word, version: u64) -> Scope {
    Scope {
        account: 0,
        index: 0,
        ua,
        kind: 0x0130,
        chain_uid: UID,
        token: (class != SHARED).then_some(TOKEN),
        version,
    }
}
/// The payment out of a first debit that shields `amount` itself: a public fee of 5, 3 of it the verifier's.
fn pay_opening(
    h: &PqzKeyHandle,
    amount: u64,
    r: &BuildRead,
    p: &TaxPayment,
    cache: &mut KeyCache,
) -> Result<ProvenTax, TaxError> {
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
    h.prove_tax_payment(&d, &t, r, p, Mode::Hash, cache)
}

// ------------------------------------------------------------------------------------------------ the forms

/// Every form of `proof_pqzl_tax.json` from the row's own randomness: the statement is the row's word for word but
/// `memoHash`, which here covers `ownTag` (and the openings) as the contract's, and `envHash` where the row seals an envelope
/// to a UA with no record; the memo is the row's; the proof verifies and one changed byte of either does not.
#[test]
fn tax_forms_equal_the_vector_rows() {
    vectors_unlock(TestOnly);
    let dir = match pqz_ffi::stmt::SET {
        "n2048-kmax1024" => String::new(),
        s => format!("{s}/"),
    };
    let p = format!(
        "{}/../../smartcontracts/vectors/pqz/{dir}proof_pqzl_tax.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let bytes = |v: &Value| hex::decode(v.as_str().unwrap()).unwrap();
    let w32 = |v: &Value| -> Word { bytes(v).try_into().unwrap() };
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 8);
    for r in rows {
        let case = r["case"].as_str().unwrap();
        let on = |k: &str| r[k].as_u64().unwrap() == 1;
        let (split, fee, aud) = (on("split"), on("feeLeg"), on("auditorOn"));
        let (hd, bl) = (&r["header"], &r["block"]);
        let sigma = pqzl::enc(
            &[&pqzl::keygen(&w32(&r["pk_f"])).unwrap().pk],
            &[digits(r["balance"].as_u64().unwrap())],
            &w32(&r["sigma_seed_enc"]),
        )
        .unwrap();
        let low = |v: &Value| u64::from_be_bytes(w32(v)[24..].try_into().unwrap());
        let mut raw = json!({"proofSystemId": hx(&PQZL_ID), "memoHash": hx(&[0; 32]),
            "T": hx(&[&sigma.u[..], &sigma.vs[0]].concat())});
        for k in [
            "chainId",
            "fee",
            "sendCounter",
            "p",
            "validUntilBlock",
            "shieldIn",
        ] {
            raw[k] = low(&hd[k]).into();
        }
        for k in ["fromUA", "beneficiaryUA", "chainUid", "envelopeBinding"] {
            raw[k] = hx(&w32(&hd[k])).into();
        }
        for k in ["token", "registry"] {
            raw[k] = hx(&w32(&hd[k])[12..]).into();
        }
        let mut read = read(if split {
            SHARED
        } else {
            TokenKeyClass::Registry
        });
        read.tax_account = Some(w32(&bl["taxAccount"]));
        let fee_ua = {
            let mut u = w32(&bl["payee"]);
            u[31] += 2;
            u
        };
        read.auditor = Some(match aud {
            true => AuditorRead::Required {
                ua: [0xA0; 32],
                epoch: 1,
            },
            false => AuditorRead::Off,
        });
        read.parties = vec![
            party(w32(&bl["payee"]), 0x60, 1),
            party(w32(&bl["taxAccount"]), 0x61, 1),
            party(fee_ua, 0x62, 1),
        ];
        // the rows' opening KEM seeds are 0x71.. in leg order, the auditor's 0x74
        for (p, b) in read.parties.iter_mut().zip([0x71, 0x72, 0x73]) {
            p.open_kem = Some(pqz_ffi::opening::open_kem_pk(&[b; 96]).to_vec());
        }
        if aud {
            let mut a = party([0xA0; 32], w32(&r["pk_a"])[0], 1);
            a.open_kem = Some(pqz_ffi::opening::open_kem_pk(&[0x74; 96]).to_vec());
            read.parties.push(a);
        }
        let mut pay = payment();
        pay.payee = w32(&bl["payee"]);
        pay.hidden_fee = Some(HiddenFee {
            payee: fee_ua,
            amount: if fee { 13 } else { 0 },
        });
        pay.reference = match (aud, split) {
            (false, _) => PayReference::None,
            (true, true) => sealed(SealTo::PaymentGroup),
            (true, false) => PayReference::HandedOver {
                pay_id: w32(&bl["payId"]),
            },
        };
        let k = PqzKey::vectors_from_seed32(&w32(&r["pk_f"])).unwrap();
        let draw = Draw::vectors(
            w32(&r["rnd32"]),
            Some(w32(&r["seed_enc"])),
            Some([0xA5; 16]),
            Some(w32(&r["memo_key_seed"])),
        );
        let b = k
            .vectors_prove_tax(
                raw.to_string().as_bytes(),
                &read,
                &pay,
                Mode::Hash,
                &mut KeyCache::default(),
                &draw,
            )
            .unwrap_or_else(|e| panic!("{case}: {e:?}"));
        assert_eq!(b.memo(), bytes(&r["memo"]), "{case}: the memo");
        let (mut want, got) = (bytes(&r["stmt"]), b.stmt().to_vec());
        let mut put = |i: usize| want[32 * i..32 * i + 32].copy_from_slice(&word(&got, i));
        put(H_MEMO_HASH);
        if aud && !split {
            put(HEADER_BYTES / 32 + 11);
        }
        assert!(want == got, "{case}: the statement");
        let o: Vec<&[u8]> = b.openings().iter().map(|o| &o[..]).collect();
        let memo_hash = match split {
            true => opening_memo_hash(b.memo(), &b.own_tag(), &o),
            false => keccak256(&[b.memo(), &b.own_tag()].concat()),
        };
        assert_eq!(word(&got, H_MEMO_HASH), memo_hash, "{case}");
        let n = 2 + usize::from(fee);
        let readers = n + usize::from(aud) * (n - 1);
        assert_eq!(
            b.openings().len(),
            if split { readers } else { 0 },
            "{case}"
        );
        assert_eq!(b.sealed_ref().is_some(), split && aud, "{case}");

        assert!(valid(&b), "{case}: the proof verifies");
        let (mut s, mut p) = (got.clone(), b.proof().to_vec());
        s[HEADER_BYTES + 32 * 3 + 31] ^= 1;
        p[b.proof().len() / 2] ^= 1;
        for (s, p) in [(&s, b.proof()), (&got, &p[..])] {
            assert_ne!(
                pqzl::verify_fast(16, s, p),
                Ok(true),
                "{case}: a changed byte"
            );
        }
    }
}
fn digits(amount: u64) -> [u8; 16] {
    core::array::from_fn(|i| ((amount >> (4 * i)) & 15) as u8)
}

/// A payment over a registry-key token's raw words: what the wallet shows is the build's own, the entry's arguments are the
/// statement's parts by name, and no fee leg goes out for a fee of 0.
#[test]
fn tax_payment_over_raw_words() {
    let b = buyer(5000);
    let (r, pay) = (read(TokenKeyClass::Registry), payment());
    let p = b.pay(&r, &pay).unwrap();
    assert!(valid(&p));
    let t = parse_tax(p.stmt()).unwrap();
    let s = p.shown();
    assert_eq!((s.net, s.tax, s.hidden_fee, s.fee), (1000, 100, 13, 7));
    assert_eq!(
        (s.payee, s.tax_account, s.fee_payee, s.auditor),
        (PAYEE, TAX, FEE, AUD)
    );
    assert_eq!((t.block.payee, t.block.tax_account), (PAYEE, TAX));
    let a = p.args().unwrap();
    for (k, v) in [
        ("fromUA", &b.ua[..]),
        ("payee", &PAYEE),
        ("taxAccount", &TAX),
        ("feePayee", &FEE),
        ("beneficiaryUA", &[0xBE; 32]),
        ("salt", &word(p.stmt(), H_SALT)[16..]),
        ("ownTag", &p.own_tag()),
        ("sealedMemo", &p.memo()[16..]),
        ("uPay", t.u_pay),
        ("vNet", t.v(0)),
        ("vTax", t.v(1)),
        ("vNetAuditor", t.v_a(0).unwrap()),
        ("vTaxAuditor", t.v_a(1).unwrap()),
        ("uFee", t.u_fee.unwrap()),
        ("vFee", t.v(2)),
        ("vFeeAuditor", t.v_a(2).unwrap()),
        ("vFrom", t.v_f),
        ("uFrom", &[]),
        ("sealedRef", &[]),
        ("envelopePayee", &[]),
    ] {
        assert_eq!(a[k], hx(v), "{k}");
    }
    for (k, v) in [
        ("taxClass", "1"),
        ("taxRateLo", "100000"),
        ("minAmt", "500"),
        ("feeRateLo", "10000"),
        ("p", "1"),
        ("shieldIn", "0"),
        ("keyVersion", "0"),
        ("kemVersionPayee", "0"),
    ] {
        assert_eq!(a[k], v, "{k}");
    }
    assert_eq!(a["openingPayee"]["mlkemCt"], "0x");
    let mut names: Vec<String> = a.as_object().unwrap().keys().cloned().collect();
    names.sort();
    assert_eq!(
        names,
        contract_args(),
        "the entry's fields, all and no other"
    );
    assert_eq!(format!("{s:?}{p:?}"), "TaxShownProvenTax { .. }");

    // a fee of 0 is no fee leg, whoever is named
    let mut free = pay.clone();
    free.hidden_fee = Some(HiddenFee {
        payee: FEE,
        amount: 0,
    });
    let p = b.pay(&r, &free).unwrap();
    let t = parse_tax(p.stmt()).unwrap();
    assert!(valid(&p) && t.pk_fee.is_none() && t.u_fee.is_none());
    assert_eq!(
        (t.block.fee_payee, t.block.fee_rate_lo, p.shown().fee_payee),
        ([0; 32], 0, [0; 32])
    );
    // where the token leaves the auditor's copy to the payer
    let mut opt = r.clone();
    opt.auditor = Some(AuditorRead::Optional { ua: AUD, epoch: 1 });
    for on in [true, false] {
        let mut q = free.clone();
        q.audited = on;
        let p = b.pay(&opt, &q).unwrap();
        assert_eq!(parse_tax(p.stmt()).unwrap().pk_a.is_some(), on);
        assert_eq!(p.shown().auditor, if on { AUD } else { [0; 32] });
    }
}

/// The key of one token without the opening pays there: the token's raw slot 0 and slot 2 decide first, the parties' proofs are
/// checked over that token's scope, and no opening is made.
#[test]
fn tax_payment_by_a_token_key() {
    use scaas_ua::facade::pqz::AcceptTokenKeyExposure;
    let mut b = buyer(1);
    let k =
        b.w.pqz_token_key_without_opening(0, 0, &UID, &TOKEN, 0)
            .unwrap();
    b.c = Chain::new();
    b.c.register(b.ua, &k.pk());
    b.c.shield(&b.ua, 5000);
    let debit = merge(b.debit(7), json!({"pqzVerifyMode": 1})).to_string();
    let r = registered_read(TokenKeyClass::OffchainToken { opening: false });
    // the token's slot 0: `pqzVerifyMode` OFFCHAIN, `pqzOwnKey` set, `pqzOpening` off
    let mut plain = [0x11u8; 32];
    plain[..2].fill(0);
    (plain[9], plain[7], plain[6]) = (1, 1, 0);
    let pay = |slot0: &Word, slot2: &Word, r: &BuildRead| {
        let c = &mut KeyCache::default();
        let ok = AcceptTokenKeyExposure {
            chain_uid: UID,
            token: TOKEN,
        };
        let (p, m) = (payment(), Mode::Hash);
        k.prove_tax_payment(slot0, slot2, debit.as_bytes(), r, &p, m, c, Some(&ok))
    };
    let before = counters();
    let accept = |chain_uid, token| Some(AcceptTokenKeyExposure { chain_uid, token });
    for a in [None, accept(UID, [0x12; 20]), accept([0xC6; 32], TOKEN)] {
        let (p, m, c) = (payment(), Mode::Hash, &mut KeyCache::default());
        let d = debit.as_bytes();
        let e = k.prove_tax_payment(&plain, &PQZL_ID, d, &r, &p, m, c, a.as_ref());
        let not = Refused::Wallet(Error::TokenKeyExposureNotAccepted);
        assert_eq!(e, Err(TaxError::Sender(not)), "the acceptance: {a:?}");
    }
    assert_eq!(counters(), before, "the key unused");
    let p = pay(&plain, &PQZL_ID, &r).unwrap();
    assert!(valid(&p) && p.openings().is_empty());
    drawn_anew("a token's key", &p, &pay(&plain, &PQZL_ID, &r).unwrap());
    // the payment read back by its sender decrypts under the same key, so it asks the same acceptance (PQP-0142)
    let l = reading::land(&p, [1; 4]);
    let pk = k.pk();
    let keys = ReferenceKeys::Group {
        pk_payee: &pk,
        pk_tax: &pk,
    };
    let at = reading::sent(&l, b.ua, keys);
    let before = counters();
    for a in [None, accept(UID, [0x12; 20]), accept([0xC6; 32], TOKEN)] {
        let e = k.read_sent_tax(&at, a.as_ref()).err();
        assert_eq!(e, Some(Error::TokenKeyExposureNotAccepted), "{a:?}");
    }
    assert_eq!(counters(), before, "the key unused");
    k.read_sent_tax(&at, accept(UID, TOKEN).as_ref()).unwrap();
    assert!(counters() > before, "the control uses it");
    let before = counters();
    let argument = Err(TaxError::Sender(Refused::Wallet(Error::Argument)));
    let mut opening = plain;
    opening[6] = 1;
    assert_eq!(pay(&opening, &PQZL_ID, &r), argument);
    assert_eq!(pay(&[0; 32], &PQZL_ID, &r), argument);
    let wrong = Err(TaxError::Sender(Refused::Wallet(Error::PqzSetMismatch)));
    assert_eq!(pay(&plain, &[0; 32], &r), wrong);
    for class in [
        TokenKeyClass::Registry,
        SHARED,
        TokenKeyClass::OffchainToken { opening: true },
    ] {
        let mut x = r.clone();
        x.class = class;
        assert_eq!(pay(&plain, &PQZL_ID, &x), argument, "{class:?}");
    }
    assert_eq!(counters(), before);
}

/// The field names of the contract's `PqzPayWithTaxArgs`, sorted.
fn contract_args() -> Vec<String> {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/evm/src/pqz/IPqzTaxedPayment.sol"
    );
    let s = std::fs::read_to_string(p).unwrap();
    let body = s.split("struct PqzPayWithTaxArgs {").nth(1).unwrap();
    let mut v: Vec<String> = body
        .split('}')
        .next()
        .unwrap()
        .lines()
        .map(|l| l.split("//").next().unwrap().trim())
        .filter_map(|l| l.strip_suffix(';')?.split_whitespace().last())
        .map(String::from)
        .collect();
    v.sort();
    v
}

/// The balance is the last check and the only one that uses the key: N + T + F + fee is spent whole, one unit less is refused
/// with nothing sealed and nothing proven; a rule refusal comes first, the key unused.
#[test]
fn tax_balance_below_total() {
    let r = read(TokenKeyClass::Registry);
    let p = buyer(1120).pay(&r, &payment()).unwrap();
    assert!(valid(&p), "1000 + 100 + 13 + 7");
    let b = buyer(1119);
    let (k, s, n) = counters();
    assert_eq!(b.pay(&r, &payment()), tax(TaxRefusal::BalanceBelowTotal));
    assert_eq!(counters(), (k + 1, s, n));
    let mut low = payment();
    low.tax = 99;
    assert_eq!(b.pay(&r, &low), tax(TaxRefusal::BelowFloor));
    let mut wide = payment();
    wide.net = 1 << 64;
    assert_eq!(b.pay(&r, &wide), tax(TaxRefusal::AmountRange));
    assert_eq!(counters(), (k + 1, s, n), "the key unused");

    let h = b.handle(SHARED);
    let r = read(SHARED);
    let c = &mut KeyCache::default();
    let p = pay_opening(&h, 1118, &r, &payment(), c).unwrap();
    assert!(valid(&p), "1000 + 100 + 13 + 5");
    let (_, s, n) = counters();
    assert_eq!(
        pay_opening(&h, 1117, &r, &payment(), c),
        tax(TaxRefusal::BalanceBelowTotal)
    );
    assert_eq!((counters().1, counters().2), (s, n));
}

/// Another build of the same payment, from the same read or a changed one, draws another salt: no ciphertext, memo or tag of
/// the first comes back.
#[test]
fn tax_rebuild_after_change_fresh_salt() {
    let b = buyer(5000);
    let r = read(TokenKeyClass::Registry);
    let mut moved = r.clone();
    moved.terms.as_mut().unwrap().min_amt = 400;
    let made = [&r, &r, &moved].map(|r| b.pay(r, &payment()).unwrap());
    let t = made.each_ref().map(|p| parse_tax(p.stmt()).unwrap());
    for (i, j) in [(0, 1), (0, 2), (1, 2)] {
        assert_ne!(
            t[i].header[H_SALT], t[j].header[H_SALT],
            "the salts of a rebuild"
        );
        assert_ne!(t[i].u_pay, t[j].u_pay);
        assert_ne!(t[i].u_fee, t[j].u_fee);
        assert_ne!(made[i].own_tag(), made[j].own_tag());
        assert_ne!(made[i].memo(), made[j].memo());
        drawn_anew("the registry's key", &made[i], &made[j]);
    }
    let (h, r) = (b.handle(SHARED), read(SHARED));
    let [x, y] =
        [(); 2].map(|()| pay_opening(&h, 5000, &r, &payment(), &mut KeyCache::default()).unwrap());
    assert!(valid(&x) && valid(&y));
    drawn_anew("a scoped handle", &x, &y);
    assert_ne!(x.openings(), y.openings());
}
/// Two builds of one payment: another salt, other ciphertexts of every group, another proof.
fn drawn_anew(by: &str, a: &ProvenTax, b: &ProvenTax) {
    let (x, y) = (parse_tax(a.stmt()).unwrap(), parse_tax(b.stmt()).unwrap());
    assert_ne!(
        x.header[H_SALT], y.header[H_SALT],
        "{by}: the salt of two builds"
    );
    assert_ne!(x.u_pay, y.u_pay, "{by}: the payment's group of two builds");
    assert_ne!(x.u_fee, y.u_fee, "{by}: the fee's group of two builds");
    assert_ne!(a.proof(), b.proof(), "{by}: the proof of two builds");
}

// ------------------------------------------------------------------------------------------------ the read

type Change = fn(&mut BuildRead, &mut TaxPayment);

/// A read not served by the rule, or without an item the payment uses, builds nothing; an answer "none" keeps its own name; so
/// do equal keys, a party that takes no taxed credit, and the class. Each is one change beside the passing control, the key,
/// the sealer and the prover unused.
#[test]
fn a_payment_is_refused_before_the_key() {
    use TaxRefusal::*;
    let agreed = |asked, agreed| Served::Agreed { asked, agreed };
    let b = buyer(5000);
    let (r, pay) = (read(TokenKeyClass::Registry), payment());
    for served in [agreed(3, 2), agreed(4, 3), Served::NamedOrDefault] {
        let mut x = r.clone();
        x.served = served;
        assert!(b.pay(&x, &pay).is_ok(), "{served:?}");
    }
    let stated = TaxPayment {
        stated: StatedTax::Amount {
            net: 1000,
            tax: 100,
        },
        ..pay.clone()
    };
    assert!(b.pay(&r, &stated).is_ok(), "the invoice's own amounts");
    let before = counters();
    for served in [
        Served::Discovered,
        agreed(2, 2),
        agreed(3, 1),
        agreed(4, 2),
        agreed(3, 4),
        agreed(0, 0),
    ] {
        let mut x = r.clone();
        x.served = served;
        assert_eq!(b.pay(&x, &pay), tax(ReadUnverified), "{served:?}");
    }
    let cases: [(&str, TaxRefusal, Change); 16] = [
        ("no tax account", ReadUnverified, |r, _| {
            r.tax_account = None
        }),
        ("no auditor answer", ReadUnverified, |r, _| r.auditor = None),
        ("no terms", ReadUnverified, |r, _| r.terms = None),
        ("no payee", ReadUnverified, |r, _| {
            r.parties.remove(0);
        }),
        ("two payees", ReadUnverified, |r, _| {
            r.parties.push(r.parties[0].clone())
        }),
        ("no record", ReadUnverified, |r, _| {
            r.parties[1].record = None
        }),
        ("no key bytes", ReadUnverified, |r, _| {
            r.parties[2].key = None
        }),
        ("no auditor entry", ReadUnverified, |r, _| {
            r.parties.truncate(3)
        }),
        ("no key registered", KeyRegistrationUnverified, |r, _| {
            r.parties[0].record.as_mut().unwrap().ptr = [0; 20]
        }),
        (
            "a registry key not proven",
            KeyRegistrationUnverified,
            |r, _| r.parties[3].record.as_mut().unwrap().proven = false,
        ),
        ("a short key", KeyRegistrationUnverified, |r, _| {
            r.parties[0].key.as_mut().unwrap().pop();
        }),
        ("the payee is its own tax account", EqualKeys, |r, _| {
            r.tax_account = Some(PAYEE)
        }),
        ("the class retired", ClassNotLive, |r, _| {
            r.terms.as_mut().unwrap().classes[0].retired = true
        }),
        ("another class", ClassNotLive, |_, p| p.class = Some(2)),
        ("the net below the least", NetBelowMin, |_, p| {
            (p.net, p.tax) = (400, 40)
        }),
        ("a hidden fee below its floor", FeeBelowFloor, |_, p| {
            p.hidden_fee.as_mut().unwrap().amount = 1
        }),
    ];
    for (what, want, change) in cases {
        let (mut x, mut p) = (r.clone(), pay.clone());
        change(&mut x, &mut p);
        assert_eq!(b.pay(&x, &p), tax(want), "{what}");
    }
    // `tax_equal_keys`: each pair of the five keys, the buyer's among them
    for i in 0..4 {
        for k in std::iter::once(b.k.pk()).chain((0..i).map(|j| r.parties[j].key.clone().unwrap()))
        {
            let mut x = r.clone();
            x.parties[i].key = Some(k);
            assert_eq!(b.pay(&x, &pay), tax(EqualKeys), "{i}");
        }
    }
    // PQP-0005: only a hidden deposit's own step pays the pool's sink
    let others: [(&str, Change); 8] = [
        ("the pool's sink as the payee", |_, p| {
            p.payee = scaas_ua::pqz_pool_sink()
        }),
        ("the pool's sink as the fee payee", |_, p| {
            p.hidden_fee.as_mut().unwrap().payee = scaas_ua::pqz_pool_sink()
        }),
        ("no tax account assigned", |r, _| {
            r.tax_account = Some([0; 32])
        }),
        ("payId 0", |_, p| {
            p.reference = PayReference::HandedOver { pay_id: [0; 32] }
        }),
        // a pair of the same class, so the class alone does not refuse it
        ("other amounts than the invoice's", |_, p| {
            p.stated = StatedTax::Amount {
                net: 1010,
                tax: 101,
            }
        }),
        ("another token's read", |r, _| r.token[0] ^= 1),
        ("another chain's read", |r, _| r.chain_uid[0] ^= 1),
        ("a read of an offchain token", |r, _| r.class = SHARED),
    ];
    for (what, change) in others {
        let (mut x, mut p) = (r.clone(), pay.clone());
        change(&mut x, &mut p);
        let e = b.pay(&x, &p);
        assert!(matches!(e, Err(TaxError::Sender(_))), "{what}: {e:?}");
    }
    assert_eq!(counters(), before);
}

/// A scoped key's own registration: its handle, and the party a read gives of it with the stored proof.
fn registered(ua: Word, class: TokenKeyClass, b: u8, version: u64) -> PartyRead {
    let h =
        PqzKeyHandle::vectors_from_secrets(&[b; 32], &[b; 96], &scope(class, ua, version)).unwrap();
    let proof = h.vectors_prove_reg(&PQZL_ID, &[b; 32]).unwrap().proof;
    let mut p = party(ua, b, version);
    let k = p.record.as_mut().unwrap();
    (k.proven, k.pop_hash) = (false, keccak256(&proof));
    (p.key, p.proof) = (Some(h.pk()), Some(proof));
    p.open_kem = Some(h.open_kem_pk());
    p
}
fn registered_read(class: TokenKeyClass) -> BuildRead<'static> {
    let mut r = read(class);
    r.parties = [(PAYEE, 0x60), (TAX, 0x61), (FEE, 0x62), (AUD, 0x63)]
        .map(|(ua, b)| registered(ua, class, b, 1))
        .to_vec();
    r
}

/// PTX-0033: on an offchain token the stored proof is verified here, over the message of this record path, before anything is
/// encrypted; every other proof, key or path is refused with the key, the sealer and the prover unused.
#[test]
fn tax_registration_checked_before_encrypt() {
    let b = buyer(1);
    for class in [SHARED, TokenKeyClass::OffchainToken { opening: true }] {
        let (h, r) = (b.handle(class), registered_read(class));
        let pay = |r: &BuildRead| pay_opening(&h, 5000, r, &payment(), &mut KeyCache::default());
        assert!(valid(&pay(&r).unwrap()), "control");
        // a proof of the other class' record path
        let across = match class {
            SHARED => TokenKeyClass::OffchainToken { opening: true },
            _ => SHARED,
        };
        let mut x = r.clone();
        x.parties[0] = registered(PAYEE, across, 0x60, 1);
        let other = registered(PAYEE, class, 0x55, 1);
        let before = (h.secret_loads(), counters());
        let mut cases: Vec<(&str, TaxRefusal, BuildRead)> = vec![];
        let mut case = |what, e, f: &dyn Fn(&mut BuildRead)| {
            let mut x = r.clone();
            f(&mut x);
            cases.push((what, e, x));
        };
        let unverified = TaxRefusal::KeyRegistrationUnverified;
        case("a proof not fetched", TaxRefusal::ReadUnverified, &|r| {
            r.parties[0].proof = None
        });
        case("no opening KEM key", TaxRefusal::ReadUnverified, &|r| {
            r.parties[0].open_kem = None
        });
        case("no proof stored", unverified, &|r| {
            r.parties[1].proof = Some(vec![])
        });
        case("a proof of another hash", unverified, &|r| {
            r.parties[2].record.as_mut().unwrap().pop_hash[0] ^= 1
        });
        case("a changed proof under its own hash", unverified, &|r| {
            let p = &mut r.parties[3];
            let f = p.proof.as_mut().unwrap();
            let at = f.len() / 2;
            f[at] ^= 1;
            p.record.as_mut().unwrap().pop_hash = keccak256(f);
        });
        case("another key under the stored proof", unverified, &|r| {
            r.parties[0].key = other.key.clone()
        });
        case("another version", unverified, &|r| {
            r.parties[0].record.as_mut().unwrap().version = 2
        });
        case("another UA's registration", unverified, &|r| {
            let (a, b) = (r.parties[0].ua, r.parties[1].ua);
            (r.parties[0].ua, r.parties[1].ua) = (b, a);
        });
        for (what, want, x) in &cases {
            assert_eq!(pay(x), tax(*want), "{class:?}: {what}");
        }
        assert_eq!(
            pay(&x),
            tax(unverified),
            "{class:?}: the other scope's proof"
        );
        assert_eq!((h.secret_loads(), counters()), before);
    }
}

fn verifies() -> usize {
    scaas_ua::facade::pqz::vectors_verifies()
}

/// PTX-0043: an entry serves only under every word it was written with, its bytes hashed again; it spares the fetch and the
/// verification and nothing else; it is written after the full check alone and dropped by `forget`.
#[test]
fn tax_key_cache() {
    vectors_unlock(TestOnly);
    let r = registered_read(SHARED);
    let mut cache = KeyCache::default();
    let n = verifies();
    let (version, key) = r.vectors_party(&PAYEE, &mut cache).unwrap();
    assert_eq!((version, verifies()), (1, n + 1));
    assert_eq!(cache.entries().len(), 1);
    assert!(cache.holds(&r, &PAYEE) && !cache.holds(&r, &TAX));

    // a hit: no proof, no key bytes in the read, no verification; whatever bytes the read gives are not used
    let mut hit = r.clone();
    (hit.parties[0].key, hit.parties[0].proof) = (None, None);
    let mut lying = hit.clone();
    lying.parties[0].key = r.parties[1].key.clone();
    for x in [&hit, &lying] {
        assert_eq!(x.vectors_party(&PAYEE, &mut cache), Ok((1, key.clone())));
    }
    assert_eq!(verifies(), n + 1);
    // and the opening KEM key is never the cache's
    let mut no_kem = hit.clone();
    no_kem.parties[0].open_kem = None;
    assert_eq!(
        no_kem.vectors_party(&PAYEE, &mut cache),
        tax(TaxRefusal::ReadUnverified)
    );

    // one word changed: a miss, so the read must bring the bytes
    type Move = fn(&mut BuildRead);
    let moves: [(&str, Move); 7] = [
        ("the version", |r| {
            r.parties[0].record.as_mut().unwrap().version = 2
        }),
        ("the pointer", |r| {
            r.parties[0].record.as_mut().unwrap().ptr[0] ^= 1
        }),
        ("the proof's hash", |r| {
            r.parties[0].record.as_mut().unwrap().pop_hash[0] ^= 1
        }),
        ("the chain", |r| r.chain_uid[0] ^= 1),
        ("the registry", |r| r.registry[0] ^= 1),
        ("the scope", |r| {
            r.class = TokenKeyClass::OffchainToken { opening: true }
        }),
        ("the key class", |r| r.class = TokenKeyClass::Registry),
    ];
    for (what, f) in moves {
        let mut x = hit.clone();
        f(&mut x);
        assert!(!cache.holds(&x, &PAYEE), "{what}");
        assert_eq!(
            x.vectors_party(&PAYEE, &mut cache),
            tax(TaxRefusal::ReadUnverified),
            "{what}"
        );
    }
    // a key gone from the registry is no key, cached or not
    let mut gone = hit.clone();
    gone.parties[0].record.as_mut().unwrap().ptr = [0; 20];
    assert_eq!(
        gone.vectors_party(&PAYEE, &mut cache),
        tax(TaxRefusal::KeyRegistrationUnverified)
    );
    // an entry of a file is checked here once, by the read's own key and proof, whoever wrote it. Another key under every word of the
    // record, its own hash and message right, is one that only the proof tells
    let kept = cache.entries().to_vec();
    let mut x = r.clone();
    x.parties[0] = registered(PAYEE, SHARED, 0x55, 1);
    let mut other = KeyCache::default();
    x.vectors_party(&PAYEE, &mut other).unwrap();
    let mut forged = other.entries().to_vec();
    assert_ne!(forged[0].key, kept[0].key);
    (forged[0].ptr, forged[0].pop_hash) = (kept[0].ptr, kept[0].pop_hash);
    for (what, file) in [("its own", kept.clone()), ("forged", forged)] {
        let mut c = KeyCache::from_entries(file);
        assert!(!c.holds(&r, &PAYEE), "{what}");
        assert_eq!(
            hit.vectors_party(&PAYEE, &mut c),
            tax(TaxRefusal::ReadUnverified),
            "{what}: the read must bring the bytes"
        );
        let n = verifies();
        for _ in 0..2 {
            let got = r.vectors_party(&PAYEE, &mut c);
            assert_eq!(got, Ok((1, key.clone())), "{what}");
            assert_eq!(verifies(), n + 1, "{what}: once");
        }
        assert!(c.holds(&r, &PAYEE) && c.entries() == kept, "{what}");
    }

    // nothing is written of a failed check, nor of a key the registry verified itself
    let mut bad = r.clone();
    let p = &mut bad.parties[1];
    p.proof = Some(vec![1; 40]);
    p.record.as_mut().unwrap().pop_hash = keccak256(&[1; 40]);
    assert_eq!(
        bad.vectors_party(&TAX, &mut cache),
        tax(TaxRefusal::KeyRegistrationUnverified)
    );
    bad.parties[1].record.as_mut().unwrap().proven = true;
    assert!(bad.vectors_party(&TAX, &mut cache).is_ok());
    assert_eq!(cache.entries().len(), 1);

    // a refusal that names the key drops its entries, on this chain and registry only
    let mut elsewhere = r.clone();
    elsewhere.registry[0] ^= 1;
    cache.forget(&elsewhere, &[PAYEE]);
    cache.forget(&r, &[TAX]);
    assert!(cache.holds(&r, &PAYEE));
    cache.forget(&r, &[PAYEE]);
    assert!(cache.entries().is_empty());
}

// ------------------------------------------------------------------------------------------------ the opening token

/// A payment on an opening token: the openings in the blob's order, the reference sealed once, both read by their readers
/// through the core; the shown readers are the payee, the tax account and the auditor.
#[test]
fn tax_payment_on_an_opening_token() {
    let b = buyer(1);
    let class = TokenKeyClass::OffchainToken { opening: true };
    let (h, r) = (b.handle(class), read(class));
    let mut pay = payment();
    pay.reference = sealed(SealTo::PaymentGroup);
    let p = pay_opening(&h, 5000, &r, &pay, &mut KeyCache::default()).unwrap();
    assert!(valid(&p));
    let t = parse_tax(p.stmt()).unwrap();
    assert_eq!(
        t.header[st::H_ENVELOPE],
        bind_mode(
            &[0; 32],
            Mode::Hash,
            Verification::Offchain { verifier_fee: 3 }
        )
    );
    assert_eq!(p.shown().pay_no_readers, [PAYEE, TAX, AUD]);
    assert_eq!(p.shown().fee, 5);
    assert_eq!(p.openings().len(), 5);
    let sealed_ref = p.sealed_ref().unwrap();
    assert_eq!(
        t.block.env_hash,
        keccak256(&[&[1, 2], sealed_ref].concat()),
        "one part of role 2"
    );
    let a = p.args().unwrap();
    assert_eq!(a["sealedRef"], hx(sealed_ref));
    assert_eq!(a["uFrom"], hx(t.u_f.unwrap()));
    for (i, k) in [
        "openingPayee",
        "openingTax",
        "openingAuditor",
        "openingFeePayee",
        "openingFeeAuditor",
    ]
    .iter()
    .enumerate()
    {
        let o = &p.openings()[i];
        assert_eq!(a[k]["mlkemCt"], hx(&o[..1568]), "{k}");
        assert_eq!(a[k]["x25519Eph"], hx(&o[1568..1600]), "{k}");
        assert_eq!(a[k]["sealedSeed"], hx(&o[1600..]), "{k}");
    }
    assert!(p.sign(p.shown(), &b.key).is_ok(), "the buyer's single key");
    // without a reference: the same openings, no sealed bytes
    pay.reference = PayReference::None;
    let p = pay_opening(&h, 5000, &r, &pay, &mut KeyCache::default()).unwrap();
    assert!(valid(&p) && p.sealed_ref().is_none() && p.shown().pay_no_readers.is_empty());
}

/// PTX-0016: the fee payee's opening KEM key is nobody else's; an equal pair inside the payment group is accepted; the
/// reference refuses another `PayMeta` than its own, and an opening token an envelope.
#[test]
fn tax_equal_opening_keys() {
    let b = buyer(1);
    let (h, r) = (b.handle(SHARED), read(SHARED));
    let pay = |r: &BuildRead, p: &TaxPayment| pay_opening(&h, 5000, r, p, &mut KeyCache::default());
    let mut same = r.clone();
    same.parties[1].open_kem = r.parties[0].open_kem.clone();
    same.parties[3].open_kem = r.parties[0].open_kem.clone();
    assert!(valid(&pay(&same, &payment()).unwrap()), "one group");
    let before = (h.secret_loads(), counters());
    for i in [0, 1, 3] {
        let mut x = r.clone();
        x.parties[2].open_kem = r.parties[i].open_kem.clone();
        assert_eq!(
            pay(&x, &payment()),
            tax(TaxRefusal::EqualOpeningKeys),
            "{i}"
        );
    }
    let with = |reference| TaxPayment {
        reference,
        ..payment()
    };
    for to in [SealTo::Payee, SealTo::PayeeAndTaxAccount] {
        assert_eq!(
            pay(&r, &with(sealed(to))),
            tax(TaxRefusal::PayEnvelopeOpeningToken)
        );
    }
    for m in [
        PayMeta {
            schema: 1,
            ..meta()
        },
        PayMeta {
            body: vec![1],
            ..meta()
        },
        PayMeta {
            save: true,
            ..meta()
        },
        PayMeta {
            salt: [0; 32],
            ..meta()
        },
    ] {
        let p = with(PayReference::Sealed {
            meta: m,
            to: SealTo::PaymentGroup,
        });
        assert_eq!(pay(&r, &p), tax(TaxRefusal::PayEnvelopeMeta));
    }
    // no wallet can open what is sealed to an msig yet
    let mut msig = r.clone();
    msig.parties[0].record.as_mut().unwrap().kind = MSIG;
    assert_eq!(
        pay(&msig, &payment()),
        Err(TaxError::Sender(Refused::MsigRecipient))
    );
    assert_eq!((h.secret_loads(), counters()), before);
}

// ------------------------------------------------------------------------------------------------ the envelope

/// A recipient of an envelope: its key, its UA and its KEM versions 1 and 2 with their stored signatures.
struct Payee {
    w: Wallet,
    kd: Vec<u8>,
    ua: Word,
    kem: [Vec<u8>; 2],
    sig: [UASig; 2],
}
fn payee(index: u32) -> Payee {
    let w = wallet(SELLER);
    let key = w.ua_key(KIND, 0, index).unwrap();
    let ua = ua_of(&key);
    let kem = [1, 2].map(|v| w.payment_kem_key(ua, 2, v).unwrap().kem_pk());
    let sig = [1, 2].map(|v| {
        let d = payment_kem_record_digest(&ua, 2, v, &kem[v as usize - 1]).unwrap();
        ua_sig(&key, None, &purpose_payment_kem(), &d).unwrap()
    });
    let kd = key.key_data();
    Payee {
        w,
        kd,
        ua,
        kem,
        sig,
    }
}
impl Payee {
    fn read(&self, version: u64) -> PaymentKemRead<'_> {
        let i = version as usize - 1;
        PaymentKemRead {
            ua: self.ua,
            latest: Some(KemLatest::Version(version)),
            record: Some(PaymentKemRecord {
                version,
                kem_pk: &self.kem[i],
                kem_pk_hash: keccak256(&self.kem[i]),
                sig: &self.sig[i],
                kind: KIND,
                key_data: &self.kd,
                members: &|_| None,
                at: &|_, _| None,
                accepted: None,
            }),
        }
    }
    /// The reference this recipient reads out of `p`'s envelope of `role`.
    fn opens(&self, p: &ProvenTax, role: u8) -> Option<(Word, Word)> {
        let e = p.envelopes().iter().find(|e| e.role == role)?;
        let at = EnvelopeAt {
            family: 2,
            role,
            chain_uid: &UID,
            token: &TOKEN,
            recipient: &self.ua,
            kem_version: e.kem_version,
            pay_id: &p.shown().pay_id,
        };
        let k = self.w.payment_kem_key(self.ua, 2, e.kem_version).unwrap();
        let seed = k.vectors_seed().unwrap();
        let seed: &[u8; 96] = seed[..].try_into().unwrap();
        open_envelope(&at, seed, &k.kem_pk(), &e.bytes).map(|r| (r.salt, r.pay_no))
    }
}
fn envelope_payment<'a>(s: &'a Payee, t: &'a Payee) -> (BuildRead<'a>, TaxPayment) {
    let mut r = read(TokenKeyClass::Registry);
    r.tax_account = Some(t.ua);
    r.parties[0].ua = s.ua;
    r.parties[1].ua = t.ua;
    // the version published last, which is not the highest number
    r.payment_kem = vec![s.read(1), t.read(2)];
    let mut p = payment();
    p.payee = s.ua;
    p.reference = sealed(SealTo::Payee);
    (r, p)
}

/// PTX-0011: an envelope to the payee, and to the tax account when asked, sealed to the version the read names as the latest,
/// each opened by its recipient alone.
#[test]
fn tax_envelope_version_latest() {
    let b = buyer(5000);
    let (s, t) = (payee(0), payee(1));
    let (r, mut pay) = envelope_payment(&s, &t);
    let want = Some(([0x5A; 32], [0x9A; 32]));
    let p = b.pay(&r, &pay).unwrap();
    assert!(valid(&p));
    assert_eq!(p.envelopes().len(), 1, "role 1 is off unless asked");
    assert_eq!((s.opens(&p, 0), t.opens(&p, 0)), (want, None));
    assert_eq!(p.shown().pay_no_readers, [s.ua]);
    pay.reference = sealed(SealTo::PayeeAndTaxAccount);
    let p = b.pay(&r, &pay).unwrap();
    assert!(valid(&p));
    assert_eq!((s.opens(&p, 0), t.opens(&p, 1)), (want, want));
    let e = p.envelopes();
    assert_eq!((e[0].kem_version, e[1].kem_version), (1, 2));
    assert_eq!(p.shown().pay_no_readers, [s.ua, t.ua]);
    let part = |i: usize| {
        [
            &[e[i].role][..],
            &e[i].bytes,
            &e[i].kem_version.to_be_bytes(),
        ]
        .concat()
    };
    assert_eq!(
        parse_tax(p.stmt()).unwrap().block.env_hash,
        keccak256(&[vec![2], part(0), part(1)].concat())
    );
    let a = p.args().unwrap();
    assert_eq!(a["envelopePayee"], hx(&e[0].bytes));
    assert_eq!(a["envelopeTax"], hx(&e[1].bytes));
    assert_eq!(
        (&a["kemVersionPayee"], &a["kemVersionTax"]),
        (&json!("1"), &json!("2"))
    );

    let before = counters();
    let mut x = r.clone();
    x.payment_kem[0].latest = Some(KemLatest::Version(2));
    assert_eq!(
        b.pay(&x, &pay),
        tax(TaxRefusal::PayEnvelopeKeyUnverified),
        "the record of another version than the latest"
    );
    x.payment_kem[0].latest = Some(KemLatest::NonePublished);
    assert_eq!(b.pay(&x, &pay), tax(TaxRefusal::PayEnvelopeNoKey));
    for f in [
        |x: &mut BuildRead| x.payment_kem[0].latest = None,
        |x: &mut BuildRead| x.payment_kem[0].record = None,
        |x: &mut BuildRead| x.payment_kem.clear(),
    ] {
        let mut x = r.clone();
        f(&mut x);
        assert_eq!(b.pay(&x, &pay), tax(TaxRefusal::ReadUnverified));
    }
    pay.reference = sealed(SealTo::PaymentGroup);
    assert!(b.pay(&r, &pay).is_err(), "no group seed on this token");
    assert_eq!(counters(), before);
}

/// PTX-0043: the stored record is verified for this UA, family, version and key before anything is sealed.
#[test]
fn tax_envelope_kem_record_checked() {
    let b = buyer(5000);
    let (s, t) = (payee(0), payee(1));
    let (r, pay) = envelope_payment(&s, &t);
    let before = counters();
    let with = |k: PaymentKemRecord<'_>, what: &str| {
        let mut x = r.clone();
        x.payment_kem = vec![PaymentKemRead {
            record: Some(k),
            ..s.read(1)
        }];
        assert_eq!(
            b.pay(&x, &pay),
            tax(TaxRefusal::PayEnvelopeKeyUnverified),
            "{what}"
        );
    };
    let good = s.read(1).record.unwrap();
    let mut flipped = s.sig[0].clone();
    flipped.signature[10] ^= 1;
    with(
        PaymentKemRecord {
            kem_pk_hash: keccak256(&t.kem[0]),
            ..good
        },
        "a hash of other bytes",
    );
    with(
        PaymentKemRecord {
            kem_pk: &t.kem[0],
            kem_pk_hash: keccak256(&t.kem[0]),
            ..good
        },
        "another holder's key under this record",
    );
    with(
        PaymentKemRecord {
            kem_pk: &s.kem[1],
            kem_pk_hash: keccak256(&s.kem[1]),
            ..good
        },
        "the key of version 2 under version 1",
    );
    with(
        PaymentKemRecord {
            sig: &s.sig[1],
            ..good
        },
        "version 2's signature",
    );
    with(
        PaymentKemRecord {
            sig: &flipped,
            ..good
        },
        "a changed signature",
    );
    with(
        PaymentKemRecord {
            key_data: &t.kd,
            sig: &t.sig[0],
            kem_pk: &t.kem[0],
            kem_pk_hash: keccak256(&t.kem[0]),
            ..good
        },
        "another UA's own good record",
    );
    assert_eq!(counters(), before);
    assert!(b.pay(&r, &pay).is_ok(), "control");
}

/// PTX-0043: an `msig` recipient's record is judged by chain state, so it needs the agreement of a majority of at least three
/// nodes; a named node alone is not enough, and the agreement does not replace the signature.
#[test]
fn tax_envelope_msig_record_majority() {
    let b = buyer(5000);
    let (s, t) = (payee(0), payee(1));
    let kd = MsigStructure {
        threshold: 1,
        members: vec![MsigMember {
            kind: KIND,
            id: s.ua,
            weight: 1,
        }],
    }
    .key_data();
    let ua = derive_ua(MSIG, &kd, false).unwrap();
    let kem = s.w.payment_kem_key(ua, 2, 1).unwrap().kem_pk();
    let key = s.w.ua_key(KIND, 0, 0).unwrap();
    // no route signs an msig's KEM record by digest: the member's part made by its own key
    let signed = |v: u64| {
        let m = payment_kem_record_message(MSIG, &ua, 2, v, &kem).unwrap();
        let member = scaas_ua::purpose_tag("member").unwrap();
        let part = ua_sig(&key, None, &member, &scaas_ua::member_digest(&ua, &m)).unwrap();
        UASig {
            members: vec![MemberSig {
                index: 0,
                members: vec![],
                sig: part.signature,
            }],
            ..UASig::default()
        }
    };
    let (sig, other) = (signed(1), signed(2));
    let (mut r, mut pay) = envelope_payment(&s, &t);
    pay.payee = ua;
    r.parties[0].ua = ua;
    r.parties[0].record.as_mut().unwrap().kind = MSIG;
    let members = |id: Word| (id == s.ua).then(|| (KIND, s.kd.clone()));
    let kem_read = |sig| PaymentKemRead {
        ua,
        latest: Some(KemLatest::Version(1)),
        record: Some(PaymentKemRecord {
            version: 1,
            kem_pk: &kem,
            kem_pk_hash: keccak256(&kem),
            sig,
            kind: MSIG,
            key_data: &kd,
            members: &members,
            at: &|_, _| None,
            accepted: Some(&|_, _| true),
        }),
    };
    let majority = Served::Agreed {
        asked: 3,
        agreed: 2,
    };
    for (served, sig, ok) in [
        (majority, &sig, true),
        (Served::NamedOrDefault, &sig, false),
        (majority, &other, false),
    ] {
        let mut x = r.clone();
        x.served = served;
        x.payment_kem = vec![kem_read(sig)];
        let got = b.pay(&x, &pay);
        match ok {
            true => assert!(valid(&got.unwrap())),
            false => assert_eq!(got, tax(TaxRefusal::PayEnvelopeKeyUnverified)),
        }
    }
}

// ------------------------------------------------------------------------------------------------ the signature

/// A signer that counts what it is asked, with a claimed key and store.
struct Asked<'a> {
    key: &'a UaKey,
    claim: Option<KeyRef>,
    store: Option<StoreId>,
    n: AtomicU32,
}
impl<'a> Asked<'a> {
    fn new(key: &'a UaKey) -> Self {
        let store = key.wallet_store();
        Self {
            key,
            claim: None,
            store,
            n: AtomicU32::new(0),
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
        self.key.sign_request(r)
    }
    fn wallet_store(&self) -> Option<StoreId> {
        self.store
    }
}

/// PTX-0032, PTX-0042: the payment's own call signs its `PqzTaxAuth`, `bodyHash` and `proofHash` its own, under the tax
/// purpose, once the terms shown equal the ones built; any other term, an `msig`'s key, another UA's or another wallet's signs
/// nothing; the generic typed route and the routes told a purpose refuse the struct and the purpose.
#[test]
fn tax_purposes_refused_on_generic_routes() {
    let b = buyer(5000);
    let r = read(TokenKeyClass::Registry);
    let p = b.pay(&r, &payment()).unwrap();
    let key = Asked::new(&b.key);
    let sig = p.sign(p.shown(), &key).unwrap();
    assert_eq!(key.n(), 1);
    let td = p.typed_data().unwrap();
    let digest = td.digest().unwrap();
    let purpose = scaas_ua::pqz_tax_auth_purpose_tag();
    let verified = |purpose: &Word| {
        let m = scaas_ua::ua_message(KIND, purpose, &digest);
        scaas_ua::verify::verify(
            KIND,
            &b.key.key_data(),
            &m.unwrap(),
            &sig.signature,
            false,
            true,
        )
    };
    assert!(verified(&purpose) && !verified(&scaas_ua::purpose_tag("zether-auth").unwrap()));
    let m = &td.to_value()["message"];
    assert_eq!(p.body(), &p.stmt()[HEADER_BYTES + TAX_BLOCK_BYTES..]);
    assert_eq!(m["bodyHash"], hx(&keccak256(p.body())));
    assert_eq!(m["proofHash"], hx(&keccak256(p.proof())));
    assert_eq!(m["auditorUA"], hx(&p.shown().auditor));
    assert_eq!(
        m["auditorKeyVersion"],
        p.shown().auditor_key_version.to_string()
    );

    type Shown = fn(&mut TaxShown);
    let changes: [Shown; 20] = [
        |s| s.token[0] ^= 1,
        |s| s.chain_id += 1,
        |s| s.payee[0] ^= 1,
        |s| s.tax_account[0] ^= 1,
        |s| s.fee_payee[0] ^= 1,
        |s| s.net += 1,
        |s| s.tax += 1,
        |s| s.hidden_fee += 1,
        |s| s.fee += 1,
        |s| s.beneficiary[0] ^= 1,
        |s| s.class.id += 1,
        |s| s.min_amt += 1,
        |s| s.fee_rate_lo += 1,
        |s| s.fee_floor += 1,
        |s| s.pay_id[0] ^= 1,
        |s| s.pay_no_readers.push([1; 32]),
        |s| s.auditor[0] ^= 1,
        |s| s.auditor_key_version += 1,
        |s| s.shield_in += 1,
        |s| s.valid_until_block += 1,
    ];
    let key = Asked::new(&b.key);
    for (i, f) in changes.iter().enumerate() {
        let mut s = p.shown().clone();
        f(&mut s);
        assert_eq!(
            p.sign(&s, &key).err(),
            Some(TaxError::Sender(Refused::NotShown)),
            "{i}"
        );
    }
    let (other, twin) = (b.w.ua_key(KIND, 0, 1).unwrap(), wallet(BUYER));
    let twin = twin.ua_key(KIND, 0, 0).unwrap();
    let msig = Asked {
        claim: Some(KeyRef::Ua {
            kind: MSIG,
            key_data: vec![1],
        }),
        ..Asked::new(&b.key)
    };
    let (theirs, elsewhere) = (Asked::new(&other), Asked::new(&twin));
    for (k, why) in [
        (&msig, Refused::MsigSigner),
        (&theirs, Refused::NotThisUa),
        (&elsewhere, Refused::Wallet(Error::Argument)),
    ] {
        assert_eq!(p.sign(p.shown(), k).err(), Some(TaxError::Sender(why)));
        assert_eq!(k.n(), 0);
    }
    // the generic routes: the struct by its name, the purpose by its tag
    assert!(sign_scaas(&key, &td, p.shown().expect()).is_err());
    assert!(ua_sig(&key, None, &purpose, &digest).is_err());
    assert_eq!(key.n(), 0, "nothing signed");
}

/// PTX-0015, CLI-QR-0002: a seller's own UA key signs its invoice by the checked call alone, over every field, under the
/// invoice's own purpose; every refusal leaves the key unused.
#[test]
fn tax_invoice_signed_by_its_payee() {
    use scaas_ua::facade::pay_request::{InvoiceRefusal, InvoiceTax, TaxInvoice};
    use scaas_ua::wallet::vectors_ua_signatures as used;
    let (seller, other) = (wallet(SELLER), wallet(BUYER));
    let k = seller.ua_key(KIND, 0, 0).unwrap();
    let i = TaxInvoice {
        chain_uid: UID,
        chain_id: CHAIN_ID,
        token: TOKEN,
        to: ua_of(&k),
        amount: Some(1_000),
        tax: InvoiceTax::Rate(80_000),
        reference: Some(([0x5A; 32], [0x9A; 32])),
        valid_until: Some(1_900_000_000),
        payer: None,
    };
    let sig = i.sign_by_payee(&i, &k).unwrap();
    assert_eq!(i.verify(KIND, &k.key_data(), &sig), Ok(()));
    let changed = [
        TaxInvoice {
            amount: Some(999),
            ..i.clone()
        },
        TaxInvoice {
            tax: InvoiceTax::Amount(80),
            ..i.clone()
        },
        TaxInvoice {
            reference: Some(([0x5B; 32], [0x9A; 32])),
            ..i.clone()
        },
        TaxInvoice {
            chain_id: CHAIN_ID + 1,
            ..i.clone()
        },
        TaxInvoice {
            token: [0xAB; 20],
            ..i.clone()
        },
    ];
    let before = used();
    for x in &changed {
        let bad = Err(InvoiceRefusal::SignatureInvalid);
        assert_eq!(x.verify(KIND, &k.key_data(), &sig), bad);
        assert_eq!(
            x.sign_by_payee(&i, &k),
            Err(Error::Argument),
            "not what was shown"
        );
    }
    let theirs = other.ua_key(KIND, 0, 0).unwrap();
    assert_eq!(
        i.sign_by_payee(&i, &theirs),
        Err(Error::Argument),
        "another payee"
    );
    let native = seller
        .native_key(scaas_ua::wallet::Network::Evm, 0, None)
        .unwrap();
    assert_eq!(
        i.sign_by_payee(&i, &native),
        Err(Error::Argument),
        "a native key"
    );
    let no_salt = TaxInvoice {
        reference: Some(([0; 32], [0x9A; 32])),
        ..i.clone()
    };
    assert_eq!(no_salt.sign_by_payee(&no_salt, &k), Err(Error::Argument));
    assert_eq!(used(), before, "a refusal leaves the key unused");
    // no route told a digest signs under the invoice's purpose
    let purpose = scaas_ua::pay_request_purpose_tag();
    let digest = i.digest().unwrap();
    assert!(k.sign_ua(&purpose, &digest).is_err() && ua_sig(&k, None, &purpose, &digest).is_err());
}

/// The QR spec's §4.4 (2026-12-29): the kind of a signature is found from the payee, for every kind this library checks and no
/// other; a key of one kind under the UA of another is checked by the UA's rule, and refused by it.
#[test]
fn the_payees_kind_is_found_from_its_ua() {
    use scaas_ua::facade::pay_request::{InvoiceRefusal, InvoiceTax, TaxInvoice};
    let to = |ua: Word| TaxInvoice {
        chain_uid: UID,
        chain_id: CHAIN_ID,
        token: TOKEN,
        to: ua,
        amount: None,
        tax: InvoiceTax::Nothing,
        reference: None,
        valid_until: None,
        payer: None,
    };
    let w = wallet(SELLER);
    let mut without = vec![];
    for k in scaas_ua::KINDS.iter().filter(|k| !k.native) {
        let Some(key) = w.ua_key(k.kind, 0, 0).ok().filter(|x| x.ua().is_some()) else {
            without.push(k.kind);
            continue;
        };
        let i = to(key.ua().unwrap());
        assert_eq!(i.payee_kind(&key.key_data()), Some(k.kind), "{}", k.name);
        let sig = i.sign_by_payee(&i, &key).unwrap();
        assert_eq!(
            i.verify(k.kind, &key.key_data(), &sig),
            Ok(()),
            "{}",
            k.name
        );
        assert_eq!(i.payee_kind(&[]), None, "{}: no key", k.name);
        assert_eq!(
            to([7; 32]).payee_kind(&key.key_data()),
            None,
            "{}: another's",
            k.name
        );
    }
    // a passkey is its authenticator's; a group, an `msig`, a `bls12381-multi` group and the Zether key have no key of the seed here
    without.sort_unstable();
    assert_eq!(
        without,
        [0x0100, 0x0110, 0x0111, 0x0112, 0x0113, 0x0120, 0x0121, 0x0141]
    );
    // the same answer for their shared rows: a passkey, a `bls12381-multi` group and the Zether key are checked by their
    // bytes alone
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/ua/kinds.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    for k in without {
        let its = |r: &&Value| r["kind"] == k && r["hederaNative"] == false;
        let row = v["valid"].as_array().unwrap().iter().find(its).unwrap();
        let of = |f: &str| hex::decode(row[f].as_str().unwrap().trim_start_matches("0x")).unwrap();
        let found = to(of("ua").try_into().unwrap()).payee_kind(&of("keyData"));
        let checked = [0x0100, 0x0121, 0x0141].contains(&k);
        assert_eq!(found, checked.then_some(k), "{k:#06x}");
    }
    // a signature good under one kind, on another kind's key and UA: the UA's rule refuses it
    let (p, k) = (
        w.ua_key(0x0101, 0, 0).unwrap(),
        w.ua_key(0x0108, 0, 0).unwrap(),
    );
    let theirs = to(k.ua().unwrap());
    let sig = theirs.sign_by_payee(&theirs, &k).unwrap();
    let bad = Err(InvoiceRefusal::SignatureInvalid);
    assert_eq!(to(p.ua().unwrap()).verify(0x0101, &p.key_data(), &sig), bad);
    assert_eq!(theirs.payee_kind(&p.key_data()), None);
}
