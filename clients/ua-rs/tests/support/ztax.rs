// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What the Zether taxed payment's test files share: the holders and alice's account words of `vectors/zether/state.json`, a build read
//! over them with real payment KEM records, and a payment. Accounts of [`key`]: alice pays, bob sells, dave is the tax account, erin the
//! hidden fee's payee, the auditor audits, carol is a payment's second auditor. UNAUDITED.
#![allow(dead_code)] // each test file uses a part
use scaas_ua::facade::tax_read::*;
use scaas_ua::facade::zether::{vectors_key_uses, ZetherKey};
use scaas_ua::facade::zether_tax::*;
use scaas_ua::pay::PayMeta;
use scaas_ua::tax::{StatedTax, TaxClass, TaxWords};
use scaas_ua::ua_portable::UASig;
use scaas_ua::wallet::{KemVersionShown, PaymentKemKey, Wallet};
use serde_json::{json, Value};

pub type Word = [u8; 32];
pub const REG: [u8; 20] = [0x52; 20];
pub const KIND: u16 = 0x0141;

pub fn read(path: &str) -> Value {
    let p = format!("{}/../{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p}"))).unwrap()
}
pub fn h(v: &Value) -> Vec<u8> {
    hex::decode(&v.as_str().unwrap()[2..]).unwrap()
}
pub fn hw(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
pub fn wallet() -> Wallet {
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let r = read("zether-prover/vectors/r33_keys.json");
    let s = |k: &str| r[k].as_str().unwrap().to_string();
    Wallet::from_mnemonic(&s("mnemonic"), &s("passphrase")).unwrap()
}
pub fn key(w: &Wallet, name: &str) -> ZetherKey {
    let (a, u) = match name {
        "alice" => (0, 7),
        "bob" => (1, 7),
        "dave" => (1, 8),
        "erin" => (2, 7),
        "auditor" => (0, 8),
        "carol" => (2, 8),
        _ => panic!("{name}"),
    };
    w.zether_key(60, a, u).unwrap()
}

/// A holder with the payment KEM versions 1 and 2 of its UA and their stored signatures.
pub struct Holder {
    pub k: ZetherKey,
    pub y: Vec<u8>,
    pub ua: Word,
    pub kem: [PaymentKemKey; 2],
    pub kem_pk: [Vec<u8>; 2],
    pub sig: [UASig; 2],
}
pub fn holder(w: &Wallet, name: &str) -> Holder {
    let k = key(w, name);
    let ua = k.ua();
    let kem = [1, 2].map(|v| w.payment_kem_key(ua, 1, v).unwrap());
    let sig = [0, 1].map(|i| {
        let shown = KemVersionShown {
            family: 1,
            version: i as u64 + 1,
            kem_pk_hash: kem[i].kem_pk_hash(),
            custody_terms: false,
        };
        UASig {
            signature: k.sign_payment_kem_record(&kem[i], &shown).unwrap(),
            ..UASig::default()
        }
    });
    Holder {
        y: k.y(),
        ua,
        kem_pk: [kem[0].kem_pk(), kem[1].kem_pk()],
        kem,
        sig,
        k,
    }
}
/// A holder whose version 1 has coefficient 0 equal to `q`, which the public check refuses (CTR-UA-0079), under a signature of its own
/// key that holds; version 2 is good. The record is signed by hand: the wallet's own call refuses such a key.
pub fn over_q(w: &Wallet) -> Holder {
    use scaas_ua::ua_portable::{
        purpose_payment_kem, PAYMENT_KEM_RECORD_TYPE, PORTABLE_DOMAIN_SEPARATOR,
    };
    use zether_prover::curve::{
        decode_scalar, encode_point, encode_scalar, generator, keccak256, Bls12381 as C,
    };
    let word = |n: u64| {
        let mut b = [0; 32];
        b[24..].copy_from_slice(&n.to_be_bytes());
        b
    };
    let k = ZetherKey::vectors_from_secret(&word(7)).unwrap();
    let [x, r] = [7, 9].map(|n| decode_scalar::<C>(&word(n)).unwrap());
    let (ua, y) = (k.ua(), k.y());
    let kem = [1, 2].map(|v| w.payment_kem_key(ua, 1, v).unwrap());
    let mut kem_pk = [kem[0].kem_pk(), kem[1].kem_pk()];
    let bad = &mut kem_pk[0];
    (bad[1], bad[2]) = (0x01, bad[2] & 0xf0 | 0x0d);
    let sig = [0, 1].map(|i| {
        let pk = &kem_pk[i];
        let of = [
            keccak256(PAYMENT_KEM_RECORD_TYPE.as_bytes()),
            ua,
            word(1),
            word(i as u64 + 1),
            word(pk[0].into()),
            keccak256(pk),
        ];
        let of = keccak256(&of.concat());
        let d = keccak256(&[&[0x19, 0x01], &PORTABLE_DOMAIN_SEPARATOR[..], &of].concat());
        let m = zether_prover::schnorr::ua_message::<C>(&purpose_payment_kem(), &d);
        let nonce = encode_point::<C>(&(generator::<C>() * r));
        let e = [&b"SCAAS-ZETHER-SCHNORR-V1"[..], &nonce, &y, &m].concat();
        let z = r + zether_prover::transcript::hash_to_scalar::<C>(&keccak256(&e)) * x;
        UASig {
            signature: [nonce, encode_scalar::<C>(&z).to_vec()].concat(),
            ..UASig::default()
        }
    });
    Holder {
        k,
        y,
        ua,
        kem,
        kem_pk,
        sig,
    }
}
impl Holder {
    /// The read of this holder's payment KEM whose latest version is `version`.
    pub fn read(&self, version: u64) -> PaymentKemRead<'_> {
        let i = version as usize - 1;
        PaymentKemRead {
            ua: self.ua,
            latest: Some(KemLatest::Version(version)),
            record: Some(PaymentKemRecord {
                version,
                kem_pk: &self.kem_pk[i],
                kem_pk_hash: scaas_ua::keccak256(&self.kem_pk[i]),
                sig: &self.sig[i],
                kind: KIND,
                key_data: &self.y,
                members: &|_| None,
                at: &|_, _| None,
                accepted: None,
            }),
        }
    }
}

pub struct World {
    pub rows: Value,
    pub w: Wallet,
    pub alice: ZetherKey,
    pub bob: Holder,
    pub dave: Holder,
    pub erin: Holder,
    pub auditor: Holder,
}
pub fn world() -> World {
    let w = wallet();
    let [bob, dave, erin, auditor] = ["bob", "dave", "erin", "auditor"].map(|n| holder(&w, n));
    World {
        rows: read("../smartcontracts/vectors/zether/state.json"),
        alice: key(&w, "alice"),
        w,
        bob,
        dave,
        erin,
        auditor,
    }
}

pub fn class(id: u8, rate: u32) -> TaxClass {
    TaxClass {
        id,
        retired: false,
        words: TaxWords {
            rate_lo: rate,
            floor: 0,
            rate_hi: rate,
            cap: 0,
        },
    }
}
pub fn meta() -> PayMeta {
    PayMeta {
        salt: [0x5A; 32],
        pay_no: [0x9A; 32],
        save: false,
        schema: 0,
        body: vec![],
    }
}
/// 500 and 50 to bob under class 1 (10 %), a hidden fee of 5 to erin, the auditor's copies, no reference.
pub fn payment(x: &World) -> TaxPayment {
    TaxPayment {
        payee: x.bob.ua,
        net: 500,
        tax: 50,
        stated: StatedTax::Nothing,
        class: Some(1),
        hidden_fee: Some(HiddenFee {
            payee: x.erin.ua,
            amount: 5,
        }),
        audited: true,
        reference: PayReference::None,
    }
}

impl World {
    pub fn location(&self, k: &ZetherKey) -> Value {
        let r = &self.rows;
        json!({"family": "evm", "chainId": r["chainId"], "chainUid": r["chainUid"], "token": r["token"], "block": r["block"],
            "psid": r["psid"], "ua": hw(&k.ua())})
    }
    /// alice's account words, holding 843.
    pub fn account(&self) -> Value {
        let a = &self.rows["accounts"][0];
        let mut v = self.location(&self.alice);
        v["account"] = a["account"].clone();
        v["accountData"] = a["accountData"].clone();
        (v["tableBits"], v["boundBits"]) = (json!(18), json!(20));
        v
    }
    pub fn token(&self) -> [u8; 20] {
        h(&self.rows["token"]).try_into().unwrap()
    }
    pub fn chain_uid(&self) -> Word {
        h(&self.rows["chainUid"]).try_into().unwrap()
    }
    pub fn read(&self) -> ZetherBuildRead<'_> {
        let of = |p: &'_ Holder| p.ua;
        ZetherBuildRead {
            served: Served::NamedOrDefault,
            chain_id: 31337,
            chain_uid: self.chain_uid(),
            registry: REG,
            token: self.token(),
            tax_account: Some(self.dave.ua),
            auditor: Some(ZetherAuditorRead::Required(AuditorKey {
                ua: self.auditor.ua,
                y: &self.auditor.y,
            })),
            terms: Some(TermsRead {
                classes: vec![class(1, 100_000)],
                min_amt: 100,
                fee_rate_lo: 10_000,
                fee_floor: 0,
            }),
            keys: vec![
                (of(&self.bob), &self.bob.y),
                (of(&self.dave), &self.dave.y),
                (of(&self.erin), &self.erin.y),
            ],
            // bob published version 2 and went back to 1: the latest is not the highest
            payment_kem: vec![self.bob.read(1), self.dave.read(2)],
        }
    }
    pub fn pay_at(
        &self,
        d: &ZetherTaxDebit,
        r: &ZetherBuildRead,
        p: &TaxPayment,
        cache: &mut KemCache,
    ) -> Result<ZetherProvenTax, ZetherTaxError> {
        self.alice.prove_tax_payment(d, r, p, cache)
    }
    pub fn pay(
        &self,
        r: &ZetherBuildRead,
        p: &TaxPayment,
    ) -> Result<ZetherProvenTax, ZetherTaxError> {
        let words = self.account().to_string();
        self.pay_at(&debit(&words), r, p, &mut KemCache::default())
    }
    /// `p` over `r` refused with `e`, the sender's key unused.
    pub fn refuses(&self, r: &ZetherBuildRead, p: &TaxPayment, e: ZetherTaxError, what: &str) {
        let before = vectors_key_uses();
        assert_eq!(self.pay(r, p).err(), Some(e), "{what}");
        assert_eq!(vectors_key_uses(), before, "{what}: the key unused");
    }
}
/// A relayed payment without a public fee.
pub fn debit(words: &str) -> ZetherTaxDebit<'_> {
    ZetherTaxDebit {
        account: words.as_bytes(),
        fee: 0,
        beneficiary: [0; 32],
        auditor_check: 0,
        valid_until_block: 1_000,
        envelope_binding: Some([7; 32]),
    }
}

/// `s + n` with its carry: a record's word `n` after the slot of its first, a hash.
pub fn plus(mut s: Word, n: u8) -> Word {
    let mut carry = n;
    for b in s.iter_mut().rev() {
        let (v, over) = b.overflowing_add(carry);
        (*b, carry) = (v, u8::from(over));
    }
    s
}
/// A slot of `scaas.zether` as the token addresses it: the mapping at `slot` under `key`, then `inner`.
pub fn slot_at(key: &Word, slot: u8, inner: u8) -> Word {
    let mut base = zether_prover::state::ROOT;
    base[31] += slot;
    plus(scaas_ua::keccak256(&[&key[..], &base].concat()), inner)
}
pub fn word(slot: &Word, w: &[u8]) -> Value {
    json!({"slot": hw(slot), "word": hw(w)})
}
/// `bytes` of 32 bytes or more at `slot`.
pub fn bytes_words(slot: &Word, b: &[u8]) -> Value {
    let mut len = [0; 32];
    len[24..].copy_from_slice(&(2 * b.len() as u64 + 1).to_be_bytes());
    let mut at = scaas_ua::keccak256(slot);
    let mut out = vec![word(slot, &len)];
    for c in b.chunks(32) {
        let mut w = c.to_vec();
        w.resize(32, 0);
        out.push(word(&at, &w));
        for x in at.iter_mut().rev() {
            *x = x.wrapping_add(1);
            if *x != 0 {
                break;
            }
        }
    }
    out.into()
}
pub fn blob(address: &[u8; 20], data: &[u8]) -> Value {
    json!({"address": hw(address), "code": hw(&[&[0], data].concat())})
}

/// The words `ZetherTaxLib` writes for `b`, alice's payment of send counter 3, but for the reader's own index.
pub fn landed(x: &World, b: &ZetherProvenTax) -> Value {
    let a = b.args();
    let g1 = |v: &Value| ["x0", "x1", "y0", "y1"].map(|k| h(&v[k])).concat();
    let on = |v: &Value| g1(v) != [0; 128];
    let (salt, d_out) = (h(&a["salt"]), g1(&a["dOut"]));
    let mut r = salt.clone();
    for leg in ["net", "tax", "relayFee"] {
        let l = &a[leg];
        if on(&l["yTo"]) {
            for p in [
                &g1(&l["yTo"]),
                &g1(&l["cOut"]),
                &d_out,
                &g1(&l["cAud"]),
                &g1(&l["dAud"]),
            ] {
                r.extend_from_slice(p);
            }
        }
    }
    let from = x.alice.ua();
    let entry_ref = zether_prover::schnorr::entry_ref(31337, &x.chain_uid(), &x.token(), &from, 3);
    let mut data = Vec::new();
    let mut flags = u8::from(on(&a["relayFee"]["yTo"])) | u8::from(on(&a["net"]["cAud"])) << 1;
    for (i, (env, v)) in [
        ("envelopePayee", "kemVersionPayee"),
        ("envelopeTax", "kemVersionTax"),
    ]
    .iter()
    .enumerate()
    {
        let e = h(&a[env]);
        if !e.is_empty() {
            flags |= 4 << i;
            let version: u64 = a[v].as_str().unwrap().parse().unwrap();
            data.extend(e);
            data.extend(version.to_be_bytes());
        }
    }
    let (record_at, env_at) = ([0xE1; 20], [0xE2; 20]);
    let mut w = [0u8; 32];
    w[2..10].copy_from_slice(&3u64.to_be_bytes());
    w[10] = flags;
    w[11] = a["taxClass"].as_str().unwrap().parse().unwrap();
    if !data.is_empty() {
        w[12..].copy_from_slice(&env_at);
    }
    let at = |i| slot_at(&entry_ref, 18, i);
    let memo = [&salt[..], &h(&a["sealedMemo"])].concat();
    let mut v = json!({
        "entryRef": hw(&entry_ref),
        "entrySecondAuditor": hw(&[0; 32]),
        "entrySecondAuditorMeta": hw(&[0; 32]),
        "taxWords": [word(&at(0), &w), word(&at(1), &from), word(&at(2), &h(&a["payId"]))],
        "entryWords": [word(&slot_at(&entry_ref, 9, 0), &[0; 32])],
        // the versions of the fee floors 1 (0 without a fee leg), of the least amounts 2, of the terms 3 (PFS-0011)
        "entryPtr": hw(&[&[0, 0, 0, 0, 0, 0, 0, flags & 1, 0, 2, 0, 3][..], &record_at].concat()),
        "blob": blob(&record_at, &r),
        "memoWords": bytes_words(&slot_at(&entry_ref, 11, 0), &memo),
    });
    if !data.is_empty() {
        v["envelopeBlob"] = blob(&env_at, &data);
    }
    v
}

/// `mapping[ua][seq]` of the mapping at `slot`, both levels.
fn at_credit(k: &ZetherKey, slot: u8, seq: u64) -> Word {
    let mut key = [0u8; 32];
    key[24..].copy_from_slice(&seq.to_be_bytes());
    scaas_ua::keccak256(&[key, slot_at(&k.ua(), slot, 0)].concat())
}
/// The pool's `nullifiers[nf]`, `record` in it.
pub fn spend_word(nf: &Word, record: &Word) -> Value {
    let mut base = zether_prover::state::POOL_ROOT;
    base[31] += 69;
    json!([word(
        &scaas_ua::keccak256(&[nf, &base].map(|w| &w[..]).concat()),
        record
    )])
}
/// The request of `k`'s credit `seq`, `land` of [`landed`].
pub fn credit_words(x: &World, k: &ZetherKey, seq: u64, land: &Value) -> Value {
    let mut v = x.location(k);
    let slot = at_credit(k, 19, seq);
    for (n, l) in land.as_object().unwrap() {
        v[n] = l.clone();
    }
    let entry_ref = v.as_object_mut().unwrap().remove("entryRef").unwrap();
    v["pendingSeq"] = json!(seq);
    v["indexWords"] = json!([word(&slot, &h(&entry_ref))]);
    let entry_ref: Word = h(&entry_ref).try_into().unwrap();
    if entry_ref != [0; 32] {
        v["nullifierWords"] = spend_word(&entry_ref, &[0; 32]);
        for n in ["entrySecondAuditor", "entrySecondAuditorMeta"] {
            if v[n].is_null() {
                v[n] = json!(hw(&[0; 32]));
            }
        }
    }
    v["tableBits"] = json!(18);
    v["boundBits"] = json!(20);
    v
}
/// A shield of 9 by the address `0xA5…` in block 77.
pub fn shield_credit(x: &World, k: &ZetherKey, seq: u64) -> Value {
    let mut v = credit_words(x, k, seq, &json!({"entryRef": hw(&[0; 32])}));
    let at = at_credit(k, 25, seq);
    let mut w = [0xA5; 32];
    w[..12].copy_from_slice(&[0, 0, 0, 0, 77, 0, 0, 0, 0, 0, 0, 9]);
    v["shieldWords"] = json!([word(&at, &w), word(&plus(at, 1), &[0; 32])]);
    v
}
/// The ordinary transfer that has `land`'s entry: its record says class 0 and its pointer names no version.
pub fn ordinary(land: &Value) -> Value {
    let mut v = land.clone();
    v.as_object_mut().unwrap().remove("envelopeBlob");
    let mut w = h(&v["taxWords"][0]["word"]);
    (w[10], w[11]) = (0, 0);
    w[12..].fill(0);
    v["taxWords"][0]["word"] = json!(hw(&w));
    v["taxWords"][2]["word"] = json!(hw(&[0; 32]));
    let mut p = h(&v["entryPtr"]);
    p[..12].fill(0);
    v["entryPtr"] = json!(hw(&p));
    v
}
/// alice's own payment, with the KEM keys `paymentKemAt` gives.
pub fn sent_words(x: &World, land: &Value, kem: [Option<&[u8]>; 2]) -> Value {
    let mut v = x.location(&x.alice);
    for (n, l) in land.as_object().unwrap() {
        v[n] = l.clone();
    }
    v.as_object_mut().unwrap().remove("entryRef");
    v["fromUA"] = json!(hw(&x.alice.ua()));
    v["sendCounter"] = json!(3);
    v["modes"] = x.rows["modes"].clone();
    v["entryAuditorMeta"] = json!(hw(&[0; 32]));
    v["entryAuditorUA"] = json!(hw(&[0; 32]));
    v["auditorKeyWords"] = x.rows["auditorKeyWords"].clone();
    v["tableBits"] = json!(18);
    v["boundBits"] = json!(20);
    for (n, k) in ["kemPkPayee", "kemPkTax"].iter().zip(kem) {
        if let Some(k) = k {
            v[*n] = json!(hw(k));
        }
    }
    v
}
