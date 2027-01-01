// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A regulated Zether token with tax classes on the SDK tests' fake chain, as its SDK tests hold it
//! (`clients/scaas-sdk/src/confidential/zether_tax_tests.rs`): the buyer is Zether account 0 of the seed `WORDS`, the seller, its
//! tax account, a relayer and the auditor its accounts 1, 2, 3 and 5. [`land`] writes what the token stores of a payment from the job
//! the gateway was sent. UNAUDITED.
#![allow(dead_code)] // not every test target reads all of it

use crate::fake_chain::{uid, Fake, CHAIN_ID};
use alloy::primitives::{B256, U256};
use alloy::sol_types::{SolCall, SolValue};
use scaas_ua::facade::zether::USE_CONF;
use scaas_ua::factory::{clone_runtime, ChainEnv};
use scaas_ua::wallet::{KemVersionShown, Wallet};
use serde_json::{json, Value};
use zether_prover::state::ROOT;

/// The SDK's own structs and views of the tax terms.
#[path = "../../../scaas-sdk/src/tax/terms/abi.rs"]
mod terms_abi;
pub use terms_abi::*;

alloy::sol! {
    struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
    function taxedEntry(bytes32 entryRef) external view returns (uint256[13] memory);
    function paymentKemLatest(bytes32 ua, uint8 family) external view returns (uint64);
    function paymentKemCount(bytes32 ua, uint8 family) external view returns (uint256);
    function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view returns (KemKey kem, bytes32 kemPkHash, bytes sig);
}

type W = [u8; 32];
pub const TOKEN: &str = "0x5ca00000000000000000000000000000000000c1";
const FACTORY: &str = crate::World::FACTORY;
const REGISTRY: &str = crate::World::REGISTRY;
pub const BUYER: u32 = 0;
pub const SELLER: u32 = 1;
pub const TAX: u32 = 2;
pub const RELAYER: u32 = 3;
pub const AUDITOR: u32 = 5;

pub fn hex(b: &[u8]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("0x{h}")
}

pub fn unhex(s: &str) -> Vec<u8> {
    let h = s.strip_prefix("0x").unwrap();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

pub fn be(n: u64) -> W {
    U256::from(n).to_be_bytes()
}

pub fn add(slot: &W, n: u64) -> W {
    (U256::from_be_bytes(*slot) + U256::from(n)).to_be_bytes()
}

pub fn map_slot(key: &W, base: &W) -> W {
    scaas_ua::keccak256(&[&key[..], base].concat())
}

fn pad(a: &[u8]) -> W {
    let mut w = [0; 32];
    w[32 - a.len()..].copy_from_slice(a);
    w
}

fn addr(s: &str) -> [u8; 20] {
    unhex(s).try_into().unwrap()
}

fn wallet() -> Wallet {
    Wallet::from_mnemonic(crate::WORDS, "").unwrap()
}

pub fn who(a: u32) -> (W, Vec<u8>) {
    let k = wallet().zether_key(60, a, USE_CONF).unwrap();
    (k.ua(), k.y())
}

pub fn ua(a: u32) -> W {
    who(a).0
}

pub fn put(c: &Fake, at: &str, slot: &W, word: &W) {
    let k = (at.to_owned(), hex(slot));
    c.lock().unwrap().storage.insert(k, hex(word));
}

fn get(c: &Fake, at: &str, slot: &W) -> W {
    let k = (at.to_owned(), hex(slot));
    let c = c.lock().unwrap();
    c.storage
        .get(&k)
        .map_or([0; 32], |w| unhex(w).try_into().unwrap())
}

fn put_bytes(c: &Fake, token: &str, slot: &W, b: &[u8]) {
    put(c, token, slot, &be(2 * b.len() as u64 + 1));
    let d = scaas_ua::keccak256(slot);
    for (i, x) in b.chunks(32).enumerate() {
        let mut w = [0; 32];
        w[..x.len()].copy_from_slice(x);
        put(c, token, &add(&d, i as u64), &w);
    }
}

pub fn answer<C: SolCall>(c: &Fake, to: &str, call: C, ret: Vec<u8>) {
    let data = hex(&call.abi_encode());
    let mut c = c.lock().unwrap();
    c.answers.retain(|(t, d, _)| !(t == to && *d == data));
    c.answers.insert(0, (to.into(), data, hex(&ret)));
}

fn account(a: u32) -> W {
    map_slot(&ua(a), &add(&ROOT, 8))
}

/// Account `a` holds `amount` of `token`.
pub fn fund(c: &Fake, token: &str, a: u32, amount: u64) {
    let q = json!({"curve": "bls12381", "Y": hex(&who(a).1), "amount": amount}).to_string();
    let ct: Value =
        serde_json::from_str(&zether_prover::api::call("encrypt", &q).unwrap()).unwrap();
    let base = account(a);
    for (i, k) in (0..).zip(["C", "D"]) {
        put_bytes(c, token, &add(&base, i), &unhex(ct[k].as_str().unwrap()));
    }
    let mut w = get(c, token, &add(&base, 4));
    w[31] += 1;
    put(c, token, &add(&base, 4), &w);
}

/// The buyer holds `amount` of a pool's `token`, whose every hidden entry names the auditor.
pub fn holds(c: &Fake, token: &str, amount: u64) {
    let psid = zether_prover::curve::proof_system_id::<zether_prover::curve::Bls12381>();
    put(c, token, &add(&ROOT, 6), &psid);
    put(c, token, &add(&ROOT, 3), &be(5));
    put_bytes(c, token, &add(&ROOT, 5), &who(AUDITOR).1);
    let mode = zether_prover::state::LAYOUT
        .iter()
        .find(|r| r.0 == "auditorMode")
        .unwrap();
    let mut modes = get(c, token, &add(&ROOT, mode.1));
    modes[31 - mode.3] = 1;
    put(c, token, &add(&ROOT, mode.1), &modes);
    fund(c, token, BUYER, amount);
    register(c, BUYER);
}

fn register(c: &Fake, a: u32) {
    let (ua, y) = who(a);
    let ptr = [0x90 + a as u8; 20];
    let mut r = [0u8; 32];
    r[5..25].copy_from_slice(&ptr);
    (r[30], r[31]) = (0x01, 0x41);
    put(c, REGISTRY, &map_slot(&ua, &be(0)), &r);
    let code = [&[0u8][..], &y].concat();
    c.lock().unwrap().code.insert(hex(&ptr), hex(&code));
}

/// Account `a` published version 1 of its payment KEM key: in the views a build reads and in the storage the payer's list reads.
pub fn publish(c: &Fake, a: u32) {
    let w = wallet();
    let own = w.payment_kem_key(ua(a), 1, 1).unwrap();
    let pk = own.kem_pk();
    let shown = KemVersionShown {
        family: 1,
        version: 1,
        kem_pk_hash: own.kem_pk_hash(),
        custody_terms: false,
    };
    let key = w.zether_key(60, a, USE_CONF).unwrap();
    let sig = key.sign_payment_kem_record(&own, &shown).unwrap();
    let kem = KemKey {
        scheme: pk[0],
        mlkemEk: pk[1..1569].to_vec().into(),
        x25519: B256::from_slice(&pk[1569..]),
    };
    let (id, family, version) = (B256::from(ua(a)), 1, 1);
    let hash = B256::from(scaas_ua::keccak256(&pk));
    let r = (kem, hash, alloy::primitives::Bytes::from(sig.clone())).abi_encode_params();
    let at = paymentKemAtCall {
        ua: id,
        family,
        version,
    };
    answer(c, REGISTRY, at, r);
    let n = U256::from(1).abi_encode();
    answer(c, REGISTRY, paymentKemCountCall { ua: id, family }, n);
    let last = 1u64.abi_encode();
    answer(c, REGISTRY, paymentKemLatestCall { ua: id, family }, last);
    let of = map_slot(&be(1), &map_slot(&ua(a), &be(27)));
    let pieces = map_slot(&be(1), &of);
    let ptr = [0xb0 + a as u8; 20];
    put(c, REGISTRY, &pieces, &be(1));
    put(c, REGISTRY, &scaas_ua::keccak256(&pieces), &pad(&ptr));
    let code = [&[0u8][..], &pk, &sig].concat();
    c.lock().unwrap().code.insert(hex(&ptr), hex(&code));
}

/// Account `a` has published no payment key.
pub fn unpublished(c: &Fake, a: u32) {
    let ua = B256::from(ua(a));
    let n = U256::ZERO.abi_encode();
    answer(c, REGISTRY, paymentKemCountCall { ua, family: 1 }, n);
}

/// The whole state on `c`: class 1 exactly 10 %, a scale of 1, a shared auditor, the buyer holding 1,000, the seller and its tax
/// account each with a payment KEM key.
pub fn state(c: &Fake) {
    let env = ChainEnv {
        chain_uid: unhex(&uid()).try_into().unwrap(),
        registry: addr(REGISTRY),
        gov_router: [0; 20],
        smart_key_account_impl: [0; 20],
        hedera: false,
        deps: vec![],
        params: vec![],
    };
    {
        let mut c = c.lock().unwrap();
        c.code
            .insert(TOKEN.into(), hex(&clone_runtime(&[0xd0; 20], &env)));
        c.block_gas_limit = 60_000_000;
        c.domains
            .insert(TOKEN.into(), ("SCaaS ZetherToken".into(), uid()));
    }
    let psid = zether_prover::curve::proof_system_id::<zether_prover::curve::Bls12381>();
    put(c, TOKEN, &add(&ROOT, 6), &psid);
    // `auditorMode` 1: every payment names the shared auditor
    let mut modes = [0u8; 32];
    modes[31 - 21] = 1;
    put(c, TOKEN, &ROOT, &modes);
    fund(c, TOKEN, BUYER, 1_000);
    taxed(c, TOKEN);
}

/// The tax terms of `token`, a regulated Zether kind, its shared auditor's key and the parties' own.
pub fn taxed(c: &Fake, token: &str) {
    let mut rec = [0u8; 32];
    (rec[29], rec[31]) = (10, 1);
    let slot = add(&map_slot(&pad(&addr(token)), &be(8)), 1);
    put(c, FACTORY, &slot, &rec);
    put_bytes(c, token, &add(&ROOT, 5), &who(AUDITOR).1);
    let none = TaxTerms {
        mode: 1,
        taxRateLo: 0,
        taxFloor: 0,
        taxRateHi: 0,
        taxCap: 0,
    };
    let class = ConfTaxClass {
        taxClass: 1,
        terms: TaxTerms {
            taxRateLo: 100_000,
            taxRateHi: 100_000,
            ..none.clone()
        },
        pending: none,
        eta: 0,
        retiresAt: 0,
        version: 1,
    };
    answer(c, token, confTaxClassesCall {}, vec![class].abi_encode());
    answer(
        c,
        token,
        confMinAmtCall {},
        (0u64, 0u64, 0u64, 0u16).abi_encode(),
    );
    let floors = (10_000u32, 0u64, 0u32, 0u64, 0u64, 1u16).abi_encode();
    answer(c, token, confFeeFloorsCall {}, floors);
    answer(c, token, shieldScaleCall {}, U256::from(1).abi_encode());
    let seller = B256::from(ua(SELLER));
    let r = B256::from(ua(TAX)).abi_encode();
    answer(c, token, taxAccountOfCall { seller }, r);
    for a in [BUYER, SELLER, TAX, RELAYER] {
        register(c, a);
    }
    for a in [SELLER, TAX] {
        publish(c, a);
    }
}

/// The token has an auditor list with `listed` on it, enabled.
pub fn auditor_list(c: &Fake, listed: &[u32]) {
    let mut w = get(c, TOKEN, &ROOT);
    w[31 - 26] = 1;
    put(c, TOKEN, &ROOT, &w);
    for a in listed {
        let e = map_slot(&ua(*a), &add(&ROOT, 20));
        put(c, TOKEN, &e, &be(1));
        put_bytes(c, TOKEN, &add(&e, 1), &who(*a).1);
    }
}

/// `a` is the own auditor of `party`.
pub fn assign_auditor(c: &Fake, party: u32, a: u32) {
    put(c, TOKEN, &map_slot(&ua(party), &add(&ROOT, 21)), &ua(a));
}

/// The pool of `token` has an auditor, the account [`AUDITOR`] (epoch 0).
pub fn pool_auditor(c: &Fake, token: &str) {
    let mut w = get(c, token, &ROOT);
    w[31 - 21] = 1;
    w[6..10].fill(0);
    put(c, token, &ROOT, &w);
    put_bytes(c, token, &add(&ROOT, 5), &who(AUDITOR).1);
}

/// `amount` encrypted to the account `a`: `C`, `D`.
pub fn cipher(a: u32, amount: u64) -> [Vec<u8>; 2] {
    let q = json!({"curve": "bls12381", "Y": hex(&who(a).1), "amount": amount}).to_string();
    let ct = zether_prover::api::call("encrypt", &q).unwrap();
    let ct: Value = serde_json::from_str(&ct).unwrap();
    ["C", "D"].map(|k| unhex(ct[k].as_str().unwrap()))
}

/// The buyer's entry at its counter `n` as the token stores it (`clients/scaas-sdk/src/confidential/zether_audit_tests.rs`): `kind`
/// `Single`, `Multi` (inline) or `Taxed`, its legs' copies to the shared auditor of epoch 0.
pub fn entry(c: &Fake, n: u64, kind: &str, legs: &[(u32, u64)]) {
    let id = unhex(&uid()).try_into().unwrap();
    let r = zether_prover::schnorr::entry_ref(CHAIN_ID, &id, &addr(TOKEN), &ua(BUYER), n);
    let slot = |field: u64| map_slot(&r, &add(&ROOT, field));
    let mut record = vec![7u8; 16];
    for (a, amount) in legs {
        let ([c, d], [ca, da]) = (cipher(*a, *amount), cipher(AUDITOR, *amount));
        let parts = match kind {
            // the single format has one `D`
            "Single" => vec![who(*a).1, c, da, ca],
            _ => vec![who(*a).1, c, d, ca, da],
        };
        record.extend(parts.concat());
    }
    // every transfer's record; a taxed one's says more
    let at = slot(18);
    let mut w = [0u8; 32];
    w[2..10].copy_from_slice(&n.to_be_bytes());
    put(c, TOKEN, &at, &w);
    put(c, TOKEN, &add(&at, 1), &ua(BUYER));
    if kind != "Taxed" {
        return put_bytes(c, TOKEN, &slot(9), &record);
    }
    let mut ptr = [0xe5; 20];
    ptr[12..].copy_from_slice(&n.to_be_bytes());
    put(c, TOKEN, &slot(10), &pad(&ptr));
    let code = [&[0u8][..], &record].concat();
    c.lock().unwrap().code.insert(hex(&ptr), hex(&code));
    let mut memo = vec![3; zether_prover::zether::memo_len(legs.len())];
    memo[..16].copy_from_slice(&record[..16]);
    put_bytes(c, TOKEN, &slot(11), &memo);
    (w[10], w[11]) = (2 | u8::from(legs.len() == 3), 1);
    put(c, TOKEN, &at, &w);
    put(c, TOKEN, &add(&at, 2), &[7; 32]);
}

/// The rows of a chain profile a taxed payment is quoted from.
pub fn gas() -> Value {
    json!({"base": [{"entry": "transaction", "kind": "evm", "variant": null, "gas": 21_000, "fresh": false,
        "per_byte": {"input": "calldata", "gas": 64}}],
        "verify": [{"signer": 0x0141, "gas": 0, "sig_bytes": 0, "margin": 0}]})
}

/// 500 net and 50 tax to the seller in class 1, its reference sealed to the seller and its tax account.
pub fn payment(seed: &str, id: &str, valid_until: u64) -> Value {
    json!({"seed": seed, "account": BUYER, "chain": "local", "token": TOKEN, "batch": "0", "payment": id,
        "pay": {"Amounts": {"payee": hex(&ua(SELLER)), "net": "500", "tax": "50", "class": 1}}, "hidden_fee": null,
        "relayers": [], "auditor": null, "auditor_of": null, "auditor_check": 0,
        "reference": {"pay_no": hex(&[9; 32]), "seal": "PayeeAndTaxAccount", "without": false}, "valid_until_block": 1_000,
        "envelope": {"valid_until": valid_until, "mode": 0, "relayer": null, "fee": "0", "fee_recipient": null},
        "read_with": [], "table_bits": 18, "bound_bits": 18, "second_auditor": null})
}

/// What the token stores of the payment whose arguments are `a` (the job's `op.args.args`), at the buyer's send counter: its
/// record, its envelopes, its memo, and the credit of each receiver. The payment's `entryRef`.
pub fn land(c: &Fake, a: &Value, receivers: &[u32]) -> W {
    let x = |v: &Value| unhex(v.as_str().unwrap());
    let num = |v: &Value| -> u64 {
        match v {
            Value::String(s) if s.starts_with("0x") => u64::from_str_radix(&s[2..], 16).unwrap(),
            Value::String(s) => s.parse().unwrap(),
            v => v.as_u64().unwrap(),
        }
    };
    let point = |v: &Value| ["x0", "x1", "y0", "y1"].map(|k| x(&v[k])).concat();
    let n = num(&a["sendCounter"]);
    let mut record = x(&a["salt"]);
    for (leg, _) in ["net", "tax", "relayFee"].iter().zip(receivers) {
        let l = &a[leg];
        for p in [&l["yTo"], &l["cOut"], &a["dOut"], &l["cAud"], &l["dAud"]] {
            record.extend(point(p));
        }
    }
    let (id, token, from) = (unhex(&uid()).try_into().unwrap(), addr(TOKEN), ua(BUYER));
    let r = zether_prover::schnorr::entry_ref(CHAIN_ID, &id, &token, &from, n);
    let mut w = [0u8; 32];
    w[2..10].copy_from_slice(&n.to_be_bytes());
    let copies = point(&a["net"]["cAud"]).iter().any(|b| *b != 0);
    w[10] = (u8::from(copies) << 1) | u8::from(receivers.len() == 3);
    w[11] = num(&a["taxClass"]) as u8;
    let ptr = |of: u8| {
        let mut p = [of; 20];
        p[12..].copy_from_slice(&n.to_be_bytes());
        p
    };
    let (blob, envelopes) = (ptr(0xe1), ptr(0xe2));
    let mut data = vec![0u8];
    for (i, (e, v)) in [
        ("envelopePayee", "kemVersionPayee"),
        ("envelopeTax", "kemVersionTax"),
    ]
    .iter()
    .enumerate()
    {
        let e = x(&a[e]);
        if !e.is_empty() {
            w[10] |= 4 << i;
            data.extend(e);
            data.extend(num(&a[v]).to_be_bytes());
        }
    }
    {
        let mut c = c.lock().unwrap();
        if data.len() > 1 {
            w[12..].copy_from_slice(&envelopes);
            c.code.insert(hex(&envelopes), hex(&data));
        }
        let code = [&[0u8][..], &record].concat();
        c.code.insert(hex(&blob), hex(&code));
    }
    let at = map_slot(&r, &add(&ROOT, 18));
    put(c, TOKEN, &at, &w);
    put(c, TOKEN, &add(&at, 1), &from);
    put(c, TOKEN, &add(&at, 2), &x(&a["payId"]).try_into().unwrap());
    // the versions of its landing, as [`taxed`] sets them: the class's 1, no least amount, the floors' 1 with a fee leg
    let fee_leg = u8::from(receivers.len() == 3);
    let mut ptr = pad(&blob);
    (ptr[7], ptr[11]) = (fee_leg, 1);
    put(c, TOKEN, &map_slot(&r, &add(&ROOT, 10)), &ptr);
    let view = [
        &from[..],
        &be(n),
        &be(w[11].into()),
        &[0; 32 * 6],
        &be(1),
        &be(0),
        &be(fee_leg.into()),
        &be(0),
    ];
    let entry = taxedEntryCall { entryRef: r.into() };
    answer(c, TOKEN, entry, view.concat());
    let class = confTaxClassAtCall {
        taxClass: w[11],
        version: 1,
    };
    let terms = TaxTerms {
        mode: 1,
        taxRateLo: 100_000,
        taxFloor: 0,
        taxRateHi: 100_000,
        taxCap: 0,
    };
    answer(c, TOKEN, class, (terms, 9u64).abi_encode());
    let floors = confFeeFloorsAtCall { version: 1 };
    answer(c, TOKEN, floors, (10_000u32, 0u64, 9u64).abi_encode());
    let memo = [x(&a["salt"]), x(&a["sealedMemo"])].concat();
    put_bytes(c, TOKEN, &map_slot(&r, &add(&ROOT, 11)), &memo);
    for who in receivers {
        let counters = add(&account(*who), 4);
        let mut w = get(c, TOKEN, &counters);
        w[23] += 1;
        put(c, TOKEN, &counters, &w);
        let of = map_slot(&ua(*who), &add(&ROOT, 19));
        put(c, TOKEN, &map_slot(&be(u64::from(w[23])), &of), &r);
    }
    // the buyer's next counter
    let slot = add(&account(BUYER), 4);
    let mut w = get(c, TOKEN, &slot);
    w[..8].copy_from_slice(&(n + 1).to_be_bytes());
    put(c, TOKEN, &slot, &w);
    r
}
