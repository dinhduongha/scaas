// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! zether-tax Z20 to Z22: a taxed Zether payment from its build read to its receivers' credits, on fake nodes that hold a token
//! of kind 10, its registry's keys and payment KEM records. The buyer is account 0 of one seed; the seller, its tax account,
//! two relayers and the auditors are accounts 1 to 6. Every refusal beside its control. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[allow(clippy::duplicate_mod)]
#[path = "../../tests/common/fake_chain.rs"]
mod fake_chain;

use super::super::words::{add, be, map_slot, pad};
use super::super::zether_tax_fit::{bounds, TaxForm};
use super::super::{
    ZetherReceivedFrom, ZetherTaxCreditsRequest, ZetherTaxInvoiceRequest, ZetherTaxMeant,
    ZetherTaxReceiver,
};
use super::*;
use crate::op::SubmitPath;
use crate::tax::fit::TaxFitOffer;
use crate::tax::invoice::{request, InvoiceReference, InvoiceSigned, TaxChoice, TaxInvoice};
use crate::tax::terms::{
    confFeeFloorsAtCall, confFeeFloorsCall, confMinAmtAtCall, confMinAmtCall, confTaxClassAtCall,
    confTaxClassesCall, shieldScaleCall, taxAccountOfCall, ConfTaxClass, TaxTerms,
};
use crate::tax::TaxClassView;
use crate::vault::{ImportWords, MemoryStore, Unlock};
use crate::{
    ChainProfile, EndpointConfig, Family, Finality, GasBase, GasPerByte, GasRows, GasVerify,
    RuntimeChoice, SdkConfig,
};
use alloy::primitives::B256;
use alloy::sol_types::{SolCall, SolValue};
use fake_chain::{fake, serve, twin, uid, Fake, CHAIN_ID};
use scaas_rpc::{Class, Policy};
use scaas_ua::facade::zether::USE_CONF;
use scaas_ua::factory::{clone_runtime, ChainEnv};
use scaas_ua::tax::TaxWords;
use scaas_ua::wallet::{KemVersionShown, SecretBytes, Wallet};
use zeroize::Zeroizing;
use zether_prover::state::ROOT;

alloy::sol! {
    struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
    function taxedEntry(bytes32 entryRef) external view returns (uint256[13] memory);
    function paymentKemLatest(bytes32 ua, uint8 family) external view returns (uint64);
    function paymentKemCount(bytes32 ua, uint8 family) external view returns (uint256);
    function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view returns (KemKey kem, bytes32 kemPkHash, bytes sig);
}

/// `confidentialFee` of a landing whose call named a beneficiary.
const PUBLIC_FEE: u64 = 3;
const PASS: &str = "river-otter-7";
const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const TOKEN: &str = "0x5ca00000000000000000000000000000000000c1";
const FACTORY: &str = "0x5ca00000000000000000000000000000000000f0";
const REGISTRY: &str = "0x5ca00000000000000000000000000000000000e0";
/// The accounts of the seed by their part.
const BUYER: u32 = 0;
const SELLER: u32 = 1;
const TAX: u32 = 2;
const RELAYER: u32 = 3;
const RELAYER2: u32 = 4;
const AUDITOR: u32 = 5;
const LISTED: u32 = 6;

fn addr(s: &str) -> [u8; 20] {
    unhex(s).unwrap().try_into().unwrap()
}

fn sec(t: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(t.as_bytes().to_vec())).unwrap())
}

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "Ok")
}

fn wallet() -> Wallet {
    // a `vectors` build makes no key handle before the test marker is taken
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(REPO, "").unwrap()
}

/// `(ua, Y)` of account `a`.
fn who(a: u32) -> (W, Vec<u8>) {
    let k = wallet().zether_key(60, a, USE_CONF).unwrap();
    (k.ua(), k.y())
}

fn ua(a: u32) -> W {
    who(a).0
}

/// `invoice` signed by the Zether key of account `a`.
fn issued(a: u32, invoice: TaxInvoice) -> IssuedInvoice {
    let q = request(&invoice, CHAIN_ID).unwrap();
    let w = wallet();
    let k = w.zether_key(60, a, USE_CONF).unwrap();
    let signed = InvoiceSigned {
        kind: 0x0141,
        key: hex(&k.y()),
        signature: hex(&k.sign_pay_request(&q, &q).unwrap()),
    };
    IssuedInvoice {
        invoice,
        signed: Some(signed),
    }
}

fn put(c: &Fake, at: &str, slot: &W, word: &W) {
    let k = (at.to_owned(), hex(slot));
    c.lock().unwrap().storage.insert(k, hex(word));
}

fn get(c: &Fake, at: &str, slot: &W) -> W {
    let k = (at.to_owned(), hex(slot));
    let c = c.lock().unwrap();
    c.storage
        .get(&k)
        .map_or([0; 32], |w| unhex(w).unwrap().try_into().unwrap())
}

fn put_bytes(c: &Fake, slot: &W, b: &[u8]) {
    put(c, TOKEN, slot, &be(2 * b.len() as u64 + 1));
    let d = scaas_ua::keccak256(slot);
    for (i, x) in b.chunks(32).enumerate() {
        let mut w = [0; 32];
        w[..x.len()].copy_from_slice(x);
        put(c, TOKEN, &add(&d, i as u64), &w);
    }
}

fn answer<C: SolCall>(c: &Fake, to: &str, call: C, ret: Option<Vec<u8>>) {
    let data = hex(&call.abi_encode());
    let mut c = c.lock().unwrap();
    c.answers.retain(|(t, d, _)| !(t == to && *d == data));
    let ret = ret.map_or("0x".into(), |r| hex(&r));
    c.answers.push((to.into(), data, ret));
}

fn account(a: u32) -> W {
    map_slot(&ua(a), &add(&ROOT, 8))
}

/// An encryption of `amount` to account `a`'s key: its two points.
fn cipher(a: u32, amount: u64) -> [Vec<u8>; 2] {
    let q = json!({"curve": "bls12381", "Y": hex(&who(a).1), "amount": amount}).to_string();
    let ct: Value =
        serde_json::from_str(&zether_prover::api::call("encrypt", &q).unwrap()).unwrap();
    ["C", "D"].map(|k| unhex(ct[k].as_str().unwrap()).unwrap())
}

/// The account's balance (`at` 0) or its pending amount (`at` 2), and the counter that says it was written.
fn fund(c: &Fake, a: u32, at: u64, amount: u64) {
    let base = account(a);
    for (i, p) in (at..).zip(cipher(a, amount)) {
        put_bytes(c, &add(&base, i), &p);
    }
    let mut w = get(c, TOKEN, &add(&base, 4));
    // `accSeq`, or `pendingSeq` above it
    w[if at == 0 { 31 } else { 23 }] += 1;
    put(c, TOKEN, &add(&base, 4), &w);
    if at != 0 {
        shielded(c, a, u64::from(w[23]), amount);
    }
}

/// The shield that made the credit `seq` of account `a`, as the token records it: paid by another id, at block 7 (PFS-0001).
fn shielded(c: &Fake, a: u32, seq: u64, amount: u64) {
    let of = map_slot(&be(seq), &map_slot(&ua(a), &add(&ROOT, 25)));
    let mut w = pad(&[0xa5; 20]);
    w[5..12].copy_from_slice(&amount.to_be_bytes()[1..]);
    w[4] = 7;
    put(c, TOKEN, &of, &w);
}

/// The record of a transfer that is no taxed payment (PFS-0002).
fn record_origin(c: &Fake, entry_ref: &W, n: u64, from: &W) {
    let at = map_slot(entry_ref, &add(&ROOT, 18));
    let mut w = [0u8; 32];
    w[2..10].copy_from_slice(&n.to_be_bytes());
    put(c, TOKEN, &at, &w);
    put(c, TOKEN, &add(&at, 1), from);
}

/// The word of a pointer with the versions in force: the fee floors 1, 0 without a fee leg, the least amounts 2, the terms 3
/// (PFS-0011).
fn versioned(blob: &[u8; 20], fee_leg: bool) -> W {
    let mut w = pad(blob);
    w[6..12].copy_from_slice(&[0, u8::from(fee_leg), 0, 2, 0, 3]);
    w
}

/// The next `pendingSeq` of account `a` names `r`.
fn credited(c: &Fake, a: u32, r: &W) {
    let counters = add(&account(a), 4);
    let mut w = get(c, TOKEN, &counters);
    w[23] += 1;
    put(c, TOKEN, &counters, &w);
    let of = map_slot(&ua(a), &add(&ROOT, 19));
    put(c, TOKEN, &map_slot(&be(u64::from(w[23])), &of), r);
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

/// The registry holds under `a`'s UA the key of the buyer.
fn key_of_another(c: &Fake, a: u32) {
    let code = [&[0u8][..], &who(BUYER).1].concat();
    let ptr = [0x90 + a as u8; 20];
    c.lock().unwrap().code.insert(hex(&ptr), hex(&code));
}

fn terms(lo: u32, floor: u64, hi: u32, cap: u64) -> TaxTerms {
    TaxTerms {
        mode: 1,
        taxRateLo: lo,
        taxFloor: floor,
        taxRateHi: hi,
        taxCap: cap,
    }
}

fn set_classes(c: &Fake, classes: &[(u8, TaxTerms, bool)]) {
    let v: Vec<ConfTaxClass> = classes
        .iter()
        .map(|(id, t, retired)| ConfTaxClass {
            taxClass: *id,
            terms: t.clone(),
            pending: terms(0, 0, 0, 0),
            eta: 0,
            retiresAt: u64::from(*retired),
            version: 1,
        })
        .collect();
    answer(c, TOKEN, confTaxClassesCall {}, Some(v.abi_encode()));
}

fn set_tax_account(c: &Fake, seller: u32, a: u32) {
    let seller = B256::from(ua(seller));
    let r = B256::from(ua(a)).abi_encode();
    answer(c, TOKEN, taxAccountOfCall { seller }, Some(r));
}

/// Account `a`'s payment KEM key of `version`, and the record `signer` made of it: one signature, whoever serves it.
fn kem(a: u32, version: u64, signer: u32) -> (KemKey, Vec<u8>) {
    type Made = std::collections::HashMap<(u32, u64, u32), (KemKey, Vec<u8>)>;
    static MADE: std::sync::LazyLock<std::sync::Mutex<Made>> =
        std::sync::LazyLock::new(Default::default);
    let mut made = MADE.lock().unwrap();
    let of = made.entry((a, version, signer));
    of.or_insert_with(|| signed(a, version, signer)).clone()
}

fn signed(a: u32, version: u64, signer: u32) -> (KemKey, Vec<u8>) {
    let w = wallet();
    let k = w.payment_kem_key(ua(a), 1, version).unwrap();
    let pk = k.kem_pk();
    let own = w.payment_kem_key(ua(signer), 1, version).unwrap();
    let shown = KemVersionShown {
        family: 1,
        version,
        kem_pk_hash: own.kem_pk_hash(),
        custody_terms: false,
    };
    let sig = w.zether_key(60, signer, USE_CONF).unwrap();
    let sig = sig.sign_payment_kem_record(&own, &shown).unwrap();
    let key = KemKey {
        scheme: pk[0],
        mlkemEk: pk[1..1569].to_vec().into(),
        x25519: B256::from_slice(&pk[1569..]),
    };
    (key, sig)
}

/// Account `a` published its versions in the order given, each signed by `signer`.
fn publish(c: &Fake, a: u32, versions: &[u64], signer: u32) {
    let (id, family) = (B256::from(ua(a)), 1);
    for v in versions {
        let (k, sig) = kem(a, *v, signer);
        let hash = B256::from(scaas_ua::keccak256(
            &[&[k.scheme][..], &k.mlkemEk, &k.x25519[..]].concat(),
        ));
        let r = (k, hash, alloy::primitives::Bytes::from(sig)).abi_encode_params();
        let call = paymentKemAtCall {
            ua: id,
            family,
            version: *v,
        };
        answer(c, REGISTRY, call, Some(r));
    }
    let n = alloy::primitives::U256::from(versions.len()).abi_encode();
    answer(c, REGISTRY, paymentKemCountCall { ua: id, family }, Some(n));
    let last = versions.last().unwrap_or(&0).abi_encode();
    answer(
        c,
        REGISTRY,
        paymentKemLatestCall { ua: id, family },
        Some(last),
    );
}

/// A holder with a key of its own that published version 1 of its payment KEM key under its signature.
pub(in crate::confidential) struct KemHolder {
    pub ua: W,
    pub y: Vec<u8>,
    /// the registry's views of the key: a call and its answer
    pub views: [(String, String); 3],
}

/// `bad`: coefficient 0 of the ML-KEM key is `q`, which the public check refuses (CTR-UA-0079); the signature holds.
pub(in crate::confidential) fn kem_holder(bad: bool) -> KemHolder {
    use zether_prover::curve::{
        decode_scalar, encode_point, encode_scalar, generator, keccak256, Bls12381 as C,
    };
    use zether_prover::{keys::ZetherKey, schnorr::ua_message, transcript::hash_to_scalar};
    let [x, k] = [7, 9].map(|n| decode_scalar::<C>(&be(n)).unwrap());
    let key = ZetherKey::<C>::from_secret(x).unwrap();
    let (ua, y) = (key.ua(), key.encoded_y());
    let mut pk = wallet().payment_kem_key(ua, 1, 1).unwrap().kem_pk();
    if bad {
        (pk[1], pk[2]) = (0x01, pk[2] & 0xf0 | 0x0d);
    }
    // `UAPaymentKemRecord`'s digest by hand: the wallet's own call refuses such a key
    use scaas_ua::ua_portable::{PAYMENT_KEM_RECORD_TYPE, PORTABLE_DOMAIN_SEPARATOR};
    let words = [
        keccak256(PAYMENT_KEM_RECORD_TYPE.as_bytes()),
        ua,
        be(1),
        be(1),
        be(pk[0].into()),
        keccak256(&pk),
    ];
    let of = keccak256(&words.concat());
    let d = keccak256(&[&[0x19, 0x01], &PORTABLE_DOMAIN_SEPARATOR[..], &of].concat());
    let m = ua_message::<C>(&scaas_ua::ua_portable::purpose_payment_kem(), &d);
    let r = encode_point::<C>(&(generator::<C>() * k));
    let e = [&b"SCAAS-ZETHER-SCHNORR-V1"[..], &r, &y, &m].concat();
    let z = k + hash_to_scalar::<C>(&keccak256(&e)) * x;
    let sig = [r, encode_scalar::<C>(&z).to_vec()].concat();
    let kem = KemKey {
        scheme: pk[0],
        mlkemEk: pk[1..1569].to_vec().into(),
        x25519: B256::from_slice(&pk[1569..]),
    };
    let (id, family, version) = (B256::from(ua), 1, 1u64);
    let at = paymentKemAtCall {
        ua: id,
        family,
        version,
    };
    let views = [
        (
            at.abi_encode(),
            (
                kem,
                B256::from(keccak256(&pk)),
                alloy::primitives::Bytes::from(sig),
            )
                .abi_encode_params(),
        ),
        (
            paymentKemCountCall { ua: id, family }.abi_encode(),
            alloy::primitives::U256::from(1).abi_encode(),
        ),
        (
            paymentKemLatestCall { ua: id, family }.abi_encode(),
            version.abi_encode(),
        ),
    ];
    KemHolder {
        ua,
        y,
        views: views.map(|(q, a)| (hex(&q), hex(&a))),
    }
}

/// `auditorMode` and the shared auditor's key; `list`: the token has an auditor list.
fn set_auditor(c: &Fake, mode: u8, a: u32, list: bool) {
    let mut w = [0u8; 32];
    w[31 - 21] = mode;
    w[31 - 26] = u8::from(list);
    put(c, TOKEN, &ROOT, &w);
    put_bytes(c, &add(&ROOT, 5), &who(a).1);
}

/// Account `a` on the list, and the own auditor of `who`.
fn list_for(c: &Fake, party: u32, a: u32, enabled: bool) {
    let e = map_slot(&ua(a), &add(&ROOT, 20));
    put(c, TOKEN, &e, &be(u64::from(enabled)));
    put_bytes(c, &add(&e, 1), &who(a).1);
    put(c, TOKEN, &map_slot(&ua(party), &add(&ROOT, 21)), &ua(a));
}

/// Account `a` on the list, and the seller's own auditor.
fn list_for_seller(c: &Fake, a: u32, enabled: bool) {
    list_for(c, SELLER, a, enabled);
}

/// The whole state on `c`: class 1 exactly 10 %, a hidden fee of 1 % at least, a scale of 1, a shared auditor every payment
/// names, the buyer holding 1,000.
fn state_on(c: &Fake) {
    let mut rec = [0u8; 32];
    (rec[29], rec[31]) = (10, 1);
    let slot = add(&map_slot(&pad(&addr(TOKEN)), &be(8)), 1);
    put(c, FACTORY, &slot, &rec);
    let env = ChainEnv {
        chain_uid: w32(&uid()).unwrap(),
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
        c.timestamp = now();
        c.block_gas_limit = 60_000_000;
        c.domains
            .insert(TOKEN.into(), ("SCaaS ZetherToken".into(), uid()));
    }
    let psid = zether_prover::curve::proof_system_id::<zether_prover::curve::Bls12381>();
    put(c, TOKEN, &add(&ROOT, 6), &psid);
    set_auditor(c, 1, AUDITOR, false);
    fund(c, BUYER, 0, 1_000);
    set_classes(c, &[(1, terms(100_000, 0, 100_000, 0), false)]);
    answer(
        c,
        TOKEN,
        confMinAmtCall {},
        Some((0u64, 0u64, 0u64, 0u16).abi_encode()),
    );
    let floors = (10_000u32, 0u64, 0u32, 0u64, 0u64, 1u16).abi_encode();
    answer(c, TOKEN, confFeeFloorsCall {}, Some(floors));
    let one = alloy::primitives::U256::from(1).abi_encode();
    answer(c, TOKEN, shieldScaleCall {}, Some(one));
    set_tax_account(c, SELLER, TAX);
    for a in [BUYER, SELLER, TAX, RELAYER, RELAYER2] {
        register(c, a);
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn row(
    entry: &str,
    kind: &str,
    variant: Option<String>,
    gas: u64,
    regular: Option<u64>,
) -> GasBase {
    GasBase {
        variant,
        per_item_also: None,
        entry: entry.into(),
        kind: kind.into(),
        fresh: true,
        gas,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular,
    }
}

fn gas(mut base: Vec<GasBase>) -> GasRows {
    let tx = row("transaction", "evm", None, 21_000, None);
    base.push(GasBase {
        fresh: false,
        per_byte: Some(GasPerByte {
            input: "calldata".into(),
            gas: 64,
            regular: None,
            measured_max: None,
        }),
        ..tx
    });
    GasRows {
        base,
        verify: vec![GasVerify {
            line: Default::default(),
            signer: ZETHER_KIND,
            gas: 0,
            sig_bytes: 0,
            margin: 0,
            per_item: None,
        }],
    }
}

struct T {
    s: Arc<Sdk>,
    seed: String,
    nodes: Vec<Fake>,
    store: Arc<MemoryStore>,
    chain_profile: ChainProfile,
}

fn edit(store: &MemoryStore, f: impl FnOnce(&mut Value)) {
    let mut items = store.items();
    let b = items.get_mut("sdk.state").unwrap();
    let mut v = serde_json::from_slice(b).unwrap();
    f(&mut v);
    *b = serde_json::to_vec(&v).unwrap();
}

async fn open(p: ChainProfile, store: Arc<MemoryStore>) -> Arc<Sdk> {
    open_all(vec![p], store).await
}

async fn open_all(chain_profiles: Vec<ChainProfile>, store: Arc<MemoryStore>) -> Arc<Sdk> {
    Sdk::open(SdkConfig {
        chain_profiles,
        store,
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: crate::Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap()
}

impl T {
    async fn one() -> T {
        T::over(1, Class::Named, Policy::Failover, vec![]).await
    }

    async fn over(n: usize, class: Class, policy: Policy, base: Vec<GasBase>) -> T {
        let end = |url: String, class| EndpointConfig {
            url,
            class,
            label: None,
            auth: None,
        };
        let (mut nodes, mut rpc) = (vec![], vec![]);
        // one chain: a block hash has one time, whatever second each node is made in
        let at = now();
        for _ in 0..n {
            let c = fake();
            state_on(&c);
            c.lock().unwrap().timestamp = at;
            rpc.push(end(serve(c.clone()).await, class));
            nodes.push(c);
        }
        let gw = end(serve(nodes[0].clone()).await, Class::Named);
        let chain_profile = ChainProfile {
            key: "local".into(),
            family: Family::Evm,
            chain_id: Some(CHAIN_ID),
            chain_uid: uid(),
            rpc,
            rpc_policy: policy,
            gateways: vec![gw],
            registry: Some(REGISTRY.into()),
            factory: Some(FACTORY.into()),
            router: None,
            finality: Finality::Finalized,
            tx_gas_cap: Some(1 << 24),
            gas: gas(base),
            max_valid_secs: None,
            verifiers: vec![],
            verifier_policy: Policy::Failover,
            #[cfg(feature = "pqz")]
            pqz_signers: vec![],
            gas_opt_in: vec![],
            dexes: vec![],
            wrappers: vec![],
            tokens: vec![],
            l1_fee: None,
            pinned_reads: true,
            #[cfg(feature = "zether-anon")]
            zether_pool: None,
            disabled_kinds: vec![],
            family_params: None,
        };
        let store = MemoryStore::new();
        let s = open(chain_profile.clone(), store.clone()).await;
        let import = ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        };
        let seed = s.vault().import_words(import).await.unwrap().id;
        T {
            s,
            seed,
            nodes,
            store,
            chain_profile,
        }
    }

    fn all(&self, f: impl Fn(&Fake)) {
        self.nodes.iter().for_each(f);
    }

    /// 500 net and 50 tax to the seller in class 1.
    fn pay(&self, id: &str) -> ZetherTaxPayment {
        ZetherTaxPayment {
            seed: self.seed.clone(),
            account: BUYER,
            chain: "local".into(),
            token: TOKEN.into(),
            batch: "0".into(),
            payment: id.into(),
            pay: ZetherTaxPay::Amounts {
                payee: hex(&ua(SELLER)),
                net: "500".into(),
                tax: "50".into(),
                class: 1,
            },
            hidden_fee: None,
            relayers: vec![],
            auditor: None,
            auditor_of: None,
            auditor_check: 0,
            reference: ZetherTaxReference::default(),
            valid_until_block: 1_000,
            envelope: Envelope {
                valid_until: now() + 3_600,
                mode: 0,
                relayer: None,
                fee: "0".into(),
                fee_recipient: None,
            },
            read_with: vec![],
            table_bits: Some(18),
            bound_bits: Some(18),
            second_auditor: None,
        }
    }

    /// [`Self::pay`] by the seller's signed invoice, `salt` that of its reference.
    fn invoiced(&self, id: &str, salt: u8) -> ZetherTaxPayment {
        let reference = InvoiceReference {
            salt: hex(&[salt; 32]),
            pay_no: hex(&[9; 32]),
        };
        let invoice = TaxInvoice {
            chain_uid: uid(),
            token: TOKEN.into(),
            to: hex(&ua(SELLER)),
            payer: None,
            amount: Some("500".into()),
            tax_rate_ppm: Some(100_000),
            tax_amount: None,
            reference: Some(reference),
            valid_until: None,
        };
        let (invoice, choice) = (issued(SELLER, invoice), InvoiceChoice::default());
        ZetherTaxPayment {
            pay: ZetherTaxPay::Invoice { invoice, choice },
            ..self.pay(id)
        }
    }

    async fn review(&self, r: &ZetherTaxPayment) -> Result<ZetherTaxReview, SdkError> {
        let c = self.s.confidential();
        c.zether_tax_review(r.clone(), None).await
    }

    async fn prepare(
        &self,
        r: &ZetherTaxPayment,
        confirm: &str,
    ) -> Result<Arc<Prepared>, SdkError> {
        let c = self.s.confidential();
        c.prepare_zether_tax_payment(r.clone(), confirm.into())
            .await
    }

    /// The payment shown, then prepared as it was shown.
    async fn both(&self, r: &ZetherTaxPayment) -> Result<Arc<Prepared>, SdkError> {
        let c = self.review(r).await?.confirm;
        self.prepare(r, &c).await
    }

    /// The payment's record as the store holds it, opened.
    async fn kept(&self, id: &str) -> Result<Option<Record>, SdkError> {
        let seed = self.s.open_seed(&self.seed)?;
        let h = sealer(&seed, ua(BUYER))?;
        let name = pay_name(&seed, id, &ua(SELLER))?;
        let slot = Slot::load(Place::State(&self.s, &h), name, ("local", TOKEN)).await;
        slot.map(|(_, r)| r)
    }

    /// The name this wallet gives the payment `id` to the seller.
    fn name(&self, id: &str) -> String {
        self.name_to(id, SELLER)
    }

    fn name_to(&self, id: &str, payee: u32) -> String {
        pay_name(&self.s.open_seed(&self.seed).unwrap(), id, &ua(payee)).unwrap()
    }

    /// Writes `v` over the kept record `name`, as damage would.
    async fn damage(&self, name: &str, v: &Value) {
        let was = state::kept_tax(&self.s, name).await.unwrap();
        let was = was.map(|v| v.to_string());
        let done = state::keep_tax(&self.s, name, was.as_deref(), v).await;
        done.unwrap();
    }

    /// The operations' item changed by `f` as another process or damage would.
    fn edit(&self, f: impl FnOnce(&mut Value)) {
        edit(&self.store, f);
    }

    /// The kept operation `op` as one of another account of the wallet: what a payment's name or reference refuses, apart from
    /// what an account's own operation keeps back (OPL-0005).
    async fn by_another_account(&self, op: &str) {
        self.by_account(op, TAX).await;
    }

    async fn by_account(&self, op: &str, who: u32) {
        let mut r = state::row(&self.s, op).await.unwrap();
        r.from = hex(&ua(who));
        state::force(&self.s, &r).await.unwrap();
    }

    /// The row `op` in the state `s`, ended long ago, and a later write of the item, which prunes.
    async fn ended_long_ago(&self, op: &str, s: &str) {
        let mut r = state::row(&self.s, op).await.unwrap();
        (r.state, r.ended_at) = (s.into(), Some(1));
        r.landed = matches!(s, "landed" | "reverted").then(|| (1, hex(&[1; 32])));
        state::force(&self.s, &r).await.unwrap();
        state::put_cursor(&self.s, "later", 1).await.unwrap();
    }

    /// The operation of digest `d` executed at the final block.
    fn execute(&self, d: &str) {
        self.all(|c| {
            let mut c = c.lock().unwrap();
            c.nonces.insert(TOKEN.into(), 1);
            let n = c.finalized;
            let log = fake_chain::executed_log(TOKEN, d, n, false);
            c.logs.push(log);
        });
    }

    /// Another operation spent the lane's nonce 0.
    fn spend(&self) {
        self.all(|c| {
            c.lock().unwrap().nonces.insert(TOKEN.into(), 1);
        });
    }

    /// The chain's time is past every deadline given so far.
    fn past_deadlines(&self) {
        self.all(|c| c.lock().unwrap().timestamp = now() + 7_200);
    }

    fn sends(&self) -> usize {
        self.nodes[0].lock().unwrap().bodies.len()
    }

    /// Another process of the same wallet on the same store.
    async fn peer(&self) -> T {
        let s = open(self.chain_profile.clone(), self.store.clone()).await;
        let pass = Unlock::Passphrase(sec(PASS));
        s.vault().unlock(self.seed.clone(), pass).await.unwrap();
        T {
            s,
            seed: self.seed.clone(),
            nodes: self.nodes.clone(),
            store: self.store.clone(),
            chain_profile: self.chain_profile.clone(),
        }
    }

    /// The same wallet over the same store, with a second chain "far" whose contracts are those of this one.
    async fn and_far(self) -> T {
        let c = fake();
        state_on(&c);
        let mut far = self.chain_profile.clone();
        (far.key, far.chain_uid) = ("far".into(), fake_chain::elsewhere(&c));
        let url = serve(c).await;
        far.rpc.truncate(1);
        far.rpc[0].url = url.clone();
        far.gateways[0].url = url;
        let s = open_all(vec![self.chain_profile.clone(), far], self.store.clone()).await;
        let pass = Unlock::Passphrase(sec(PASS));
        s.vault().unlock(self.seed.clone(), pass).await.unwrap();
        T { s, ..self }
    }

    /// The same wallet over the same store, started again.
    async fn restarted(self) -> T {
        let s = open(self.chain_profile.clone(), self.store.clone()).await;
        let pass = Unlock::Passphrase(sec(PASS));
        s.vault().unlock(self.seed.clone(), pass).await.unwrap();
        T { s, ..self }
    }

    async fn submit(&self, p: Arc<Prepared>) -> String {
        let op = self.s.op();
        let q = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
        let id = op.submit(p, q).await.unwrap();
        // the send writes the row once more: a test that edits it comes after
        for _ in 0..600 {
            if state::row(&self.s, &id).await.unwrap().state == "sent" {
                return id;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("not sent")
    }

    /// The token refused the operation `op` with `why`, as a simulation reports it.
    async fn refused(&self, op: &str, why: &str) {
        let mut r = state::row(&self.s, op).await.unwrap();
        r.refusal = Some(why.into());
        state::put(&self.s, &r).await.unwrap();
    }

    /// How many requests of the nodes name account `a`'s UA, or what the token assigns or offers.
    fn about(&self, a: u32) -> usize {
        let id = hex(&ua(a))[2..].to_owned();
        let slots: Vec<String> = [
            map_slot(&ua(a), &be(0)),
            account(a),
            map_slot(&ua(a), &add(&ROOT, 21)),
        ]
        .iter()
        .map(|w| hex(w))
        .collect();
        self.requests(|r| r.contains(&id) || slots.iter().any(|s| r.contains(s.as_str())))
    }

    fn asked<C: SolCall>(&self) -> usize {
        let sel = hex(&C::SELECTOR);
        self.requests(|r| r.contains(&sel))
    }

    fn requests(&self, f: impl Fn(&str) -> bool) -> usize {
        let one = |c: &Fake| c.lock().unwrap().requests.iter().filter(|r| f(r)).count();
        self.nodes.iter().map(one).sum()
    }

    fn forget(&self) {
        self.all(|c| c.lock().unwrap().requests.clear());
    }
}

fn of(r: &ZetherTaxReview, k: &str) -> Option<String> {
    let f = r.fields.iter().find(|f| f.name == k)?;
    Some(f.value.clone())
}

fn arg(p: &Prepared, k: &str) -> String {
    let r = p.review();
    r.iter()
        .find(|f| f.name == k)
        .map(|f| f.value.clone())
        .unwrap_or_else(|| panic!("no {k}"))
}

fn fee(a: u32, amount: &str) -> Option<ZetherHiddenFee> {
    Some(ZetherHiddenFee {
        payee: hex(&ua(a)),
        amount: amount.into(),
    })
}

fn sealed(seal: ZetherTaxSeal) -> ZetherTaxReference {
    ZetherTaxReference {
        seal,
        ..Default::default()
    }
}

const UNVERIFIED: &str = "TAX_READ_UNVERIFIED";
const MISMATCH: &str = "RECIPIENT_KEY_MISMATCH";
const CHANGED: &str = "TaxReadUnconfirmed";

/// Part 1's §6.5: everything is shown before anything is proven, and only what was shown is; the build asks nothing about the
/// seller; the entry names the auditor and carries the terms.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_shown_then_built() {
    let t = T::one().await;
    let mut r = t.pay("a");
    r.hidden_fee = fee(RELAYER, "5");
    assert_eq!(code(t.prepare(&r, "").await), CHANGED, "never reviewed");
    let v = t.review(&r).await.unwrap();
    for (k, want) in [
        ("payment.payee", hex(&ua(SELLER))),
        ("payment.net", "500".into()),
        ("payment.tax", "50".into()),
        ("payment.taxAccount", hex(&ua(TAX))),
        ("payment.taxClass", "1".into()),
        ("payment.taxMode", "1".into()),
        ("payment.taxRateLo", "100000".into()),
        ("payment.hiddenFee", "5".into()),
        ("payment.hiddenFeePayee", hex(&ua(RELAYER))),
        ("auditor", "include".into()),
        ("auditor.ua", hex(&ua(AUDITOR))),
        ("auditor.chosen", "sender:shared".into()),
    ] {
        assert_eq!(of(&v, k), Some(want), "{k}");
    }
    assert!(v.changes.is_empty() && of(&v, "warning.paid").is_none());
    // another amount than the one shown, and a word of nothing
    let mut other = r.clone();
    other.hidden_fee = fee(RELAYER, "6");
    t.forget();
    assert_eq!(code(t.prepare(&other, &v.confirm).await), CHANGED);
    assert_eq!(code(t.prepare(&r, &hex(&[1; 32])).await), CHANGED);
    assert_eq!(t.requests(|_| true), 0, "nothing asked, nothing proven");
    let p = t.prepare(&r, &v.confirm).await.unwrap();
    for a in [SELLER, TAX, RELAYER, AUDITOR] {
        assert_eq!(t.about(a), 0, "account {a}");
    }
    assert_eq!(t.asked::<confTaxClassesCall>(), 0);
    assert_eq!(p.entry(), "mtxConfidentialPayWithTax");
    assert_eq!(arg(&p, "auditorUA"), hex(&ua(AUDITOR)));
    assert_eq!(arg(&p, "args.feeRateLo"), "10000");
    assert_eq!(arg(&p, "args.payId"), {
        let m = [
            of(&v, "reference.salt").unwrap(),
            of(&v, "reference.payNo").unwrap(),
        ]
        .map(|x| w32(&x).unwrap());
        hex(&meta_pay_id_v3(&meta_of((m[0], m[1]))).unwrap())
    });
    // the fit's length of the unsigned calldata is the entry's own
    let form = form();
    assert_eq!(form.calldata(), unsigned_len(&p));
    assert_eq!(p.t.gas_variants.get().unwrap(), &[form.variant()]);
}

/// Class 1's form with a hidden fee above a rate, the copies and no envelope.
fn form() -> TaxForm {
    TaxForm {
        entry: ENTRY,
        bounds: [2, 0],
        fee_leg: true,
        fee_rate: true,
        audited: true,
        envelopes: 0,
        route: String::new(),
        signer: Some(ZETHER_KIND),
        paid_relayer: false,
        credits: vec![],
        calldata: CALLDATA,
    }
}

fn unsigned_len(p: &Prepared) -> usize {
    crate::op::submit::unsigned(p).unwrap().calldata.len()
}

/// CLI-SDK-0009: the same of a payment from the balance: sent again by the holder's own transaction it keeps the figure of its form's row.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_resend_keeps_its_own_figure() {
    let v = Some(form().variant());
    let own = row(ENTRY, "zether", v, 21_000_000, Some(5_000_000));
    let t = T::over(1, Class::Named, Policy::Failover, vec![own]).await;
    let mut r = t.pay("a");
    r.hidden_fee = fee(RELAYER, "5");
    let p = t.both(&r).await.unwrap();
    let payer = KeyRef::Native {
        seed: t.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let path = SubmitPath::SelfRelay { payer };
    let own = t.s.op().quote(p.clone(), path).await.unwrap();
    let op = t.submit(p).await;
    let low = crate::op::SubmitQuote {
        gas_limit: 1_000_000,
        regular_gas: 500_000,
        gas: Some(1_000_000),
        ..own.clone()
    };
    t.s.op().resend(op.clone(), low).await.unwrap();
    let row = state::row(&t.s, &op).await.unwrap();
    assert_eq!(row.path, "self");
    assert!(
        row.gas_limit.unwrap() >= own.gas_limit,
        "{:?}",
        row.gas_limit
    );
}

/// CTR-UA-0079: a registry's payment KEM key with a coefficient of `q`, signed by its holder, is refused by its name. That check
/// comes before the key is used, with nothing drawn (`scaas-ua`'s `ztax_envelope_kem_record_checked`).
#[tokio::test(flavor = "multi_thread")]
async fn ztax_unusable_kem_key_is_refused() {
    for (bad, want) in [(true, "PAY_ENVELOPE_KEY_UNVERIFIED"), (false, "Ok")] {
        let t = T::one().await;
        let h = kem_holder(bad);
        t.all(|c| {
            let ptr = [0xa1; 20];
            let mut r = [0u8; 32];
            r[5..25].copy_from_slice(&ptr);
            (r[30], r[31]) = (0x01, 0x41);
            put(c, REGISTRY, &map_slot(&h.ua, &be(0)), &r);
            let seller = h.ua.into();
            let to = B256::from(ua(TAX)).abi_encode();
            answer(c, TOKEN, taxAccountOfCall { seller }, Some(to));
            let mut c = c.lock().unwrap();
            c.code.insert(hex(&ptr), hex(&[&[0u8][..], &h.y].concat()));
            for (q, a) in &h.views {
                c.answers.push((REGISTRY.into(), q.clone(), a.clone()));
            }
        });
        let mut r = t.pay("a");
        let ZetherTaxPay::Amounts { payee, .. } = &mut r.pay else {
            panic!()
        };
        *payee = hex(&h.ua);
        r.reference = sealed(ZetherTaxSeal::Payee);
        assert_eq!(code(t.both(&r).await), want, "bad: {bad}");
        assert_eq!(t.sends(), 0);
        assert!(state::rows(&t.s).await.unwrap().is_empty());
    }
}

/// A payee, or its tax account, with no payment key is named, by the review; the build, which asks nothing, waits for one. While the
/// payment has no operation each review looks for the missing version again: by the first read's own requests in their order, the batch
/// of `read_with` among them, and of the answer it takes the missing versions alone, no other term and no other tax account. Beside an
/// operation it asks nothing. What was confirmed before the version came is no word for it.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_missing_payment_key_is_read_again() {
    let missing = |r: Result<ZetherTaxReview, SdkError>| match r {
        Err(e @ SdkError::PayEnvelopeNoKey { .. }) => {
            assert_eq!(e.code(), "PAY_ENVELOPE_NO_KEY");
            let SdkError::PayEnvelopeNoKey { ua } = e else {
                panic!()
            };
            ua
        }
        r => panic!("{}", code(r)),
    };
    let asked = |t: &T| -> Vec<Value> {
        let all = std::mem::take(&mut t.nodes[0].lock().unwrap().requests);
        let all = all.iter().map(|r| serde_json::from_str(r).unwrap());
        all.map(|r: Value| json!([r["method"], r["params"]]))
            .collect()
    };
    for built in [false, true] {
        let t = T::one().await;
        t.all(|c| {
            for a in [SELLER, TAX, RELAYER] {
                publish(c, a, &[], a);
            }
            set_tax_account(c, RELAYER, TAX);
        });
        let mut r = t.pay("a");
        r.read_with = vec![hex(&ua(RELAYER))];
        let plain = t.review(&r).await.unwrap().confirm;
        if built {
            t.submit(t.prepare(&r, &plain).await.unwrap()).await;
        }
        r.reference.seal = ZetherTaxSeal::PayeeAndTaxAccount;
        t.forget();
        assert_eq!(missing(t.review(&r).await), hex(&ua(SELLER)));
        let first = asked(&t);
        assert_eq!(missing(t.review(&r).await), hex(&ua(SELLER)));
        let again = asked(&t);
        assert!(!first.is_empty());
        assert!(
            built || again == first,
            "other requests than the first read's"
        );
        assert_eq!(code(t.prepare(&r, &plain).await), "TaxReadUnconfirmed");
        assert!(built || asked(&t).is_empty(), "a build asked");
        // the seller's key, and beside it other words than the first read had
        t.all(|c| {
            publish(c, SELLER, &[1], SELLER);
            let min = (501u64, 0u64, 0u64, 1u16).abi_encode();
            answer(c, TOKEN, confMinAmtCall {}, Some(min));
            set_classes(c, &[(1, terms(50_000, 0, 50_000, 0), false)]);
            set_tax_account(c, SELLER, RELAYER2);
            publish(c, RELAYER2, &[1], RELAYER2);
        });
        t.forget();
        let next = if built { SELLER } else { TAX };
        assert_eq!(
            missing(t.review(&r).await),
            hex(&ua(next)),
            "built: {built}"
        );
        assert_eq!(t.asked::<confTaxClassesCall>(), usize::from(!built));
        t.all(|c| {
            set_tax_account(c, SELLER, TAX);
            publish(c, TAX, &[1], TAX);
        });
        let v = t.review(&r).await;
        if built {
            assert_eq!(missing(v), hex(&ua(SELLER)));
            assert_eq!(t.asked::<confTaxClassesCall>(), 0, "beside an operation");
            continue;
        }
        let v = v.unwrap();
        for who in ["payee", "taxAccount"] {
            let version = of(&v, &format!("envelope.{who}.kemVersion"));
            assert_eq!(version, Some("1".into()), "{who}");
        }
        let items: Vec<_> = v.changes.iter().map(|c| c.item.as_str()).collect();
        assert!(
            items.iter().all(|i| i.starts_with("payment key ")),
            "{items:?}"
        );
        assert_eq!(items.len(), 2);
        assert_eq!(code(t.prepare(&r, &plain).await), "TaxReadUnconfirmed");
        t.forget();
        t.prepare(&r, &v.confirm).await.unwrap();
        t.review(&r).await.unwrap();
        assert_eq!(t.asked::<confTaxClassesCall>(), 0, "found once, then kept");
    }
}

/// ZTX-0005's serving rule: a node alone where the user or the wallet named it, three discovered
/// ones where two agree; what a lying one substitutes is outvoted.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_recipient_state_read_rule() {
    type Lie = fn(&Fake);
    let lies: [Lie; 3] = [
        |c| set_tax_account(c, SELLER, RELAYER2),
        |c| set_auditor(c, 1, LISTED, false),
        |c| publish(c, SELLER, &[1], SELLER),
    ];
    for (i, lie) in lies.into_iter().enumerate() {
        for (n, class, policy, want) in [
            (1, Class::Discovered, Policy::Failover, UNVERIFIED),
            (2, Class::Discovered, Policy::Failover, UNVERIFIED),
            (3, Class::Discovered, Policy::Failover, UNVERIFIED),
            (3, Class::Discovered, Policy::StrictMajority, "Ok"),
        ] {
            let t = T::over(n, class, policy, vec![]).await;
            t.all(|c| publish(c, SELLER, &[1, 2], SELLER));
            lie(&t.nodes[0]);
            let mut r = t.pay("a");
            r.reference = sealed(ZetherTaxSeal::Payee);
            let v = t.review(&r).await;
            if want == "Ok" {
                let v = v.unwrap();
                assert_eq!(of(&v, "payment.taxAccount"), Some(hex(&ua(TAX))));
                assert_eq!(of(&v, "auditor.ua"), Some(hex(&ua(AUDITOR))));
                assert_eq!(of(&v, "envelope.payee.kemVersion"), Some("2".into()));
            } else {
                assert_eq!(code(v), want, "lie {i}, {n} nodes");
                let kept = t.kept("a").await.unwrap();
                assert!(kept.is_none(), "nothing kept");
            }
        }
    }
}

/// A missing item refuses the whole read and no second node completes it; a batch is whole or nothing, and keeps nothing of the
/// accounts it only asked about.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_read_is_whole() {
    let seller = B256::from(ua(SELLER));
    let gone = |t: &T, i: usize| {
        let c = &t.nodes[0];
        match i {
            0 => answer(c, TOKEN, confTaxClassesCall {}, None),
            1 => answer(c, TOKEN, confFeeFloorsCall {}, None),
            2 => answer(c, TOKEN, taxAccountOfCall { seller }, None),
            _ => put(c, REGISTRY, &map_slot(&ua(RELAYER2), &be(0)), &[0; 32]),
        }
    };
    for i in 0..4 {
        let t = T::one().await;
        let mut r = t.pay("a");
        r.read_with = vec![hex(&ua(RELAYER)), hex(&ua(RELAYER2))];
        t.all(|c| {
            [RELAYER, RELAYER2]
                .iter()
                .for_each(|a| set_tax_account(c, *a, TAX))
        });
        gone(&t, i);
        assert_eq!(code(t.review(&r).await), UNVERIFIED, "item {i}");
        assert!(t.kept("a").await.unwrap().is_none());
    }
    let t = T::over(2, Class::Named, Policy::Failover, vec![]).await;
    gone(&t, 0);
    let c = &t.nodes[1];
    answer(c, TOKEN, confFeeFloorsCall {}, None);
    assert_eq!(code(t.review(&t.pay("a")).await), UNVERIFIED);
    let t = T::one().await;
    let mut r = t.pay("a");
    r.read_with = vec![hex(&ua(RELAYER)), hex(&ua(RELAYER2))];
    t.all(|c| {
        [RELAYER, RELAYER2]
            .iter()
            .for_each(|a| set_tax_account(c, *a, TAX))
    });
    t.review(&r).await.unwrap();
    assert!(t.about(RELAYER2) > 0);
    let k = t.kept("a").await.unwrap().unwrap();
    let k = serde_json::to_string(&k.read).unwrap();
    let id = |a: u32| serde_json::to_string(&ua(a)).unwrap();
    assert!(k.contains(&id(SELLER)) && !k.contains(&id(RELAYER)));
}

/// The refresh rule (ZTX-0005): one read for every build of a payment, the next payment its own; after a refusal that shows a
/// value changed the whole is read again, what changed shown, and nothing proven before the person takes it.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_pending_record_reused() {
    let t = T::one().await;
    t.all(|c| publish(c, SELLER, &[1], SELLER));
    let mut r = t.pay("a");
    r.reference = sealed(ZetherTaxSeal::Payee);
    r.relayers = vec![hex(&ua(RELAYER))];
    let v = t.review(&r).await.unwrap();
    let op = t.submit(t.prepare(&r, &v.confirm).await.unwrap()).await;
    t.forget();
    // a newer KEM version, another tax account: the retry asks nothing and keeps to the record; so does one through a
    // relayer the first read covered
    t.all(|c| {
        publish(c, SELLER, &[1, 2], SELLER);
        set_tax_account(c, SELLER, RELAYER2);
    });
    let mut retry = r.clone();
    retry.hidden_fee = fee(RELAYER, "5");
    for r in [&r, &retry] {
        let v = t.review(r).await.unwrap();
        assert!(v.changes.is_empty());
        assert_eq!(of(&v, "payment.taxAccount"), Some(hex(&ua(TAX))));
        assert_eq!(of(&v, "envelope.payee.kemVersion"), Some("1".into()));
    }
    for a in [SELLER, TAX, RELAYER] {
        assert_eq!(t.about(a), 0, "account {a}");
    }
    // the refusal says the tax account changed
    t.refused(&op, "execution reverted: TaxAccountMismatch(0x…, 0x…)")
        .await;
    assert_eq!(code(t.prepare(&r, &v.confirm).await), CHANGED);
    let again = t.review(&r).await.unwrap();
    assert_eq!(t.asked::<confTaxClassesCall>(), 1, "the whole read, once");
    let items: Vec<&str> = again.changes.iter().map(|c| c.item.as_str()).collect();
    assert!(items.contains(&"tax_account"), "{items:?}");
    assert_eq!(
        of(&again, "envelope.payee.kemVersion"),
        Some("2".into()),
        "all of it anew"
    );
    assert_eq!(code(t.prepare(&r, &v.confirm).await), CHANGED, "declined");
    let p = t.prepare(&r, &again.confirm).await.unwrap();
    assert_eq!(arg(&p, "args.kemVersionPayee"), "2");
    // kept as confirmed with the operation it was built for, at its `submit`
    assert!(!t.review(&r).await.unwrap().changes.is_empty());
    t.submit(p).await;
    assert!(t.review(&r).await.unwrap().changes.is_empty(), "confirmed");
    // another payment reads for itself; its record is not the first one's
    t.review(&t.pay("b")).await.unwrap();
    assert_eq!(t.asked::<confTaxClassesCall>(), 2);
}

/// A fee payee the record does not hold: its key alone is asked for, shown and confirmed; one whose key cannot be read builds
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_new_fee_payee_alone() {
    let t = T::one().await;
    let mut r = t.pay("a");
    r.hidden_fee = fee(RELAYER, "5");
    let v = t.review(&r).await.unwrap();
    t.all(|c| set_tax_account(c, SELLER, RELAYER));
    t.forget();
    r.hidden_fee = fee(RELAYER2, "5");
    assert_eq!(code(t.prepare(&r, &v.confirm).await), CHANGED);
    let n = t.review(&r).await.unwrap();
    let items: Vec<&str> = n.changes.iter().map(|c| c.item.as_str()).collect();
    assert_eq!(items, [format!("key {}", hex(&ua(RELAYER2)))]);
    assert_eq!((t.about(SELLER), t.about(TAX)), (0, 0));
    assert_eq!(t.asked::<confTaxClassesCall>(), 0);
    assert_eq!(of(&n, "payment.taxAccount"), Some(hex(&ua(TAX))));
    let k = t.kept("a").await.unwrap().unwrap();
    assert_eq!(k.read.occupied(&ua(RELAYER2)), None, "the dearest row");
    let p = t.prepare(&r, &n.confirm).await.unwrap();
    let y = who(RELAYER2).1;
    assert_eq!(arg(&p, "args.relayFee.yTo.x0"), hex(&y[..32]));
    let c = &t.nodes[0];
    put(c, REGISTRY, &map_slot(&ua(LISTED), &be(0)), &[0; 32]);
    r.hidden_fee = fee(LISTED, "5");
    assert_eq!(code(t.review(&r).await), UNVERIFIED);
}

/// The verifier takes the auditor's key from state: a proof it refuses and that holds over the record means the key was replaced,
/// one that does not hold is no news; a read that shows no change ends the retries.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_proof_rejected_reads_once() {
    for (honest, moved) in [(true, true), (true, false), (false, true)] {
        let t = T::one().await;
        let r = t.pay("a");
        let v = t.review(&r).await.unwrap();
        let op = t.submit(t.prepare(&r, &v.confirm).await.unwrap()).await;
        if !honest {
            let mut x = state::row(&t.s, &op).await.unwrap();
            let p = x.message["proof"].as_str().unwrap().to_owned();
            let flip = if p.ends_with('0') { "1" } else { "0" };
            x.message["proof"] = json!(format!("{}{flip}", &p[..p.len() - 1]));
            state::put(&t.s, &x).await.unwrap();
        }
        let sel = hex(&scaas_ua::keccak256(b"ProofRejected()")[..4]);
        t.refused(&op, &sel).await;
        if moved {
            t.all(|c| set_auditor(c, 1, LISTED, false));
        }
        t.forget();
        let again = t.review(&r).await;
        let reads = t.asked::<confTaxClassesCall>();
        match (honest, moved) {
            (true, true) => {
                let again = again.unwrap();
                assert_eq!(reads, 1);
                assert_eq!(again.changes[0].item, "auditor");
                assert_eq!(of(&again, "auditor.ua"), Some(hex(&ua(LISTED))));
                assert_eq!(code(t.prepare(&r, &again.confirm).await), "Ok");
            }
            (true, false) => {
                assert!(of(&again.unwrap(), "warning.live").unwrap().contains(&op));
                assert_eq!(reads, 1);
                assert_eq!(code(t.both(&r).await), "LaneCommitted");
                t.past_deadlines();
                assert_eq!(code(t.prepare(&r, &v.confirm).await), "LaneCommitted");
                t.s.op().state(op).await.unwrap();
                assert_eq!(code(t.prepare(&r, &v.confirm).await), "TaxRefusalStands");
                assert_eq!(t.asked::<confTaxClassesCall>(), 1, "not again");
            }
            _ => {
                let again = again.unwrap();
                assert_eq!(reads, 0);
                let p = t.prepare(&r, &again.confirm).await;
                assert_eq!(
                    code(p),
                    "LaneCommitted",
                    "a proof of no worth opens nothing"
                );
            }
        }
    }
}

/// ZTX-0005: a refusal `ProofRejected()` stored with a row, the wallet's own or a relayer's word, whose proof does not hold over the
/// record is no news while the row may land. Once the chain decided the row it keeps no proof to hold to anything, so the whole read
/// is made anew without the wallet's own verifier. The control: a decided row without a refusal reads nothing.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_proof_rejected_of_a_decided_row_reads() {
    for by in ["nobody", "the wallet", "a relayer"] {
        let t = T::one().await;
        let mut r = t.pay("a");
        let op = t.submit(t.both(&r).await.unwrap()).await;
        let mut x = state::row(&t.s, &op).await.unwrap();
        x.message["proof"] = json!(format!("0x{}", "00".repeat(64)));
        state::put(&t.s, &x).await.unwrap();
        let why = "ProofRejected()";
        if by == "the wallet" {
            t.refused(&op, why).await;
        }
        t.forget();
        let said = (by == "a relayer").then(|| why.into());
        let c = t.s.confidential();
        c.zether_tax_review(r.clone(), said).await.unwrap();
        let stored = state::row(&t.s, &op).await.unwrap().refusal;
        assert_eq!(stored.is_some(), by != "nobody", "{by}");
        assert_eq!(t.asked::<confTaxClassesCall>(), 0, "{by}: it may land");
        t.past_deadlines();
        r.envelope.valid_until += 14_400;
        t.review(&r).await.unwrap();
        let row = state::row(&t.s, &op).await.unwrap();
        let ended = (row.state.as_str(), row.message.get("proof"));
        assert_eq!(ended, ("expired", None), "{by}");
        let want = usize::from(by != "nobody");
        assert_eq!(t.asked::<confTaxClassesCall>(), want, "{by}: decided");
    }
}

/// ABS-0002, ABS-0007, ABS-0015: the seller's side of the check is the payee's own auditor; one that left the list is read again
/// and the change shown.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_auditor_of_the_payee() {
    let t = T::one().await;
    let on = |enabled| {
        t.all(|c| {
            set_auditor(c, 1, AUDITOR, true);
            list_for_seller(c, LISTED, enabled);
        });
    };
    on(true);
    let mut r = t.pay("a");
    r.auditor_check = 2;
    assert_eq!(code(t.review(&r).await), "AuditorNotAssigned");
    r.auditor_of = Some(ZetherAuditorOf::Recipient);
    let v = t.review(&r).await.unwrap();
    assert_eq!(of(&v, "auditor.ua"), Some(hex(&ua(LISTED))));
    assert_eq!(of(&v, "auditor.chosen"), Some("recipient:own".into()));
    let p = t.prepare(&r, &v.confirm).await.unwrap();
    assert_eq!(arg(&p, "auditorCheck"), "2");
    let op = t.submit(p).await;
    on(false);
    t.refused(&op, "AuditorNotListed").await;
    let v = t.review(&r).await.unwrap();
    assert_eq!(v.changes[0].item, "auditor");
    assert_eq!(of(&v, "auditor.chosen"), Some("recipient:shared".into()));
}

/// ABS-0015 (review E-4): the assignment moved between two auditors that both stay on the list. After `AuditorNotAssigned` the new
/// read shows whose auditor is another now, under either flag, and the payment goes on; unmoved, it shows nothing and the refusal stands.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_assignment_moved_between_listed_auditors() {
    for (check, party) in [(1, BUYER), (2, SELLER)] {
        for moved in [true, false] {
            let t = T::one().await;
            t.all(|c| {
                set_auditor(c, 1, AUDITOR, true);
                list_for(c, party, RELAYER2, true);
                list_for(c, party, LISTED, true);
            });
            let mut r = t.pay("a");
            r.auditor_check = check;
            r.auditor_of = Some(match check {
                1 => ZetherAuditorOf::Sender,
                _ => ZetherAuditorOf::Recipient,
            });
            let v = t.review(&r).await.unwrap();
            assert_eq!(of(&v, "auditor.ua"), Some(hex(&ua(LISTED))));
            let op = t.submit(t.prepare(&r, &v.confirm).await.unwrap()).await;
            if moved {
                t.all(|c| list_for(c, party, RELAYER2, true));
            }
            t.refused(&op, "AuditorNotAssigned(bytes32,bytes32)").await;
            let v = t.review(&r).await.unwrap();
            let items: Vec<&str> = v.changes.iter().map(|c| c.item.as_str()).collect();
            if !moved {
                assert!(items.is_empty() && of(&v, "warning.live").is_some());
                assert_eq!(code(t.prepare(&r, &v.confirm).await), "LaneCommitted");
                continue;
            }
            assert!(items.contains(&format!("auditor {}", hex(&ua(party))).as_str()));
            assert_eq!(of(&v, "auditor.ua"), Some(hex(&ua(RELAYER2))));
            assert_eq!(code(t.prepare(&r, &v.confirm).await), "Ok");
        }
    }
}

/// ZTX-0016 (review D-2): without the copies the token holds a payment's parties apart from the shared auditor, whoever audits the
/// sender; with them, from the auditor it names.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_parties_apart_from_the_auditor_the_token_reads() {
    use ZetherAuditorChoice::{Include, Omit};
    for (copies, tax, want) in [
        (Omit, AUDITOR, "EQUAL_KEYS"),
        (Omit, LISTED, "Ok"),
        (Include, LISTED, "EQUAL_KEYS"),
        (Include, AUDITOR, "Ok"),
    ] {
        let t = T::one().await;
        t.all(|c| {
            set_auditor(c, 2, AUDITOR, true);
            list_for(c, BUYER, LISTED, true);
            [AUDITOR, LISTED].iter().for_each(|a| register(c, *a));
            set_tax_account(c, SELLER, tax);
        });
        let mut r = t.pay("a");
        r.auditor = Some(copies);
        assert_eq!(code(t.both(&r).await), want, "{copies:?} {tax}");
    }
}

/// ZTX-0005: nothing of one payment's read selects anything of the next one's. Between two payments to one seller its entry, its
/// latest KEM version and the auditor's key are replaced: the second is built to the new value and says so.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_no_cached_selection() {
    type Change = fn(&Fake);
    let changes: [(&str, Change, &str, String); 3] = [
        (
            "the entry",
            |c| set_tax_account(c, SELLER, RELAYER2),
            "payment.taxAccount",
            hex(&ua(RELAYER2)),
        ),
        (
            "the KEM version",
            |c| publish(c, SELLER, &[1, 2], SELLER),
            "envelope.payee.kemVersion",
            "2".into(),
        ),
        (
            "the auditor's key",
            |c| set_auditor(c, 1, LISTED, false),
            "auditor.ua",
            hex(&ua(LISTED)),
        ),
    ];
    for (what, change, field, now) in changes {
        let t = T::one().await;
        t.all(|c| publish(c, SELLER, &[1], SELLER));
        let pay = |id: &str, batch: &str| {
            let mut r = t.pay(id);
            r.reference = sealed(ZetherTaxSeal::Payee);
            r.batch = batch.into();
            r
        };
        let a = t.review(&pay("a", "0")).await.unwrap();
        let p = t.prepare(&pay("a", "0"), &a.confirm).await.unwrap();
        let digest = p.id();
        t.submit(p).await;
        t.execute(&digest);
        t.all(change);
        let r = pay("b", "1");
        let b = t.review(&r).await.unwrap();
        assert_ne!(of(&a, field), of(&b, field), "{what}");
        assert_eq!(of(&b, field), Some(now), "{what}");
        let moved = of(&b, "warning.taxAccount").is_some();
        assert_eq!(moved, what == "the entry", "{what}");
        let p = t.prepare(&r, &b.confirm).await.unwrap();
        let leg = match what {
            "the entry" => arg(&p, "args.tax.yTo.x0") == hex(&who(RELAYER2).1[..32]),
            "the KEM version" => arg(&p, "args.kemVersionPayee") == "2",
            _ => arg(&p, "auditorUA") == hex(&ua(LISTED)),
        };
        assert!(leg, "{what}: built to the new value");
    }
}

/// ZTX-0005: a tax account that is not the seller's last is built to only once the person confirmed it: declined, nothing is proven
/// and nothing sent.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_changed_account_needs_approval() {
    let t = T::one().await;
    let a = t.pay("a");
    let v = t.review(&a).await.unwrap();
    let op = t.submit(t.prepare(&a, &v.confirm).await.unwrap()).await;
    t.all(|c| set_tax_account(c, SELLER, RELAYER2));
    t.refused(&op, "TaxAccountMismatch(bytes32,bytes32)").await;
    let sent = t.sends();
    let now = t.review(&a).await.unwrap();
    assert!(now.changes.iter().any(|c| c.item == "tax_account"));
    assert_eq!(code(t.prepare(&a, &v.confirm).await), CHANGED, "declined");
    assert_eq!(
        (t.sends(), state::rows(&t.s).await.unwrap().len()),
        (sent, 1)
    );
    let p = t.prepare(&a, &now.confirm).await.unwrap();
    let to = &p.t.message["args"]["tax"]["yTo"]["x0"];
    assert_eq!(*to, json!(hex(&who(RELAYER2).1[..32])));
}

/// ABS-0007: a payment that may have landed is built again on its own nonce, `PaymentLanded` once that is spent, after a restart
/// too; one already in flight beside it, refused for its counters, is proven anew from the record it has.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_one_payment_once() {
    let t = T::one().await;
    let (a, mut b) = (t.pay("a"), t.pay("b"));
    b.batch = "1".into();
    let (va, vb) = (t.review(&a).await.unwrap(), t.review(&b).await.unwrap());
    let p = t.prepare(&a, &va.confirm).await.unwrap();
    let first = p.id();
    let op = t.submit(p).await;
    // what moved the counters meanwhile is no operation of this account that the wallet knows (OPL-0005)
    t.by_another_account(&op).await;
    let second = t.submit(t.prepare(&b, &vb.confirm).await.unwrap()).await;
    t.refused(&second, "StaleSendCounter(3, 2)").await;
    t.forget();
    assert_eq!(code(t.both(&b).await), "Ok");
    t.by_account(&op, BUYER).await;
    assert_eq!(t.asked::<confTaxClassesCall>(), 0, "no refusal of the rule");
    // the lane moved on
    let mut other = a.clone();
    other.batch = "7".into();
    assert_eq!(code(t.both(&other).await), "LaneCommitted", "another lane");
    t.all(|c| {
        let mut c = c.lock().unwrap();
        c.nonces.insert(TOKEN.into(), 1);
        let n = c.finalized;
        let log = fake_chain::executed_log(TOKEN, &first, n, false);
        c.logs.push(log);
    });
    let t = t.restarted().await;
    assert_eq!(code(t.both(&a).await), "PaymentLanded");
}

/// The words of `secrets` that the raw store shows, as hex or as a list of bytes.
fn in_clear(t: &T, secrets: &[(&'static str, W)]) -> Vec<&'static str> {
    let items = t.store.items();
    let raw: Vec<String> = items
        .values()
        .map(|b| String::from_utf8_lossy(b).to_lowercase())
        .collect();
    let shows = |w: &W| {
        let forms = [hex(w)[2..].to_owned(), json!(w).to_string()];
        raw.iter()
            .any(|r| forms.iter().any(|f| r.contains(f.as_str())))
    };
    let shown = secrets.iter().filter(|(_, w)| shows(w));
    shown.map(|(n, _)| *n).collect()
}

/// ZTX-0005's privacy table: `payNo` is the payee's alone. The payment's record, its operation's row and all else in the store hold
/// neither it nor its salt, nor the caller's id; a retry after a restart opens the record and asks nothing.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_record_sealed_at_rest() {
    let t = T::one().await;
    t.all(|c| publish(c, SELLER, &[1], SELLER));
    let mut r = t.pay("order-7f3a");
    r.reference = sealed(ZetherTaxSeal::Payee);
    r.reference.pay_no = Some(hex(&[0x9A; 32]));
    let v = t.review(&r).await.unwrap();
    let word = |k: &str| -> W { unhex(&of(&v, k).unwrap()).unwrap().try_into().unwrap() };
    let secrets = [
        ("payNo", word("reference.payNo")),
        ("salt", word("reference.salt")),
    ];
    assert_eq!(secrets[0].1, [0x9A; 32]);
    assert!(in_clear(&t, &secrets).is_empty(), "after the review");
    let op = t.submit(t.prepare(&r, &v.confirm).await.unwrap()).await;
    assert!(in_clear(&t, &secrets).is_empty(), "after the submit");
    let held = state::kept_taxes(&t.s).await.unwrap();
    let text = serde_json::to_string(&held).unwrap();
    assert!(!text.contains("order-7f3a"), "the caller's id");
    // the control: the same record written in clear is found, in both words
    let k = t.kept("order-7f3a").await.unwrap().unwrap();
    assert_eq!(k.meta, Some((secrets[1].1, secrets[0].1)));
    for shown in [format!("{k:?}"), format!("{v:?}"), format!("{r:?}")] {
        assert!(!shown.contains(&hex(&secrets[0].1)[2..]), "{shown}");
        assert!(!shown.contains(&hex(&secrets[1].1)[2..]), "{shown}");
        assert!(!shown.contains("154, 154"), "{shown}");
    }
    let clear = serde_json::to_value(&k).unwrap();
    t.damage("clear", &clear).await;
    assert_eq!(in_clear(&t, &secrets), ["payNo", "salt"]);

    let t = t.restarted().await;
    t.forget();
    t.refused(&op, "StaleSendCounter(3, 2)").await;
    let again = t.review(&r).await.unwrap();
    assert_eq!(of(&again, "reference.salt"), of(&v, "reference.salt"));
    t.prepare(&r, &again.confirm).await.unwrap();
    assert_eq!(t.asked::<confTaxClassesCall>(), 0, "opened, not read anew");
}

/// A record that does not open is a lost one (the refresh rule's case 2): nothing is built from it, the whole is read again and the
/// person confirms it; its operations still say which payment it is, so no second one is made. Another account's record and one
/// moved under another id are no record of this payment either.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_record_that_does_not_open_is_lost() {
    let t = T::one().await;
    let r = t.pay("a");
    let v = t.review(&r).await.unwrap();
    let (at, good) = state::kept_taxes(&t.s).await.unwrap().pop_first().unwrap();
    let text = good["record"].as_str().unwrap().to_owned();
    let form: Value = serde_json::from_str(&text).unwrap();
    let mut changed = vec![("no form", "{}".to_owned())];
    for f in ["iv", "ct"] {
        let mut form = form.clone();
        let b = form[f].as_str().unwrap();
        let first = if b.starts_with('A') { "B" } else { "A" };
        form[f] = json!(format!("{first}{}", &b[1..]));
        changed.push((f, form.to_string()));
    }
    for (what, record) in changed {
        let mut bad = good.clone();
        bad["record"] = json!(record);
        t.damage(&at, &bad).await;
        t.forget();
        assert!(t.kept("a").await.unwrap().is_none(), "{what}");
        assert_eq!(code(t.prepare(&r, &v.confirm).await), CHANGED, "{what}");
        assert_eq!(t.asked::<confTaxClassesCall>(), 0, "{what}: nothing read");
        let v = t.review(&r).await.unwrap();
        assert_eq!(t.asked::<confTaxClassesCall>(), 1, "{what}: read again");
        // no row says it was lost, the bytes that do not open do (OPL-0010, 5)
        assert_eq!(of(&v, "warning.record").as_deref(), Some(LOST), "{what}");
        let v = t.review(&r).await.unwrap();
        assert_eq!(of(&v, "warning.record"), None, "{what}: said once");
    }
    // under another payment's id it is no record of that one
    t.review(&t.pay("b")).await.unwrap();
    let held = state::kept_taxes(&t.s).await.unwrap();
    let b = held.keys().find(|k| **k != at).unwrap();
    t.damage(b, &held[&at]).await;
    assert!(t.kept("b").await.unwrap().is_none());
    assert!(t.kept("a").await.unwrap().is_some());
    // another account's record beside no operation is a lost one too: it binds nothing
    let mut other = r.clone();
    other.account = RELAYER;
    assert_eq!(code(t.review(&other).await), "Ok");
    assert_ne!(state::kept_taxes(&t.s).await.unwrap()[&at], held[&at]);
    // lost while its operation is in flight: no second payment on another nonce, `PaymentLanded` once that landed
    let v = t.review(&r).await.unwrap();
    let p = t.prepare(&r, &v.confirm).await.unwrap();
    let first = p.id();
    t.submit(p).await;
    let mut bad = state::kept_taxes(&t.s).await.unwrap()[&at].clone();
    bad["record"] = json!("{}");
    t.damage(&at, &bad).await;
    assert_eq!(code(t.both(&r).await), "LaneCommitted", "in flight");
    t.all(|c| {
        let mut c = c.lock().unwrap();
        c.nonces.insert(TOKEN.into(), 1);
        let n = c.finalized;
        let log = fake_chain::executed_log(TOKEN, &first, n, false);
        c.logs.push(log);
    });
    assert_eq!(code(t.both(&r).await), "PaymentLanded");
}

/// OPL-0005 with ZTX-0005: a taxed payment refused by name is built again on its nonce with other terms, which the person
/// confirms first; another net or another reference is another payment, and so is another payment of the same net to the same
/// payee. One not refused keeps its nonce.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_rebuilt_with_other_terms_confirmed() {
    let t = T::one().await;
    let mut r = t.pay("a");
    r.reference = sealed(ZetherTaxSeal::HandedOver);
    let v = t.review(&r).await.unwrap();
    let p = t.prepare(&r, &v.confirm).await.unwrap();
    let first = p.id();
    let op = t.submit(p).await;
    assert_eq!(code(t.both(&r).await), "LaneCommitted", "in flight");
    let amounts = |net: &str, tax: &str| ZetherTaxPay::Amounts {
        payee: hex(&ua(SELLER)),
        net: net.into(),
        tax: tax.into(),
        class: 1,
    };
    // the class's rate and the seller's tax account moved
    t.all(|c| {
        set_classes(c, &[(1, terms(80_000, 0, 80_000, 0), false)]);
        set_tax_account(c, SELLER, RELAYER2);
    });
    t.refused(&op, "TaxTermsMismatch()").await;
    let mut other = r.clone();
    other.pay = amounts("500", "40");
    assert_eq!(code(t.prepare(&other, &v.confirm).await), CHANGED);
    let again = t.review(&other).await.unwrap();
    assert_eq!(of(&again, "payment.tax"), Some("40".into()));
    assert_eq!(of(&again, "payment.taxAccount"), Some(hex(&ua(RELAYER2))));
    assert_eq!(code(t.prepare(&other, &v.confirm).await), CHANGED);
    let mut net_too = other.clone();
    net_too.pay = amounts("600", "48");
    assert_eq!(code(t.both(&net_too).await), "LaneCommitted", "another net");
    let mut b = other.clone();
    b.payment = "b".into();
    assert_eq!(code(t.both(&b).await), "LaneCommitted", "another payment");
    let p = t.prepare(&other, &again.confirm).await.unwrap();
    let second = t.submit(p).await;
    let rows = state::rows(&t.s).await.unwrap();
    let attempt = |op: &str| {
        let r = rows.iter().find(|r| r.op == op).unwrap();
        r.attempt.clone().unwrap()
    };
    let (a, b) = (attempt(&op), attempt(&second));
    assert_eq!((&a.group, &b.group), (&first, &first));
    assert_ne!(a.tag, b.tag, "random to all but the holder");
    assert_eq!(code(t.both(&other).await), "LaneCommitted", "one open");
    // the reference is part of the payment
    t.refused(&second, "StaleSendCounter(3, 2)").await;
    let mut renamed = other.clone();
    renamed.reference.pay_no = Some(hex(&[0x55; 32]));
    let r = t.both(&renamed).await;
    assert_eq!(code(r), "LaneCommitted", "another reference");
}

/// OPL-0005: every attempt on the nonce is held to this payment by its own tag, not by the group its row names.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_rebuilt_beside_its_own_attempts_only() {
    let t = T::one().await;
    let mut r = t.pay("a");
    for _ in 0..2 {
        let op = t.submit(t.both(&r).await.unwrap()).await;
        t.refused(&op, "StaleSendCounter(3, 2)").await;
        r.valid_until_block += 1;
    }
    assert_eq!(code(t.both(&r).await), "Ok", "control: both are its own");
    t.edit(|v| {
        let tag = &mut v["ops"][0]["attempt"]["tag"];
        let mut other = tag.as_str().unwrap().to_owned();
        let last = other.pop().unwrap();
        other.push(if last == '0' { '1' } else { '0' });
        *tag = json!(other);
    });
    assert_eq!(
        code(t.both(&r).await),
        "LaneCommitted",
        "an earlier one of another tag"
    );
}

/// OPL-0010, 5: a refused operation whose record is lost opens to no rebuild, under its own reference, another or none: what its
/// proof was checked against is gone. A reference read anew has another salt, so the payment's tag refuses it too; a payment without
/// one has the same tag, and the lost record alone refuses it.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_refused_without_its_record() {
    for (what, renamed) in [
        ("another reference", true),
        ("its own reference", false),
        ("no reference", false),
    ] {
        let t = T::one().await;
        let mut r = t.pay("a");
        r.reference.without = what == "no reference";
        if renamed {
            r.reference = sealed(ZetherTaxSeal::HandedOver);
            r.reference.pay_no = Some(hex(&[0x9A; 32]));
        }
        let op = t.submit(t.both(&r).await.unwrap()).await;
        t.refused(&op, "StaleSendCounter(3, 2)").await;
        assert_eq!(code(t.both(&r).await), "Ok", "control: {what}");
        t.edit(|v| v["tax"] = json!({}));
        if renamed {
            r.reference.pay_no = Some(hex(&[0x55; 32]));
        }
        let v = t.review(&r).await.unwrap();
        assert!(of(&v, "warning.record").is_some(), "{what}");
        let p = t.prepare(&r, &v.confirm).await;
        assert_eq!(code(p), "LaneCommitted", "{what}, its record lost");
    }
}

/// Review focus 3: the received, not rolled-over amount covers what the balance does not: the rollover is what is missing. Where
/// both together do not, the balance is short.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_balance_in_pending_names_rollover() {
    let t = T::one().await;
    let mut r = t.pay("a");
    r.pay = ZetherTaxPay::Amounts {
        payee: hex(&ua(SELLER)),
        net: "2000".into(),
        tax: "200".into(),
        class: 1,
    };
    assert_eq!(code(t.both(&r).await), "BALANCE_BELOW_TOTAL");
    t.all(|c| fund(c, BUYER, 2, 1_200));
    assert_eq!(code(t.both(&r).await), "RollOverNeeded");
    assert!(state::rows(&t.s).await.unwrap().is_empty());
}

/// OPL-0007: what is asked by the prepare of a payment and by its quotes on both paths is what the prepare of the same payment asks
/// where the balance does not cover it.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_prepare_and_quotes_trace() {
    let t = T::over(1, Class::Named, Policy::Failover, fit_rows()).await;
    let r = t.pay("a");
    let confirm = t.review(&r).await.unwrap().confirm;
    let payer = KeyRef::Native {
        seed: t.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let mut traces = vec![];
    // the first one's requests may be the session's
    for (balance, want) in [(600, "Ok"), (600, "Ok"), (100, "BALANCE_BELOW_TOTAL")] {
        t.all(|c| fund(c, BUYER, 0, balance));
        t.forget();
        t.nodes[0].lock().unwrap().gateway_gets = 0;
        let p = t.prepare(&r, &confirm).await;
        if let Ok(p) = &p {
            let payer = payer.clone();
            for path in [SubmitPath::Gateway, SubmitPath::SelfRelay { payer }] {
                t.s.op().quote(p.clone(), path).await.unwrap();
            }
        }
        assert_eq!(code(p), want);
        let c = t.nodes[0].lock().unwrap();
        let mut asked: Vec<String> = vec![];
        for body in &c.requests {
            let calls = match serde_json::from_str(body).unwrap() {
                Value::Array(calls) => calls,
                call => vec![call],
            };
            asked.extend(
                calls
                    .iter()
                    .map(|x| format!("{} {}", x["method"], x["params"])),
            );
        }
        asked.sort();
        traces.push((asked, c.gateway_gets));
    }
    assert!(!traces[1].0.is_empty());
    assert_eq!(traces[1], traces[2]);
}

/// ZTX-0003, §6.5: a reference already paid and a tax account that is not the seller's last are shown, inside the word the person
/// confirms.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_warns_paid_pay_id_and_changed_account() {
    let t = T::one().await;
    let a = t.invoiced("a", 7);
    let v = t.review(&a).await.unwrap();
    assert_eq!(of(&v, "invoice"), Some("signed".into()));
    assert_eq!(of(&v, "payment.tax"), Some("50".into()));
    let op = t.submit(t.prepare(&a, &v.confirm).await.unwrap()).await;
    let b = ZetherTaxPayment {
        payment: "b".into(),
        batch: "1".into(),
        ..a.clone()
    };
    t.all(|c| set_tax_account(c, SELLER, RELAYER2));
    let v = t.review(&b).await.unwrap();
    assert!(of(&v, "warning.paid")
        .unwrap()
        .ends_with(&format!(": {op}")));
    assert_eq!(of(&v, "warning.taxAccount"), Some(hex(&ua(TAX))));
    // its own row is no warning of its own
    assert!(of(&t.review(&a).await.unwrap(), "warning.paid").is_none());
    // another reference
    let v = t.review(&t.pay("c")).await.unwrap();
    assert!(of(&v, "warning.paid").is_none());
    // its row and its record gone and the wallet started again: what the pruning left has the reference and how it ended
    let row = state::row(&t.s, &op).await.unwrap();
    let mut t = t;
    for (end, warns) in [("expired", false), ("consumed", true), ("landed", true)] {
        state::force(&t.s, &row).await.unwrap();
        t.ended_long_ago(&op, end).await;
        assert!(state::row(&t.s, &op).await.is_err(), "{end}");
        t.edit(|v| v["tax"] = json!({}));
        t = t.restarted().await;
        let paid = async |r| of(&t.review(r).await.unwrap(), "warning.paid");
        // no operation is left to name: the payment's own name is
        let said = paid(&b)
            .await
            .map(|v| v.ends_with(&format!(": {}", t.name("a"))));
        assert_eq!(said, warns.then_some(true), "{end}");
        assert!(
            paid(&t.pay("c")).await.is_none(),
            "{end}: another reference"
        );
    }
}

/// OPL-0010, 8: a reference that another account of the seed paid is warned of, while that payment's row is kept and once its stub is
/// all that is left.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_warns_reference_paid_from_another_account() {
    let t = T::one().await;
    t.all(|c| fund(c, RELAYER2, 0, 1_000));
    let first = ZetherTaxPayment {
        account: RELAYER2,
        ..t.invoiced("a", 7)
    };
    let second = t.invoiced("b", 7);
    let warned = async || of(&t.review(&second).await.unwrap(), "warning.paid");
    assert_eq!(warned().await, None, "nothing is paid yet");
    let op = t.submit(t.both(&first).await.unwrap()).await;
    let said = warned().await.expect("another account's row");
    assert!(said.ends_with(&format!(": {op}")), "{said}");
    t.ended_long_ago(&op, "landed").await;
    warned().await.expect("another account's stub");
}

/// OPL-0010, 8: the name of a reference is of its chain, its token and its `payId`, under the seed: no payment's name, and none
/// without a reference.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_reference_name_keyed() {
    let t = T::one().await;
    let seed = t.s.open_seed(&t.seed).unwrap();
    let name = |uid: u8, token: u8, id: u8| {
        reference_name(&seed, (&[uid; 32], &[token; 20]), &[id; 32]).unwrap()
    };
    let one = name(1, 2, 3).unwrap();
    assert_eq!(name(1, 2, 3).as_ref(), Some(&one));
    let of = [(9, 2, 3), (1, 9, 3), (1, 2, 9)].map(|(a, b, c)| name(a, b, c).unwrap());
    assert!(!of.contains(&one) && of[0] != of[1] && of[1] != of[2]);
    assert_eq!(name(1, 2, 0), None);
    // the same bytes as a payment's id, to a payee of the first of them
    let mut input = [&[1; 32][..], &[2; 20], &[3; 32]].concat();
    let id = String::from_utf8(input.split_off(32)).unwrap();
    let payment = pay_name(&seed, &id, &[1; 32]).unwrap();
    assert!(!payment.contains(&one));
}

/// ZTX-0003: an invoice made and signed by the seller's Zether key is checked before anything is asked; a wrong signature builds
/// nothing, an unsigned one only on the person's word, and both give the payment the same terms.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_invoice_signature_wallet_only() {
    let t = T::one().await;
    let api = t.s.confidential();
    let q = ZetherTaxInvoiceRequest {
        seed: t.seed.clone(),
        account: SELLER,
        chain: "local".into(),
        token: TOKEN.into(),
        amount: Some("500".into()),
        tax_rate_ppm: Some(100_000),
        tax_amount: None,
        pay_no: Some(hex(&[9; 32])),
        payer: None,
        valid_until: Some(now() + 60),
        sign: true,
    };
    // what every buyer's wallet refuses is not made, with a signature or without
    for sign in [true, false] {
        let made = |f: fn(&mut ZetherTaxInvoiceRequest)| {
            let mut q = ZetherTaxInvoiceRequest { sign, ..q.clone() };
            f(&mut q);
            api.zether_tax_invoice(q)
        };
        let late = made(|q| q.valid_until = Some(now() - 1)).await;
        assert_eq!(code(late), "QrExpired", "a seller's late invoice, {sign}");
        let rate = made(|q| q.tax_rate_ppm = Some(1_000_001)).await;
        assert_eq!(code(rate), "QrMalformed", "over the whole price, {sign}");
        assert!(made(|_| ()).await.is_ok(), "the control");
    }
    let i = api.zether_tax_invoice(q.clone()).await.unwrap();
    assert_eq!(i.invoice.to, hex(&ua(SELLER)));
    t.forget();
    let check = |i| api.zether_tax_invoice_check("local".into(), hex(&ua(BUYER)), i);
    let good = check(i.clone()).await.unwrap();
    assert!(good.signed && good.invoice == i.invoice);
    let mut bad = i.clone();
    bad.invoice.amount = Some("499".into());
    assert_eq!(code(check(bad).await), "QrSignatureInvalid");
    let mut bad = i.clone();
    bad.signed.as_mut().unwrap().key = hex(&who(TAX).1);
    assert_eq!(code(check(bad.clone()).await), "QrSignatureInvalid");
    let mut unsigned = i.clone();
    unsigned.signed = None;
    let said = check(unsigned.clone()).await.unwrap();
    assert!(!said.signed);
    let pay = |invoice: &IssuedInvoice, ok: bool, id: &str| {
        let mut r = t.pay(id);
        r.pay = ZetherTaxPay::Invoice {
            invoice: invoice.clone(),
            choice: InvoiceChoice {
                unsigned_confirmed: ok,
                ..Default::default()
            },
        };
        r
    };
    let r = t.review(&pay(&bad, true, "x")).await;
    assert_eq!(code(r), "QrSignatureInvalid");
    assert_eq!(t.requests(|_| true), 0, "nothing read");
    let r = t.review(&pay(&unsigned, false, "x")).await;
    assert_eq!(code(r), "InvoiceUnsigned");
    let (a, b) = (
        t.review(&pay(&i, false, "a")).await.unwrap(),
        t.review(&pay(&unsigned, true, "b")).await.unwrap(),
    );
    assert_eq!(of(&b, "invoice"), Some("NOT SIGNED".into()));
    let terms = |v: &ZetherTaxReview| {
        let f = v.fields.iter().filter(|f| f.name != "invoice");
        f.cloned().collect::<Vec<_>>()
    };
    assert_eq!(terms(&a), terms(&b));
    // a rate no class has, and two classes with one the person must name
    let mut odd = i.invoice.clone();
    odd.tax_rate_ppm = Some(90_000);
    let r = t.review(&pay(&issued(SELLER, odd), true, "y")).await;
    assert_eq!(code(r), "TAX_NO_MATCHING_CLASS");
    t.all(|c| {
        let w = || terms_of(100_000);
        set_classes(c, &[(1, w(), false), (2, w(), false)]);
    });
    let mut r = pay(&i, true, "z");
    assert_eq!(code(t.review(&r).await), "TAX_CLASS_REQUIRED");
    if let ZetherTaxPay::Invoice { choice, .. } = &mut r.pay {
        choice.pay = Some(TaxChoice::Class { id: 2 });
    }
    let v = t.review(&r).await.unwrap();
    assert_eq!(of(&v, "payment.taxClass"), Some("2".into()));
}

/// CLI-SDK-0046: the check asks nothing, whatever it says; the offer asks after the check alone, the same of every invoice on a
/// token, its classes are the review's, and a class changed in between is one the review names.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_offer_reads_after_the_check() {
    let t = T::one().await;
    let api = t.s.confidential();
    let invoice = |to: u32| TaxInvoice {
        chain_uid: uid(),
        token: TOKEN.into(),
        to: hex(&ua(to)),
        payer: None,
        amount: Some("500".into()),
        tax_rate_ppm: Some(100_000),
        tax_amount: None,
        reference: None,
        valid_until: Some(now() + 600),
    };
    let good = issued(SELLER, invoice(SELLER));
    let check = |i: &IssuedInvoice, buyer: u32| {
        api.zether_tax_invoice_check("local".into(), hex(&ua(buyer)), i.clone())
    };
    let offer =
        |i: &IssuedInvoice| api.zether_invoice_offer("local".into(), hex(&ua(BUYER)), i.clone());
    let set = |rows: &[(u8, u32, bool)]| {
        let rows: Vec<_> = rows
            .iter()
            .map(|(i, r, x)| (*i, terms_of(*r), *x))
            .collect();
        t.all(|c| set_classes(c, &rows));
    };
    let with = |f: &dyn Fn(&mut TaxInvoice)| {
        let mut i = invoice(SELLER);
        f(&mut i);
        issued(SELLER, i)
    };
    let mut forged = good.clone();
    forged.invoice.amount = Some("499".into());
    let mut elsewhere = good.clone();
    elsewhere.invoice.chain_uid = hex(&[7; 32]);
    let late = with(&|i| i.valid_until = Some(now() - 1));
    let to_other = with(&|i| i.payer = Some(hex(&ua(RELAYER))));
    t.forget();
    assert!(check(&good, BUYER).await.unwrap().signed);
    assert!(check(&to_other, RELAYER).await.is_ok(), "whom it names");
    for (i, why) in [
        (&forged, "QrSignatureInvalid"),
        (&elsewhere, "QrTokenNotAllowed"),
        (&late, "QrExpired"),
        (&to_other, "QrPayerMismatch"),
    ] {
        assert_eq!(code(check(i, BUYER).await), why);
        assert_eq!(code(offer(i).await), why);
    }
    assert_eq!(t.requests(|_| true), 0, "nothing asked");
    // several classes, a retired one apart, in the token's order; nothing chosen
    set(&[
        (2, 100_000, false),
        (3, 100_000, true),
        (1, 100_000, false),
        (4, 80_000, false),
    ]);
    // the first offer's may hold the session's own
    offer(&good).await.unwrap();
    t.forget();
    let trace = || {
        let c = t.nodes[0].lock().unwrap();
        let one = |r: &String| {
            let v: Value = serde_json::from_str(r).unwrap();
            json!([v["method"], v["params"]])
        };
        c.requests.iter().map(one).collect::<Vec<_>>()
    };
    let o = offer(&good).await.unwrap();
    let ids = |c: &[TaxClassView]| c.iter().map(|c| c.id).collect::<Vec<_>>();
    assert_eq!((ids(&o.classes), ids(&o.retired)), (vec![2, 1], vec![3]));
    assert!(!o.untaxed && !o.price_fixed && o.signed);
    let first = trace();
    assert!(!first.is_empty(), "the control: it asks");
    t.forget();
    let other = with(&|i| i.amount = Some("7".into()));
    let mut other = other;
    other.invoice.to = hex(&ua(RELAYER));
    other.signed = None;
    offer(&other).await.unwrap();
    assert_eq!(first, trace(), "the same requests");
    // a rate no class has, an amount, and neither
    let none = with(&|i| i.tax_rate_ppm = Some(90_000));
    assert_eq!(code(offer(&none).await), "TAX_NO_MATCHING_CLASS");
    let fixed = with(&|i| {
        i.tax_rate_ppm = None;
        i.tax_amount = Some("40".into());
    });
    let o = offer(&fixed).await.unwrap();
    assert_eq!((ids(&o.classes), o.price_fixed), (vec![4], true));
    let bare = with(&|i| i.tax_rate_ppm = None);
    let o = offer(&bare).await.unwrap();
    assert_eq!((ids(&o.classes), o.untaxed), (vec![2, 1, 4], true));
    // the review's own read: the one class offered, then changed since
    set(&[(1, 100_000, false)]);
    assert_eq!(ids(&offer(&good).await.unwrap().classes), [1]);
    let pay = |id: &str| {
        let mut r = t.pay(id);
        r.pay = ZetherTaxPay::Invoice {
            invoice: good.clone(),
            choice: InvoiceChoice::default(),
        };
        r
    };
    let v = t.review(&pay("a")).await.unwrap();
    assert_eq!(of(&v, "payment.taxClass"), Some("1".into()));
    set(&[(1, 90_000, false)]);
    let r = t.review(&pay("b")).await;
    assert_eq!(code(r), "TAX_NO_MATCHING_CLASS", "the review names it");
}

/// OPL-0010, 6: the review and the prepare check an invoice's signature themselves, before anything is read. A payee put in its
/// place is refused, and an invoice without a signature is one that is not signed.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_invoice_checked_by_review() {
    let t = T::one().await;
    let invoice = |to: u32| TaxInvoice {
        chain_uid: uid(),
        token: TOKEN.into(),
        to: hex(&ua(to)),
        payer: None,
        amount: Some("500".into()),
        tax_rate_ppm: Some(100_000),
        tax_amount: None,
        reference: None,
        valid_until: None,
    };
    let mut r = t.pay("a");
    let pay = |i: IssuedInvoice| ZetherTaxPay::Invoice {
        invoice: i,
        choice: InvoiceChoice::default(),
    };
    let good = issued(SELLER, invoice(SELLER));
    r.pay = pay(IssuedInvoice {
        invoice: invoice(RELAYER),
        ..good.clone()
    });
    t.forget();
    assert_eq!(code(t.review(&r).await), "QrSignatureInvalid");
    assert_eq!(code(t.prepare(&r, "").await), "QrSignatureInvalid");
    assert_eq!(t.requests(|_| true), 0, "nothing read");
    r.pay = pay(IssuedInvoice {
        invoice: invoice(SELLER),
        signed: None,
    });
    assert_eq!(code(t.review(&r).await), "InvoiceUnsigned");
    r.pay = pay(good);
    let v = t.review(&r).await.unwrap();
    assert_eq!(of(&v, "invoice"), Some("signed".into()));
}

/// ZTX-0005 (review A-2): a batch asks every account of it the same views in one order, so the requests of the read are the same
/// whichever of the three is paid, on both routes, and only the paid one's answers are kept.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_batch_read_hides_the_payee() {
    let t = T::one().await;
    let batch = [SELLER, RELAYER, RELAYER2];
    t.all(|c| {
        set_auditor(c, 1, AUDITOR, true);
        list_for_seller(c, LISTED, true);
        for (a, tax) in [(SELLER, TAX), (RELAYER, SELLER), (RELAYER2, BUYER)] {
            set_tax_account(c, a, tax);
        }
        for a in [SELLER, RELAYER, RELAYER2, TAX, BUYER] {
            publish(c, a, &[1], a);
        }
    });
    // an endpoint is asked its chain once, whatever the first read is
    t.review(&t.pay("warm")).await.unwrap();
    for from in [Some(ua(BUYER)), None] {
        let mut asked = vec![];
        for paid in batch {
            t.forget();
            let ask = super::super::zether_tax_read::Ask {
                from,
                payee: ua(paid),
                fee_payees: vec![],
                envelopes: [true, true],
                auditor_of: ZetherAuditorOf::Recipient,
                second: None,
                also: batch
                    .iter()
                    .filter(|a| **a != paid)
                    .map(|a| ua(*a))
                    .collect(),
            };
            let k = super::super::zether_tax_read::build_read(&t.s, "local", TOKEN, &ask).await;
            let k = serde_json::to_string(&k.unwrap()).unwrap();
            for a in batch {
                let named = k.contains(&serde_json::to_string(&ua(a)).unwrap());
                assert_eq!(named, a == paid || (paid, a) == (RELAYER, SELLER), "{a}");
            }
            let c = t.nodes[0].lock().unwrap();
            let all = c.requests.iter().map(|r| {
                let r: Value = serde_json::from_str(r).unwrap();
                json!([r["method"], r["params"]])
            });
            asked.push(all.collect::<Vec<_>>());
        }
        assert!(!asked[0].is_empty());
        for (i, a) in asked.iter().enumerate() {
            let at = a.iter().zip(&asked[0]).position(|(x, y)| x != y);
            let at = at.map(|n| (n, &a[n], &asked[0][n]));
            assert_eq!((a.len(), at), (asked[0].len(), None), "{i}: the read tells");
        }
    }
}

/// ZTX-0005: an account of the batch without a key, a seller or a seller's tax account, refuses the payment whichever is paid, after
/// the same requests, and no second node is asked: where the requests stop would name the paid one. A key that is another UA's does
/// the same, and has its own name only where it is the paid one's or its tax account's.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_batch_refused_hides_the_payee() {
    let batch = [SELLER, RELAYER, RELAYER2];
    let tax_of = |a: u32| if a == RELAYER2 { LISTED } else { TAX };
    for (fault, foreign) in [
        (None, false),
        (Some(SELLER), false),
        (Some(RELAYER2), false),
        (Some(LISTED), false),
        (Some(SELLER), true),
        (Some(LISTED), true),
    ] {
        let t = T::over(2, Class::Named, Policy::Failover, vec![]).await;
        t.all(|c| {
            register(c, LISTED);
            for a in batch {
                set_tax_account(c, a, tax_of(a));
            }
            for a in [SELLER, RELAYER, RELAYER2, TAX, LISTED] {
                publish(c, a, &[1], a);
            }
        });
        t.review(&t.pay("warm")).await.unwrap();
        if let Some(a) = fault {
            t.all(|c| match foreign {
                true => key_of_another(c, a),
                false => put(c, REGISTRY, &map_slot(&ua(a), &be(0)), &[0; 32]),
            });
        }
        let mut asked = vec![];
        for paid in batch {
            t.forget();
            let mut r = t.pay(&format!("to {paid}"));
            r.reference = sealed(ZetherTaxSeal::PayeeAndTaxAccount);
            r.pay = ZetherTaxPay::Amounts {
                payee: hex(&ua(paid)),
                net: "100".into(),
                tax: "10".into(),
                class: 1,
            };
            let others = batch.iter().filter(|a| **a != paid);
            r.read_with = others.map(|a| hex(&ua(*a))).collect();
            let want = match fault {
                None => "Ok",
                Some(a) if foreign && [paid, tax_of(paid)].contains(&a) => MISMATCH,
                Some(_) => UNVERIFIED,
            };
            let what = format!("{fault:?} keyless, another's key: {foreign}, {paid} paid");
            assert_eq!(code(t.review(&r).await), want, "{what}");
            let all = t.nodes.iter().map(|c| {
                let c = c.lock().unwrap();
                let one = |r: &String| {
                    let r: Value = serde_json::from_str(r).unwrap();
                    json!([r["method"], r["params"]])
                };
                c.requests.iter().map(one).collect::<Vec<_>>()
            });
            asked.push(all.collect::<Vec<_>>());
            if fault.is_some() {
                assert!(asked[0][1].is_empty(), "{what}: a second node");
            }
        }
        for a in &asked {
            assert!(
                !a[0].is_empty() && *a == asked[0],
                "{fault:?} {foreign}: the read tells"
            );
        }
    }
}

/// ZTX-0005: an agreement is over the whole answer, what it leaves out of the record included: another seller's tax account, its
/// lines of the auditor list, what its credit writes and its payment KEM record. The control: one node that differs is outvoted.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_batch_agreed_whole() {
    type Other = fn(&Fake, u32);
    let others: [Other; 4] = [
        |c, a| set_tax_account(c, RELAYER, a),
        |c, a| list_for(c, RELAYER, a, true),
        // `pendC` on one node, the counters on the other
        |c, a| {
            let account = map_slot(&ua(RELAYER), &add(&ROOT, 8));
            let i = if a == SELLER { 2 } else { 4 };
            put(c, TOKEN, &add(&account, i), &be(1));
        },
        |c, a| publish(c, RELAYER, &[10 + u64::from(a)], RELAYER),
    ];
    for (i, other) in others.into_iter().enumerate() {
        for (liars, want) in [(1, "Ok"), (2, UNVERIFIED)] {
            let t = T::over(3, Class::Named, Policy::StrictMajority, vec![]).await;
            t.all(|c| {
                set_auditor(c, 1, AUDITOR, true);
                set_tax_account(c, RELAYER, TAX);
                for a in [SELLER, TAX, RELAYER] {
                    publish(c, a, &[1], a);
                }
            });
            for (c, a) in t.nodes.iter().zip([SELLER, RELAYER2]).take(liars) {
                other(c, a);
            }
            let mut r = t.pay("a");
            r.reference = sealed(ZetherTaxSeal::PayeeAndTaxAccount);
            r.read_with = vec![hex(&ua(RELAYER))];
            assert_eq!(code(t.review(&r).await), want, "{i}, {liars} differ");
        }
    }
}

/// ZTX-0005: a key that is not the one its UA is the hash of is refused by its own name, before anything is kept, and one that is
/// not there by the read's; the same of a relayer's account that a retry adds.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_recipient_key_mismatch_named() {
    let other = |t: &T, a: u32| t.all(|c| key_of_another(c, a));
    let none = |t: &T, a: u32| t.all(|c| put(c, REGISTRY, &map_slot(&ua(a), &be(0)), &[0; 32]));
    for a in [SELLER, TAX, RELAYER] {
        for (mismatch, want) in [(true, MISMATCH), (false, UNVERIFIED)] {
            let t = T::one().await;
            match mismatch {
                true => other(&t, a),
                false => none(&t, a),
            }
            let mut r = t.pay("a");
            r.hidden_fee = fee(RELAYER, "5");
            assert_eq!(code(t.review(&r).await), want, "account {a}");
            if a != RELAYER {
                let kept = t.kept("a").await.unwrap();
                assert!(kept.is_none(), "account {a}: nothing kept");
            }
        }
    }
    let t = T::one().await;
    let mut r = t.pay("a");
    t.review(&r).await.unwrap();
    other(&t, RELAYER);
    r.hidden_fee = fee(RELAYER, "5");
    assert_eq!(code(t.review(&r).await), MISMATCH, "added at a retry");
    t.all(|c| register(c, RELAYER));
    t.review(&r).await.unwrap();
}

fn terms_of(rate: u32) -> TaxTerms {
    terms(rate, 0, rate, 0)
}

/// Writes what `ZetherTaxLib` writes for `p`, the buyer's payment of send counter `n`, and each receiver's credit at its next
/// `pendingSeq`.
fn land(c: &Fake, p: &Prepared, receivers: &[u32]) -> W {
    let m = &p.t.message;
    let a = &m["args"];
    let x = |v: &Value| unhex(v.as_str().unwrap()).unwrap();
    let point = |v: &Value| ["x0", "x1", "y0", "y1"].map(|k| x(&v[k])).concat();
    let n = dec(&a["sendCounter"]).unwrap().to::<u64>();
    let mut record = x(&a["salt"]);
    for (leg, _) in ["net", "tax", "relayFee"].iter().zip(receivers) {
        let l = &a[leg];
        for p in [&l["yTo"], &l["cOut"], &a["dOut"], &l["cAud"], &l["dAud"]] {
            record.extend(point(p));
        }
    }
    let (uid, token, from) = (w32(&uid()).unwrap(), addr(TOKEN), ua(BUYER));
    let r = zether_prover::schnorr::entry_ref(CHAIN_ID, &uid, &token, &from, n);
    let mut w = [0u8; 32];
    w[2..10].copy_from_slice(&n.to_be_bytes());
    // no auditor's copies: its points are the point at infinity, all zero
    let copies = point(&a["net"]["cAud"]).iter().any(|b| *b != 0);
    w[10] = (u8::from(copies) << 1) | u8::from(receivers.len() == 3);
    w[11] = dec(&a["taxClass"]).unwrap().to::<u8>();
    let public = x(&a["beneficiaryUA"]).iter().any(|b| *b != 0);
    w[10] |= u8::from(public) << 4;
    // each payment's own pointers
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
            data.extend(dec(&a[v]).unwrap().to::<u64>().to_be_bytes());
        }
    }
    let mut c_ = c.lock().unwrap();
    if data.len() > 1 {
        w[12..].copy_from_slice(&envelopes);
        c_.code.insert(hex(&envelopes), hex(&data));
    }
    let code = [&[0u8][..], &record].concat();
    c_.code.insert(hex(&blob), hex(&code));
    drop(c_);
    let at = map_slot(&r, &add(&ROOT, 18));
    put(c, TOKEN, &at, &w);
    put(c, TOKEN, &add(&at, 1), &from);
    put(
        c,
        TOKEN,
        &add(&at, 2),
        &w32(a["payId"].as_str().unwrap()).unwrap(),
    );
    let ptr = map_slot(&r, &add(&ROOT, 10));
    let fee_leg = receivers.len() == 3;
    put(c, TOKEN, &ptr, &versioned(&blob, fee_leg));
    // the token's view of it, and the rows its versions name
    let view = [
        &from[..],
        &be(n),
        &be(w[11].into()),
        &[0; 32 * 6],
        &be(3),
        &be(2),
        &be(fee_leg.into()),
        &be(if public { PUBLIC_FEE } else { 0 }),
    ];
    let entry = taxedEntryCall { entryRef: r.into() };
    answer(c, TOKEN, entry, Some(view.concat()));
    let class = confTaxClassAtCall {
        taxClass: w[11],
        version: 3,
    };
    let row = (terms_of(100_000), 9u64).abi_encode();
    answer(c, TOKEN, class, Some(row));
    // the class's next version has other words, so that a reader of another row than the record's sees them
    let next = confTaxClassAtCall {
        taxClass: w[11],
        version: 4,
    };
    let row = (terms_of(70_000), 12u64).abi_encode();
    answer(c, TOKEN, next, Some(row));
    let min = confMinAmtAtCall { version: 2 };
    answer(c, TOKEN, min, Some((40u64, 9u64).abi_encode()));
    if fee_leg {
        let floors = confFeeFloorsAtCall { version: 1 };
        let row = (10_000u32, 0u64, 9u64).abi_encode();
        answer(c, TOKEN, floors, Some(row));
    }
    let memo = [x(&a["salt"]), x(&a["sealedMemo"])].concat();
    put_bytes(c, &map_slot(&r, &add(&ROOT, 11)), &memo);
    for who in receivers {
        credited(c, *who, &r);
    }
    r
}

/// PFS-0012, CLI-RPC-0006: the walk of an account's credits feeds a decryption, so a list with no named node serves none of it,
/// under either policy.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_credits_not_from_a_discovered_node_alone() {
    for (n, class, policy, want) in [
        (1, Class::Named, Policy::Failover, "Ok"),
        (1, Class::Discovered, Policy::Failover, "NoTrustedEndpoint"),
        (3, Class::Discovered, Policy::Failover, "NoTrustedEndpoint"),
        (
            3,
            Class::Discovered,
            Policy::StrictMajority,
            "NoTrustedEndpoint",
        ),
    ] {
        let t = T::over(n, class, policy, vec![]).await;
        let r = ZetherTaxCreditsRequest {
            seed: t.seed.clone(),
            account: SELLER,
            chain: "local".into(),
            token: TOKEN.into(),
            handled: 0,
            table_bits: Some(18),
            bound_bits: Some(18),
        };
        let api = t.s.confidential();
        let got = api.zether_tax_credits(r.clone()).await;
        assert_eq!(code(got), want, "{class:?}, {n} nodes");
        let got = api.zether_received(r).await;
        assert_eq!(code(got), want, "{class:?}, {n} nodes");
    }
}

/// PFS-0005: a place past the credits of a node is no `Argument` while another node may be ahead. The next one is asked, and the page
/// says which served it; with none ahead the refusal says that a node is behind, and `Argument` that both ended below it at one block.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_credits_ask_past_a_node_behind() {
    let t = T::over(2, Class::Named, Policy::Failover, vec![]).await;
    t.all(|c| c.lock().unwrap().head = 0x40);
    let api = t.s.confidential();
    let r = |handled| ZetherTaxCreditsRequest {
        seed: t.seed.clone(),
        account: SELLER,
        chain: "local".into(),
        token: TOKEN.into(),
        handled,
        table_bits: Some(18),
        bound_bits: Some(18),
    };
    assert_eq!(code(api.zether_received(r(1)).await), "Argument");
    t.nodes[1].lock().unwrap().finalized += 1;
    let e = api.zether_received(r(1)).await.unwrap_err();
    let SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed { last: Some(e), .. }) = e else {
        panic!("a node behind: {e:?}")
    };
    assert_eq!(e.kind, scaas_rpc::FailureKind::BehindHead);
    credited(&t.nodes[1], SELLER, &[7; 32]);
    let first = api.zether_tax_credits(r(0)).await.unwrap();
    assert_eq!(
        (first.handled, first.complete),
        (0, true),
        "the node behind"
    );
    let v = api.zether_received(r(1)).await.unwrap();
    let w = api.zether_tax_credits(r(1)).await.unwrap();
    assert_eq!((w.handled, w.complete, w.block), (1, true, first.block + 1));
    assert_eq!((w.block, &w.sources), (v.block, &v.sources));
    assert_ne!(w.sources, first.sources);
}

/// PFS-0005 on the pool's other payouts: a hidden one opens to its amount, a ragequit names the account's own deposit, and neither hides
/// the credit after it. Three nodes, a strict majority: one that names another amount and another credit changes nothing.
#[cfg(feature = "zether-anon")]
#[tokio::test(flavor = "multi_thread")]
async fn zether_received_from_the_pool_beside_a_lying_node() {
    use super::super::pool_read::{deposit_label_slot, slot_of};
    let t = T::over(3, Class::Named, Policy::StrictMajority, vec![]).await;
    let (hidden, back) = ([0x33; 32], [0x32; 32]);
    let slot = |l: &str, k: &W| slot_of(l, k).unwrap();
    let [to, blind] = cipher(SELLER, 41);
    let record = [&[0][..], &who(SELLER).1, &to, &blind, &[0; 256]].concat();
    let source = zether_prover::pool::DepositSource::Hidden;
    let uid = w32(&uid()).unwrap();
    let label = zether_prover::pool::label(&uid, &addr(TOKEN), &ua(SELLER), source, 4);
    let plain = zether_prover::schnorr::entry_ref(CHAIN_ID, &uid, &addr(TOKEN), &ua(BUYER), 99);
    let after = [cipher(SELLER, 4).concat(), vec![0; 128]].concat();
    let after = [&[7; 16][..], &who(SELLER).1, &after].concat();
    t.all(|c| {
        // `kind`, the amount above the change's index, the public fee, the deposit's index
        let mut n = [0u8; 32];
        (n[31], n[18]) = (3, 3);
        put(c, TOKEN, &slot("nullifiers[V]", &hidden), &n);
        let mut at = [0u8; 32];
        at[12..].fill(0xC3);
        put(c, TOKEN, &slot("poolCredits[V].pointer", &hidden), &at);
        c.lock()
            .unwrap()
            .code
            .insert(hex(&[0xC3; 20]), hex(&record));
        let mut n = [0u8; 32];
        (n[31], n[26], n[10]) = (2, 6, 2);
        put(c, TOKEN, &slot("nullifiers[V]", &back), &n);
        put(c, TOKEN, &deposit_label_slot(2).unwrap(), &label);
        let deposit = slot("deposits[V].depositor", &label);
        let mut w = [0u8; 32];
        (w[31], w[27], w[23], w[21]) = (8, 2, 1, 4);
        for (i, w) in (0..).zip([ua(SELLER), [7; 32], w]) {
            put(c, TOKEN, &add(&deposit, i), &w);
        }
        credited(c, SELLER, &hidden);
        credited(c, SELLER, &back);
        put_bytes(c, &map_slot(&plain, &add(&ROOT, 9)), &after);
        record_origin(c, &plain, 99, &ua(BUYER));
        credited(c, SELLER, &plain);
    });
    let lie = &t.nodes[0];
    let mut n = get(lie, TOKEN, &slot("nullifiers[V]", &back));
    n[26] = 9;
    put(lie, TOKEN, &slot("nullifiers[V]", &back), &n);
    credited(lie, SELLER, &hidden);
    let r = ZetherTaxCreditsRequest {
        seed: t.seed.clone(),
        account: SELLER,
        chain: "local".into(),
        token: TOKEN.into(),
        handled: 0,
        table_bits: Some(18),
        bound_bits: Some(18),
    };
    let got = t.s.confidential().zether_received(r).await.unwrap();
    assert_eq!((got.handled, got.complete, got.sources.len()), (3, true, 2));
    let [a, b, last] = got.credits.as_slice() else {
        panic!("{} credits", got.credits.len())
    };
    use ZetherReceivedFrom as F;
    let paid = F::Pool {
        nullifier: hex(&hidden),
        kind: 3,
        tax_class: 0,
    };
    assert_eq!(a.amount.as_deref(), Some("41"));
    assert!(a.from == paid, "{:?}", a.from);
    let own = F::Ragequit {
        nullifier: hex(&back),
        deposit_index: 2,
        label: hex(&label),
    };
    assert_eq!(b.amount.as_deref(), Some("6"));
    assert!(b.from == own, "{:?}", b.from);
    let sent = F::Transfer {
        entry_ref: hex(&plain),
        from_ua: hex(&ua(BUYER)),
        send_counter: 99,
        leg: 0,
        tax_class: 0,
    };
    assert_eq!(last.amount.as_deref(), Some("4"));
    assert!(last.from == sent, "{:?}", last.from);
}

/// ZTX-0023, ZTX-0003: each receiver finds its own leg by its own counter, untaxed credits passed over; the seller compares the
/// net, the class and the reference with what its invoice meant; one bad record hides no other.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_receivers_credits() {
    let t = T::one().await;
    t.all(|c| {
        publish(c, SELLER, &[1], SELLER);
        publish(c, TAX, &[1], TAX);
        fund(c, SELLER, 2, 3);
    });
    let mut r = t.pay("a");
    r.hidden_fee = fee(RELAYER, "5");
    r.reference = ZetherTaxReference {
        pay_no: Some(hex(&[9; 32])),
        seal: ZetherTaxSeal::PayeeAndTaxAccount,
        without: false,
    };
    let v = t.review(&r).await.unwrap();
    let p = t.prepare(&r, &v.confirm).await.unwrap();
    let form = TaxForm {
        bounds: [2, 0],
        envelopes: 2,
        ..form()
    };
    assert_eq!(form.calldata(), unsigned_len(&p), "with both envelopes");
    let c = &t.nodes[0];
    let entry_ref = land(c, &p, &[SELLER, TAX, RELAYER]);
    let api = t.s.confidential();
    let q = |account, handled| ZetherTaxCreditsRequest {
        seed: t.seed.clone(),
        account,
        chain: "local".into(),
        token: TOKEN.into(),
        handled,
        table_bits: Some(18),
        bound_bits: Some(18),
    };
    let reference = InvoiceReference {
        salt: of(&v, "reference.salt").unwrap(),
        pay_no: hex(&[9; 32]),
    };
    for (a, receiver, amount, seq, read) in [
        (SELLER, ZetherTaxReceiver::Payee, "500", 2, true),
        (TAX, ZetherTaxReceiver::TaxAccount, "50", 1, true),
        (RELAYER, ZetherTaxReceiver::FeePayee, "5", 1, false),
    ] {
        let got = api.zether_tax_credits(q(a, 0)).await.unwrap();
        assert!(got.complete && got.refused.is_empty());
        assert_eq!((got.handled, got.credits.len()), (seq, 1), "{receiver:?}");
        let x = &got.credits[0];
        assert_eq!((x.receiver, x.amount.as_str()), (receiver, amount));
        assert_eq!(x.pending_seq, seq);
        assert_eq!(x.entry_ref, Some(hex(&entry_ref)));
        assert_eq!(x.reference, read.then(|| reference.clone()));
        // PFS-0012: the words of the landing, by its versions, whatever is in force
        let l = &x.landing;
        let words = (l.terms.id, l.terms.rate_min_ppm, l.terms.rate_max_ppm);
        assert_eq!((words, l.terms.mode), ((1, 100_000, 100_000), Some(1)));
        let rest = (l.min_amt, l.fee_rate_min_ppm, l.fee_floor);
        assert_eq!((rest, l.fee.as_str()), ((40, 10_000, 0), "0"));
        let none = api.zether_tax_credits(q(a, seq)).await.unwrap();
        assert!(none.credits.is_empty() && none.complete);
        assert_eq!(
            code(api.zether_tax_credits(q(a, seq + 1)).await),
            "Argument"
        );
        let meant = |net: &str, class, salt: &str| ZetherTaxMeant {
            net: net.into(),
            class,
            tax_rate_ppm: Some(100_000),
            tax_amount: None,
            reference: InvoiceReference {
                salt: salt.into(),
                pay_no: hex(&[9; 32]),
            },
        };
        let s = reference.salt.as_str();
        let taxed = |rate, tax: Option<&str>| ZetherTaxMeant {
            tax_rate_ppm: rate,
            tax_amount: tax.map(Into::into),
            ..meant("500", 1, s)
        };
        for (m, want) in [
            (meant("500", 1, s), [true, true, true, true]),
            (meant("499", 1, s), [false, true, true, true]),
            (meant("500", 2, s), [true, false, true, true]),
            (taxed(Some(80_000), None), [true, true, false, true]),
            (taxed(None, Some("50")), [true, true, true, true]),
            (taxed(None, Some("40")), [true, true, false, true]),
            (taxed(None, None), [true, true, true, true]),
            (meant("500", 1, &hex(&[1; 32])), [true, true, true, false]),
        ] {
            let got = api.zether_tax_match(x.clone(), m).await;
            if a != SELLER {
                assert_eq!(code(got), "Argument");
                continue;
            }
            let got = got.unwrap();
            assert_eq!([got.net, got.class, got.tax, got.reference], want);
            assert_eq!(got.paid, want == [true; 4]);
        }
        let both = taxed(Some(100_000), Some("50"));
        assert_eq!(
            code(api.zether_tax_match(x.clone(), both).await),
            "Argument"
        );
        let mut other = x.clone();
        other.landing.terms.id = 2;
        let m = meant("500", 1, s);
        assert_eq!(code(api.zether_tax_match(other, m).await), "Argument");
    }
    // the class changed twice and retired since: a node that serves no history gives the same words
    t.all(|c| set_classes(c, &[(1, terms_of(70_000), true)]));
    // the requests say nothing of what the words hold
    t.forget();
    let again = api.zether_tax_credits(q(SELLER, 0)).await.unwrap();
    assert_eq!(again.credits[0].landing.terms.rate_min_ppm, 100_000);
    let sent = |c: &Fake| c.lock().unwrap().requests.len();
    let good = sent(c);
    let at = add(&map_slot(&entry_ref, &add(&ROOT, 18)), 1);
    put(c, TOKEN, &at, &ua(TAX));
    t.forget();
    let got = api.zether_tax_credits(q(SELLER, 0)).await.unwrap();
    assert_eq!((got.refused, got.credits.len()), (vec![2], 0));
    assert_eq!(sent(c), good);
    put(c, TOKEN, &at, &ua(BUYER));

    // PFS-0007: a transfer that is no taxed payment and a payout of the pool are passed over by the record that exists; a word
    // of neither, or of both, is told
    let id = w32(&uid()).unwrap();
    let plain = zether_prover::schnorr::entry_ref(CHAIN_ID, &id, &addr(TOKEN), &ua(BUYER), 99);
    let [to, blind] = cipher(SELLER, 4);
    let entry = [&[7; 16][..], &who(SELLER).1, &to, &blind, &[0; 128]].concat();
    put_bytes(c, &map_slot(&plain, &add(&ROOT, 9)), &entry);
    record_origin(c, &plain, 99, &ua(BUYER));
    let nullifier = |nf: &W| zether_prover::state::pool_map(nf, "nullifiers[V]").unwrap();
    let mut spent = [0u8; 32];
    (spent[31], spent[26]) = (1, 6);
    put(c, TOKEN, &nullifier(&[0x31; 32]), &spent);
    for of in [plain, [0x31; 32], [0x44; 32], entry_ref] {
        credited(c, SELLER, &of);
    }
    let got = api.zether_tax_credits(q(SELLER, 0)).await.unwrap();
    let seqs: Vec<u64> = got.credits.iter().map(|x| x.pending_seq).collect();
    assert_eq!((seqs, got.refused), (vec![2, 6], vec![5]));
    assert_eq!((got.handled, got.complete), (6, true));
    // PFS-0005: the same walk unfiltered names each by where it came from, with the amount of the account's own leg
    t.forget();
    let all = api.zether_received(q(SELLER, 0)).await.unwrap();
    assert_eq!((all.handled, all.complete, all.credits.len()), (6, true, 6));
    use ZetherReceivedFrom as F;
    let transfer = |r: &W, n, tax_class| F::Transfer {
        entry_ref: hex(r),
        from_ua: hex(&ua(BUYER)),
        send_counter: n,
        leg: 0,
        tax_class,
    };
    let taxed = all.credits[1].from.clone();
    let F::Transfer { send_counter, .. } = taxed else {
        panic!("the taxed payment")
    };
    let want = [
        (Some("500"), transfer(&entry_ref, send_counter, 1)),
        (Some("4"), transfer(&plain, 99, 0)),
        (
            Some("6"),
            F::Pool {
                nullifier: hex(&[0x31; 32]),
                kind: 1,
                tax_class: 0,
            },
        ),
        (
            None,
            F::Unresolved {
                word: hex(&[0x44; 32]),
                both: false,
            },
        ),
    ];
    for ((seq, x), (amount, from)) in (2..).zip(&all.credits[1..]).zip(want) {
        assert_eq!((x.pending_seq, x.amount.as_deref()), (seq, amount), "{seq}");
        assert!(x.from == from, "{seq}: {:?}", x.from);
    }
    assert!(matches!(all.credits[0].from, F::Shield { .. }));
    let rest = api.zether_received(q(SELLER, 4)).await.unwrap();
    assert!(rest.credits == all.credits[4..], "a resumed walk");
    // a taxed payment whose leg is another account's does not open: told in its place, and the walk goes on
    put(c, TOKEN, &at, &ua(TAX));
    let one = api.zether_received(q(SELLER, 1)).await.unwrap();
    assert!(one.credits[0].from == F::Unopened && one.credits[0].amount.is_none());
    assert_eq!(one.credits.len(), 5);
    put(c, TOKEN, &at, &ua(BUYER));
    put(c, TOKEN, &nullifier(&entry_ref), &spent);
    let got = api.zether_tax_credits(q(SELLER, 1)).await.unwrap();
    assert_eq!((got.refused, got.credits.len()), (vec![2, 5, 6], 0));
}

/// Every form a payment can take has its row in the reference table, and the table no row of another: each tax mode by each fee
/// mode, 0 to 2 envelopes, from the balance with and without the auditor's copies, and on the two measured pool routes.
#[test]
fn ztax_fit_reference_rows() {
    let words = |(rate_lo, floor, rate_hi, cap)| TaxClass {
        id: 1,
        retired: false,
        words: TaxWords {
            rate_lo,
            floor,
            rate_hi,
            cap,
        },
    };
    // T1 of a rate and of 0 %, T2 without a maximum, within bounds and of one rate (each from 0 % too), T3
    let classes = [
        (100_000, 0, 100_000, 0),
        (0, 0, 0, 0),
        (80_000, 0, 1_000_000, u64::MAX),
        (0, 0, 1_000_000, u64::MAX),
        (80_000, 0, 120_000, 0),
        (0, 0, 120_000, 0),
        (0, 5, 1_000_000, u64::MAX),
    ]
    .map(words);
    let routes = [
        "",
        "all.lineage.no-link.no-delivery.bundle",
        "derived.creator.link.delivery-memo.bundle",
    ];
    let mut forms = std::collections::BTreeSet::new();
    for class in &classes {
        for (fee_leg, fee_rate) in [(false, false), (true, false), (true, true)] {
            for (route, audited) in routes.map(|r| (r, true)).into_iter().chain([("", false)]) {
                for envelopes in 0..3 {
                    let form = TaxForm {
                        bounds: bounds(class, 1).unwrap(),
                        fee_leg,
                        fee_rate,
                        audited,
                        envelopes,
                        route: route.to_owned(),
                        ..form()
                    };
                    forms.insert(form.variant());
                }
            }
        }
    }
    let t = crate::GasTable::parse_own(crate::op::gas::reference_file()).unwrap();
    // the PQZ kind's entry of the same name has rows of its own, by its token's path
    let zether = |r: &&crate::GasBase| r.kind == "zether";
    let rows = |e| {
        t.rows
            .base
            .iter()
            .filter(zether)
            .filter(move |r| r.entry == e)
    };
    let rows: Vec<_> = rows(ENTRY)
        .chain(rows("mtxPoolPayWithTax"))
        .filter_map(|r| r.variant.clone())
        .collect();
    assert_eq!(rows.len(), 13 * 3 * 4);
    assert_eq!(
        rows.into_iter().collect::<std::collections::BTreeSet<_>>(),
        forms
    );
}

fn fit_form(legs: u8, wide: u8, env: u8) -> Option<String> {
    Some(format!(
        "legs-{legs}.bounds-2-{wide}.audited.envelopes-{env}"
    ))
}

fn fit_rows() -> Vec<GasBase> {
    vec![
        row(
            ENTRY,
            "zether",
            fit_form(2, 0, 0),
            10_000_000,
            Some(4_000_000),
        ),
        row(
            ENTRY,
            "zether",
            fit_form(3, 1, 0),
            14_000_000,
            Some(6_000_000),
        ),
        row(
            ENTRY,
            "zether",
            fit_form(2, 0, 1),
            13_000_000,
            Some(4_100_000),
        ),
        row(ENTRY, "zether.point-held", None, 500_000, Some(10_000)),
    ]
}

fn block(t: &T, n: u64) {
    t.all(|c| c.lock().unwrap().block_gas_limit = n);
}

fn limits(e: SdkError) -> crate::tax::fit::TaxFit {
    match e {
        SdkError::TxExceedsChainLimit(f) => *f,
        e => panic!("{e:?}"),
    }
}

/// ZTX-0030: a retry is decided from the record and asks nothing of a receiver that rolled over since; the node's own refusal is one new
/// read, and what no longer fits is refused before a proof.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_fit_retry_after_rollover() {
    let t = T::over(1, Class::Named, Policy::Failover, fit_rows()).await;
    let block = |t: &T, n| t.all(|c| c.lock().unwrap().block_gas_limit = n);
    let limits = |e: SdkError| match e {
        SdkError::TxExceedsChainLimit(f) => *f,
        e => panic!("{e:?}"),
    };
    // both receivers' points written: two million less
    t.all(|c| {
        fund(c, SELLER, 2, 3);
        fund(c, TAX, 2, 3);
    });
    block(&t, 9_300_000);
    let r = t.pay("held");
    let v = t.review(&r).await.unwrap();
    let new = T::over(1, Class::Named, Policy::Failover, fit_rows()).await;
    block(&new, 9_300_000);
    let f = limits(new.review(&new.pay("new")).await.unwrap_err());
    assert_eq!(
        (f.block_gas_limit, f.regular_cap),
        (9_300_000, Some(1 << 24))
    );
    assert!(f.total_gas > 10_000_000 && f.fits.is_empty(), "{f:?}");
    // rolled over: the points deleted, the counter as it was; a retry is decided from the record and asks nothing of them
    let op = t.submit(t.prepare(&r, &v.confirm).await.unwrap()).await;
    t.all(|c| {
        for a in [SELLER, TAX] {
            for i in [2, 3] {
                put(c, TOKEN, &add(&account(a), i), &[0; 32]);
            }
        }
    });
    t.forget();
    t.refused(&op, "TransferExpired(9)").await;
    let v = t.review(&r).await.unwrap();
    t.prepare(&r, &v.confirm).await.unwrap();
    assert_eq!(t.about(SELLER), 0);
    // the node's own refusal: read again, and refused before a proof
    t.refused(&op, "TX_EXCEEDS_CHAIN_LIMIT").await;
    let f = limits(t.review(&r).await.unwrap_err());
    assert!(f.total_gas > f.block_gas_limit);
}

/// ZTX-0030: the payment and not its form alone, against the chain's own two limits, before anything is proven, a fee payee added at a
/// retry at the dearest row; what fits is named and the payment never changed.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_fit_payment_at_the_boundary() {
    let t = T::over(1, Class::Named, Policy::Failover, fit_rows()).await;
    // the regular cap, apart from the block's limit
    let mut p = t.chain_profile.clone();
    p.tx_gas_cap = Some(5_500_000);
    let s = open(p, MemoryStore::new()).await;
    let import = ImportWords {
        label: "main".into(),
        words: sec(REPO),
        vault_passphrase: sec(PASS),
    };
    let seed = s.vault().import_words(import).await.unwrap().id;
    let t = T { s, seed, ..t };
    block(&t, 60_000_000);
    let mut r = t.pay("cap");
    assert_eq!(code(t.review(&r).await), "Ok");
    r.hidden_fee = fee(RELAYER, "5");
    let f = limits(t.review(&r).await.unwrap_err());
    assert_eq!(f.fits, [TaxFitOffer::WithoutHiddenFee]);
    assert!(f.regular_gas > 5_500_000 && f.total_gas < 60_000_000);
    // an envelope over the block's limit
    t.all(|c| publish(c, SELLER, &[1], SELLER));
    let mut r = t.pay("env");
    r.reference = sealed(ZetherTaxSeal::Payee);
    block(&t, 11_500_000);
    let f = limits(t.review(&r).await.unwrap_err());
    assert_eq!(f.fits, [TaxFitOffer::WithoutEnvelope]);
}

/// ZTX-0030: a chain whose table has the payment's form but not another part of it says nothing of the fit: refused by name before
/// the proof. Without the form's row nothing is refused.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_fit_missing_part_named() {
    type Edit = fn(&mut GasRows);
    let edits: [(&str, Edit, &str); 4] = [
        ("whole", |_| (), "Ok"),
        ("the signer's", |g| g.verify.clear(), "GasUnquoted"),
        (
            "the transaction's",
            |g| g.base.retain(|b| b.entry != "transaction"),
            "GasUnquoted",
        ),
        ("the form's", |g| g.base.retain(|b| b.entry != ENTRY), "Ok"),
    ];
    for (what, edit, want) in edits {
        let t = T::over(1, Class::Named, Policy::Failover, fit_rows()).await;
        let mut p = t.chain_profile.clone();
        edit(&mut p.gas);
        let s = open(p, MemoryStore::new()).await;
        let import = ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec(PASS),
        };
        let seed = s.vault().import_words(import).await.unwrap().id;
        let t = T { s, seed, ..t };
        assert_eq!(code(t.review(&t.pay("a")).await), want, "{what}");
    }
}

/// OPL-0010, 3: of two builds of one id, prepared before either was sent, one is sent: from this process or another on the same
/// store, on the same lane or another. The other writes nothing and sends nothing; so does a review that another call overtook. The
/// one sent is then another account's, so that the payment refuses the other and not what the account has in flight (OPL-0005).
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_two_prepares_one_payment() {
    for (other_process, batch) in [(false, "0"), (false, "1"), (true, "0"), (true, "1")] {
        let t = T::one().await;
        let u = t.peer().await;
        let second = if other_process { &u } else { &t };
        let r = t.pay("a");
        let v = t.review(&r).await.unwrap();
        let mut again = r.clone();
        again.batch = batch.into();
        let one = t.prepare(&r, &v.confirm).await.unwrap();
        assert!(state::rows(&t.s).await.unwrap().is_empty(), "no row");
        let two = second.prepare(&again, &v.confirm).await.unwrap();
        let q = second.s.op().quote(two.clone(), SubmitPath::Gateway).await;
        let op = t.submit(one).await;
        t.by_another_account(&op).await;
        let late = code(second.s.op().submit(two, q.unwrap()).await);
        let what = format!("another process {other_process}, lane {batch}");
        assert_eq!(late, "PreparedStale", "{what}");
        assert_eq!(state::rows(&t.s).await.unwrap().len(), 1, "{what}");
        assert_eq!(t.sends(), 1, "{what}");
        assert_eq!(t.kept("a").await.unwrap().unwrap().built.len(), 1);
    }
    // an earlier attempt that ended since the prepare makes the next one stale; its display detail alone does not, nor a state in
    // which it may land as before: its post that ended meanwhile
    for (before, since, want) in [
        ("sent", "expired", "PreparedStale"),
        ("sent", "sent", "Ok"),
        ("signed", "sent", "Ok"),
    ] {
        let t = T::one().await;
        let r = t.pay("a");
        let op = t.submit(t.both(&r).await.unwrap()).await;
        t.refused(&op, "StaleSendCounter(3, 2)").await;
        t.edit(|v| v["ops"][0]["state"] = json!(before));
        let two = t.both(&r).await.unwrap();
        let q = t.s.op().quote(two.clone(), SubmitPath::Gateway).await;
        t.edit(|v| {
            v["ops"][0]["detail"] = json!("TxFinalFailed");
            v["ops"][0]["state"] = json!(since);
        });
        let late = code(t.s.op().submit(two, q.unwrap()).await);
        assert_eq!(late, want, "{before}, {since}");
    }
    // a record is written over the one that was loaded alone
    let t = T::one().await;
    let seed = t.s.open_seed(&t.seed).unwrap();
    let h = sealer(&seed, ua(BUYER)).unwrap();
    t.review(&t.pay("a")).await.unwrap();
    let load = || Slot::load(Place::State(&t.s, &h), t.name("a"), ("local", TOKEN));
    let ((mut a, r), (mut b, _)) = (load().await.unwrap(), load().await.unwrap());
    let mut r = r.unwrap();
    r.answered = 7;
    a.keep(&r).await.unwrap();
    r.answered = 8;
    assert_eq!(code(b.keep(&r).await), "PreparedStale");
    assert_eq!(t.kept("a").await.unwrap().unwrap().answered, 7);
    a.keep(&r).await.unwrap();
}

/// OPL-0010, 8: of two payments of one reference prepared before either was sent the second is told: by this process or by another on
/// the same store it is stale, and nothing of it is written or sent. Shown the other by name and confirmed it goes through, whatever
/// became of that one since; a word given over one earlier payment is none over two.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_reference_compared_at_submit() {
    for other_process in [false, true] {
        let t = T::one().await;
        let u = t.peer().await;
        let second = if other_process { &u } else { &t };
        let on = |id: &str, salt, batch: &str| ZetherTaxPayment {
            batch: batch.into(),
            ..t.invoiced(id, salt)
        };
        let b = on("b", 7, "1");
        let one = t.both(&on("a", 7, "0")).await.unwrap();
        let two = second.both(&b).await.unwrap();
        let free = second.both(&on("c", 8, "2")).await.unwrap();
        let q = second.s.op().quote(two.clone(), SubmitPath::Gateway).await;
        let op = t.submit(one).await;
        t.by_another_account(&op).await;
        let late = second.s.op().submit(two, q.unwrap()).await;
        assert_eq!(
            code(late),
            "PreparedStale",
            "another process {other_process}"
        );
        assert_eq!(state::rows(&t.s).await.unwrap().len(), 1);
        assert_eq!(t.sends(), 1);
        // another reference
        let free = second.submit(free).await;
        t.by_another_account(&free).await;
        // told and confirmed
        let row = state::row(&t.s, &op).await.unwrap();
        for (i, since) in ["", "landed", "built again", "expired", "pruned"]
            .iter()
            .enumerate()
        {
            state::force(&t.s, &row).await.unwrap();
            let r = on(&format!("b{i}"), 7, &(3 + i).to_string());
            let v = second.review(&r).await.unwrap();
            assert!(of(&v, "warning.paid").unwrap().contains(&op), "{since}");
            let p = second.prepare(&r, &v.confirm).await.unwrap();
            let mut now = row.clone();
            match *since {
                "" => {}
                "pruned" => t.ended_long_ago(&op, "landed").await,
                "built again" => {
                    now.op = "built again".into();
                    state::force(&t.s, &now).await.unwrap();
                }
                end => {
                    now.state = end.into();
                    state::force(&t.s, &now).await.unwrap();
                }
            }
            let sent = second.submit(p).await;
            t.by_another_account(&sent).await;
        }
    }
    // the word is over the names
    let t = T::one().await;
    let op = t.submit(t.both(&t.invoiced("a", 7)).await.unwrap()).await;
    t.by_another_account(&op).await;
    let mut b = t.invoiced("b", 7);
    b.batch = "1".into();
    let one = t.review(&b).await.unwrap();
    let mut other = state::row(&t.s, &op).await.unwrap();
    (other.op, other.payment) = ("another".into(), Some(t.name("another")));
    state::force(&t.s, &other).await.unwrap();
    assert_eq!(
        code(t.prepare(&b, &one.confirm).await),
        "TaxReadUnconfirmed"
    );
    let two = t.review(&b).await.unwrap();
    assert_ne!(one.confirm, two.confirm);
    let said = of(&two, "warning.paid").unwrap();
    assert!(said.contains(&op) && said.contains("another"), "{said}");
    t.prepare(&b, &two.confirm).await.unwrap();
}

/// OPL-0010, 4: a pruned payment answers what its rows answered; a row the chain has not decided is never pruned.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_retry_after_prune() {
    for (end, pruned, want) in [
        ("landed", true, "PaymentLanded"),
        ("consumed", true, "PaymentNonceSpent"),
        ("expired", true, "Ok"),
        ("sent", false, "LaneCommitted"),
        ("imported", false, "LaneCommitted"),
        ("reverted", false, "LaneCommitted"),
    ] {
        let t = T::one().await;
        let r = t.pay("a");
        let op = t.submit(t.both(&r).await.unwrap()).await;
        t.edit(|v| v["ops"][0]["state"] = json!(end));
        assert_eq!(code(t.both(&r).await), want, "{end}, before the prune");
        t.ended_long_ago(&op, end).await;
        assert_eq!(state::row(&t.s, &op).await.is_err(), pruned, "{end}");
        let t = t.restarted().await;
        assert_eq!(code(t.both(&r).await), want, "{end}");
        let mut other = r.clone();
        other.batch = "1".into();
        assert_eq!(code(t.both(&other).await), want, "{end}: another lane");
        // another payment is none of its concern
        assert_ne!(code(t.review(&t.pay("b")).await), "PaymentLanded");
    }
    // of several operations the one that landed wins, whatever the order they are pruned in
    let t = T::one().await;
    let op = t.submit(t.both(&t.pay("a")).await.unwrap()).await;
    let one = state::row(&t.s, &op).await.unwrap();
    for (i, end) in ["expired", "landed", "consumed"].into_iter().enumerate() {
        let mut r = one.clone();
        r.op = format!("op{i}");
        state::force(&t.s, &r).await.unwrap();
        t.ended_long_ago(&r.op, end).await;
    }
    assert_eq!(code(t.review(&t.pay("a")).await), "PaymentLanded");
}

/// OPL-0010, 5: a record that is gone, changed or another payment's binds nothing and frees nothing: the review says it was lost,
/// the operation is waited for on every lane, and once it landed the payment is made.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_lost_record_rows_bind() {
    for how in ["deleted", "changed", "exchanged"] {
        let t = T::one().await;
        let (r, b) = (t.pay("a"), t.pay("b"));
        t.review(&b).await.unwrap();
        let p = t.both(&r).await.unwrap();
        let d = p.id();
        t.submit(p).await;
        assert!(of(&t.review(&r).await.unwrap(), "warning.record").is_none());
        let (a, b) = (t.name("a"), t.name("b"));
        t.edit(|v| {
            let all = v["tax"].as_object_mut().unwrap();
            match how {
                "deleted" => drop(all.remove(&a).unwrap()),
                "changed" => {
                    let s = all[&a]["record"].as_str().unwrap().to_owned();
                    let mut form: Value = serde_json::from_str(&s).unwrap();
                    let ct = form["ct"].as_str().unwrap();
                    let first = if ct.starts_with('A') { "B" } else { "A" };
                    form["ct"] = json!(format!("{first}{}", &ct[1..]));
                    all[&a]["record"] = json!(form.to_string());
                }
                _ => {
                    let (x, y) = (all[&a].clone(), all[&b].clone());
                    (all[&a], all[&b]) = (y, x);
                }
            }
        });
        let v = t.review(&r).await.unwrap();
        assert!(
            of(&v, "warning.record").is_some(),
            "{how}: a lost record is said"
        );
        assert_eq!(code(t.prepare(&r, &v.confirm).await), "LaneCommitted");
        let mut other = r.clone();
        other.batch = "1".into();
        assert_eq!(code(t.both(&other).await), "LaneCommitted", "{how}");
        t.execute(&d);
        assert_eq!(code(t.review(&r).await), "PaymentLanded", "{how}");
        assert_eq!(state::rows(&t.s).await.unwrap().len(), 1);
    }
}

/// OPL-0010, 2 (b): the reference of a payment that may land is fixed: a review that names another writes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_reference_fixed() {
    let t = T::one().await;
    let mut r = t.pay("a");
    r.reference = sealed(ZetherTaxSeal::HandedOver);
    r.reference.pay_no = Some(hex(&[0x9A; 32]));
    // before anything was sent it may still be another
    let mut other = r.clone();
    other.reference.pay_no = Some(hex(&[0x55; 32]));
    t.review(&other).await.unwrap();
    let v = t.review(&r).await.unwrap();
    let op = t.submit(t.prepare(&r, &v.confirm).await.unwrap()).await;
    t.refused(&op, "StaleSendCounter(3, 2)").await;
    let held = state::kept_tax(&t.s, &t.name("a")).await.unwrap();
    let mut without = r.clone();
    without.reference.without = true;
    for bad in [&other, &without] {
        assert_eq!(code(t.review(bad).await), "LaneCommitted");
        assert_eq!(state::kept_tax(&t.s, &t.name("a")).await.unwrap(), held);
    }
    let t = t.restarted().await;
    let again = t.review(&r).await.unwrap();
    assert_eq!(of(&again, "reference.salt"), of(&v, "reference.salt"));
    assert_eq!(code(t.prepare(&r, &again.confirm).await), "Ok");
}

/// OPL-0010, 1: neither the caller's id nor a hash of it stands in the store; the name is the seed's own, the same after a restore.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_name_keyed() {
    let id = "order-7f3a";
    let t = T::one().await;
    let op = t.submit(t.both(&t.pay(id)).await.unwrap()).await;
    let name = t.name(id);
    assert_eq!(state::row(&t.s, &op).await.unwrap().payment, Some(name));
    let name = t.name(id);
    let raw = || {
        let all = t.store.items();
        let all = all
            .values()
            .map(|b| String::from_utf8_lossy(b).into_owned());
        all.collect::<String>()
    };
    let k = hex(&scaas_ua::keccak256(id.as_bytes()))[2..34].to_owned();
    for clear in [id, &k] {
        assert!(!raw().contains(clear), "{clear}");
        state::put_cursor(&t.s, clear, 1).await.unwrap();
        assert!(raw().contains(clear), "control");
        t.edit(|v| v["cursors"] = json!({}));
    }
    t.ended_long_ago(&op, "landed").await;
    assert!(raw().contains(&name) && !raw().contains(id), "the stub");
    assert_eq!(T::one().await.name(id), name, "restored from its words");
    let one = Wallet::generate().unwrap().0;
    let of = |w: &Wallet, id: &str| {
        let h = w.zether_pool_spend([0; 32], [0; 32], [0; 20]).unwrap();
        h.store_name(&[b"payment/", &ua(SELLER)[..], id.as_bytes()].concat())
            .unwrap()
    };
    let digits = |n: [u8; 16]| format!("zether:{}", &hex(&n)[2..]);
    assert_eq!(digits(of(&wallet(), id)), name);
    assert_ne!(digits(of(&one, id)), name, "another seed");
    assert_ne!(t.name("order-7f3b"), name);
    assert_ne!(t.name_to(id, RELAYER), name, "another payee");
}

/// OPL-0010, 4: an item with no room for the payment's row refuses it by name before a proof; nothing gives way and nothing is
/// sent. An item that filled up after the build takes no row either.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_full_store() {
    let t = T::one().await;
    let (a, r) = (t.pay("a"), t.pay("b"));
    let op = t.submit(t.both(&a).await.unwrap()).await;
    t.execute(&state::row(&t.s, &op).await.unwrap().digest);
    let mut r = r;
    r.batch = "1".into();
    let v = t.review(&r).await.unwrap();
    let fill = |left: usize| {
        let len = t.store.items()["sdk.state"].len();
        let key = "x".repeat((16 << 20) - len - left);
        t.edit(|v| v["cursors"] = json!({key: 1}));
    };
    let held = || {
        let v: Value = serde_json::from_slice(&t.store.items()["sdk.state"]).unwrap();
        (v["ops"].clone(), v["tax"].clone(), v["payments"].clone())
    };
    // a stub of an earlier payment, and a row of no payment that is to be written
    t.edit(|v| v["payments"] = json!({"zether:0a": "l"}));
    let mut plain = state::row(&t.s, &op).await.unwrap();
    (plain.op, plain.payment) = ("plain".into(), None);
    plain.calldata = "0".repeat(10_000);
    let before = held();
    fill(10_000);
    assert_eq!(code(t.prepare(&r, &v.confirm).await), "StateFull");
    assert_eq!(code(state::put(&t.s, &plain).await), "StateFull");
    assert_eq!((held(), t.sends()), (before.clone(), 1));
    t.edit(|v| v["cursors"] = json!({}));
    let p = t.prepare(&r, &v.confirm).await.unwrap();
    let q =
        t.s.op()
            .quote(p.clone(), SubmitPath::Gateway)
            .await
            .unwrap();
    fill(10_000);
    let late = t.s.op().submit(p.clone(), q.clone()).await;
    assert_eq!(code(late), "StateFull");
    assert_eq!((held(), t.sends()), (before, 1));
    t.edit(|v| v["cursors"] = json!({}));
    t.s.op().submit(p, q).await.unwrap();
}

/// OPL-0010, 2: a relayer's word that the token refuses the very values, which a new read does not explain, ends nothing: what may
/// land is named, no build beside it, and when it lands the payment is made. Once it cannot land the refused values are not built.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_reported_refusal_ends_nothing() {
    for lands in [true, false] {
        let t = T::one().await;
        let r = t.pay("a");
        let p = t.both(&r).await.unwrap();
        let d = p.id();
        let op = t.submit(p).await;
        let c = t.s.confidential();
        let said = c.zether_tax_review(r.clone(), Some("TaxTermsMismatch()".into()));
        let v = said.await.unwrap();
        assert!(v.changes.is_empty());
        let row = state::row(&t.s, &op).await.unwrap();
        let live = of(&v, "warning.live").unwrap();
        assert!(live.contains(&op) && live.contains(&row.valid_until.to_string()));
        assert_eq!(row.state, "sent");
        let mut other = r.clone();
        other.batch = "1".into();
        for r in [&r, &other] {
            assert_eq!(code(t.prepare(r, &v.confirm).await), "LaneCommitted");
        }
        // another payment to the same payee names it too, once the relayer's own job says it
        t.refused(&op, "TaxTermsMismatch()").await;
        assert!(of(&t.review(&t.pay("b")).await.unwrap(), "warning.live").is_some());
        match lands {
            true => t.execute(&d),
            false => t.past_deadlines(),
        }
        // seen by the prepare, which writes nothing; then by a follow, which does
        for unwritten in [true, false] {
            let want = match (lands, unwritten) {
                (true, _) => "PaymentLanded",
                (false, true) => "LaneCommitted",
                (false, false) => "TaxRefusalStands",
            };
            assert_eq!(code(t.prepare(&r, &v.confirm).await), want);
            t.s.op().state(op.clone()).await.unwrap();
        }
        assert!(of(&t.review(&t.pay("b")).await.unwrap(), "warning.live").is_none());
    }
}

/// OPL-0010, 4: a revert ends the operation and decides nothing of its payment: at any age it is there and binds, the same bytes may
/// land later; past its deadline, or with its nonce spent, it is decided.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_reverted_row_binds() {
    for (then, want, end) in [
        ("lands", "PaymentLanded", "landed"),
        ("spent", "PaymentNonceSpent", "consumed"),
        ("passes", "Ok", "expired"),
    ] {
        let t = T::one().await;
        let r = t.pay("a");
        let p = t.both(&r).await.unwrap();
        let d = p.id();
        let op = t.submit(p).await;
        t.ended_long_ago(&op, "reverted").await;
        let shown = t.s.op().state(op.clone()).await.unwrap();
        assert!(matches!(shown, crate::events::OpState::Reverted { .. }));
        // a revert without a name opens nothing, on its lane or another
        let mut other = r.clone();
        other.batch = "1".into();
        for r in [&r, &other] {
            assert_eq!(code(t.both(r).await), "LaneCommitted");
        }
        // one a relayer refused by name is built again, on its own nonce
        t.refused(&op, "StaleSendCounter(3, 2)").await;
        let again = t.both(&r).await.unwrap();
        assert_eq!(again.t.message["nonce"], json!("0"));
        match then {
            "lands" => t.execute(&d),
            "spent" => t.spend(),
            _ => t.past_deadlines(),
        }
        let mut r = r;
        r.envelope.valid_until += 14_400;
        assert_eq!(code(t.both(&r).await), want, "{then}");
        assert_eq!(state::row(&t.s, &op).await.unwrap().state, end);
    }
}

/// ZTX-0005's refresh rule names its cases, and a revert that says no reason is none: the review after it asks nothing about the
/// seller. The control: a refusal by a name the rule lists makes the one new read.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_bare_revert_reads_nothing() {
    let t = T::one().await;
    let r = t.pay("a");
    let op = t.submit(t.both(&r).await.unwrap()).await;
    t.ended_long_ago(&op, "reverted").await;
    t.forget();
    t.review(&r).await.unwrap();
    assert_eq!((t.about(SELLER), t.about(TAX)), (0, 0), "a bare revert");
    t.refused(&op, "TaxTermsMismatch()").await;
    t.review(&r).await.unwrap();
    assert_eq!(t.asked::<confTaxClassesCall>(), 1, "a refusal by name");
}

/// OPL-0010, 7: what an import brings of a payment, its rows and its stubs without a record: one that landed is made, one that may
/// still land is waited for until the person has it followed and the chain is read, an expiry beside it notwithstanding.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_import_moves_forward() {
    let t = T::one().await;
    let r = t.pay("a");
    let p = t.both(&r).await.unwrap();
    let d = p.id();
    let op = t.submit(p).await;
    let name = t.name("a");
    let brought = |state: &str, stub: Option<&str>| {
        t.edit(|v| {
            v.as_object_mut().unwrap().remove("tax");
            v["ops"][0]["state"] = json!(state);
            v["payments"] = stub.map_or(json!({}), |s| json!({ &name: s }));
        });
    };
    brought("landed", None);
    assert_eq!(code(t.review(&r).await), "PaymentLanded", "a row's landing");
    brought("imported", Some("l"));
    assert_eq!(
        code(t.review(&r).await),
        "PaymentLanded",
        "a stub's landing"
    );
    brought("imported", Some("e"));
    let v = t.review(&r).await.unwrap();
    assert!(
        of(&v, "warning.record").is_some(),
        "an import brings no record"
    );
    assert_eq!(code(t.both(&r).await), "LaneCommitted", "one may land");
    t.execute(&d);
    assert_eq!(code(t.both(&r).await), "LaneCommitted", "not read yet");
    t.s.op().follow_imported(op).await.unwrap();
    assert_eq!(code(t.review(&r).await), "PaymentLanded");
}

/// OPL-0010, 2 (b): a refusal that stands lasts as long as its attempts: once each is decided and none landed the next review reads
/// anew, and the payment is built and lands, across a restart. One that a new read explains stands no longer either.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_standing_refusal_ends() {
    for by_the_job in [true, false] {
        let t = T::one().await;
        let mut r = t.pay("a");
        let op = t.submit(t.both(&r).await.unwrap()).await;
        let mut said = None;
        match by_the_job {
            true => t.refused(&op, "TaxTermsMismatch()").await,
            false => said = Some("TaxTermsMismatch()".to_owned()),
        }
        let c = t.s.confidential();
        let v = c.zether_tax_review(r.clone(), said).await.unwrap();
        assert!(of(&v, "warning.live").is_some());
        t.past_deadlines();
        let t = t.restarted().await;
        r.envelope.valid_until += 14_400;
        assert_eq!(code(t.prepare(&r, &v.confirm).await), "LaneCommitted");
        t.s.op().state(op).await.unwrap();
        assert_eq!(code(t.prepare(&r, &v.confirm).await), "TaxRefusalStands");
        t.forget();
        let v = t.review(&r).await.unwrap();
        assert_eq!(t.asked::<confTaxClassesCall>(), 1, "read anew");
        let p = t.prepare(&r, &v.confirm).await.unwrap();
        t.review(&r).await.unwrap();
        assert_eq!(t.asked::<confTaxClassesCall>(), 1, "once");
        let d = p.id();
        t.submit(p).await;
        t.execute(&d);
        assert_eq!(code(t.review(&r).await), "PaymentLanded");
    }
    // refused twice, by values that did not change and then by one that did
    let t = T::one().await;
    let r = t.pay("a");
    let op = t.submit(t.both(&r).await.unwrap()).await;
    t.refused(&op, "TaxTermsMismatch()").await;
    assert!(of(&t.review(&r).await.unwrap(), "warning.live").is_some());
    let k = t.kept("a").await.unwrap().unwrap();
    t.damage(&t.name("a"), &unanswered(&t, "a", k)).await;
    t.refused(&op, "TaxAccountMismatch(bytes32,bytes32)").await;
    t.all(|c| set_tax_account(c, SELLER, RELAYER2));
    let v = t.review(&r).await.unwrap();
    assert!(!v.changes.is_empty() && of(&v, "warning.live").is_none());
    assert_eq!(code(t.prepare(&r, &v.confirm).await), "Ok");
}

/// The record `k` of the payment `id` with the refusal of its last build not answered yet.
fn unanswered(t: &T, id: &str, mut k: Record) -> Value {
    k.answered = 0;
    let seed = t.s.open_seed(&t.seed).unwrap();
    super::sealed(&sealer(&seed, ua(BUYER)).unwrap(), &t.name(id), &k).unwrap()
}

/// OPL-0010, 2 (c): a balance's nonce spent with no landing in sight does not say that the payment was not made: the same answer at
/// the review and at the prepare, on any lane, from the row and from its stub; never an `Argument`, never a build.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_consumed_two_meanings() {
    let t = T::one().await;
    let r = t.pay("a");
    let v = t.review(&r).await.unwrap();
    let op = t.submit(t.prepare(&r, &v.confirm).await.unwrap()).await;
    t.spend();
    for pruned in [false, true] {
        if pruned {
            t.ended_long_ago(&op, "consumed").await;
            assert!(state::row(&t.s, &op).await.is_err());
        }
        for batch in ["0", "1"] {
            let mut r = r.clone();
            r.batch = batch.into();
            let what = format!("pruned {pruned}, lane {batch}");
            assert_eq!(code(t.review(&r).await), "PaymentNonceSpent", "{what}");
            let p = t.prepare(&r, &v.confirm).await;
            assert_eq!(code(p), "PaymentNonceSpent", "{what}");
        }
        assert_eq!(code(t.both(&t.pay("b")).await), "Ok", "another payment");
    }
}

/// OPL-0010, 1: one id to two payees is two payments, each built and landed; to one payee it is one payment, whatever the token.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_id_is_per_payee() {
    let t = T::one().await;
    t.all(|c| set_tax_account(c, RELAYER, TAX));
    let r = t.pay("1001");
    let p = t.both(&r).await.unwrap();
    let d = p.id();
    let op = t.submit(p).await;
    t.by_another_account(&op).await;
    let mut other = r.clone();
    other.batch = "1".into();
    if let ZetherTaxPay::Amounts { payee, .. } = &mut other.pay {
        *payee = hex(&ua(RELAYER));
    }
    let p = t.both(&other).await.unwrap();
    let e = p.id();
    t.submit(p).await;
    t.execute(&d);
    assert_eq!(code(t.review(&r).await), "PaymentLanded");
    let mut token = r;
    token.token = format!("0x{}", "c2".repeat(20));
    assert_eq!(
        code(t.review(&token).await),
        "PaymentLanded",
        "another token"
    );
    t.execute(&e);
    assert_eq!(code(t.review(&other).await), "PaymentLanded");
}

/// OPL-0010, 1, 2 and 5: one id to one payee is one payment, whatever the token. A record of another token is a lost one: a prepare
/// asks for a review, the review reads anew, writes over it and says so. What was sent on that token answers first.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_record_of_another_token_is_lost() {
    let two = format!("0x{}", "c2".repeat(20));
    for (chain, token) in [("local", two.as_str()), ("far", TOKEN)] {
        another_token_or_chain(chain, token).await;
    }
}

async fn another_token_or_chain(chain: &str, two: &str) {
    let t = T::one().await.and_far().await;
    let slot = |of: &str| hex(&add(&map_slot(&pad(&addr(of)), &be(8)), 1));
    if chain == "local" {
        t.all(|c| twin(c, TOKEN, two, (FACTORY, [slot(TOKEN), slot(two)])));
    }
    let one = t.pay("a");
    let other = ZetherTaxPayment {
        chain: chain.into(),
        token: two.into(),
        ..one.clone()
    };
    // seen on the wrong token, nothing sent
    let v = t.review(&one).await.unwrap();
    assert!(of(&v, "warning.record").is_none());
    assert_eq!(code(t.prepare(&other, &v.confirm).await), CHANGED);
    let v = t.review(&other).await.unwrap();
    assert!(of(&v, "warning.record").is_some());
    t.prepare(&other, &v.confirm).await.unwrap();
    assert!(of(&t.review(&other).await.unwrap(), "warning.record").is_none());
    // the first token again: that one's record is the lost one now
    assert_eq!(code(t.prepare(&one, &v.confirm).await), CHANGED);
    // of two builds prepared before either was sent one is sent
    let late = t.both(&other).await.unwrap();
    let first = t.both(&one).await.unwrap();
    let q = t.s.op().quote(late.clone(), SubmitPath::Gateway).await;
    t.submit(first).await;
    let late = t.s.op().submit(late, q.unwrap()).await;
    assert_eq!(code(late), "PreparedStale");
    assert_eq!(state::rows(&t.s).await.unwrap().len(), 1);
    // what was sent there binds the payment here, its record kept or not, and stays as it was
    let stored = || {
        let mut all = Value::Null;
        t.edit(|v| all = v.clone());
        all
    };
    let held = stored();
    assert_eq!(held["ops"][0]["contract"], TOKEN);
    for tax in [held["tax"].clone(), json!({})] {
        t.edit(|v| v["tax"] = tax.clone());
        assert_eq!(code(t.review(&other).await), "LaneCommitted");
        assert_eq!(code(t.prepare(&other, &v.confirm).await), "LaneCommitted");
        assert_eq!(stored()["tax"], tax);
    }
    t.edit(|v| v["tax"] = held["tax"].clone());
    assert_eq!(code(t.review(&one).await), "Ok", "its own goes on");
    for (state, want) in [
        ("landed", "PaymentLanded"),
        ("consumed", "PaymentNonceSpent"),
        ("expired", "Ok"),
    ] {
        t.edit(|v| (v["tax"], v["ops"][0]["state"]) = (held["tax"].clone(), json!(state)));
        assert_eq!(code(t.review(&other).await), want, "{state}");
    }
}

/// OPL-0010, 3: a prepare writes nothing, whatever it sees of an earlier attempt. One that landed, or whose nonce is spent, refuses
/// it; one that expired frees nothing until a review wrote it down.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_prepare_writes_nothing() {
    for (then, want, after) in [
        ("lives", "Ok", "Ok"),
        ("lands", "PaymentLanded", "PaymentLanded"),
        ("spent", "PaymentNonceSpent", "PaymentNonceSpent"),
        ("passed", "LaneCommitted", "Ok"),
    ] {
        let t = T::one().await;
        let mut r = t.pay("a");
        let op = t.submit(t.both(&r).await.unwrap()).await;
        t.refused(&op, "StaleSendCounter(3, 2)").await;
        r.envelope.valid_until += 14_400;
        let v = t.review(&r).await.unwrap();
        let row = state::row(&t.s, &op).await.unwrap();
        match then {
            "lands" => t.execute(&row.digest),
            "spent" => t.spend(),
            "passed" => t.past_deadlines(),
            _ => (),
        }
        let before = t.store.items().clone();
        assert_eq!(code(t.prepare(&r, &v.confirm).await), want, "{then}");
        if then == "lands" {
            // where no spent nonce of the lane says so too
            let mut other = r.clone();
            other.batch = "1".into();
            let p = t.prepare(&other, &v.confirm).await;
            assert_eq!(code(p), want, "lands: on another lane");
        }
        assert!(t.store.items().clone() == before, "{then}: a prepare wrote");
        assert_eq!(code(t.both(&r).await), after, "{then}");
        let wrote = t.store.items().clone() != before;
        assert_eq!(wrote, then != "lives", "{then}: its review does");
    }
}

/// OPL-0010, 2: of two attempts on one nonce the second landed, which spent the first one's: the prepare after it says that the
/// payment landed, whichever it looks at first and whether a row says so yet.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_second_attempt_landed() {
    for written in [false, true] {
        let t = T::one().await;
        let mut r = t.pay("a");
        let mut ops = vec![];
        for _ in 0..2 {
            let op = t.submit(t.both(&r).await.unwrap()).await;
            t.refused(&op, "StaleSendCounter(3, 2)").await;
            r.envelope.valid_until += 14_400;
            ops.push(op);
        }
        let v = t.review(&r).await.unwrap();
        let row = state::row(&t.s, &ops[1]).await.unwrap();
        t.execute(&row.digest);
        if written {
            let op = t.s.op().state(ops[1].clone()).await.unwrap();
            assert!(matches!(op, OpState::Landed { .. }));
        }
        assert_eq!(
            code(t.prepare(&r, &v.confirm).await),
            "PaymentLanded",
            "{written}"
        );
        assert_eq!(code(t.review(&r).await), "PaymentLanded", "{written}");
    }
}

/// OPL-0010, 2: each attempt is read at a block of its own. The first of two lands between their two looks, so the first was in
/// flight and the second finds its nonce spent: the payment landed all the same, for the prepare and for the review.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_first_attempt_lands_between_the_looks() {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    for fresh in [false, true] {
        let t = T::one().await;
        let mut r = t.pay("a");
        let mut ops = vec![];
        for _ in 0..2 {
            let op = t.submit(t.both(&r).await.unwrap()).await;
            t.refused(&op, "StaleSendCounter(3, 2)").await;
            r.envelope.valid_until += 14_400;
            ops.push(op);
        }
        let v = t.review(&r).await.unwrap();
        let first = state::row(&t.s, &ops[0]).await.unwrap().digest;
        let asked = Arc::new(AtomicUsize::new(0));
        t.all(|c| {
            let (asked, first) = (asked.clone(), first.clone());
            c.lock().unwrap().on_rpc = Some(Arc::new(move |c, r| {
                // the second attempt's look has its block already
                if r["method"] == "eth_getLogs" && asked.fetch_add(1, Relaxed) == 1 {
                    (c.head, c.finalized) = (c.head + 1, c.finalized + 1);
                    c.nonces.insert(TOKEN.into(), 1);
                    let log = fake_chain::executed_log(TOKEN, &first, c.finalized, false);
                    c.logs.push(log);
                }
                None
            }));
        });
        let got = match fresh {
            true => code(t.review(&r).await),
            false => code(t.prepare(&r, &v.confirm).await),
        };
        assert_eq!(got, "PaymentLanded", "review {fresh}");
        assert!(asked.load(Relaxed) > 2, "the first is looked at again");
    }
}

/// OPL-0010, 2: the send writes its row between a review's read of it and the review's own write, which then writes nothing: the
/// landing the review saw is told all the same, and the next one writes it.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_landing_told_while_the_send_writes() {
    let t = T::one().await;
    let r = t.pay("a");
    let op = t.submit(t.both(&r).await.unwrap()).await;
    let digest = state::row(&t.s, &op).await.unwrap().digest;
    t.execute(&digest);
    // the write ahead stands; the send's own write comes at the look's read
    t.edit(|v| v["ops"][0]["state"] = json!("signed"));
    t.all(|c| {
        let store = t.store.clone();
        c.lock().unwrap().on_rpc = Some(Arc::new(move |_, r| {
            if r["method"] == "eth_getLogs" {
                edit(&store, |v| v["ops"][0]["state"] = json!("sent"));
            }
            None
        }));
    });
    assert_eq!(code(t.review(&r).await), "PaymentLanded", "told");
    let row = state::row(&t.s, &op).await.unwrap();
    assert_eq!(row.state, "sent", "the review wrote nothing");
    assert_eq!(code(t.review(&r).await), "PaymentLanded");
    let row = state::row(&t.s, &op).await.unwrap();
    assert_eq!(row.state, "landed", "the next one did");
}

/// OPL-0010, 5: a record that is lost is said so beside an operation it does not hold, one the chain decided too.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_lost_record_is_said() {
    let t = T::one().await;
    let r = t.pay("a");
    t.submit(t.both(&r).await.unwrap()).await;
    t.edit(|v| v["ops"][0]["state"] = json!("expired"));
    assert!(of(&t.review(&r).await.unwrap(), "warning.record").is_none());
    t.edit(|v| v["tax"] = json!({}));
    let v = t.review(&r).await.unwrap();
    assert!(of(&v, "warning.record").is_some());
    assert_eq!(
        code(t.prepare(&r, &v.confirm).await),
        "Ok",
        "it can no longer land"
    );
}

/// ZTX §6.5: another tax account than the seller's last is said with that payment's record lost: its row names both by their keys.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_last_account_from_the_row() {
    for lost in [false, true] {
        let t = T::one().await;
        t.submit(t.both(&t.pay("a")).await.unwrap()).await;
        if lost {
            t.edit(|v| v["tax"] = json!({}));
        }
        let warned = async |id| {
            let v = t.review(&t.pay(id)).await.unwrap();
            of(&v, "warning.taxAccount")
        };
        assert_eq!(warned("b").await, None, "{lost}: the same account");
        t.all(|c| set_tax_account(c, SELLER, RELAYER));
        assert_eq!(warned("c").await, Some(hex(&ua(TAX))), "{lost}");
    }
}

/// ZTX-0005: the last payment is the one read at the newest block, whichever was sent last.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_last_account_by_the_read_block() {
    for lost in [false, true] {
        let t = T::one().await;
        let later = || {
            t.all(|c| {
                let mut c = c.lock().unwrap();
                (c.head, c.finalized) = (c.head + 0x10, c.finalized + 0x10);
            })
        };
        let (a, mut b) = (t.pay("a"), t.pay("b"));
        b.batch = "1".into();
        t.review(&a).await.unwrap();
        later();
        t.all(|c| set_tax_account(c, SELLER, RELAYER));
        let p = t.both(&b).await.unwrap();
        let digest = p.id();
        t.submit(p).await;
        later();
        t.execute(&digest);
        // its kept read stands: the review says that b's account is another, and is what the person confirms
        let v = t.review(&a).await.unwrap();
        assert_eq!(
            of(&v, "warning.taxAccount"),
            Some(hex(&ua(RELAYER))),
            "{lost}"
        );
        t.submit(t.prepare(&a, &v.confirm).await.unwrap()).await;
        if lost {
            t.edit(|v| v["tax"] = json!({}));
        }
        let v = t.review(&t.pay("c")).await.unwrap();
        assert_eq!(of(&v, "warning.taxAccount"), None, "{lost}: that of b");
        t.all(|c| set_tax_account(c, SELLER, TAX));
        let v = t.review(&t.pay("d")).await.unwrap();
        let of_b = Some(hex(&ua(RELAYER)));
        assert_eq!(of(&v, "warning.taxAccount"), of_b, "{lost}");
    }
}

/// ZTX §6.5: a payment built and sent to one tax account keeps it as the last one while a new read of another waits for the person.
#[tokio::test(flavor = "multi_thread")]
async fn ztax_last_account_is_the_one_paid() {
    let t = T::one().await;
    let a = t.pay("a");
    let op = t.submit(t.both(&a).await.unwrap()).await;
    t.refused(&op, "TaxAccountMismatch(bytes32,bytes32)").await;
    t.all(|c| {
        set_tax_account(c, SELLER, RELAYER);
        let mut c = c.lock().unwrap();
        (c.head, c.finalized) = (c.head + 0x10, c.finalized + 0x10);
    });
    let v = t.review(&a).await.unwrap();
    assert!(!v.changes.is_empty(), "read anew, not confirmed");
    let v = t.review(&t.pay("c")).await.unwrap();
    assert_eq!(of(&v, "warning.taxAccount"), Some(hex(&ua(TAX))));
}

/// The longest text in `v`.
pub(in super::super) fn longest(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len(),
        Value::Array(a) => a.iter().map(longest).max().unwrap_or(0),
        Value::Object(o) => o.values().map(longest).max().unwrap_or(0),
        _ => 0,
    }
}

/// OPL-0010, 4: once the chain decided it a row keeps no proof, ciphertext or calldata, and its display and the rule's answers are
/// those of before; one that may land keeps every byte.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_decided_row_is_small() {
    let t = T::one().await;
    let mut r = t.pay("a");
    r.reference.pay_no = Some(hex(&[0x9A; 32]));
    let p = t.both(&r).await.unwrap();
    let d = p.id();
    let op = t.submit(p.clone()).await;
    let row = |state: &str| {
        t.edit(|v| v["ops"][0]["state"] = json!(state));
    };
    let live = state::row(&t.s, &op).await.unwrap();
    let body = t.nodes[0].lock().unwrap().bodies[0].clone();
    fake_chain::holds_what_was_sent(&serde_json::to_value(&live).unwrap(), &body);
    let built = (&p.t.message, &p.t.extra);
    assert!((&live.message, &live.extra) == built, "it may land");
    state::put_cursor(&t.s, "later", 1).await.unwrap();
    assert_eq!(state::row(&t.s, &op).await.unwrap(), live, "it may land");
    t.refused(&op, "TaxTermsMismatch()").await;
    assert!(of(&t.review(&t.pay("b")).await.unwrap(), "warning.live").is_some());
    t.execute(&d);
    assert_eq!(code(t.review(&r).await), "PaymentLanded");
    for state in ["landed", "expired", "consumed"] {
        row(state);
        state::put_cursor(&t.s, "later", 1).await.unwrap();
        let x = state::row(&t.s, &op).await.unwrap();
        let all = serde_json::to_value(&x).unwrap();
        println!(
            "a landed Zether balance row: {} of {} bytes",
            all.to_string().len(),
            serde_json::to_string(&live).unwrap().len()
        );
        assert!(longest(&all) <= 128, "{state}: {}", longest(&all));
        assert_eq!((&x.digest, &x.payment), (&live.digest, &live.payment));
        assert_eq!(term(&x, "payId"), term(&live, "payId"));
        assert_eq!(
            [payee_of(&x), tax_account_of(&x)],
            [SELLER, TAX].map(|a| Some(ua(a)))
        );
        let k = t.kept("a").await.unwrap().unwrap();
        assert_eq!(k.rows(std::slice::from_ref(&x)).len(), 1, "of the record");
    }
}

/// OPL-0010, limit (iv): the guarantee is one store's. Another one restored from the words knows nothing of what the first sent, which
/// the person is told there, and holds its own payments as the first does.
#[tokio::test(flavor = "multi_thread")]
async fn taxpay_guarantee_is_per_store() {
    let t = T::one().await;
    let r = t.pay("a");
    t.submit(t.both(&r).await.unwrap()).await;
    let store = MemoryStore::new();
    let s = open(t.chain_profile.clone(), store.clone()).await;
    let import = ImportWords {
        label: "main".into(),
        words: sec(REPO),
        vault_passphrase: sec(PASS),
    };
    let told = s.vault().import_words(import).await.unwrap();
    assert_eq!(told.warnings, [crate::OTHER_STORE]);
    let held = s.vault().seed(told.id.clone()).await.unwrap();
    assert!(held.warnings.is_empty(), "said once");
    let other = T {
        s,
        seed: told.id,
        nodes: t.nodes.clone(),
        store,
        chain_profile: t.chain_profile.clone(),
    };
    assert!(state::rows(&other.s).await.unwrap().is_empty());
    let r = other.pay("a");
    other.submit(other.both(&r).await.unwrap()).await;
    let mut lane = r.clone();
    lane.batch = "1".into();
    let v = other.review(&lane).await.unwrap();
    let built = other.prepare(&lane, &v.confirm).await;
    assert_eq!(code(built), "LaneCommitted", "its own payment binds");
}

#[path = "zether_audit_tests.rs"]
mod audit;
#[path = "zether_second_tests.rs"]
pub(in crate::confidential) mod second;
#[path = "zether_tax_sent_tests.rs"]
mod sent;
