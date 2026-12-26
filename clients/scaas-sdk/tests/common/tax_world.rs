// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A regulated PQZ token with confidential tax classes on the fake chain (over `pqz_world.rs`): the terms, the assignments and
//! the registry's records a taxed payment is built from. The buyer is `pq_kat`'s key 1, the payee its key 0, the tax account,
//! the relayer and the auditor its keys 2 to 4.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use crate::fake_chain::{fake, serve, twin, uid, Fake};
use crate::pqz_world::*;
use alloy::primitives::{Address, B256, U256};
use alloy::sol_types::{SolCall, SolValue};
use scaas_sdk::confidential::{
    PqzHiddenFee, PqzTaxPay, PqzTaxPayment, PqzTaxReference, PqzTaxReread, PqzTaxSeal,
};
use scaas_sdk::vault::MemoryStore;
use scaas_sdk::{EndpointConfig, Sdk, SdkError};
use scaas_ua::ua_portable::{payment_kem_record_digest, purpose_payment_kem};
use scaas_ua::wallet::{ua_sig, Wallet};
use std::sync::Arc;

alloy::sol! {
    struct TaxTerms { uint8 mode; uint32 taxRateLo; uint64 taxFloor; uint32 taxRateHi; uint64 taxCap; }
    struct ConfTaxClass { uint8 taxClass; TaxTerms terms; TaxTerms pending; uint64 eta; uint64 retiresAt; }
    struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
    function confTaxClasses() external view returns (ConfTaxClass[] memory);
    function confMinAmt() external view returns (uint64, uint64, uint64);
    function confFeeFloors() external view returns (uint32, uint64, uint32, uint64, uint64);
    function taxAccountOf(bytes32 seller) external view returns (bytes32);
    function shieldScale() external view returns (uint256);
    function kindOf(bytes32 ua) external view returns (uint16);
    function pqzKeyOf(bytes32 ua) external view returns (uint64 version, address ptr, bytes32 pqzPopHash, bool proven);
    function pqzScopedKeyOf(bytes32 ua, address scope) external view returns (uint64 version, address ptr, bytes32 pqzPopHash, bool proven);
    function paymentKemLatest(bytes32 ua, uint8 family) external view returns (uint64);
    function paymentKemCount(bytes32 ua, uint8 family) external view returns (uint256);
    function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view returns (KemKey kem, bytes32 kemPkHash, bytes sig);
    function msigStateOf(bytes32 ua) external view returns (uint64, bytes32, bytes32);
    function registrationOf(bytes32 ua) external view returns (uint16 kind, bytes keyData);
}

pub const MSIG: u16 = 0x0120;
/// The block gas limit under which any payment here fits.
pub const HIGH: u64 = 1_000_000_000;

pub fn wallet() -> Wallet {
    Wallet::from_mnemonic(PQ_KAT, "").unwrap()
}

/// The UA of `pq_kat`'s key `index`.
pub fn ua(index: u32) -> W {
    wallet().ua_key(KIND, 0, index).unwrap().ua().unwrap()
}

/// `call` to `to` answers `ret` from now on.
pub fn answer<C: SolCall>(c: &Fake, to: &str, call: C, ret: Vec<u8>) {
    let data = hx(&call.abi_encode());
    let mut c = c.lock().unwrap();
    c.answers.retain(|(t, d, _)| !(t == to && *d == data));
    c.answers.push((to.into(), data, hx(&ret)));
}

/// `call` to `to` answers nothing from now on.
pub fn forget<C: SolCall>(c: &Fake, to: &str, call: C) {
    let data = hx(&call.abi_encode());
    let mut c = c.lock().unwrap();
    c.answers.retain(|(t, d, _)| !(t == to && *d == data));
    c.answers.push((to.into(), data, "0x".into()));
}

fn w20(b: u8) -> Address {
    Address::from([b; 20])
}

pub fn terms(lo: u32, floor: u64, hi: u32, cap: u64) -> TaxTerms {
    TaxTerms {
        // PTX-0003's table: T1 one exact rate, T3 a floor alone, T2 the rest
        mode: match (lo == hi && cap == 0, floor) {
            (true, 0) => 1,
            (_, 0) => 2,
            _ => 3,
        },
        taxRateLo: lo,
        taxFloor: floor,
        taxRateHi: hi,
        taxCap: cap,
    }
}

/// The token's classes: `(id, terms, retired)`.
pub fn set_classes(c: &Fake, classes: &[(u8, TaxTerms, bool)]) {
    let v: Vec<ConfTaxClass> = classes
        .iter()
        .map(|(id, t, retired)| ConfTaxClass {
            taxClass: *id,
            terms: t.clone(),
            pending: terms(0, 0, 0, 0),
            eta: 0,
            retiresAt: u64::from(*retired),
        })
        .collect();
    answer(c, TOKEN, confTaxClassesCall {}, v.abi_encode());
}

/// The registry holds `pqz_key(0, key)` as `who`'s key of `version`, the UA of kind `kind`.
pub fn set_party(c: &Fake, who: &W, kind: u16, key: u32, version: u64) {
    let (u, ptr) = (B256::from(*who), 0x90 + key as u8 + 0x10 * version as u8);
    answer(
        c,
        REGISTRY,
        kindOfCall { ua: u },
        u32::from(kind).abi_encode(),
    );
    let r = (version, w20(ptr), B256::ZERO, true).abi_encode();
    answer(c, REGISTRY, pqzKeyOfCall { ua: u }, r);
    let pk = wallet().pqz_key(0, key).unwrap().pk();
    let code = hx(&[&[0u8][..], &pk[..]].concat());
    c.lock().unwrap().code.insert(hx(&[ptr; 20]), code);
}

/// The token's own scope holds, proven, the key [`set_party`] gave `who`.
pub fn set_scoped(c: &Fake, who: &W, key: u32) {
    let call = pqzScopedKeyOfCall {
        ua: B256::from(*who),
        scope: TOKEN.parse().unwrap(),
    };
    let r = (1u64, w20(0xa0 + key as u8), B256::ZERO, true).abi_encode();
    answer(c, REGISTRY, call, r);
}

pub fn set_tax_account(c: &Fake, seller: &W, account: &W) {
    let seller = B256::from(*seller);
    let r = B256::from(*account).abi_encode();
    answer(c, TOKEN, taxAccountOfCall { seller }, r);
}

/// The auditor `who` of epoch 1, in mode `mode` (0: none), of a token created with bit 32.
pub fn set_auditor(c: &Fake, who: &W, mode: u8) {
    // slot 0: `auditorMode` at byte 21, the four bytes of `auditorEpoch` from byte 26, `auditorList` at byte 30
    let mut w = slot0(c);
    w[32 - 21 - 1] = mode;
    w[32 - 26 - 1] = u8::from(mode != 0);
    w[32 - 30 - 1] = u8::from(mode != 0);
    put(c, TOKEN, &root(), &w);
    put(c, TOKEN, &add(&root(), 7), who);
}

pub fn slot0(c: &Fake) -> W {
    let k = (TOKEN.to_string(), hx(&root()));
    let c = c.lock().unwrap();
    c.storage
        .get(&k)
        .map_or([0; 32], |s| unhex(s).try_into().unwrap())
}

/// The KEM key pair of version `v` of `who`'s payment records, held by `pq_kat`'s wallet, as an ABI key.
fn kem(who: &W, v: u64) -> (Vec<u8>, KemKey) {
    let w = wallet();
    let pk = w.payment_kem_key(*who, 2, v).unwrap().kem_pk();
    let k = KemKey {
        scheme: pk[0],
        mlkemEk: pk[1..1569].to_vec().into(),
        x25519: B256::from_slice(&pk[1569..]),
    };
    (pk, k)
}

/// `who` (`pq_kat`'s key `index`) published payment KEM records 1 to `latest`, each signed by its key.
pub fn publish_kem(c: &Fake, index: u32, latest: u64) {
    let w = wallet();
    let (who, key) = (ua(index), w.ua_key(KIND, 0, index).unwrap());
    for v in 1..=latest {
        let d = payment_kem_record_digest(&who, 2, v, &kem(&who, v).0).unwrap();
        let sig = ua_sig(&key, None, &purpose_payment_kem(), &d).unwrap();
        set_kem(c, &who, v, sig.signature);
    }
    let (u, family) = (B256::from(who), 2);
    let count = U256::from(latest).abi_encode();
    answer(c, REGISTRY, paymentKemCountCall { ua: u, family }, count);
    let v = latest.abi_encode();
    answer(c, REGISTRY, paymentKemLatestCall { ua: u, family }, v);
    register(c, &who, KIND, key.key_data());
}

pub fn set_kem(c: &Fake, who: &W, version: u64, sig: Vec<u8>) {
    let call = paymentKemAtCall {
        ua: B256::from(*who),
        family: 2,
        version,
    };
    let (pk, key) = kem(who, version);
    let r = (
        key,
        B256::from(scaas_ua::keccak256(&pk)),
        alloy::primitives::Bytes::from(sig),
    );
    answer(c, REGISTRY, call, r.abi_encode_params());
}

pub fn kem_pk(who: &W, version: u64) -> Vec<u8> {
    kem(who, version).0
}

pub fn register(c: &Fake, who: &W, kind: u16, key_data: Vec<u8>) {
    let call = registrationOfCall {
        ua: B256::from(*who),
    };
    let r = (kind, alloy::primitives::Bytes::from(key_data)).abi_encode_params();
    answer(c, REGISTRY, call, r);
}

/// The whole state of the token, its holders and its parties on `c`: class 1 exactly 10 %, no least amount, no fee floor, no
/// auditor, a scale of 1.
pub fn tax_state(c: &Fake) {
    pqz_state(c, &ua(0), &row("A v1"));
    pqz_state(c, &ua(1), &row("B:"));
    // the factory's record names the regulated PQZ kind
    let k = {
        let c = c.lock().unwrap();
        let mut f = c.storage.keys().filter(|k| k.0 == FACTORY);
        f.next().unwrap().1.clone()
    };
    let mut rec = [0u8; 32];
    (rec[29], rec[31]) = (12, 1);
    put(c, FACTORY, &unhex(&k).try_into().unwrap(), &rec);
    {
        let mut c = c.lock().unwrap();
        c.timestamp = now();
        c.block_gas_limit = HIGH;
        c.domains
            .insert(TOKEN.into(), ("SCaaS PqzToken".into(), uid()));
    }
    set_classes(c, &[(1, terms(100_000, 0, 100_000, 0), false)]);
    answer(c, TOKEN, confMinAmtCall {}, (0u64, 0u64, 0u64).abi_encode());
    let floors = (0u32, 0u64, 0u32, 0u64, 0u64).abi_encode();
    answer(c, TOKEN, confFeeFloorsCall {}, floors);
    answer(c, TOKEN, shieldScaleCall {}, U256::from(1).abi_encode());
    set_tax_account(c, &ua(0), &ua(2));
    for i in [0, 2, 3, 4] {
        set_party(c, &ua(i), KIND, i, 1);
    }
}

/// A second token beside [`TOKEN`], of the same terms and balances.
#[allow(dead_code)] // not every suite of this world
pub fn second_token(w: &World) -> String {
    let two = format!("0x{}", "c2".repeat(20));
    w.all(|c| {
        let slot = |of: &str| {
            let mut a = [0u8; 32];
            a[12..].copy_from_slice(&unhex(of));
            hx(&add(&map(&a, &be(8)), 1))
        };
        twin(c, TOKEN, &two, (FACTORY, [slot(TOKEN), slot(&two)]))
    });
    two
}

pub struct World {
    pub s: Arc<Sdk>,
    pub seed: String,
    pub nodes: Vec<Fake>,
    pub store: Arc<MemoryStore>,
}

impl World {
    /// The same change on every node.
    pub fn all(&self, f: impl Fn(&Fake)) {
        self.nodes.iter().for_each(f);
    }

    /// How many `call`s the nodes were asked, whatever its arguments.
    pub fn asked<C: SolCall>(&self) -> usize {
        self.args::<C>().len()
    }

    /// The arguments' bytes of every `call` the nodes were asked, in order, node by node.
    pub fn args<C: SolCall>(&self) -> Vec<String> {
        let sel = hx(&C::SELECTOR);
        let one = |c: &Fake| {
            let of = |r: &serde_json::Value| {
                let p = &r["params"][0];
                let d = p["input"].as_str().or(p["data"].as_str())?;
                (r["method"] == "eth_call").then(|| d.strip_prefix(&sel).map(str::to_string))?
            };
            log(c).iter().filter_map(of).collect::<Vec<_>>()
        };
        self.nodes.iter().flat_map(one).collect()
    }

    /// A whole new read of the payment `id` to the seller, or that of the relayer `fee_payee` alone.
    pub async fn reread(
        &self,
        id: &str,
        fee_payee: Option<String>,
    ) -> Result<PqzTaxReread, SdkError> {
        let (by, to) = (self.pay(id).signer, hx(&ua(0)));
        let c = self.s.confidential();
        c.pqz_tax_reread(by, id.into(), to, fee_payee).await
    }

    pub async fn confirm(&self, id: &str, word: String) -> Result<(), SdkError> {
        let (by, to) = (self.pay(id).signer, hx(&ua(0)));
        self.s
            .confidential()
            .pqz_tax_confirm(by, id.into(), to, word)
            .await
    }

    pub fn pay(&self, id: &str) -> PqzTaxPayment {
        payment(&self.seed, id)
    }
}

/// `n` nodes of one chain, each its own fake, as `class`.
pub async fn world(n: usize, class: scaas_rpc::Class, policy: scaas_rpc::Policy) -> World {
    world_with(n, class, policy, |_| ()).await
}

/// [`world`] on a chain profile changed by `f`.
pub async fn world_with(
    n: usize,
    class: scaas_rpc::Class,
    policy: scaas_rpc::Policy,
    f: impl FnOnce(&mut scaas_sdk::ChainProfile),
) -> World {
    let mut nodes = vec![];
    let mut rpc: Vec<EndpointConfig> = vec![];
    // one chain: a block hash has one time, whatever second each node is made in
    let at = now();
    for _ in 0..n {
        let c = fake();
        tax_state(&c);
        c.lock().unwrap().timestamp = at;
        let mut e = endpoint(&serve(c.clone()).await);
        e.class = class;
        rpc.push(e);
        nodes.push(c);
    }
    let mut p = chain_profile(rpc);
    p.rpc_policy = policy;
    p.gateways = vec![endpoint(&serve(nodes[0].clone()).await)];
    p.gas.base = vec![tx_row()];
    f(&mut p);
    let (s, seed, store) = sdk_with(p).await;
    World {
        s,
        seed,
        nodes,
        store,
    }
}

/// A transaction's own gas.
pub fn tx_row() -> scaas_sdk::GasBase {
    scaas_sdk::GasBase {
        variant: None,
        per_item_also: None,
        entry: "transaction".into(),
        kind: "evm".into(),
        fresh: false,
        gas: 21_000,
        per_byte: Some(scaas_sdk::GasPerByte {
            input: "calldata".into(),
            gas: 64,
        }),
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
        regular: None,
    }
}

pub fn verify_row(signer: u16) -> scaas_sdk::GasVerify {
    scaas_sdk::GasVerify {
        line: Default::default(),
        signer,
        gas: 0,
        sig_bytes: 0,
        margin: 0,
        per_item: None,
    }
}

pub async fn one_node() -> World {
    world(1, scaas_rpc::Class::Named, scaas_rpc::Policy::Failover).await
}

/// [`one_node`] with a second chain "far" whose contracts are those of the first.
#[allow(dead_code)] // the taxed payments' suite only
pub async fn two_chains() -> World {
    let mut p = None;
    let named = scaas_rpc::Class::Named;
    let w = world_with(1, named, scaas_rpc::Policy::Failover, |x| {
        p = Some(x.clone())
    })
    .await;
    let p = p.unwrap();
    let c = fake();
    tax_state(&c);
    let mut far = p.clone();
    (far.key, far.chain_uid) = ("far".into(), crate::fake_chain::elsewhere(&c));
    far.rpc = vec![endpoint(&serve(c.clone()).await)];
    far.gateways = vec![endpoint(&serve(c).await)];
    let (s, seed, store) = sdk_on(vec![p, far]).await;
    World {
        s,
        seed,
        store,
        ..w
    }
}

/// 100 net and 10 tax to key 0 in class 1, no fee.
pub fn payment(seed: &str, id: &str) -> PqzTaxPayment {
    PqzTaxPayment {
        signer: signer(seed, 1),
        chain: "local".into(),
        token: TOKEN.into(),
        batch: "0".into(),
        key_version: 0,
        payment: id.into(),
        pay: PqzTaxPay::Amounts {
            payee: hx(&ua(0)),
            net: "100".into(),
            tax: "10".into(),
            class: 1,
        },
        hidden_fee: None,
        audited: false,
        reference: PqzTaxReference::default(),
        valid_until_block: 1000,
        envelope: env(),
        read_with: vec![],
        read_agreed: false,
        paid_confirmed: vec![],
    }
}

pub fn fee(index: u32, amount: &str) -> Option<PqzHiddenFee> {
    Some(PqzHiddenFee {
        payee: hx(&ua(index)),
        amount: amount.into(),
    })
}

pub fn sealed(seal: PqzTaxSeal) -> PqzTaxReference {
    PqzTaxReference {
        seal,
        ..Default::default()
    }
}

/// The review's value `k` of `p`.
pub fn shown(p: &scaas_sdk::op::Prepared, k: &str) -> Option<String> {
    let r = p.review();
    r.iter().find(|f| f.name == k).map(|f| f.value.clone())
}
