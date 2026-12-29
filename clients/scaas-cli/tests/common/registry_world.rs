// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The UA registry of a [`World`]'s fake chain, as far as a registration and a pool receive read it: what it stores changes by
//! the transactions sent to it, or as a test says. The seed's UA of one kind is its only one. UNAUDITED.
use super::zether_world::{add, be, hex, map_slot, put, unhex};
use super::*;
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

pub const P256: u16 = 0x0101;
pub const ED25519: u16 = 0x0102;
pub const MLDSA65: u16 = 0x0131;

/// What becomes of a transaction sent to the registry.
#[derive(Clone, Copy, PartialEq)]
pub enum Fate {
    /// its record is there
    Lands,
    /// final and failed, its record absent
    Reverts,
    /// final and failed, its record there: another sender landed it
    RevertsThere,
    /// in flight
    Waits,
}

pub struct Registry {
    pub registered: bool,
    /// the payment KEM versions published, `(family, version)`
    pub kem: BTreeSet<(u64, u64)>,
    /// `paymentKemFamilies()`
    pub families: u64,
    /// the parts of the expanded key stored
    pub cached: BTreeSet<u64>,
    /// a chat KEM key committed by its hash, and whether it is stored
    pub committed: bool,
    pub filled: bool,
    pub fate: Fate,
    /// the entry whose call reverts, from its `n`th call on
    pub refuse: Option<(&'static str, usize)>,
    /// the reads of the fees fail once a write was called
    pub fees_fail_after_a_write: bool,
    /// the reads of the fees fail
    pub fees_fail: bool,
    /// a read of the registration's record fails: the next endpoint is asked
    pub record_unread: bool,
    /// how often each write was called or estimated, by its entry
    pub called: std::collections::BTreeMap<&'static str, usize>,
    /// the entries sent, in their order, and each transaction
    pub sent: Vec<(&'static str, String)>,
}

fn select(sig: &str) -> String {
    hex(&scaas_ua::keccak256(sig.as_bytes()))[..10].into()
}

/// The calls of the writes a registration can hold, by their selector; the registration itself is any other one.
fn entry_of(data: &str) -> &'static str {
    use std::sync::OnceLock;
    static OF: OnceLock<Vec<(String, &'static str)>> = OnceLock::new();
    let of = OF.get_or_init(|| {
        let z = hex(&[0; 32]);
        let kem = json!({"scheme": 1, "mlkemEk": hex(&[0; 1568]), "x25519": z});
        let sig = json!({"keyData": "0x", "signature": "0x", "members": []});
        let all = [
            ("setKemKey", json!({"ua": z, "version": 0, "kem": kem, "sig": sig})),
            ("setPaymentKemKey", json!({"ua": z, "family": 1, "version": "1", "kem": kem, "sig": sig})),
            ("cacheExpandedKey", json!({"kind": MLDSA65, "pk": hex(&[0; 1952]), "part": 0})),
            ("storePqzPop", json!({"ua": z, "version": 0, "pqzPop": "0x"})),
            ("setPaymentRequest", json!({"ua": z, "family": 1, "chainUid": z, "token": TOKEN, "seq": 0, "kemVersion": "1",
                "kemPkHash": z, "k": 1, "aK": hex(&[0; 48]), "sig": sig})),
        ];
        all.map(|(e, a)| {
            let call = scaas_ua::wallet::entries::registry_call(e, &a);
            (hex(&call.unwrap_or_else(|x| panic!("{e}: {x:?}"))[..4]), e)
        })
        .to_vec()
    });
    let of = of.iter().find(|(s, _)| data.starts_with(s.as_str()));
    of.map_or("register", |(_, e)| e)
}

/// Word `i` of the call `data` as a small number.
fn arg(data: &str, i: usize) -> u64 {
    let at = 10 + 64 * i;
    u64::from_str_radix(&data[at + 48..at + 64], 16).unwrap()
}

/// The call a raw EIP-1559 transaction carries to the registry: its value is 0, its data a long string.
fn call_of(raw: &str) -> String {
    let to = &World::REGISTRY[2..];
    let at = raw.find(to).unwrap() + to.len();
    let head = u8::from_str_radix(&raw[at + 2..at + 4], 16).unwrap();
    let from = at + 4 + 2 * usize::from(head - 0xb7);
    let len = usize::from_str_radix(&raw[at + 4..from], 16).unwrap();
    format!("0x{}", &raw[from..from + 2 * len])
}

pub fn wallet() -> scaas_ua::wallet::Wallet {
    scaas_ua::wallet::Wallet::from_mnemonic(WORDS, "").unwrap()
}

impl Registry {
    /// The call `data` answered from what is stored; `None`: not one of its views.
    fn view(&self, data: &str) -> Option<String> {
        let w = |n: u64| format!("{n:064x}");
        let of = |sig: &str| data.starts_with(&select(sig));
        let words = |n: &[u64]| n.iter().map(|n| w(*n)).collect::<String>();
        let one = |b: bool| w(u64::from(b));
        let out = if of("isRegistered(bytes32)") {
            one(self.registered)
        } else if of("paymentKemFamilies()") {
            w(self.families)
        } else if of("paymentKemAt(bytes32,uint8,uint64)") {
            let there = self.kem.contains(&(arg(data, 1), arg(data, 2)));
            words(&[96, 0, 224, u64::from(there), 96, 0, 0, 0])
        } else if of("expandedKeyOf(bytes32)") {
            words(&[0, 1, 2].map(|p| u64::from(self.cached.contains(&p))))
        } else if of("registrationOf(bytes32)") {
            words(&[0, 0xa0, 0xa0, 0, 0, 0, 0, 0, u64::from(self.committed)])
        } else if of("kemKeyAt(bytes32,uint64)") {
            words(&[0x40, 0xc0, u64::from(self.filled), 0x60, 0, 0, 0])
        } else if of("paymentRequestCount(bytes32,uint8,address)") {
            w(0)
        } else {
            return None;
        };
        Some(format!("0x{out}"))
    }

    fn land(&mut self, entry: &str, data: &str) {
        match entry {
            "setPaymentKemKey" => {
                self.kem.insert((arg(data, 1), arg(data, 2)));
            }
            "setKemKey" => self.filled = true,
            "cacheExpandedKey" => {
                self.cached.insert(arg(data, 2));
            }
            "register" => {
                self.registered = true;
                // each family's public key names itself in the attributes
                for f in [1u8, 2] {
                    let k = wallet().payment_kem_key(ua(ED25519), f, 1).unwrap();
                    if data.contains(&hex(&k.kem_pk()[1..1569])[2..]) {
                        self.kem.insert((f.into(), 1));
                    }
                }
            }
            _ => (),
        }
    }
}

pub fn ua(kind: u16) -> [u8; 32] {
    wallet().ua_key(kind, 0, 0).unwrap().ua().unwrap()
}

/// The signature the UA of `kind` makes of its payment KEM record of `family`, version 1, as it goes in a call (no `0x`): an
/// Ed25519 one is the same at every signing.
pub fn record_signature(kind: u16, family: u8) -> String {
    let w = wallet();
    let own = w.payment_kem_key(ua(kind), family, 1).unwrap();
    let shown = scaas_ua::wallet::KemVersionShown {
        family,
        version: 1,
        kem_pk_hash: own.kem_pk_hash(),
        custody_terms: false,
    };
    let key = w.ua_key(kind, 0, 0).unwrap();
    hex(&key.sign_payment_kem_record(&own, &shown).unwrap())[2..].into()
}

/// The words the finalized storage reads of a receive take from `r`: the UA of [`P256`] with its versions of each family in the
/// order of their numbers.
fn store(c: &mut fake_chain::Chain, r: &Registry) {
    let ua = ua(P256);
    let reg = |c: &mut fake_chain::Chain, slot: [u8; 32], w: [u8; 32]| {
        c.storage
            .insert((World::REGISTRY.into(), hex(&slot)), hex(&w));
    };
    reg(c, map_slot(&ua, &be(0)), be(P256.into()));
    for family in [1u8, 2] {
        let of = |base: u64| map_slot(&be(family.into()), &map_slot(&ua, &be(base)));
        let (list, hash) = (of(29), of(28));
        let here = |(f, _): &&(u64, u64)| *f == u64::from(family);
        let versions: Vec<u64> = r.kem.iter().filter(here).map(|k| k.1).collect();
        reg(c, list, be(versions.len() as u64));
        for (i, v) in versions.iter().enumerate() {
            reg(c, add(&scaas_ua::keccak256(&list), i as u64), be(*v));
            let own = wallet().payment_kem_key(ua, family, *v).unwrap();
            reg(c, map_slot(&be(*v), &hash), own.kem_pk_hash());
        }
    }
}

/// The registry on `w`'s chain: the UA not registered, both payment KEM families listed, every transaction landing.
pub fn registry(w: &World) -> Arc<Mutex<Registry>> {
    let r = Arc::new(Mutex::new(Registry {
        registered: false,
        kem: BTreeSet::new(),
        families: 0b110,
        cached: BTreeSet::new(),
        committed: false,
        filled: false,
        fate: Fate::Lands,
        refuse: None,
        fees_fail_after_a_write: false,
        fees_fail: false,
        record_unread: false,
        called: Default::default(),
        sent: vec![],
    }));
    let me = r.clone();
    let mut c = w.chain.lock().unwrap();
    c.block_gas_limit = 200_000_000;
    c.native_balance = u64::MAX / 2;
    c.on_rpc = Some(Arc::new(move |c, q| {
        let mut r = me.lock().unwrap();
        let fails = |m: &str| Some(json!({"error": {"code": -32000, "message": m}}));
        match q["method"].as_str()? {
            "eth_feeHistory" | "eth_gasPrice" | "eth_maxPriorityFeePerGas"
                if r.fees_fail || (r.fees_fail_after_a_write && !r.called.is_empty()) =>
            {
                fails("no fees")
            }
            "eth_call" | "eth_estimateGas"
                if q["params"][0]["to"]
                    .as_str()?
                    .eq_ignore_ascii_case(World::REGISTRY) =>
            {
                let p = &q["params"][0];
                let data = p["input"].as_str().or(p["data"].as_str())?.to_string();
                // what a test put on the chain for one UA alone stands
                let named = |(t, d, _): &(String, String, String)| {
                    t == World::REGISTRY && d.len() > 10 && data.starts_with(d.as_str())
                };
                if c.answers.iter().any(named) {
                    return None;
                }
                if r.record_unread
                    && !r.sent.is_empty()
                    && data.starts_with(&select("isRegistered(bytes32)"))
                {
                    return fails("down");
                }
                if let Some(out) = r.view(&data) {
                    return Some(json!({"result": out}));
                }
                // no other view of the registry takes so much
                if data.len() < 1_000 {
                    return None;
                }
                let e = entry_of(&data);
                let n = r.called.entry(e).or_default();
                *n += 1;
                let n = *n;
                match r.refuse {
                    Some((of, from)) if of == e && n >= from => {
                        Some(json!({"error": {"code": 3, "message": "execution reverted",
                        "data": select("PaymentKemFamily(uint8)")}}))
                    }
                    _ => None,
                }
            }
            "eth_sendRawTransaction" => {
                let raw = q["params"][0].as_str()?.to_string();
                // another contract's: the chain's own
                if !raw.contains(&World::REGISTRY[2..]) {
                    return None;
                }
                let data = call_of(&raw);
                let e = entry_of(&data);
                r.sent.push((e, raw.clone()));
                if matches!(r.fate, Fate::Lands | Fate::RevertsThere) {
                    r.land(e, &data);
                    store(c, &r);
                }
                if matches!(r.fate, Fate::Reverts | Fate::RevertsThere) {
                    c.receipts
                        .insert(hex(&scaas_ua::keccak256(&unhex(&raw))), false);
                }
                None
            }
            _ => None,
        }
    }));
    drop(c);
    r
}

/// [`receiver_of`] the Zether pool's family.
pub fn receiver(w: &World, r: &Mutex<Registry>, versions: &[u64], request: Option<u64>) {
    receiver_of(w, r, 1, versions, request);
}

/// The registry now holds the UA of [`P256`] with its payment KEM `versions` of `family`, and `request` as the version of the last of
/// [`TOKEN`]'s published requests, one in all.
pub fn receiver_of(
    w: &World,
    r: &Mutex<Registry>,
    family: u64,
    versions: &[u64],
    request: Option<u64>,
) {
    let mut r = r.lock().unwrap();
    r.registered = true;
    r.kem = versions.iter().map(|v| (family, *v)).collect();
    store(&mut w.chain.lock().unwrap(), &r);
    if let Some(v) = request {
        let mut token = [0; 32];
        token[12..].copy_from_slice(&unhex(TOKEN));
        let of = map_slot(&be(family), &map_slot(&ua(P256), &be(30)));
        let list = map_slot(&token, &of);
        put(&w.chain, World::REGISTRY, &list, &be(1));
        put(
            &w.chain,
            World::REGISTRY,
            &scaas_ua::keccak256(&list),
            &be(v),
        );
    }
}
