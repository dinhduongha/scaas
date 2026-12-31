// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 4: the pool's reads and their request trace (ZAP-0056), on the fake chain of
//! `tests/common/fake_chain.rs` loaded with `smartcontracts/vectors/zether-pool/state.json`'s raw words (L3 Task 20,
//! forge's pool histories): the token's factory record and clone code beside them, a second page set served above the
//! final block where a test needs a head, and the lying modes (a leaf altered, a root withheld, two nodes that disagree).
//! Every expected slot is computed here from `test/v2/layout/namespaces.json`, not from the SDK's table. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
#[allow(clippy::duplicate_mod)]
#[path = "../../tests/common/fake_chain.rs"]
pub(crate) mod fake_chain;

use super::*;
use crate::vault::MemoryStore;
use crate::{ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, SdkConfig};
use fake_chain::{checkpoints, fake, hash_of, Fake, CHAIN_ID};
pub(crate) use fake_chain::{number_of_hash, serve};
use scaas_ua::factory::{clone_runtime, ChainEnv};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

pub(crate) const FACTORY: &str = "0x5ca00000000000000000000000000000000000f0";
pub(crate) const REGISTRY: &str = "0x5ca00000000000000000000000000000000000e0";
const IMPL: &str = "0x5ca00000000000000000000000000000000000d0";
pub(crate) const FINAL: u64 = 0x1c;
pub(crate) const HEAD: u64 = 0x20;

pub(crate) fn read_json(path: &str) -> Value {
    let p = format!("{}/../../smartcontracts/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

fn state() -> &'static Value {
    static S: OnceLock<Value> = OnceLock::new();
    S.get_or_init(|| read_json("vectors/zether-pool/state.json"))
}

pub(crate) fn history(name: &str) -> &'static Value {
    state()["histories"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["name"] == name)
        .unwrap()
}

pub(crate) fn hx(b: &[u8]) -> String {
    crate::text::hex(b)
}

pub(crate) fn w32(s: &str) -> W {
    crate::text::unhex(s).unwrap().try_into().unwrap()
}

/// A page set's words and code, keys and values lower case.
type Words = HashMap<String, String>;

fn set(h: &Value, name: &str) -> (Words, Words) {
    let s = h["pageSets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == name)
        .unwrap();
    let map = |k: &str| {
        s[k].as_array()
            .unwrap()
            .iter()
            .map(|p| {
                (
                    p[0].as_str().unwrap().to_ascii_lowercase(),
                    p[1].as_str().unwrap().to_ascii_lowercase(),
                )
            })
            .collect::<Words>()
    };
    (map("words"), map("code"))
}

// --- the layout, from the pin (namespaces.json), independent of the SDK's table ---

fn pin() -> &'static Value {
    static S: OnceLock<Value> = OnceLock::new();
    S.get_or_init(|| read_json("evm/test/v2/layout/namespaces.json")["zetherPool"].clone())
}

pub(crate) fn pin_row(label: &str) -> (u64, u64, u64, u64) {
    let p = pin();
    let i = p["labels"]
        .as_array()
        .unwrap()
        .iter()
        .position(|l| l == label)
        .unwrap_or_else(|| panic!("{label} not in the pin"));
    let at = |k: &str| p[k][i].as_u64().unwrap();
    (at("slots"), at("inner"), at("bytes"), at("widths"))
}

pub(crate) fn pin_slot(label: &str) -> W {
    add(&w32(pin()["root"].as_str().unwrap()), pin_row(label).0)
}

pub(crate) fn keyed(label: &str, key: &W) -> W {
    let base = pin_slot(label);
    add(
        &scaas_ua::keccak256(&[&key[..], &base[..]].concat()),
        pin_row(label).1,
    )
}

fn idx(i: u64) -> W {
    be(i)
}

/// The slots of a final read's deposit records from position `d0` and spend records from `s0` over the page set's
/// `words` (the label list's and the spend list's lengths, every record's words), computed from the pin.
fn record_slots(words: &Words, d0: u64, s0: u64) -> BTreeSet<String> {
    let get = |slot: &W| words.get(&hx(slot)).map_or([0; 32], |w| w32(w));
    let mut s = BTreeSet::new();
    // `scaas.zether`'s slots by number (`namespaces.json`): 0 modes, 5 auditorKey, 6 psid, 9 entries, 10 entryPtrs,
    // 11 memos, 16 auditorKeys, 17 entryAuditorMeta (its low four bytes the epoch),
    // 20 listedAuditors (`key` at inner 1), 24 entryAuditorUA, 26 entrySecondAuditor, 27 entrySecondAuditorMeta
    let z = |n: u64| add(&zether_prover::state::ROOT, n);
    let zat = |n: u64, k: &W| scaas_ua::keccak256(&[&k[..], &z(n)[..]].concat());
    let bytes = |s: &mut BTreeSet<String>, slot: W| {
        let w = get(&slot);
        s.insert(hx(&slot));
        if w[31] & 1 == 1 {
            let n = u64::from_be_bytes(w[24..].try_into().unwrap()) / 2;
            let data = scaas_ua::keccak256(&slot);
            s.extend((0..n.div_ceil(32)).map(|i| hx(&add(&data, i))));
        }
    };
    s.extend([hx(&z(0)), hx(&z(6))]);
    // the pause: `scaas.regulated`'s first slot, `scaas.governance`'s counts of bit 7
    let root = |n: &str| {
        w32(read_json("evm/test/v2/layout/namespaces.json")[n]["root"]
            .as_str()
            .unwrap())
    };
    let counts = [&idx(7)[..], &add(&root("governance"), 6)[..]].concat();
    s.extend([hx(&root("regulated")), hx(&scaas_ua::keccak256(&counts))]);
    let len = pin_slot("depositLabels.length");
    s.insert(hx(&len));
    let n = u64::from_be_bytes(get(&len)[24..].try_into().unwrap());
    let data = scaas_ua::keccak256(&len);
    for i in d0..n {
        let label = get(&add(&data, i));
        s.insert(hx(&add(&data, i)));
        for l in [
            "deposits[V].depositor",
            "deposits[V].ref",
            "deposits[V].excluded",
        ] {
            s.insert(hx(&keyed(l, &label)));
        }
        // every hidden deposit's transfer, whoever made it
        if get(&keyed("deposits[V].excluded", &label))[23] == 1 {
            let e = get(&keyed("deposits[V].ref", &label));
            bytes(&mut s, zat(9, &e));
            s.extend([10, 17, 24, 26, 27].map(|n| hx(&zat(n, &e))));
            let mut epoch = [0; 32];
            epoch[28..].copy_from_slice(&get(&zat(17, &e))[28..]);
            let current = epoch[28..] == get(&z(0))[6..10];
            bytes(&mut s, if current { z(5) } else { zat(16, &epoch) });
            if get(&zat(10, &e)) != [0; 32] {
                bytes(&mut s, zat(11, &e));
            }
        }
    }
    let count = get(&pin_slot("spendCount"));
    for i in s0..u64::from_be_bytes(count[8..16].try_into().unwrap()) {
        let nf = get(&keyed("spends[U]", &idx(i)));
        s.insert(hx(&keyed("spends[U]", &idx(i))));
        s.insert(hx(&keyed("nullifiers[V]", &nf)));
        s.insert(hx(&keyed("withdrawMemos[V]", &nf)));
        // every hidden-amount withdraw's credit, whoever it pays
        if get(&keyed("nullifiers[V]", &nf))[31] == 3 {
            let c = keyed("poolCredits[V].pointer", &nf);
            s.insert(hx(&c));
            s.extend([26, 27].map(|n| hx(&zat(n, &nf))));
            bytes(&mut s, add(&c, 1));
        }
    }
    s
}

/// The token's slots of a final read from leaf `l0` and delivery `d0` of a pool of `next` leaves and `dc` records.
fn final_slots(l0: u64, next: u64, d0: u64, dc: u64) -> BTreeSet<String> {
    let mut s = BTreeSet::new();
    s.insert(hx(&pin_slot("associationMode")));
    s.insert(hx(&pin_slot("nextIndex")));
    for i in 0..30 {
        s.insert(hx(&add(&pin_slot("roots[0]"), i)));
    }
    for i in l0..next {
        s.insert(hx(&keyed("leaves[U]", &idx(i))));
    }
    for i in d0..dc {
        s.insert(hx(&keyed("deliveries[U].leafIndex", &idx(i))));
    }
    s
}

// --- the fake ---

pub(crate) fn put(c: &Fake, who: &str, slot: &W, word: &W) {
    c.lock()
        .unwrap()
        .storage
        .insert((who.to_ascii_lowercase(), hx(slot)), hx(word));
}

pub(crate) fn get(c: &Fake, who: &str, slot: &W) -> W {
    c.lock()
        .unwrap()
        .storage
        .get(&(who.to_ascii_lowercase(), hx(slot)))
        .map(|w| w32(w))
        .unwrap_or([0; 32])
}

/// The UA registry lists these payment KEM versions of family 1 for `ua`, each under its key's hash, at the pin's rows.
pub(crate) fn publish(c: &Fake, ua: &W, listed: &[(u64, W)]) {
    publish_in(c, 1, ua, listed);
}

/// The same in `family`.
pub(crate) fn publish_in(c: &Fake, family: u64, ua: &W, listed: &[(u64, W)]) {
    let p = read_json("evm/test/v2/layout/namespaces.json")["uaStore"].clone();
    let of = |label: &str| {
        let i = p["labels"].as_array().unwrap().iter();
        let i = i.enumerate().find(|(_, l)| *l == label).unwrap().0;
        let base = be(p["slots"][i].as_u64().unwrap());
        map_slot(&be(family), &map_slot(ua, &base))
    };
    let (list, hash) = (of("payKemList[U][1].length"), of("payKemHash[U][1][7]"));
    put(c, REGISTRY, &list, &be(listed.len() as u64));
    let data = scaas_ua::keccak256(&list);
    for (i, (v, h)) in listed.iter().enumerate() {
        put(c, REGISTRY, &add(&data, i as u64), &be(*v));
        put(c, REGISTRY, &map_slot(&be(*v), &hash), h);
    }
}

/// The UA registry's record of `ua` names the key kind `kind`.
pub(crate) fn register(c: &Fake, ua: &W, kind: u16) {
    let p = read_json("evm/test/v2/layout/namespaces.json")["uaStore"].clone();
    assert_eq!(
        (&p["labels"][0], &p["slots"][0]),
        (&json!("records[U].kind"), &json!(0))
    );
    assert_eq!((&p["bytes"][0], &p["widths"][0]), (&json!(0), &json!(2)));
    // beside it `registeredAt`, of another value
    let mut w = [0u8; 32];
    w[25..30].copy_from_slice(&[1, 0x20, 0x01, 0x20, 0x01]);
    w[30..].copy_from_slice(&kind.to_be_bytes());
    put(c, REGISTRY, &map_slot(ua, &be(0)), &w);
}

/// The fake's token now holds history `h`'s page set `name` (its words replaced, its records' code added): the pages
/// another branch holds.
pub(crate) fn set_words(c: &Fake, h: &Value, name: &str) {
    let token = h["token"].as_str().unwrap().to_ascii_lowercase();
    let (words, code) = set(h, name);
    let mut cc = c.lock().unwrap();
    cc.storage.retain(|(t, _), _| *t != token);
    for (k, v) in words {
        cc.storage.insert((token.clone(), k), v);
    }
    for (k, v) in code {
        cc.code.insert(k, v);
    }
}

/// A fake holding history `h`'s page set `fin` at and below the final block, and `head` (when given) above it; the
/// token catalogued by [`FACTORY`] as NORMAL_ZETHER, a clone whose `ChainEnv` is the history's chain.
pub(crate) async fn pool_fake(h: &Value, fin: &str, head: Option<&str>) -> (Fake, String) {
    let c = fake();
    let token = h["token"].as_str().unwrap().to_ascii_lowercase();
    let (words, code) = set(h, fin);
    {
        let mut cc = c.lock().unwrap();
        cc.no_block_0 = true;
        cc.head = HEAD;
        cc.finalized = FINAL;
        for (k, v) in &words {
            cc.storage.insert((token.clone(), k.clone()), v.clone());
        }
        for (k, v) in &code {
            cc.code.insert(k.clone(), v.clone());
        }
        let env = ChainEnv {
            chain_uid: w32(h["chainUid"].as_str().unwrap()),
            registry: crate::op::addr20(REGISTRY).unwrap(),
            gov_router: [0; 20],
            smart_key_account_impl: [0; 20],
            hedera: false,
            deps: vec![],
            params: vec![],
        };
        cc.code.insert(
            token.clone(),
            hx(&clone_runtime(&crate::op::addr20(IMPL).unwrap(), &env)),
        );
    }
    let mut rec = [0u8; 32];
    rec[29] = 2;
    rec[31] = 1;
    let t: [u8; 20] = crate::op::addr20(&token).unwrap();
    put(&c, FACTORY, &rec_slot(&t), &rec);
    if let Some(head) = head {
        let (hw, hc) = set(h, head);
        {
            let mut cc = c.lock().unwrap();
            for (k, v) in hc {
                cc.code.insert(k, v);
            }
        }
        let tk = token.clone();
        c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
            if r["method"] != "eth_getStorageAt" {
                return None;
            }
            let p = &r["params"];
            let n = p[2]["blockHash"].as_str().and_then(number_of_hash)?;
            if n <= cc.finalized || p[0].as_str()?.to_ascii_lowercase() != tk {
                return None;
            }
            let slot = format!(
                "0x{:0>64}",
                p[1].as_str()?.trim_start_matches("0x").to_ascii_lowercase()
            );
            Some(json!({"result": hw.get(&slot).cloned().unwrap_or_else(|| hx(&[0; 32]))}))
        }));
    }
    (c, token)
}

pub(crate) async fn sdk_over(
    urls: &[&str],
    class: scaas_rpc::Class,
    policy: scaas_rpc::Policy,
    uid: &str,
) -> Arc<Sdk> {
    sdk_with(MemoryStore::new(), urls, class, policy, uid).await
}

/// [`sdk_over`] with its items in `store`.
pub(crate) async fn sdk_with(
    store: Arc<dyn crate::vault::store::SecureStore>,
    urls: &[&str],
    class: scaas_rpc::Class,
    policy: scaas_rpc::Policy,
    uid: &str,
) -> Arc<Sdk> {
    let p = ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: uid.into(),
        rpc: urls
            .iter()
            .map(|u| EndpointConfig {
                url: (*u).into(),
                class,
                label: None,
                auth: None,
            })
            .collect(),
        rpc_policy: policy,
        gateways: vec![],
        registry: Some(REGISTRY.into()),
        factory: Some(FACTORY.into()),
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: Some(1 << 24),
        gas: Default::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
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
    Sdk::open_with_checkpoints(
        SdkConfig {
            chain_profiles: vec![p],
            store,
            authenticator: None,
            rp_id: None,
            runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
            limits: Limits::default(),
            clock: None,
            gas_tables: vec![],
        },
        checkpoints(urls),
    )
    .await
    .unwrap()
}

/// One named node serving history `h` (`fin`, and `head` above the final block).
pub(crate) async fn one(h: &Value, fin: &str, head: Option<&str>) -> (Arc<Sdk>, Fake, String) {
    let (c, token) = pool_fake(h, fin, head).await;
    let url = serve(c.clone()).await;
    let s = sdk_over(
        &[&url],
        scaas_rpc::Class::Named,
        scaas_rpc::Policy::Failover,
        h["chainUid"].as_str().unwrap(),
    )
    .await;
    (s, c, token)
}

/// Every JSON-RPC request a fake received, batches flattened.
pub(crate) fn log(c: &Fake) -> Vec<Value> {
    c.lock()
        .unwrap()
        .requests
        .iter()
        .flat_map(|r| match serde_json::from_str::<Value>(r).unwrap() {
            Value::Array(a) => a,
            v => vec![v],
        })
        .collect()
}

/// What a fake was asked, to compare two traces: the storage and code reads between two other requests in one order, since a
/// read sends some of them together and they arrive as they may.
pub(crate) fn trace(c: &Fake) -> Vec<Value> {
    let mut all: Vec<Value> = log(c)
        .iter()
        .map(|x| json!([x["method"], x["params"]]))
        .collect();
    let read = |x: &Value| x[0] == "eth_getStorageAt" || x[0] == "eth_getCode";
    for reads in all.chunk_by_mut(|a, b| read(a) == read(b)) {
        if read(&reads[0]) {
            reads.sort_by_cached_key(Value::to_string);
        }
    }
    all
}

pub(crate) fn forget(c: &Fake) {
    let mut c = c.lock().unwrap();
    c.requests.clear();
    c.intent_gets.clear();
    c.gateway_gets = 0;
}

/// How many requests a gateway got since [`forget`], its announce and its jobs' states with them: [`log`] holds neither.
pub(crate) fn gateway_asked(g: &Fake) -> usize {
    let g = g.lock().unwrap();
    g.requests.len() + g.gateway_gets + g.intent_gets.len()
}

/// The token's storage slots read, in a set (a slot read twice is one), and the count of storage reads.
pub(crate) fn token_slots(c: &Fake, token: &str) -> (BTreeSet<String>, usize) {
    let mut n = 0;
    let s = log(c)
        .iter()
        .filter(|r| r["method"] == "eth_getStorageAt")
        .filter(|r| r["params"][0].as_str().unwrap().to_ascii_lowercase() == token)
        .map(|r| {
            n += 1;
            format!(
                "0x{:0>64}",
                r["params"][1]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("0x")
                    .to_ascii_lowercase()
            )
        })
        .collect();
    (s, n)
}

/// ZAP-0056 "Privacy": the methods a pool read may send, none of them a view, but for a UA's own read's one address (the reading
/// layer's R4): `holderOf(ua)` on the token's registry, once.
fn only_words_and_code(c: &Fake, ua: Option<W>) {
    let mut holder = 0;
    for r in log(c) {
        let m = r["method"].as_str().unwrap();
        if let ("eth_call", Some(u)) = (m, ua) {
            let q = &r["params"][0];
            assert_eq!(q["to"], REGISTRY, "{r}");
            let data = format!("0xfe6a9a8c{}", &crate::text::hex(&u)[2..]);
            assert_eq!(q["input"], data, "{r}");
            holder += 1;
            continue;
        }
        assert!(
            [
                "eth_chainId",
                "eth_blockNumber",
                "eth_getBlockByNumber",
                "eth_getBlockByHash",
                "eth_getStorageAt",
                "eth_getCode"
            ]
            .contains(&m),
            "a pool read sent {m}: {r}"
        );
    }
    assert_eq!(holder, usize::from(ua.is_some()));
}

/// A read no endpoint answered, the last one's failure of `kind`.
pub(crate) fn failed_read(e: &SdkError, kind: scaas_rpc::FailureKind) -> bool {
    matches!(e, SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed { last: Some(l), .. }) if l.kind == kind)
}

pub(crate) fn is_node_fault(e: &SdkError) -> bool {
    matches!(
        e,
        SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed {
            last: None,
            failover_revert: None
        })
    )
}

/// Controller call 3: every row the SDK reads at is the pin's (`namespaces.json`), and a final read over `state.json`'s
/// words decodes forge's counters (the counters word's fields, the delivery record's leaf index).
#[tokio::test(flavor = "multi_thread")]
async fn slots_equal_the_layout_pin() {
    for (label, ..) in POOL_LAYOUT {
        let (slot, inner, byte, width) = pin_row(label);
        let (s, i, b, w) = lay(label).unwrap();
        assert_eq!(
            (s, i, b as u64, w as u64),
            (slot, inner, byte, width),
            "{label}"
        );
        assert_eq!(ns(label).unwrap(), pin_slot(label), "{label}");
    }
    let h = history("import_lines");
    let (s, _c, token) = one(h, "full", None).await;
    let p = final_pages(&s, "local", &token, &Cursor::default())
        .await
        .unwrap();
    assert_eq!((p.next_index, p.delivery_count), (10, 2));
    assert_eq!(p.leaves.len(), 10);
    assert_eq!(p.deliveries.len(), 2);
    for (leaf, code) in &p.deliveries {
        assert!(
            *leaf < 10 && !code.is_empty(),
            "a record's leaf index and its pointer's code"
        );
    }
}

/// The codes a read takes have the length their format gives, else at most its bound: a delivery record of any other length
/// (another mode's, a byte more or less, megabytes), a transfer's or a credit's past 16 KiB, a token's past any contract's
/// are each the answering node's failed read. The control: the codes as stored.
#[tokio::test(flavor = "multi_thread")]
async fn code_of_another_length_is_a_failed_read() {
    for (name, at, len) in [
        ("import_lines", "full", 1_695),
        ("creator_lines", "full", 1_744),
        ("lineage_compact", "final", 1_695),
    ] {
        let h = history(name);
        let (s, c, token) = one(h, at, None).await;
        let start = Cursor::default();
        let read = || final_pages(&s, "local", &token, &start);
        let p = read().await.unwrap();
        assert!(!p.deliveries.is_empty(), "{name}");
        assert!(p.deliveries.iter().all(|(_, d)| d.len() == len), "{name}");
        let stored = c.lock().unwrap().code.clone();
        let of = |n: usize| {
            stored
                .iter()
                .filter(move |(_, v)| v.len() / 2 - 1 == n)
                .map(|(k, _)| k.clone())
        };
        let delivery = of(len).last().unwrap();
        let mut cases: Vec<(String, usize)> = [len - 1, len + 1, 3_439 - len, 2 << 20]
            .map(|n| (delivery.clone(), n))
            .into();
        cases.push((token.clone(), (1 << 17) + 1));
        let ptr = |w: &W| hx(&w[12..]);
        let blob = p
            .deposits
            .iter()
            .filter_map(|d| d.transfer.as_ref().filter(|t| t.blob.is_some()));
        cases.extend(blob.map(|t| (ptr(&t.ptr), (16 << 10) + 2)));
        let credit = p
            .spends
            .iter()
            .filter_map(|x| x.credit.as_ref().filter(|c| c.blob.is_some()));
        cases.extend(credit.map(|c| (ptr(&c.head.1), (16 << 10) + 2)));
        assert_eq!(
            cases.len() > 5,
            name == "lineage_compact",
            "{name}: transfers and credits on a pointer"
        );
        for (who, n) in cases {
            let was = stored.get(&who).unwrap_or_else(|| panic!("{who}")).clone();
            c.lock()
                .unwrap()
                .code
                .insert(who.clone(), format!("0x{}", "00".repeat(n)));
            let e = read().await.expect_err("a code of another length");
            assert!(
                failed_read(&e, scaas_rpc::FailureKind::AnswerMalformed),
                "{name} {who} {n}: {e:?}"
            );
            c.lock().unwrap().code.insert(who, was);
        }
        read().await.unwrap();
    }
}

/// ZAP-0078's Change of 2026-12-27, on public words alone and on every spend record alike: a change at or below the one of the
/// record before it, or below the leaves of the reads before this one, is a failed read (the contract appends each change
/// above every leaf there is). The control: one moved within its gap, which no public word contradicts, is taken.
#[tokio::test(flavor = "multi_thread")]
async fn change_not_above_the_one_before_is_a_failed_read() {
    let h = history("import_lines");
    let (s, c, token) = one(h, "unspent", None).await;
    let zero = Cursor::default();
    let kept = final_pages(&s, "local", &token, &zero).await.unwrap();
    let kept = kept.cursor();
    set_words(&c, h, "full");
    for (from, i, to, taken) in [
        (&zero, 1, 3, false),
        (&zero, 1, 2, false),
        (&zero, 1, 4, true),
        (&kept, 0, kept.tree.next - 1, false),
        (&kept, 0, kept.tree.next, true),
        (&zero, 0, 0, true),
    ] {
        let nf = get(&c, &token, &keyed("spends[U]", &be(i)));
        let slot = keyed("nullifiers[V]", &nf);
        let was = get(&c, &token, &slot);
        let mut rec = was;
        rec[27..31].copy_from_slice(&u32::try_from(to).unwrap().to_be_bytes());
        put(&c, &token, &slot, &rec);
        let got = final_pages(&s, "local", &token, from).await;
        match got {
            Ok(_) => assert!(taken, "record {i} at {to}: taken"),
            Err(e) => assert!(
                !taken && failed_read(&e, scaas_rpc::FailureKind::AnswerMalformed),
                "record {i} at {to}: {e:?}"
            ),
        }
        put(&c, &token, &slot, &was);
    }
}

/// ZAP-0056 "Privacy": a read asks exactly the counters, the ring and every position from the reader's last one to the
/// end, and no view; a second read from the cursor asks no leaf and no record already read.
#[tokio::test(flavor = "multi_thread")]
async fn pool_reads_are_whole_pages() {
    let h = history("import_lines");
    let (s, c, token) = one(h, "full", None).await;
    let p = final_pages(&s, "local", &token, &Cursor::default())
        .await
        .unwrap();
    only_words_and_code(&c, None);
    let (slots, _) = token_slots(&c, &token);
    let (words, _) = set(h, "full");
    let mut want = final_slots(0, 10, 0, 2);
    want.extend(record_slots(&words, 0, 0));
    assert_eq!(slots, want, "whole pages from position 0");
    // every deposit record and every spend record of the pool, each as stored
    assert_eq!((p.deposit_from, p.spend_count), (0, p.spends.len() as u64));
    assert!(
        !p.deposits.is_empty() && !p.spends.is_empty(),
        "the history has both"
    );
    for d in &p.deposits {
        let word = |l: &str| w32(&words[&hx(&keyed(l, &d.label))]);
        assert_eq!(
            (d.depositor, d.reference),
            (word("deposits[V].depositor"), word("deposits[V].ref"))
        );
        assert!(
            d.leaf_index < 10 && (d.source == 1 || d.source == 2),
            "{d:?}"
        );
    }
    for x in &p.spends {
        assert_eq!(x.record, w32(&words[&hx(&keyed("nullifiers[V]", &x.nf))]));
    }
    let codes: BTreeSet<String> = log(&c)
        .iter()
        .filter(|r| r["method"] == "eth_getCode")
        .map(|r| r["params"][0].as_str().unwrap().to_ascii_lowercase())
        .collect();
    let (_, hc) = set(h, "full");
    let mut want: BTreeSet<String> = hc.keys().cloned().collect();
    want.insert(token.clone());
    assert_eq!(
        codes, want,
        "the token's code and every record's pointer, nothing else"
    );
    // from the reader's last position: no leaf, no record again
    forget(&c);
    let q = final_pages(&s, "local", &token, &p.cursor()).await.unwrap();
    assert!(q.leaves.is_empty() && q.deliveries.is_empty());
    assert!(q.deposits.is_empty() && q.spends.is_empty());
    assert_eq!(q.root, p.root);
    only_words_and_code(&c, None);
    let mut want = final_slots(10, 10, 2, 2);
    want.extend(record_slots(&words, p.deposits.len() as u64, p.spend_count));
    assert_eq!(token_slots(&c, &token).0, want);
}

/// ZAP-0056 "Privacy": the transfer of every hidden deposit and the credit of every hidden-amount withdraw are read
/// whoever they belong to, on both storage forms, the same for a read naming a UA (but its `poolNonce`) and for one
/// naming none.
#[tokio::test(flavor = "multi_thread")]
async fn pool_reads_are_whole_pages_of_hidden_records() {
    for name in ["lineage_bundle", "lineage_compact"] {
        let h = history(name);
        let (words, hc) = set(h, "final");
        let ua = w32(h["pageSets"][0]["expect"][0]["ua"].as_str().unwrap());
        for who in [None, Some(ua)] {
            let (s, c, token) = one(h, "final", None).await;
            let p = match who {
                None => final_pages(&s, "local", &token, &Cursor::default()).await,
                Some(u) => final_scan(&s, "local", &token, &u, None).await,
            }
            .unwrap();
            only_words_and_code(&c, who);
            let mut want = final_slots(0, p.next_index, 0, p.delivery_count);
            want.extend(record_slots(&words, 0, 0));
            want.extend(who.map(|u| hx(&keyed("poolNonce[U]", &u))));
            assert_eq!(
                token_slots(&c, &token).0,
                want,
                "{name}: every hidden deposit's transfer and every credit"
            );
            let depositors: BTreeSet<W> = p
                .deposits
                .iter()
                .filter(|d| d.transfer.is_some())
                .map(|d| d.depositor)
                .collect();
            assert!(depositors.len() > 1, "{name}: hidden deposits of two UAs");
            assert!(p.spends.iter().filter(|x| x.credit.is_some()).count() > 1);
            let codes: BTreeSet<String> = log(&c)
                .iter()
                .filter(|r| r["method"] == "eth_getCode")
                .map(|r| r["params"][0].as_str().unwrap().to_ascii_lowercase())
                .collect();
            assert!(codes.iter().all(|a| *a == token || hc.contains_key(a)));
        }
    }
}

/// ZAP-0056 "Which block": every word and code of a final read at the final block's hash, of a head read at the head's.
#[tokio::test(flavor = "multi_thread")]
async fn pool_reads_at_one_final_block() {
    let h = history("import_lines");
    let (s, c, token) = one(h, "unspent", Some("full")).await;
    let p = final_pages(&s, "local", &token, &Cursor::default())
        .await
        .unwrap();
    assert_eq!(p.block, FINAL, "a final read at the final block");
    let blocks = |c: &Fake| -> BTreeSet<String> {
        log(c)
            .iter()
            .filter(|r| r["method"] == "eth_getStorageAt" || r["method"] == "eth_getCode")
            .map(|r| {
                let at = r["params"].as_array().unwrap().last().unwrap();
                assert_eq!(at["requireCanonical"], json!(true), "{r}");
                at["blockHash"].as_str().unwrap().to_string()
            })
            .collect()
    };
    assert_eq!(blocks(&c), BTreeSet::from([hash_of(FINAL)]));
    forget(&c);
    let r = head_roots(&s, "local", &token, &Cursor::default(), &[], None, None)
        .await
        .unwrap();
    assert_eq!(r.block, HEAD);
    assert_eq!(blocks(&c), BTreeSet::from([hash_of(HEAD)]));
}

/// ZAP-0056: a leaf above the final block is in no final read (the scan's input), and a head read, which carries roots
/// and paths only, rebuilds from the final checkpoint to the head's newest root.
#[tokio::test(flavor = "multi_thread")]
async fn head_root_is_not_shown() {
    let h = history("import_lines");
    let (s, c, token) = one(h, "unspent", Some("full")).await;
    let p = final_pages(&s, "local", &token, &Cursor::default())
        .await
        .unwrap();
    assert_eq!(
        (p.next_index, p.leaves.len()),
        (3, 3),
        "the final block's leaves only"
    );
    forget(&c);
    let from = Cursor {
        tree: p.tree.clone(),
        delivery: p.delivery_count,
        ..Cursor::default()
    };
    let r = head_roots(&s, "local", &token, &from, &[], Some(7), None)
        .await
        .unwrap();
    assert_ne!(r.root, p.root);
    let (fw, _) = set(h, "full");
    let ring = pin_slot("roots[0]");
    let count = u64::from_be_bytes(
        w32(&fw[&hx(&pin_slot("nextIndex"))])[16..24]
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        hx(&r.root),
        fw[&hx(&add(&ring, (count - 1) % 30))],
        "the head's newest root"
    );
    let path = r.path.unwrap();
    let leaf7 = w32(&fw[&hx(&keyed("leaves[U]", &idx(7)))]);
    assert_eq!(
        scaas_ua::facade::zether_pool::tree::path_root(&leaf7, 7, &path).unwrap(),
        r.root,
        "the followed leaf's path"
    );
    // a note below the checkpoint: its path from the kept leaves, no request of its own
    let sent = log(&c).len();
    for i in 0..3u64 {
        forget(&c);
        let read = |below: Vec<W>| {
            let (s, token, from) = (s.clone(), token.clone(), from.clone());
            async move { head_roots(&s, "local", &token, &from, &below, Some(i), None).await }
        };
        let q = read(p.leaves.clone()).await.unwrap();
        assert_eq!(q.root, r.root);
        let path = q.path.expect("a path below the checkpoint");
        let leaf = p.leaves[i as usize];
        let root = scaas_ua::facade::zether_pool::tree::path_root(&leaf, i as u32, &path);
        assert_eq!(root.unwrap(), r.root, "leaf {i}");
        assert_eq!(
            token_slots(&c, &token).0,
            final_slots(3, 10, 0, 0),
            "leaf {i}"
        );
        assert_eq!(read(vec![]).await.unwrap_err().code(), "Argument");
        let mut other = p.leaves.clone();
        other[2] = other[0];
        assert_eq!(read(other).await.unwrap_err().code(), "VaultFormat");
    }
    assert!(sent > 0);
    forget(&c);
    head_roots(&s, "local", &token, &from, &[], Some(7), None)
        .await
        .unwrap();
    // from the checkpoint: the leaves 3..10 only
    let (slots, _) = token_slots(&c, &token);
    assert_eq!(slots, final_slots(3, 10, 0, 0));
}

/// The pause is told from the pinned slots as the token tells it: its control bit, an end, and a live root of the bit; without
/// one of the three none is.
#[tokio::test(flavor = "multi_thread")]
async fn pause_read_as_the_token_tells_it() {
    let pin = read_json("evm/test/v2/layout/namespaces.json");
    let at = |n: &str, l: &str| {
        let i = pin[n]["labels"]
            .as_array()
            .unwrap()
            .iter()
            .position(|x| x == l)
            .unwrap();
        ["slots", "bytes"].map(|k| pin[n][k][i].as_u64().unwrap())
    };
    assert_eq!(at("regulated", "controls"), [0, 20]);
    assert_eq!(at("regulated", "pausedUntil"), [0, 21]);
    assert_eq!(at("governance", "counts[1].roots"), [6, 16]);
    assert_eq!(
        hx(&REGULATED_ROOT),
        pin["regulated"]["root"].as_str().unwrap()
    );
    assert_eq!(
        hx(&GOVERNANCE_ROOT),
        pin["governance"]["root"].as_str().unwrap()
    );
    let h = history("import_lines");
    let (s, c, token) = one(h, "full", None).await;
    let word = |controls: u8, until: u64| {
        let mut w = [0u8; 32];
        w[31 - 20] = controls;
        w[32 - 21 - 8..32 - 21].copy_from_slice(&until.to_be_bytes());
        w
    };
    let roots = |n: u8| {
        let mut w = [0u8; 32];
        w[31 - 16] = n;
        w
    };
    let [control, counts] = pause_slots();
    for (what, a, b, want) in [
        ("another kind", [0; 32], [0; 32], None),
        (
            "paused",
            word(4, 1_900_000_000),
            roots(1),
            Some(1_900_000_000),
        ),
        (
            "not a pause's control",
            word(!4, 1_900_000_000),
            roots(1),
            None,
        ),
        ("no live root", word(4, 1_900_000_000), [0; 32], None),
        ("never paused", word(4, 0), roots(1), None),
    ] {
        put(&c, &token, &control, &a);
        put(&c, &token, &counts, &b);
        let p = final_pages(&s, "local", &token, &Cursor::default())
            .await
            .unwrap();
        assert_eq!(p.paused_until, want, "{what}");
    }
}

/// The lying-node fixture: a leaf altered (it rebuilds no ring root), the newest root withheld, two nodes that disagree
/// under the majority option; the honest node beside each as the positive control.
#[tokio::test(flavor = "multi_thread")]
async fn lying_node_refused() {
    let h = history("lineage_bundle");
    // control
    let (s, c, token) = one(h, "final", None).await;
    final_pages(&s, "local", &token, &Cursor::default())
        .await
        .unwrap();
    // a leaf page altered
    let leaf = keyed("leaves[U]", &idx(1));
    let honest = get(&c, &token, &leaf);
    let mut bad = honest;
    bad[31] ^= 1;
    put(&c, &token, &leaf, &bad);
    let e = final_pages(&s, "local", &token, &Cursor::default())
        .await
        .expect_err("an altered leaf page accepted");
    assert!(is_node_fault(&e), "{e:?}");
    let e = head_roots(&s, "local", &token, &Cursor::default(), &[], None, None)
        .await
        .unwrap_err();
    assert!(is_node_fault(&e), "the head's check too: {e:?}");
    put(&c, &token, &leaf, &honest);
    // the newest root withheld
    let counters = get(&c, &token, &pin_slot("nextIndex"));
    let count = u64::from_be_bytes(counters[16..24].try_into().unwrap());
    let newest = add(&pin_slot("roots[0]"), (count - 1) % 30);
    let root = get(&c, &token, &newest);
    put(&c, &token, &newest, &[0; 32]);
    let e = final_pages(&s, "local", &token, &Cursor::default())
        .await
        .unwrap_err();
    assert!(is_node_fault(&e), "{e:?}");
    put(&c, &token, &newest, &root);
    final_pages(&s, "local", &token, &Cursor::default())
        .await
        .unwrap();
    // two nodes that disagree under the majority option; two honest ones agree
    let (a, _) = pool_fake(h, "final", None).await;
    let (b, _) = pool_fake(h, "final", None).await;
    let (ua, ub) = (serve(a.clone()).await, serve(b.clone()).await);
    let uid = h["chainUid"].as_str().unwrap();
    let s2 = sdk_over(
        &[&ua, &ub],
        scaas_rpc::Class::Named,
        scaas_rpc::Policy::StrictMajority,
        uid,
    )
    .await;
    final_pages(&s2, "local", &token, &Cursor::default())
        .await
        .unwrap();
    put(&b, &token, &leaf, &bad);
    let e = final_pages(&s2, "local", &token, &Cursor::default())
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            SdkError::Rpc(scaas_rpc::RpcError::EndpointNoMajority { .. })
        ),
        "{e:?}"
    );
}

/// ARCH-POS-0015: a pool read feeds a decryption, so a discovered node alone never serves it (no word asked); a named
/// one does.
#[tokio::test(flavor = "multi_thread")]
async fn pool_reads_skip_discovered() {
    let h = history("lineage_bundle");
    let (c, token) = pool_fake(h, "final", None).await;
    let url = serve(c.clone()).await;
    let uid = h["chainUid"].as_str().unwrap();
    let s = sdk_over(
        &[&url],
        scaas_rpc::Class::Discovered,
        scaas_rpc::Policy::Failover,
        uid,
    )
    .await;
    let e = final_pages(&s, "local", &token, &Cursor::default())
        .await
        .expect_err("a discovered node served a pool read");
    assert!(
        matches!(e, SdkError::Rpc(scaas_rpc::RpcError::NoTrustedEndpoint)),
        "{e:?}"
    );
    assert_eq!(token_slots(&c, &token).1, 0, "no word asked");
}

// --- CHAIN_DERIVED: the association window, set on a history's deposits (ALL in every history of state.json) ---

/// The history's deposit positions as the fake holds them.
pub(crate) fn positions(c: &Fake, token: &str) -> Vec<DepositPosition> {
    let len = get(c, token, &pin_slot("depositLabels.length"));
    let n = u64::from_be_bytes(len[24..].try_into().unwrap());
    let data = scaas_ua::keccak256(&pin_slot("depositLabels.length"));
    (0..n)
        .map(|i| {
            let label = get(c, token, &add(&data, i));
            let w = get(c, token, &keyed("deposits[V].excluded", &label));
            let (_, _, byte, _) = pin_row("deposits[V].excluded");
            DepositPosition {
                label,
                excluded: w[31 - byte as usize] != 0,
            }
        })
        .collect()
}

/// The root of the note tree of `leaves`.
pub(crate) fn note_root(leaves: &[W]) -> W {
    note_run(&TreeState::empty(), leaves, None).unwrap().root
}

/// `CHAIN_DERIVED` on the fake: the mode byte, the window (`assocRoots[0]` the tree's root of the deposits held,
/// `assocWindow` 1) and `assocEpoch` = `epoch`.
pub(crate) fn chain_derived(c: &Fake, token: &str, epoch: u32) {
    let m = pin_slot("associationMode");
    let mut w = get(c, token, &m);
    w[31 - pin_row("associationMode").2 as usize] = 1;
    put(c, token, &m, &w);
    let ps = positions(c, token);
    let run = rebuild(&TreeState::empty(), &ps, None, association_tree).unwrap();
    put(c, token, &pin_slot("assocRoots[0]"), &run.root);
    let mut aw = [0u8; 32];
    aw[28..].copy_from_slice(&epoch.to_be_bytes());
    aw[24..28].copy_from_slice(&1u32.to_be_bytes());
    put(c, token, &pin_slot("assocEpoch"), &aw);
}

/// ZAP-0056 under `CHAIN_DERIVED`: the association pages rebuilt and checked against the newest association root,
/// the note window valid throughout; an association page altered is refused.
#[tokio::test(flavor = "multi_thread")]
async fn head_association_checked() {
    let h = history("lineage_bundle");
    let (s, c, token) = one(h, "final", None).await;
    chain_derived(&c, &token, 0);
    let r = head_roots(&s, "local", &token, &Cursor::default(), &[], None, Some(2))
        .await
        .unwrap();
    let a = r.assoc.unwrap();
    assert_eq!(a.root, get(&c, &token, &pin_slot("assocRoots[0]")));
    assert_eq!(a.tree.next, 5);
    let leaf =
        scaas_ua::facade::zether_pool::tree::association_leaf(&positions(&c, &token)[2].label)
            .unwrap();
    assert_eq!(
        scaas_ua::facade::zether_pool::tree::path_root(&leaf, 2, &a.path.unwrap()).unwrap(),
        a.root
    );
    // one deposit's flag altered, the window not
    let label = positions(&c, &token)[1].label;
    let slot = keyed("deposits[V].excluded", &label);
    let honest = get(&c, &token, &slot);
    let mut bad = honest;
    bad[31 - pin_row("deposits[V].excluded").2 as usize] = 1;
    put(&c, &token, &slot, &bad);
    let e = head_roots(&s, "local", &token, &Cursor::default(), &[], None, None)
        .await
        .expect_err("an altered association page accepted");
    assert!(is_node_fault(&e), "{e:?}");
    put(&c, &token, &slot, &honest);
    head_roots(&s, "local", &token, &Cursor::default(), &[], None, None)
        .await
        .unwrap();
}

/// ZAP-0056: at the checkpoint's epoch the deposits are read from its position; after an exclusion behind it (the epoch
/// advanced) from position 0, and the rebuilt root is the restarted window's.
#[tokio::test(flavor = "multi_thread")]
async fn head_epoch_rereads_from_zero() {
    let h = history("lineage_bundle");
    let (s, c, token) = one(h, "final", None).await;
    chain_derived(&c, &token, 0);
    let r = head_roots(&s, "local", &token, &Cursor::default(), &[], None, None)
        .await
        .unwrap();
    let a = r.assoc.unwrap();
    let from = Cursor {
        tree: TreeState::empty(),
        delivery: 0,
        assoc: a.tree.clone(),
        epoch: a.epoch,
        ..Cursor::default()
    };
    let data = scaas_ua::keccak256(&pin_slot("depositLabels.length"));
    let label_reads = |c: &Fake| {
        token_slots(c, &token)
            .0
            .iter()
            .filter(|s| (0..5).any(|i| **s == hx(&add(&data, i))))
            .count()
    };
    // unchanged epoch: incremental, no label read again
    forget(&c);
    let r2 = head_roots(&s, "local", &token, &from, &[], None, None)
        .await
        .unwrap();
    assert_eq!(label_reads(&c), 0);
    assert_eq!(r2.assoc.unwrap().root, a.root);
    // a proof's position below the cursor: every deposit read, whichever it is
    for i in [0u32, 2] {
        forget(&c);
        let q = head_roots(&s, "local", &token, &from, &[], None, Some(i.into()));
        let q = q.await.unwrap().assoc.unwrap();
        assert_eq!(label_reads(&c), 5, "position {i}");
        use scaas_ua::facade::zether_pool::tree::{association_leaf, path_root};
        let leaf = association_leaf(&positions(&c, &token)[i as usize].label).unwrap();
        let path = q.path.expect("a path below the cursor");
        assert_eq!(path_root(&leaf, i, &path).unwrap(), a.root);
    }
    // an exclusion behind the cursor: the leaf of position 1 zeroed, the window restarted at epoch 1
    let label = positions(&c, &token)[1].label;
    let slot = keyed("deposits[V].excluded", &label);
    let mut w = get(&c, &token, &slot);
    w[31 - pin_row("deposits[V].excluded").2 as usize] = 1;
    put(&c, &token, &slot, &w);
    chain_derived(&c, &token, 1);
    forget(&c);
    let r3 = head_roots(&s, "local", &token, &from, &[], None, None)
        .await
        .expect("the reread from position 0 after an exclusion");
    assert_eq!(label_reads(&c), 5, "reread from position 0");
    let a3 = r3.assoc.unwrap();
    assert_eq!(a3.epoch, 1);
    assert_eq!(a3.root, get(&c, &token, &pin_slot("assocRoots[0]")));
    assert_ne!(a3.root, a.root);
}

/// ZAP-0056 under `NAMED_ASP`: the head read takes the ASP ring and `aspSeq` as read (a held list witnesses a root of it,
/// Task 8), and no association page; under `ALL` neither.
#[tokio::test(flavor = "multi_thread")]
async fn head_asp_ring_read() {
    let h = history("lineage_bundle");
    let (s, c, token) = one(h, "final", None).await;
    let r = head_roots(&s, "local", &token, &Cursor::default(), &[], None, None)
        .await
        .unwrap();
    assert!(
        r.assoc.is_none() && r.asp.is_none(),
        "ALL: no association read"
    );
    let m = pin_slot("associationMode");
    let mut w = get(&c, &token, &m);
    w[31 - pin_row("associationMode").2 as usize] = 2;
    put(&c, &token, &m, &w);
    let mut seq = [0u8; 32];
    seq[16..24].copy_from_slice(&3u64.to_be_bytes());
    put(&c, &token, &pin_slot("aspSeq"), &seq);
    put(&c, &token, &add(&pin_slot("aspRoots[0]"), 2), &[7; 32]);
    let r = head_roots(&s, "local", &token, &Cursor::default(), &[], None, None)
        .await
        .unwrap();
    assert!(r.assoc.is_none());
    let (n, ring) = r.asp.unwrap();
    assert_eq!(n, 3);
    assert_eq!(ring.len(), 30);
    assert_eq!(ring[2], [7; 32]);
    assert_eq!(add(&pin_slot("aspRoots[0]"), 29), pin_slot("aspRoots[29]"));
}
