// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 27: the auditor's scan over the fake chain with `state.json`'s `link_lineage`, whose token's
//! auditor key is replaced before its last deposit and withdraw. That history leaves the deposits' copies out and is
//! made for a key of no wallet: here the token's keys, the links and the copies are written again, as the contract
//! stores them, for two accounts of the test seed. The `auditors_*` histories hold copies the prover made for two accounts
//! of that seed, read as they are. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::confidential::pool::rows_tests::load;
use crate::confidential::pool_read::tests::fake_chain::{serve, Fake};
use crate::confidential::pool_read::tests::{
    forget, get, history, hx, is_node_fault, keyed, pin_slot, pool_fake, put, sdk_with,
    token_slots, trace, w32,
};
use crate::vault::store::{MemoryStore, StoreError, StoreLock, StorePolicy, StoredItem};
use crate::vault::{ImportWords, SecureStore};
use scaas_ua::facade::zether::{ZetherKey, USE_CONF};
use scaas_ua::wallet::SecretBytes;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use zeroize::Zeroizing;
use zether_prover::curve::{
    decode_point, decode_scalar, encode_point, generator, Bls12381 as B, Fr, G,
};

/// A store that counts every use of it.
struct Counting(Arc<MemoryStore>, AtomicUsize);

#[async_trait::async_trait]
impl SecureStore for Counting {
    async fn get(&self, name: String, reason: String) -> Result<Option<StoredItem>, StoreError> {
        self.1.fetch_add(1, SeqCst);
        self.0.get(name, reason).await
    }
    async fn put_if(
        &self,
        name: String,
        prev: Option<u64>,
        bytes: Vec<u8>,
        policy: StorePolicy,
    ) -> Result<(), StoreError> {
        self.1.fetch_add(1, SeqCst);
        self.0.put_if(name, prev, bytes, policy).await
    }
    async fn delete(&self, name: String) -> Result<(), StoreError> {
        self.1.fetch_add(1, SeqCst);
        self.0.delete(name).await
    }
    async fn lock(&self, name: String) -> Result<Arc<StoreLock>, StoreError> {
        self.1.fetch_add(1, SeqCst);
        self.0.lock(name).await
    }
    async fn settle(&self) -> Result<(), StoreError> {
        self.0.settle().await
    }
}

/// Two auditors, accounts 0 and 1 of one seed, over the fake holding a history.
struct A {
    s: Arc<Sdk>,
    c: Fake,
    store: Arc<Counting>,
    keys: [ZetherKey; 2],
    seed: String,
    token: String,
}

fn z(n: u64) -> W {
    add(&zether_prover::state::ROOT, n)
}

/// `[v]G + [r]Y ‖ [r]G`, `v` a scalar.
fn copy(k: &ZetherKey, v: Fr<B>, r: u64) -> Vec<u8> {
    let (g, r) = (generator::<B>(), Fr::<B>::from(r));
    let y: G<B> = decode_point::<B>(&k.y()).unwrap();
    [encode_point(&(g * v + y * r)), encode_point(&(g * r))].concat()
}

impl A {
    async fn over(name: &str, at: &str) -> A {
        // a `vectors` build makes no key handle before the test marker is taken
        #[cfg(feature = "vectors")]
        scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
        let h = history(name);
        let (c, token) = pool_fake(h, at, None).await;
        let url = serve(c.clone()).await;
        let store = Arc::new(Counting(MemoryStore::new(), AtomicUsize::new(0)));
        let (class, policy) = (scaas_rpc::Class::Named, scaas_rpc::Policy::Failover);
        let uid = h["chainUid"].as_str().unwrap();
        let s = sdk_with(store.clone(), &[&url], class, policy, uid).await;
        let words = load("ua/keys.json")["mnemonics"][0]["words"].clone();
        let sec = |s: &str| {
            Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
        };
        let import = ImportWords {
            label: "auditor".into(),
            words: sec(words.as_str().unwrap()),
            vault_passphrase: sec("river-otter-7"),
        };
        let seed = s.vault().import_words(import).await.unwrap().id;
        let open = crate::confidential::pool::open_set(&s, &seed).unwrap();
        let key = |a| open.wallet.zether_key(60, a, USE_CONF).unwrap();
        let keys = [key(0), key(1)];
        A {
            s,
            c,
            store,
            keys,
            seed,
            token,
        }
    }

    /// `link_lineage` for these auditors, account 1 the one after the replacement: deposit `i` with the copy `1000 + i`,
    /// each spend's link to its deposit, the credits' copies where the history has one.
    async fn rotated() -> A {
        let a = A::over("link_lineage", "final").await;
        a.put_bytes(&z(5), &a.keys[1].y());
        a.put_bytes(&map_slot(&be(0), &z(16)), &a.keys[0].y());
        let uid = w32(history("link_lineage")["chainUid"].as_str().unwrap());
        let sink = zether_prover::pool::h_pool(&uid, &crate::op::addr20(&a.token).unwrap());
        for i in 0..5u64 {
            let k = &a.keys[usize::from(i == 4)];
            let label = a.label(i);
            let r = get(&a.c, &a.token, &keyed("deposits[V].ref", &label));
            let mut entry = a.bytes(&map_slot(&r, &z(9)));
            let sink = encode_point(&sink);
            let leg = entry.windows(128).position(|w| w == sink).unwrap();
            let c = copy(k, Fr::<B>::from(1000 + i), 5 + i);
            entry[leg + 384..leg + 640].copy_from_slice(&c);
            a.put_bytes(&map_slot(&r, &z(9)), &entry);
            // the shared auditor of its epoch; said so beside it where the token has a list (byte 26 of the modes)
            let mut meta = be(u64::from(i == 4));
            meta[31 - 5] = get(&a.c, &a.token, &z(0))[31 - 26];
            put(&a.c, &a.token, &map_slot(&r, &z(17)), &meta);
            let nf = a.nf(i);
            let link = get(&a.c, &a.token, &keyed("auditorLinks[V].pointer", &nf));
            let l = copy(k, decode_scalar::<B>(&label).unwrap(), 50 + i);
            let code = [&[0u8][..], &l, &l[..128]].concat();
            a.c.lock().unwrap().code.insert(hx(&link[12..]), hx(&code));
            let slot = keyed("poolCredits[V].record", &nf);
            let mut credit = a.bytes(&slot);
            // 250, none, 0; a public payout; 120
            if let Some(w) = [Some(250u64), None, Some(0), None, Some(120)][i as usize] {
                credit[384..].copy_from_slice(&copy(k, Fr::<B>::from(w), 90 + i));
                a.put_bytes(&slot, &credit);
            }
        }
        a
    }

    fn label(&self, i: u64) -> W {
        let list = scaas_ua::keccak256(&pin_slot("depositLabels.length"));
        get(&self.c, &self.token, &add(&list, i))
    }
    fn nf(&self, i: u64) -> W {
        get(&self.c, &self.token, &keyed("spends[U]", &be(i)))
    }
    fn bytes(&self, slot: &W) -> Vec<u8> {
        let len = get(&self.c, &self.token, slot);
        let n = u64::from_be_bytes(len[24..].try_into().unwrap()) / 2;
        let data = scaas_ua::keccak256(slot);
        let words = (0..n.div_ceil(32)).flat_map(|i| get(&self.c, &self.token, &add(&data, i)));
        words.take(n as usize).collect()
    }
    fn put_bytes(&self, slot: &W, b: &[u8]) {
        put(&self.c, &self.token, slot, &be(2 * b.len() as u64 + 1));
        let data = scaas_ua::keccak256(slot);
        for (i, c) in b.chunks(32).enumerate() {
            let mut w = [0u8; 32];
            w[..c.len()].copy_from_slice(c);
            put(&self.c, &self.token, &add(&data, i as u64), &w);
        }
    }

    /// The scan of account `account`, no store used by it, with what it sent, in order.
    async fn scan(&self, account: u32) -> (Result<ZetherAnonAudit, SdkError>, Vec<Value>) {
        self.scan_with(account, 18).await
    }

    /// [`Self::scan`] with a table of `table` bits.
    async fn scan_with(
        &self,
        account: u32,
        table: u32,
    ) -> (Result<ZetherAnonAudit, SdkError>, Vec<Value>) {
        forget(&self.c);
        let before = self.store.1.load(SeqCst);
        let r = ZetherAnonAuditRequest {
            seed: self.seed.clone(),
            account,
            chain: "local".into(),
            token: self.token.clone(),
            table_bits: Some(table),
            bound_bits: Some(20),
        };
        let got = self.s.confidential().zether_anon_audit_scan(r).await;
        assert_eq!(self.store.1.load(SeqCst), before, "the store was used");
        (got, trace(&self.c))
    }
}

fn value(v: u64) -> ZetherAnonAuditAmount {
    ZetherAnonAuditAmount::Value {
        amount: v.to_string(),
    }
}

fn amounts(a: &ZetherAnonAudit) -> Vec<ZetherAnonAuditAmount> {
    a.deposits.iter().map(|d| d.amount.clone()).collect()
}

/// ZAP-0077's rotation with A alone, then B alone: each reads its own epoch's records and holds the other's as refused at
/// their positions, the later ones after a refusal included; an absent copy is not the genuine 0 beside it; both scans
/// send the same requests, in the same order, and so does a second scan: nothing was kept.
#[tokio::test(flavor = "multi_thread")]
async fn each_auditor_reads_its_own_epoch() {
    use ZetherAnonAuditAmount::{Absent, Public, Refused};
    let a = A::rotated().await;
    a.scan(0).await.0.unwrap(); // the node's chain checked, once
    let (first, sent) = a.scan(0).await;
    let first = first.unwrap();
    let copies: Vec<_> = (0..4).map(|i| value(1000 + i)).chain([Refused]).collect();
    assert_eq!(amounts(&first), copies);
    let public = Public {
        amount: "100".into(),
    };
    let seen = |x: &ZetherAnonAudit| -> Vec<_> {
        let of = |s: &ZetherAnonAuditSpend| (s.kind, s.payout.clone(), s.link.clone());
        x.spends.iter().map(of).collect()
    };
    let link = |i| ZetherAnonAuditLink::Label {
        label: hex(&a.label(i)),
    };
    let none = ZetherAnonAuditLink::Refused;
    let want = vec![
        (3, value(250), link(0)),
        (3, Absent, link(1)),
        (3, value(0), link(2)),
        (1, public.clone(), link(3)),
        (3, Refused, none.clone()),
    ];
    assert_eq!(seen(&first), want);
    for (i, s) in (0..).zip(&first.spends) {
        assert_eq!((s.position, &s.nf), (i, &hex(&a.nf(i))));
    }

    let (second, sent_b) = a.scan(1).await;
    let second = second.unwrap();
    let copies: Vec<_> = vec![Refused; 4].into_iter().chain([value(1004)]).collect();
    assert_eq!(amounts(&second), copies);
    let want = vec![
        (3, Refused, none.clone()),
        (3, Refused, none.clone()),
        (3, Refused, none.clone()),
        (1, public, none),
        (3, value(120), link(4)),
    ];
    assert_eq!(seen(&second), want);
    assert_eq!(sent, sent_b, "the trace names the auditor");
    let (slots, _) = token_slots(&a.c, &a.token);
    for i in 0..5 {
        let l = keyed("auditorLinks[V].pointer", &a.nf(i));
        assert!(slots.contains(&hx(&l)), "the link of spend {i}");
        assert!(
            slots.contains(&hx(&keyed("leaves[U]", &be(i)))),
            "not from 0"
        );
    }
    let (again, sent_again) = a.scan(0).await;
    assert_eq!((again.unwrap(), sent_again), (first, sent));
}

/// The same rotation over copies the prover made and the contract verified (`auditors_bundle`, `auditors_compact`: the seed's
/// accounts 2 and 3): each auditor reads its own epoch's deposits, the unspent one too, credits and links, and nothing of the
/// other's; both send the same requests.
#[tokio::test(flavor = "multi_thread")]
async fn each_auditor_reads_its_proved_copies() {
    use ZetherAnonAuditAmount::Refused;
    for name in ["auditors_bundle", "auditors_compact"] {
        let a = A::over(name, "final").await;
        let link = |i| ZetherAnonAuditLink::Label {
            label: hex(&a.label(i)),
        };
        let none = ZetherAnonAuditLink::Refused;
        a.scan(2).await.0.unwrap(); // the node's chain checked, once
        let mut sent = vec![];
        for (account, deposits, spends) in [
            (
                2,
                [value(1000), value(1000), Refused],
                [(value(250), link(0)), (Refused, none.clone())],
            ),
            (
                3,
                [Refused, Refused, value(1000)],
                [(Refused, none.clone()), (value(120), link(2))],
            ),
        ] {
            let (got, s) = a.scan(account).await;
            let got = got.unwrap();
            assert_eq!(amounts(&got), deposits, "{name}, account {account}");
            let seen = got
                .spends
                .iter()
                .map(|x| (x.payout.clone(), x.link.clone()));
            let seen: Vec<_> = seen.collect();
            assert_eq!(seen, spends, "{name}, account {account}");
            sent.push(s);
        }
        assert_eq!(sent[0], sent[1], "{name}: the trace names the auditor");
    }
}

/// ABS-0008 on a token created with an auditor list (bit 32): the auditor of a deposit's transfer is the one its two words name,
/// the shared one of the recorded epoch by the written bit, or a listed one by its UA under its own key; a record that names
/// neither (a node that answers zero) is refused alone.
#[tokio::test(flavor = "multi_thread")]
async fn auditor_of_a_deposit_by_its_two_words() {
    let a = A::rotated().await;
    // `auditorList`: byte 26 of slot 0
    let mut modes = get(&a.c, &a.token, &z(0));
    modes[31 - 26] = 1;
    put(&a.c, &a.token, &z(0), &modes);
    let refs: Vec<W> = (0..5)
        .map(|i| get(&a.c, &a.token, &keyed("deposits[V].ref", &a.label(i))))
        .collect();
    for (i, r) in refs.iter().enumerate() {
        // `shared`: byte 5 beside the epoch; left out for deposits 2 (listed) and 3 (nothing)
        let slot = map_slot(r, &z(17));
        let mut w = get(&a.c, &a.token, &slot);
        w[31 - 5] = u8::from(i != 2 && i != 3);
        put(&a.c, &a.token, &slot, &w);
    }
    let ua = a.keys[0].ua();
    put(&a.c, &a.token, &map_slot(&refs[2], &z(24)), &ua);
    a.put_bytes(&add(&map_slot(&ua, &z(20)), 1), &a.keys[0].y());
    let got = a.scan(0).await.0.unwrap();
    let refused = ZetherAnonAuditAmount::Refused;
    let want = [
        value(1000),
        value(1001),
        value(1002),
        refused.clone(),
        refused,
    ];
    assert_eq!(amounts(&got), want);
}

/// Hidden deposits spent or not, inline or by their SSTORE2 record, whose copies were left out: `Absent` for whoever asks,
/// never 0; public ones their denomination; a spend without a link `Absent`.
#[tokio::test(flavor = "multi_thread")]
async fn left_out_copies_are_absent() {
    for (name, at) in [("dummy_lineage", "unspent"), ("lineage_compact", "final")] {
        let a = A::over(name, at).await;
        let got = a.scan(0).await.0.unwrap();
        assert_eq!(got.spends.is_empty(), at == "unspent", "{name}");
        for d in &got.deposits {
            let word = get(&a.c, &a.token, &keyed("deposits[V].source", &w32(&d.label)));
            let want = if word[23] == HIDDEN {
                ZetherAnonAuditAmount::Absent
            } else {
                let r = get(&a.c, &a.token, &keyed("deposits[V].ref", &w32(&d.label)));
                ZetherAnonAuditAmount::Public {
                    amount: u64::from_be_bytes(r[..8].try_into().unwrap()).to_string(),
                }
            };
            assert_eq!(d.amount, want, "{name} {}", d.position);
        }
        assert!(amounts(&got).contains(&ZetherAnonAuditAmount::Absent));
        for s in &got.spends {
            // the credits' copies are for the history's auditor
            let want = match s.kind {
                3 => (
                    ZetherAnonAuditLink::Refused,
                    &ZetherAnonAuditAmount::Refused,
                ),
                _ => (ZetherAnonAuditLink::Absent, &s.payout),
            };
            assert_eq!((s.link.clone(), &s.payout), want, "{name} {}", s.position);
        }
    }
}

/// A record whose words do not hold together is refused alone, the ones after it read; the requests are the same.
#[tokio::test(flavor = "multi_thread")]
async fn one_bad_record_does_not_end_the_scan() {
    let a = A::rotated().await;
    a.scan(0).await.0.unwrap(); // the node's chain checked, once
    let (_, sent) = a.scan(0).await;
    let slot = keyed("deposits[V].sendCounter", &a.label(1));
    let mut w = get(&a.c, &a.token, &slot);
    w[21] ^= 1;
    put(&a.c, &a.token, &slot, &w);
    let (got, sent_bad) = a.scan(0).await;
    let got = amounts(&got.unwrap());
    let refused = ZetherAnonAuditAmount::Refused;
    assert_eq!(
        got[..4],
        [value(1000), refused, value(1002), value(1003)],
        "{got:?}"
    );
    assert_eq!(sent, sent_bad);
}

/// PFS-0024: an excluded deposit is shown with the reference of its exclusion, every other with none.
#[tokio::test(flavor = "multi_thread")]
async fn an_exclusion_has_its_reference() {
    let a = A::rotated().await;
    let refs = |x: &ZetherAnonAudit| -> Vec<_> {
        let of = |d: &ZetherAnonAuditDeposit| (d.excluded, d.exclude_ref.clone());
        x.deposits.iter().map(of).collect()
    };
    let got = a.scan(0).await.0.unwrap();
    assert_eq!(refs(&got), vec![(false, None); 5]);
    let label = a.label(1);
    let slot = keyed("deposits[V].excluded", &label);
    let mut w = get(&a.c, &a.token, &slot);
    w[22] = 1;
    put(&a.c, &a.token, &slot, &w);
    put(
        &a.c,
        &a.token,
        &keyed("deposits[V].excludeRef", &label),
        &[7; 32],
    );
    let mut want = vec![(false, None); 5];
    want[1] = (true, Some(hex(&[7; 32])));
    assert_eq!(refs(&a.scan(0).await.0.unwrap()), want);
}

/// A table size there is none of refuses the scan, never each record of it, and asks nothing.
#[tokio::test(flavor = "multi_thread")]
async fn no_such_table_refuses_the_scan() {
    let a = A::rotated().await;
    let (got, sent) = a.scan_with(0, 99).await;
    assert!(matches!(got, Err(SdkError::Argument)), "{got:?}");
    assert_eq!(sent, Vec::<Value>::new());
}

/// A copy above the device's bound is named so, its record kept at its position.
#[tokio::test(flavor = "multi_thread")]
async fn copy_above_the_bound_is_named() {
    let a = A::rotated().await;
    let slot = keyed("poolCredits[V].record", &a.nf(0));
    let mut credit = a.bytes(&slot);
    credit[384..].copy_from_slice(&copy(&a.keys[0], Fr::<B>::from((1u64 << 20) + 1), 7));
    a.put_bytes(&slot, &credit);
    let got = a.scan(0).await.0.unwrap();
    assert_eq!(got.spends[0].payout, ZetherAnonAuditAmount::AboveBound);
    assert_eq!(
        got.spends[2].payout,
        value(0),
        "control: a copy in the bound"
    );
}

/// A page the node gives wrongly fails the whole scan: no part of a result, and the key was never used.
#[tokio::test(flavor = "multi_thread")]
async fn failed_read_fails_the_scan() {
    let a = A::rotated().await;
    let slot = keyed("leaves[U]", &be(0));
    let mut w = get(&a.c, &a.token, &slot);
    w[31] ^= 1;
    put(&a.c, &a.token, &slot, &w);
    let before = a.s.heavy_peak();
    let e = a.scan(0).await.0.unwrap_err();
    assert!(is_node_fault(&e), "{e:?}");
    assert_eq!(a.s.heavy_peak(), before, "a recovery ran");
}
