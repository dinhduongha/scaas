// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Tasks 11, 13 and 14: the receive calls over the fake chain, the UA registry's words at the layout's
//! pins (`namespaces.json`). Every refusal beside its control. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::confidential::pool_read::tests::fake_chain::{
    checkpoints, fake, keccak_hex, uid_of, Fake, CHAIN_ID,
};
use crate::confidential::pool_read::tests::{
    history, pool_fake, publish, put as put_word, register, serve, FACTORY, REGISTRY,
};
use crate::vault::{ImportWords, MemoryStore, Unlock};
use crate::{ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, SdkConfig};
use scaas_ua::wallet::SecretBytes;
use zeroize::Zeroizing;

const PASS: &str = "river-otter-7 ünï";
const KIND: u16 = 0x0101;

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

pub(crate) fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "Ok")
}

/// `pq_kat`'s main set over the chain "local" that holds the token, and "other", another chain of the same registry address.
pub(crate) struct R {
    pub s: Arc<Sdk>,
    pub c: Fake,
    other: Fake,
    pub token: String,
    pub uid: String,
    pub seed: String,
    pub ua: W,
}

fn profile(key: &str, url: &str, uid: &str, id: u64, gateways: Vec<String>) -> ChainProfile {
    let gateways = gateways.into_iter().map(|url| EndpointConfig {
        url,
        class: scaas_rpc::Class::Named,
        label: None,
        auth: None,
    });
    ChainProfile {
        key: key.into(),
        family: Family::Evm,
        chain_id: Some(id),
        chain_uid: uid.into(),
        rpc: vec![EndpointConfig {
            url: url.into(),
            class: scaas_rpc::Class::Named,
            label: None,
            auth: None,
        }],
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways: gateways.collect(),
        registry: Some(REGISTRY.into()),
        factory: Some(FACTORY.into()),
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: Some(1 << 24),
        gas: Default::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        gas_opt_in: vec![crate::op::gas::REFERENCE.into()],
        dexes: vec![],
        wrappers: vec![],
        tokens: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    }
}

/// `pq_kat`'s words in `s`: the seed's id.
async fn pq_kat(s: &Arc<Sdk>) -> String {
    let keys = crate::confidential::pool::rows_tests::load("ua/keys.json");
    let all = keys["mnemonics"].as_array().unwrap();
    let m = all.iter().find(|m| m["id"] == "pq_kat").unwrap();
    let import = ImportWords {
        label: "main".into(),
        words: sec(m["words"].as_str().unwrap()),
        vault_passphrase: sec(PASS),
    };
    s.vault().import_words(import).await.unwrap().id
}

impl R {
    pub async fn new() -> R {
        R::over("lineage_bundle", "final", vec![]).await
    }

    /// The same over the pool history `name` at `at`, with the gateways at `gateways`.
    pub async fn over(name: &str, at: &str, gateways: Vec<String>) -> R {
        let h = history(name);
        let (c, token) = pool_fake(h, at, None).await;
        let other = fake();
        let genesis = format!("0x{}", "77".repeat(32));
        let (id, other_uid) = {
            let mut o = other.lock().unwrap();
            o.genesis = genesis.clone();
            (o.chain_id, uid_of(&genesis))
        };
        let (url, url2) = (serve(c.clone()).await, serve(other.clone()).await);
        let uid = h["chainUid"].as_str().unwrap().to_owned();
        let s = Sdk::open_with_checkpoints(
            SdkConfig {
                chain_profiles: vec![
                    profile("local", &url, &uid, CHAIN_ID, gateways),
                    profile("other", &url2, &other_uid, id, vec![]),
                ],
                store: MemoryStore::new(),
                authenticator: None,
                rp_id: None,
                runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
                limits: Limits::default(),
                clock: None,
                gas_tables: vec![],
            },
            checkpoints(&[&url]),
        )
        .await
        .unwrap();
        let seed = pq_kat(&s).await;
        let set = open_set(&s, &seed).unwrap();
        let ua = set.wallet.ua_key(KIND, 0, 0).unwrap().ua().unwrap();
        for f in [&c, &other] {
            register(f, &ua, KIND);
            let mut f = f.lock().unwrap();
            f.native_balance = u64::MAX / 2;
            // an unpublished record, as the registry's view answers it
            let sel = &keccak_hex(b"paymentKemAt(bytes32,uint8,uint64)")[..10];
            let zero = [0x60u64, 0, 0xe0, 0, 0x60, 0, 0, 0];
            let out: String = zero.iter().map(|w| format!("{w:064x}")).collect();
            f.answers
                .push((REGISTRY.into(), sel.into(), format!("0x{out}")));
        }
        R {
            s,
            c,
            other,
            token,
            uid,
            seed,
            ua,
        }
    }

    /// Another SDK instance over the same chain with its own store, the same words imported: the instance and its seed's id.
    /// `edit` changes its chain profile.
    pub async fn peer(&self, edit: impl FnOnce(&mut crate::ChainProfile)) -> (Arc<Sdk>, String) {
        let mut chain = self.s.chain("local").unwrap().chain_profile.clone();
        edit(&mut chain);
        let url = chain.rpc[0].url.clone();
        let config = SdkConfig {
            chain_profiles: vec![chain],
            store: MemoryStore::new(),
            authenticator: None,
            rp_id: None,
            runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
            limits: Limits {
                watch_poll_ms: 20,
                ..Limits::default()
            },
            clock: None,
            gas_tables: vec![],
        };
        let s = Sdk::open_with_checkpoints(config, checkpoints(&[&url])).await;
        let s = s.unwrap();
        let seed = pq_kat(&s).await;
        (s, seed)
    }

    /// A new process of this wallet: another instance over its own store, unlocked.
    pub async fn reopened(&self) -> Arc<Sdk> {
        let of = |k: &str| self.s.chain(k).unwrap().chain_profile.clone();
        let chains = vec![of("local"), of("other")];
        let url = chains[0].rpc[0].url.clone();
        let config = SdkConfig {
            chain_profiles: chains,
            store: self.s.store.clone(),
            authenticator: None,
            rp_id: None,
            runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
            limits: Limits::default(),
            clock: None,
            gas_tables: vec![],
        };
        let s = Sdk::open_with_checkpoints(config, checkpoints(&[&url])).await;
        let s = s.unwrap();
        let how = Unlock::Passphrase(sec(PASS));
        s.vault().unlock(self.seed.clone(), how).await.unwrap();
        s
    }

    fn req(&self, version: u64) -> ZetherAnonReceiveRequest {
        ZetherAnonReceiveRequest {
            seed: self.seed.clone(),
            key: KeyRef::Ua {
                seed: self.seed.clone(),
                kind: KIND,
                account: 0,
                index: 0,
            },
            chain: "local".into(),
            token: self.token.clone(),
            version,
            k: None,
            dedicate: None,
            unnamed_key: false,
            no_republication: false,
            payer: Some(KeyRef::Native {
                seed: self.seed.clone(),
                network: "evm".into(),
                index: 0,
            }),
        }
    }

    fn dedicated(&self, version: u64) -> ZetherAnonReceiveRequest {
        ZetherAnonReceiveRequest {
            dedicate: Some(vec![]),
            ..self.req(version)
        }
    }

    pub fn api(&self) -> Arc<super::super::Confidential> {
        self.s.confidential()
    }

    pub fn h(&self) -> ZetherPoolSpend {
        let uid = unhex(&self.uid).unwrap().try_into().unwrap();
        let token = crate::op::addr20(&self.token).unwrap();
        spend(&self.s, &self.seed, self.ua, uid, token).unwrap().1
    }

    /// The registry of `c` lists this wallet's own keys of `versions`.
    pub fn lists(&self, c: &Fake, versions: &[u64]) {
        let h = self.h();
        let own: Vec<_> = (versions.iter())
            .map(|v| (*v, h.kem_pk_hash(*v).unwrap()))
            .collect();
        publish(c, &self.ua, &own);
    }

    /// The token's `n` published requests, the last under `version`.
    fn requests(&self, n: u64, version: u64) {
        let list = list_slot(&self.ua, &crate::op::addr20(&self.token).unwrap());
        put_word(&self.c, REGISTRY, &list, &be(n));
        let last = add(&scaas_ua::keccak256(&list), 4 * (n - 1));
        put_word(&self.c, REGISTRY, &last, &be(version));
    }

    pub async fn confirm(&self, entries: Vec<ZetherAnonDedication>) -> &'static str {
        code(
            self.api()
                .zether_anon_dedications_confirm(self.req(1), entries)
                .await,
        )
    }

    pub fn entry(&self, version: u64) -> ZetherAnonDedication {
        ZetherAnonDedication {
            chain_uid: self.uid.clone(),
            token: self.token.clone(),
            version,
        }
    }

    async fn send(&self, p: Arc<ZetherAnonReceive>) -> Result<ZetherAnonReceived, SdkError> {
        let q = self.api().zether_anon_receive_quote(p.clone()).await?;
        let terms = p.terms();
        self.api().zether_anon_receive_submit(p, q, terms).await
    }

    /// The transactions the chain holds once `n` were sent (the send runs on after the submit).
    pub async fn sent(&self, n: usize) -> Vec<String> {
        for _ in 0..100 {
            if self.c.lock().unwrap().sent.len() >= n {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        self.c.lock().unwrap().sent.clone()
    }

    async fn owed(&self) -> Vec<ZetherAnonOwed> {
        self.api()
            .zether_anon_receive_owed(self.req(1))
            .await
            .unwrap()
    }

    /// A new process: what the memory of this one held is gone.
    fn restart(&self) {
        confirmed(&self.s).clear();
    }
}

fn kem(steps: &[ZetherAnonReceiveStep]) -> Vec<String> {
    steps
        .iter()
        .map(|s| match s {
            ZetherAnonReceiveStep::PublishKem { version, .. } => format!("kem {version}"),
            ZetherAnonReceiveStep::Request { version, k } => format!("request {version}/{k}"),
            ZetherAnonReceiveStep::PublishRequest { version, k, .. } => {
                format!("publish {version}/{k}")
            }
        })
        .collect()
}

/// ZAP-0077's first-receive row: the steps of each call on registries that list nothing, only 1, only 7 (dedicated) and
/// both: version 1 first, a version never sent twice, the request last.
#[tokio::test(flavor = "multi_thread")]
async fn first_receive_steps_by_registry() {
    let t = R::new().await;
    let api = t.api();
    let p = api.zether_anon_publish_kem(t.req(1)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["kem 1"]);
    let p = api.zether_anon_publish_kem(t.dedicated(7)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["kem 1", "kem 7"]);
    let p = api.zether_anon_request(t.dedicated(7)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["kem 1", "kem 7", "request 7/1"]);
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let p = api.zether_anon_request(t.req(1)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["request 1/1"]);
    let p = api
        .zether_anon_publish_request(t.dedicated(7))
        .await
        .unwrap();
    assert_eq!(kem(&p.steps()), ["kem 7", "publish 7/1"]);
    // only 7, this token's: version 1 alone is sent, by each of the three calls
    let t = R::new().await;
    let api = t.api();
    t.lists(&t.c, &[7]);
    assert_eq!(t.confirm(vec![t.entry(7)]).await, "Ok");
    let p = api.zether_anon_publish_kem(t.dedicated(7)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["kem 1"]);
    let p = api.zether_anon_request(t.req(7)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["kem 1", "request 7/1"]);
    let p = api.zether_anon_publish_request(t.req(7)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["kem 1", "publish 7/1"]);
    assert!(t.sent(0).await.is_empty(), "a plan sent something");
}

/// ZAP-0078's owed-step record: between the steps neither store holds a signature of a later step nor a confirmation; the next step waits for the
/// record at the final block, then goes on the confirmation of this process, each once; the request is issued last.
#[tokio::test(flavor = "multi_thread")]
async fn first_receive_holds_nothing_signed() {
    let t = R::new().await;
    let api = t.api();
    let p = api.zether_anon_request(t.dedicated(7)).await.unwrap();
    // other terms than those shown sign nothing
    let q = api.zether_anon_receive_quote(p.clone()).await.unwrap();
    let r = api.zether_anon_receive_submit(p.clone(), q, vec![]).await;
    assert_eq!(code(r), "ConfirmationMissing");
    let got = t.send(p.clone()).await.unwrap();
    let group = got.owed.clone().unwrap();
    assert_eq!(t.sent(1).await.len(), 1);
    assert_eq!(code(t.send(p).await), "PreparedStale", "submitted once");
    assert_eq!(crate::op::state::rows(&t.s).await.unwrap().len(), 1);
    let me_req = t.req(1);
    let me = Me::of(&t.s, &me_req).await.unwrap();
    let sealed = get(&me.ua_at, &owed_name(&group)).await.unwrap().unwrap();
    let o = serde_json::to_string(&open_owed(&me.h, &sealed).unwrap()).unwrap();
    assert!(!o.contains("signature") && !o.contains("confirm"), "{o}");
    // the record is not there yet: nothing more is signed
    let go = || api.zether_anon_receive_resume(t.req(1), group.clone());
    assert_eq!(go().await.unwrap(), None);
    assert_eq!(t.sent(1).await.len(), 1);
    // the seed locked at finality: the step waits for the unlock, then goes with no new confirmation
    t.lists(&t.c, &[1]);
    t.s.vault().lock(t.seed.clone()).await;
    assert_eq!(code(go().await), "WalletLocked");
    let pass = Unlock::Passphrase(sec(PASS));
    t.s.vault().unlock(t.seed.clone(), pass).await.unwrap();
    assert!(t.owed().await[0].confirmed);
    assert_eq!(go().await.unwrap().unwrap().owed, Some(group.clone()));
    assert_eq!(t.sent(2).await.len(), 2);
    t.lists(&t.c, &[1, 7]);
    let last = go().await.unwrap().unwrap();
    let form: Value = serde_json::from_str(&last.request.unwrap()).unwrap();
    assert_eq!(form["kemVersion"], "0x0000000000000007");
    assert_eq!((last.op, last.owed), (None, None));
    assert_eq!(t.sent(2).await.len(), 2, "the request is off chain");
    assert!(t.owed().await.is_empty());
}

/// Owner 2026-12-22: after a restart an owed step is signed only on a new confirmation; before it nothing is signed or sent.
/// A record changed in one byte opens no step.
#[tokio::test(flavor = "multi_thread")]
async fn owed_step_not_signed_after_restart_without_confirmation() {
    let t = R::new().await;
    let api = t.api();
    let p = api.zether_anon_publish_kem(t.dedicated(7)).await.unwrap();
    let group = t.send(p).await.unwrap().owed.unwrap();
    t.sent(1).await;
    t.lists(&t.c, &[1]);
    t.restart();
    let r = api
        .zether_anon_receive_resume(t.req(1), group.clone())
        .await;
    assert_eq!(code(r), "ConfirmationMissing");
    let owed = t.owed().await;
    assert_eq!((owed.len(), owed[0].confirmed), (1, false));
    let next = || api.zether_anon_receive_next(t.req(1), group.clone());
    let p = next().await.unwrap().unwrap();
    assert_eq!(kem(&p.steps()), ["kem 7"]);
    assert_eq!(t.sent(1).await.len(), 1, "planned, not sent");
    // one byte of the record changed
    let me_req = t.req(1);
    let me = Me::of(&t.s, &me_req).await.unwrap();
    let name = owed_name(&group);
    let sealed = get(&me.ua_at, &name).await.unwrap().unwrap();
    let mut bad = sealed.clone().into_bytes();
    let i = bad.len() - 5;
    bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
    put(&me.ua_at, &name, &String::from_utf8(bad).unwrap())
        .await
        .unwrap();
    assert_eq!(code(next().await), "Aead");
    assert_eq!(t.sent(1).await.len(), 1);
    put(&me.ua_at, &name, &sealed).await.unwrap();
    // the new confirmation: one new row
    assert_eq!(t.send(p).await.unwrap().owed, None);
    assert_eq!(t.sent(2).await.len(), 2);
    assert!(t.owed().await.is_empty());
}

/// ZAP-0078: a step that fails a check when it is planned is refused by name and its record deleted; a first write that
/// ended without its record leaves nothing owed.
#[tokio::test(flavor = "multi_thread")]
async fn owed_step_failing_a_check_or_a_dead_wait_is_deleted() {
    for dead in [false, true] {
        let t = R::new().await;
        let api = t.api();
        let p = api.zether_anon_publish_kem(t.dedicated(7)).await.unwrap();
        let group = t.send(p).await.unwrap().owed.unwrap();
        t.sent(1).await;
        let next = api.zether_anon_receive_next(t.req(1), group);
        if dead {
            // the payer's nonce went to another transaction
            t.c.lock().unwrap().tx_count += 1;
            assert!(next.await.map(|p| p.is_none()).unwrap());
        } else {
            t.lists(&t.c, &[1]);
            // another device published 7 with another seed's key
            let h = t.h();
            let own = h.kem_pk_hash(1).unwrap();
            publish(&t.c, &t.ua, &[(1, own), (7, [9; 32])]);
            assert_eq!(code(next.await), "KemKeyNotOwn");
        }
        assert!(t.owed().await.is_empty(), "dead={dead}");
        assert_eq!(t.sent(1).await.len(), 1);
    }
}

/// ZAP-0087: the refusals of the dedications, each beside its control: before the confirmation; a version another device
/// published; a version another token's; another version for a token with its own; a version used on another chain; the
/// common dedication only with every pair chosen; version 1.
#[tokio::test(flavor = "multi_thread")]
async fn dedication_conflicts_refused() {
    let t = R::new().await;
    let api = t.api();
    t.lists(&t.c, &[1, 7]);
    let ask = |r| async { code(api.zether_anon_request(r).await) };
    let kem_ask = |r| async { code(api.zether_anon_publish_kem(r).await) };
    assert_eq!(ask(t.req(1)).await, "KemDedicationsUnconfirmed");
    assert_eq!(t.confirm(vec![t.entry(7)]).await, "Ok");
    assert_eq!(ask(t.req(7)).await, "Ok");
    assert_eq!(ask(t.req(1)).await, "KemVersionDedicated", "its own is 7");
    let mut elsewhere = t.req(7);
    elsewhere.token = format!("0x{}", "ab".repeat(20));
    assert_eq!(ask(elsewhere.clone()).await, "KemVersionDedicated");
    elsewhere.version = 1;
    assert_eq!(ask(elsewhere.clone()).await, "Ok", "the shared version");
    t.lists(&t.c, &[1, 7, 9]);
    elsewhere.version = 9;
    assert_eq!(ask(elsewhere.clone()).await, "KemDedicationsUnconfirmed");
    assert_eq!(
        kem_ask(t.dedicated(9)).await,
        "KemVersionDedicated",
        "a used version"
    );
    // a new dedication of the other token: version 5 unused here, used on the other chain, then unused
    elsewhere.dedicate = Some(vec![]);
    elsewhere.version = 5;
    t.lists(&t.other, &[5]);
    assert_eq!(kem_ask(elsewhere.clone()).await, "KemVersionDedicated");
    t.lists(&t.other, &[]);
    assert_eq!(kem_ask(elsewhere.clone()).await, "Ok");
    elsewhere.version = 1;
    assert_eq!(
        kem_ask(elsewhere).await,
        "KemVersionDedicated",
        "the shared one"
    );
    // the token of another chain under 7 as well: only with both pairs chosen
    let mut there = t.dedicated(7);
    there.chain = "other".into();
    assert_eq!(kem_ask(there.clone()).await, "KemVersionDedicated");
    there.dedicate = Some(vec![t.entry(7)]);
    let p = api.zether_anon_publish_kem(there).await.unwrap();
    let ZetherAnonReceiveTerm::Dedicated { tokens, .. } = &p.terms()[0] else {
        panic!("{:?}", p.terms());
    };
    assert_eq!(tokens.len(), 2, "both pairs are shown");
    assert!(t.sent(0).await.is_empty() && t.other.lock().unwrap().sent.is_empty());
}

/// ZAP-0053's gap: `k` 0 and 21 refused with no scanned note, 20 taken; the default one above every issued one, kept over
/// a restart, and refused at the limit; an own version's `kemPkHash` alone is issued under.
#[tokio::test(flavor = "multi_thread")]
async fn request_index_rules() {
    let t = R::new().await;
    let api = t.api();
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let k = |k| ZetherAnonReceiveRequest { k, ..t.req(1) };
    for bad in [0, 21] {
        let r = api.zether_anon_request(k(Some(bad))).await;
        assert_eq!(code(r), "Argument", "k {bad}");
    }
    for want in [1u32, 2] {
        let p = api.zether_anon_request(k(None)).await.unwrap();
        let form: Value = serde_json::from_str(&t.send(p).await.unwrap().request.unwrap()).unwrap();
        assert_eq!(form["k"], format!("0x{want:08x}"));
        t.restart();
    }
    let p = api.zether_anon_request(k(Some(20))).await.unwrap();
    t.send(p).await.unwrap();
    assert_eq!(code(api.zether_anon_request(k(None)).await), "Argument");
    publish(&t.c, &t.ua, &[(1, [3; 32])]);
    let r = api.zether_anon_request(k(Some(3))).await;
    assert_eq!(code(r), "KemKeyNotOwn");
}

/// ZAP-0077's payment KEM row: a late dedication republishes the token's request under its version, once, when asked; the
/// notice names the version payers use until it lands; without a payer nothing is planned.
#[tokio::test(flavor = "multi_thread")]
async fn late_dedication_republishes_once() {
    let t = R::new().await;
    let api = t.api();
    t.lists(&t.c, &[1]);
    t.requests(2, 1);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let p = api.zether_anon_publish_kem(t.dedicated(7)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["kem 7", "publish 7/1"]);
    let notice = ZetherAnonPaymentNotice {
        published: Some(1),
        pending: false,
    };
    assert!(p.terms().contains(&ZetherAnonReceiveTerm::Notice(notice)));
    let none = ZetherAnonReceiveRequest {
        no_republication: true,
        ..t.dedicated(7)
    };
    let p2 = api.zether_anon_publish_kem(none).await.unwrap();
    assert_eq!(kem(&p2.steps()), ["kem 7"]);
    let unpaid = ZetherAnonReceiveRequest {
        payer: None,
        ..t.dedicated(7)
    };
    let r = api.zether_anon_publish_kem(unpaid).await;
    assert_eq!(code(r), "SubmitPathNone");
    let group = t.send(p).await.unwrap().owed.unwrap();
    t.sent(1).await;
    t.lists(&t.c, &[1, 7]);
    let r = api.zether_anon_receive_resume(t.req(1), group).await;
    assert!(r.unwrap().unwrap().op.is_some());
    assert_eq!(t.sent(2).await.len(), 2);
    let v = api.zether_anon_versions(t.req(1)).await.unwrap();
    assert!(v.notice.pending, "anyone may land it");
    t.requests(3, 7);
    let v = api.zether_anon_versions(t.req(1)).await.unwrap();
    assert_eq!((v.notice.published, v.notice.pending), (Some(7), false));
}

/// `SSTORE2.writeChunks` at `slot`: one piece at `ptr`.
fn blob(c: &Fake, slot: &W, ptr: u8, data: &[u8]) {
    put_word(c, REGISTRY, slot, &be(1));
    let at = [ptr; 20];
    put_word(c, REGISTRY, &scaas_ua::keccak256(slot), &pad(&at));
    code_at(c, at, data);
}

fn code_at(c: &Fake, at: [u8; 20], data: &[u8]) {
    let code = [&[0u8][..], data].concat();
    c.lock().unwrap().code.insert(hex(&at), hex(&code));
}

/// ZAP-0054, ZAP-0056 "Paying by UA alone": the request this wallet signed and landed is read back as the form it issues; none
/// published, a signature, a key or a word altered, and a key record that is not the hash the request names are refused.
#[tokio::test(flavor = "multi_thread")]
async fn published_request_read_and_verified() {
    let t = R::new().await;
    let api = t.api();
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let read = || api.zether_anon_published_request("local".into(), hex(&t.ua), t.token.clone());
    assert_eq!(code(read().await), "AnonRequestNone");
    let p = api.zether_anon_publish_request(t.req(1)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["publish 1/1"]);
    t.send(p).await.unwrap();
    // what the registry stores of it, from the signed request this wallet keeps
    let me_req = t.req(1);
    let me = Me::of(&t.s, &me_req).await.unwrap();
    let kept = me.pending(0).await.unwrap().remove(0);
    let set = open_set(&t.s, &t.seed).unwrap();
    let k = set.wallet.ua_key(KIND, 0, 0).unwrap();
    let scaas_ua::wallet::KeyRef::Ua { key_data, .. } = scaas_ua::wallet::Signer::key_ref(&k)
    else {
        unreachable!()
    };
    let abi = |b: &[u8]| {
        let mut out = [be(0x40), be(0x40 + 32 + b.len().div_ceil(32) as u64 * 32)].concat();
        out.extend(be(b.len() as u64));
        out.extend(b);
        out.resize(out.len().div_ceil(32) * 32, 0);
        out.extend(be(0));
        out
    };
    blob(&t.c, &map_slot(&t.ua, &be(6)), 0x61, &abi(&key_data));
    let r = me.record(1).unwrap();
    let sig = standalone::sign_kem(&t.s, &me.signer, &t.seed, &r)
        .await
        .unwrap();
    let of = map_slot(&be(1), &map_slot(&t.ua, &be(27)));
    let record = [&r.kem_pk[..], &sig].concat();
    blob(&t.c, &map_slot(&be(1), &of), 0x62, &record);
    let list = list_slot(&t.ua, &me.h.token());
    let e = scaas_ua::keccak256(&list);
    put_word(&t.c, REGISTRY, &list, &be(1));
    let mut w0 = be(1);
    w0[..20].copy_from_slice(&[0x63; 20]);
    w0[20..24].copy_from_slice(&kept.k.to_be_bytes());
    put_word(&t.c, REGISTRY, &e, &w0);
    let word_of = |h: &str| -> W { unhex(h).unwrap().try_into().unwrap() };
    let a_k = word_of(&kept.a_k);
    put_word(&t.c, REGISTRY, &add(&e, 1), &a_k);
    put_word(&t.c, REGISTRY, &add(&e, 3), &word_of(&kept.kem_pk_hash));
    let sig = unhex(&kept.signature).unwrap();
    code_at(&t.c, [0x63; 20], &sig);
    let got: Value = serde_json::from_str(&read().await.unwrap()).unwrap();
    let hash = me.h.kem_pk_hash(1).unwrap();
    assert_eq!(got, issue(&me.h, 1, 1, &hash).unwrap());
    // each altered alone
    let mut bad = sig.clone();
    bad[40] ^= 1;
    code_at(&t.c, [0x63; 20], &bad);
    assert_eq!(code(read().await), "AnonRequestUnverified");
    code_at(&t.c, [0x63; 20], &sig);
    put_word(&t.c, REGISTRY, &add(&e, 1), &be(5));
    assert_eq!(code(read().await), "AnonRequestUnverified");
    put_word(&t.c, REGISTRY, &add(&e, 1), &a_k);
    let mut other = record.clone();
    other[100] ^= 1;
    code_at(&t.c, [0x62; 20], &other);
    assert_eq!(code(read().await), "AnonRequestUnverified");
    code_at(&t.c, [0x62; 20], &record);
    let own = map_slot(&be(1), &map_slot(&be(1), &map_slot(&t.ua, &be(28))));
    put_word(&t.c, REGISTRY, &own, &be(4));
    assert_eq!(code(read().await), "KemHashMismatch");
    put_word(&t.c, REGISTRY, &own, &hash);
    assert_eq!(code(read().await), "Ok");
    // the pointer list's length is held before a piece is read
    put_word(&t.c, REGISTRY, &map_slot(&be(1), &of), &be(1 << 40));
    assert_eq!(code(read().await), "AnonRequestUnverified");
}
