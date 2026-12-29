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
use crate::account::standalone;
use crate::confidential::pool::spend;
use crate::confidential::pool_read::tests::fake_chain::{
    checkpoints, fake, keccak_hex, uid_of, Fake, CHAIN_ID,
};
use crate::confidential::pool_read::tests::{
    history, number_of_hash, pool_fake, publish, put as put_word, register, serve, FACTORY,
    REGISTRY,
};
use crate::confidential::pool_store::by_id::{reader, shelf};
use crate::confidential::pool_store::{open_set, put, Scope};
use crate::confidential::receive::{
    confirmed, list_slot, owed_name, AnonReceiveStep, Facts, Pending,
};
use crate::confidential::words::{add, be, map_slot, pad};
use crate::op::KeyRef;
use crate::vault::{ImportWords, MemoryStore, Unlock};
use crate::{ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, SdkConfig};
use scaas_ua::wallet::SecretBytes;
use std::sync::Mutex;
use zeroize::Zeroizing;

const PASS: &str = "river-otter-7 ünï";
const KIND: u16 = 0x0101;

pub(crate) fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

pub(crate) fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "Ok")
}

/// `pq_kat`'s main set over the chain "local" that holds the token, and "other", another chain of the same registry address.
pub(crate) struct R {
    pub s: Arc<Sdk>,
    pub store: Arc<MemoryStore>,
    pub c: Fake,
    pub(crate) other: Fake,
    pub token: String,
    pub uid: String,
    pub seed: String,
    pub ua: W,
}

fn chain_profile(key: &str, url: &str, uid: &str, id: u64, gateways: Vec<String>) -> ChainProfile {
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
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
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
        // a `vectors` build makes no key handle before the test marker is taken
        #[cfg(feature = "vectors")]
        scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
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
        let store = MemoryStore::new();
        let s = Sdk::open_with_checkpoints(
            SdkConfig {
                chain_profiles: vec![
                    chain_profile("local", &url, &uid, CHAIN_ID, gateways),
                    chain_profile("other", &url2, &other_uid, id, vec![]),
                ],
                store: store.clone(),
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
            store,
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
        let urls: Vec<String> = chain.rpc.iter().map(|e| e.url.clone()).collect();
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
        let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
        let s = Sdk::open_with_checkpoints(config, checkpoints(&urls)).await;
        let s = s.unwrap();
        let seed = pq_kat(&s).await;
        (s, seed)
    }

    /// A new process of this wallet: another instance over its own store, unlocked.
    pub async fn reopened(&self) -> Arc<Sdk> {
        self.reopened_on(self.s.store.clone()).await
    }

    /// The same over `store`, which holds this wallet's.
    pub async fn reopened_on(&self, store: Arc<dyn crate::vault::SecureStore>) -> Arc<Sdk> {
        let of = |k: &str| self.s.chain(k).unwrap().chain_profile.clone();
        let chains = vec![of("local"), of("other")];
        let url = chains[0].rpc[0].url.clone();
        let config = SdkConfig {
            chain_profiles: chains,
            store,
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

    pub(crate) fn req(&self, version: u64) -> AnonReceiveRequest {
        AnonReceiveRequest {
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
            hidden_payout: false,
            payer: Some(KeyRef::Native {
                seed: self.seed.clone(),
                network: "evm".into(),
                index: 0,
            }),
        }
    }

    pub(crate) fn dedicated(&self, version: u64) -> AnonReceiveRequest {
        AnonReceiveRequest {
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
    pub(crate) fn requests(&self, n: u64, version: u64) {
        let list = list_slot(&self.ua, 1, &crate::op::addr20(&self.token).unwrap());
        put_word(&self.c, REGISTRY, &list, &be(n));
        let last = add(&scaas_ua::keccak256(&list), 4 * (n - 1));
        put_word(&self.c, REGISTRY, &last, &be(version));
    }

    pub async fn confirm(&self, entries: Vec<AnonDedication>) -> &'static str {
        code(
            self.api()
                .zether_anon_dedications_confirm(self.req(1), entries)
                .await,
        )
    }

    pub fn entry(&self, version: u64) -> AnonDedication {
        AnonDedication {
            chain_uid: self.uid.clone(),
            token: self.token.clone(),
            version,
        }
    }

    pub(crate) async fn send(&self, p: Arc<AnonReceive>) -> Result<AnonReceived, SdkError> {
        let q = self.api().zether_anon_receive_quote(p.clone()).await?;
        let terms = p.terms();
        self.api().zether_anon_receive_submit(p, q, terms).await
    }

    /// The transactions the chain holds once `n` were sent (the send runs on after the submit).
    pub async fn sent(&self, n: usize) -> Vec<String> {
        for _ in 0..3_000 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let sent = self.c.lock().unwrap().sent.len();
            if sent >= n {
                // one too many would come right after
                tokio::time::sleep(std::time::Duration::from_millis(60)).await;
                return self.c.lock().unwrap().sent.clone();
            }
        }
        panic!("fewer than {n} transactions sent in a minute");
    }

    /// The registry's views of the token's requests: `n` of them, the one asked for `(version, kemPkHash, k, aK)`.
    pub(crate) fn request_views(&self, n: u64, (version, hash, k, a_k): (u64, &str, u32, &str)) {
        let sel = |f: &str| keccak_hex(f.as_bytes())[..10].to_owned();
        let one = (
            version,
            alloy::primitives::B256::try_from(&unhex(hash).unwrap()[..]).unwrap(),
            k,
            alloy::primitives::Bytes::from(unhex(a_k).unwrap()),
            alloy::primitives::Bytes::from(vec![9; 65]),
        );
        use alloy::sol_types::SolValue;
        for (f, out) in [
            ("paymentRequestCount(bytes32,uint8,address)", be(n).to_vec()),
            (
                "paymentRequests(bytes32,uint8,address,uint256,uint256)",
                (vec![one],).abi_encode_params(),
            ),
        ] {
            let mut c = self.c.lock().unwrap();
            c.answers.retain(|(_, s, _)| *s != sel(f));
            c.answers.push((REGISTRY.into(), sel(f), hex(&out)));
        }
    }

    pub(crate) async fn owed(&self) -> Vec<AnonOwed> {
        self.api()
            .zether_anon_receive_owed(self.req(1))
            .await
            .unwrap()
    }

    /// A new process: what the memory of this one held is gone.
    pub(crate) fn restart(&self) {
        confirmed(&self.s).clear();
    }
}

pub(crate) fn kem(steps: &[AnonReceiveStep]) -> Vec<String> {
    steps
        .iter()
        .map(|s| match s {
            AnonReceiveStep::PublishKem { version, .. } => format!("kem {version}"),
            AnonReceiveStep::Request { version, k } => format!("request {version}/{k}"),
            AnonReceiveStep::PublishRequest { version, k, .. } => {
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
    let me = Me::<Zether>::of(&t.s, &me_req).await.unwrap();
    let sealed = get(&me.ua_at, &owed_name::<Zether>(&group))
        .await
        .unwrap()
        .unwrap();
    let o = Zether::open_record(&me.h, &me.pair, Zether::OWED, &sealed).unwrap();
    let o = std::str::from_utf8(&o).unwrap();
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
    let me = Me::<Zether>::of(&t.s, &me_req).await.unwrap();
    let name = owed_name::<Zether>(&group);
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
    let AnonReceiveTerm::Dedicated { tokens, .. } = &p.terms()[0] else {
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
    let k = |k| AnonReceiveRequest { k, ..t.req(1) };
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
    let notice = AnonPaymentNotice {
        published: Some(1),
        pending: false,
    };
    assert!(p.terms().contains(&AnonReceiveTerm::Notice(notice)));
    let none = AnonReceiveRequest {
        no_republication: true,
        ..t.dedicated(7)
    };
    let p2 = api.zether_anon_publish_kem(none).await.unwrap();
    assert_eq!(kem(&p2.steps()), ["kem 7"]);
    let unpaid = AnonReceiveRequest {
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

/// The payment notice follows the published count and the signed requests: a pending one at count zero is no published request, and
/// is pending until the count passes its `seq`.
#[tokio::test(flavor = "multi_thread")]
async fn payment_notice_follows_the_count() {
    let t = R::new().await;
    let req = t.req(1);
    let me = Me::<Zether>::of(&t.s, &req).await.unwrap();
    let n = |published, pending| AnonPaymentNotice { published, pending };
    for (what, count, latest, signed, want) in [
        ("nothing", 0, None, &[][..], n(None, false)),
        ("signed, not landed", 0, None, &[0][..], n(None, true)),
        ("landed", 1, Some(4), &[0][..], n(Some(4), false)),
        (
            "republication signed",
            1,
            Some(4),
            &[0, 1][..],
            n(Some(4), true),
        ),
        (
            "the republication landed",
            2,
            Some(6),
            &[1][..],
            n(Some(6), false),
        ),
    ] {
        for seq in signed {
            let p = json!({"seq": seq, "version": 6, "k": 1, "kem_pk_hash": "", "a_k": "", "signature": ""});
            let plain = p.to_string();
            let sealed =
                Zether::seal_record(&me.h, &me.pair, Zether::PENDING, plain.as_bytes()).unwrap();
            let name = Zether::record(Zether::PENDING, format!("request-{seq}"));
            put(&me.pool_at, &name, &sealed).await.unwrap();
        }
        let f = Facts {
            count,
            requests: latest.map(|v| (v, 1)).into_iter().collect(),
            ..Facts::default()
        };
        assert_eq!(me.notice(&f).await.unwrap().0, want, "{what}");
    }
}

impl R {
    /// The registry stores the signed request `me` keeps, the first of its token, under its version's record, and this UA's key: the
    /// request and that record's bytes (code 0x61 the key, 0x62 the record, 0x63 the request's signature).
    pub(crate) async fn stored<F: Receives>(&self, me: &Me<'_, F>) -> (Pending, Vec<u8>) {
        let (kept, family) = (me.pending(0).await.unwrap().remove(0), be(F::FAMILY.into()));
        let set = open_set(&self.s, &self.seed).unwrap();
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
        blob(&self.c, &map_slot(&self.ua, &be(6)), 0x61, &abi(&key_data));
        let r = me.record(kept.version).unwrap();
        let sig = standalone::sign_kem(&self.s, &me.signer, &self.seed, &r).await;
        let of = map_slot(&family, &map_slot(&self.ua, &be(27)));
        let record = [&r.kem_pk[..], &sig.unwrap()].concat();
        blob(&self.c, &map_slot(&be(kept.version), &of), 0x62, &record);
        let list = list_slot(&self.ua, F::FAMILY, &me.pair.1);
        let e = scaas_ua::keccak256(&list);
        put_word(&self.c, REGISTRY, &list, &be(1));
        let mut w0 = be(kept.version);
        w0[..20].copy_from_slice(&[0x63; 20]);
        w0[20..24].copy_from_slice(&kept.k.to_be_bytes());
        put_word(&self.c, REGISTRY, &e, &w0);
        let a_k = unhex(&kept.a_k).unwrap();
        for (i, w) in (1..).zip(a_k.chunks(32)) {
            put_word(&self.c, REGISTRY, &add(&e, i), &w.try_into().unwrap());
        }
        let hash = unhex(&kept.kem_pk_hash).unwrap().try_into().unwrap();
        put_word(&self.c, REGISTRY, &add(&e, 3), &hash);
        code_at(&self.c, [0x63; 20], &unhex(&kept.signature).unwrap());
        (kept, record)
    }
}

/// `SSTORE2.writeChunks` at `slot`: one piece at `ptr`.
pub(crate) fn blob(c: &Fake, slot: &W, ptr: u8, data: &[u8]) {
    put_word(c, REGISTRY, slot, &be(1));
    let at = [ptr; 20];
    put_word(c, REGISTRY, &scaas_ua::keccak256(slot), &pad(&at));
    code_at(c, at, data);
}

pub(crate) fn code_at(c: &Fake, at: [u8; 20], data: &[u8]) {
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
    let me_req = t.req(1);
    let me = Me::<Zether>::of(&t.s, &me_req).await.unwrap();
    let (kept, record) = t.stored(&me).await;
    let of = map_slot(&be(1), &map_slot(&t.ua, &be(27)));
    let e = scaas_ua::keccak256(&list_slot(&t.ua, 1, &me.pair.1));
    let sig = unhex(&kept.signature).unwrap();
    let a_k: W = unhex(&kept.a_k).unwrap().try_into().unwrap();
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

/// OPL §4's registry row (ZAP-0054): a published request is landed by its own record at its `seq`; another device's request
/// there consumes it, whatever its transaction does; another signature of the same request is the same request.
#[tokio::test(flavor = "multi_thread")]
async fn another_request_at_the_seq_consumes_the_write() {
    for own in [true, false] {
        let t = R::new().await;
        t.lists(&t.c, &[1]);
        assert_eq!(t.confirm(vec![]).await, "Ok");
        let p = t.api().zether_anon_publish_request(t.req(1)).await.unwrap();
        let op = t.send(p).await.unwrap().op.unwrap();
        t.sent(1).await;
        let me_req = t.req(1);
        let me = Me::<Zether>::of(&t.s, &me_req).await.unwrap();
        let kept = me.pending(0).await.unwrap().remove(0);
        let state = || async { t.s.op().state(op.clone()).await.unwrap() };
        let k = if own { kept.k } else { kept.k + 1 };
        let there = (kept.version, &kept.kem_pk_hash[..], k, &kept.a_k[..]);
        t.request_views(0, there);
        assert!(!state().await.is_terminal(), "none is there");
        t.request_views(1, there);
        let st = state().await;
        match own {
            true => assert!(matches!(st, crate::op::OpState::Landed { .. }), "{st:?}"),
            false => assert!(matches!(st, crate::op::OpState::Consumed { .. }), "{st:?}"),
        }
    }
}

/// CLI-RPC-0009: under `strict_majority` another request at the place ends the write only once it stands at the `finalized`
/// block; at the chain profile's own final block (a depth) alone the write may still take the place.
#[tokio::test(flavor = "multi_thread")]
async fn another_request_consumes_at_the_finalized_block() {
    let t = R::new().await;
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let p = t.api().zether_anon_publish_request(t.req(1)).await.unwrap();
    let op = t.send(p).await.unwrap().op.unwrap();
    t.sent(1).await;
    let me_req = t.req(1);
    let me = Me::<Zether>::of(&t.s, &me_req).await.unwrap();
    let kept = me.pending(0).await.unwrap().remove(0);
    let row = crate::op::state::row(&t.s, &op).await.unwrap();
    t.request_views(1, (kept.version, &kept.kem_pk_hash, kept.k + 1, &kept.a_k));
    // the same operation followed by a wallet of two nodes and a depth
    let two = |p: &mut ChainProfile| {
        p.finality = Finality::Depth(1);
        p.rpc.push(p.rpc[0].clone());
        p.rpc[1].url.push_str("/second");
        p.rpc_policy = scaas_rpc::Policy::StrictMajority;
    };
    let (s, _) = t.peer(two).await;
    crate::op::state::put(&s, &row).await.unwrap();
    // the count: 0 up to `none` blocks past the finalized one
    let count = keccak_hex(b"paymentRequestCount(bytes32,uint8,address)")[..10].to_owned();
    let state = |none: bool| {
        let (s, op, count) = (s.clone(), op.clone(), count.clone());
        t.c.lock().unwrap().on_rpc = Some(Arc::new(move |cc, r| {
            let p = &r["params"];
            let call = p[0]["input"].as_str().or(p[0]["data"].as_str())?;
            let n = p[1]["blockHash"].as_str().and_then(number_of_hash)?;
            let zero = none && call.starts_with(&count) && n <= cc.finalized;
            zero.then(|| serde_json::json!({"result": hex(&[0; 32])}))
        }));
        async move { s.op().state(op).await.unwrap() }
    };
    let st = state(true).await;
    assert!(!st.is_terminal(), "not there at `finalized`: {st:?}");
    let basis = crate::events::Basis::Majority;
    assert_eq!(
        state(false).await,
        crate::op::OpState::Consumed { basis },
        "the control"
    );
}

/// ZAP-0078's owed-step record over a stop between the last write's row and the record's removal: once the write landed the
/// call is done, and the next look offers no second publication and drops the record.
#[tokio::test(flavor = "multi_thread")]
async fn finished_call_is_not_offered_again_after_a_stop() {
    stopped(|_| ()).await;
}

/// The same stop, its write's row never made: a landed row of that name of another UA or another chain ends nothing, and the
/// step is offered again.
#[tokio::test(flavor = "multi_thread")]
async fn another_accounts_row_ends_no_owed_call() {
    stopped(|r| r.from = hex(&[9; 32])).await;
    stopped(|r| r.chain = "other".into()).await;
}

/// A call stopped after its last write's row, `edit` made to that row; edited, the row is landed and another's.
async fn stopped(edit: impl Fn(&mut crate::op::state::Row)) {
    let t = R::new().await;
    let api = t.api();
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let p = api.zether_anon_publish_request(t.dedicated(7)).await;
    let group = t.send(p.unwrap()).await.unwrap().owed.unwrap();
    t.sent(1).await;
    t.lists(&t.c, &[1, 7]);
    let p = api.zether_anon_receive_next(t.req(1), group.clone()).await;
    let p = p.unwrap().unwrap();
    assert_eq!(kem(&p.steps()), ["publish 7/1"]);
    // the store as each request of the last submit found it while the call was still owed
    let mid = Arc::new(Mutex::new(None));
    let (at, store) = (mid.clone(), t.store.clone());
    let ua = shelf(&t.s, &t.seed, &Scope::Ua { ua: t.ua }).await;
    let (index, names) = (ua.index.clone(), reader(&ua));
    t.c.lock().unwrap().on_rpc = Some(Arc::new(move |_, _| {
        let items = store.items().clone();
        if names(&items[&index]).windows(5).any(|w| w == b"owed-") {
            *at.lock().unwrap() = Some(items);
        }
        None
    }));
    assert!(t.send(p).await.unwrap().op.is_some());
    t.sent(2).await;
    t.c.lock().unwrap().on_rpc = None;
    let mut held = mid.lock().unwrap().take().unwrap();
    {
        let mut now = t.store.items();
        held.insert("sdk.state".into(), now["sdk.state"].clone());
        *now = held;
    }
    assert_eq!(t.owed().await.len(), 1, "stopped before its removal");
    let rows = crate::op::state::rows(&t.s).await.unwrap();
    let was = rows.iter().find(|r| r.batch.starts_with("paymentRequest"));
    let was = was.unwrap().clone();
    let mut row = was.clone();
    edit(&mut row);
    if (&row.from, &row.chain) != (&was.from, &was.chain) {
        (row.state, row.landed) = ("landed".into(), Some((1, hex(&[1; 32]))));
        crate::op::state::put(&t.s, &row).await.unwrap();
        let again = api.zether_anon_receive_next(t.req(1), group).await;
        assert!(again.unwrap().is_some(), "ended by another's row");
        assert_eq!(t.owed().await.len(), 1);
        return;
    }
    // landed
    let me_req = t.req(7);
    let me = Me::<Zether>::of(&t.s, &me_req).await.unwrap();
    let kept = me.pending(0).await.unwrap().remove(0);
    t.requests(1, 7);
    t.request_views(1, (7, &kept.kem_pk_hash, kept.k, &kept.a_k));
    let again = api.zether_anon_receive_next(t.req(1), group).await;
    assert!(again.unwrap().is_none(), "a second publication offered");
    assert!(t.owed().await.is_empty());
}

/// The rows of `payment_request_state.json` read back through the chain: `edit` changes what node `i` of `n` serves.
async fn payer_reads(
    name: &str,
    n: usize,
    edit: impl Fn(usize, &mut Vec<(String, String)>),
) -> &'static str {
    let d = crate::confidential::pool::rows_tests::load("ua/payment_request_state.json");
    let row = d["rows"].as_array().unwrap().iter();
    let row = row.clone().find(|r| r["name"] == name).unwrap();
    let pairs = |k: &str| -> Vec<(String, String)> {
        let of = |p: &Value| {
            let at = |i: usize| p[i].as_str().unwrap().to_owned();
            (at(0), at(1))
        };
        row[k].as_array().unwrap().iter().map(of).collect()
    };
    let mut urls = vec![];
    for i in 0..n {
        let c = fake();
        let mut code = pairs("code");
        edit(i, &mut code);
        for (s, w) in pairs("words") {
            let of = |h: &str| -> W { unhex(h).unwrap().try_into().unwrap() };
            put_word(&c, REGISTRY, &of(&s), &of(&w));
        }
        {
            let mut c = c.lock().unwrap();
            // the token's `chainUid` is not this chain's genesis
            c.no_block_0 = true;
            c.code.extend(code);
        }
        urls.push(serve(c).await);
    }
    let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
    let s = crate::confidential::pool_read::tests::sdk_over(
        &urls,
        scaas_rpc::Class::Named,
        scaas_rpc::Policy::Failover,
        d["chainUid"].as_str().unwrap(),
    );
    let of = |v: &Value| unhex(v.as_str().unwrap()).unwrap();
    let payee: W = of(&row["payee"]).try_into().unwrap();
    let token: [u8; 20] = of(&d["token"]).try_into().unwrap();
    let s = s.await;
    code(published(&s, "local", payee, token).await)
}

/// ZAP-0054's payer rule over several nodes: an `msig` payee's request is taken on three nodes' majority alone, its
/// structures and members read; one node that serves another signature is outvoted, two that differ leave no majority.
#[tokio::test(flavor = "multi_thread")]
async fn published_request_over_several_nodes() {
    let same = |_: usize, _: &mut Vec<(String, String)>| ();
    // node `i` below `bad` serves its own change of every piece of code
    let changed = |bad: usize| {
        move |i: usize, code: &mut Vec<(String, String)>| {
            for (_, c) in code.iter_mut().filter(|_| i < bad) {
                let at = c.len() - 1;
                let last = if c.ends_with('1') { "2" } else { "1" };
                c.replace_range(at.., last);
                c.push_str(&format!("{:02x}", i + 1));
            }
        }
    };
    for name in [
        "msig/never-updated/agreed",
        "msig/version-0-record-at-version-1/agreed",
        "msig/derived-member/agreed",
    ] {
        assert_eq!(payer_reads(name, 3, same).await, "Ok", "{name}");
        let one = payer_reads(name, 1, same).await;
        assert_eq!(one, "AnonRequestUnverified", "{name}: one node");
    }
    let one = "secp256k1/honest";
    assert_eq!(payer_reads(one, 1, same).await, "Ok");
    assert_eq!(payer_reads(one, 3, changed(1)).await, "Ok", "outvoted");
    let none = payer_reads(one, 3, changed(2)).await;
    assert_eq!(none, "EndpointNoMajority");
}

/// ARCH-POS-0015: a node that serves an `msig` structure as its own predecessor ends the read by an error; the wallet's
/// runtime is not held by it.
#[test]
fn msig_structure_cycle_ends_the_read() {
    let (tx, rx) = std::sync::mpsc::channel();
    // its own thread: a read that never ends must not hold the test's end
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let own = |_: usize, code: &mut Vec<(String, String)>| {
            // an `updateMsig` blob: the structure, its version, its predecessor
            let (at, c) = (code.iter_mut())
                .find(|(_, c)| c.len() == 2 + 2 * (1 + 4 + 72 + 60))
                .unwrap();
            let from = c.len() - 40;
            c.replace_range(from.., at.trim_start_matches("0x"));
        };
        let name = "msig/version-0-record-at-version-1/agreed";
        tx.send(rt.block_on(payer_reads(name, 3, own))).unwrap();
    });
    let got = rx.recv_timeout(std::time::Duration::from_secs(60));
    assert_eq!(got.expect("the read never ends"), "EndpointNoMajority");
}

/// ZAP-0078 (owner 2026-12-25): the UA's own list is nothing a chain gives. Its index put back older, every call that needs the
/// list answers `PoolIndexRefused`, a scan of a pool leaves it so, and the user's confirmation begins it again.
#[tokio::test(flavor = "multi_thread")]
async fn refused_dedication_index_begins_again_with_the_confirmation() {
    let r = R::new().await;
    r.lists(&r.c, &[1, 2]);
    let one = || vec![r.entry(1)];
    assert_eq!(r.confirm(one()).await, "Ok");
    let at = shelf(&r.s, &r.seed, &Scope::Ua { ua: r.ua }).await;
    let older = r.store.items()[&at.index].clone();
    assert_eq!(r.confirm(one()).await, "Ok");
    let api = r.api();
    let versions = || async { code(api.zether_anon_versions(r.req(1)).await) };
    assert_eq!(versions().await, "Ok", "the control");
    r.store.items().insert(at.index.clone(), older);
    assert_eq!(versions().await, "PoolIndexRefused");
    assert_eq!(r.confirm(one()).await, "Ok");
    assert_eq!(versions().await, "Ok", "begun again");
}
