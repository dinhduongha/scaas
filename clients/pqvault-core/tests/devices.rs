// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Owner (M) 2026-11-23 (CTR-CHAT-0024, PqVault on the shared base): a member UA may hold several of its own KEM keys in an epoch,
//! members strictly ascending by `(ua, keyId)`, one wrap each, at most 8 keys per UA. `pqvault-core` keeps every key a caller
//! names (sorted, a repeated `(ua, keyId)` once), refuses a ninth key of one UA before any SDK call, opens each own key's
//! wrap, and reads rights per UA (a member's added key is no new member). Offline: a seam that wraps to the repository seed's
//! KEM keys and signs with a dummy signer, counting its signing calls (CLI-SDK-0036: nothing is signed before the confirm).
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use pqvault_core::records::*;
use pqvault_core::{
    keys, Add, EpochState, Error, Field, Instance, Item, ItemVersion, Kept, Link, Mode, Net,
    Passphrase, PqVault, Prepared, VaultInfo, VaultState,
};
use scaas_sdk::app_core::{
    AppCall, AppCore, AppKey, AppPath, AppQuote, AppSigned, AppWrap, SecretBytes,
};
use scaas_sdk::op::KeyRef;
use scaas_sdk::vault::{ImportWords, MemoryStore};
use scaas_sdk::{Limits, RuntimeChoice, Sdk, SdkConfig, SdkError};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[path = "../../scaas-sdk/tests/common/fake_http.rs"]
mod fake_http;

const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const UID: B32 = B32([1; 32]);

fn sec(b: &[u8]) -> Arc<SecretBytes> {
    let s = SecretBytes::new(b.len()).unwrap();
    s.with_mut(|m| m.copy_from_slice(b));
    Arc::new(s)
}

/// The chain's side: `factoryInfo`'s `chainUid`, a wrap to the repository seed's KEM key of the vault UA at the version asked
/// (`kemKeyAt` as the registry answers it), every signature accepted and a dummy signer; each wrap's `(ua, keyId)` recorded,
/// each read, each signing call and each quote counted, each prepared call's arguments kept (its answer an empty call).
struct Seam {
    core: Arc<AppCore>,
    reads: Mutex<u32>,
    kem: Vec<(B32, u64, Vec<u8>)>,
    calls: Mutex<Vec<(B32, u64)>>,
    signs: Mutex<u32>,
    quotes: Mutex<u32>,
    called: Mutex<Vec<Value>>,
    /// review C-2-open: whether each prepared call named the record's signer (its gas rows then bound the regular gas)
    named: Mutex<Vec<bool>>,
    /// each quote's arguments, each signing call's typed data and path (review B-1)
    quoted: Mutex<Vec<Value>>,
    signed: Mutex<Vec<(String, String)>>,
    /// the UAs flagged in the newest epoch, by the view that says so (`leftIn`, `removedIn`)
    flags: Mutex<Vec<(&'static str, B32)>>,
    /// the view of the flags that does not answer
    fail_flag: Mutex<&'static str>,
    /// the next prepared call fails (a node that did not answer)
    fail_call: Mutex<bool>,
}
#[async_trait::async_trait]
impl Net for Seam {
    async fn read(&self, _: &str, _: Addr, sig: &str, args: Value) -> Result<Value, SdkError> {
        *self.reads.lock().unwrap() += 1;
        for view in ["leftIn", "removedIn"] {
            if sig.starts_with(&format!("function {view}(")) {
                if *self.fail_flag.lock().unwrap() == view {
                    return Err(SdkError::Argument);
                }
                let ua: B32 = serde_json::from_value(args["member"].clone()).unwrap();
                let f = self.flags.lock().unwrap();
                return Ok(json!({"flagged": f.contains(&(view, ua))}));
            }
        }
        if sig.starts_with("function chainEnv()") {
            return Ok(json!({"env": {"registry": Addr([0xbb; 20])}}));
        }
        if sig.starts_with("function kemKeyOf(") {
            return Ok(json!({"version": "1", "kem": {"scheme": "1"}}));
        }
        if sig.starts_with("function itemOf(") {
            return Err(SdkError::Argument); // no history here
        }
        assert!(sig.starts_with("function factoryInfo()"), "{sig}");
        Ok(json!({"info": {"chainUid": UID}}))
    }
    async fn sign(
        &self,
        _: &str,
        _: &KeyRef,
        path: AppPath,
        typed: String,
    ) -> Result<AppSigned, SdkError> {
        self.signed
            .lock()
            .unwrap()
            .push((typed, format!("{path:?}")));
        let mut n = self.signs.lock().unwrap();
        *n += 1;
        Ok(AppSigned {
            key_data: vec![],
            signature: vec![1, u8::try_from(*n).unwrap()],
            members: vec![],
            digest: String::new(),
            review: vec![],
        })
    }
    async fn verify(
        &self,
        _: &str,
        _: B32,
        _: AppPath,
        _: String,
        _: UaSig,
    ) -> Result<Option<Vec<scaas_sdk::app_core::MsigVersion>>, SdkError> {
        Ok(Some(vec![]))
    }
    async fn kem_wrap(
        &self,
        _: &str,
        ua: B32,
        version: u64,
        key: Arc<AppKey>,
        label: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<AppWrap, SdkError> {
        self.calls.lock().unwrap().push((ua, version));
        let pk = self
            .kem
            .iter()
            .find(|(u, v, _)| *u == ua && *v == version)
            .map(|(_, _, pk)| pk.clone())
            .ok_or(SdkError::Argument)?;
        self.core.kem_wrap_to_key(pk, key, label, aad)
    }
    async fn call(
        &self,
        chain: &str,
        _: Addr,
        _: &str,
        args: Value,
        payer: KeyRef,
        signer: Option<KeyRef>,
    ) -> Result<AppCall, SdkError> {
        self.named.lock().unwrap().push(signer.is_some());
        if std::mem::take(&mut *self.fail_call.lock().unwrap()) {
            return Err(SdkError::Argument);
        }
        self.called.lock().unwrap().push(args);
        Ok(app_call(chain, &payer, submit_quote(&payer, "0", None)))
    }
    async fn quote(
        &self,
        chain: &str,
        at: Addr,
        sig: &str,
        args: Value,
        payer: KeyRef,
        signer: KeyRef,
    ) -> Result<AppQuote, SdkError> {
        // the SDK's own check of the entry and its arguments, which comes before it looks for the chain: this world has none
        let (entry, text) = (pqvault_core::entry(sig)?, args.to_string());
        let real = self
            .core
            .quote_app_call(chain.into(), hex(&at.0), entry, text, payer, signer)
            .await;
        match real {
            Err(SdkError::ChainUnknown) => {}
            Err(e) => return Err(e),
            Ok(_) => panic!("a quote without a chain"),
        }
        *self.quotes.lock().unwrap() += 1;
        self.quoted.lock().unwrap().push(args);
        Ok(AppQuote {
            review: vec![],
            quote: None,
        })
    }
}

/// A payer's quote of `max_cost` (wei, decimal) by `from` (its address, `None` unknown).
fn submit_quote(payer: &KeyRef, max_cost: &str, from: Option<&str>) -> scaas_sdk::op::SubmitQuote {
    scaas_sdk::op::SubmitQuote {
        path: scaas_sdk::op::SubmitPath::SelfRelay {
            payer: payer.clone(),
        },
        payer: from.map(Into::into),
        gas_limit: 0,
        regular_gas: 0,
        gas: None,
        gas_from: None,
        max_fee_per_gas: "0".into(),
        max_priority_fee_per_gas: "0".into(),
        max_cost: max_cost.into(),
        fee_to_relayer: "0".into(),
        gateways: vec![],
        tx_nonce: 0,
        tx_type: 2,
    }
}

/// A prepared call carrying `quote`.
fn app_call(chain: &str, payer: &KeyRef, quote: scaas_sdk::op::SubmitQuote) -> AppCall {
    AppCall {
        review: vec![],
        quote: scaas_sdk::wallet::NativeQuote {
            key: payer.clone(),
            chain: chain.into(),
            from: String::new(),
            to: String::new(),
            value: "0".into(),
            data: String::new(),
            quote,
            delegated: false,
        },
    }
}

static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct World {
    pv: PqVault,
    seam: Arc<Seam>,
    core: Arc<AppCore>,
    me: KeyRef,
    payer: KeyRef,
    a: B32,
    b: B32,
    c: B32,
}

/// The vault UAs 1 (`a`, the user), 2 (`b`) and 3 (`c`) of the repository seed, each with KEM keys 1 to 9.
async fn world() -> World {
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "full".into(),
            words: sec(REPO.as_bytes()),
            vault_passphrase: sec("river-otter-7 ünï".as_bytes()),
        })
        .await
        .unwrap()
        .id;
    let core = PqVault::scope(&sdk).unwrap();
    let wl = scaas_ua::wallet::Wallet::from_mnemonic(REPO, "").unwrap();
    let mut kem = vec![];
    let mut uas = vec![];
    for index in 1..=3 {
        let k = wl
            .ua_key(pqvault_core::FNDSA512, pqvault_core::PQV_ACCOUNT, index)
            .unwrap();
        let ua = B32(k.ua().unwrap());
        for v in 1..=9 {
            kem.push((ua, v, k.kem_key(v).unwrap().kem_pk()));
        }
        uas.push(ua);
    }
    let seam = Arc::new(Seam {
        core: core.clone(),
        reads: Mutex::new(0),
        kem,
        calls: Mutex::new(vec![]),
        signs: Mutex::new(0),
        quotes: Mutex::new(0),
        called: Mutex::new(vec![]),
        named: Mutex::new(vec![]),
        quoted: Mutex::new(vec![]),
        signed: Mutex::new(vec![]),
        flags: Mutex::new(vec![]),
        fail_flag: Mutex::new(""),
        fail_call: Mutex::new(false),
    });
    let pv = PqVault::with_net(sdk, core.clone(), seam.clone());
    let me = PqVault::vault_key(&seed, 1);
    assert_eq!(pv.ua(&me).unwrap(), uas[0]);
    let payer = KeyRef::Native {
        seed: seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    World {
        pv,
        seam,
        core,
        me,
        payer,
        a: uas[0],
        b: uas[1],
        c: uas[2],
    }
}

fn key(ua: B32, k: u64) -> MemberKey {
    MemberKey {
        ua,
        key_id: Num(k),
        via: B32::default(),
    }
}

fn at() -> Instance {
    Instance {
        chain: "anvil".into(),
        chain_id: 31337,
        contract: Addr([0xaa; 20]),
    }
}

fn info() -> VaultInfo {
    VaultInfo {
        name: "v".into(),
        shared: true,
        icon: None,
        settings: None,
    }
}

fn keys_of(m: &[MemberKey]) -> Vec<(B32, u64)> {
    m.iter().map(|m| (m.ua, m.key_id.0)).collect()
}

/// The state a node would answer for the vault `p` creates (epoch 0 only, the seam's verifier accepts any signature), the
/// user's own wraps by member index.
fn state(w: &World, p: &Prepared<VaultCreate>) -> VaultState {
    let (c, wraps) = (p.record(), p.wraps());
    let vid = vault_id(c.creator, c.nonce.0, 0, c.home_chain, c.home_vault_contract);
    VaultState {
        at: at(),
        chain_uid: UID,
        vault_id: vid,
        create: c.clone(),
        epochs: vec![EpochState {
            id: vid,
            number: 0,
            parent: B32::default(),
            author: c.creator,
            admins: c.admins.clone(),
            members: c.members.clone(),
            wrap_hashes: c.wrap_hashes.clone(),
            pass_kdf: 0,
            pass_salt: B32::default(),
            sealed_info: c.sealed_info.0.clone(),
            nonce: c.nonce.0,
            sig: UaSig::default(),
            removals: vec![],
            own_wraps: c
                .members
                .iter()
                .enumerate()
                .filter(|(_, m)| m.ua == w.a)
                .map(|(i, _)| (i, wraps[i].clone()))
                .collect(),
        }],
        me: w.a,
        verified: false,
        pending: false,
    }
}

/// The user's UA `a` with keys 2 and 1 (given out of order, key 2 twice) and `b` with key 1: the record keeps all three
/// entries, `(ua, keyId)` ascending, one wrap each to that key; each of `a`'s two wraps opens to the same `K_e`, and the
/// vault unlocks by either alone.
#[tokio::test(flavor = "multi_thread")]
async fn each_own_key_is_kept_and_its_wrap_opens() {
    let _one = ONE.lock().await;
    let w = world().await;
    let given = [key(w.a, 2), key(w.b, 1), key(w.a, 1), key(w.a, 2)];
    let s =
        w.pv.create_vault(
            &w.me,
            &info(),
            &given,
            &at(),
            Mode::Portable,
            &Passphrase::Off,
            w.payer.clone(),
        )
        .await
        .unwrap();
    let mut want = vec![(w.a, 1), (w.a, 2), (w.b, 1)];
    want.sort();
    assert_eq!(
        keys_of(&s.record().members),
        want,
        "every key, (ua, keyId) ascending"
    );
    assert_eq!(
        *w.seam.calls.lock().unwrap(),
        want,
        "one wrap per key, to that key"
    );
    assert_eq!(
        s.wraps()
            .iter()
            .map(|x| (x.member, x.key_id.0))
            .collect::<Vec<_>>(),
        want
    );
    let st = w.pv.verify(state(&w, &s)).await.unwrap();
    let own = &st.epochs[0].own_wraps;
    assert_eq!(own.len(), 2, "both of the user's wraps read");
    let vid = st.vault_id;
    let kes: Vec<Arc<AppKey>> = own
        .iter()
        .map(|(_, x)| keys::unwrap(&w.core, &w.me, x, vid, vid).unwrap())
        .collect();
    assert!(
        w.core.same_key(kes[0].clone(), kes[1].clone()).unwrap(),
        "one K_e under both keys"
    );
    // the control: a wrap of another member's key does not open by the user's
    let theirs = s.wraps().iter().find(|x| x.member == w.b).unwrap();
    assert!(keys::unwrap(&w.core, &w.me, theirs, vid, vid).is_err());
    // unlocked by either own wrap alone: each key's wrap is enough
    for keep in 0..2 {
        let mut one = st.clone();
        one.epochs[0].own_wraps.remove(1 - keep);
        let u = w.pv.unlock(&w.me, one, &Passphrase::Off).await.unwrap();
        assert_eq!(u.readable(), vec![vid], "own wrap {keep}");
    }
    // a wrong first wrap is skipped and the second opens
    let mut skip = st.clone();
    skip.epochs[0].own_wraps[0].1.sealed_key.0[0] ^= 1;
    let u = w.pv.unlock(&w.me, skip, &Passphrase::Off).await.unwrap();
    assert_eq!(u.readable(), vec![vid]);
}

/// At most 8 keys per UA: a ninth key of one UA is `Shape` before any SDK call; 8 pass. In a rekey too.
#[tokio::test(flavor = "multi_thread")]
async fn at_most_eight_keys_per_ua() {
    let _one = ONE.lock().await;
    let w = world().await;
    let mut nine: Vec<MemberKey> = (1..=9).map(|k| key(w.a, k)).collect();
    nine.push(key(w.b, 1));
    let r =
        w.pv.create_vault(
            &w.me,
            &info(),
            &nine,
            &at(),
            Mode::Portable,
            &Passphrase::Off,
            w.payer.clone(),
        )
        .await;
    assert!(matches!(r, Err(Error::Shape)), "{:?}", r.err());
    assert!(
        w.seam.calls.lock().unwrap().is_empty(),
        "no wrap before the refusal"
    );
    nine.remove(8);
    let s =
        w.pv.create_vault(
            &w.me,
            &info(),
            &nine,
            &at(),
            Mode::Portable,
            &Passphrase::Off,
            w.payer.clone(),
        )
        .await
        .unwrap();
    assert_eq!(s.record().members.len(), 9, "8 keys of a and b's one");
    let st = w.pv.verify(state(&w, &s)).await.unwrap();
    let u = w.pv.unlock(&w.me, st, &Passphrase::Off).await.unwrap();
    let more = w.pv.kept(&u, &[Add::Key(key(w.a, 9))]).await.unwrap();
    w.seam.calls.lock().unwrap().clear();
    let r =
        w.pv.rekey(&u, &more, None, Link::None, w.payer.clone())
            .await;
    assert!(matches!(r, Err(Error::Shape)), "a rekey's ninth key");
    assert!(w.seam.calls.lock().unwrap().is_empty());
}

/// Rights stay per UA: a member's added key is no new member (the rekey is not weaker), a new UA is; the admin right is the
/// UA's, whichever key; a removal names the UA, every key of it.
#[tokio::test(flavor = "multi_thread")]
async fn rights_stay_per_ua() {
    let _one = ONE.lock().await;
    let w = world().await;
    let s =
        w.pv.create_vault(
            &w.me,
            &info(),
            &[key(w.a, 1), key(w.b, 1)],
            &at(),
            Mode::Portable,
            &Passphrase::Off,
            w.payer.clone(),
        )
        .await
        .unwrap();
    let st = w.pv.verify(state(&w, &s)).await.unwrap();
    let u = w.pv.unlock(&w.me, st, &Passphrase::Off).await.unwrap();
    let (e, x) =
        w.pv.rekey(
            &u,
            &w.pv.kept(&u, &[Add::Key(key(w.b, 2))]).await.unwrap(),
            None,
            Link::None,
            w.payer.clone(),
        )
        .await
        .unwrap();
    assert_eq!(keys_of(&e.record().members), {
        let mut v = vec![(w.a, 1), (w.b, 1), (w.b, 2)];
        v.sort();
        v
    });
    assert_eq!(e.wraps().len(), 3);
    assert!(!x.weaker, "b's second key: no new member");
    let (_, x) =
        w.pv.rekey(
            &u,
            &w.pv.kept(&u, &[Add::Key(key(w.c, 1))]).await.unwrap(),
            None,
            Link::None,
            w.payer.clone(),
        )
        .await
        .unwrap();
    assert!(x.weaker, "the control: c is a new member");
    // the admin right is a's (the UA), a removal names b's UA once
    let (r, _) = w.pv.remove(&u, &[w.b, w.b], w.payer.clone()).await.unwrap();
    assert_eq!(r.record().members, vec![w.b]);
    assert_eq!(r.record().admin, w.a);
}

/// The vault of `a` and `b`, both its admins, whose removal of `b` is kept under the head when `gone`, unlocked by `a`.
async fn of_two(w: &World, gone: bool) -> pqvault_core::Unlocked {
    let m = [key(w.a, 1), key(w.b, 1)];
    let (vi, here, off) = (info(), at(), Passphrase::Off);
    let mk =
        w.pv.create_vault(&w.me, &vi, &m, &here, Mode::Portable, &off, w.payer.clone());
    let mut st = w.pv.verify(state(w, &mk.await.unwrap())).await.unwrap();
    st.epochs[0].admins = vec![w.a, w.b];
    if gone {
        b_removed(w, &mut st);
    }
    w.pv.unlock(&w.me, st, &off).await.unwrap()
}

/// The record of `b`'s removal under `st`'s epoch 0.
fn b_removed(w: &World, st: &mut VaultState) {
    st.epochs[0].removals.push(Signed {
        record: VaultRemove {
            vault_id: st.vault_id,
            epoch_id: st.vault_id,
            next_epoch: Num(1),
            members: vec![w.b],
            admin: w.a,
            nonce: Num(7),
        },
        sig: UaSig::default(),
    });
}

/// CTR-PQV-0013 (`PqVaultRemovedKept`): lists read before a removal and used after it: the UA removed, as a member or as an
/// admin, is `MemberRemoved` with no wrap made, nothing quoted and nothing signed; each twin without it, or without the
/// removal, is built.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_ua_is_in_no_rekey() {
    let _one = ONE.lock().await;
    let w = world().await;
    for (gone, member, admin) in [
        (false, true, true),
        (true, true, false),
        (true, false, true),
        (true, false, false),
    ] {
        let u = of_two(&w, false).await;
        let mut k = w.pv.kept(&u, &[]).await.unwrap();
        k.retain_members(|m| member || m.ua != w.b);
        k.retain_admins(|a| admin || *a != w.b);
        let mut st = u.state.clone();
        if gone {
            b_removed(&w, &mut st);
        }
        let u = w.pv.unlock(&w.me, st, &Passphrase::Off).await.unwrap();
        let refused = gone && (member || admin);
        w.seam.calls.lock().unwrap().clear();
        let (n, q) = (signs(&w), *w.seam.quotes.lock().unwrap());
        let r = w.pv.rekey(&u, &k, None, Link::Prev, w.payer.clone()).await;
        let what = format!("removed {gone}, a member {member}, an admin {admin}");
        assert_eq!(matches!(r, Err(Error::MemberRemoved)), refused, "{what}");
        assert_eq!(r.is_ok(), !refused, "{what}");
        let wraps = w.seam.calls.lock().unwrap().len();
        assert_eq!(
            wraps,
            if refused { 0 } else { k.members().len() },
            "{what}: wraps"
        );
        let quoted = *w.seam.quotes.lock().unwrap() - q;
        assert_eq!((signs(&w), quoted), (n, u32::from(!refused)), "{what}");
    }
}

/// A rekey by lists read for another vault, or for the same vault's epoch before the newest, is `OtherEpoch` with no wrap made,
/// nothing quoted and nothing signed; the control, by the newest epoch's own lists, is built.
#[tokio::test(flavor = "multi_thread")]
async fn lists_of_another_epoch_are_refused() {
    let _one = ONE.lock().await;
    let w = world().await;
    let (other, u) = (of_two(&w, false).await, of_two(&w, false).await);
    let of_other = w.pv.kept(&other, &[]).await.unwrap();
    let before = w.pv.kept(&u, &[]).await.unwrap();
    let p =
        w.pv.rekey(&u, &before, None, Link::Prev, w.payer.clone())
            .await;
    let c = w.pv.confirm(p.unwrap().0).await.unwrap();
    let (e, mut st) = (c.signed.record, u.state.clone());
    st.epochs.push(EpochState {
        id: epoch_id(st.vault_id, w.a, e.nonce.0),
        number: 1,
        parent: st.vault_id,
        author: w.a,
        admins: e.admins,
        own_wraps: (0..)
            .zip(c.wraps)
            .filter(|(_, x)| x.member == w.a)
            .collect(),
        members: e.members,
        wrap_hashes: e.wrap_hashes,
        pass_kdf: 0,
        pass_salt: B32::default(),
        sealed_info: e.sealed_info.0,
        nonce: e.nonce.0,
        sig: c.signed.sig,
        removals: vec![],
    });
    let u = w.pv.unlock(&w.me, st, &Passphrase::Off).await.unwrap();
    let now = w.pv.kept(&u, &[]).await.unwrap();
    for (k, refused, what) in [
        (&of_other, true, "another vault's"),
        (&before, true, "the epoch before"),
        (&now, false, "the newest epoch's"),
    ] {
        w.seam.calls.lock().unwrap().clear();
        let (n, q) = (signs(&w), *w.seam.quotes.lock().unwrap());
        let r = w.pv.rekey(&u, k, None, Link::Prev, w.payer.clone()).await;
        assert_eq!(matches!(r, Err(Error::OtherEpoch)), refused, "{what}");
        assert_eq!(r.is_ok(), !refused, "{what}");
        let wraps = w.seam.calls.lock().unwrap().len();
        assert_eq!(wraps, if refused { 0 } else { 2 }, "{what}: wraps");
        let quoted = *w.seam.quotes.lock().unwrap() - q;
        assert_eq!((signs(&w), quoted), (n, u32::from(!refused)), "{what}");
    }
}

/// [`PqVault::kept`]: who left or was removed is in neither list, a removal known by its record or by the contract's flag alone;
/// adding the removed one is refused, adding the one that left is not (the contract refuses a removed UA only). The epoch built
/// holds one that left only when it was added, and then `left` names it.
#[tokio::test(flavor = "multi_thread")]
async fn kept_lists_hold_nobody_who_went() {
    let _one = ONE.lock().await;
    let w = world().await;
    for (gone, flag) in [
        (false, None),
        (true, None),
        (false, Some("removedIn")),
        (false, Some("leftIn")),
    ] {
        let u = of_two(&w, gone).await;
        *w.seam.flags.lock().unwrap() = flag.map(|v| (v, w.b)).into_iter().collect();
        let what = format!("record {gone}, flag {flag:?}");
        let k = w.pv.kept(&u, &[]).await.unwrap();
        let (m, a) = (k.members(), k.admins());
        assert_eq!(
            k.left().contains(&w.b),
            flag == Some("leftIn"),
            "{what}: said"
        );
        let stays = !gone && flag.is_none();
        assert_eq!(m.iter().any(|m| m.ua == w.b), stays, "{what}: a member");
        assert_eq!(a.contains(&w.b), stays, "{what}: an admin");
        assert!(m.iter().any(|m| m.ua == w.a) && a.contains(&w.a), "{what}");
        let in_epoch = |k: Kept| {
            let (u, w) = (&u, &w);
            async move {
                let r = w.pv.rekey(u, &k, None, Link::Prev, w.payer.clone()).await;
                r.unwrap().0.record().clone()
            }
        };
        let e = in_epoch(k.clone()).await;
        let b_in = |m: &[MemberKey]| m.iter().any(|m| m.ua == w.b);
        assert_eq!(b_in(&e.members), stays, "{what}: in the epoch, not added");
        let c = w.pv.kept(&u, &[Add::Member(w.c)]).await.unwrap();
        let c_in = c.members().iter().any(|m| m.ua == w.c);
        assert!(c_in, "{what}: the added one");
        let (d, both) = (c.admins().len(), [Add::Key(key(w.c, 1)), Add::Admin(w.c)]);
        let c = w.pv.kept(&u, &both).await.unwrap();
        assert!(
            c.admins().len() == d + 1 && c.admins().contains(&w.c),
            "{what}: the added admin"
        );
        let back = w.pv.kept(&u, &[Add::Member(w.b)]).await;
        let removed = gone || flag == Some("removedIn");
        assert_eq!(matches!(back, Err(Error::MemberRemoved)), removed, "{what}");
        assert_eq!(back.is_ok(), !removed, "{what}: added again");
        for a in [Add::Key(key(w.b, 1)), Add::Admin(w.b)] {
            let r = w.pv.kept(&u, &[a]).await;
            assert_eq!(matches!(r, Err(Error::MemberRemoved)), removed, "{what}");
            if let Ok(k) = r {
                let said = k.left().contains(&w.b);
                assert_eq!(said, flag == Some("leftIn"), "{what}: a key, an admin");
            }
        }
        if let Ok(k) = back {
            let said = k.left().contains(&w.b);
            assert_eq!(said, flag == Some("leftIn"), "{what}: added, said");
            assert!(b_in(&in_epoch(k).await.members), "{what}: added");
        }
        for view in ["leftIn", "removedIn"] {
            *w.seam.fail_flag.lock().unwrap() = view;
            assert!(w.pv.kept(&u, &[]).await.is_err(), "{what}: {view} unread");
        }
        *w.seam.fail_flag.lock().unwrap() = "";
    }
}

/// CLI-PQV-0010 `#rekey-kept` point 2, VC17: a vault read at another instance than its home, where nobody copied `b`'s removal
/// (the home flags it): every write is `NotHome` naming the home, with nothing read, wrapped, quoted or signed. Another
/// contract, then the same address on another chain; the home is the control, which builds every one and keeps `b` out.
#[tokio::test(flavor = "multi_thread")]
async fn a_replica_writes_nothing() {
    let _one = ONE.lock().await;
    let w = world().await;
    let u = of_two(&w, false).await;
    let home = u.state.create.home_vault_contract;
    let k = w.pv.kept(&u, &[]).await.unwrap();
    let (mut login, tomb) = (Item::new("login"), Item::deleted());
    login.set("title", Field::Plain(json!("mail")));
    let base = ItemVersion {
        item_id: B32([5; 32]),
        version: 1,
        version_count: 1,
        epoch_id: u.state.vault_id,
        author: w.a,
        value: Ok(login.clone()),
    };
    let limits = pqvault_core::ChainLimits {
        max_gas: 30_000_000,
        base_gas: 400_000,
        item_gas: 150_000,
        byte_gas: 700,
    };
    let pay = || w.payer.clone();
    let file = || pqvault_core::file::FileToSave {
        file: zeroize::Zeroizing::new(vec![7; 100]),
        title: "t".into(),
        media_type: "application/pdf".into(),
        name: "a.pdf".into(),
        max_object: (1u64 << 17) + 16,
    };
    let mut other_contract = u.state.clone();
    other_contract.at.contract = Addr([0xab; 20]);
    let mut other_chain = u.state.clone();
    other_chain.chain_uid = B32([2; 32]);
    for (st, at_home, what) in [
        (u.state.clone(), true, "the home"),
        (other_contract, false, "another contract"),
        (other_chain, false, "another chain"),
    ] {
        let u = w.pv.unlock(&w.me, st, &Passphrase::Off).await.unwrap();
        *w.seam.flags.lock().unwrap() = if at_home {
            vec![("removedIn", w.b)]
        } else {
            vec![]
        };
        let all = || {
            let count = |v: &Mutex<u32>| *v.lock().unwrap();
            let reads = count(&w.seam.reads) as usize;
            let wraps = w.seam.calls.lock().unwrap().len();
            reads + wraps + count(&w.seam.quotes) as usize + signs(&w) as usize
        };
        let n = all();
        let out = [
            (
                "kept",
                w.pv.kept(&u, &[])
                    .await
                    .map(|k| assert!(!at_home || !k.admins().contains(&w.b))),
            ),
            (
                "rekey",
                w.pv.rekey(&u, &k, None, Link::Prev, pay()).await.map(drop),
            ),
            (
                "rekey_by",
                w.pv.rekey_by(&u, &w.me, w.a, &k, None, Link::None, pay())
                    .await
                    .map(drop),
            ),
            ("leave", w.pv.leave(&u, pay()).await.map(drop)),
            ("remove", w.pv.remove(&u, &[w.b], pay()).await.map(drop)),
            (
                "create_item",
                w.pv.create_item(&u, &login, pay()).await.map(drop),
            ),
            (
                "edit_item",
                w.pv.edit_item(&u, &base, &tomb, pay()).await.map(drop),
            ),
            (
                "create_items",
                w.pv.create_items(&u, std::slice::from_ref(&login), &limits, pay())
                    .await
                    .map(drop),
            ),
            (
                "prepare_file",
                w.pv.prepare_file(&u, file(), pay()).await.map(drop),
            ),
            (
                "accept",
                w.pv.accept(&u, &u.state, true, None, pay()).await.map(drop),
            ),
        ];
        for (call, r) in out {
            let named = matches!(&r, Err(Error::NotHome { home_chain, home: h }) if *home_chain == UID && *h == home);
            assert_eq!(named, !at_home, "{what}: {call}: {r:?}");
            assert_eq!(r.is_ok(), at_home, "{what}: {call}: {r:?}");
        }
        assert_eq!(
            all() == n,
            !at_home,
            "{what}: read, wrapped, quoted or signed"
        );
        // this seam has no history: at the home `resolve` gets as far as its read, elsewhere not
        if !at_home {
            let r =
                w.pv.resolve(&u, &login, &login, base.item_id, pay())
                    .await
                    .map(drop);
            assert!(
                matches!(r, Err(Error::NotHome { .. })),
                "{what}: resolve: {r:?}"
            );
            assert_eq!(all(), n, "{what}: resolve read");
        }
    }
    // a record signed at the home is still sent to a copy
    let p = w.pv.create_item(&u, &login, pay()).await.unwrap();
    let c = w.pv.confirm(p).await.unwrap();
    let mut copy = at();
    copy.contract = Addr([0xab; 20]);
    let sent = w.pv.prepare_signed(&copy, &c.signed, &[], pay()).await;
    assert!(sent.is_ok(), "the copy of a signed record");
}

/// Lists are of the instance they were read at (another chain profile here: `OtherEpoch`), and an epoch without an admin, which
/// nobody could rekey again, is `Shape`; each with no wrap made. The control: the same lists, unchanged, are built.
#[tokio::test(flavor = "multi_thread")]
async fn lists_of_another_instance_or_without_an_admin_are_refused() {
    let _one = ONE.lock().await;
    let w = world().await;
    let u = of_two(&w, false).await;
    let k = w.pv.kept(&u, &[]).await.unwrap();
    let mut none = k.clone();
    none.retain_admins(|_| false);
    let mut st = u.state.clone();
    st.at.chain = "another chain profile".into();
    let moved = w.pv.unlock(&w.me, st, &Passphrase::Off).await.unwrap();
    for (u, k, want) in [
        (&u, &k, "ok"),
        (&moved, &k, "instance"),
        (&u, &none, "admin"),
    ] {
        w.seam.calls.lock().unwrap().clear();
        let r = w.pv.rekey(u, k, None, Link::Prev, w.payer.clone()).await;
        let got = match &r {
            Ok(_) => "ok",
            Err(Error::OtherEpoch) => "instance",
            Err(Error::Shape) => "admin",
            Err(_) => "another refusal",
        };
        assert_eq!(got, want);
        let wraps = w.seam.calls.lock().unwrap().len();
        assert_eq!(wraps, if want == "ok" { 2 } else { 0 }, "{want}: wraps");
    }
}

/// An admin whom `kept` saw go authors no rekey: `NotAdmin` with no wrap made, whether it left or was removed since the unlock,
/// and added again too (the contract asks for an admin still in the parent). The control: no flag, the same author.
#[tokio::test(flavor = "multi_thread")]
async fn an_admin_who_went_authors_no_rekey() {
    let _one = ONE.lock().await;
    let w = world().await;
    let u = of_two(&w, false).await;
    for (flag, add) in [
        (None, false),
        (Some("leftIn"), false),
        (Some("leftIn"), true),
        (Some("removedIn"), false),
    ] {
        *w.seam.flags.lock().unwrap() = flag.map(|v| (v, w.a)).into_iter().collect();
        let back: &[Add] = if add {
            &[Add::Admin(w.a), Add::Key(key(w.a, 1))]
        } else {
            &[]
        };
        let k = w.pv.kept(&u, back).await.unwrap();
        w.seam.calls.lock().unwrap().clear();
        let r = w.pv.rekey(&u, &k, None, Link::Prev, w.payer.clone()).await;
        let what = format!("{flag:?}, added {add}");
        assert_eq!(matches!(r, Err(Error::NotAdmin)), flag.is_some(), "{what}");
        assert_eq!(r.is_ok(), flag.is_none(), "{what}");
        let wraps = w.seam.calls.lock().unwrap().len();
        assert_eq!(wraps, if flag.is_none() { 2 } else { 0 }, "{what}: wraps");
    }
    // an admin that hands over and stays out of the next epoch's admins is one still
    *w.seam.flags.lock().unwrap() = vec![];
    let mut k = w.pv.kept(&u, &[]).await.unwrap();
    k.retain_admins(|a| *a != w.a);
    assert!(w
        .pv
        .rekey(&u, &k, None, Link::Prev, w.payer.clone())
        .await
        .is_ok());
}

fn signs(w: &World) -> u32 {
    *w.seam.signs.lock().unwrap()
}

/// Two prepared twins of one write, `n` signing calls before either was prepared (`kept` prepared last): preparing signed
/// nothing, the dropped review signs nothing, its confirmed twin signs once; what is signed is the reviewed record's typed
/// data on the portable path, and its call is the quoted call with that signature (review B-1).
async fn dropped_then_confirmed<R: pqvault_core::records::Record>(
    w: &World,
    n: u32,
    dropped: Prepared<R>,
    kept: Prepared<R>,
    what: &str,
) -> Signed<R> {
    assert_eq!(signs(w), n, "{what}: prepared, nothing signed");
    drop(dropped);
    assert_eq!(signs(w), n, "{what}: a review left signs nothing");
    let quoted = w.seam.quoted.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        quoted["sig"],
        json!({"keyData": "0x", "signature": "0x", "members": []}),
        "{what}: quoted with the signature empty"
    );
    let typed = typed_json(kept.record(), Domain::Portable).unwrap();
    let c = w.pv.confirm(kept).await.unwrap();
    assert_eq!(signs(w), n + 1, "{what}: the confirm signs once");
    assert_eq!(
        w.seam.signed.lock().unwrap().last().cloned().unwrap(),
        (typed, "Portable".to_string()),
        "{what}: the reviewed record's typed data signed"
    );
    assert!(c.call.is_ok(), "{what}");
    let s = c.signed;
    let mut last = w.seam.called.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        last["sig"]["signature"],
        json!(hex(&s.sig.signature)),
        "{what}: its call carries that signature"
    );
    last["sig"] = quoted["sig"].clone();
    assert_eq!(last, quoted, "{what}: the call is the quoted call");
    s
}

/// CLI-SDK-0036 (rule 23): every write of `pqvault-core` is built for its review and quoted without a signing call; a review
/// left makes zero signing calls, its confirmed twin one. A vault, an item, an edit, a tombstone, a batch, a share (a rekey
/// adding a member), a rekey by a named author (`rekey_by`), a passphrase change, a removal, a leave, an accept and a
/// decline. `resolve` is `edit_item` after a read of the history: the anvil e2e's conflict runs it.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_signed_before_the_confirm() {
    let _one = ONE.lock().await;
    let w = world().await;
    let pay = || w.payer.clone();
    let off = Passphrase::Off;
    let members = [key(w.a, 1), key(w.b, 1)];
    let (vi, here) = (info(), at());
    let mk = || {
        w.pv.create_vault(&w.me, &vi, &members, &here, Mode::Portable, &off, pay())
    };
    let (a, b) = (mk().await.unwrap(), mk().await.unwrap());
    let st = w.pv.verify(state(&w, &b)).await.unwrap();
    assert_eq!(
        *w.seam.quotes.lock().unwrap(),
        2,
        "each prepared write quoted"
    );
    dropped_then_confirmed(&w, 0, a, b, "a vault").await;
    let u = w.pv.unlock(&w.me, st.clone(), &off).await.unwrap();
    let mut login = Item::new("login");
    login
        .set("title", Field::Plain(json!("mail")))
        .set("password", Field::secret(b"correct-horse").unwrap());
    let n = signs(&w);
    let (a, b) = (
        w.pv.create_item(&u, &login, pay()).await.unwrap(),
        w.pv.create_item(&u, &login, pay()).await.unwrap(),
    );
    let created = dropped_then_confirmed(&w, n, a, b, "an item").await;
    let base = ItemVersion {
        item_id: item_id(st.vault_id, w.a, created.record.nonce.0),
        version: 1,
        version_count: 1,
        epoch_id: st.vault_id,
        author: w.a,
        value: Ok(login.clone()),
    };
    let n = signs(&w);
    let (a, b) = (
        w.pv.edit_item(&u, &base, &login, pay()).await.unwrap(),
        w.pv.edit_item(&u, &base, &login, pay()).await.unwrap(),
    );
    dropped_then_confirmed(&w, n, a, b, "an edit").await;
    let n = signs(&w);
    let tomb = Item::deleted();
    let (a, b) = (
        w.pv.edit_item(&u, &base, &tomb, pay()).await.unwrap(),
        w.pv.edit_item(&u, &base, &tomb, pay()).await.unwrap(),
    );
    dropped_then_confirmed(&w, n, a, b, "a tombstone").await;
    let limits = pqvault_core::ChainLimits {
        max_gas: 30_000_000,
        base_gas: 400_000,
        item_gas: 150_000,
        byte_gas: 700,
    };
    let n = signs(&w);
    let two = [login.clone(), login.clone()];
    let mut a = w.pv.create_items(&u, &two, &limits, pay()).await.unwrap();
    let mut b = w.pv.create_items(&u, &two, &limits, pay()).await.unwrap();
    assert_eq!((a.len(), b.len()), (1, 1));
    dropped_then_confirmed(&w, n, a.remove(0), b.remove(0), "a batch").await;
    let n = signs(&w);
    let share = w.pv.kept(&u, &[Add::Key(key(w.c, 1))]).await.unwrap();
    let rk = || w.pv.rekey(&u, &share, None, Link::Prev, pay());
    let ((a, x), (b, _)) = (rk().await.unwrap(), rk().await.unwrap());
    assert!(x.weaker, "a share adds a member");
    dropped_then_confirmed(&w, n, a, b, "a share").await;
    let n = signs(&w);
    let rb = || {
        w.pv.rekey_by(&u, &w.me, w.a, &share, None, Link::Prev, pay())
    };
    let ((a, _), (b, _)) = (rb().await.unwrap(), rb().await.unwrap());
    dropped_then_confirmed(&w, n, a, b, "a rekey by a named author").await;
    let n = signs(&w);
    let pass = Passphrase::On(sec("a new vault passphrase".as_bytes()));
    let same = w.pv.kept(&u, &[]).await.unwrap();
    let ch = || w.pv.rekey(&u, &same, Some(&pass), Link::Prev, pay());
    let ((a, _), (b, _)) = (ch().await.unwrap(), ch().await.unwrap());
    dropped_then_confirmed(&w, n, a, b, "a passphrase change").await;
    let n = signs(&w);
    let ((a, _), (b, _)) = (
        w.pv.remove(&u, &[w.b], pay()).await.unwrap(),
        w.pv.remove(&u, &[w.b], pay()).await.unwrap(),
    );
    dropped_then_confirmed(&w, n, a, b, "a removal").await;
    let n = signs(&w);
    let (a, b) = (
        w.pv.leave(&u, pay()).await.unwrap(),
        w.pv.leave(&u, pay()).await.unwrap(),
    );
    dropped_then_confirmed(&w, n, a, b, "a leave").await;
    for yes in [true, false] {
        let n = signs(&w);
        let (a, b) = (
            w.pv.accept(&u, &st, yes, None, pay()).await.unwrap(),
            w.pv.accept(&u, &st, yes, None, pay()).await.unwrap(),
        );
        dropped_then_confirmed(&w, n, a, b, if yes { "an accept" } else { "a decline" }).await;
    }
    // review D-5: once signed, a failed call returns the signed record; calling it again signs nothing more
    let n = signs(&w);
    let p = w.pv.create_item(&u, &login, pay()).await.unwrap();
    *w.seam.fail_call.lock().unwrap() = true;
    let c = w.pv.confirm(p).await.unwrap();
    assert!(c.call.is_err(), "the call failed");
    assert_eq!(signs(&w), n + 1, "signed once");
    let named = || w.seam.named.lock().unwrap().last().copied();
    assert_eq!(
        named(),
        Some(true),
        "C-2-open: a confirmed record's call names its signer"
    );
    let again = w.pv.prepare_signed(&at(), &c.signed, &c.wraps, pay()).await;
    assert!(again.is_ok(), "the same signed record called again");
    assert_eq!(
        named(),
        Some(false),
        "C-2-open: a signed record called again names none"
    );
    assert_eq!(signs(&w), n + 1, "no second signature");
}

/// A chain whose gas bounds nothing: the batches of an import are still sized so that the SDK takes each one's call
/// (`quote_app_call` holds the arguments to 128 KiB), with room for its signature.
#[tokio::test(flavor = "multi_thread")]
async fn every_batch_is_a_call_the_sdk_takes() {
    let _one = ONE.lock().await;
    let w = world().await;
    let (off, vi, here) = (Passphrase::Off, info(), at());
    let members = [key(w.a, 1)];
    let pay = || w.payer.clone();
    let mk =
        w.pv.create_vault(&w.me, &vi, &members, &here, Mode::Portable, &off, pay());
    let st = state(&w, &mk.await.unwrap());
    let st = w.pv.verify(st).await.unwrap();
    let u = w.pv.unlock(&w.me, st, &off).await.unwrap();
    let mut note = Item::new("note");
    note.set("title", Field::Plain(json!("n")))
        .set("mediaType", Field::Plain(json!("text/plain")))
        .set("body", Field::Plain(json!("x".repeat(3_000))));
    let items = vec![note; 24];
    let none = pqvault_core::ChainLimits {
        max_gas: u64::MAX,
        base_gas: 1,
        item_gas: 1,
        byte_gas: 1,
    };
    let all = w.pv.create_items(&u, &items, &none, pay()).await.unwrap();
    let of = |b: &Prepared<BatchRecord>| b.record().items.len();
    assert_eq!(all.iter().map(of).sum::<usize>(), items.len());
    // more than one batch's worth, or nothing was sized here
    assert!(all.len() > 1 && all.iter().any(|b| of(b) > 1));
}

/// CLI-PQV-0018 (owner 2026-11-27): after the confirm, the call is sent on that confirm only when the fresh quote's payer is
/// the reviewed one and its `max_cost` at most the reviewed one; a higher cost, another payer, an unquoted review, a failed
/// call or a figure that does not parse asks a second confirm.
#[test]
fn a_fresh_quote_within_the_review_needs_no_second_confirm() {
    let payer = KeyRef::Native {
        seed: "s".into(),
        network: "evm".into(),
        index: 0,
    };
    let a = Some("0x00000000000000000000000000000000000000a1");
    let b = Some("0x00000000000000000000000000000000000000b2");
    let leave = VaultLeave {
        vault_id: B32([1; 32]),
        epoch_id: B32([2; 32]),
        member: B32([3; 32]),
        nonce: Num(1),
    };
    let within = |reviewed: Option<(&str, Option<&str>)>, fresh: Option<(&str, Option<&str>)>| {
        pqvault_core::Confirmed {
            signed: Signed {
                record: leave.clone(),
                sig: UaSig::default(),
            },
            wraps: vec![],
            call: fresh
                .map(|(c, f)| app_call("anvil", &payer, submit_quote(&payer, c, f)))
                .ok_or(Error::Unreadable),
            reviewed: AppQuote {
                review: vec![],
                quote: reviewed.map(|(c, f)| submit_quote(&payer, c, f)),
            },
        }
        .within_review()
    };
    assert!(within(Some(("100", a)), Some(("100", a))), "the same cost");
    assert!(within(Some(("100", a)), Some(("99", a))), "a lower cost");
    assert!(!within(Some(("100", a)), Some(("101", a))), "a higher cost");
    assert!(!within(Some(("100", a)), Some(("100", b))), "another payer");
    assert!(
        !within(Some(("100", None)), Some(("100", None))),
        "no payer named"
    );
    assert!(!within(None, Some(("100", a))), "an unquoted review");
    assert!(!within(Some(("100", a)), None), "a failed call");
    assert!(
        !within(Some(("1e3", a)), Some(("100", a))),
        "a figure that does not parse"
    );
}

/// The objects a fake gateway serves, `(id, bytes)`.
type Served = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// An Arweave gateway serving `objects` (`id` → bytes) on `/raw/<id>`, its `/info` naming the network; and the SDK's
/// `ArweaveFiles` over it with no bundler and no payer (only the gateway read is used here).
async fn gateway(objects: Served) -> scaas_sdk::arweave::ArweaveFiles {
    let (url, _) = fake_http::serve(Arc::new(move |_: &str, p: &str, _: &[u8]| {
        if p == "/info" {
            return (
                200,
                json!({"network": "arweave.N.1", "height": 1})
                    .to_string()
                    .into_bytes(),
            );
        }
        let o = objects.lock().unwrap();
        match o.iter().find(|(id, _)| p == format!("/raw/{id}")) {
            Some((_, b)) => (200, b.clone()),
            None => (404, vec![]),
        }
    }))
    .await;
    let cfg: scaas_sdk::arweave::ArweaveConfig = serde_json::from_value(json!({
        "gateways": {"rpc": [{"url": url, "class": "default"}]},
        "operators": ["op0"],
        "bundlers": {"rpc": [{"url": fake_http::DOWN, "class": "default"}]},
        "max_object": (1u64 << 17) + 16,
    }))
    .unwrap();
    scaas_sdk::arweave::ArweaveFiles::new(&cfg, |_| None).unwrap()
}

/// The object an upload's signed item carries (its last `bucket + 16` bytes) and its id.
fn object_of(u: &pqvault_core::file::FileUpload) -> (String, Vec<u8>) {
    let n = scaas_ua::file::object_len(u.size, scaas_ua::file::CAP).unwrap() as usize;
    (
        u.url.strip_prefix("ar://").unwrap().to_string(),
        u.item[u.item.len() - n..].to_vec(),
    )
}

/// C14 (owner 2026-11-28): a `file` item is prepared without a signature, confirmed only after one gateway read of its object
/// passed the `ctSha256` check (`FileNotRead` before, nothing signed; a gateway serving other bytes: `FileHashMismatch`, still
/// unread), and its file opens from the object under the version's `kFile`; an edit re-seals the key for the new version (the
/// old version's context no longer opens the new wrap); a tampered object does not open.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_item_is_signed_only_after_its_object_was_read() {
    let _one = ONE.lock().await;
    let w = world().await;
    let pay = || w.payer.clone();
    let s =
        w.pv.create_vault(
            &w.me,
            &info(),
            &[key(w.a, 1)],
            &at(),
            Mode::Portable,
            &Passphrase::Off,
            pay(),
        )
        .await
        .unwrap();
    let st = w.pv.verify(state(&w, &s)).await.unwrap();
    let u =
        w.pv.unlock(&w.me, st.clone(), &Passphrase::Off)
            .await
            .unwrap();
    let bytes: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    let f = |title: &str| pqvault_core::file::FileToSave {
        file: zeroize::Zeroizing::new(bytes.clone()),
        title: title.into(),
        media_type: "application/pdf".into(),
        name: "passport.pdf".into(),
        max_object: (1u64 << 17) + 16,
    };
    // the cheap refusals come before the seal (review E-5)
    assert!(matches!(
        w.pv.prepare_file(&u, f(""), pay()).await,
        Err(Error::Shape)
    ));
    let n = signs(&w);
    let unread =
        w.pv.prepare_file(&u, f("Passport scan"), pay())
            .await
            .unwrap();
    assert!(unread.upload().url.starts_with("ar://"));
    assert!(matches!(
        w.pv.confirm_file(&unread).await,
        Err(Error::FileNotRead)
    ));
    assert_eq!(signs(&w), n, "nothing signed before the read");
    let mut p =
        w.pv.prepare_file(&u, f("Passport scan"), pay())
            .await
            .unwrap();
    let (id, object) = object_of(p.upload());
    let served = Arc::new(Mutex::new(vec![(id.clone(), vec![0u8; object.len()])]));
    let files = gateway(served.clone()).await;
    assert!(matches!(
        w.pv.check_uploaded(&mut p, &files).await,
        Err(Error::Sdk(SdkError::FileHashMismatch))
    ));
    assert!(!p.read_back(), "other bytes: still unread");
    served.lock().unwrap()[0].1 = object.clone();
    w.pv.check_uploaded(&mut p, &files).await.unwrap();
    assert!(p.read_back());
    let rec = p.prepared().record().clone();
    let c = w.pv.confirm_file(&p).await.unwrap();
    assert_eq!(signs(&w), n + 1, "signed once, after the read");
    assert_eq!(c.signed.record, rec);
    // the prepared file stays the caller's: a retry signs the same record, no second object (review E-4)
    assert_eq!(w.pv.confirm_file(&p).await.unwrap().signed.record, rec);
    // the stored version, opened as a reader opens it, and its file
    let vid = st.vault_id;
    let iid = item_id(vid, w.a, rec.nonce.0);
    let version_at = |item: B32, epoch: B32, n: u32, ct: &[u8]| {
        let x = pqvault_core::keys::ItemAt {
            vault: vid,
            epoch,
            item,
            version: n,
            author: w.a,
            home_chain: st.create.home_chain,
            home: st.create.home_vault_contract,
        };
        ItemVersion {
            item_id: item,
            version: n,
            version_count: n,
            epoch_id: epoch,
            author: w.a,
            value: pqvault_core::keys::decrypt_item(&w.core, &u.epoch_key(epoch).unwrap(), &x, ct),
        }
    };
    let v1 = version_at(iid, vid, 1, &rec.ciphertext.0);
    let item = v1.value.as_ref().unwrap().clone();
    let fi = pqvault_core::file::file_info(&item).unwrap();
    assert_eq!(
        (fi.size, fi.url.as_str()),
        (1000, format!("ar://{id}").as_str())
    );
    let opened = w.pv.open_file(&u, &v1, object.clone()).unwrap();
    assert_eq!(opened.with(|b| b.to_vec()), bytes);
    // a `file` item is written by `prepare_file` only: not by create_item / create_items (review E-1)
    assert!(matches!(
        w.pv.create_item(&u, &item, pay()).await,
        Err(Error::Shape)
    ));
    // an edit never names another object (review E-2)
    for (k, val) in [
        ("url", json!(format!("ar://{}", "B".repeat(43)))),
        ("size", json!(999)),
        ("sha256", json!(format!("0x{}", "00".repeat(32)))),
        ("ctSha256", json!(format!("0x{}", "00".repeat(32)))),
    ] {
        let mut other = item.clone();
        other.set(k, Field::Plain(val));
        assert!(
            matches!(
                w.pv.edit_item(&u, &v1, &other, pay()).await,
                Err(Error::Shape)
            ),
            "{k}"
        );
    }
    // a note edited into a `file` item has no wrap to move
    let mut note = Item::new("note");
    note.set("title", Field::Plain(json!("n")));
    let as_note = ItemVersion {
        value: Ok(note),
        ..version_at(iid, vid, 1, &rec.ciphertext.0)
    };
    assert!(matches!(
        w.pv.edit_item(&u, &as_note, &item, pay()).await,
        Err(Error::Shape)
    ));
    let mut bad = object.clone();
    bad[20] ^= 1;
    assert!(w.pv.open_file(&u, &v1, bad).is_err(), "a tampered object");
    // an edit (the title) re-seals the file key for version 2
    let mut renamed = item.clone();
    renamed.set("title", Field::Plain(json!("Passport (2031)")));
    let e = w.pv.edit_item(&u, &v1, &renamed, pay()).await.unwrap();
    let v2 = version_at(iid, vid, 2, &e.record().ciphertext.0);
    let item2 = v2.value.as_ref().unwrap();
    assert_ne!(item2.plain("keyWrap"), item.plain("keyWrap"), "a new wrap");
    let opened = w.pv.open_file(&u, &v2, object.clone()).unwrap();
    assert_eq!(opened.with(|b| b.to_vec()), bytes);
    let stale = ItemVersion {
        version: 1,
        version_count: 1,
        ..version_at(iid, vid, 2, &e.record().ciphertext.0)
    };
    assert!(
        matches!(w.pv.open_file(&u, &stale, object), Err(Error::Unreadable)),
        "the old version's kFile does not open the new wrap"
    );
}
