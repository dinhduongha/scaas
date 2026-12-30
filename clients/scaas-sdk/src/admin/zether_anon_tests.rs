// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 26: the exclusion by the router and by a native holder, its path gone stale, the ASP's root over
//! two tokens of one ASP; on the fake chain with `state.json`'s histories. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::confidential::pool_deposit::tests::{counted, D};
use crate::confidential::pool_read::tests::{
    chain_derived, fake_chain, get, log, pin_row, pin_slot, positions, put, serve, FACTORY,
};
use crate::confidential::pool_receive::tests::{code, R};
use crate::confidential::words::{add, be, W};
use crate::confidential::ZETHER_KIND;
use crate::op::{MsigSlot, OpState, SubmitPath};
use std::sync::atomic::Ordering::SeqCst;

const ROUTER: &str = "0x5ca00000000000000000000000000000000000a7";
const FAR: u64 = 1 << 40;

fn key(seed: &str) -> KeyRef {
    KeyRef::Ua {
        seed: seed.into(),
        kind: 0x0101,
        account: 0,
        index: 0,
    }
}

fn native(seed: &str) -> KeyRef {
    KeyRef::Native {
        seed: seed.into(),
        network: "evm".into(),
        index: 0,
    }
}

/// `d`'s pool under `CHAIN_DERIVED`, and an SDK whose chain profile names a router.
async fn issuer(d: &D) -> (Arc<Sdk>, String) {
    chain_derived(&d.r.c, &d.r.token, 0);
    let domain = ("SCaaS GovernanceRouter".into(), d.r.uid.clone());
    {
        let mut c = d.r.c.lock().unwrap();
        c.domains.insert(ROUTER.into(), domain);
        c.timestamp = d.r.s.now();
    }
    d.r.peer(|p| p.router = Some(ROUTER.into())).await
}

fn request(d: &D, key: KeyRef, label: &W) -> ZetherAnonExclude {
    ZetherAnonExclude {
        key,
        chain: "local".into(),
        token: d.r.token.clone(),
        label: hex(label),
        reference: format!("0x{}", "c5".repeat(32)),
        batch: "7".into(),
        envelope: Envelope {
            valid_until: d.r.c.lock().unwrap().timestamp + 600,
            mode: 0,
            relayer: None,
            fee: "0".into(),
            fee_recipient: None,
        },
    }
}

async fn routed(s: &Arc<Sdk>, q: ZetherAnonExclude) -> Result<Arc<Prepared>, SdkError> {
    match s.admin().zether_anon_exclude(q).await? {
        AnonExclusion::Router(p) => Ok(p),
        AnonExclusion::Direct { .. } => panic!("a UA has no transaction"),
    }
}

/// Another deposit, and the association window over it.
async fn deposit(d: &D, v: u64) {
    let p = d.r.api().zether_anon_deposit_public(d.public(v)).await;
    d.land(&p.unwrap(), None);
    chain_derived(&d.r.c, &d.r.token, 0);
}

fn siblings_hold(d: &D, i: u32, siblings: &Value) {
    use scaas_ua::facade::zether_pool::tree::{association_leaf, path_root};
    let label = positions(&d.r.c, &d.r.token)[i as usize].label;
    let path: Vec<W> = siblings
        .as_array()
        .unwrap()
        .iter()
        .map(|s| id32(s.as_str().unwrap()).unwrap())
        .collect();
    let got = path_root(
        &association_leaf(&label).unwrap(),
        i,
        &path.try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(got, get(&d.r.c, &d.r.token, &pin_slot("assocRoots[0]")));
}

/// ZAP-0077, ZAP-0075, CTR-GOV-0034: the router's entry names the caller's `ref` and the label's own path, no request the label;
/// a deposit since makes it stale at the quote and at `submit` with nothing signed; the same call again keeps `ref`, has the
/// new path and lands by the router's event.
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_by_the_router_and_its_stale_path() {
    let d = D::new("lineage_bundle", "final").await;
    let (s, seed) = issuer(&d).await;
    let label = positions(&d.r.c, &d.r.token)[1].label;
    let q = request(&d, key(&seed), &label);
    d.r.c.lock().unwrap().requests.clear();
    let first = routed(&s, q.clone()).await.unwrap();
    let asked = serde_json::to_string(&log(&d.r.c)).unwrap();
    let named = fake_chain::left_in(&asked, &hex(&label));
    assert!(!named, "the label is asked for");
    siblings_hold(&d, 1, &first.t.message["siblings"]);
    let shown = |p: &Arc<Prepared>, n: &str| {
        let f = p.review().into_iter().find(|f| f.name == n);
        f.unwrap().value
    };
    assert_eq!(shown(&first, "label"), hex(&label));
    assert_eq!(shown(&first, "ref"), q.reference);
    assert!(shown(&first, "effect").contains("permanent"));
    let payer = SubmitPath::SelfRelay {
        payer: native(&seed),
    };
    let quote = s.op().quote(first.clone(), payer.clone()).await.unwrap();

    deposit(&d, 1000).await;
    let late = s.op().quote(first.clone(), payer.clone()).await;
    assert_eq!(code(late), "PreparedStale");
    let late = s.op().submit(first.clone(), quote).await;
    assert_eq!(code(late), "PreparedStale");
    assert_eq!(s.signs.load(SeqCst), 0, "nothing is signed unseen");

    let again = routed(&s, q.clone()).await.unwrap();
    assert_eq!(again.t.message["ref"], first.t.message["ref"]);
    assert_ne!(again.t.message["siblings"], first.t.message["siblings"]);
    siblings_hold(&d, 1, &again.t.message["siblings"]);
    let quote = s.op().quote(again.clone(), payer).await.unwrap();
    let op = s.op().submit(again.clone(), quote).await.unwrap();
    assert_eq!(s.signs.load(SeqCst), 1);
    {
        let mut c = d.r.c.lock().unwrap();
        let n = c.finalized;
        c.logs
            .push(fake_chain::executed_log(ROUTER, &again.id(), n, false));
    }
    let state = s.op().state(op).await.unwrap();
    assert!(matches!(state, OpState::Landed { .. }), "{state:?}");
    let bare = d.r.s.admin();
    let got = bare.zether_anon_exclude(request(&d, key(&d.r.seed), &label));
    assert_eq!(code(got.await), "SubmitPathNone", "no router");
}

/// What is unbound is 0 in the digest, `ref` is in it; what the entry cannot be is refused before a read.
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_digest_and_refusals() {
    let d = D::new("lineage_bundle", "final").await;
    let (s, seed) = issuer(&d).await;
    let label = positions(&d.r.c, &d.r.token)[0].label;
    let q = request(&d, key(&seed), &label);
    let id = routed(&s, q.clone()).await.unwrap().id();
    let some = || Some(format!("0x{}", "ab".repeat(20)));
    for (relayer, fee_recipient) in [(some(), None), (None, some()), (some(), some())] {
        let mut q = q.clone();
        (q.envelope.relayer, q.envelope.fee_recipient) = (relayer, fee_recipient);
        assert_eq!(routed(&s, q).await.unwrap().id(), id);
    }
    let edit = |f: &dyn Fn(&mut ZetherAnonExclude)| {
        let mut q = q.clone();
        f(&mut q);
        q
    };
    let other = edit(&|q| q.reference = format!("0x{}", "c6".repeat(32)));
    assert_ne!(routed(&s, other).await.unwrap().id(), id);
    let bad: [&dyn Fn(&mut ZetherAnonExclude); 4] = [
        &|q| q.reference = hex(&[0; 32]),
        &|q| q.envelope.fee = "1".into(),
        &|q| q.label = hex(&[9; 32]),
        &|q| {
            q.key = KeyRef::Ua {
                seed: seed.clone(),
                kind: ZETHER_KIND,
                account: 0,
                index: 0,
            }
        },
    ];
    for f in bad {
        assert_eq!(code(routed(&s, edit(f)).await), "Argument");
    }
}

const P256: u16 = 0x0101;

alloy::sol! {
    struct UAEnvelope { bytes32 from; uint256 batch; uint256 nonce; uint256 validUntil; uint32 mode; address relayer; uint256 fee; address feeRecipient; }
    struct SentInner { uint16 index; bytes sig; }
    struct SentMember { uint16 index; SentInner[] members; bytes sig; }
    struct SentUASig { bytes keyData; bytes signature; SentMember[] members; }
    function mtxZetherPoolExclude(UAEnvelope e, address target, bytes32 label, bytes32 ref, bytes32[32] siblings, bytes32 chainUid, SentUASig auth) external;
    struct SentDigest { uint256 w0; uint256 w1; }
    function mtxPqzPoolExclude(UAEnvelope e, address target, uint64 depositNo, bytes32 ref, SentDigest[] path, bytes32 chainUid, SentUASig auth) external;
}

/// A 2-of-3 `msig` of the seed's p256 keys 0 to 2, registered, each slot enabled and accepted: a `FREEZE` holder.
#[cfg(feature = "account")]
pub(crate) struct Holder {
    kd: Vec<u8>,
    pub ua: W,
    /// each slot's key: its index in the wallet, its key data
    keys: Vec<(u32, Vec<u8>)>,
}

/// The registry's record of the `msig` `kd`, its slots enabled, these accepted.
#[cfg(feature = "account")]
fn recorded(d: &D, kd: &[u8], accepted: u64) {
    let enabled = 0b111
        >> (3 - scaas_ua::ua_portable::MsigStructure::from_key_data(kd)
            .unwrap()
            .members
            .len());
    let rows = crate::account::msig::tests::record_answers(kd, kd, 0, enabled, accepted);
    let mut c = d.r.c.lock().unwrap();
    for (call, out) in rows {
        c.answers.retain(|(_, p, _)| *p != call);
        let registry = crate::confidential::pool_read::tests::REGISTRY;
        c.answers.push((registry.into(), call, out));
    }
}

#[cfg(feature = "account")]
impl Holder {
    pub(crate) fn new(d: &D) -> Holder {
        use scaas_ua::ua_portable::{MsigMember, MsigStructure};
        let set = crate::confidential::pool::open_set(&d.r.s, &d.r.seed).unwrap();
        let mut all: Vec<(W, u32, Vec<u8>)> = (0..3)
            .map(|i| {
                let k = set.wallet.ua_key(P256, 0, i).unwrap();
                (k.ua().unwrap(), i, k.key_data())
            })
            .collect();
        all.sort();
        let member = |(id, ..): &(W, u32, Vec<u8>)| MsigMember {
            kind: P256,
            id: *id,
            weight: 1,
        };
        let kd = MsigStructure {
            threshold: 2,
            members: all.iter().map(member).collect(),
        }
        .key_data();
        let h = Holder {
            ua: scaas_ua::derive_ua(0x0120, &kd, false).unwrap(),
            kd,
            keys: all.into_iter().map(|(_, i, k)| (i, k)).collect(),
        };
        h.accepted(d, 0b111);
        h
    }

    /// The registry's record of it, with these slots accepted.
    fn accepted(&self, d: &D, accepted: u64) {
        recorded(d, &self.kd, accepted);
    }

    /// Slot `i`, signed by `seed`'s own key of it.
    pub(crate) fn slot(&self, seed: &str, i: u16) -> MsigSlot {
        let key = KeyRef::Ua {
            seed: seed.into(),
            kind: P256,
            account: 0,
            index: self.keys[usize::from(i)].0,
        };
        MsigSlot::Member { index: i, key }
    }

    pub(crate) fn signer(&self, slots: Vec<MsigSlot>) -> KeyRef {
        let ua = hex(&self.ua);
        KeyRef::Msig { ua, slots }
    }

    pub(crate) fn sent(&self, d: &D, n: usize, p: &Prepared) -> Vec<u16> {
        let member = |id: W| {
            let mut keys = self.keys.iter();
            keys.find(|(_, k)| scaas_ua::derive_ua(P256, k, false) == Ok(id))
                .map(|(_, k)| (P256, k.clone()))
        };
        sent(d, n, p, &self.kd, &member)
    }
}

/// The `n`-th transaction sent holds the exclusion `p` of either pool as it was prepared, `from` the `msig` `kd`, and a signature
/// the registry's rule takes: each member's over `PURPOSE_MEMBER`, the `msig`'s message under `PURPOSE_METATX` and the
/// operation's digest; `member`: the members' keys by id. Its slots.
#[cfg(feature = "account")]
fn sent(
    d: &D,
    n: usize,
    p: &Prepared,
    kd: &[u8],
    member: &scaas_ua::ua_portable::Members,
) -> Vec<u16> {
    use alloy::sol_types::SolCall;
    use scaas_ua::ua_portable::{check_authorization_current, InnerSig, MemberSig};
    let ua = scaas_ua::derive_ua(0x0120, kd, false).unwrap();
    let raw = d.r.c.lock().unwrap().sent[n].clone();
    let raw = crate::op::unhex(&raw).unwrap();
    let entry = |selector: [u8; 4]| {
        let at = raw.windows(4).position(|w| *w == selector);
        raw[at.expect("the router's entry")..].to_vec()
    };
    let m = &p.t.message;
    let (e, target, reference, uid, auth) = match p.t.name {
        EXCLUDE => {
            let call = entry(mtxZetherPoolExcludeCall::SELECTOR);
            let call = mtxZetherPoolExcludeCall::abi_decode(&call).unwrap();
            let siblings: Vec<String> = call.siblings.iter().map(|s| hex(&s.0)).collect();
            assert_eq!(json!(hex(&call.label.0)), m["label"]);
            assert_eq!(json!(siblings), m["siblings"]);
            (call.e, call.target, call.r#ref, call.chainUid, call.auth)
        }
        _ => {
            let call = entry(mtxPqzPoolExcludeCall::SELECTOR);
            let call = mtxPqzPoolExcludeCall::abi_decode(&call).unwrap();
            let one = |d: &SentDigest| json!({"w0": d.w0.to_string(), "w1": d.w1.to_string()});
            let path: Vec<Value> = call.path.iter().map(one).collect();
            assert_eq!(json!(call.depositNo.to_string()), m["depositNo"]);
            assert_eq!(json!(path), m["path"]);
            (call.e, call.target, call.r#ref, call.chainUid, call.auth)
        }
    };
    assert_eq!(hex(&e.from.0), hex(&ua));
    assert_eq!(json!(hex(target.as_slice())), m["target"]);
    assert_eq!(json!(hex(&reference.0)), m["ref"]);
    assert_eq!(json!(hex(&uid.0)), m["chainUid"]);
    assert!(auth.keyData.is_empty() && auth.signature.is_empty());
    let inner = |l: &SentInner| InnerSig {
        index: l.index,
        sig: l.sig.to_vec(),
    };
    let slots: Vec<MemberSig> = auth
        .members
        .iter()
        .map(|s| MemberSig {
            index: s.index,
            members: s.members.iter().map(inner).collect(),
            sig: s.sig.to_vec(),
        })
        .collect();
    let domain = scaas_ua::Domain {
        generation: 1,
        chain_id: fake_chain::CHAIN_ID,
        registry: addr20(crate::confidential::pool_read::tests::REGISTRY).unwrap(),
        chain_uid: id32(&d.r.uid).unwrap(),
    };
    let checked = check_authorization_current(
        kd,
        &ua,
        &scaas_ua::purpose_tag("metatx").unwrap(),
        &id32(&p.id()).unwrap(),
        &auth.signature,
        &slots,
        &domain,
        member,
        &|_, _| None,
        Some(&|_, _| true),
    );
    assert_eq!(checked, Ok(()), "the registry's rule");
    slots.iter().map(|s| s.index).collect()
}

/// CTR-GOV-0038, ZAP-0077: an `msig` holds `FREEZE` as a single-key UA may (level 0) or where the token asks for one (level
/// 1). Its exclusion, prepared for the router with `from` its UA, is signed by its members and sent: the entry's own fields,
/// and signatures the registry's rule takes.
#[cfg(feature = "account")]
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_by_an_msig_holder() {
    let d = D::new("lineage_bundle", "final").await;
    let (s, seed) = issuer(&d).await;
    let h = Holder::new(&d);
    let label = positions(&d.r.c, &d.r.token)[0].label;
    let signer = h.signer(vec![h.slot(&seed, 2), h.slot(&seed, 0)]);
    let p = routed(&s, request(&d, signer, &label)).await.unwrap();
    assert_eq!(p.t.message["from"], json!(hex(&h.ua)));
    let payer = SubmitPath::SelfRelay {
        payer: native(&seed),
    };
    // the reference table has no row of an `msig` signer: the app's own figure (ruling 5)
    let op = s.op();
    let quote = op.quote_with_gas(p.clone(), payer, 3_000_000).await;
    let quote = quote.unwrap();
    let op = s
        .op()
        .submit(p.clone(), quote)
        .await
        .expect("signed and sent");
    crate::op::state::when(&s, &op, |r| r.state == "sent").await;
    assert_eq!(h.sent(&d, 0, &p), [0, 2], "in index order");
    {
        let mut c = d.r.c.lock().unwrap();
        let n = c.finalized;
        c.logs
            .push(fake_chain::executed_log(ROUTER, &p.id(), n, false));
    }
    let state = s.op().state(op).await.unwrap();
    assert!(matches!(state, OpState::Landed { .. }), "{state:?}");
}

/// What `submit` answers for the exclusion of `q`, quoted first.
#[cfg(feature = "account")]
pub(crate) async fn submitted(
    s: &Arc<Sdk>,
    seed: &str,
    p: &Arc<Prepared>,
) -> Result<String, SdkError> {
    let payer = SubmitPath::SelfRelay {
        payer: native(seed),
    };
    // the reference table has no row of an `msig` signer: the app's own figure (ruling 5)
    let op = s.op();
    let quote = op.quote_with_gas(p.clone(), payer, 3_000_000).await;
    let quote = quote.unwrap();
    s.op().submit(p.clone(), quote).await
}

/// M1: the members on two devices, each with its own store; either one's slot is the local one of the device that submits, or
/// neither. A slot signed for another exclusion, a member twice, a set below the threshold and a slot not accepted are
/// refused by name with nothing sent.
#[cfg(feature = "account")]
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_by_an_msig_on_two_devices() {
    let d = D::new("lineage_bundle", "final").await;
    let (s, seed) = issuer(&d).await;
    let (away, away_seed) = issuer(&d).await;
    let h = Holder::new(&d);
    let label = positions(&d.r.c, &d.r.token)[0].label;
    let of = |slots: Vec<MsigSlot>, case: u8| ZetherAnonExclude {
        reference: hex(&[case; 32]),
        ..request(&d, h.signer(slots), &label)
    };
    let signed = async |i: u16, case: u8| {
        let p = routed(&away, of(vec![h.slot(&away_seed, i)], case)).await;
        let member = away.op().member_sign(p.unwrap()).await.unwrap();
        MsigSlot::Signed { index: i, member }
    };
    let sets = [
        vec![signed(0, 1).await, h.slot(&seed, 2)],
        vec![h.slot(&seed, 0), signed(2, 2).await],
        vec![signed(2, 3).await, signed(0, 3).await],
    ];
    for (n, slots) in sets.into_iter().enumerate() {
        let p = routed(&s, of(slots, n as u8 + 1)).await.unwrap();
        let op = submitted(&s, &seed, &p).await.expect("signed and sent");
        crate::op::state::when(&s, &op, |r| r.state == "sent").await;
        assert_eq!(h.sent(&d, n, &p), [0, 2]);
    }

    let refused = async |slots: Vec<MsigSlot>| {
        let p = routed(&s, of(slots, 9)).await.unwrap();
        let e = code(submitted(&s, &seed, &p).await);
        assert_eq!(d.r.c.lock().unwrap().sent.len(), 3, "{e}: nothing sent");
        e
    };
    let local = |i| h.slot(&seed, i);
    let stale = vec![signed(0, 8).await, local(2)];
    assert_eq!(refused(stale).await, "PreparedStale", "another exclusion's");
    assert_eq!(refused(vec![signed(0, 9).await, local(0)]).await, "UAPoP");
    assert_eq!(refused(vec![local(2), local(2)]).await, "UAPoP");
    assert_eq!(refused(vec![local(2)]).await, "UAPoP", "one of two");
    assert_eq!(refused(vec![signed(0, 9).await]).await, "UAPoP");
    let good = vec![signed(0, 9).await, local(2)];
    h.accepted(&d, 0b001);
    assert_eq!(refused(good.clone()).await, "MsigSlotInactive");
    h.accepted(&d, 0b111);
    let p = routed(&s, of(good, 9)).await.unwrap();
    assert_eq!(code(submitted(&s, &seed, &p).await), "Ok", "the control");
}

/// ZAP-0075: each term is held to what the review shows before a member's key is opened, by `submit` and by `member_sign`: with
/// slots of a seed this device has not, a wrong term is still what is refused. The generic route of an `msig` signs no
/// exclusion.
#[cfg(feature = "account")]
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_terms_are_checked_before_a_member_signs() {
    use crate::account::msig::{sign_typed, Check};
    let d = D::new("lineage_bundle", "final").await;
    let (s, seed) = issuer(&d).await;
    let h = Holder::new(&d);
    let label = positions(&d.r.c, &d.r.token)[0].label;
    let of = async |slots: Vec<MsigSlot>| {
        let q = request(&d, h.signer(slots), &label);
        routed(&s, q).await.unwrap()
    };
    let none = |i| h.slot("no-seed", i);
    let (one, both) = (vec![none(0)], vec![none(0), none(2)]);
    for term in ["label", "ref", "chainUid"] {
        for slots in [&one, &both] {
            let p = of(slots.clone()).await;
            p.show(term, &hex(&[0x5a; 32]));
            let e = match slots.len() {
                1 => code(s.op().member_sign(p).await),
                _ => code(submitted(&s, &seed, &p).await),
            };
            assert_eq!(e, "Argument", "{} slots: {term}", slots.len());
        }
    }
    let e = s.op().member_sign(of(one).await).await;
    assert_eq!(code(e), "WalletLocked", "the control: a key is asked");
    let e = submitted(&s, &seed, &of(both).await).await;
    assert_eq!(code(e), "WalletLocked", "the control: a key is asked");

    let slots = vec![h.slot(&seed, 0), h.slot(&seed, 2)];
    let p = of(slots.clone()).await;
    let generic = Check::Entry(&p.t.td, &p.t.expect);
    let e = sign_typed(&s, "local", &hex(&h.ua), &slots, &generic).await;
    assert_eq!(code(e), "Argument", "the generic route");
    assert!(d.r.c.lock().unwrap().sent.is_empty(), "nothing sent");
}

/// A 2-of-2 holder of the seed's EVM key and an inner 2-of-2 of its p256 keys: the native member signs in the registry's
/// domain, the inner one by its leaves. An inner list short of its threshold or with a leaf twice, local or signed elsewhere,
/// is `UAPoP` before any key is opened (its keys are a seed's this device has not).
#[cfg(feature = "account")]
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_by_a_nested_and_a_native_member() {
    use crate::op::MsigLeaf;
    use scaas_ua::ua_portable::{MsigMember, MsigStructure};
    use scaas_ua::wallet::Network;
    let d = D::new("lineage_bundle", "final").await;
    let (s, seed) = issuer(&d).await;
    let set = crate::confidential::pool::open_set(&d.r.s, &d.r.seed).unwrap();
    let of = |mut members: Vec<MsigMember>| {
        members.sort_by_key(|m| m.id);
        let s = MsigStructure {
            threshold: 2,
            members,
        };
        let kd = s.key_data();
        (scaas_ua::derive_ua(0x0120, &kd, false).unwrap(), kd, s)
    };
    let member = |kind: u16, id: W| MsigMember {
        kind,
        id,
        weight: 1,
    };
    let keys: Vec<(W, u32, Vec<u8>)> = (0..2)
        .map(|i| {
            let k = set.wallet.ua_key(P256, 0, i).unwrap();
            (k.ua().unwrap(), i, k.key_data())
        })
        .collect();
    let (inner_ua, inner_kd, inner) = of(keys.iter().map(|k| member(P256, k.0)).collect());
    let evm = set.wallet.native_key(Network::Evm, 0, None).unwrap();
    let mut id = [0; 32];
    id[12..].copy_from_slice(&addr20(&evm.address().unwrap().to_ascii_lowercase()).unwrap());
    let (ua, kd, outer) = of(vec![member(0x0001, id), member(0x0120, inner_ua)]);
    recorded(&d, &inner_kd, 0b11);
    recorded(&d, &kd, 0b11);
    let at = |kind: u16| outer.members.iter().position(|m| m.kind == kind).unwrap() as u16;
    let own = |seed: &str| MsigSlot::Member {
        index: at(0x0001),
        key: native(seed),
    };
    let nested = |seed: &str, leaves: &[u16]| MsigSlot::Msig {
        index: at(0x0120),
        members: leaves
            .iter()
            .map(|&index| {
                let id = inner.members[usize::from(index)].id;
                let key = KeyRef::Ua {
                    seed: seed.into(),
                    kind: P256,
                    account: 0,
                    index: keys.iter().find(|k| k.0 == id).unwrap().1,
                };
                MsigLeaf { index, key }
            })
            .collect(),
    };
    let label = positions(&d.r.c, &d.r.token)[0].label;
    let prepared = async |slots: Vec<MsigSlot>| {
        let ua = hex(&ua);
        let q = request(&d, KeyRef::Msig { ua, slots }, &label);
        routed(&s, q).await.unwrap()
    };

    let p = prepared(vec![nested(&seed, &[0, 1])]).await;
    let member = s.op().member_sign(p).await.unwrap();
    let signed = |member: String| MsigSlot::Signed {
        index: at(0x0120),
        member,
    };
    let mut short: Value = serde_json::from_str(&member).unwrap();
    short["members"].as_array_mut().unwrap().pop();
    for (what, slot) in [
        ("a leaf short", nested("no-seed", &[1])),
        ("a leaf twice", nested("no-seed", &[1, 1])),
        ("a leaf short, elsewhere", signed(short.to_string())),
    ] {
        let p = prepared(vec![own("no-seed"), slot]).await;
        assert_eq!(code(submitted(&s, &seed, &p).await), "UAPoP", "{what}");
    }
    let p = prepared(vec![own("no-seed"), signed(member.clone())]).await;
    let e = code(submitted(&s, &seed, &p).await);
    assert_eq!(e, "WalletLocked", "the control: a key is asked");
    assert!(d.r.c.lock().unwrap().sent.is_empty(), "nothing sent");

    let p = prepared(vec![own(&seed), signed(member)]).await;
    let op = submitted(&s, &seed, &p).await.expect("signed and sent");
    crate::op::state::when(&s, &op, |r| r.state == "sent").await;
    let known = |id: W| match id == inner_ua {
        true => Some((0x0120, inner_kd.clone())),
        false => keys.iter().find(|k| k.0 == id).map(|k| (P256, k.2.clone())),
    };
    assert_eq!(sent(&d, 0, &p, &kd, &known), [0, 1]);
}

/// A deposit since the prepare makes a member's signature as stale as the submission; what a chain profile of another chain
/// id would sign is not the operation the member prepared.
#[cfg(feature = "account")]
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_a_member_signs_is_the_one_prepared() {
    use crate::admin::exclusion::checked;
    let d = D::new("lineage_bundle", "final").await;
    let (s, seed) = issuer(&d).await;
    let h = Holder::new(&d);
    let label = positions(&d.r.c, &d.r.token)[0].label;
    let q = request(&d, h.signer(vec![h.slot(&seed, 0)]), &label);
    let p = routed(&s, q).await.unwrap();
    assert_eq!(
        hex(&checked(&s, &p).unwrap().unwrap().digest()),
        p.id(),
        "the control"
    );
    let edit = |c: &mut crate::ChainProfile| {
        c.router = Some(ROUTER.into());
        c.chain_id = c.chain_id.map(|id| id + 1);
    };
    let (other, _) = d.r.peer(edit).await;
    assert_eq!(code(checked(&other, &p)), "Internal", "another chain id");
    assert_eq!(code(s.op().member_sign(p.clone()).await), "Ok");
    deposit(&d, 1000).await;
    let late = s.op().member_sign(p).await;
    assert_eq!(code(late), "PreparedStale");
}

/// A native holder's own call: `poolExclude` with the label, the reference, the path and the chain word, to the token; a call
/// the chain refuses gives no quote.
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_by_a_native_holder() {
    let d = D::new("lineage_bundle", "final").await;
    chain_derived(&d.r.c, &d.r.token, 0);
    let label = positions(&d.r.c, &d.r.token)[2].label;
    let s = &d.r.s;
    let q = request(&d, native(&d.r.seed), &label);
    let got = s.admin().zether_anon_exclude(q.clone()).await.unwrap();
    let AnonExclusion::Direct { review, quote } = got else {
        panic!("a native holder's is its own")
    };
    assert!(review
        .iter()
        .any(|f| f.name == "ref" && f.value == q.reference));
    assert_eq!(quote.to, d.r.token.to_ascii_lowercase());
    let data = crate::op::unhex(&quote.data).unwrap();
    assert_eq!(data.len(), 4 + 35 * 32);
    assert_eq!(data[4..36], label);
    assert_eq!(data[36..68], [0xc5; 32]);
    let path: Vec<String> = data[68..68 + 1024].chunks(32).map(hex).collect();
    siblings_hold(&d, 2, &json!(path));
    assert_eq!(hex(&data[1092..]), d.r.uid);
    let id = s.wallet().submit_native_send(*quote).await.unwrap();
    assert!(!id.is_empty());
    d.r.c.lock().unwrap().call_revert = true;
    let refused = s.admin().zether_anon_exclude(q).await;
    assert_eq!(code(refused), "Revert");
}

/// The mode of `token` is `NAMED_ASP`.
fn named_asp(r: &R, token: &str) {
    let m = pin_slot("associationMode");
    let mut w = get(&r.c, token, &m);
    w[31 - pin_row("associationMode").2 as usize] = 2;
    put(&r.c, token, &m, &w);
}

/// `root` in `token`'s ring as its first, as the contract writes it.
fn post(r: &R, token: &str, root: &W) {
    let (at, seq) = counted(get(&r.c, token, &pin_slot("aspSeq")), "aspSeq");
    put(&r.c, token, &add(&pin_slot("aspRoots[0]"), at % 30), root);
    put(&r.c, token, &pin_slot("aspSeq"), &seq);
}

/// ZAP-0075, ZAP-0077: one ASP, one root, one `seq`, two tokens each listed by its own gateway: the token named is the one
/// shown, signed over, posted to and landed on, and no other.
#[tokio::test(flavor = "multi_thread")]
async fn asp_root_is_the_named_tokens() {
    let d = D::new("lineage_bundle", "final").await;
    let (r, t1) = (&d.r, d.r.token.to_ascii_lowercase());
    let t2 = format!("0x{}", "7e".repeat(20));
    let refused = |t: &str| ZetherAnonSetAspRoot {
        own_account: None,
        key: key(&r.seed),
        chain: "local".into(),
        token: t.into(),
        root: hex(&be(77)),
        seq: 1,
        valid_until_block: FAR,
    };
    {
        let mut c = r.c.lock().unwrap();
        let held: Vec<_> = c
            .storage
            .iter()
            .filter(|((a, _), _)| *a == t1)
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect();
        for (k, v) in held {
            c.storage.insert((t2.clone(), k), v);
        }
        let clone = c.code[&t1].clone();
        c.code.insert(t2.clone(), clone);
    }
    let slot = |t: &str| crate::confidential::words::rec_slot(&addr20(t).unwrap());
    put(&r.c, FACTORY, &slot(&t2), &get(&r.c, FACTORY, &slot(&t1)));
    let g2 = fake_chain::fake();
    let url = serve(g2.clone()).await;
    let (s, seed) = r
        .peer(|p| {
            let more = crate::EndpointConfig {
                url,
                ..p.gateways[0].clone()
            };
            p.gateways.push(more);
        })
        .await;
    let ask = |t: &str| ZetherAnonSetAspRoot {
        key: key(&seed),
        ..refused(t)
    };
    for (g, t) in [(&d.g, &t1), (&g2, &t2)] {
        let pool = json!({"token": t, "design": "zether", "relayer": hex(&[0; 32]), "fee_min": {},
            "fee0_entries": ["mtxPoolSetAspRoot"]});
        g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": fake_chain::CHAIN_ID,
            "chain_key": "evm:31337", "chain_uid": r.uid, "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
    }
    let api = s.admin();
    let got = api.zether_anon_set_asp_root(ask(&t1)).await;
    assert_eq!(code(got), "Argument", "a pool under another mode");
    named_asp(r, &t1);
    named_asp(r, &t2);
    let as_native = ZetherAnonSetAspRoot {
        key: native(&seed),
        ..ask(&t1)
    };
    let got = api.zether_anon_set_asp_root(as_native).await;
    assert_eq!(code(got), "Argument", "the ASP is a registered UA");
    // the first post is 1: the ring has no slot for a post 0
    r.c.lock().unwrap().requests.clear();
    let zero = ZetherAnonSetAspRoot { seq: 0, ..ask(&t1) };
    let got = api.zether_anon_set_asp_root(zero).await;
    assert_eq!(code(got), "Argument", "seq 0");
    assert!(log(&r.c).is_empty(), "refused before a read");
    let mut ids = vec![];
    for (i, t) in [&t1, &t2].into_iter().enumerate() {
        let p = api.zether_anon_set_asp_root(ask(t)).await.unwrap();
        let shown = |n: &str| {
            let f = p.review().into_iter().find(|f| f.name == n);
            f.unwrap_or_else(|| panic!("{n}")).value
        };
        assert_eq!((shown("root"), shown("seq")), (hex(&be(77)), "1".into()));
        assert_eq!(hex(&p.t.contract), *t);
        assert_eq!(shown("contract"), *t);
        assert_eq!(s.signs.load(SeqCst), i as u32, "signed at the submit");
        let q = s.op().quote(p.clone(), SubmitPath::Gateway).await.unwrap();
        assert_eq!(q.gateways, [i as u32]);
        let op = s.op().submit(p.clone(), q).await.unwrap();
        crate::op::state::when(&s, &op, |r| r.state == "sent").await;
        let posts = |g: &fake_chain::Fake| g.lock().unwrap().bodies.len();
        assert_eq!((posts(&d.g), posts(&g2)), (1, i), "its own gateway alone");
        ids.push((p.id(), op));
    }
    assert_ne!(ids[0].0, ids[1].0);
    post(r, &t2, &be(77));
    d.later();
    let state = s.op().state(ids[0].1.clone()).await.unwrap();
    assert!(matches!(state, OpState::InFlight { .. }), "{state:?}");
    let state = s.op().state(ids[1].1.clone()).await.unwrap();
    assert!(matches!(state, OpState::Landed { .. }), "{state:?}");
}

/// ZAP-0059 "The own account" (1) to (3): an ASP's root with no gateway, from the account chosen on the confirmation that names it.
#[tokio::test(flavor = "multi_thread")]
async fn own_account_posts_an_asp_root() {
    let d = D::new("lineage_bundle", "final").await.alone(|_| ()).await;
    let (r, t) = (&d.r, d.r.token.to_ascii_lowercase());
    named_asp(r, &t);
    let ask = |own_account| ZetherAnonSetAspRoot {
        own_account,
        key: key(&r.seed),
        chain: "local".into(),
        token: t.clone(),
        root: hex(&be(77)),
        seq: 1,
        valid_until_block: FAR,
    };
    let api = r.s.admin();
    let none = api.zether_anon_set_asp_root(ask(None)).await;
    assert_eq!(code(none), "SubmitPathNone");
    let p = api.zether_anon_set_asp_root(ask(Some(d.own(0).1))).await;
    let p = p.unwrap();
    let shown = p.review().into_iter().find(|f| f.name == "own-account");
    assert_eq!(shown.unwrap().value, d.own(0).1);
    d.one_path(&p, 0).await;
    for link in [None, Some(1)] {
        let r = d.own_send(&p, 0, link).await;
        assert_eq!(code(r), "ConfirmationMissing", "{link:?}");
    }
    assert!(r.c.lock().unwrap().sent.is_empty());
    let id = d.own_send(&p, 0, Some(0)).await.unwrap();
    post(r, &t, &be(77));
    d.later();
    assert!(matches!(d.state(&id).await, OpState::Landed { .. }));
    d.unasked();
}

/// ZAP-0077 "Its stored value": a post whose slot left the ring is `landed` only where a final read holds the event of its own
/// root, else `consumed` with "sequence passed".
#[tokio::test(flavor = "multi_thread")]
async fn asp_post_rotated_out() {
    let d = D::new("lineage_bundle", "final").await;
    let (r, t) = (&d.r, d.r.token.to_ascii_lowercase());
    named_asp(r, &t);
    let pool = json!({"token": t, "design": "zether", "relayer": hex(&[0; 32]), "fee_min": {},
        "fee0_entries": ["mtxPoolSetAspRoot"]});
    d.g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": fake_chain::CHAIN_ID,
        "chain_key": "evm:31337", "chain_uid": r.uid, "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
    let sent = |root: u64| {
        let q = ZetherAnonSetAspRoot {
            own_account: None,
            key: key(&r.seed),
            chain: "local".into(),
            token: t.clone(),
            root: hex(&be(root)),
            seq: 1,
            valid_until_block: FAR,
        };
        let d = &d;
        async move {
            let p = d.r.s.admin().zether_anon_set_asp_root(q).await.unwrap();
            d.send(&p).await
        }
    };
    // three posts of one `seq`: no event, another root's event, the own root's
    let ops = [sent(5).await, sent(6).await, sent(7).await];
    for i in 0..31 {
        post(r, &t, &be(100 + i));
    }
    d.later();
    let landed = |op: &OpState| matches!(op, OpState::Landed { .. });
    let end = |op: String| {
        let s = r.s.clone();
        async move {
            let state = s.op().state(op.clone()).await.unwrap();
            let row = crate::op::state::row(&s, &op).await.unwrap();
            (state, row.state, row.refusal)
        }
    };
    let passed = Some("sequence passed".to_owned());
    let (state, stored, why) = end(ops[0].clone()).await;
    assert!(
        matches!(state, OpState::Consumed { .. }),
        "no event: {state:?}"
    );
    assert_eq!((stored.as_str(), why), ("consumed", passed.clone()));
    {
        let mut c = r.c.lock().unwrap();
        let n = c.finalized;
        let mut log = fake_chain::executed_log(&t, &hex(&[0; 32]), n, false);
        log["topics"] = json!([hex(&scaas_ua::keccak256(b"PoolAspRoot(bytes32,uint64)"))]);
        log["data"] = json!(hex(&[be(7), be(1)].concat()));
        c.logs.push(log);
    }
    let (state, stored, why) = end(ops[1].clone()).await;
    assert!(!landed(&state), "another root's event: {state:?}");
    assert_eq!((stored.as_str(), why), ("consumed", passed));
    let (state, stored, _) = end(ops[2].clone()).await;
    assert!(landed(&state), "its own root's event: {state:?}");
    assert_eq!(stored, "landed");
}
