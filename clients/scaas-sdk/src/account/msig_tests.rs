// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan T13 `msig` (spec §7) on the fake chain whose registry answers the views of `msig` records (`registrationOf`, `msigOf`,
//! `msigStateOf`): `msig_minimal_sets` over `ua/nested.json`'s nested records, `update_msig_current` over `ua/portable.json`'s
//! `msigUpdates` / `msigUpdated`, and the three registry writes landed by the record. Each signature is checked by `scaas-ua`'s
//! own verifiers (`check_authorization_current`, `check_membership_current`, `check_registration`).
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]
#[cfg(feature = "dex")]
#[path = "msig_dex_tests.rs"]
mod dex;
#[allow(clippy::duplicate_mod)]
#[path = "../../tests/common/fake_chain.rs"]
mod fake_chain;

use super::*;
use crate::op::{MsigLeaf, OpState};
use crate::vault::{ImportWords, MemoryStore};
use crate::{ChainProfile, EndpointConfig, Family, Finality, Limits, RuntimeChoice, SdkConfig};
use fake_chain::{fake, keccak_hex, serve, Fake, CHAIN_ID};
use scaas_ua::ua_portable::{
    check_authorization_current, check_membership_current, check_registration, decode_member_sigs,
    MemberSig,
};
use scaas_ua::wallet::entries::registry_call;
use scaas_ua::wallet::{SecretBytes, Wallet};
use zeroize::Zeroizing;

const REPO: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
const REGISTRY: &str = "0x5ca00000000000000000000000000000000000a1";
const FNDSA512: u16 = 0x0132;
const MLDSA65: u16 = 0x0131;

fn load(p: &str) -> Value {
    let path = format!(
        "{}/../../smartcontracts/vectors/ua/{p}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn b(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Value) -> [u8; 32] {
    b(v).try_into().unwrap()
}

fn w(n: u64) -> String {
    format!("{n:064x}")
}

fn sel(sig: &str) -> String {
    keccak_hex(sig.as_bytes())[..10].to_string()
}

fn word32(n: u64) -> Vec<u8> {
    U256::from(n).to_be_bytes::<32>().to_vec()
}

const TOKEN: &str = "0x5ca00000000000000000000000000000000000a3";

/// The struct `name` with `fields` on [`TOKEN`] by the signer `from`, its check as the SDK builds one, its digest.
fn asked(name: &str, kind: &str, from: &[u8; 32], fields: Value) -> (TypedData, Expect, [u8; 32]) {
    let (contract, uid) = (
        crate::op::addr20(TOKEN).unwrap(),
        id32(&fake_chain::uid()).unwrap(),
    );
    let mut m = json!({"from": hex(from), "batch": 0, "nonce": 0, "validUntil": 100, "mode": 0, "fee": 0,
        "relayer": hex(&[0; 20]), "feeRecipient": hex(&[0; 20])});
    for (k, v) in fields.as_object().unwrap() {
        m[k] = v.clone();
    }
    let domain = crate::op::domain_name(kind).unwrap();
    let chain_id = CHAIN_ID;
    let td = scaas_ua::wallet::scaas_typed_data(name, Some(domain), &contract, chain_id, &uid, &m);
    let td = td.unwrap();
    let expect = Expect::Op {
        op: name.into(),
        contract,
        chain_id,
        chain_uid: uid,
        message: td.to_value()["message"].clone(),
        max_fee: "0".into(),
        fee_recipient: None,
        relayer: None,
        now: 1,
        max_window: 1_000,
    };
    let digest = td.digest().unwrap();
    (td, expect, digest)
}

/// A cancel of lane `n`: an operation every token takes.
fn cancel(from: &[u8; 32], n: u64) -> (TypedData, Expect, [u8; 32]) {
    asked("UACancelNonce", "token", from, json!({"lane": n}))
}

struct T {
    sdk: Arc<Sdk>,
    chain: Fake,
    seed: String,
}

/// `uid`: a vector row's chain_uid (vector-pinned, chain-uid-derived T6: no block 0, the endpoint names its checkpoint);
/// `None`: the word the fake's block 0 derives (NET-ALL-0022).
async fn setup(registry: &str, uid: Option<&str>) -> T {
    setup_auth(registry, uid, None, true).await
}

async fn setup_auth(
    registry: &str,
    uid: Option<&str>,
    authenticator: Option<Arc<dyn crate::platform::Authenticator>>,
    pinned_reads: bool,
) -> T {
    setup_nodes(registry, uid, authenticator, pinned_reads, 1).await
}

async fn setup_nodes(
    registry: &str,
    uid: Option<&str>,
    authenticator: Option<Arc<dyn crate::platform::Authenticator>>,
    pinned_reads: bool,
    nodes: usize,
) -> T {
    let chain = fake();
    chain.lock().unwrap().no_block_0 = uid.is_some();
    let mut urls = vec![];
    for _ in 0..nodes {
        urls.push(serve(chain.clone()).await);
    }
    let url = urls[0].clone();
    let gateways = vec![EndpointConfig {
        url: url.clone(),
        class: scaas_rpc::Class::Named,
        label: None,
        auth: None,
    }];
    let chain_profile = ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: uid.map_or_else(fake_chain::uid, String::from),
        rpc: urls
            .into_iter()
            .map(|url| EndpointConfig {
                url,
                class: scaas_rpc::Class::Named,
                label: None,
                auth: None,
            })
            .collect(),
        rpc_policy: scaas_rpc::Policy::Failover,
        gateways,
        registry: Some(registry.into()),
        factory: None,
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: Some(1 << 24),
        tokens: vec![],
        gas: Default::default(),
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: scaas_rpc::Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec![crate::op::gas::REFERENCE.into()],
        dexes: vec![crate::ListedDex {
            address: "0x5ca00000000000000000000000000000000000b4".into(),
            liquidity: true,
            position_readers: vec![],
        }],
        wrappers: vec![],
        l1_fee: None,
        pinned_reads,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let config = SdkConfig {
        chain_profiles: vec![chain_profile],
        store: MemoryStore::new(),
        authenticator,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    };
    let sdk = match uid {
        Some(_) => Sdk::open_with_checkpoints(config, fake_chain::checkpoints(&[&url])).await,
        None => Sdk::open(config).await,
    }
    .unwrap();
    let sec = |s: &str| {
        Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
    };
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(REPO),
            vault_passphrase: sec("river-otter-7 ünï"),
        })
        .await
        .unwrap()
        .id;
    T { sdk, chain, seed }
}

/// The fake registry's answer to the call prefix `call` (one answer per prefix).
fn answer(t: &T, registry: &str, call: String, out: String) {
    let mut c = t.chain.lock().unwrap();
    c.answers.retain(|(r, d, _)| !(r == registry && *d == call));
    c.answers.push((registry.into(), call, out));
}

/// The registry's `msig` record `first` (registered), its current structure `now`, `version`, `enabled` and `accepted` bits.
fn record(
    t: &T,
    registry: &str,
    first: &[u8],
    now: &[u8],
    version: u64,
    enabled: u64,
    accepted: u64,
) {
    for (call, out) in record_answers(first, now, version, enabled, accepted) {
        answer(t, registry, call, out);
    }
}

/// What a registry answers of that record: `(call prefix, answer)`, for any fake chain.
pub(crate) fn record_answers(
    first: &[u8],
    now: &[u8],
    version: u64,
    enabled: u64,
    accepted: u64,
) -> Vec<(String, String)> {
    let ua = hex(&scaas_ua::derive_ua(MSIG, first, false).unwrap());
    let view = |sig: &str, out: String| (format!("{}{}", sel(sig), &ua[2..]), out);
    let mut kd = alloy::hex::encode(first);
    while !kd.len().is_multiple_of(64) {
        kd.push('0');
    }
    let reg = format!("0x{}{}{}{kd}", w(0x120), w(0x40), w(first.len() as u64));
    let s = MsigStructure::from_key_data(now).unwrap();
    let mut o = format!(
        "0x{}{}{}{}",
        w(0x20),
        w(u64::from(s.threshold)),
        w(0x40),
        w(s.members.len() as u64)
    );
    for m in &s.members {
        o += &format!(
            "{}{}{}",
            w(u64::from(m.kind)),
            alloy::hex::encode(m.id),
            w(u64::from(m.weight))
        );
    }
    let state = format!("0x{}{}{}", w(version), w(enabled), w(accepted));
    let hash = format!("0x{}", "ab".repeat(32));
    vec![
        view("registrationOf(bytes32)", reg),
        view("msigOf(bytes32)", o),
        view("msigStateOf(bytes32)", state),
        view("isRegistered(bytes32)", format!("0x{}", w(1))),
        view("memberSigHashOf(bytes32,uint256)", hash),
    ]
}

fn ua_ref(t: &T, kind: u16, index: u32) -> KeyRef {
    KeyRef::Ua {
        seed: t.seed.clone(),
        kind,
        account: 0,
        index,
    }
}

fn member(t: &T, index: u16, kind: u16, key: u32) -> MsigSlot {
    MsigSlot::Member {
        index,
        key: ua_ref(t, kind, key),
    }
}

/// The verifier's lookup: the wallet's fndsa512 and mldsa65 keys (indices 0-2) and the `msig` records given.
fn members(msigs: &[Vec<u8>]) -> impl Fn([u8; 32]) -> Option<(u16, Vec<u8>)> {
    let wallet = Wallet::from_mnemonic(REPO, "").unwrap();
    let mut m: HashMap<[u8; 32], (u16, Vec<u8>)> = HashMap::new();
    for kind in [FNDSA512, MLDSA65] {
        for i in 0..3 {
            let k = wallet.ua_key(kind, 0, i).unwrap();
            m.insert(k.ua().unwrap(), (kind, k.key_data()));
        }
    }
    for kd in msigs {
        m.insert(
            scaas_ua::derive_ua(MSIG, kd, false).unwrap(),
            (MSIG, kd.clone()),
        );
    }
    move |id| m.get(&id).cloned()
}

fn domain() -> scaas_ua::Domain {
    scaas_ua::Domain {
        generation: 1,
        chain_id: CHAIN_ID,
        registry: [0x5c; 20],
        chain_uid: [1; 32],
    }
}

fn code<X>(r: Result<X, SdkError>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "Ok")
}

fn all(_: [u8; 32], _: u16) -> bool {
    true
}

/// The dynamic argument `i` of a call's calldata up to argument `next` (or the end), as `abi.encode` of that one value.
fn tail(calldata: &[u8], i: usize, next: Option<usize>) -> Vec<u8> {
    let off = |k: usize| {
        usize::try_from(U256::from_be_slice(&calldata[4 + 32 * k..4 + 32 * k + 32])).unwrap()
    };
    let end = next.map_or(calldata.len(), |n| 4 + off(n));
    [word32(32), calldata[4 + off(i)..end].to_vec()].concat()
}

/// Plan T13 `msig_minimal_sets` (`ua/nested.json`, CTR-UA-0007 at both levels): signing as `msig-inner-heavy` (fndsa512 #0 w1,
/// #1 w2, threshold 2) and `msig-nested-heavy-outer` (`msig-inner-pq` w2 over fndsa512 #0, #1; fndsa512 #2 w1; threshold 2), each
/// structure read from the registry: a minimal set signs and verifies; a set with a slot more, or an inner list short of its
/// threshold, is `UAPoP` (`scaas-ua`'s refusal before anything is signed); a slot or leaf not accepted on this registry is
/// `MsigSlotInactive` (CTR-UA-0037, M2), its control signing.
#[tokio::test(flavor = "multi_thread")]
async fn msig_minimal_sets() {
    let n = load("nested.json");
    let row = |name: &str| {
        n["registrations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap()
            .clone()
    };
    let t = setup(REGISTRY, None).await;
    let wallet = Wallet::from_mnemonic(REPO, "").unwrap();
    for (i, name) in ["fndsa512", "fndsa512#1", "fndsa512#2"].iter().enumerate() {
        assert_eq!(
            wallet.ua_key(FNDSA512, 0, i as u32).unwrap().ua().unwrap(),
            b32(&row(name)["ua"])
        );
    }
    let (inner_pq, heavy, outer) = (
        b(&row("msig-inner-pq")["keyData"]),
        b(&row("msig-inner-heavy")["keyData"]),
        b(&row("msig-nested-heavy-outer")["keyData"]),
    );
    for kd in [&inner_pq, &heavy, &outer] {
        record(&t, REGISTRY, kd, kd, 0, 0b11, 0b11);
    }
    let lookup = members(&[inner_pq.clone(), heavy.clone(), outer.clone()]);
    let purpose = scaas_ua::purpose_tag("metatx").unwrap();
    let (td, ex, digest) = cancel(&[7; 32], 7);
    let sign = |kd: &[u8], slots: Vec<MsigSlot>| {
        let (sdk, ua) = (t.sdk.clone(), scaas_ua::derive_ua(MSIG, kd, false).unwrap());
        let (td, ex) = (&td, &ex);
        async move { uasig(&sdk, "local", &ua, &slots, &Check::Entry(td, ex)).await }
    };
    let verify = |kd: &[u8], s: &UASig| {
        let ua = scaas_ua::derive_ua(MSIG, kd, false).unwrap();
        check_authorization_current(
            kd,
            &ua,
            &purpose,
            &digest,
            &s.signature,
            &s.members,
            &domain(),
            &lookup,
            &|_, _| None,
            Some(&all),
        )
    };
    let leaves = |l: &[u16]| MsigSlot::Msig {
        index: 0,
        members: l
            .iter()
            .map(|i| MsigLeaf {
                index: *i,
                key: ua_ref(&t, FNDSA512, u32::from(*i)),
            })
            .collect(),
    };
    // msig-inner-heavy: {1} alone reaches 2; {0, 1} has a slot more
    let s = sign(&heavy, vec![member(&t, 1, FNDSA512, 1)])
        .await
        .unwrap();
    assert_eq!(verify(&heavy, &s), Ok(()));
    let both = vec![member(&t, 0, FNDSA512, 0), member(&t, 1, FNDSA512, 1)];
    assert_eq!(code(sign(&heavy, both).await), "UAPoP");
    // msig-nested-heavy-outer: the inner slot (w2) by inner-pq's {0, 1} alone
    let s = sign(&outer, vec![leaves(&[0, 1])]).await.unwrap();
    assert_eq!(verify(&outer, &s), Ok(()));
    // review A2-11: the same slot signed elsewhere (`Signed`, as `member_sign` writes it) names its inner leaves
    let signed = {
        let mut m = super::members_json(&s).unwrap()[0].clone();
        m["ua"] = hex(&scaas_ua::derive_ua(MSIG, &outer, false).unwrap()).into();
        m["purpose"] = hex(&purpose).into();
        m["digest"] = hex(&digest).into();
        MsigSlot::Signed {
            index: 0,
            member: m.to_string(),
        }
    };
    assert!(
        sign(&outer, vec![signed.clone()]).await.is_ok(),
        "control: a Signed slot"
    );
    assert_eq!((s.members.len(), s.members[0].members.len()), (1, 2));
    assert_eq!(
        code(sign(&outer, vec![leaves(&[0, 1]), member(&t, 1, FNDSA512, 2)]).await),
        "UAPoP"
    );
    assert_eq!(
        code(sign(&outer, vec![leaves(&[0])]).await),
        "UAPoP",
        "an inner list short of its threshold"
    );
    // not accepted here: an outer slot, then an inner leaf (CTR-UA-0037; their own code, M2)
    record(&t, REGISTRY, &heavy, &heavy, 0, 0b11, 0b01);
    assert_eq!(
        code(sign(&heavy, vec![member(&t, 1, FNDSA512, 1)]).await),
        "MsigSlotInactive"
    );
    record(&t, REGISTRY, &inner_pq, &inner_pq, 0, 0b11, 0b01);
    assert_eq!(
        code(sign(&outer, vec![leaves(&[0, 1])]).await),
        "MsigSlotInactive"
    );
    assert_eq!(
        code(sign(&outer, vec![signed.clone()]).await),
        "MsigSlotInactive",
        "review A2-11: an inactive inner leaf of a slot signed elsewhere"
    );
    record(&t, REGISTRY, &inner_pq, &inner_pq, 0, 0b11, 0b11);
    assert!(
        sign(&outer, vec![leaves(&[0, 1])]).await.is_ok(),
        "the control: accepted again"
    );
}

/// Plan T13 `update_msig_current` (CTR-UA-0044; `ua/portable.json` `msigUpdates` row `disable-append`, `msigUpdated`): the
/// SDK's `updateMsig` of the stored structure (native, mldsa65 #1, mldsa65 #2; threshold 2) to the row's target (fndsa512 #0
/// appended, slot 2 disabled) is the row's call but for the signatures, signed by mldsa65 #1 and #2 over the row's digest
/// (version = stored + 1, this registry and chain); landed when the registry's version reaches 1. Then, on the updated record
/// (`msigUpdated`), an operation signs by the current structure: the appended slot 3 with slot 1 verifies against the current
/// structure; the disabled slot 2 is refused; the next update is version 2.
#[tokio::test(flavor = "multi_thread")]
async fn update_msig_current() {
    let p = load("portable.json");
    let row = p["msigUpdates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "disable-append")
        .unwrap()
        .clone();
    let registry = row["registry"].as_str().unwrap().to_ascii_lowercase();
    let t = setup(&registry, Some(row["chainUid"].as_str().unwrap())).await;
    let first = b(&row["stored"]);
    let ua = b32(&row["ua"]);
    assert_eq!(scaas_ua::derive_ua(MSIG, &first, false).unwrap(), ua);
    record(&t, &registry, &first, &first, 0, 0b111, 0b111);
    let target = MsigStructureArgs {
        threshold: row["threshold"].as_u64().unwrap() as u16,
        members: row["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| MsigMemberArgs {
                kind: m["kind"].as_u64().unwrap() as u16,
                id: m["id"].as_str().unwrap().into(),
                weight: m["weight"].as_u64().unwrap() as u16,
            })
            .collect(),
    };
    let payer = KeyRef::Native {
        seed: t.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let update = |slots: Vec<MsigSlot>| UpdateMsig {
        chain: "local".into(),
        ua: hex(&ua),
        structure: target.clone(),
        enabled: vec![0, 1, 3], // "11"
        valid_until_block: row["validUntilBlock"].as_u64().unwrap(),
        slots,
        payer: payer.clone(),
        verifier: false,
        family_without_update: false,
    };
    let quorum = || vec![member(&t, 1, MLDSA65, 1), member(&t, 2, MLDSA65, 2)];
    let acc = t.sdk.account();
    // M4: `pqzKeyAt(ua, 0)` read; no key: no rotation warning for the disabled slot, a key: the warning
    let key_at = format!(
        "{}{}{}",
        sel("pqzKeyAt(bytes32,uint64)"),
        &hex(&ua)[2..],
        w(0)
    );
    answer(
        &t,
        &registry,
        key_at.clone(),
        format!("0x{}{}{}", w(0), w(0), w(0)),
    );
    let plan = acc.prepare_update_msig(update(quorum())).await.unwrap();
    assert!(
        !plan.warnings.iter().any(|w| w == "RotatePqzKey"),
        "{:?}",
        plan.warnings
    );
    answer(
        &t,
        &registry,
        key_at.clone(),
        format!("0x{}{}{}", w(0x5ca), w(0), w(1)),
    );
    let keyed = acc.prepare_update_msig(update(quorum())).await.unwrap();
    assert!(
        keyed.warnings.iter().any(|w| w == "RotatePqzKey"),
        "{:?}",
        keyed.warnings
    );
    answer(&t, &registry, key_at, format!("0x{}{}{}", w(0), w(0), w(0)));
    let wr = &plan.write;
    let updated = b(&p["msigUpdated"]["current"]);
    let want = Landed::MsigUpdate(1, scaas_ua::keccak256(&updated));
    assert_eq!((wr.entry(), wr.landed), ("updateMsig".to_string(), want));
    // its gas rows (controller call, owner auto-run 2026-11-19): the new structure's four slots, the two signing slots of the
    // stored one each by its kind
    assert_eq!(
        (wr.shape.rows.clone(), wr.shape.members),
        (vec![("updateMsig".to_string(), "msig".to_string())], 4)
    );
    assert!(
        wr.shape.signers.len() == 2 && !wr.shape.signers.contains(&u16::MAX),
        "{:?}",
        wr.shape
    );
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.starts_with("SlotsLeft(252)")),
        "{:?}",
        plan.warnings
    );
    // the signatures: argument 5 (`sigs`) to the end; every other byte the row's call
    let sigs = decode_member_sigs(&tail(&wr.calldata, 5, None)).unwrap();
    assert_eq!(sigs.iter().map(|s| s.index).collect::<Vec<_>>(), [1, 2]);
    let mut args = row["args"].clone();
    args["sigs"] = members_json(&UASig {
        members: sigs.clone(),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(wr.calldata, registry_call("updateMsig", &args).unwrap());
    let lookup = members(std::slice::from_ref(&first));
    let tag = scaas_ua::purpose_tag("msig-update").unwrap();
    let ok = check_authorization_current(
        &first,
        &ua,
        &tag,
        &b32(&row["digest"]),
        &[],
        &sigs,
        &domain(),
        &lookup,
        &|_, _| None,
        Some(&all),
    );
    assert_eq!(
        ok,
        Ok(()),
        "a quorum of the stored structure over the row's digest"
    );
    // an update signed by a slot of the stored structure not accepted here: refused before signing
    record(&t, &registry, &first, &first, 0, 0b111, 0b011);
    assert_eq!(
        code(acc.prepare_update_msig(update(quorum())).await),
        "MsigSlotInactive"
    );
    // the updated record: four slots, enabled 0, 1, 3, version 1, every slot accepted
    let now = b(&p["msigUpdated"]["current"]);
    // M3: version 1 reached by another structure (a competing quorum's update) is not this update; this structure is
    let (_, _, pool) = crate::op::evm(&t.sdk, "local").unwrap();
    let reg: Address = registry.parse().unwrap();
    record(&t, &registry, &first, &first, 1, 0b111, 0b111);
    assert!(
        !super::super::register::read_record(&pool, reg, want, &ua)
            .await
            .unwrap(),
        "another structure at version 1"
    );
    record(&t, &registry, &first, &now, 1, 0b1011, 0b1111);
    assert!(
        super::super::register::read_record(&pool, reg, want, &ua)
            .await
            .unwrap(),
        "this update's structure"
    );
    let purpose = scaas_ua::purpose_tag("metatx").unwrap();
    let (op, ex, digest) = cancel(&ua, 9);
    let by_current = [member(&t, 1, MLDSA65, 1), member(&t, 3, FNDSA512, 0)];
    let s = uasig(&t.sdk, "local", &ua, &by_current, &Check::Entry(&op, &ex))
        .await
        .unwrap();
    let en: [u8; 32] = U256::from(0b1011).to_be_bytes();
    // CTR-UA-0074: `msigAt` of version 1, the one the signature's tag names
    assert_eq!(s.signature, 1u64.to_be_bytes(), "the tag of version 1");
    let current = |id: [u8; 32], v: Option<u64>| {
        (id == ua && v.is_none_or(|v| v == 1)).then(|| (now.clone(), en, 1))
    };
    let ok = check_authorization_current(
        &first,
        &ua,
        &purpose,
        &digest,
        &s.signature,
        &s.members,
        &domain(),
        &lookup,
        &current,
        Some(&all),
    );
    assert_eq!(ok, Ok(()), "signed by the current structure");
    // an operation's check runs before any member signs: `Expect::Any` is refused by `sign_scaas` itself
    let td = TypedData::from_json(row["typedData"].to_string().as_bytes()).unwrap();
    let any = Expect::Any(scaas_ua::wallet::AllowAnyTypedData);
    assert_eq!(
        code(
            sign_typed(
                &t.sdk,
                "local",
                &hex(&ua),
                &by_current,
                &Check::Entry(&td, &any)
            )
            .await
        ),
        "Argument"
    );
    assert_eq!(
        code(uasig(&t.sdk, "local", &ua, &quorum(), &Check::Entry(&op, &ex)).await),
        "MsigSlotInactive",
        "a disabled slot"
    );
    let next = acc
        .prepare_update_msig(UpdateMsig {
            structure: MsigStructureArgs::of(&MsigStructure::from_key_data(&now).unwrap()),
            ..update(by_current.to_vec())
        })
        .await
        .unwrap();
    assert_eq!(
        next.write.landed,
        Landed::MsigUpdate(2, scaas_ua::keccak256(&now)),
        "version = stored + 1"
    );
}

/// The three registry writes on the fake chain (spec §7, CTR-UA-0037): `registerMsig` of a 2-of-3 over fndsa512 #0-#2 with an
/// empty `pop` (the call `registry_call` builds from the named arguments) and with the `pop` of two slots (verified by
/// `check_registration`), landed by `isRegistered`; `acceptMembership` of the third slot, verified by
/// `check_membership_current`, landed by its accepted bit, not by the payer's receipt; nothing to accept once the bit is set;
/// `msig_state` shows listed and accepted apart.
#[tokio::test(flavor = "multi_thread")]
async fn msig_writes_landed_by_record() {
    let t = setup(REGISTRY, None).await;
    let wallet = Wallet::from_mnemonic(REPO, "").unwrap();
    let id_of = |i: u32| hex(&wallet.ua_key(FNDSA512, 0, i).unwrap().ua().unwrap());
    let ids: Vec<MsigMemberArgs> = (0..3)
        .map(|i| MsigMemberArgs {
            kind: FNDSA512,
            id: id_of(i),
            weight: 1,
        })
        .collect();
    let s = msig_structure(ids.clone(), 2).unwrap();
    assert_eq!(
        code(msig_structure(vec![ids[0].clone(), ids[0].clone()], 1)),
        "Argument",
        "one id twice"
    );
    assert_eq!(
        code(msig_structure(ids.clone(), 4)),
        "Argument",
        "a threshold above the weight"
    );
    let kd = s.typed().unwrap().key_data();
    let ua = scaas_ua::derive_ua(MSIG, &kd, false).unwrap();
    assert_eq!(s.ua().unwrap(), hex(&ua));
    let slot_of = |i: u32| s.members.iter().position(|m| m.id == id_of(i)).unwrap() as u16;
    answer(
        &t,
        REGISTRY,
        format!("{}{}", sel("isRegistered(bytes32)"), &hex(&ua)[2..]),
        format!("0x{}", w(0)),
    );
    let payer = KeyRef::Native {
        seed: t.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let acc = t.sdk.account();
    let reg = |slots: Vec<MsigSlot>| MsigRegister {
        chain: "local".into(),
        structure: s.clone(),
        slots,
        payer: payer.clone(),
    };
    let ws = acc.prepare_msig_register(reg(vec![])).await.unwrap();
    assert_eq!(
        (ws.len(), ws[0].entry(), ws[0].landed),
        (1, "registerMsig".to_string(), Landed::Registered)
    );
    let listed: Vec<Value> = s
        .members
        .iter()
        .map(|m| json!({"kind": m.kind, "id": m.id, "weight": m.weight}))
        .collect();
    let z = hex(&[0; 32]);
    let want = json!({"structure": {"threshold": 2, "members": listed}, "attrs": {"pqzKey": "0x", "pqzPopHash": z,
        "kem": {"scheme": 0, "mlkemEk": "0x", "x25519": z}, "kemPkHash": z, "paymentKems": []}, "pop": [], "pqzPop": "0x"});
    assert_eq!(
        ws[0].calldata,
        registry_call("registerMsig", &want).unwrap()
    );
    // with a `pop` by two slots, strictly increasing
    let mut two = [(slot_of(0), 0), (slot_of(1), 1)];
    two.sort_unstable();
    let ws = acc
        .prepare_msig_register(reg(two
            .iter()
            .map(|(i, k)| member(&t, *i, FNDSA512, *k))
            .collect()))
        .await
        .unwrap();
    let pop = tail(&ws[0].calldata, 2, Some(3));
    let lookup = members(&[]);
    assert_eq!(
        check_registration(MSIG, &kd, &Default::default(), &pop, &[], &lookup),
        Ok(())
    );
    // submitted, followed: landed by `isRegistered`
    let q = acc
        .quote_registry_write(ws[0].clone())
        .await
        .unwrap()
        .expect("not stored yet");
    let op = acc.submit_registry_write(ws[0].clone(), q).await.unwrap();
    for _ in 0..50 {
        if !t.chain.lock().unwrap().sent.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    record(&t, REGISTRY, &kd, &kd, 0, 0b111, 0b000);
    assert!(matches!(
        t.sdk.op().state(op).await.unwrap(),
        OpState::Landed { .. }
    ));
    // `acceptMembership` of the third key's slot
    let i2 = slot_of(2);
    let accept = || AcceptMembership {
        chain: "local".into(),
        ua: hex(&ua),
        slot: member(&t, i2, FNDSA512, 2),
        payer: payer.clone(),
    };
    let st = acc.msig_state("local".into(), hex(&ua)).await.unwrap();
    assert!(
        !st.active && st.slots.iter().all(|x| x.enabled && !x.accepted),
        "{st:?}"
    );
    let a = acc
        .prepare_accept_membership(accept())
        .await
        .unwrap()
        .expect("not accepted yet");
    assert_eq!(
        (a.entry(), a.landed),
        ("acceptMembership".to_string(), Landed::Accepted(i2))
    );
    // its gas rows: the structure's members, the accepting slot's verify row by its kind
    assert_eq!(
        (a.shape.members, a.shape.signers.clone()),
        (st.slots.len() as u64, vec![FNDSA512])
    );
    // the one `MemberSig` tuple (argument 1) read as a list of one
    let one = tail(&a.calldata, 1, None);
    let ms = decode_member_sigs(&[word32(32), word32(1), word32(32), one[32..].to_vec()].concat())
        .unwrap();
    let m: &MemberSig = &ms[0];
    assert_eq!(m.index, i2);
    assert_eq!(
        check_membership_current(&kd, &ua, m, &lookup, &|_, _| None, Some(&all)),
        Ok(())
    );
    let q = acc
        .quote_registry_write(a.clone())
        .await
        .unwrap()
        .expect("not stored yet");
    let sent = t.chain.lock().unwrap().sent.len();
    let op = acc.submit_registry_write(a, q).await.unwrap();
    for _ in 0..50 {
        if t.chain.lock().unwrap().sent.len() > sent {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    // the payer's transaction final and successful, the bit not set: not landed
    {
        let mut c = t.chain.lock().unwrap();
        let raw = c.sent.last().unwrap().clone();
        let id = keccak_hex(&alloy::hex::decode(raw.trim_start_matches("0x")).unwrap());
        c.receipts.insert(id, true);
    }
    let s1 = t.sdk.op().state(op.clone()).await.unwrap();
    assert!(
        !matches!(s1, OpState::Landed { .. }),
        "a receipt alone lands nothing: {s1:?}"
    );
    record(&t, REGISTRY, &kd, &kd, 0, 0b111, 1 << i2);
    assert!(
        matches!(t.sdk.op().state(op).await.unwrap(), OpState::Landed { .. }),
        "the accepted bit lands it"
    );
    assert!(
        acc.prepare_accept_membership(accept())
            .await
            .unwrap()
            .is_none(),
        "accepted already"
    );
    let st = acc.msig_state("local".into(), hex(&ua)).await.unwrap();
    assert_eq!((st.active_weight, st.active), (1, false));
    let x = &st.slots[usize::from(i2)];
    assert!(
        x.accepted && x.sig_hash == format!("0x{}", "ab".repeat(32)),
        "{x:?}"
    );
}

/// A secure element holding one P-256 key (MESSAGE mode: ECDSA over SHA-256 of the 32 bytes given); asked `n` times.
#[derive(Default)]
struct Se {
    n: std::sync::atomic::AtomicUsize,
}

fn se_key() -> p256::ecdsa::SigningKey {
    p256::ecdsa::SigningKey::from_slice(&scaas_ua::sha256(b"scaas-sdk.m5.se")).unwrap()
}

#[async_trait::async_trait]
impl crate::platform::Authenticator for Se {
    async fn create_passkey(
        &self,
        _: String,
        _: String,
        _: Vec<Vec<u8>>,
    ) -> Result<crate::platform::PasskeyCreated, crate::platform::AuthError> {
        Err(crate::platform::AuthError::Unavailable)
    }
    async fn get_assertion(
        &self,
        _: crate::platform::AssertionRequest,
        _: Arc<SecretBytes>,
    ) -> Result<crate::platform::Assertion, crate::platform::AuthError> {
        Err(crate::platform::AuthError::Unavailable)
    }
    async fn platform_secret(
        &self,
        _: String,
        _: Vec<u8>,
        _: String,
        _: Option<crate::platform::KeyPolicy>,
        _: Arc<SecretBytes>,
    ) -> Result<(), crate::platform::AuthError> {
        Err(crate::platform::AuthError::Unavailable)
    }
    async fn p256_generate(
        &self,
        _: crate::platform::KeyPolicy,
    ) -> Result<crate::platform::SePublic, crate::platform::AuthError> {
        Ok(crate::platform::SePublic {
            handle: "se-m5".into(),
            key_data: se_key().verifying_key().to_sec1_point(false).as_bytes()[1..].to_vec(),
        })
    }
    async fn p256_sign(
        &self,
        _: String,
        ua_msg: Vec<u8>,
        _: String,
    ) -> Result<Vec<u8>, crate::platform::AuthError> {
        use p256::ecdsa::signature::Signer as _;
        self.n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let sig: p256::ecdsa::Signature = se_key().sign(&ua_msg);
        Ok(sig.to_bytes().to_vec())
    }
}

/// M1 and M5 (owner 2026-11-19): a 2-of-2 over fndsa512 #0 and a secure-element row. The
/// fndsa512 slot signed apart (what `member_sign` returns on its device) comes back as `MsigSlot::Signed`; the secure-element
/// slot signs through the external flow (one device request after a dry run); `msig_combine` puts them in index order and the
/// set verifies. A `Signed` slot naming another index, and the same slot twice, are refused; an inactive slot is
/// `MsigSlotInactive` (M2) with no device asked.
#[tokio::test(flavor = "multi_thread")]
async fn msig_members_apart() {
    let se = Arc::new(Se::default());
    let t = setup_auth(REGISTRY, None, Some(se.clone()), true).await;
    let policy = crate::platform::KeyPolicy {
        biometry_current_set: true,
        invalidated_by_enrollment: true,
    };
    let row = t
        .sdk
        .account()
        .create_se_key(crate::account::CreateSeKey {
            seed: t.seed.clone(),
            name: "element".into(),
            policy,
        })
        .await
        .unwrap();
    let se_kd = se_key().verifying_key().to_sec1_point(false).as_bytes()[1..].to_vec();
    let se_ua = scaas_ua::derive_ua(0x0101, &se_kd, false).unwrap();
    let wallet = Wallet::from_mnemonic(REPO, "").unwrap();
    let f = wallet.ua_key(FNDSA512, 0, 0).unwrap();
    let mut ms = vec![
        MsigMember {
            kind: FNDSA512,
            id: f.ua().unwrap(),
            weight: 1,
        },
        MsigMember {
            kind: 0x0101,
            id: se_ua,
            weight: 1,
        },
    ];
    ms.sort_by_key(|m| m.id);
    let kd = MsigStructure {
        threshold: 2,
        members: ms.clone(),
    }
    .key_data();
    let ua = scaas_ua::derive_ua(MSIG, &kd, false).unwrap();
    record(&t, REGISTRY, &kd, &kd, 0, 0b11, 0b11);
    let (fi, si) = (
        ms.iter().position(|m| m.kind == FNDSA512).unwrap() as u16,
        ms.iter().position(|m| m.kind == 0x0101).unwrap() as u16,
    );
    let purpose = scaas_ua::purpose_tag("metatx").unwrap();
    let (td, ex, digest) = cancel(&ua, 5);
    let check = Check::Entry(&td, &ex);
    let one = Asked::of(&t.sdk, "local", &ua, &check).await.unwrap();
    // the fndsa512 slot on its own device
    let (vs, _) = views(&t.sdk, "local", &[ua]).await.unwrap();
    let m = slot_sig(
        &t.sdk,
        &vs,
        &kd,
        &ua,
        &member(&t, fi, FNDSA512, 0),
        &one,
        None,
    )
    .await
    .unwrap();
    let bare = serde_json::to_string(
        &members_json(&UASig {
            members: vec![m],
            ..Default::default()
        })
        .unwrap()[0],
    )
    .unwrap();
    // what `Op::member_sign` adds: the operation the slot signed (F1)
    let bound = |d: &[u8; 32]| {
        let mut v: serde_json::Value = serde_json::from_str(&bare).unwrap();
        v["ua"] = hex(&ua).into();
        v["purpose"] = hex(&purpose).into();
        v["digest"] = hex(d).into();
        v.to_string()
    };
    let j = bound(&digest);
    let slots = vec![
        MsigSlot::Member {
            index: si,
            key: row.clone(),
        },
        MsigSlot::Signed {
            index: fi,
            member: j.clone(),
        },
    ];
    let s = uasig(&t.sdk, "local", &ua, &slots, &Check::Entry(&td, &ex))
        .await
        .unwrap();
    assert_eq!(
        se.n.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the device asked once"
    );
    assert_eq!(
        s.members.iter().map(|m| m.index).collect::<Vec<_>>(),
        [fi.min(si), fi.max(si)],
        "index order"
    );
    let lookup = |id: [u8; 32]| {
        (id == se_ua)
            .then(|| (0x0101, se_kd.clone()))
            .or_else(|| (id == f.ua().unwrap()).then(|| (FNDSA512, f.key_data())))
    };
    let ok = check_authorization_current(
        &kd,
        &ua,
        &purpose,
        &digest,
        &s.signature,
        &s.members,
        &domain(),
        &lookup,
        &|_, _| None,
        Some(&all),
    );
    assert_eq!(ok, Ok(()), "the combined set verifies");
    // a `Signed` slot under another index; the same slot twice
    let wrong = vec![
        MsigSlot::Member {
            index: si,
            key: row.clone(),
        },
        MsigSlot::Signed {
            index: si,
            member: j.clone(),
        },
    ];
    assert_eq!(
        code(uasig(&t.sdk, "local", &ua, &wrong, &Check::Entry(&td, &ex)).await),
        "Argument"
    );
    let twice = vec![
        MsigSlot::Signed {
            index: fi,
            member: j.clone(),
        },
        MsigSlot::Signed {
            index: fi,
            member: j.clone(),
        },
    ];
    assert_eq!(
        code(uasig(&t.sdk, "local", &ua, &twice, &Check::Entry(&td, &ex)).await),
        "UAPoP"
    );
    // F1 / T10: a slot from another device over another digest (its own preparation), one naming nothing, one past a
    // bound: each refused before the local device is asked; the bound's edges beside them
    let asked = se.n.load(std::sync::atomic::Ordering::SeqCst);
    let with = |member: String| {
        vec![
            MsigSlot::Signed { index: fi, member },
            MsigSlot::Member {
                index: si,
                key: row.clone(),
            },
        ]
    };
    let at = |w: Vec<MsigSlot>| {
        let t = &t;
        let (td, ex) = (&td, &ex);
        async move { code(uasig(&t.sdk, "local", &ua, &w, &Check::Entry(td, ex)).await) }
    };
    assert_eq!(at(with(bound(&[6u8; 32]))).await, "PreparedStale");
    // a set that cannot stand, the local device's slot in it: twice, alone below the threshold
    let device = MsigSlot::Member {
        index: si,
        key: row.clone(),
    };
    assert_eq!(at(vec![device.clone(), device.clone()]).await, "UAPoP");
    assert_eq!(at(vec![device]).await, "UAPoP");
    // M5: another `ua`, another `purpose` (the same digest): each its own stale case
    let renamed = |k: &str, v: String| {
        let mut x: serde_json::Value = serde_json::from_str(&j).unwrap();
        x[k] = v.into();
        x.to_string()
    };
    assert_eq!(
        at(with(renamed("ua", hex(&[9u8; 32])))).await,
        "PreparedStale"
    );
    let other_purpose = scaas_ua::purpose_tag("membership").unwrap();
    assert_eq!(
        at(with(renamed("purpose", hex(&other_purpose)))).await,
        "PreparedStale"
    );
    assert_eq!(at(with(bare.clone())).await, "Argument");
    let pad = |n: usize| format!("{j}{}", " ".repeat(n - j.len()));
    assert_eq!(at(with(pad((64 << 10) + 1))).await, "Argument");
    let mut inner: serde_json::Value = serde_json::from_str(&j).unwrap();
    inner["members"] = serde_json::json!(vec![serde_json::json!({"index": 0, "sig": "0x00"}); 257]);
    assert_eq!(at(with(inner.to_string())).await, "Argument");
    assert!(
        super::member_of(&inner.to_string()).is_err(),
        "257 inner signatures"
    );
    assert_eq!(
        se.n.load(std::sync::atomic::Ordering::SeqCst),
        asked,
        "no device asked"
    );
    // the controls: at 64 KiB the slot is read (combined; the registry checks the signatures); 256 inner signatures parse, but
    // on this single-key slot they name no inner `msig`: refused since review A2-11 (an inner leaf is checked active)
    assert_eq!(at(with(pad(64 << 10))).await, "Ok");
    inner["members"] = serde_json::json!(vec![serde_json::json!({"index": 0, "sig": "0x00"}); 256]);
    assert!(
        super::member_of(&inner.to_string()).is_ok(),
        "256 inner signatures"
    );
    assert_eq!(at(with(inner.to_string())).await, "Argument");
    // the secure-element slot not accepted: its own code, no device asked
    record(&t, REGISTRY, &kd, &kd, 0, 0b11, 1 << fi);
    let n = se.n.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        code(uasig(&t.sdk, "local", &ua, &slots, &Check::Entry(&td, &ex)).await),
        "MsigSlotInactive"
    );
    assert_eq!(
        se.n.load(std::sync::atomic::Ordering::SeqCst),
        n,
        "no device asked"
    );
}

/// PTX-0044, CLI-SGN-0088: a member's slot is signed by the checked member call alone. An operation other than the one its check
/// expects, an expectation that approves anything and a shield to the group's own UA on a token whose opening no
/// majority of nodes denied are each refused with the member's device asked 0 times; the controls sign.
#[tokio::test(flavor = "multi_thread")]
async fn tax_msig_uses_checked_call() {
    for nodes in [3, 1] {
        let se = Arc::new(Se::default());
        let t = setup_nodes(REGISTRY, None, Some(se.clone()), true, nodes).await;
        let policy = crate::platform::KeyPolicy {
            biometry_current_set: true,
            invalidated_by_enrollment: true,
        };
        let key = crate::account::CreateSeKey {
            seed: t.seed.clone(),
            name: "element".into(),
            policy,
        };
        let key = t.sdk.account().create_se_key(key).await.unwrap();
        let se_kd = se_key().verifying_key().to_sec1_point(false).as_bytes()[1..].to_vec();
        let kd = MsigStructure {
            threshold: 1,
            members: vec![MsigMember {
                kind: 0x0101,
                id: scaas_ua::derive_ua(0x0101, &se_kd, false).unwrap(),
                weight: 1,
            }],
        }
        .key_data();
        let ua = scaas_ua::derive_ua(MSIG, &kd, false).unwrap();
        record(&t, REGISTRY, &kd, &kd, 0, 1, 1);
        let slots = [MsigSlot::Member { index: 0, key }];
        let counted = || se.n.load(std::sync::atomic::Ordering::SeqCst);
        let sign = async |td: &TypedData, ex: &Expect| {
            let before = counted();
            let r = code(uasig(&t.sdk, "local", &ua, &slots, &Check::Entry(td, ex)).await);
            (r, counted() - before)
        };
        let ok = ("Ok", 1);
        let refused = |c: &'static str| (c, 0);
        let (td, ex, _) = cancel(&ua, 1);
        let (_, other, _) = cancel(&ua, 2);
        assert_eq!(sign(&td, &ex).await, ok, "the control");
        assert_eq!(sign(&td, &other).await, refused("PolicyRefused"));
        let any = Expect::Any(scaas_ua::wallet::AllowAnyTypedData);
        assert_eq!(sign(&td, &any).await, refused("Argument"));
        // a shield to another UA, then to the group's own
        let shield = |to: &[u8; 32]| {
            asked(
                "UAShield",
                "pqz",
                &ua,
                json!({"toUA": hex(to), "amount": 5}),
            )
        };
        let (td, ex, _) = shield(&[8; 32]);
        assert_eq!(sign(&td, &ex).await, ok);
        let (td, ex, _) = shield(&ua);
        if nodes == 1 {
            let (code, n) = sign(&td, &ex).await;
            assert_ne!(code, "Ok", "one node is no majority");
            assert_eq!(n, 0);
            continue;
        }
        assert_eq!(sign(&td, &ex).await, ok, "no opening");
        let slot0 = (TOKEN.to_string(), hex(&crate::line::pqz_root()));
        let mut word = [0u8; 32];
        word[31 - 25] = 1;
        t.chain.lock().unwrap().storage.insert(slot0, hex(&word));
        let named = refused("PqzOpeningUnsupported");
        assert_eq!(sign(&td, &ex).await, named, "the opening");
    }
}

/// Extra item 3 (controller call, owner auto-run 2026-11-19): an `msig` auditor's PQZ consent (`AuditorConsent` under
/// `auditor-consent`): the consent names the `msig`'s own UA and comes back as its `UASig{"", "", members}` signed by the slots
/// named; a slot set below the threshold refused.
#[cfg(all(feature = "pqz", feature = "admin"))]
#[tokio::test(flavor = "multi_thread")]
async fn msig_auditor_pqz_consent() {
    let t = setup(REGISTRY, None).await;
    let token = "0x5ca00000000000000000000000000000000000a3";
    {
        let mut c = t.chain.lock().unwrap();
        c.domains
            .insert(token.into(), ("SCaaS PqzToken".into(), fake_chain::uid()));
    }
    let wallet = Wallet::from_mnemonic(REPO, "").unwrap();
    let id_of = |i: u32| hex(&wallet.ua_key(FNDSA512, 0, i).unwrap().ua().unwrap());
    let ids: Vec<MsigMemberArgs> = (0..2)
        .map(|i| MsigMemberArgs {
            kind: FNDSA512,
            id: id_of(i),
            weight: 1,
        })
        .collect();
    let s = msig_structure(ids, 2).unwrap();
    let kd = s.typed().unwrap().key_data();
    record(&t, REGISTRY, &kd, &kd, 0, 0b11, 0b11);
    let ua = s.ua().unwrap();
    let slot_of = |i: u32| s.members.iter().position(|m| m.id == id_of(i)).unwrap() as u16;
    let req = |slots: Vec<MsigSlot>| crate::admin::AuditorConsent {
        signer: KeyRef::Msig {
            ua: ua.clone(),
            slots,
        },
        chain: "local".into(),
        token: token.into(),
        epoch: 1,
    };
    let both = vec![
        member(&t, slot_of(0), FNDSA512, 0),
        member(&t, slot_of(1), FNDSA512, 1),
    ];
    let out: Value = serde_json::from_str(
        &t.sdk
            .admin()
            .sign_pqz_auditor_consent(req(both))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(out["keyData"], "0x");
    assert_eq!(out["signature"], "0x");
    // M2 (review 2026-11-20): each slot's signature verifies under `auditor-consent` over this token's consent of the
    // msig's own UA; another purpose and another token's consent are the controls
    let members: Vec<MemberSig> = out["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| member_of(&m.to_string()).unwrap())
        .collect();
    assert_eq!(members.len(), 2, "both slots");
    let (chain_id, uid) = crate::wallet::ops::ids(&t.sdk, "local").unwrap();
    let ua32 = id32(&ua).unwrap();
    let digest_of = |tok: &str| {
        let t20 = crate::op::addr20(tok).unwrap();
        let m = serde_json::json!({"token": hex(&t20), "auditor": hex(&ua32), "epoch": 1, "chainUid": hex(&uid)});
        scaas_ua::wallet::scaas_typed_data(
            "AuditorConsent",
            Some(crate::op::domain_name("pqz").unwrap()),
            &t20,
            chain_id,
            &uid,
            &m,
        )
        .unwrap()
        .digest()
        .unwrap()
    };
    let lookup = |id: [u8; 32]| {
        (0..2).find_map(|i| {
            let k = wallet.ua_key(FNDSA512, 0, i).unwrap();
            (k.ua() == Some(id)).then(|| (FNDSA512, k.key_data()))
        })
    };
    let verify = |purpose: &str, digest: [u8; 32]| {
        check_authorization_current(
            &kd,
            &ua32,
            &scaas_ua::purpose_tag(purpose).unwrap(),
            &digest,
            &[],
            &members,
            &domain(),
            &lookup,
            &|_, _| None,
            Some(&all),
        )
    };
    assert_eq!(verify("auditor-consent", digest_of(token)), Ok(()));
    assert!(
        verify("metatx", digest_of(token)).is_err(),
        "another purpose"
    );
    assert!(
        verify(
            "auditor-consent",
            digest_of("0x5ca00000000000000000000000000000000000a4")
        )
        .is_err(),
        "another token's consent"
    );
    // below the threshold: refused by name (a set short of the threshold is not minimal), nothing returned
    assert_eq!(
        code(
            t.sdk
                .admin()
                .sign_pqz_auditor_consent(req(vec![member(&t, slot_of(0), FNDSA512, 0)]))
                .await
        ),
        "UAPoP"
    );
}

/// M5 (review 2026-11-20), F7: a native member is told by its opened key, an imported EVM key as a derived one: an `msig`
/// slot holding the seed's imported EVM key is native (its member signs under the registry's domain), a UA key's slot is not.
#[tokio::test(flavor = "multi_thread")]
async fn imported_evm_key_is_a_native_member() {
    let t = setup(REGISTRY, None).await;
    let k = t
        .sdk
        .vault()
        .import_key(crate::vault::ImportKey {
            seed: t.seed.clone(),
            network: "evm".into(),
            secret: Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(vec![0x11; 32])).unwrap()),
            vault_passphrase: Arc::new(
                SecretBytes::from_zeroizing(Zeroizing::new(
                    "river-otter-7 ünï".as_bytes().to_vec(),
                ))
                .unwrap(),
            ),
            key_passphrase: None,
        })
        .await
        .unwrap();
    let imported = MsigSlot::Member {
        index: 0,
        key: KeyRef::Imported {
            seed: t.seed.clone(),
            network: "evm".into(),
            index: k.index,
        },
    };
    assert!(
        has_native(&t.sdk, &imported).await.unwrap(),
        "an imported EVM key"
    );
    assert!(
        !has_native(&t.sdk, &member(&t, 0, FNDSA512, 0))
            .await
            .unwrap(),
        "a UA key: the control"
    );
}

/// F2 (owner 2026-11-23, review T26 A-7, A2-2): an `msig` held by generation 1 read through a bound generation 2 is read at
/// its holder in one read, and its native members sign `UAAuth` in the holder's domain at the holder's generation; a native
/// signer's domain is the bound registry's own at its generation. A holder off the line and a line that is not consecutive
/// are refused, each beside its control.
#[tokio::test(flavor = "multi_thread")]
async fn msig_on_a_two_generation_line() {
    for pinned in [true, false] {
        msig_line(pinned).await;
    }
}

/// [`msig_on_a_two_generation_line`] on a chain with pinned reads, and on one without (owner 2026-11-23, sticky endpoint:
/// Moonbeam's chain profile; the same views by the sticky read, where `PinnedReadsUntrusted` refused them before).
async fn msig_line(pinned: bool) {
    const G1: &str = "0x5ca00000000000000000000000000000000000c1";
    let t = setup_auth(REGISTRY, None, None, pinned).await;
    let kd = MsigStructure {
        threshold: 1,
        members: vec![MsigMember {
            kind: FNDSA512,
            id: Wallet::from_mnemonic(REPO, "")
                .unwrap()
                .ua_key(FNDSA512, 0, 0)
                .unwrap()
                .ua()
                .unwrap(),
            weight: 1,
        }],
    }
    .key_data();
    let ua = scaas_ua::derive_ua(MSIG, &kd, false).unwrap();
    record(&t, G1, &kd, &kd, 0, 1, 1);
    let line = |g2: u64| {
        let word = |a: &str| format!("0x{:0>64}", a.trim_start_matches("0x"));
        answer(&t, REGISTRY, sel("generation()"), format!("0x{g2:064x}"));
        answer(&t, REGISTRY, sel("predecessor()"), word(G1));
        answer(&t, G1, sel("generation()"), format!("0x{:064x}", 1));
        answer(&t, G1, sel("predecessor()"), word("0x0"));
    };
    let holder = |h: &str| {
        answer(
            &t,
            REGISTRY,
            format!("{}{}", sel("holderOf(bytes32)"), &hex(&ua)[2..]),
            format!("0x{:0>64}{:064x}{:064x}", &h[2..], MSIG, 0),
        )
    };
    line(2);
    holder(G1);
    let (vs, l) = views(&t.sdk, "local", &[ua]).await.unwrap();
    let d = super::domain(&t.sdk, "local", &l, &vs[&ua]).unwrap();
    let g1: Address = G1.parse().unwrap();
    assert_eq!(
        (d.registry, d.generation),
        (g1.into_array(), 1),
        "the holder's domain"
    );
    let own = l.domain(None, CHAIN_ID, [0; 32]);
    let bound: Address = REGISTRY.parse().unwrap();
    assert_eq!(
        (own.registry, own.generation),
        (bound.into_array(), 2),
        "a native signer's: the bound one's"
    );
    // a holder off the line; its control above
    holder("0x5ca00000000000000000000000000000000000c9");
    assert!(
        views(&t.sdk, "local", &[ua]).await.is_err(),
        "a holder off the line"
    );
    holder(G1);
    // generation 3 over a generation 1: not consecutive
    line(3);
    assert!(
        views(&t.sdk, "local", &[ua]).await.is_err(),
        "a line that is not consecutive"
    );
    line(2);
    assert!(
        views(&t.sdk, "local", &[ua]).await.is_ok(),
        "the control again"
    );
}

/// The signatures the members of `w` made, by their length: an inner slot's version tag is no signature.
fn member_sigs(w: &RegistryWrite) -> Vec<String> {
    let r = w.review();
    let sigs = r.iter().filter(|f| f.name.ends_with(".sig"));
    sigs.map(|f| f.value.trim_start_matches("0x").to_string())
        .filter(|s| s.len() > 128)
        .collect()
}

/// CLI-SDK-0030 (1) of the `msig` forms: no request made for a `registerMsig`, an `acceptMembership` or an `updateMsig` before
/// its confirmation carries a member's signature, a direct member's or an inner `msig`'s leaf's; its unsigned call passes by
/// the signature check's own revert alone, and its figure is the gas table's, the inner `msig`'s row in it. Confirmed, it is
/// sent with them.
#[tokio::test(flavor = "multi_thread")]
async fn member_signatures_stay_until_the_confirmation() {
    let t = setup(REGISTRY, None).await;
    let acc = t.sdk.account();
    let wallet = Wallet::from_mnemonic(REPO, "").unwrap();
    let id_of = |kind, i| hex(&wallet.ua_key(kind, 0, i).unwrap().ua().unwrap());
    let of = |kind, id: String| MsigMemberArgs {
        kind,
        id,
        weight: 1,
    };
    let leaves = (0..2).map(|i| of(FNDSA512, id_of(FNDSA512, i))).collect();
    let inner = msig_structure(leaves, 2).unwrap();
    let ikd = inner.typed().unwrap().key_data();
    record(&t, REGISTRY, &ikd, &ikd, 0, 0b11, 0b11);
    let inner_id = inner.ua().unwrap();
    let direct = of(MLDSA65, id_of(MLDSA65, 1));
    let both = vec![direct.clone(), of(MSIG, inner_id.clone())];
    let outer = msig_structure(both, 2).unwrap();
    let kd = outer.typed().unwrap().key_data();
    let ua = outer.ua().unwrap();
    let at = |s: &MsigStructureArgs, id: &str| {
        let i = s.members.iter().position(|m| m.id == id);
        i.unwrap() as u16
    };
    let nested = || MsigSlot::Msig {
        index: at(&outer, &inner_id),
        members: (0..2)
            .map(|i| (at(&inner, &id_of(FNDSA512, i)), i))
            .collect::<std::collections::BTreeMap<_, _>>()
            .into_iter()
            .map(|(index, i)| MsigLeaf {
                index,
                key: ua_ref(&t, FNDSA512, i),
            })
            .collect(),
    };
    let quorum = || {
        let mut s = vec![member(&t, at(&outer, &direct.id), MLDSA65, 1), nested()];
        s.sort_by_key(MsigSlot::index);
        s
    };
    let payer = KeyRef::Native {
        seed: t.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let is = format!("{}{}", sel("isRegistered(bytes32)"), &ua[2..]);
    let key = sel("pqzKeyAt(bytes32,uint64)");
    answer(&t, REGISTRY, key, format!("0x{}{}{}", w(0), w(0), w(0)));
    answer(&t, REGISTRY, is, format!("0x{}", w(0)));
    let new = acc
        .prepare_msig_register(MsigRegister {
            chain: "local".into(),
            structure: outer.clone(),
            slots: quorum(),
            payer: payer.clone(),
        })
        .await
        .unwrap()
        .remove(0);
    record(&t, REGISTRY, &kd, &kd, 0, 0b11, 0);
    let accept = acc
        .prepare_accept_membership(AcceptMembership {
            chain: "local".into(),
            ua: ua.clone(),
            slot: nested(),
            payer: payer.clone(),
        })
        .await
        .unwrap()
        .unwrap();
    record(&t, REGISTRY, &kd, &kd, 0, 0b11, 0b11);
    let update = acc
        .prepare_update_msig(UpdateMsig {
            chain: "local".into(),
            ua: ua.clone(),
            structure: MsigStructureArgs {
                threshold: 1,
                ..outer.clone()
            },
            enabled: vec![0, 1],
            valid_until_block: 1 << 40,
            slots: quorum(),
            payer,
            verifier: false,
            family_without_update: false,
        })
        .await
        .unwrap()
        .write;
    let pop = sel("UAPoP()");
    let not = format!("{}{}", sel("UAUnauthorized(bytes32)"), &ua[2..]);
    let one = at(&outer, &direct.id) == 0;
    let two = match one {
        true => vec![MLDSA65, FNDSA512, FNDSA512],
        false => vec![FNDSA512, FNDSA512, MLDSA65],
    };
    let cases = [
        (new, 3, two.clone(), pop),
        (accept, 2, vec![FNDSA512; 2], not.clone()),
        (update, 3, two, not),
    ];
    for (w, n, signers, refusal) in cases {
        let entry = w.entry();
        let sigs = member_sigs(&w);
        assert_eq!(sigs.len(), n, "{entry}");
        let row = |k: &str| (entry.clone(), k.to_string());
        assert_eq!(w.shape.rows, [row("msig"), row("msig-inner")]);
        assert_eq!((w.shape.members, &w.shape.signers), (2, &signers));
        // the registry: the signature check's revert unless the call is the signed one; `other` a revert of another check
        let other = Arc::new(std::sync::Mutex::new(None::<String>));
        let (signed, now) = (w.calldata(), other.clone());
        let asked = Arc::new(std::sync::Mutex::new(vec![]));
        let seen = asked.clone();
        {
            let mut c = t.chain.lock().unwrap();
            c.gas = 77_000_000;
            c.on_rpc = Some(Arc::new(move |_, q| {
                let data = q["params"][0]["input"].as_str()?;
                if data[..10] != signed[..10] || data == signed {
                    return None;
                }
                seen.lock().unwrap().push(data.to_string());
                let e = now.lock().unwrap().clone().unwrap_or(refusal.clone());
                Some(json!({"error": {"code": 3, "message": "execution reverted", "data": e}}))
            }));
        }
        let from = t.chain.lock().unwrap().requests.len();
        let leaks = |from: usize| {
            let c = t.chain.lock().unwrap();
            let r = c.requests.iter().skip(from);
            r.filter(|q| sigs.iter().any(|s| q.contains(s.as_str())))
                .count()
        };
        *other.lock().unwrap() = Some(sel("UAMsigVersion(bytes32,uint64)"));
        let e = acc.quote_registry_write(w.clone()).await.unwrap_err();
        assert_eq!(e.code(), "Revert", "{entry}");
        *other.lock().unwrap() = None;
        let q = acc.quote_registry_write(w.clone()).await.unwrap().unwrap();
        assert_eq!(leaks(from), 0, "{entry}: a member's signature");
        assert!(q.gas_limit < 77_000_000, "{entry}: the table's figure");
        // each unsigned call is as long as the longest signed one, and no two are one
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 2, "{entry}");
        assert!(asked[0] != asked[1] && asked[0].len() >= w.calldata().len());
        let sent = t.chain.lock().unwrap().sent.len();
        t.chain.lock().unwrap().gas = q.gas_limit;
        acc.submit_registry_write(w.clone(), q).await.unwrap();
        for _ in 0..1_200 {
            if t.chain.lock().unwrap().sent.len() > sent {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(leaks(from) >= 2, "{entry}: after the confirmation");
    }
}

/// Each signature's placeholder is as long as the longest its signer makes, or the signature itself where that is longer (a
/// contract wallet's); an inner `msig` with more slots than its gas row counts has no figure; an `msig` slot whose inner
/// structure was not read is refused.
#[test]
fn members_held_by_their_longest_signature() {
    let m = |kind, id: u8| MsigMember {
        kind,
        id: [id; 32],
        weight: 1,
    };
    let of = |members: Vec<MsigMember>| MsigStructure {
        threshold: 1,
        members,
    };
    let view = |n: u8| {
        let kd = of((1..=n).map(|i| m(1, i)).collect()).key_data();
        View {
            first: kd.clone(),
            current: kd,
            enabled: [0xff; 32],
            accepted: [0xff; 32],
            version: 0,
            holder: Default::default(),
        }
    };
    let s = of(vec![m(1, 1), m(FNDSA512, 2), m(MSIG, 3)]);
    let sig = |index, len: usize| MemberSig {
        index,
        members: vec![],
        sig: vec![7; len],
    };
    let nested = MemberSig {
        index: 2,
        members: vec![InnerSig {
            index: 4,
            sig: vec![7; 65],
        }],
        sig: vec![0; 8],
    };
    let all = [sig(0, 200), sig(1, 600), nested];
    let place = |i| format!("/sigs/{i}");
    let views = |n| HashMap::from([([3u8; 32], view(n))]);
    let (g, at) = held_by("updateMsig", &s, 3, &views(16), &all, place).unwrap();
    let longest = scaas_ua::verify::signature_len(FNDSA512).unwrap();
    assert!(longest > 600);
    let want = [
        ("/sigs/0/sig".to_string(), 200),
        ("/sigs/1/sig".to_string(), longest),
        ("/sigs/2/members/0/sig".to_string(), 65),
    ];
    assert_eq!(at, want);
    assert_eq!((g.members, g.signers), (3, vec![0, FNDSA512, 0]));
    let (g, _) = held_by("updateMsig", &s, 3, &views(17), &all, place).unwrap();
    assert!(g.signers.contains(&u16::MAX), "17 inner slots");
    let none = held_by("updateMsig", &s, 3, &HashMap::new(), &all, place);
    assert_eq!(code(none), "Argument");
}

/// The quote of an operation an `msig` signs counts the slots that sign it, by their kinds in the current structures (an inner
/// `msig`'s after its own), however each is signed; an operation signed elsewhere names them in its signature. The row keeps
/// them, so a gateway row's `resend` from an own account quotes the same.
#[tokio::test(flavor = "multi_thread")]
async fn msig_quote_counts_its_signing_slots() {
    use crate::op::{gas, quote, state, Draft, Op, SubmitPath};
    let n = load("nested.json");
    let kd = |name: &str| {
        let r = n["registrations"].as_array().unwrap();
        b(&r.iter().find(|r| r["name"] == name).unwrap()["keyData"])
    };
    let t = setup(REGISTRY, None).await;
    let (inner, heavy, outer) = (
        kd("msig-inner-pq"),
        kd("msig-inner-heavy"),
        kd("msig-nested-heavy-outer"),
    );
    for kd in [&inner, &heavy, &outer] {
        record(&t, REGISTRY, kd, kd, 0, 0b11, 0b11);
    }
    let until = t.sdk.now() + 3600;
    t.chain.lock().unwrap().timestamp = t.sdk.now();
    let draft = |kd: &[u8], slots: Vec<MsigSlot>| {
        let ua = hex(&scaas_ua::derive_ua(MSIG, kd, false).unwrap());
        let zero = hex(&[0; 20]);
        Draft {
            chain: "local".into(),
            name: "UACancelNonce",
            kind: "token",
            contract: crate::op::addr20(TOKEN).unwrap(),
            message: json!({"from": ua, "lane": "5", "batch": "7", "validUntil": until.to_string(), "mode": 0,
                "relayer": zero, "fee": "0", "feeRecipient": zero}),
            extra: json!({}),
            signer: KeyRef::Msig { ua, slots },
            expect: None,
            review: vec![],
            touched: vec![],
            opaque: false,
            ids: false,
            relay_call: None,
            owner: None,
            key_index: U256::ZERO,
            target: None,
        }
    };
    let leaf = |i: u16| MsigLeaf {
        index: i,
        key: ua_ref(&t, FNDSA512, u32::from(i)),
    };
    let nested = vec![MsigSlot::Msig {
        index: 0,
        members: vec![leaf(0), leaf(1)],
    }];
    let payer = KeyRef::Native {
        seed: t.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let by = || SubmitPath::SelfRelay {
        payer: payer.clone(),
    };
    let op = t.sdk.op();
    for (kd, slots, kinds) in [
        (&heavy, vec![member(&t, 1, FNDSA512, 1)], vec![FNDSA512]),
        (&outer, nested, vec![MSIG, FNDSA512, FNDSA512]),
    ] {
        let p = Op::prepare(&t.sdk, draft(kd, slots)).await.unwrap();
        assert_eq!(quote::msig_slots(&t.sdk, &p).await.unwrap(), kinds);
        let q = op.quote(p.clone(), by()).await.unwrap();
        let c = t.sdk.chain("local").unwrap().chain_profile.clone();
        let null = Value::Null;
        let pre = gas::precompiled_for(&t.sdk, &c, MSIG, &kinds, &null, &null);
        let pre = pre.await.unwrap();
        let of = gas::OpGas {
            slots: &kinds,
            registry: c.registry.as_deref(),
            precompiled: &pre,
            ..gas::OpGas::PLAIN
        };
        let len = crate::op::submit::unsigned(&p).unwrap().calldata.len();
        let len = gas::Calldata::Unsigned(len);
        let key = ("mtxCancelNonce", "token", MSIG, true);
        let own = gas::quoted_over(
            &c.gas,
            &c.gas_opt_in,
            &t.sdk.gas_tables,
            None,
            key,
            &[],
            len,
            &of,
        );
        assert_eq!(q.gas, Some(own.unwrap().unwrap().gas), "{kinds:x?}");
        let g = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
        assert_eq!(g.gas, q.gas, "the figure is the operation's");
        let id = op.submit(p, g).await.unwrap();
        assert_eq!(state::row(&t.sdk, &id).await.unwrap().slots, kinds);
        op.resend(id.clone(), q.clone()).await.unwrap();
        let row = state::row(&t.sdk, &id).await.unwrap();
        assert!(row.gas_limit.unwrap() >= q.gas_limit, "{row:?}");
    }
}

/// A-6: a signature an `msig` signed that an operation attaches (an auditor's consent, `mtxSetAuditorUA`) is priced by the slots
/// it carries, by their kinds in the current structures, at the quote and at a gateway row's `resend` from an own account; one of
/// an `msig` the registry does not hold is refused by name.
#[tokio::test(flavor = "multi_thread")]
async fn an_attached_msig_signature_counts_the_slots_it_carries() {
    use crate::op::{gas, state, Draft, Op, SubmitPath, SubmitQuote};
    let n = load("nested.json");
    let kd = |name: &str| {
        let r = n["registrations"].as_array().unwrap();
        b(&r.iter().find(|r| r["name"] == name).unwrap()["keyData"])
    };
    let t = setup(REGISTRY, None).await;
    let (inner, heavy, outer) = (
        kd("msig-inner-pq"),
        kd("msig-inner-heavy"),
        kd("msig-nested-heavy-outer"),
    );
    for kd in [&inner, &heavy, &outer] {
        record(&t, REGISTRY, kd, kd, 0, 0b11, 0b11);
    }
    // one mldsa65 slot, whose row answers only where its verifier names a precompile
    let mut lattice = vec![0, 1, 0, 1];
    lattice.extend(MLDSA65.to_be_bytes());
    lattice.extend([0x31; 32]);
    lattice.extend([0, 1]);
    record(&t, REGISTRY, &lattice, &lattice, 0, 1, 1);
    let verifier = format!("0x{}", "c1".repeat(20));
    let of = format!("{}{}", sel("verifierOf(uint16)"), w(u64::from(MLDSA65)));
    answer(&t, REGISTRY, of, format!("0x{:0>64}", &verifier[2..]));
    answer(&t, &verifier, sel("PRECOMPILE()"), format!("0x{}", w(0x13)));
    let until = t.sdk.now() + 3600;
    t.chain.lock().unwrap().timestamp = t.sdk.now();
    let payer = KeyRef::Native {
        seed: t.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let c = t.sdk.chain("local").unwrap().chain_profile.clone();
    let from = crate::wallet::ops::from_of(&t.sdk, &payer, "UASetAuditorUA");
    let from = from.await.unwrap();
    let draft = |auditor: [u8; 32], members: Value| {
        let (zero, target) = (hex(&[0; 20]), crate::op::addr20(TOKEN).unwrap());
        Draft {
            chain: "local".into(),
            name: "UASetAuditorUA",
            kind: "gov_router",
            contract: [0x9a; 20],
            message: json!({"from": from, "target": TOKEN, "newAuditor": hex(&auditor), "epoch": "1", "chainUid": c.chain_uid,
                "batch": "7", "validUntil": until.to_string(), "mode": 0, "relayer": zero, "fee": "0", "feeRecipient": zero}),
            extra: json!({"consent": {"keyData": "0x", "signature": "0x", "members": members}}),
            signer: payer.clone(),
            expect: None,
            review: vec![],
            touched: vec![],
            opaque: false,
            ids: false,
            relay_call: None,
            owner: None,
            key_index: U256::ZERO,
            target: Some(target),
        }
    };
    let low = |q: &SubmitQuote| SubmitQuote {
        gas_limit: 100_000,
        regular_gas: 100_000,
        gas: Some(100_000),
        ..q.clone()
    };
    let slot = |i: u16, inner: Value| json!({"index": i, "sig": "0x01", "members": inner});
    let one = json!([slot(1, json!([]))]);
    let nested = json!([slot(
        0,
        json!([{"index": 0, "sig": "0x01"}, {"index": 1, "sig": "0x01"}])
    )]);
    let op = t.sdk.op();
    for (kd, members, kinds) in [
        (&heavy, one.clone(), vec![FNDSA512]),
        (&outer, nested, vec![MSIG, FNDSA512, FNDSA512]),
        (&lattice, json!([slot(0, json!([]))]), vec![MLDSA65]),
    ] {
        let ua = scaas_ua::derive_ua(MSIG, kd, false).unwrap();
        let p = Op::prepare(&t.sdk, draft(ua, members)).await.unwrap();
        let by = SubmitPath::SelfRelay {
            payer: payer.clone(),
        };
        let q = op.quote(p.clone(), by).await.unwrap();
        let null = Value::Null;
        let pre = gas::precompiled_for(&t.sdk, &c, MSIG, &kinds, &null, &null);
        let pre = pre.await.unwrap();
        let of = gas::OpGas {
            attached: Some(Some(MSIG)),
            attached_slots: &kinds,
            registry: c.registry.as_deref(),
            precompiled: &pre,
            ..gas::OpGas::PLAIN
        };
        let len = crate::op::submit::unsigned(&p).unwrap().calldata.len();
        let len = gas::Calldata::Unsigned(len);
        let key = ("mtxSetAuditorUA", "gov_router", gas::NATIVE_EVM, true);
        let tables = &t.sdk.gas_tables;
        let own = gas::quoted_over(&c.gas, &c.gas_opt_in, tables, None, key, &[], len, &of);
        assert_eq!(q.gas, Some(own.unwrap().unwrap().gas), "{kinds:x?}");
        // a gateway row that carries one, sent from an own account: a token's entry, which is what a gateway takes
        let mut cancel = draft(ua, json!([]));
        cancel.extra = json!({});
        (cancel.name, cancel.kind) = ("UACancelNonce", "token");
        (cancel.contract, cancel.target) = (crate::op::addr20(TOKEN).unwrap(), None);
        cancel.message = json!({"from": from, "lane": "5", "batch": kinds[0].to_string(), "validUntil": until.to_string(),
            "mode": 0, "relayer": hex(&[0; 20]), "fee": "0", "feeRecipient": hex(&[0; 20])});
        let p2 = Op::prepare(&t.sdk, cancel).await.unwrap();
        let g = op.quote(p2.clone(), SubmitPath::Gateway).await.unwrap();
        let id = op.submit(p2, g).await.unwrap();
        let mut row = state::when(&t.sdk, &id, |r| r.state == "sent").await;
        (row.extra, row.message["newAuditor"]) = (p.t.extra.clone(), json!(hex(&ua)));
        assert!(state::put(&t.sdk, &row).await.unwrap());
        let key = ("mtxCancelNonce", "token", gas::NATIVE_EVM, true);
        let len = gas::Calldata::Unsigned(row.unsigned_len.unwrap().try_into().unwrap());
        let own = gas::quoted_over(&c.gas, &c.gas_opt_in, tables, None, key, &[], len, &of);
        op.resend(id.clone(), low(&q)).await.unwrap();
        let row = state::row(&t.sdk, &id).await.unwrap();
        let own = own.unwrap().unwrap().gas;
        assert!(row.gas_limit.unwrap() >= own, "{own} {row:?}");
    }
    // the registry's own answer for an id it does not hold
    let of = format!("{}{}", sel("registrationOf(bytes32)"), "77".repeat(32));
    let empty = format!("0x{}{}{}", w(0), w(0x40), w(0));
    answer(&t, REGISTRY, of, empty);
    let p = Op::prepare(&t.sdk, draft([0x77; 32], one)).await.unwrap();
    let none = op.quote(p, SubmitPath::Gateway).await;
    assert_eq!(code(none), "Argument");
}
