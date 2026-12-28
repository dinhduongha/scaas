// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a payee does before it is paid, for either pool (Zether anonymity L4 Tasks 11, 13 and 14, ZAP-0077, ZAP-0078; PQZ
//! anonymity L4 Tasks 13 to 15, PQP-0116, PQP-0117): a payment KEM version published, a payment request issued off chain, a
//! payment request published, and what a payer's check of a published one reads. A pool says what differs by [`Receives`].
//!
//! Each of the three calls returns a plan ([`AnonReceive`]): the steps in the order they must land, and the terms the user is
//! shown. Nothing is signed for it. A submit takes the plan with the terms the user confirmed, runs every check again, signs the
//! first step alone and sends it. The later steps are **owed**: one sealed record per call, which holds no signature and no
//! confirmation; a step is planned again once the record it waits for is final. The confirmation lives in this process: after a
//! restart an owed step is shown and confirmed again. UNAUDITED.
use super::pool_shelf::{
    get, json_bytes, names, open_set, put, remove, replace, Family, Scope, Shelf,
};
use super::words::{add, be, code_within, held_at, map_slot, pad, word, PURPOSE, W};
use crate::account::{request_hash, standalone, Landed, RegistryWrite};
use crate::line::malformed;
use crate::op::{addr20, evm, final_block, hex, unhex, Key, KeyRef, SubmitQuote};
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{MaybeSend, ReadAt, ReadError};
use scaas_ua::ua_portable::PaymentRequestRecord;
use scaas_ua::wallet::{PaymentKemRecord, UaKey};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use zeroize::Zeroizing;

/// `UAStore.Layout`'s `payKemList[ua][family]`, the versions in the order of their publication, `payKem` and `payKemHash[ua][family][version]`
/// and `payReq[ua][family][token]`, a list of 4-word requests.
const PAY_KEM_LIST: u64 = 29;
const PAY_KEM: u64 = 27;
const PAY_KEM_HASH: u64 = 28;
const PAY_REQ: u64 = 30;
/// The kinds that sign by several holders (CTR-UA-0011): their records are the custody calls'.
const GROUPS: [u16; 6] = [0x0110, 0x0111, 0x0112, 0x0113, 0x0120, 0x0121];
/// What `ua-rs` takes at most of a published request's reads: its words, its pointers, one pointer's code; it applies them again.
const PUB_WORDS_MAX: usize = 4_096;
const PUB_CODE_MAX: usize = 256;
const PUB_CODE_LEN_MAX: usize = 0x1_0000;

/// A chain word and a token there: a pool.
pub(crate) type Pair = (W, [u8; 20]);

/// The versions a call publishes, over what the registries the wallet uses list.
pub(crate) struct Publishes<'a> {
    pub version: u64,
    /// the pools the version is dedicated to by this call, the call's own first; none: no new dedication
    pub pairs: Option<Vec<Pair>>,
    /// a registry the wallet uses lists the version; one lists any version
    pub listed: bool,
    pub any: bool,
    /// the versions of the registries read, in the order of their publication
    // the PQZ list keeps none
    #[cfg_attr(not(feature = "zether-anon"), allow(dead_code))]
    pub orders: &'a BTreeMap<W, Vec<u64>>,
    /// version 1 is published first
    pub v1_missing: bool,
}

/// In a private module: the FRB scan of this crate (spec §16.1) reads every trait of a public one, a mark on it or not, and would
/// put the types its functions name on the Dart surface.
mod way {
    use super::*;

    /// What a pool's receiving calls do their own way.
    pub(crate) trait Receives:
        Family<Name: Send + Sync, Key: Send + Sync> + Send + Sync + Sized
    {
        /// the payment KEM family (ZAP-0054, PQP-0080)
        const FAMILY: u8;
        /// the record types of a signed request that did not land yet and of an owed step, and the record of the dedication list
        const PENDING: u8;
        const OWED: u8;
        const LIST: (u8, &'static str);
        /// whether an index is taken over every request the UA published for the token, not the last one's version alone
        const EVERY_REQUEST: bool;
        /// the spend handle
        type Handle: Send + Sync;
        /// which versions are dedicated, and which this store knows
        type List: Clone + Default + serde::Serialize + serde::de::DeserializeOwned + Send + Sync;
        /// what an issuance reads of the token
        type Token: Send + Sync;

        fn handle(set: &OpenSeed, ua: &W, pair: &Pair) -> Result<Self::Handle, SdkError>;
        fn record(kind: u8, key: String) -> Self::Name;
        /// the key of `n` where it is a record of type `kind`
        fn record_key(n: &Self::Name, kind: u8) -> Option<&str>;
        /// `plain` sealed as a record of type `kind`, under the scope that type has beside `pair`'s
        fn seal_record(
            h: &Self::Handle,
            pair: &Pair,
            kind: u8,
            plain: &[u8],
        ) -> Result<String, SdkError>;
        fn open_record(
            h: &Self::Handle,
            pair: &Pair,
            kind: u8,
            sealed: &str,
        ) -> Result<Zeroizing<Vec<u8>>, SdkError>;
        /// `list` once the versions of `p` are published. `KemDedicationsUnconfirmed`, `KemVersionDedicated`.
        fn publishes(list: Self::List, p: &Publishes<'_>) -> Result<Self::List, SdkError>;
        /// Whether the spend handle may issue a request for `pair` under `version`. `KemDedicationsUnconfirmed`, `KemVersionDedicated`.
        fn may_issue(list: &Self::List, pair: &Pair, version: u64) -> Result<(), SdkError>;
        /// The token as an issuance names it, and the UA's payout keys where a request `offers` them.
        fn token(
            sdk: &Sdk,
            chain: &str,
            ua: W,
            pair: Pair,
            offers: bool,
        ) -> impl Future<Output = Result<Self::Token, SdkError>> + MaybeSend;
        /// The index of the next request under `version`: the caller's `k`, or the next one no request used, `published` the
        /// `(version, k)` of the UA's requests on the registry. `Argument`: a `k` the pool refuses. With `take` it is kept as issued
        /// before it is returned.
        fn index(
            h: &Self::Handle,
            at: &Shelf<'_, Self>,
            published: &[(u64, u32)],
            of: (u64, Option<u32>),
            take: bool,
        ) -> impl Future<Output = Result<u32, SdkError>> + MaybeSend;
        /// The request form of `(version, k)` under the registry's `kemPkHash`. `KemKeyNotOwn`: that hash is not this seed's.
        fn issue(
            h: &Self::Handle,
            t: &Self::Token,
            of: (u64, u32),
            registered: &W,
        ) -> Result<Value, SdkError>;
        /// `key`'s signature of the request record `r` of a version whose registered hash is `registered`.
        fn sign_request(
            h: &Self::Handle,
            t: &Self::Token,
            key: &UaKey,
            r: &PaymentRequestRecord,
            registered: &W,
        ) -> Result<Vec<u8>, SdkError>;
    }
}
pub(crate) use way::Receives;

/// A version of the UA dedicated to a pool: `token` of the chain `chain_uid` receives under `version` alone (ZAP-0087, PQP-0126).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct AnonDedication {
    /// `0x` hex
    pub chain_uid: String,
    pub token: String,
    pub version: u64,
}

/// The notice of payment by UA beside a late dedication (ARCH-POS-0031 "Payment by UA after a late dedication").
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct AnonPaymentNotice {
    /// the version of the token's latest published request, the one payers by UA use; none: no request is published and
    /// payment by UA is unavailable
    pub published: Option<u64>,
    /// a signed request that did not land yet: anyone may land it
    pub pending: bool,
}

/// Whom a deposit pays.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum AnonPayee {
    /// a payment request got off chain: ZAP-0055's or PQP-0092's named fields as JSON text
    Request { request: String },
    /// the latest request the UA published for the token (ZAP-0056 "Paying by UA alone", PQP-0090), `0x` + 64 hex
    Published { ua: String },
}

/// A payee's terms as the person confirms them (ZAP-0075, PQP-0114).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AnonPayeeTerms {
    /// the recipient UA
    pub recipient: String,
    pub kem_version: u64,
    pub kem_pk_hash: String,
    pub k: u32,
    pub a_k: String,
}

/// What one receive call is asked for.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct AnonReceiveRequest {
    /// the open set whose pool keys receive
    pub seed: String,
    /// the UA's own key: it names the UA and signs its registry records
    pub key: KeyRef,
    pub chain: String,
    /// the token, `0x` + 40 hex
    pub token: String,
    /// the payment KEM version (1: the shared one)
    pub version: u64,
    /// the request's index; none: one above every index of the version issued here or used by a scanned note (a PQZ pool's also
    /// above every one the UA published)
    #[serde(default)]
    pub k: Option<u32>,
    /// dedicates `version` to `token`. Each entry is another chain's token the version is dedicated to as well, chosen by the
    /// user (one key on every chain links them; ZAP-0087); empty: this token alone, the only form a PQZ pool takes
    /// (PQP-0126). None: no new dedication
    #[serde(default)]
    pub dedicate: Option<Vec<AnonDedication>>,
    /// a published request that names no key (`kemPkHash` zero): a payment made on it can be undeliverable (ZAP-0054)
    #[serde(default)]
    pub unnamed_key: bool,
    /// a late dedication without the republication of the token's request: payers by UA then keep the old version
    #[serde(default)]
    pub no_republication: bool,
    /// the native payer of the registry writes (no gateway takes them); none: `SubmitPathNone` once one is due
    #[serde(default)]
    pub payer: Option<KeyRef>,
    /// an off-chain request that offers a payout to the UA's PQZ account, amounts hidden: its current keys go with it
    /// (PQP-0092). A PQZ pool's alone: `Argument` on another, and on a published request
    #[serde(default)]
    pub hidden_payout: bool,
}

/// Which call a plan is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum AnonReceiveCall {
    PublishKem,
    Request,
    PublishRequest,
}

/// A step of a receive call, in the order it must land.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum AnonReceiveStep {
    /// the registry's `setPaymentKemKey` of the version
    PublishKem { version: u64, kem_pk_hash: String },
    /// the request given to the payer off chain; nothing sent
    Request { version: u64, k: u32 },
    /// the registry's `setPaymentRequest` under the version; `kem_pk_hash` zero for one that names no key
    PublishRequest {
        version: u64,
        k: u32,
        kem_pk_hash: String,
    },
}

/// What the user confirms before anything is signed or given out (ZAP-0075).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum AnonReceiveTerm {
    /// the version receives for these tokens alone, every pair named
    Dedicated {
        version: u64,
        tokens: Vec<AnonDedication>,
    },
    /// the request names no key: a payment made on it can be undeliverable
    KeyUnnamed,
    /// anyone may land the signed request once it left this wallet
    AnyoneMayLand,
    /// payers by UA use this until a new request lands (ARCH-POS-0031)
    Notice(AnonPaymentNotice),
}

/// A receive call planned and not signed: an opaque value of this process, submitted once.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct AnonReceive {
    family: u8,
    call: AnonReceiveCall,
    req: AnonReceiveRequest,
    group: String,
    steps: Vec<AnonReceiveStep>,
    terms: Vec<AnonReceiveTerm>,
    /// the first step's write with a placeholder for its signature; none: the first step sends nothing
    write: Option<Arc<RegistryWrite>>,
    used: AtomicBool,
}

impl std::fmt::Debug for AnonReceive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnonReceive")
            .field("group", &self.group)
            .field("steps", &self.steps)
            .finish()
    }
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl AnonReceive {
    /// The id its steps' owed record is kept under.
    pub fn group(&self) -> String {
        self.group.clone()
    }
    pub fn call(&self) -> AnonReceiveCall {
        self.call
    }
    /// The steps left, the first the one a submit signs.
    pub fn steps(&self) -> Vec<AnonReceiveStep> {
        self.steps.clone()
    }
    pub fn terms(&self) -> Vec<AnonReceiveTerm> {
        self.terms.clone()
    }
    /// The rows of the registry write the first step sends.
    pub fn review(&self) -> Vec<crate::op::ReviewField> {
        self.write.as_ref().map(|w| w.review()).unwrap_or_default()
    }
}

/// What a submit did.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct AnonReceived {
    /// the operation of the registry write sent
    pub op: Option<String>,
    /// the payment request issued (ZAP-0055's or PQP-0092's named fields as JSON text), for the payer over any channel
    pub request: Option<String>,
    /// the group id its later steps are owed under; none: nothing is left
    pub owed: Option<String>,
}

/// A call whose later steps wait (ZAP-0078's owed-step record).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct AnonOwed {
    pub group: String,
    pub call: AnonReceiveCall,
    pub chain: String,
    pub token: String,
    pub version: u64,
    /// the version whose record the next step waits for
    pub waits_for: u64,
    /// this process holds the user's confirmation: the next step needs no new one
    pub confirmed: bool,
}

/// The owed-step record: the call's named inputs and what its next step waits for. No signature, no built write, no
/// confirmation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Owed {
    call: AnonReceiveCall,
    req: AnonReceiveRequest,
    waits_for: u64,
    /// what the call's last write lands, written before its operation row: a stop between the two leaves the row to say
    /// whether the call is done ([`next`])
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sent: Option<String>,
}

/// A signed request that did not land yet (ZAP-0077): public data, which anyone may land while the token's count is `seq`.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pending {
    pub seq: u32,
    pub version: u64,
    pub k: u32,
    pub kem_pk_hash: String,
    pub a_k: String,
    pub signature: String,
}

crate::text::name_only!(AnonReceived, Pending, AnonPayee, AnonPayeeTerms);

/// What the registry of one chain holds of the UA for this pool at its final block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    pub versions: Versions,
    /// the versions in the order of their publication
    pub order: Vec<u64>,
    /// how many requests the token has, and the `(version, k)` of those read, the last one's at the end
    pub count: u64,
    pub requests: Vec<(u64, u32)>,
}

impl Facts {
    /// The version of the token's last published request.
    pub(crate) fn latest(&self) -> Option<u64> {
        self.requests.last().map(|(v, _)| *v)
    }
}

/// A UA's payment KEM versions of a family, each with its `payKemHash`.
pub(crate) type Versions = BTreeMap<u64, W>;

/// The versions `ua` published in `family`, as the registry `held` that holds it lists them, and their order: keyed by the
/// reader's own UA. `None`: more than `max`, nothing read past the length.
pub(crate) async fn kem_list(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    held: Address,
    (ua, family): (&W, u8),
    max: u64,
) -> Result<Option<(Versions, Vec<u64>)>, ReadError> {
    let of = |slot: u64| map_slot(&be(family.into()), &map_slot(ua, &be(slot)));
    let list = of(PAY_KEM_LIST);
    let n = small(&word(pool, at, held, &list).await?);
    if n > max {
        return Ok(None);
    }
    let data = scaas_ua::keccak256(&list);
    let (mut out, mut order) = (Versions::new(), vec![]);
    for i in 0..n {
        let version = word(pool, at, held, &add(&data, i)).await?;
        let hash = word(pool, at, held, &map_slot(&version, &of(PAY_KEM_HASH))).await?;
        let v = small(&version);
        // a version is a u64, listed once, its key's hash written with it
        if version[..24] != [0; 24] || hash == [0; 32] || out.insert(v, hash).is_some() {
            return Err(malformed(at, "a version list that does not hold together"));
        }
        order.push(v);
    }
    Ok(Some((out, order)))
}

/// The most payment KEM versions of one UA a call reads, `ua-rs`'s bound of a list of known versions.
const VERSIONS_MAX: u64 = 2_048;
/// The most published requests of one token whose indices an issuance reads, the last ones.
// ponytail: a UA that published more for one token takes its next index over the last of these and its own store
const REQUESTS_MAX: u64 = 1_024;

pub(crate) fn list_slot(ua: &W, family: u8, token: &[u8; 20]) -> W {
    let of = map_slot(ua, &be(PAY_REQ));
    map_slot(&pad(token), &map_slot(&be(family.into()), &of))
}

/// The registry's slot of the `kemPkHash` of `ua`'s payment KEM `version` in `family`.
pub(crate) fn kem_hash_slot(ua: &W, family: u8, version: u64) -> W {
    let of = map_slot(&be(family.into()), &map_slot(ua, &be(PAY_KEM_HASH)));
    map_slot(&be(version), &of)
}

/// The member id `key` signs as. `Argument`: a stored external key (a passkey, a secure element), which signs no pool struct.
pub(crate) fn member_id(key: &Key) -> Result<W, SdkError> {
    match key {
        Key::Ua(_, k) => k.ua().ok_or(SdkError::Argument),
        Key::Native(_, k) => {
            let a = k.address().ok_or(SdkError::Argument)?;
            Ok(pad(&addr20(&a.to_ascii_lowercase())?))
        }
        _ => Err(SdkError::Argument),
    }
}

/// An `msig` as its chain's registry holds it at one final block, and what its records there give: what a custody check of
/// either pool rests on.
#[cfg_attr(not(feature = "account"), allow(dead_code))]
pub(crate) struct MsigRead {
    pub first: Vec<u8>,
    pub current: Vec<u8>,
    pub version: u64,
    pub enabled: W,
    /// each current member's kind, id and registered key data (none for a native id)
    pub members: Vec<(u16, W, Vec<u8>)>,
    /// the word of the slot asked ([`kem_hash_slot`])
    pub kem: W,
}

/// The `msig` `ua` at a final block of `chain`, through its node list, with the registry's word `kem` when one is asked.
/// `Argument`: no `msig` of that id there.
#[cfg(feature = "account")]
pub(crate) async fn msig_read(
    sdk: &Sdk,
    chain: &str,
    ua: W,
    kem: Option<W>,
) -> Result<MsigRead, SdkError> {
    crate::account::msig::custody_read(sdk, chain, ua, kem).await
}

#[cfg(not(feature = "account"))]
pub(crate) async fn msig_read(_: &Sdk, _: &str, _: W, _: Option<W>) -> Result<MsigRead, SdkError> {
    Err(SdkError::FeatureMissing)
}

/// `n` as a count a node could mean.
fn small(w: &W) -> u64 {
    u64::try_from(alloy::primitives::U256::from_be_bytes(*w)).unwrap_or(u64::MAX)
}

/// The UA's [`Facts`] on `chain` under the decryption-read rule at the final block: what they decide is which key a payer
/// encrypts to.
pub(crate) async fn facts<F: Receives>(
    sdk: &Sdk,
    chain: &str,
    ua: W,
    token: [u8; 20],
) -> Result<Facts, SdkError> {
    let (chain_profile, _, _) = evm(sdk, chain)?;
    let (reg, pool) = crate::line::bound(sdk, chain)?;
    let p = &pool;
    let got = pool
        .read_at_block(final_block(&chain_profile), PURPOSE, |at| async move {
            let at = &at;
            let (held, _) = held_at(p, at, reg, &ua).await?;
            let of = (&ua, F::FAMILY);
            let Some((versions, order)) = kem_list(p, at, held, of, VERSIONS_MAX).await? else {
                return Ok(None);
            };
            let slot = list_slot(&ua, F::FAMILY, &token);
            let count = small(&word(p, at, held, &slot).await?);
            let mut out = Facts {
                order,
                versions,
                count,
                requests: vec![],
            };
            let first = scaas_ua::keccak256(&slot);
            let back = if F::EVERY_REQUEST { REQUESTS_MAX } else { 1 };
            for i in count.saturating_sub(back)..count {
                let Some(n) = i.checked_mul(4) else {
                    return Ok(None);
                };
                let w = word(p, at, held, &add(&first, n)).await?;
                out.requests.push(request_at(&w));
            }
            Ok(Some(out))
        })
        .await?;
    got.value.ok_or(SdkError::Argument)
}

/// The version and the index a request's first word names: `sig pointer (20) ‖ k (4) ‖ kemVersion (8)`.
fn request_at(w: &W) -> (u64, u32) {
    let v = w.last_chunk().map_or(0, |b| u64::from_be_bytes(*b));
    let k = w.get(20..24).and_then(|b| b.try_into().ok());
    (v, k.map_or(0, u32::from_be_bytes))
}

/// The EVM chains whose registry this wallet uses, by `chainUid`.
fn registries(sdk: &Sdk) -> Vec<(W, String)> {
    let all = sdk.chains.read().unwrap_or_else(PoisonError::into_inner);
    let of = all.iter().map(|c| c.chain_profile.key.clone());
    let keys: Vec<String> = of.collect();
    drop(all);
    keys.into_iter()
        .filter_map(|key| {
            let (p, _, _) = evm(sdk, &key).ok()?;
            p.registry.as_ref()?;
            Some((unhex(&p.chain_uid).ok()?.try_into().ok()?, key))
        })
        .collect()
}

/// The receiver of one call: its open set, its spend handle, its shelves.
pub(crate) struct Me<'a, F: Receives> {
    pub sdk: &'a Arc<Sdk>,
    pub req: &'a AnonReceiveRequest,
    pub signer: Key,
    pub kind: u16,
    set: Arc<OpenSeed>,
    pub ua: W,
    pub pair: Pair,
    pub h: F::Handle,
    /// the UA's items: the dedications, the owed steps
    pub ua_at: Shelf<'a, F>,
    /// the pool's: the issued indices, the pending requests, what a scan keeps
    pub pool_at: Shelf<'a, F>,
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl<'a, F: Receives> Me<'a, F> {
    pub(crate) async fn of(
        sdk: &'a Arc<Sdk>,
        req: &'a AnonReceiveRequest,
    ) -> Result<Me<'a, F>, SdkError> {
        let (chain_profile, _, _) = evm(sdk, &req.chain)?;
        let chain_uid: W = unhex(&chain_profile.chain_uid)?
            .try_into()
            .map_err(|_| SdkError::Argument)?;
        let token = crate::op::addr20(&req.token.to_ascii_lowercase())?;
        let signer = crate::op::key_opened(sdk, &req.key).await?;
        let (ua, kind) = match &signer {
            Key::Ua(_, k) => (k.ua().ok_or(SdkError::Argument)?, k.kind()),
            #[cfg(feature = "zether")]
            Key::Zether(_, z) => (z.ua(), super::ZETHER_KIND),
            Key::External(row, _) => (row.ua, row.kind),
            Key::Native(..) => return Err(SdkError::Argument),
        };
        if GROUPS.contains(&kind) || req.version == 0 {
            return Err(SdkError::Argument);
        }
        let set = open_set(sdk, &req.seed)?;
        let pair = (chain_uid, token);
        let pool = Scope::Pool {
            chain_uid,
            ua,
            token,
        };
        Ok(Me {
            sdk,
            req,
            signer,
            kind,
            ua,
            pair,
            h: F::handle(&set, &ua, &pair)?,
            ua_at: Shelf::of(sdk, &req.seed, &set, &Scope::Ua { ua })?,
            pool_at: Shelf::of(sdk, &req.seed, &set, &pool)?,
            set,
        })
    }

    fn seal<T: serde::Serialize>(&self, kind: u8, v: &T) -> Result<String, SdkError> {
        F::seal_record(&self.h, &self.pair, kind, &json_bytes(v)?)
    }

    fn open<T: serde::de::DeserializeOwned>(&self, kind: u8, sealed: &str) -> Result<T, SdkError> {
        opened::<F, T>(&self.h, &self.pair, kind, sealed)
    }

    pub(crate) async fn list(&self) -> Result<F::List, SdkError> {
        list(&self.ua_at, &self.h, &self.pair).await
    }

    pub(crate) fn kem_pk_hash(&self, version: u64) -> Result<W, SdkError> {
        Ok(self.record(version)?.kem_pk_hash)
    }

    /// The pairs a new dedication names, this token's first.
    fn pairs(&self) -> Result<Option<Vec<Pair>>, SdkError> {
        let Some(others) = &self.req.dedicate else {
            return Ok(None);
        };
        let mut out = vec![self.pair];
        for e in others {
            let uid = unhex(&e.chain_uid)?
                .try_into()
                .map_err(|_| SdkError::Argument)?;
            let p = (uid, crate::op::addr20(&e.token.to_ascii_lowercase())?);
            if e.version != self.req.version || out.contains(&p) {
                return Err(SdkError::Argument);
            }
            out.push(p);
        }
        Ok(Some(out))
    }

    /// The signed requests kept, those the token's `count` passed dropped.
    pub(crate) async fn pending(&self, count: u64) -> Result<Vec<Pending>, SdkError> {
        let mut out = vec![];
        for n in names(&self.pool_at).await? {
            if F::record_key(&n, F::PENDING).is_none() {
                continue;
            }
            let Some(sealed) = get(&self.pool_at, &n).await? else {
                continue;
            };
            let p: Pending = self.open(F::PENDING, &sealed)?;
            match u64::from(p.seq) < count {
                true => remove(&self.pool_at, &n).await?,
                false => out.push(p),
            }
        }
        Ok(out)
    }

    /// The notice of the token as `f` read it, and this wallet's signed requests that may still land: one lands at the count that is
    /// its `seq` and is dead once the count passed it.
    pub(crate) async fn notice(
        &self,
        f: &Facts,
    ) -> Result<(AnonPaymentNotice, Vec<Pending>), SdkError> {
        let pending = self.pending(f.count).await?;
        let notice = AnonPaymentNotice {
            published: f.latest(),
            pending: !pending.is_empty(),
        };
        Ok((notice, pending))
    }

    pub(crate) fn record(&self, version: u64) -> Result<PaymentKemRecord, SdkError> {
        let k = (self.set.wallet).payment_kem_key(self.ua, F::FAMILY, version)?;
        Ok(PaymentKemRecord {
            ua: k.ua(),
            family: k.family(),
            version: k.version(),
            kem_pk: k.kem_pk(),
            kem_pk_hash: k.kem_pk_hash(),
        })
    }
}

fn opened<F: Receives, T: serde::de::DeserializeOwned>(
    h: &F::Handle,
    pair: &Pair,
    kind: u8,
    sealed: &str,
) -> Result<T, SdkError> {
    let plain = F::open_record(h, pair, kind, sealed)?;
    serde_json::from_slice(&plain).map_err(|_| SdkError::VaultFormat)
}

fn list_name<F: Receives>() -> F::Name {
    F::record(F::LIST.0, F::LIST.1.to_owned())
}

/// The dedication list this wallet keeps of the UA whose items `at` holds; none kept: nothing confirmed.
pub(crate) async fn list<F: Receives>(
    at: &Shelf<'_, F>,
    h: &F::Handle,
    pair: &Pair,
) -> Result<F::List, SdkError> {
    match get(at, &list_name::<F>()).await? {
        None => Ok(F::List::default()),
        Some(t) => opened::<F, _>(h, pair, F::LIST.0, &t),
    }
}

/// The kept list changed by `f`, one change at a time: the list as kept.
pub(crate) async fn change<F: Receives>(
    at: &Shelf<'_, F>,
    h: &F::Handle,
    pair: &Pair,
    f: impl Fn(F::List) -> Result<F::List, SdkError>,
) -> Result<F::List, SdkError> {
    replace(at, &list_name::<F>(), |was| {
        let was = was
            .map(|t| opened::<F, _>(h, pair, F::LIST.0, t))
            .transpose()?;
        let next = f(was.unwrap_or_default())?;
        let sealed = F::seal_record(h, pair, F::LIST.0, &json_bytes(&next)?)?;
        Ok((sealed, next))
    })
    .await
}

/// A registry write being sent that publishes payment KEM version 1 of a single key's UA, in its registration or beside it: where no
/// registry this wallet uses lists a version of that UA, the wallet that makes the first one knows them all (PQP-0126, ZAP-0087), so
/// its first request asks for no confirmation. Every other case stays the user's to confirm: a registry not read, a list not written.
pub(crate) async fn publishes_first(sdk: &Arc<Sdk>, entry: &str, ua: W, args: &Value) {
    let group = args
        .pointer("/sig/members")
        .and_then(Value::as_array)
        .is_some_and(|l| !l.is_empty());
    let records: Vec<&Value> = match entry {
        "register" | "registerWebAuthn" => args
            .pointer("/attrs/paymentKems")
            .and_then(Value::as_array)
            .map(|l| l.iter().collect())
            .unwrap_or_default(),
        "setPaymentKemKey" if !group => vec![args],
        _ => return,
    };
    #[cfg(feature = "zether-anon")]
    {
        _ = first::<super::pool_store::Zether>(sdk, ua, &records).await;
    }
    #[cfg(feature = "pqz")]
    {
        _ = first::<super::pqz_pool::records::Pqz>(sdk, ua, &records).await;
    }
}

/// [`publishes_first`] for one pool.
async fn first<F: Receives>(sdk: &Arc<Sdk>, ua: W, records: &[&Value]) -> Result<(), SdkError> {
    let is = |r: &Value, name: &str, n: u64| match r.get(name) {
        Some(Value::String(s)) => s.parse() == Ok(n),
        Some(v) => v.as_u64() == Some(n),
        None => false,
    };
    let ours = |r: &&&Value| is(r, "family", F::FAMILY.into()) && is(r, "version", 1);
    let Some(kem) = records.iter().find(ours).and_then(|r| r.get("kem")) else {
        return Ok(());
    };
    // the open set whose key it is: another's registration is not this wallet's to know
    let mut sets: Vec<(String, Arc<OpenSeed>)> = {
        let open = sdk.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.iter().map(|(id, s)| (id.clone(), s.clone())).collect()
    };
    {
        let hidden = sdk.hidden.lock().unwrap_or_else(PoisonError::into_inner);
        sets.extend(hidden.iter().map(|(id, (_, s))| (id.clone(), s.clone())));
    }
    let its = |set: &OpenSeed| -> Result<bool, SdkError> {
        let pk = set.wallet.payment_kem_key(ua, F::FAMILY, 1)?.kem_pk();
        let of = |name: &str| {
            let v = kem.get(name).and_then(Value::as_str);
            v.and_then(|s| unhex(s).ok()).unwrap_or_default()
        };
        let scheme = kem.get("scheme").and_then(Value::as_u64);
        Ok(scheme == pk.first().map(|b| u64::from(*b))
            && pk.get(1..) == Some(&[of("mlkemEk"), of("x25519")].concat()[..]))
    };
    let mut own = vec![];
    for (id, set) in sets {
        if its(&set)? {
            own.push((id, set));
        }
    }
    if own.is_empty() {
        return Ok(());
    }
    // the versions of the UA alone are asked for: the token is none
    for (_, chain) in registries(sdk) {
        if !facts::<F>(sdk, &chain, ua, [0; 20])
            .await?
            .versions
            .is_empty()
        {
            return Ok(());
        }
    }
    let p = Publishes {
        version: 1,
        pairs: None,
        listed: false,
        any: false,
        orders: &BTreeMap::new(),
        v1_missing: true,
    };
    let pair = ([0; 32], [0; 20]);
    for (id, set) in own {
        let at = Shelf::<F>::of(sdk, &id, &set, &Scope::Ua { ua })?;
        let h = F::handle(&set, &ua, &pair)?;
        change(&at, &h, &pair, |l| F::publishes(l, &p)).await?;
    }
    Ok(())
}

pub(crate) fn owed_name<F: Receives>(group: &str) -> F::Name {
    F::record(F::OWED, format!("owed-{group}"))
}

/// Everything a call decides from the store and the registries, before anything is signed.
struct Plan<F: Receives> {
    steps: Vec<AnonReceiveStep>,
    terms: Vec<AnonReceiveTerm>,
    facts: Facts,
    /// whether a registry the wallet uses lists the version; the pairs it is dedicated to by this call
    listed: bool,
    any: bool,
    /// the versions of the registries read, in the order of their publication
    orders: BTreeMap<W, Vec<u64>>,
    /// where the plan issues a request
    token: Option<F::Token>,
}

/// The versions this call publishes, applied to the kept list.
fn publishes<F: Receives>(
    list: F::List,
    me: &Me<'_, F>,
    (listed, any, orders): (bool, bool, &BTreeMap<W, Vec<u64>>),
    v1_missing: bool,
) -> Result<F::List, SdkError> {
    let p = Publishes {
        version: me.req.version,
        pairs: me.pairs()?,
        listed,
        any,
        orders,
        v1_missing,
    };
    F::publishes(list, &p)
}

async fn plan<F: Receives>(call: AnonReceiveCall, me: &Me<'_, F>) -> Result<Plan<F>, SdkError> {
    use AnonReceiveCall as C;
    let (req, version) = (me.req, me.req.version);
    let (ua, (uid, token)) = (me.ua, me.pair);
    if req.hidden_payout && call != C::Request {
        return Err(SdkError::Argument);
    }
    let facts_here = facts::<F>(me.sdk, &req.chain, ua, token).await?;
    let has = |v: u64| facts_here.versions.contains_key(&v);
    let v1_missing = !has(1);
    let missing = version != 1 && !has(version);
    let (mut listed, mut any) = (has(version), !facts_here.versions.is_empty());
    // a version's key is one on every chain: what publishes or dedicates one looks at every registry the wallet uses
    let mut orders = BTreeMap::from([(uid, facts_here.order.clone())]);
    if v1_missing || missing || req.dedicate.is_some() {
        let mut others = vec![];
        for (other, chain) in registries(me.sdk) {
            if other != uid {
                let f = facts::<F>(me.sdk, &chain, ua, token).await?;
                orders.insert(other, f.order.clone());
                others.push(f);
            }
        }
        listed |= others.iter().any(|f| f.versions.contains_key(&version));
        any |= others.iter().any(|f| !f.versions.is_empty());
    }
    let list = publishes(me.list().await?, me, (listed, any, &orders), v1_missing)?;
    let own = |v: u64| me.kem_pk_hash(v);
    // the record a request is issued under is this seed's own (ZAP-0053)
    if let Some(hash) = facts_here.versions.get(&version) {
        if own(version)? != *hash {
            return Err(SdkError::KemKeyNotOwn);
        }
    }
    let mut steps = vec![];
    for (v, due) in [(1, v1_missing), (version, missing)] {
        if due {
            steps.push(AnonReceiveStep::PublishKem {
                version: v,
                kem_pk_hash: hex(&own(v)?),
            });
        }
    }
    let (notice, pending) = me.notice(&facts_here).await?;
    let mut terms = vec![];
    if let Some(pairs) = me.pairs()? {
        let tokens = pairs.into_iter().map(|(uid, t)| AnonDedication {
            chain_uid: hex(&uid),
            token: hex(&t),
            version,
        });
        terms.push(AnonReceiveTerm::Dedicated {
            version,
            tokens: tokens.collect(),
        });
        terms.push(AnonReceiveTerm::Notice(notice.clone()));
    }
    // a late dedication republishes the token's request under its version, once
    let stale = notice.published.is_some_and(|v| v != version)
        || pending.iter().any(|p| p.version != version);
    let republish = call == C::PublishKem && req.dedicate.is_some() && stale;
    let publish = call == C::PublishRequest || (republish && !req.no_republication);
    let mut issued = None;
    if call == C::Request || publish {
        F::may_issue(&list, &me.pair, version)?;
        let t = F::token(me.sdk, &req.chain, ua, me.pair, req.hidden_payout);
        issued = Some(t.await?);
        let of = (version, req.k);
        let k = F::index(&me.h, &me.pool_at, &facts_here.requests, of, false).await?;
        steps.push(match publish {
            false => AnonReceiveStep::Request { version, k },
            true => AnonReceiveStep::PublishRequest {
                version,
                k,
                kem_pk_hash: match req.unnamed_key {
                    true => hex(&[0; 32]),
                    false => hex(&own(version)?),
                },
            },
        });
        if publish {
            terms.push(AnonReceiveTerm::AnyoneMayLand);
        }
        if publish && req.unnamed_key {
            terms.push(AnonReceiveTerm::KeyUnnamed);
        }
    }
    // a write of the first step that may still land is not signed twice
    let first = match steps.first() {
        Some(AnonReceiveStep::PublishKem { version, .. }) => {
            Some(Landed::PaymentKem(F::FAMILY, *version))
        }
        Some(AnonReceiveStep::PublishRequest { .. }) => {
            let seq = u32::try_from(facts_here.count).map_err(|_| SdkError::Argument)?;
            Some(Landed::PaymentRequest(F::FAMILY, token, seq, [0; 32]))
        }
        _ => None,
    };
    if let Some(l) = first {
        if in_flight(me.sdk, &req.chain, &ua, l).await?.is_some() {
            return Err(SdkError::PreparedStale);
        }
    }
    Ok(Plan {
        steps,
        terms,
        facts: facts_here,
        listed,
        any,
        orders,
        token: issued,
    })
}

/// The registry write of `step`, signed by the UA's key when `sign`, else with a blank in the signature's place. The
/// request's form is `ua-rs`'s own (its `a_k` from the seed).
async fn write_of<F: Receives>(
    me: &Me<'_, F>,
    p: &Plan<F>,
    step: &AnonReceiveStep,
    sign: bool,
) -> Result<(Arc<RegistryWrite>, Option<Pending>), SdkError> {
    let payer = me.req.payer.as_ref().ok_or(SdkError::SubmitPathNone)?;
    let (ua, blank) = (me.ua, standalone::blank(me.kind)?);
    let (entry, args, landed, kept) = match step {
        AnonReceiveStep::PublishKem { version, .. } => {
            let r = me.record(*version)?;
            let sig = match sign {
                true => {
                    let s = standalone::sign_kem(me.sdk, &me.signer, &me.req.seed, &r).await?;
                    hex(&s)
                }
                false => blank,
            };
            let l = Landed::PaymentKem(F::FAMILY, *version);
            ("setPaymentKemKey", standalone::kem_args(&r, &sig)?, l, None)
        }
        AnonReceiveStep::PublishRequest {
            version,
            k,
            kem_pk_hash,
        } => {
            let hash = (p.facts.versions.get(version)).copied();
            let hash = match (hash, sign) {
                (Some(h), _) => h,
                (None, true) => return Err(SdkError::Internal),
                (None, false) => me.kem_pk_hash(*version)?,
            };
            let token = p.token.as_ref().ok_or(SdkError::Internal)?;
            let form = F::issue(&me.h, token, (*version, *k), &hash)?;
            let a_k = form.get("aK").and_then(Value::as_str);
            let a_k = a_k.ok_or(SdkError::Internal)?.to_owned();
            let seq = u32::try_from(p.facts.count).map_err(|_| SdkError::Argument)?;
            let record = PaymentRequestRecord {
                ua,
                family: F::FAMILY,
                chain_uid: me.pair.0,
                token: me.pair.1,
                seq,
                kem_version: *version,
                kem_pk_hash: unhex(kem_pk_hash)?
                    .try_into()
                    .map_err(|_| SdkError::Internal)?,
                k: *k,
                a_k: unhex(&a_k)?,
            };
            let sig = match sign {
                true => hex(&sign_request(me, token, &record, &hash).await?),
                false => blank,
            };
            let args = json!({"ua": hex(&ua), "family": F::FAMILY, "chainUid": hex(&record.chain_uid),
                "token": hex(&record.token), "seq": seq, "kemVersion": version.to_string(),
                "kemPkHash": kem_pk_hash, "k": k, "aK": a_k, "sig": standalone::sig_of(&sig)});
            let kept = Pending {
                seq,
                version: *version,
                k: *k,
                kem_pk_hash: kem_pk_hash.clone(),
                a_k,
                signature: sig,
            };
            let own = request_hash(*version, &record.kem_pk_hash, *k, &record.a_k);
            let l = Landed::PaymentRequest(F::FAMILY, record.token, seq, own);
            ("setPaymentRequest", args, l, Some(kept))
        }
        AnonReceiveStep::Request { .. } => return Err(SdkError::Internal),
    };
    let of = (ua, me.kind);
    let w = standalone::held(me.sdk, &me.req.chain, entry, of, &args, payer, landed).await?;
    Ok((w, kept))
}

/// The UA's signature of the request record `r`: a seed's key by `ua-rs`'s checked call, a stored key row's by its device
/// over the record's digest. A Zether UA's key has no such call in `ua-rs`: `Argument`.
async fn sign_request<F: Receives>(
    me: &Me<'_, F>,
    t: &F::Token,
    r: &PaymentRequestRecord,
    registered: &W,
) -> Result<Vec<u8>, SdkError> {
    match &me.signer {
        Key::Ua(_, k) => F::sign_request(&me.h, t, k, r, registered),
        Key::External(row, _) => {
            let d = r.digest().map_err(|_| SdkError::Argument)?;
            standalone::external(me.sdk, row, d).await
        }
        _ => Err(SdkError::Argument),
    }
}

/// The plan of `call` as the user is shown it. `SubmitPathNone`: a registry write is due and `req` names no payer.
pub(crate) async fn prepare<F: Receives>(
    sdk: &Arc<Sdk>,
    call: AnonReceiveCall,
    req: &AnonReceiveRequest,
    group: String,
) -> Result<Arc<AnonReceive>, SdkError> {
    let me = Me::<F>::of(sdk, req).await?;
    let p = plan(call, &me).await?;
    let sends = |s: &&AnonReceiveStep| !matches!(s, AnonReceiveStep::Request { .. });
    if p.steps.iter().any(|s| sends(&s)) && req.payer.is_none() {
        return Err(SdkError::SubmitPathNone);
    }
    let write = match p.steps.first().filter(sends) {
        Some(s) => Some(write_of(&me, &p, s, false).await?.0),
        None => None,
    };
    Ok(Arc::new(AnonReceive {
        family: F::FAMILY,
        call,
        req: req.clone(),
        group,
        steps: p.steps,
        terms: p.terms,
        write,
        used: AtomicBool::new(false),
    }))
}

pub(crate) fn confirmed(sdk: &Sdk) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
    let g: &Mutex<_> = &sdk.receives;
    g.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Signs and sends the first step of `r` once the user confirmed `terms`, all of them as shown (`ConfirmationMissing`).
/// Every check runs again first (`PreparedUnknown`: the steps are no longer those shown, or `r` was submitted before).
pub(crate) async fn submit<F: Receives>(
    sdk: &Arc<Sdk>,
    r: &AnonReceive,
    quote: Option<SubmitQuote>,
    terms: &[AnonReceiveTerm],
) -> Result<AnonReceived, SdkError> {
    if r.family != F::FAMILY {
        return Err(SdkError::PreparedUnknown);
    }
    if terms != r.terms {
        return Err(SdkError::ConfirmationMissing);
    }
    let me = Me::<F>::of(sdk, &r.req).await?;
    let p = plan(r.call, &me).await?;
    if p.steps != r.steps || p.terms != r.terms || r.used.swap(true, Ordering::AcqRel) {
        return Err(SdkError::PreparedUnknown);
    }
    let mut out = AnonReceived {
        op: None,
        request: None,
        owed: None,
    };
    let owed_at = owed_name::<F>(&r.group);
    let Some(step) = p.steps.first() else {
        // nothing left to do (the version is there already): the dedication is what the call keeps
        keep_versions(&me, &p).await?;
        remove(&me.ua_at, &owed_at).await?;
        return Ok(out);
    };
    if let AnonReceiveStep::Request { version, k } = step {
        let hash = p.facts.versions.get(version).ok_or(SdkError::Internal)?;
        let token = p.token.as_ref().ok_or(SdkError::Internal)?;
        let form = F::issue(&me.h, token, (*version, *k), hash)?;
        take(&me, &p, (*version, *k)).await?;
        remove(&me.ua_at, &owed_at).await?;
        out.request = Some(form.to_string());
        return Ok(out);
    }
    let quote = quote.ok_or(SdkError::Argument)?;
    let (w, kept) = write_of(&me, &p, step, true).await?;
    keep_versions(&me, &p).await?;
    let mut pending = None;
    if let (Some(kept), AnonReceiveStep::PublishRequest { version, k, .. }) = (kept, step) {
        take(&me, &p, (*version, *k)).await?;
        let name = F::record(F::PENDING, format!("request-{}", kept.seq));
        put(&me.pool_at, &name, &me.seal(F::PENDING, &kept)?).await?;
        pending = Some(name);
    }
    if let (AnonReceiveStep::PublishKem { version, .. }, true) = (step, p.steps.len() > 1) {
        let o = Owed {
            call: r.call,
            req: r.req.clone(),
            waits_for: *version,
            sent: None,
        };
        put(&me.ua_at, &owed_at, &me.seal(F::OWED, &o)?).await?;
        confirmed(sdk).insert(r.group.clone());
        out.owed = Some(r.group.clone());
    } else if let Some(t) = get(&me.ua_at, &owed_at).await? {
        let o = Owed {
            sent: Some(w.landed.name()),
            ..me.open(F::OWED, &t)?
        };
        put(&me.ua_at, &owed_at, &me.seal(F::OWED, &o)?).await?;
    }
    match sdk.account().submit_registry_write(w, quote).await {
        Ok(op) => {
            if out.owed.is_none() {
                remove(&me.ua_at, &owed_at).await?;
            }
            out.op = Some(op);
            Ok(out)
        }
        // no row was made: nothing waits, and the signed request never left
        Err(e) => {
            remove(&me.ua_at, &owed_at).await?;
            if let Some(n) = pending {
                remove(&me.pool_at, &n).await?;
            }
            Err(e)
        }
    }
}

/// The index `(version, k)` of the plan `p`, kept as issued.
async fn take<F: Receives>(
    me: &Me<'_, F>,
    p: &Plan<F>,
    (version, k): (u64, u32),
) -> Result<(), SdkError> {
    let of = (version, Some(k));
    F::index(&me.h, &me.pool_at, &p.facts.requests, of, true)
        .await
        .map(|_| ())
}

/// The versions this call publishes and their dedications into the sealed list, before the write leaves.
async fn keep_versions<F: Receives>(me: &Me<'_, F>, p: &Plan<F>) -> Result<(), SdkError> {
    let v1 = !p.facts.versions.contains_key(&1);
    change(&me.ua_at, &me.h, &me.pair, |l| {
        publishes(l, me, (p.listed, p.any, &p.orders), v1)
    })
    .await
    .map(|_| ())
}

/// The owed records of `req`'s UA.
async fn owed<F: Receives>(me: &Me<'_, F>) -> Result<Vec<(String, Owed)>, SdkError> {
    let mut out = vec![];
    for n in names(&me.ua_at).await? {
        let Some(group) = F::record_key(&n, F::OWED).and_then(|k| k.strip_prefix("owed-")) else {
            continue;
        };
        if let Some(t) = get(&me.ua_at, &n).await? {
            out.push((group.to_owned(), me.open(F::OWED, &t)?));
        }
    }
    Ok(out)
}

/// The next step of the owed call `group`, planned again. `None`: the record it waits for is not final yet, or its write
/// ended without it (the owed record is then deleted and the call is made again). A step that fails a check is refused by
/// name and its record deleted; a failed read leaves it.
pub(crate) async fn next<F: Receives>(
    sdk: &Arc<Sdk>,
    at: &AnonReceiveRequest,
    group: &str,
) -> Result<Option<Arc<AnonReceive>>, SdkError> {
    let me = Me::<F>::of(sdk, at).await?;
    let sealed = get(&me.ua_at, &owed_name::<F>(group)).await?;
    let o: Owed = me.open(F::OWED, &sealed.ok_or(SdkError::Argument)?)?;
    // the last write's own row, landed or able to land: the call is done, nothing is offered again
    if let Some(name) = &o.sent {
        // the name alone is shared by every UA's and chain's write of that version
        let (rows, ua) = (crate::op::state::rows(sdk).await?, hex(&me.ua));
        let own =
            |r: &crate::op::state::Row| r.batch == *name && r.from == ua && r.chain == o.req.chain;
        for r in rows.into_iter().filter(own) {
            let st = sdk.op().state(r.op).await?;
            if !st.is_terminal() || matches!(st, crate::op::OpState::Landed { .. }) {
                remove(&me.ua_at, &owed_name::<F>(group)).await?;
                return Ok(None);
            }
        }
    }
    let here = facts::<F>(sdk, &o.req.chain, me.ua, me.pair.1).await?;
    if !here.versions.contains_key(&o.waits_for) {
        let l = Landed::PaymentKem(F::FAMILY, o.waits_for);
        let alive = in_flight(sdk, &o.req.chain, &me.ua, l).await?;
        if alive.is_none() {
            remove(&me.ua_at, &owed_name::<F>(group)).await?;
        }
        return Ok(None);
    }
    match prepare::<F>(sdk, o.call, &o.req, group.to_owned()).await {
        Ok(r) => Ok(Some(r)),
        Err(e) => {
            if refused(&e) {
                remove(&me.ua_at, &owed_name::<F>(group)).await?;
            }
            Err(e)
        }
    }
}

/// The operation of this wallet that writes `l` of `ua` on `chain` (a request at its place, whichever) and may still land.
async fn in_flight(
    sdk: &Arc<Sdk>,
    chain: &str,
    ua: &W,
    l: Landed,
) -> Result<Option<String>, SdkError> {
    let ua = hex(ua);
    let same = |b: &str| match (Landed::parse(b), l) {
        (Some(Landed::PaymentRequest(f, t, n, _)), Landed::PaymentRequest(g, u, m, _)) => {
            (f, t, n) == (g, u, m)
        }
        (of, l) => of == Some(l),
    };
    let mut alive = None;
    for r in crate::op::state::rows(sdk).await? {
        if same(&r.batch) && r.from == ua && r.chain == chain {
            let live = !sdk.op().state(r.op.clone()).await?.is_terminal();
            alive = live.then_some(r.op).or(alive);
        }
    }
    Ok(alive)
}

/// A check of ZAP-0077's row refused the step, not a read, a lock or the store.
fn refused(e: &SdkError) -> bool {
    matches!(
        e,
        SdkError::KemKeyNotOwn
            | SdkError::KemVersionDedicated
            | SdkError::KemDedicationsUnconfirmed
            | SdkError::PayoutBundleNotCurrent
            | SdkError::Argument
            | SdkError::SubmitPathNone
    )
}

pub(crate) fn group_id() -> Result<String, SdkError> {
    crate::vault::uuid4()
}

/// The words and the pointer code [`published_request_step`] takes, read at one block, each noted as it is read.
struct Reads<'a> {
    pool: &'a EvmPool,
    at: &'a ReadAt<B256>,
    held: Address,
    words: Vec<(W, W)>,
    code: Vec<([u8; 20], Vec<u8>)>,
}

impl Reads<'_> {
    fn full(&self) -> ReadError {
        malformed(self.at, "a published request past its read bounds")
    }
    async fn word(&mut self, slot: W) -> Result<W, ReadError> {
        if let Some((_, w)) = self.words.iter().find(|(s, _)| *s == slot) {
            return Ok(*w);
        }
        if self.words.len() >= PUB_WORDS_MAX {
            return Err(self.full());
        }
        let w = word(self.pool, self.at, self.held, &slot).await?;
        self.words.push((slot, w));
        Ok(w)
    }
    async fn code(&mut self, ptr: [u8; 20]) -> Result<Vec<u8>, ReadError> {
        if ptr == [0; 20] {
            return Ok(vec![]);
        }
        if let Some((_, c)) = self.code.iter().find(|(p, _)| *p == ptr) {
            return Ok(c.clone());
        }
        if self.code.len() >= PUB_CODE_MAX {
            return Err(self.full());
        }
        let c = code_within(self.pool, self.at, Address::from(ptr), PUB_CODE_LEN_MAX).await?;
        self.code.push((ptr, c.clone()));
        Ok(c)
    }
    /// The pointer list at `slot`, its length held to `max` before any piece is read; past it the check refuses.
    async fn list(&mut self, slot: W, max: u64) -> Result<Vec<u8>, ReadError> {
        let n = small(&self.word(slot).await?);
        let mut out = vec![];
        if n > max {
            return Ok(out);
        }
        let base = scaas_ua::keccak256(&slot);
        for i in 0..n {
            let p = self.word(add(&base, i)).await?;
            let c = self.code(last20(&p)).await?;
            out.extend_from_slice(c.get(1..).unwrap_or(&[]));
        }
        Ok(out)
    }
}

fn last20(w: &W) -> [u8; 20] {
    w.last_chunk::<20>().copied().unwrap_or_default()
}

/// The pieces a payment KEM record takes at most: 67 for an `msig`, one else (`ua-rs`'s bound, which it applies again).
const PIECES_MSIG: u64 = 67;
const MSIG: u16 = 0x0120;
/// A payment KEM key (ZAP-0055): its scheme byte, ML-KEM-1024's and X25519's keys.
const KEM_PK: usize = 1_601;

/// What a published request's check reads of `payee` (ZAP-0056 "Paying by UA alone"), at one block: its registration, the
/// request `seq`, its version's record; for an `msig` its structures down to the first. `None`: no request is published.
/// Nothing of it says whether it holds: that is `ua-rs`'s.
async fn published_reads(
    family: u8,
    pool: &EvmPool,
    at: &ReadAt<B256>,
    reg: Address,
    payee: &W,
    token: &[u8; 20],
) -> Result<Option<Published>, ReadError> {
    let (held, _) = held_at(pool, at, reg, payee).await?;
    let mut r = Reads {
        pool,
        at,
        held,
        words: vec![],
        code: vec![],
    };
    let list = list_slot(payee, family, token);
    let count = small(&r.word(list).await?);
    let Some(seq) = count.checked_sub(1).and_then(|n| u32::try_from(n).ok()) else {
        return Ok(None);
    };
    let record = r.word(map_slot(payee, &be(0))).await?;
    let kind = u16::from_be_bytes([record[30], record[31]]);
    let key_ptr: [u8; 20] = record[5..25].try_into().unwrap_or_default();
    r.list(map_slot(payee, &be(6)), PUB_CODE_MAX as u64).await?;
    let blob = r.code(key_ptr).await?;
    let e = add(&scaas_ua::keccak256(&list), 4 * u64::from(seq));
    let w0 = r.word(e).await?;
    r.word(add(&e, 1)).await?;
    // `aK` in two words but for family 1, whose record has one
    if family != 1 {
        r.word(add(&e, 2)).await?;
    }
    r.word(add(&e, 3)).await?;
    r.code(w0[..20].try_into().unwrap_or_default()).await?;
    let version = w0.last_chunk::<8>().map_or(0, |b| u64::from_be_bytes(*b));
    let kem = |slot: u64| {
        let of = map_slot(&be(family.into()), &map_slot(payee, &be(slot)));
        map_slot(&be(version), &of)
    };
    r.word(kem(PAY_KEM_HASH)).await?;
    let max = if kind == MSIG { PIECES_MSIG } else { 1 };
    let kem_record = r.list(kem(PAY_KEM), max).await?;
    if kind == MSIG {
        r.word(map_slot(payee, &be(15))).await?;
        // ponytail: every structure back to the first, within one call's bounds; `ua-rs`'s resumable step takes a longer
        // chain, and a member that is an `msig` itself, once a payee has one
        let mut next = blob;
        let mut seen = vec![key_ptr];
        while let Some(prev) = next.last_chunk::<20>().filter(|p| **p != [0; 20]) {
            // no write makes a structure its own ancestor: a node's answer alone does
            if seen.contains(prev) {
                return Err(malformed(at, "a cycle of msig structures"));
            }
            seen.push(*prev);
            next = r.code(*prev).await?;
        }
        let members = r.list(map_slot(payee, &be(6)), PUB_CODE_MAX as u64).await?;
        for id in member_ids(&members) {
            let rec = r.word(map_slot(&id, &be(0))).await?;
            r.list(map_slot(&id, &be(6)), PUB_CODE_MAX as u64).await?;
            r.code(rec[5..25].try_into().unwrap_or_default()).await?;
        }
    }
    Ok(Some(Published {
        seq,
        kem_pk: kem_record.into_iter().take(KEM_PK).collect(),
        words: r.words,
        code: r.code,
    }))
}

/// The member ids of an `msig`'s registration blob `abi.encode(bytes structure, bytes)`: `threshold, count`, then
/// `kind (2) ‖ id (32) ‖ weight (2)` each.
fn member_ids(blob: &[u8]) -> Vec<W> {
    let at = |o: usize| {
        let w: W = blob.get(o..o.checked_add(32)?)?.try_into().ok()?;
        usize::try_from(small(&w)).ok()
    };
    let d = at(0).and_then(|o| {
        let s = o.checked_add(32)?;
        blob.get(s..s.checked_add(at(o)?)?)
    });
    let slots = d.and_then(|d| d.get(4..)).unwrap_or(&[]);
    slots
        .as_chunks::<36>()
        .0
        .iter()
        .filter_map(|m| m.get(2..34)?.try_into().ok())
        .collect()
}

/// What [`published`] read of a payee's latest request, for `ua-rs`'s check of it.
#[derive(Clone, PartialEq)]
pub(crate) struct Published {
    pub seq: u32,
    /// the head of the version's record: held to the verified request's hash before it is used
    pub kem_pk: Vec<u8>,
    words: Vec<(W, W)>,
    code: Vec<([u8; 20], Vec<u8>)>,
}

/// `payee`'s latest published request of `family` for `token` on `chain` as the registry holds it, the chain's word, and the
/// fields a check of it takes. With three nodes or more the whole read is one strict majority's at one block, for every payee;
/// an `msig` payee needs it. `AnonRequestNone`: none is published.
pub(crate) async fn published(
    sdk: &Sdk,
    chain: &str,
    family: u8,
    payee: W,
    token: [u8; 20],
) -> Result<(W, Published, Value), SdkError> {
    let (chain_profile, _, _) = evm(sdk, chain)?;
    let uid: W = unhex(&chain_profile.chain_uid)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    let (reg, pool) = crate::line::bound(sdk, chain)?;
    let agreed = pool.pool().len() >= 3;
    let p = &pool;
    let read =
        |at: ReadAt<_>| async move { published_reads(family, p, &at, reg, &payee, &token).await };
    let block = final_block(&chain_profile);
    let got = match agreed {
        true => pool.read_at_block_agreed(block, PURPOSE, read).await?,
        false => pool.read_at_block(block, PURPOSE, read).await?,
    };
    let r = got.value.ok_or(SdkError::AnonRequestNone)?;
    let words: Vec<_> = r.words.iter().map(|(s, w)| [hex(s), hex(w)]).collect();
    let code: Vec<_> = r.code.iter().map(|(a, c)| [hex(a), hex(c)]).collect();
    let body =
        json!({"words": words, "code": code, "payee": hex(&payee), "seq": r.seq, "agreed": agreed});
    Ok((uid, r, body))
}

/// The versions of `ua` on every registry the wallet uses, each in the order of its publication.
pub(crate) async fn listed<F: Receives>(
    sdk: &Sdk,
    ua: W,
    token: [u8; 20],
) -> Result<BTreeMap<W, Vec<u64>>, SdkError> {
    let mut out = BTreeMap::new();
    for (uid, chain) in registries(sdk) {
        out.insert(uid, facts::<F>(sdk, &chain, ua, token).await?.order);
    }
    Ok(out)
}

/// The quote of the registry write `plan`'s first step sends; `None`: the step sends nothing.
pub(crate) async fn quote(
    sdk: &Arc<Sdk>,
    plan: &AnonReceive,
) -> Result<Option<SubmitQuote>, SdkError> {
    match &plan.write {
        Some(w) => sdk.account().quote_registry_write(w.clone()).await,
        None => Ok(None),
    }
}

/// The calls of `req`'s UA whose later steps wait; reads nothing from the chain.
pub(crate) async fn owes<F: Receives>(
    sdk: &Arc<Sdk>,
    req: &AnonReceiveRequest,
) -> Result<Vec<AnonOwed>, SdkError> {
    let all = owed(&Me::<F>::of(sdk, req).await?).await?;
    let held = confirmed(sdk).clone();
    let of = |(group, o): (String, Owed)| AnonOwed {
        confirmed: held.contains(&group),
        group,
        call: o.call,
        chain: o.req.chain,
        token: o.req.token,
        version: o.req.version,
        waits_for: o.waits_for,
    };
    Ok(all.into_iter().map(of).collect())
}

/// The next step of the owed call `group` signed and sent on the confirmation this process holds from the call's own submit.
/// `ConfirmationMissing`: it holds none.
pub(crate) async fn resume<F: Receives>(
    sdk: &Arc<Sdk>,
    req: &AnonReceiveRequest,
    group: &str,
) -> Result<Option<AnonReceived>, SdkError> {
    if !confirmed(sdk).contains(group) {
        return Err(SdkError::ConfirmationMissing);
    }
    let Some(plan) = next::<F>(sdk, req, group).await? else {
        return Ok(None);
    };
    let q = quote(sdk, &plan).await?;
    submit::<F>(sdk, &plan, q, &plan.terms).await.map(Some)
}
