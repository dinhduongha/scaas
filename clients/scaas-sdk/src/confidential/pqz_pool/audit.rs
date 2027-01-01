// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pqz_anon_audit_scan`, `pqz_anon_audit_export` and `pqz_anon_audit_import` (PQZ anonymity L4 Task 33; PQP-0036, PQP-0116's
//! auditor row): the token's auditor reads the pool with its own PQZ keys.
//!
//! ```text
//! 1  pages      a scan's own read, whole and ordered, the same requests as any wallet's; its place is kept
//! 2  entries    the epoch word of each hidden deposit whose entry names this auditor, in their order
//! 3  history    OFFCHAIN alone: the transaction of each landed link of this auditor whose evidence is not kept
//! 4  the key    no request from here on; a record it does not read says why, never a zero
//! 5  evidence   what a link was verified with, kept sealed
//! ```
//!
//! A token's own key without the opening is derived only on the caller's word that the auditor accepts its exposure (CTR-PQZ-0037);
//! without it such a token is refused whole, on its configuration (step 1). An `msig`'s keys are the ones its wallet holds, never a
//! derived one (MOK-0014).
//! On an `OFFCHAIN` token the key is used only after `scaas-ua` verified a proof of the link over words of the current state; the landed
//! one is known by the hash its record keeps (PFS-0031). The
//! caller hands its key alone, no pool handle: what is kept is sealed under the same UA's own pool scope. UNAUDITED.
use super::door::{bytes, free, set, Handle, Tier, W};
use super::kept::Kept;
use super::lines::Words;
use super::pages::{
    blob_versions, link_slot, paid_to, seconded, spend_slot, step_a, token_json, Digest, Facts,
    KeyAt, Reader, Spend, State, HIDDEN, LANDED, RUN,
};
use super::records::{keep, kept, Kind, Name};
use super::scan::{word32, On, PqzAnonScanRequest, Read as Scanned};
use super::tax::{spend_event, SpendEvent};
use crate::confidential::pool_shelf::{digits, names, remove};
use crate::confidential::pqz::{call, field, holder, holder_ua, ns};
use crate::confidential::pqz_audit::{
    taxed_parts, LegRead, PqzAuditLeg, PqzAuditPaid, PqzAuditTax, TaxKey, TaxedRead, EXPOSURE,
};
use crate::confidential::words::{be, map_slot, pad, word, PURPOSE};
use crate::line::{each, malformed, read_one, view_at};
use crate::op::{addr20, evm, final_block, KeyRef, MsigSlot};
use crate::tax::invoice::InvoiceReference;
use crate::text::hex;
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, Bytes, B256};
use alloy::rpc::types::Filter;
use alloy::sol_types::{SolCall, SolEvent};
use scaas_rpc::evm::{EvmPool, LOG_RANGE_MAX};
use scaas_rpc::pool::BlockChoice;
use scaas_ua::facade::pqz::{AcceptTokenKeyExposure, PqzKey, PqzTokenKey, SecondAt, SecondKey};
use scaas_ua::facade::pqz_pool::{
    pqz_key_hash, pqz_pool_link_statement, pqz_pool_token_link_read, pqz_pool_token_link_statement,
    PqzPoolHandles, PqzPoolRecordScope,
};
use scaas_ua::pqz3k::{
    AuditorKeys, GroupRecord, LandingAuditor, LegKeys, PqzKeyHandle, Reads, Refused,
    Scope as KeyScope, SecondGroup, SecondKeys, VersionedKeys, NOT_CHECKED, NO_SINK_KEY,
};
use scaas_ua::wallet::Error;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

mod abi {
    alloy::sol! {
        struct PqzPoolDigest { uint256 w0; uint256 w1; }
        struct PqzPoolLinkOpen {
            bytes32 chainUid; address token; PqzPoolDigest nullifier; bytes32 linkHash; address relayer; bytes32 feeRecipient;
            uint64 validUntilBlock;
        }
        struct PqzPoolLink { bytes u; bytes v; }
        #[derive(Default)]
        struct PqzVerdict {
            address token; uint256 chainId; bytes32 proofSystemId; bytes32 statementHash; bytes32 proofHash;
            uint32 pqzVerifierEpoch; uint64 validUntil;
        }
        struct InnerSig { uint16 index; bytes sig; }
        struct MemberSig { uint16 index; InnerSig[] members; bytes sig; }
        #[derive(Default)]
        struct UASig { bytes keyData; bytes signature; MemberSig[] members; }
        #[derive(Default)]
        struct PqzSignedVerdict { PqzVerdict pqzVerdict; UASig sig; }
        function mtxPoolLink(PqzPoolLinkOpen l, PqzPoolLink link, bytes proof, PqzSignedVerdict pqzVerdict) external;
        event PoolLinked(PqzPoolDigest nf);
        event PqzVerified(bytes32 statementHash, bytes32 proofHash, bytes32 verifier, uint32 pqzVerifierEpoch);
        function verifierAt(uint32 epoch) external view returns (bytes32);
    }
}
use abi::{mtxPoolLinkCall, verifierAtCall, PoolLinked, PqzVerified};

/// Where the link landed: attribution alone, no input of the read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Locator {
    pub block: u64,
    pub block_hash: W,
    pub tx: W,
    /// the call's position among the transaction's link calls for this nullifier
    pub call: u32,
}

/// What a link was verified with, kept sealed and exported whole: the proof and the `PqzPoolLinkOpen` it was made over. An import
/// is verified again over current state before it is used, with no history read. Whether it is the landed proof is not kept: it is
/// told at each read by [`Evidence::landed`] (PFS-0030).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Evidence {
    /// the link it is of, by its spend's nullifier
    pub nullifier_key: W,
    /// `None`: not read from the chain's history, as a proof made again by the withdrawer
    pub at: Option<Locator>,
    pub op: Value,
    /// `0x` hex
    pub proof: String,
}

impl Evidence {
    /// Whether this is the proof the link landed with: the record's `hash` is its own (PFS-0031).
    fn landed(&self, hash: &W) -> bool {
        crate::text::unhex(&self.proof).is_ok_and(|p| scaas_ua::keccak256(&p) == *hash)
    }
}

/// Where an item comes from: what the hash of its proof means depends on it (PFS-0031).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    /// kept here, or imported by the caller: a replacement serves as the landed proof does
    Given,
    /// a call of the landing transaction: the landed proof or nothing. The statement and proof hashes of the token's verdicts in
    /// that transaction's receipt; none where no node serves it
    Landing(Vec<(W, W)>),
}

/// Why a link is unread. The key was not used in any of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unread {
    /// no node read serves the link's transaction: no misconduct, another node may
    HistoryUnavailable,
    /// an item that is not the link's evidence, or not shown to be all of it: discarded, no misconduct, another source may serve
    Mismatched,
    /// misconduct of the verifier: the landed proof, by the record's hash, is refused over current state, and the statement rebuilt
    /// from the landing call's own arguments is the one its verdict landed over, whose hash this is
    LandedProofRefused { statement: W },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Link {
    /// the deposit number the withdraw spent from, and whether another proof than the landed one showed it
    Read {
        no: u32,
        replacement: bool,
    },
    Unread(Unread),
}

crate::text::name_only!(Link);

/// The read of the link of the nullifier key `key`, whose record holds the proof hash `hash`, from the first of `items` that serves,
/// and that item (PFS-0031's four cases). `open`: the full verification over current state, then the key; `Argument` where it
/// refuses. `statement`: the hash of the statement rebuilt from an item's arguments. Any other error of either is this device's
/// fault (`InternalFault`, `KeyRevoked`): the link stays unread and no one is blamed.
pub(crate) fn read_link(
    (key, hash): (&W, &W),
    items: Vec<(Evidence, Source)>,
    open: impl Fn(&Evidence) -> Result<u32, SdkError>,
    statement: impl Fn(&Evidence) -> Result<W, SdkError>,
) -> Result<(Link, Option<Evidence>), SdkError> {
    let mut why = Unread::HistoryUnavailable;
    for (e, from) in items {
        let landed = e.landed(hash);
        // another link's, or asked for as the landed one and not it: no verification
        if e.nullifier_key != *key || (from != Source::Given && !landed) {
            why = Unread::Mismatched;
            continue;
        }
        match open(&e) {
            Ok(no) => {
                let replacement = !landed;
                return Ok((Link::Read { no, replacement }, Some(e)));
            }
            Err(x) if x.code() == "Argument" => {}
            Err(x) => return Err(x),
        }
        why = Unread::Mismatched;
        // the hash alone blames nobody: the same proof beside altered arguments has it too
        if let Source::Landing(verdicts) = from {
            match statement(&e) {
                Ok(statement) if verdicts.contains(&(statement, *hash)) => {
                    return Ok((
                        Link::Unread(Unread::LandedProofRefused { statement }),
                        Some(e),
                    ));
                }
                Err(x) if x.code() != "Argument" => return Err(x),
                _ => {}
            }
        }
    }
    Ok((Link::Unread(why), None))
}

/// The deposit number a link read answered.
fn number(v: &Value) -> Result<u32, SdkError> {
    let n = v.get("depositNo").ok_or(SdkError::Internal)?;
    let n = crate::op::dec(n).map_err(|_| SdkError::Internal)?;
    n.try_into().map_err(|_| SdkError::Internal)
}

/// The version of an export: 2 since an item names its link itself and its landing place is optional (PFS-0030).
const V: u8 = 2;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Exported {
    v: u8,
    links: Vec<Evidence>,
}

/// `pqz_anon_audit_export`: the kept evidence, public data.
pub(crate) fn export(links: &[Evidence]) -> Result<Vec<u8>, SdkError> {
    let all = Exported {
        v: V,
        links: links.to_vec(),
    };
    serde_json::to_vec(&all).map_err(|_| SdkError::Internal)
}

/// `pqz_anon_audit_import`: the evidence of `bytes`, none of it trusted: each is verified by [`read_link`] before it is kept.
/// `AuditExportVersion`: another version; `Argument`: two of one link, no export.
pub(crate) fn import(bytes: &[u8]) -> Result<Vec<Evidence>, SdkError> {
    #[derive(Deserialize)]
    struct Head {
        v: u8,
    }
    let head: Head = serde_json::from_slice(bytes).map_err(|_| SdkError::Argument)?;
    if head.v != V {
        return Err(SdkError::AuditExportVersion);
    }
    let x: Exported = serde_json::from_slice(bytes).map_err(|_| SdkError::Argument)?;
    let keys: BTreeSet<W> = x.links.iter().map(|l| l.nullifier_key).collect();
    (keys.len() == x.links.len())
        .then_some(x.links)
        .ok_or(SdkError::Argument)
}

/// The auditor's read of one pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonAuditRequest {
    /// the auditor's UA key (`KeyRef::Ua`): its PQZ keys at every version, never a pool handle. An `msig` auditor's is
    /// `KeyRef::Msig` with one `Member` slot, whose seed is the wallet that holds the group's PQZ keys; nothing is signed
    pub signer: KeyRef,
    pub chain: String,
    /// `0x` + 40 hex
    pub token: String,
    /// on an `OFFCHAIN` token: the block its link transactions are looked for from, the token's first one, or a later one where
    /// the evidence of every link before it is kept
    pub from_block: u64,
    /// the caller's word that the auditor accepts the exposure of its key of `token`, a token with its own key and no opening: the
    /// token's verifier can recover that key, and whoever holds it reads every amount the auditor reads in that token. It accepts
    /// nothing on another token
    pub accept_token_key_exposure: bool,
}

// CLI-SDK-0002: a log line never holds a hidden amount, nor which deposit a spend is of
crate::text::variant_only!(PqzAnonAuditAmount {
    Public { .. },
    Value { .. },
    Absent,
    Pending,
    NotThisKey,
    Taxed { .. },
    Refused,
});
crate::text::variant_only!(PqzAnonAuditLink {
    Deposit { .. },
    Absent,
    Pending,
    NotThisKey,
    HistoryUnavailable,
    Mismatched,
    LandedProofRefused { .. },
    Refused,
});

/// An amount as the auditor sees it, the smallest unit, decimal.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonAuditAmount {
    /// public on chain
    Public { amount: String },
    /// the auditor's copy, a genuine 0 too
    Value { amount: String },
    /// the record has no copy for an auditor
    Absent,
    /// a withdraw's first step, not paid yet: its amount is in no ciphertext so far
    Pending,
    /// another epoch's auditor's, or under a key of this UA that is not this wallet's; also a key that no source gave yet, which the
    /// next audit asks for again
    NotThisKey,
    /// a taxed payout: what each leg is, the net, the tax and, with a fee payee, the hidden fee, an amount `None` where its copy opens
    /// to none; and the payment's public words with its reference
    Taxed {
        legs: Vec<PqzAuditLeg>,
        tax: PqzAuditTax,
    },
    /// this auditor's by its words, and the copy does not open to an amount, or its blob does not parse
    Refused,
}

/// A spend's auditor link (PQP-0036). Of the three unread cases none is a zero, and the key was not used in any of them.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum PqzAnonAuditLink {
    /// the deposit the spend is of. `replacement`: read from another valid proof than the one the link landed with, one the
    /// withdrawer made again (PFS-0031); `false` on a `PRECOMPILE` token, whose link needs none
    Deposit { deposit_no: u64, replacement: bool },
    /// the spend has no link
    Absent,
    /// owed, not landed
    Pending,
    /// as [`PqzAnonAuditAmount::NotThisKey`]
    NotThisKey,
    /// unread: no node of the list serves the link's transaction. No misconduct: another node may
    HistoryUnavailable,
    /// unread: the evidence is not shown to be the landed transaction's own. No misconduct: another source may serve it
    Mismatched,
    /// unread, and a report of misconduct (PFS-0031): the proof the link landed with does not verify over current state, for the
    /// very statement that `verifier`, the token's at the link's epoch, signed its verdict over
    LandedProofRefused {
        /// the record's
        proof_hash: String,
        statement_hash: String,
        verifier: String,
        pqz_verifier_epoch: u32,
        /// the landing transaction and its block
        tx: String,
        block: u64,
    },
    /// the words are this auditor's and are none a link lands with: on a `PRECOMPILE` token the ciphertext does not open to a deposit
    /// number, on an `OFFCHAIN` token the record holds no proof hash (the key was not used)
    Refused,
}

/// A deposit at its number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonAuditDeposit {
    pub deposit_no: u64,
    /// `0x` + 64 hex
    pub depositor: String,
    /// none: in the sink still
    pub leaf_index: Option<u32>,
    pub excluded: bool,
    /// the reference its exclusion was made with; `None`: not excluded
    pub exclude_ref: Option<String>,
    pub amount: PqzAnonAuditAmount,
}

/// A spend, in the order of the pool's log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonAuditSpend {
    /// its nullifier's hash, `0x` + 64 hex
    pub nullifier_key: String,
    /// 1 a withdraw, 2 a ragequit, 3 a withdraw in two steps; with a second auditor 4 a withdraw in two steps, 5 a hidden withdraw in one
    pub kind: u8,
    /// who is paid, `0x` + 64 hex; none: a ragequit, which pays its depositor
    pub recipient: Option<String>,
    /// the token fee, decimal
    pub fee: String,
    pub amount: PqzAnonAuditAmount,
    pub link: PqzAnonAuditLink,
    /// the second auditor the payer named, `0x` + 64 hex: of kinds 4 and 5, from the first step on
    pub second_auditor: Option<String>,
    /// whether that second auditor can read the payment: of a hidden payout on a token with the opening, by this auditor's own read. `Some(false)`:
    /// to it the payment did not happen. `None`: not known here, as of a first step or where this auditor reads nothing
    pub second_reads: Option<bool>,
    /// the reference named beside it, `0x` + 64 hex; none: no second auditor, or the payer gave no reference
    pub pay_id: Option<String>,
}

/// What [`pqz_anon_audit_scan`](crate::confidential::Confidential::pqz_anon_audit_scan) returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonAudit {
    /// the final block the pages were read at
    pub block: u64,
    pub deposits: Vec<PqzAnonAuditDeposit>,
    pub spends: Vec<PqzAnonAuditSpend>,
    /// what the key this audit used is exposed to, where the caller had to accept it
    pub key_exposure: Option<String>,
}

/// The key the auditor holds for the token's key space, at one version.
enum Own {
    Registry(Box<(Arc<OpenSeed>, PqzKey)>),
    /// of a scope with the opening
    Scoped(Arc<OpenSeed>, Box<PqzKeyHandle>),
    /// of a token with its own key and no opening, its exposure accepted
    TokenKey(Arc<OpenSeed>, Box<PqzTokenKey>, AcceptTokenKeyExposure),
}

/// The kind of an `msig`'s UA.
const MSIG: u16 = 0x0120;

/// The auditor of `r`, its shelf's request and handle.
struct Auditor {
    ua: W,
    /// an `msig`'s: the wallet that holds its keys
    group: Option<Arc<OpenSeed>>,
    handle: Handle,
    scan: PqzAnonScanRequest,
}

/// `Argument`: a key that is no UA's PQZ key, an `msig` not named by the one member whose wallet holds its keys.
fn auditor(sdk: &Sdk, r: &PqzAnonAuditRequest) -> Result<Auditor, SdkError> {
    let (seed, ua, open, group) = match &r.signer {
        KeyRef::Ua { seed, .. } => {
            let (ua, open, _, _) = holder_ua(sdk, &r.signer)?;
            (seed, ua, open, None)
        }
        KeyRef::Msig { ua, slots } => {
            let [MsigSlot::Member {
                key: KeyRef::Ua { seed, .. },
                ..
            }] = &slots[..]
            else {
                return Err(SdkError::Argument);
            };
            let open = sdk.open_seed(seed)?;
            (seed, word32(ua)?, open.clone(), Some(open))
        }
        _ => return Err(SdkError::Argument),
    };
    Ok(Auditor {
        ua,
        group,
        handle: Handle::Spend(open.wallet.pqz_pool_spend(ua)?),
        scan: PqzAnonScanRequest {
            seed: seed.clone(),
            ua: hex(&ua),
            chain: r.chain.clone(),
            token: r.token.clone(),
            signer: None,
            asp: None,
        },
    })
}

fn scope(on: &On<'_>) -> PqzPoolRecordScope {
    PqzPoolRecordScope::Pool {
        chain_uid: on.chain_uid,
        token: on.token,
    }
}

/// The evidence kept for the pool of `on`, by nullifier key.
async fn stored(on: &On<'_>) -> Result<BTreeMap<W, Evidence>, SdkError> {
    let scope = scope(on);
    let mut out = BTreeMap::new();
    for n in names(&on.at).await? {
        let Name::Record { kind, key } = n else {
            continue;
        };
        if kind == Kind::Link as u8 {
            if let Some(e) = kept::<Evidence>(&on.at, on.who.h, &scope, (Kind::Link, &key)).await? {
                out.insert(e.nullifier_key, e);
            }
        }
    }
    Ok(out)
}

/// The key versions of the blob `code`, the recipient's and the auditor's copy's, or what is told without a copy: `Absent` where the
/// tail names the recipient's alone, `Refused` where it does not parse, since no one can say then that there is no copy.
#[allow(clippy::result_large_err)] // what is told, handed on by its two callers
fn copy_versions(code: &[u8]) -> Result<(u64, u64), PqzAnonAuditAmount> {
    match blob_versions(code).as_deref() {
        Some(&[to, v]) => Ok((to, v)),
        Some(_) => Err(PqzAnonAuditAmount::Absent),
        None => Err(PqzAnonAuditAmount::Refused),
    }
}

/// A pool as read, for one auditor.
struct Pool<'a> {
    r: &'a PqzAnonAuditRequest,
    w: &'a Words<'a>,
    f: &'a Facts,
    chain_uid: W,
    token: [u8; 20],
    /// the final block the pages end at
    block: u64,
    group: Option<Arc<OpenSeed>>,
}

/// Why the token's keys are not an `msig`'s to read with here, whatever its wallet holds: no held key is one of a token with its own
/// key and no opening (`Argument`), and a held key of a scope takes a record that a strict majority of nodes gave (MOK-0003).
fn group_refused(f: &Facts, st: &State) -> Option<SdkError> {
    if f.space.exposed() {
        return Some(SdkError::Argument);
    }
    let agreed = st.pos.by.iter().all(|by| by.agreed);
    (f.space.scope.is_some() && !agreed).then(|| Error::ReadNotAgreed.into())
}

impl Pool<'_> {
    /// The key of the `msig` this wallet holds for the record `at` of `version`: the one the record was made from (MOK-0014), never one
    /// derived for its UA. `None`: this wallet holds no such key.
    fn held(
        &self,
        open: &Arc<OpenSeed>,
        version: u64,
        at: &KeyAt,
    ) -> Result<Option<Own>, SdkError> {
        let hash = pqz_key_hash(&crate::text::unhex(&at.key)?)?;
        let none = |e: Error| match e {
            Error::Argument => Ok(None),
            e => Err(e.into()),
        };
        let Some(scope) = self.f.space.scope else {
            return match open.wallet.pqz_held_key(&hash) {
                Ok(k) => Ok(Some(Own::Registry(Box::new((open.clone(), k))))),
                Err(e) => none(e),
            };
        };
        let kem = crate::text::unhex(at.open_kem.as_deref().unwrap_or_default())?;
        let record = GroupRecord {
            ua: self.w.who.ua,
            kind: MSIG,
            key_class: if scope.is_zero() { 2 } else { 3 },
            chain_uid: self.chain_uid,
            token: scope.into_array(),
            opening: self.f.space.opening,
            version,
            pqz_key_hash: hash,
            open_kem_hash: scaas_ua::keccak256(&kem),
            proof_stored: at.proven,
            // no credit is landed by a read: which version is current decides nothing here
            current: version,
            latest: version,
            // the pages are one agreed read each ([`group_refused`]), the block the last one's
            reads: Reads {
                block: self.block,
                finalized: true,
                strict_majority: true,
            },
        };
        let k = match open.wallet.pqz_opening_key(&hash) {
            Ok(k) => k,
            Err(e) => return none(e),
        };
        match k.admit(&record) {
            Ok(k) => Ok(Some(Own::Scoped(open.clone(), Box::new(k)))),
            Err(Refused::NotThisHandle) => Ok(None),
            Err(Refused::Wallet(e)) => Err(e.into()),
            Err(_) => Err(SdkError::Internal),
        }
    }

    /// The auditor of epoch `at` where it is this reader: the slot its UA stands in.
    fn slot(&self, at: u32) -> Option<W> {
        let a = self.f.auditors.get(at as usize)?;
        (*a == self.w.who.ua).then(|| match self.f.auditors.len() == at as usize + 1 {
            true => ns("auditorUA"),
            false => map_slot(&be(at.into()), &ns("auditorUAs[E]")),
        })
    }

    /// The wallet's key at `version`, where it is the one the registry holds for the reader's UA; and that record.
    async fn own(&self, version: u64) -> Result<Option<(Own, KeyAt)>, SdkError> {
        let who = self.w.who;
        let Some(at) = self.w.kept.key(self.w.h, &who.ua, version).await? else {
            return Ok(None);
        };
        if let Some(open) = &self.group {
            return Ok(self.held(open, version, &at)?.map(|own| (own, at)));
        }
        let (own, pk) = match self.f.space.scope {
            None => {
                let k = holder(who.sdk, &self.r.signer, version)?.1;
                let pk = k.1.pk();
                (Own::Registry(Box::new(k)), pk)
            }
            Some(scope) => {
                let (_, open, account, index) = holder_ua(who.sdk, &self.r.signer)?;
                let KeyRef::Ua { kind, .. } = self.r.signer else {
                    return Err(SdkError::Argument);
                };
                if self.f.space.exposed() {
                    // the scan read on only where the caller accepted it
                    if !self.r.accept_token_key_exposure {
                        return Err(SdkError::TokenKeyExposureNotAccepted);
                    }
                    let k = open.wallet.pqz_token_key_without_opening(
                        account,
                        index,
                        &self.chain_uid,
                        &self.token,
                        version,
                    )?;
                    let accepted = AcceptTokenKeyExposure {
                        chain_uid: self.chain_uid,
                        token: self.token,
                    };
                    let ours = hex(&k.pk()) == at.key;
                    return Ok(ours.then(|| (Own::TokenKey(open, Box::new(k), accepted), at)));
                }
                let scope = KeyScope {
                    account,
                    index,
                    ua: who.ua,
                    kind,
                    chain_uid: self.chain_uid,
                    token: (!scope.is_zero()).then_some(scope.into_array()),
                    version,
                };
                let k = open.wallet.pqz_scoped_key(&scope)?;
                let pk = k.pk();
                (Own::Scoped(open, Box::new(k)), pk)
            }
        };
        Ok((hex(&pk) == at.key).then_some((own, at)))
    }

    /// `auditRead`'s fields of a blob that every entry has: the token, the key's record, the blob, the auditor of its epoch.
    fn audited(
        &self,
        version: u64,
        k: &KeyAt,
        (blob, code): (&Address, &[u8]),
        slot: &W,
    ) -> Result<Value, SdkError> {
        let mut record = pad(&k.ptr.into_array());
        record[11] = u8::from(k.proven);
        let key = [&[0u8][..], &crate::text::unhex(&k.key)?].concat();
        let ua = hex(&self.w.who.ua);
        Ok(
            json!({"chainUid": hex(&self.chain_uid), "token": hex(&self.token), "block": 0, "psid": hex(&self.f.system),
            "blobs": [{"address": hex(k.ptr.as_slice()), "code": hex(&key)},
                {"address": hex(blob.as_slice()), "code": hex(code)}],
            "keyRecord": hex(&record), "pqzVerifyMode": field(&self.f.mode, "pqzVerifyMode"), "entryPtr": hex(&pad(&blob.into_array())), "ua": ua, "leg": 0,
            "auditorMode": hex(&self.f.mode), "auditorUASlot": hex(slot), "auditorUA": ua, "keyVersion": version}),
        )
    }

    /// The amount an `auditRead` of `body` gives, by a key of a token without the opening.
    async fn amount(&self, own: Own, body: Value) -> Result<PqzAnonAuditAmount, SdkError> {
        let key = match own {
            Own::Registry(k) => *k,
            Own::TokenKey(open, k, accepted) => {
                let (slot0, slot2) = (self.f.mode, self.f.system);
                let body = super::door::bytes(&body)?;
                let read = self.w.who.sdk.heavy(move || {
                    let _open = open;
                    match k.audit_leg(&slot0, &slot2, &body, Some(&accepted)) {
                        Err(Error::Argument) => Ok(None),
                        r => Ok(r?),
                    }
                });
                return Ok(shown(read.await?));
            }
            Own::Scoped(..) => return Err(SdkError::Internal),
        };
        match call(self.w.who.sdk, key, "auditRead", &body).await {
            Ok(v) => {
                let n = v.get("amount").ok_or(SdkError::Internal)?;
                let n = crate::op::dec(n).map_err(|_| SdkError::Internal)?;
                Ok(PqzAnonAuditAmount::Value {
                    amount: n.to_string(),
                })
            }
            Err(e) if e.code() == "Argument" => Ok(PqzAnonAuditAmount::Refused),
            Err(e) => Err(e),
        }
    }

    /// What the auditor's scoped key reads of one blob, `read` run off the async workers.
    async fn opened(
        &self,
        read: impl FnOnce() -> Result<Option<u64>, Refused> + Send + 'static,
    ) -> Result<PqzAnonAuditAmount, SdkError> {
        let read = self.w.who.sdk.heavy(move || match read() {
            // words that are no credit's: this record's answer, as under a registry key
            Err(Refused::Input(why)) if ![NOT_CHECKED, NO_SINK_KEY].contains(&why) => Ok(None),
            r => r.map_err(|_| SdkError::Internal),
        });
        Ok(shown(read.await?))
    }

    /// Deposit `no`; `epoch` its entry's epoch word, where this auditor's.
    async fn deposit(&self, no: u64, epoch: Option<&W>) -> Result<PqzAnonAuditDeposit, SdkError> {
        let d = self.w.deposit(no).ok_or(SdkError::Internal)?;
        let sink = self.sink(no);
        let amount = match sink {
            _ if d.source != HIDDEN => PqzAnonAuditAmount::Public {
                amount: d.denomination.to_string(),
            },
            None => return Err(SdkError::Internal),
            Some(s) if s.auditor == [0; 32] => PqzAnonAuditAmount::Absent,
            Some(s) if s.auditor != self.w.who.ua => PqzAnonAuditAmount::NotThisKey,
            Some(s) => {
                let (blob, word) = (s.blob(), s.word);
                let code = self.w.kept.code(self.w.h, &blob).await?;
                match copy_versions(&code) {
                    Err(none) => none,
                    Ok((_, v)) => match (self.own(v).await?, epoch) {
                        (None, _) => PqzAnonAuditAmount::NotThisKey,
                        (Some((Own::Scoped(open, k), _)), _) => {
                            let token = self.token;
                            let read = move || {
                                let _open = open;
                                k.read_sink_credit(&token, &word, &code)
                            };
                            self.opened(read).await?
                        }
                        (Some((own, at)), Some(epoch)) => {
                            // the epoch word's low four bytes name the auditor of the entry
                            let e =
                                u32::from_be_bytes([epoch[28], epoch[29], epoch[30], epoch[31]]);
                            match self.slot(e) {
                                Some(slot) => {
                                    let mut b = self.audited(v, &at, (&blob, &code), &slot)?;
                                    set(&mut b, "chainId", self.w.who.chain_id.into())?;
                                    set(&mut b, "entryRef", hex(d.entryRef.as_slice()).into())?;
                                    set(&mut b, "fromUA", hex(d.depositor.as_slice()).into())?;
                                    set(&mut b, "sendCounter", d.sendCounter.into())?;
                                    set(&mut b, "entryAuditorEpoch", hex(epoch).into())?;
                                    self.amount(own, b).await?
                                }
                                None => PqzAnonAuditAmount::NotThisKey,
                            }
                        }
                        (Some(_), None) => return Err(SdkError::Internal),
                    },
                }
            }
        };
        Ok(PqzAnonAuditDeposit {
            deposit_no: no,
            depositor: hex(d.depositor.as_slice()),
            leaf_index: (d.status == LANDED).then_some(d.leafIndex),
            excluded: d.excluded,
            exclude_ref: (!d.excludeRef.is_zero()).then(|| hex(d.excludeRef.as_slice())),
            amount,
        })
    }

    fn sink(&self, no: u64) -> Option<super::pages::Sink> {
        let l = &self.w.h.sinks;
        let i = l.binary_search_by_key(&no, |s| s.no).ok()?;
        l.get(i).copied()
    }

    /// Whom `s` pays, where the chain says it: a step A's and a linked public withdraw's record, a hidden payout's blob.
    async fn payee(&self, s: &Spend) -> Result<Option<W>, SdkError> {
        let n = &s.nullifier;
        if !n.recipient.is_zero() || (s.stepA.recipient.is_zero() && n.outBlob.is_zero()) {
            return Ok((!n.recipient.is_zero()).then_some(n.recipient.0));
        }
        if s.stepA.recipient.is_zero() && seconded(s) {
            let l = self.w.second(s).await?;
            let of = l.at().stored().map_err(|_| SdkError::Internal)?;
            return Ok(of.legs.first().map(|l| l.0));
        }
        let code = match s.stepA.recipient.is_zero() {
            true => self.w.kept.code(self.w.h, &n.outBlob).await?,
            false => vec![],
        };
        Ok(paid_to(s, &code))
    }

    /// What `s` paid, and of a payout with a second auditor whether that one can read it.
    async fn read(&self, s: &Spend) -> Result<(PqzAnonAuditAmount, Option<bool>), SdkError> {
        match seconded(s) && !s.nullifier.outBlob.is_zero() {
            true => self.second(s).await,
            false => Ok((self.paid(s).await?, None)),
        }
    }

    /// What `s` paid, a payout with a second auditor apart.
    async fn paid(&self, s: &Spend) -> Result<PqzAnonAuditAmount, SdkError> {
        // a taxed payout's blob has another layout (PPX-0043), told by its event alone. Its step B is a spend's last entry, the link
        // landed before it
        if spend_event(s.spendEvent)? == SpendEvent::TaxedStepB {
            return self.taxed(&s.nullifier.outBlob).await;
        }
        let n = &s.nullifier;
        if n.outBlob.is_zero() {
            return Ok(match step_a(s) {
                true => PqzAnonAuditAmount::Pending,
                _ => PqzAnonAuditAmount::Public {
                    amount: n.w.to_string(),
                },
            });
        }
        let code = self.w.kept.code(self.w.h, &n.outBlob).await?;
        let (to, v) = match copy_versions(&code) {
            Ok(v) => v,
            Err(none) => return Ok(none),
        };
        let Some(slot) = self.slot(n.auditorEpoch) else {
            return Ok(PqzAnonAuditAmount::NotThisKey);
        };
        let (k, at) = match self.own(v).await? {
            None => return Ok(PqzAnonAuditAmount::NotThisKey),
            // `O_a` of the payout's blob, by the recipient's keys as the pages gave them (PQP-0035)
            Some((Own::Scoped(open, k), _)) => {
                let Some(payee) = paid_to(s, &code) else {
                    return Ok(PqzAnonAuditAmount::Refused);
                };
                let Some(at) = self.w.kept.key(self.w.h, &payee, to).await? else {
                    return Ok(PqzAnonAuditAmount::NotThisKey);
                };
                let pk = crate::text::unhex(&at.key)?;
                let kem_pk = crate::text::unhex(at.open_kem.as_deref().unwrap_or_default())?;
                let token = self.token;
                let read = move || {
                    let _open = open;
                    let (pk, kem_pk) = (&pk[..], &kem_pk[..]);
                    let keys = LegKeys { pk, kem_pk };
                    let to = VersionedKeys { version: to, keys };
                    k.read_audited_credit(&token, &code, Some(&to))
                };
                return self.opened(read).await;
            }
            Some(own) => own,
        };
        // `outBlob(160) ‖ auditorEpoch(32) ‖ w(64)`, the first field low
        let mut first = pad(&n.outBlob.into_array());
        first[8..12].copy_from_slice(&n.auditorEpoch.to_be_bytes());
        first[..8].copy_from_slice(&n.w.to_be_bytes());
        let mut b = self.audited(v, &at, (&n.outBlob, &code), &slot)?;
        set(&mut b, "nullifierKey", hex(s.key.as_slice()).into())?;
        set(&mut b, "spendSlot", hex(&spend_slot(&s.key.0)).into())?;
        set(&mut b, "spendWord", hex(&first).into())?;
        self.amount(k, b).await
    }

    /// What the taxed payout of the main blob `main` paid, by its record as the pages gave it (PPX-0044): the auditor of its landing
    /// reads it, whoever is the token's now.
    async fn taxed(&self, main: &Address) -> Result<PqzAnonAuditAmount, SdkError> {
        let (h, kept) = (self.w.h, self.w.kept);
        let record = h.taxed(main).ok_or(SdkError::Internal)?;
        if !record.auditor_on {
            return Ok(PqzAnonAuditAmount::Absent);
        }
        if record.auditor_ua != self.w.who.ua {
            return Ok(PqzAnonAuditAmount::NotThisKey);
        }
        let code = kept.code(h, main).await?;
        let other = Address::from(record.other);
        let fee = match other.is_zero() {
            true => None,
            false => {
                let r = h.taxed(&other).ok_or(SdkError::Internal)?;
                Some((r, kept.code(h, &other).await?))
            }
        };
        // the scan took no blob that is not its record's
        let of_fee = fee.as_ref().map(|(r, c)| (r, &c[..]));
        let parts = taxed_parts((&record, &code), of_fee).ok_or(SdkError::Internal)?;
        let Some((own, at)) = self.own(parts.version).await? else {
            return Ok(PqzAnonAuditAmount::NotThisKey);
        };
        // the legs' keys as the pages gave them, which an auditor's opening is checked against
        let mut to = vec![];
        for (ua, version) in parts.legs.iter().filter(|_| matches!(own, Own::Scoped(..))) {
            let Some(k) = kept.key(h, ua, *version).await? else {
                return Ok(PqzAnonAuditAmount::NotThisKey);
            };
            let kem = crate::text::unhex(k.open_kem.as_deref().unwrap_or_default())?;
            to.push((*version, crate::text::unhex(&k.key)?, kem));
        }
        let registered = crate::text::unhex(&at.key)?;
        let (chain_uid, token, ua) = (self.chain_uid, self.token, self.w.who.ua);
        let slots = [self.f.mode, self.f.system];
        let version = parts.version;
        let read = self.w.who.sdk.heavy(move || {
            let to = versioned(&to);
            let read = TaxedRead {
                chain_uid: &chain_uid,
                token: &token,
                slots,
                ua,
                version,
                registered: &registered,
                blobs: [
                    Some((&record, &code[..])),
                    fee.as_ref().map(|(r, c)| (r, &c[..])),
                ],
                to: &to,
            };
            let read = read.open(match &own {
                Own::Registry(k) => TaxKey::Registry(&k.1),
                Own::TokenKey(_, k, accepted) => TaxKey::Token(k, accepted),
                Own::Scoped(_, k) => TaxKey::Opening(k),
            });
            match read {
                // words that are no ciphertext: this record's answer, as an untaxed payout's
                Err(Refused::Wallet(Error::Argument)) => Ok(None),
                Err(Refused::Input(why)) if why != NOT_CHECKED => Ok(None),
                r => r.map(Some).map_err(|_| SdkError::Internal),
            }
        });
        let (read, reference) = match read.await? {
            Some(r) => r,
            None => (vec![(None, None); parts.legs.len()], None),
        };
        if read.len() != parts.legs.len() {
            return Err(SdkError::Internal);
        }
        let legs = parts.shown(&read);
        let tax = parts.tax.ok_or(SdkError::Internal)?;
        let tax = PqzAuditTax { reference, ..tax };
        Ok(PqzAnonAuditAmount::Taxed { legs, tax })
    }

    /// What the payout `s` with a second auditor paid, by the token's own auditor's copies (SAU-0038), and whether the second auditor can
    /// read it: the words its blob's origin led to.
    async fn second(&self, s: &Spend) -> Result<(PqzAnonAuditAmount, Option<bool>), SdkError> {
        let (h, kept) = (self.w.h, self.w.kept);
        let l = self.w.second(s).await?;
        let (readers, taxed) = {
            let at = l.at();
            // the scan took no blob that is not its words'
            let of = at.stored().map_err(|_| SdkError::Internal)?;
            let named = at.named().map_err(|_| SdkError::Internal)?;
            ((of.legs, of.auditor, of.second), named.pay_id)
        };
        let (legs, auditor, second) = readers;
        let Some((ua, version)) = auditor else {
            return Ok((PqzAnonAuditAmount::Absent, None));
        };
        let not_mine = || Ok((PqzAnonAuditAmount::NotThisKey, None));
        if ua != self.w.who.ua {
            return not_mine();
        }
        let Some((own, at)) = self.own(version).await? else {
            return not_mine();
        };
        // every reader's keys as the pages gave them, which an opening is checked against
        let mut to = vec![];
        let both = [(ua, version), second];
        let readers = legs.iter().chain(&both);
        for (ua, version) in readers.filter(|_| matches!(own, Own::Scoped(..))) {
            let Some(k) = kept.key(h, ua, *version).await? else {
                return not_mine();
            };
            let kem = crate::text::unhex(k.open_kem.as_deref().unwrap_or_default())?;
            to.push((*version, crate::text::unhex(&k.key)?, kem));
        }
        let registered = crate::text::unhex(&at.key)?;
        let (n, tax_class) = (legs.len(), l.tax_class());
        let read = self.w.who.sdk.heavy(move || {
            let (at, registered) = (l.at(), &registered[..]);
            let own_key = SecondKey {
                ua,
                version,
                registered,
            };
            let read = match &own {
                Own::Registry(k) => k.1.audit_second_auditor_entry(&at, &own_key),
                Own::TokenKey(_, k, accepted) => {
                    k.audit_second_auditor_entry(&at, &own_key, Some(accepted))
                }
                Own::Scoped(_, k) => return opened_second(k, &at, &to, ua),
            };
            match read {
                // words that are no ciphertext: this record's answer, as an untaxed payout's
                Err(Error::Argument) => Ok((vec![(None, None); n], None, None)),
                r => Ok((r?.into_iter().map(|a| (a, None)).collect(), None, None)),
            }
        });
        let (read, second_reads, reference) = read.await?;
        if read.len() != n {
            return Err(SdkError::Internal);
        }
        let Some(tax_class) = tax_class else {
            let amount = shown(read.first().and_then(|l| l.0));
            return Ok((amount, second_reads));
        };
        let of = |i: usize| legs.get(i).map(|(ua, _)| hex(ua));
        let leg = |((ua, _), (a, recipient_reads)): (&(W, u64), &LegRead)| PqzAuditLeg {
            to: PqzAuditPaid::Account { ua: hex(ua) },
            amount: a.map(|a| a.to_string()),
            recipient_reads: *recipient_reads,
        };
        let amount = PqzAnonAuditAmount::Taxed {
            legs: legs.iter().zip(&read).map(leg).collect(),
            tax: PqzAuditTax {
                tax_class,
                payee: of(0).ok_or(SdkError::Internal)?,
                tax_account: of(1).ok_or(SdkError::Internal)?,
                fee_payee: of(2),
                pay_id: hex(&taxed),
                reference,
            },
        };
        Ok((amount, second_reads))
    }

    /// `poolLinkRead`'s words of the landed link of `s`, `slot` where its auditor's UA stands.
    async fn words(&self, s: &Spend, slot: &W) -> Result<Value, SdkError> {
        let l = &s.link;
        // `blob(160) ‖ feeL(64) ‖ auditorEpoch(32)`, then `linked(8) ‖ keyVersion(64) ‖
        // pqzVerifierEpoch(32)`, the first field low, then `proofHash`
        let (mut at, mut landed) = (pad(&l.blob.into_array()), [0u8; 32]);
        at[4..12].copy_from_slice(&l.feeL.to_be_bytes());
        at[..4].copy_from_slice(&l.auditorEpoch.to_be_bytes());
        landed[31] = u8::from(l.linked);
        landed[23..31].copy_from_slice(&l.keyVersion.to_be_bytes());
        landed[19..23].copy_from_slice(&l.pqzVerifierEpoch.to_be_bytes());
        let c = &l.linkCommit;
        let words = [
            c.w0.to_be_bytes::<32>(),
            c.w1.to_be_bytes::<32>(),
            at,
            landed,
            l.proofHash.0,
        ]
        .map(|w| hex(&w));
        let code = self.w.kept.code(self.w.h, &l.blob).await?;
        Ok(
            json!({"token": self.w.token, "nullifierKey": hex(s.key.as_slice()), "slot": hex(&link_slot(&s.key.0)),
            "words": words, "pointer": hex(l.blob.as_slice()), "code": hex(&code),
            "auditor": {"mode": hex(&self.f.mode), "uaSlot": hex(slot), "ua": hex(&self.w.who.ua)}, "readsAgreed": true}),
        )
    }

    /// The link of `s`, and the evidence it was read with on an `OFFCHAIN` token. `at`: the items held of it, each with
    /// its source; `verifiers`: the token's by epoch, of every link whose history was read.
    async fn link(
        &self,
        s: &Spend,
        at: Vec<(Evidence, Source)>,
        verifiers: &BTreeMap<u32, W>,
    ) -> Result<(PqzAnonAuditLink, Option<Evidence>), SdkError> {
        let l = &s.link;
        let shown = |l| Ok((l, None));
        if l.linkCommit == Digest::default() {
            return shown(PqzAnonAuditLink::Absent);
        }
        if !l.linked {
            return shown(PqzAnonAuditLink::Pending);
        }
        let Some(slot) = self.slot(l.auditorEpoch) else {
            return shown(PqzAnonAuditLink::NotThisKey);
        };
        if self.f.space.scope.is_some() && l.proofHash.is_zero() {
            return shown(PqzAnonAuditLink::Refused);
        }
        let Some((key, record)) = self.own(l.keyVersion).await? else {
            return shown(PqzAnonAuditLink::NotThisKey);
        };
        let words = self.words(s, &slot).await?;
        let who = self.w.who;
        let (ua, chain_id, hash) = (who.ua, who.chain_id, l.proofHash.0);
        let (key_of, epoch) = (s.key.0, l.pqzVerifierEpoch);
        let verifier = verifiers.get(&epoch).copied();
        // the landed proof before any other, the kept one before a given one
        let mut at = at;
        at.sort_by_key(|(e, _)| !e.landed(&hash));
        let key_hash = pqz_key_hash(&crate::text::unhex(&record.key)?)?;
        // the record of a key without an opening KEM key, in the scope it is of
        let record = json!({"scope": if self.f.space.scope.is_none() { 1 } else { 3 }, "version": l.keyVersion,
            "pqzKeyHash": hex(&key_hash), "openKemHash": hex(&[0; 32])});
        who.sdk
            .heavy(move || match key {
                Own::Registry(k) => {
                    let body = json!({"ua": hex(&ua), "words": words, "record": record});
                    let keys = PqzPoolHandles {
                        pqz: Some((&k.1).into()),
                        ..Default::default()
                    };
                    let no = match free("poolLinkRead", &body, &keys) {
                        Ok(v) => number(&v)?,
                        Err(e) if e.code() == "Argument" => {
                            return Ok((PqzAnonAuditLink::Refused, None))
                        }
                        Err(e) => return Err(e),
                    };
                    let deposit_no = no.into();
                    let replacement = false;
                    let read = PqzAnonAuditLink::Deposit {
                        deposit_no,
                        replacement,
                    };
                    Ok((read, None))
                }
                // by the landed proof alone
                own => {
                    let token = |k: &str| {
                        let v = words.get("token").and_then(|t| t.get(k));
                        v.cloned().ok_or(SdkError::Internal)
                    };
                    let domain = json!({"contract": token("token")?, "chainId": chain_id, "chainUid": token("chainUid")?});
                    let body = |e: &Evidence| {
                        json!({"ua": hex(&ua), "words": words, "domain": domain, "op": e.op, "proof": e.proof})
                    };
                    let with_record = |e: &Evidence| {
                        let mut b = body(e);
                        set(&mut b, "record", record.clone())?;
                        bytes(&b)
                    };
                    let open = |e: &Evidence| match &own {
                        Own::TokenKey(_, k, accepted) => {
                            Ok(pqz_pool_token_link_read(&with_record(e)?, k, Some(accepted))?)
                        }
                        Own::Scoped(_, k) => {
                            let keys = PqzPoolHandles {
                                auditor: Some(k),
                                ..Default::default()
                            };
                            number(&free("poolLinkRead", &body(e), &keys)?)
                        }
                        Own::Registry(_) => Err(SdkError::Internal),
                    };
                    let statement = |e: &Evidence| match &own {
                        Own::TokenKey(_, k, _) => {
                            Ok(pqz_pool_token_link_statement(&with_record(e)?, k)?)
                        }
                        Own::Scoped(_, k) => Ok(pqz_pool_link_statement(&bytes(&body(e))?, k)?),
                        Own::Registry(_) => Err(SdkError::Internal),
                    };
                    let (link, e) = read_link((&key_of, &hash), at, open, statement)?;
                    let shown = match link {
                        Link::Read { no, replacement } => {
                            let deposit_no = no.into();
                            let read = PqzAnonAuditLink::Deposit {
                                deposit_no,
                                replacement,
                            };
                            return Ok((read, e));
                        }
                        Link::Unread(Unread::HistoryUnavailable) => {
                            PqzAnonAuditLink::HistoryUnavailable
                        }
                        Link::Unread(Unread::Mismatched) => PqzAnonAuditLink::Mismatched,
                        Link::Unread(Unread::LandedProofRefused { statement }) => {
                            let at = e.and_then(|e| e.at).ok_or(SdkError::Internal)?;
                            PqzAnonAuditLink::LandedProofRefused {
                                proof_hash: hex(&hash),
                                statement_hash: hex(&statement),
                                verifier: hex(&verifier.ok_or(SdkError::Internal)?),
                                pqz_verifier_epoch: epoch,
                                tx: hex(&at.tx),
                                block: at.block,
                            }
                        }
                    };
                    Ok((shown, None))
                }
            })
            .await
    }
}

/// Keys as the pages gave them, each at its version.
fn versioned(of: &[(u64, Vec<u8>, Vec<u8>)]) -> Vec<VersionedKeys<'_>> {
    of.iter()
        .map(|(version, pk, kem_pk)| VersionedKeys {
            version: *version,
            keys: LegKeys { pk, kem_pk },
        })
        .collect()
}

/// The legs of the payout `at` with a second auditor by the auditor's scoped key `k`, `to` the keys of its legs, of the auditor `ua` and of
/// the second auditor, each at its version; whether the second auditor can read it; and the reference. A group whose opening does not pass
/// its check is unreadable as a whole.
type Opened = (Vec<LegRead>, Option<bool>, Option<InvoiceReference>);
fn opened_second(
    k: &PqzKeyHandle,
    at: &SecondAt,
    to: &[(u64, Vec<u8>, Vec<u8>)],
    ua: W,
) -> Result<Opened, SdkError> {
    let keys = versioned(to);
    let [legs @ .., auditor, second] = &keys[..] else {
        return Err(SdkError::Internal);
    };
    let keys = SecondKeys {
        payee: legs.first().copied(),
        tax_account: legs.get(1).copied(),
        fee_payee: legs.get(2).copied(),
        auditor: Some(LandingAuditor {
            version: auditor.version,
            keys: AuditorKeys {
                ua,
                pk: auditor.keys.pk,
                kem_pk: auditor.keys.kem_pk,
            },
        }),
        second_auditor: Some(*second),
    };
    let (mut all, mut second_reads, mut reference) = (vec![], None, None);
    for (group, n) in [
        (SecondGroup::Payment, legs.len().min(2)),
        (SecondGroup::Fee, legs.len().saturating_sub(2)),
    ] {
        if n == 0 {
            continue;
        }
        match k.audit_second_auditor_entry(at, &keys, group) {
            Ok(Some(a)) => {
                all.extend(a.legs.into_iter().map(|(n, r)| (n, Some(r))));
                second_reads = second_reads.or(a.second_reads);
                reference = reference.or(a.reference.map(|r| InvoiceReference {
                    salt: hex(&r.salt),
                    pay_no: hex(&r.pay_no),
                }));
            }
            // one check for the group; and words that are no credit's: this record's answer
            Ok(None) | Err(Refused::Wallet(Error::Argument)) => all.extend(vec![(None, None); n]),
            Err(Refused::Input(why)) if why != NOT_CHECKED => all.extend(vec![(None, None); n]),
            Err(_) => return Err(SdkError::Internal),
        }
    }
    Ok((all, second_reads, reference))
}

/// What a copy that was decrypted shows.
fn shown(n: Option<u64>) -> PqzAnonAuditAmount {
    match n {
        Some(n) => PqzAnonAuditAmount::Value {
            amount: n.to_string(),
        },
        None => PqzAnonAuditAmount::Refused,
    }
}

/// The calls of `mtxPoolLink` in the `input` of the transaction at `at` for the nullifier key `key`, each with its arguments: a call
/// that a batch carries may be one that did not land, which the record's hash and the receipt's verdicts tell.
fn link_calls(key: &W, at: &Locator, input: &[u8]) -> Vec<Evidence> {
    let of = |i: usize| {
        let c = mtxPoolLinkCall::abi_decode(input.get(i..)?).ok()?;
        let (n, o) = (&c.l.nullifier, &c.l);
        let nf = [n.w0.to_be_bytes::<32>(), n.w1.to_be_bytes::<32>()];
        (scaas_ua::keccak256(&nf.concat()) == *key).then(|| {
            json!({"chainUid": hex(o.chainUid.as_slice()), "token": hex(o.token.as_slice()),
                "nullifier": {"w0": hex(&nf[0]), "w1": hex(&nf[1])}, "linkHash": hex(o.linkHash.as_slice()),
                "relayer": hex(o.relayer.as_slice()), "feeRecipient": hex(o.feeRecipient.as_slice()),
                "validUntilBlock": o.validUntilBlock})
        })
        .map(|op| (op, hex(&c.proof)))
    };
    let named = input.windows(4).enumerate();
    let calls = named.filter(|(_, w)| *w == mtxPoolLinkCall::SELECTOR);
    (0..)
        .zip(calls.filter_map(|(i, _)| of(i)))
        .map(|(call, (op, proof))| Evidence {
            nullifier_key: *key,
            at: Some(Locator { call, ..at.clone() }),
            op,
            proof,
        })
        .collect()
}

/// What the link transactions of the keys `wanted` hold, looked for in blocks `from` to `to` in their order, each request at the
/// chain profile's final block `fin`. A range or a transaction no node of the list serves is left out: its links stay unread.
// ponytail: from the caller's block each time, about 10,000 blocks a request; a kept position if a long chain makes it slow
async fn history(
    pool: &EvmPool,
    token: Address,
    mut wanted: BTreeSet<W>,
    (from, to, fin): (u64, u64, BlockChoice),
) -> BTreeMap<W, Vec<(Evidence, Source)>> {
    let filter = Filter::new()
        .address(token)
        .event_signature(PoolLinked::SIGNATURE_HASH);
    let (filter, mut out, mut lo) = (&filter, BTreeMap::new(), from);
    while !wanted.is_empty() && lo <= to {
        let hi = to.min(lo.saturating_add(LOG_RANGE_MAX - 1));
        let logs = read_one(pool, fin, PURPOSE, |at| async move {
            pool.logs_at(&at, lo, hi, filter).await
        });
        for l in logs.await.unwrap_or_default() {
            let key = scaas_ua::keccak256(&l.data);
            let (Some(tx), Some(block), Some(hash)) = (l.tx_hash, l.block_number, l.block_hash)
            else {
                continue;
            };
            if !wanted.remove(&key) {
                continue;
            }
            // the canonical block's own transaction, or this node does not serve it
            let landed = read_one(pool, fin, PURPOSE, |at| async move {
                let t = pool.tx_by_hash_at(&at, tx).await?;
                let there = pool.hash_at(&at, block).await? == hash;
                t.filter(|t| there && t.block_hash == Some(hash))
                    .map(|t| t.input)
                    .ok_or_else(|| malformed(&at, "a landed transaction it does not serve"))
            });
            let Ok(input): Result<Bytes, _> = landed.await else {
                continue;
            };
            // asked of every link alike, before any proof is looked at; without it nobody is blamed
            let receipt = read_one(pool, fin, PURPOSE, |at| async move {
                let r = pool.receipt_at(&at, tx).await?;
                r.filter(|r| r.status && r.block_hash == hash)
                    .ok_or_else(|| malformed(&at, "a landed receipt it does not serve"))
            });
            let logs = receipt.await.map(|r| r.logs).unwrap_or_default();
            let verdicts = logs.iter().filter(|l| l.address == token);
            let verdicts = verdicts.filter_map(|l| {
                let v = PqzVerified::decode_raw_log(l.topics.iter().copied(), &l.data).ok()?;
                Some((v.statementHash.0, v.proofHash.0))
            });
            let from = Source::Landing(verdicts.collect());
            let at = Locator {
                block,
                block_hash: hash.0,
                tx: tx.0,
                call: 0,
            };
            let calls = link_calls(&key, &at, &input).into_iter();
            out.insert(key, calls.map(|e| (e, from.clone())).collect());
        }
        lo = hi + 1;
    }
    out
}

/// The audit of `r`. `given`: an import's evidence, taken in the place of the history, which is then not read. Nothing
/// after its last request asks again, as of a scan.
async fn audit(
    sdk: &Sdk,
    r: &PqzAnonAuditRequest,
    given: Option<&[Evidence]>,
) -> Result<PqzAnonAudit, SdkError> {
    let a = auditor(sdk, r)?;
    let on = On::of(sdk, &a.scan, &a.handle, Tier::Spend)?;
    let (chain_profile, _, pool) = evm(sdk, on.chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let token = Address::from(on.token);
    let reader = Reader {
        pool: &pool,
        factory: Address::from(addr20(&factory.to_ascii_lowercase())?),
        chain_uid: on.chain_uid,
        token,
        ua: a.ua,
    };
    let fin = final_block(&chain_profile);
    let (kept, was) = Kept::load(&on.at, &pool, true).await?;
    let Scanned { st, end } =
        super::scan::read(&reader, fin, &was, !r.accept_token_key_exposure).await?;
    let end = end.and_then(
        |f| match a.group.as_ref().and_then(|_| group_refused(&f, &st)) {
            Some(e) => Err(e),
            None => Ok(f),
        },
    );
    let f = match end {
        Ok(f) => f,
        Err(e) => {
            kept.commit(&on.at, &st, None, vec![], BTreeSet::new())
                .await?;
            return Err(e);
        }
    };
    let block = st.pos.at.ok_or(SdkError::Internal)?.number;
    let w = Words::new(&on.who, (&kept, &st.held, &f), token_json(&reader, &f));
    let p = Pool {
        r,
        w: &w,
        f: &f,
        chain_uid: on.chain_uid,
        token: on.token,
        block,
        group: a.group.clone(),
    };

    // the epoch word of each hidden deposit that names this auditor, on a token without the opening: public, by the pages alone
    let offchain = f.space.scope.is_some();
    let named = st
        .held
        .sinks
        .iter()
        .filter(|s| !f.space.opening && s.no < f.deposits && s.auditor == a.ua);
    let asked: Vec<(u64, W)> = named
        .filter_map(|s| {
            let d = w.deposit(s.no)?;
            Some((
                s.no,
                map_slot(&d.entryRef.0, &ns("entryAuditorMeta[V].epoch")),
            ))
        })
        .collect();
    let mut epochs: BTreeMap<u64, W> = BTreeMap::new();
    for run in asked.chunks(RUN as usize) {
        let words = read_one(&pool, fin, PURPOSE, |at| {
            let pool = &pool;
            async move {
                let at = &at;
                each(run.iter(), |(_, slot)| async move {
                    word(pool, at, token, slot).await
                })
                .await
            }
        });
        epochs.extend(run.iter().map(|(no, _)| *no).zip(words.await?));
    }

    // the last entry of a key is its state, its first one its place
    let log = st.held.spends.iter().take(f.spends as usize);
    let last: BTreeMap<B256, &Spend> = log.clone().map(|s| (s.key, s)).collect();
    let mut seen = BTreeSet::new();
    let spends: Vec<&Spend> = log
        .filter(|s| seen.insert(s.key))
        .filter_map(|s| last.get(&s.key).copied())
        .collect();

    let mut held: BTreeMap<W, Vec<(Evidence, Source)>> = BTreeMap::new();
    let mut had: BTreeMap<W, Evidence> = BTreeMap::new();
    let mut verifiers: BTreeMap<u32, W> = BTreeMap::new();
    if offchain {
        let own = |s: &&&Spend| {
            let l = &s.link;
            l.linked && !l.proofHash.is_zero() && p.slot(l.auditorEpoch).is_some()
        };
        let wanted: BTreeSet<W> = spends.iter().filter(own).map(|s| s.key.0).collect();
        for (k, e) in stored(&on).await? {
            had.insert(k, e.clone());
            held.insert(k, vec![(e, Source::Given)]);
        }
        let missing: BTreeSet<W> = wanted
            .iter()
            .filter(|k| !had.contains_key(*k))
            .copied()
            .collect();
        let more: BTreeMap<W, Vec<(Evidence, Source)>> = match given {
            Some(l) => {
                let one = |e: &Evidence| (e.nullifier_key, vec![(e.clone(), Source::Given)]);
                l.iter().map(one).collect()
            }
            None => {
                // whom a report would name: the verifier of each of these links' epochs
                let asked = spends.iter().filter(|s| missing.contains(&s.key.0));
                let asked: BTreeSet<u32> = asked.map(|s| s.link.pqzVerifierEpoch).collect();
                for epoch in asked {
                    let ua = read_one(&pool, fin, PURPOSE, |at| {
                        let pool = &pool;
                        async move { view_at(pool, &at, token, verifierAtCall { epoch }).await }
                    });
                    verifiers.insert(epoch, ua.await?.0);
                }
                history(&pool, token, missing, (r.from_block, block, fin)).await
            }
        };
        for (k, l) in more {
            held.entry(k).or_default().extend(l);
        }
    }

    // --- no request from here on ---
    let mut out = PqzAnonAudit {
        block,
        deposits: vec![],
        spends: vec![],
        key_exposure: f.space.exposed().then(|| EXPOSURE.into()),
    };
    for no in 0..f.deposits {
        out.deposits.push(p.deposit(no, epochs.get(&no)).await?);
    }
    let (mut fresh, mut stale) = (vec![], vec![]);
    for s in spends {
        let key = s.key.0;
        let items = held.remove(&key).unwrap_or_default();
        let (link, e) = p.link(s, items, &verifiers).await?;
        match e {
            Some(e) if had.get(&key) != Some(&e) => fresh.push(e),
            // kept evidence that verifies no more: the next audit asks for the transaction again
            None if had.contains_key(&key) => stale.push(key),
            _ => {}
        }
        let named = p.w.h.second.get(&s.key);
        let (amount, second_reads) = p.read(s).await?;
        out.spends.push(PqzAnonAuditSpend {
            nullifier_key: hex(&key),
            kind: s.nullifier.kind,
            recipient: p.payee(s).await?.map(|u| hex(&u)),
            fee: s.nullifier.fee.to_string(),
            amount,
            link,
            second_auditor: named.map(|n| hex(n.secondAuditorUA.as_slice())),
            second_reads,
            pay_id: named
                .filter(|n| !n.payId.is_zero())
                .map(|n| hex(n.payId.as_slice())),
        });
    }

    // --- what is kept ---
    match kept
        .commit(&on.at, &st, None, vec![], BTreeSet::new())
        .await
    {
        // a scan of the same UA kept its own place meanwhile
        Err(SdkError::StoreConflict) => {}
        r => r?,
    }
    let scope = scope(&on);
    for e in &fresh {
        let name = digits(&e.nullifier_key);
        keep(&on.at, &a.handle, &scope, (Kind::Link, &name), e).await?;
    }
    for k in stale {
        let key = digits(&k);
        let kind = Kind::Link as u8;
        remove(&on.at, &Name::Record { kind, key }).await?;
    }
    Ok(out)
}

impl crate::confidential::Confidential {
    /// The pool of `req.token` as its auditor sees it at a final block (PQP-0116's auditor row): every deposit and spend in order,
    /// amounts and links read with the auditor's own PQZ keys. On an `OFFCHAIN` token a link is read only where its landed proof
    /// verifies here; what it was verified with is kept sealed, and no later audit asks for that transaction again. A record that
    /// is not read says why at its place. `Argument`: a key that is no UA's PQZ key, an `msig` on a token with its own key and no
    /// opening; `TokenKeyExposureNotAccepted`: such a token without the caller's word, refused whole on its configuration;
    /// `ReadNotAgreed`: an `msig` on an `OFFCHAIN` token whose pages no strict majority of nodes gave; else [`Self::pqz_anon_scan`]'s errors.
    pub async fn pqz_anon_audit_scan(
        &self,
        req: PqzAnonAuditRequest,
    ) -> Result<PqzAnonAudit, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { audit(&sdk, &req, None).await })
            .await
    }

    /// The link evidence kept for `req.token`: each link's proof with the words it was made over and where it landed, public data.
    /// Asks no node. About 400 KB a link.
    pub async fn pqz_anon_audit_export(
        &self,
        req: PqzAnonAuditRequest,
    ) -> Result<Vec<u8>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let a = auditor(&sdk, &req)?;
                let on = On::of(&sdk, &a.scan, &a.handle, Tier::Spend)?;
                let all: Vec<Evidence> = stored(&on).await?.into_values().collect();
                export(&all)
            })
            .await
    }

    /// [`Self::pqz_anon_audit_scan`] with the links' evidence out of `exported` in the place of the chain's history, which is not
    /// asked for: each is verified over current state before the key is used and before it is kept. A proof made again by the
    /// withdrawer serves as the landed one does, is shown as a `replacement`, and is never kept over the landed one. Where a link
    /// landed is the exporter's word. `AuditExportVersion`: another form; `Argument`: no export; nothing is asked.
    pub async fn pqz_anon_audit_import(
        &self,
        req: PqzAnonAuditRequest,
        exported: Vec<u8>,
    ) -> Result<PqzAnonAudit, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let given = import(&exported)?;
                audit(&sdk, &req, Some(&given)).await
            })
            .await
    }
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
#[cfg(all(test, feature = "vectors"))]
#[path = "audit_world_tests.rs"]
mod world_tests;
