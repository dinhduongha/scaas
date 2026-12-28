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
//! A token's own key without the opening is never derived here: such a token is refused whole, on its configuration (step 1).
//! On an `OFFCHAIN` token the key is used only after `scaas-ua` verified a proof of the link over words of the current state; the landed
//! one is known by the hash its record keeps (PFS-0031). The
//! caller hands its UA key alone, no pool handle: what is kept is sealed under the same UA's own pool scope. UNAUDITED.
use super::door::{bytes, free, set, Handle, Tier, W};
use super::kept::Kept;
use super::lines::Words;
use super::pages::{
    blob_versions, link_slot, paid_to, spend_slot, token_json, Digest, Facts, KeyAt, Reader, Spend,
    HIDDEN, LANDED, RUN,
};
use super::records::{keep, kept, Kind, Name};
use super::scan::{On, PqzAnonScanRequest, Read as Scanned};
use super::tax::{spend_event, SpendEvent};
use crate::confidential::pool_shelf::{digits, names, remove};
use crate::confidential::pqz::{call, holder, holder_ua, ns};
use crate::confidential::words::{be, map_slot, pad, word, PURPOSE};
use crate::line::{each, malformed, read_one, view_at};
use crate::op::{addr20, evm, final_block, KeyRef};
use crate::text::hex;
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, Bytes, B256};
use alloy::rpc::types::Filter;
use alloy::sol_types::{SolCall, SolEvent};
use scaas_rpc::evm::{EvmPool, LOG_RANGE_MAX};
use scaas_rpc::pool::BlockChoice;
use scaas_ua::facade::pqz::PqzKey;
use scaas_ua::facade::pqz_pool::{
    pqz_key_hash, pqz_pool_link_statement, PqzPoolHandles, PqzPoolRecordScope,
};
use scaas_ua::pqz3k::{PqzKeyHandle, Refused, Scope as KeyScope, NOT_CHECKED, NO_SINK_KEY};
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
    /// the auditor's UA key (`KeyRef::Ua`): its PQZ keys at every version, never a pool handle
    pub signer: KeyRef,
    pub chain: String,
    /// `0x` + 40 hex
    pub token: String,
    /// on an `OFFCHAIN` token: the block its link transactions are looked for from, the token's first one, or a later one where
    /// the evidence of every link before it is kept
    pub from_block: u64,
}

// CLI-SDK-0002: a log line never holds a hidden amount, nor which deposit a spend is of
crate::text::variant_only!(PqzAnonAuditAmount {
    Public { .. },
    Value { .. },
    Absent,
    Pending,
    NotThisKey,
    NoRead,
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
    /// this SDK has no read of it: a hidden payout on an `OFFCHAIN` token, or a taxed one on any
    NoRead,
    /// this auditor's by its words, and the copy does not open to an amount, or its blob does not parse
    Refused,
}

/// A spend's auditor link (PQP-0036). Of the three unread cases none is a zero, and the key was not used in any of them.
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
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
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
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzAnonAuditSpend {
    /// its nullifier's hash, `0x` + 64 hex
    pub nullifier_key: String,
    /// 1 a withdraw, 2 a ragequit, 3 a withdraw in two steps
    pub kind: u8,
    /// who is paid, `0x` + 64 hex; none: a ragequit, which pays its depositor
    pub recipient: Option<String>,
    /// the token fee, decimal
    pub fee: String,
    pub amount: PqzAnonAuditAmount,
    pub link: PqzAnonAuditLink,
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
}

/// The key the auditor holds for the token's key space, at one version.
enum Own {
    Registry(Box<(Arc<OpenSeed>, PqzKey)>),
    Scoped(Arc<OpenSeed>, Box<PqzKeyHandle>),
}

/// The auditor of `r`, its shelf's request and handle.
struct Auditor {
    ua: W,
    handle: Handle,
    scan: PqzAnonScanRequest,
}

/// `Argument`: a key that is no UA's PQZ key.
fn auditor(sdk: &Sdk, r: &PqzAnonAuditRequest) -> Result<Auditor, SdkError> {
    let (ua, open, _, _) = holder_ua(sdk, &r.signer)?;
    let KeyRef::Ua { seed, .. } = &r.signer else {
        return Err(SdkError::Argument);
    };
    Ok(Auditor {
        ua,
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

/// The key version of the auditor's copy in the blob `code`, or what is told without one: `Absent` where the tail names the recipient's
/// version alone, `Refused` where it does not parse, since no one can say then that there is no copy.
fn copy_version(code: &[u8]) -> Result<u64, PqzAnonAuditAmount> {
    match blob_versions(code).as_deref() {
        Some([_, v]) => Ok(*v),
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
}

impl Pool<'_> {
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
            "keyRecord": hex(&record), "pqzVerifyMode": 0, "entryPtr": hex(&pad(&blob.into_array())), "ua": ua, "leg": 0,
            "auditorMode": hex(&self.f.mode), "auditorUASlot": hex(slot), "auditorUA": ua, "keyVersion": version}),
        )
    }

    async fn amount(
        &self,
        own: (Arc<OpenSeed>, PqzKey),
        body: Value,
    ) -> Result<PqzAnonAuditAmount, SdkError> {
        match call(self.w.who.sdk, own, "auditRead", &body).await {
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
                match copy_version(&code) {
                    Err(none) => none,
                    Ok(v) => match (self.own(v).await?, epoch) {
                        (None, _) => PqzAnonAuditAmount::NotThisKey,
                        (Some((Own::Scoped(..), _)), _) if !self.f.space.opening => {
                            PqzAnonAuditAmount::NoRead
                        }
                        (Some((Own::Scoped(open, k), _)), _) => {
                            let token = self.token;
                            let read = self.w.who.sdk.heavy(move || {
                                let _open = open;
                                match k.read_sink_credit(&token, &word, &code) {
                                    // words that are no credit's: this record's answer, as under a registry key
                                    Err(Refused::Input(why))
                                        if ![NOT_CHECKED, NO_SINK_KEY].contains(&why) =>
                                    {
                                        Ok(None)
                                    }
                                    r => r.map_err(|_| SdkError::Internal),
                                }
                            });
                            match read.await? {
                                Some(n) => PqzAnonAuditAmount::Value {
                                    amount: n.to_string(),
                                },
                                None => PqzAnonAuditAmount::Refused,
                            }
                        }
                        (Some((Own::Registry(k), at)), Some(epoch)) => {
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
                                    self.amount(*k, b).await?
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
        let code = match s.stepA.recipient.is_zero() {
            true => self.w.kept.code(self.w.h, &n.outBlob).await?,
            false => vec![],
        };
        Ok(paid_to(s, &code))
    }

    /// What `s` paid.
    async fn paid(&self, s: &Spend) -> Result<PqzAnonAuditAmount, SdkError> {
        // a taxed payout's blob has another layout (PPX-0043), told by its event alone: no key and no byte of it is used. Its
        // step B is a spend's last entry, the link landed before it
        if spend_event(s.spendEvent)? == SpendEvent::TaxedStepB {
            return Ok(PqzAnonAuditAmount::NoRead);
        }
        let n = &s.nullifier;
        if n.outBlob.is_zero() {
            return Ok(match n.kind {
                3 => PqzAnonAuditAmount::Pending,
                _ => PqzAnonAuditAmount::Public {
                    amount: n.w.to_string(),
                },
            });
        }
        let code = self.w.kept.code(self.w.h, &n.outBlob).await?;
        let v = match copy_version(&code) {
            Ok(v) => v,
            Err(none) => return Ok(none),
        };
        let Some(slot) = self.slot(n.auditorEpoch) else {
            return Ok(PqzAnonAuditAmount::NotThisKey);
        };
        let (k, at) = match self.own(v).await? {
            None => return Ok(PqzAnonAuditAmount::NotThisKey),
            Some((Own::Scoped(..), _)) => return Ok(PqzAnonAuditAmount::NoRead),
            Some((Own::Registry(k), at)) => (*k, at),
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
        let (who, version) = (self.w.who, l.keyVersion);
        let (ua, chain_id, hash) = (who.ua, who.chain_id, l.proofHash.0);
        let (key_of, epoch) = (s.key.0, l.pqzVerifierEpoch);
        let verifier = verifiers.get(&epoch).copied();
        // the landed proof before any other, the kept one before a given one
        let mut at = at;
        at.sort_by_key(|(e, _)| !e.landed(&hash));
        who.sdk
            .heavy(move || match key {
                Own::Registry(k) => {
                    let hash = pqz_key_hash(&crate::text::unhex(&record.key)?)?;
                    let body = json!({"ua": hex(&ua), "words": words, "record": {"scope": 1,
                        "version": version, "pqzKeyHash": hex(&hash), "openKemHash": hex(&[0; 32])}});
                    let keys = PqzPoolHandles {
                        pqz: Some(&k.1),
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
                Own::Scoped(_open, k) => {
                    let keys = PqzPoolHandles {
                        auditor: Some(&k),
                        ..Default::default()
                    };
                    let token = |k: &str| {
                        let v = words.get("token").and_then(|t| t.get(k));
                        v.cloned().ok_or(SdkError::Internal)
                    };
                    let domain = json!({"contract": token("token")?, "chainId": chain_id, "chainUid": token("chainUid")?});
                    let body = |e: &Evidence| {
                        json!({"ua": hex(&ua), "words": words, "domain": domain, "op": e.op, "proof": e.proof})
                    };
                    let open = |e: &Evidence| number(&free("poolLinkRead", &body(e), &keys)?);
                    let statement =
                        |e: &Evidence| Ok(pqz_pool_link_statement(&bytes(&body(e))?, &k)?);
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
    let Scanned { st, end } = super::scan::read(&reader, fin, &was, true).await?;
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
    };

    // the epoch word of each hidden deposit that names this auditor: public, by the pages alone
    let offchain = f.space.scope.is_some();
    let named = st
        .held
        .sinks
        .iter()
        .filter(|s| !offchain && s.no < f.deposits && s.auditor == a.ua);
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
        out.spends.push(PqzAnonAuditSpend {
            nullifier_key: hex(&key),
            kind: s.nullifier.kind,
            recipient: p.payee(s).await?.map(|u| hex(&u)),
            fee: s.nullifier.fee.to_string(),
            amount: p.paid(s).await?,
            link,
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

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl crate::confidential::Confidential {
    /// The pool of `req.token` as its auditor sees it at a final block (PQP-0116's auditor row): every deposit and spend in order,
    /// amounts and links read with the auditor's own PQZ keys. On an `OFFCHAIN` token a link is read only where its landed proof
    /// verifies here; what it was verified with is kept sealed, and no later audit asks for that transaction again. A record that
    /// is not read says why at its place. `Argument`: a key that is no UA's PQZ key; `PqzOpeningUnsupported`: an `OFFCHAIN` token
    /// with its own key and no opening, refused whole on its configuration; else [`Self::pqz_anon_scan`]'s errors.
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
