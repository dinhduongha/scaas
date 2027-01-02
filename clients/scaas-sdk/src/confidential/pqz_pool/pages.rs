// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's public state as a scan reads it (PQZ anonymity L4 Tasks 7 and 8 as changed by the key-refresh plan's Tasks 3 to
//! 7; PQP-0092, PQP-0117 "Reads"; PKR-0003, PKR-0006; ARCH-POS-0031): every list of the pool from the reader's last position
//! to its end in whole ordered pages, the bytes of every pointer a page names in position order, the keys its blobs name.
//! What is asked is a function of the pin's public state, the kept public state, the reader's UA and the sources' answers.
//! No request names a nullifier, a deposit number, a label, a leaf or a change index because it is the reader's.
//!
//! - **One source.** Each answer is one unit ([`Pin::read`]) of the node, or the agreeing group, that named the final block.
//! - **A long read** goes on at a later final block of the same source, at most [`PINS`] in one scan. A source fails by a
//!   failed answer at a block it still names as its last, by naming one below the last read, by a count below what it gave
//!   itself, and by a tree that is not its own root.
//! - **What moves behind a cursor**: a step 2 (the completion log names it, its deposit page is read again), an exclusion (a
//!   new `assocEpoch`: every deposit page again), and once a day, for the display, the pages that hold a pending deposit.
//! - **Roots.** The note tree and, under `CHAIN_DERIVED`, the association tree are rebuilt by `ua-rs` and held to the block's
//!   newest roots before a scan matches anything.
//! - **What a key decided.** A credit, a payout or a link that a secret key does not read, and a record or a spend that a key or a match
//!   chose, is shown as its own line's state and asks for nothing: a request that told it, in this scan or a later one, would answer
//!   whoever served it (ARCH-POS-0013, PQP-0117's Change of 2026-12-27). A false one stays kept until the user reads from position 0
//!   again (`pqz_anon_replay`).
//!
//! One read has no view: the step-1 credit's word (`sinkCredit[depositNo]`), taken as a storage word for every hidden deposit of
//! a page. PQZ ≠ Zether. UNAUDITED.
use super::door::{free, FAMILY};
use super::keys::{lists, read_parts, read_words, KeySpace, Keys, Pin, Taken};
use super::tax::{page_reads, PageReads};
use super::tip::Tip;
use crate::confidential::pqz::{field, ns, PQZ_KINDS};
use crate::confidential::pqz_received::{
    abi::{secondAuditorTaxedEntryCall, taxedBlobCall, TaxedBlobView},
    taxed_blob as record,
};
use crate::confidential::words::{
    add, be, class_kind, code_within, map_slot, payment_kem_at, rec_slot, word, CLASS_TOKEN,
    CODE_MAX, PURPOSE, W,
};
use crate::line::{each, malformed, view_at, view_within, At, Line};
use crate::text::hex;
use crate::SdkError;
use alloy::primitives::{Address, B256, B512};
use alloy::sol_types::SolCall;
use scaas_rpc::evm::{BatchCall, EvmPool};
use scaas_rpc::pool::{BlockChoice, ReadBy, ReadError, Source};
use scaas_ua::facade::pqz::{SecondAt, SecondTax, TaxedBlob};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use scaas_ua::facade::pqz_path;
use scaas_ua::facade::pqz_pool::{
    PqzPoolHandles, POOL_CREATOR_MEMO, POOL_KEM_CT, POOL_SEALED_NOTE,
};
use scaas_ua::pqz3k::OPENING;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};

pub(crate) mod abi {
    alloy::sol! {
        #[derive(Debug, Default, PartialEq, Eq)]
        struct PqzPoolDigest { uint256 w0; uint256 w1; }
        #[derive(Debug, Default, PartialEq, Eq)]
        struct PqzPoolConfig {
            uint8 mode; uint8 hashMatrix; uint8 hashKind; uint8 ragequitMode; uint8 associationMode; bytes32 aspUA;
            bool auditorLink; uint64[] denominations; uint64 maxFee;
        }
        #[derive(Debug, Default, PartialEq, Eq)]
        struct PqzPoolDepositRecord {
            bytes32 depositor; bytes32 entryRef; PqzPoolDigest commitment; bytes16 salt; uint64 sendCounter; uint64 keyVersion;
            uint64 denomination; uint32 leafIndex; uint8 source; uint8 status; bool excluded;
            bytes32 excludeRef; bytes32 proofHash;
        }
        #[derive(Debug, Default, PartialEq, Eq)]
        struct PqzPoolNullifierRecord {
            address outBlob; uint32 auditorEpoch; uint64 w; bytes16 salt; uint64 fee; uint32 changeIndex; uint8 kind;
            uint64[2] vMemo; bytes32 recipient; bytes32 feeRecipient; bytes32 proofHash;
        }
        #[derive(Debug, Default, PartialEq, Eq)]
        struct PqzPoolStepARecord {
            PqzPoolDigest cw; bytes32 recipient; bytes8 wMemo; uint64 feeB; uint32 auditorEpoch; bool consumed;
            bytes32 proofHash;
        }
        #[derive(Debug, Default, PartialEq, Eq)]
        struct PqzPoolLinkRecord {
            PqzPoolDigest linkCommit; address blob; uint64 feeL; uint32 auditorEpoch; bool linked; uint64 keyVersion;
            bytes32 proofHash; uint32 pqzVerifierEpoch;
        }
        #[derive(Debug, Default, PartialEq, Eq)]
        struct PqzPoolSpendRecord {
            bytes32 key; uint8 spendEvent; PqzPoolNullifierRecord nullifier; PqzPoolStepARecord stepA; PqzPoolLinkRecord link;
        }
        #[derive(Debug, Default, PartialEq, Eq)]
        struct PqzPoolDelivery { uint8 kemScheme; bytes kemCt; bytes sealedNote; bytes creatorMemo; }
        #[derive(Debug, Default, PartialEq, Eq)]
        struct PqzPoolDeliveryRecord { uint32 leafIndex; uint64 depositNo; PqzPoolDelivery delivery; }
        struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
        #[derive(Debug, Default, PartialEq, Eq)]
        struct PqzPoolStepASecondAuditorRecord { PqzPoolStepARecord stepA; bytes32 secondAuditorUA; bytes32 payId; }
        #[derive(Debug, Default, PartialEq, Eq)]
        struct SecondAuditorRecord {
            bytes32 secondAuditorUA; uint64 index; bool stateCopy; bool pool; uint8 legs; uint8 form; uint64 landedBlock;
            bytes32 payId; uint64 keyVersion; address blob; bool split; address other;
        }
        /// What is kept of a spend with a second auditor, by its key: no view's answer. `entryRef` 0: not landed.
        #[derive(Debug, Default, PartialEq, Eq)]
        struct SecondSpend { bytes32 key; bytes32 secondAuditorUA; bytes32 payId; bytes32 entryRef; bytes32 meta; bool split; }

        #[derive(Debug, Default)]
        struct PqzVerifyConfig {
            uint8 pqzVerifyMode; bytes32 verifier; bool fixed_; uint32 pqzVerifierEpoch; bytes32 pending; uint64 eta;
            uint64 noticePeriod; uint64 verifierFee; uint64 verifierFeeMax; uint64 verifierFeePending; uint64 verifierFeeEta;
            bool pqzOwnKey; bool pqzOpening;
        }
        function pqzVerifyConfig() external view returns (PqzVerifyConfig);
        function admin() external view returns (bytes32);
        function poolOn() external view returns (bool);
        function poolConfig() external view returns (PqzPoolConfig);
        function poolPsid() external view returns (bytes32);
        function poolExclude(uint64 depositNo, bytes32 ref, PqzPoolDigest[] path, bytes32 chainUid) external;
        function poolAssocStep() external view returns (uint8);
        function poolWithdrawForm() external view returns (uint8);
        function poolRoots() external view returns (PqzPoolDigest[30] roots, uint64 rootCount);
        function poolAssocRoots() external view returns (PqzPoolDigest[30] roots, uint64 rootCount, uint64 assocEpoch);
        function poolAspRoots() external view returns (PqzPoolDigest[30] roots, uint64 aspSeq);
        function poolNextIndex() external view returns (uint64);
        function poolReservedLeaves() external view returns (uint64);
        function poolDepositCount() external view returns (uint64);
        function poolDeliveryCount() external view returns (uint64);
        function poolLeaves(uint64 from, uint64 count) external view returns (PqzPoolDigest[]);
        function poolDeposits(uint64 from, uint64 count) external view returns (PqzPoolDepositRecord[]);
        function poolDeliveries(uint64 from, uint64 count) external view returns (PqzPoolDeliveryRecord[]);
        function poolCompletions(uint64 from, uint64 count) external view returns (uint64[] depositNos, uint64 completionCount);
        function poolSpends(uint64 from, uint64 count) external view returns (PqzPoolSpendRecord[] spends, uint64 spendCount);
        function poolSecondAuditorSpends(uint64 from, uint64 count) external view returns (PqzPoolStepASecondAuditorRecord[] records, uint64 spendCount);
        function poolTaxPsid() external view returns (bytes32);
        function secondAuditorOf(bytes32 ref) external view returns (SecondAuditorRecord);
        function auditorUAOf(bytes32 entryRef) external view returns (bytes32);

        function pqzKeyLatest(bytes32 ua) external view returns (uint64);
        function pqzScopedKeyLatest(bytes32 ua, address scope) external view returns (uint64);
        function pqzKeyAt(bytes32 ua, uint64 version) external view returns (address ptr, bytes32 pqzPopHash, bool proven);
        function pqzScopedKeyAt(bytes32 ua, address scope, uint64 version) external view returns (address ptr, bytes32 pqzPopHash, bool proven);
        function pqzOpenKemAt(bytes32 ua, address scope, uint64 version) external view returns (KemKey);
        function paymentKemCount(bytes32 ua, uint8 family) external view returns (uint256);
        function paymentKemVersions(bytes32 ua, uint8 family, uint256 from, uint256 n) external view returns (uint64[] versions);
        function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view returns (KemKey kem, bytes32 kemPkHash, bytes sig);
    }
}
use abi::*;
pub(crate) use abi::{
    PqzPoolDeliveryRecord as Delivery, PqzPoolDepositRecord as Deposit, PqzPoolDigest as Digest,
    PqzPoolSpendRecord as Spend, SecondSpend,
};

/// The records of one page (the views' `count` bound) and of one unit: the same for every reader.
const PAGE: u64 = 100;
pub(crate) const RUN: u64 = 5 * PAGE;
/// The pins one scan takes at most, over all its sources (PKR-0006's B).
pub(crate) const PINS: u32 = 16;
/// The seconds of block time between two sweeps of the pending deposits' pages (PQP-0092 (b)).
const SWEEP: u64 = 24 * 60 * 60;
/// The payment KEM versions of a UA a scan takes (PQP-0126), and the PQZ key versions of one a list is read of.
const VERSIONS_MAX: u64 = 2_048;
/// The leaves of one tree call.
pub(crate) const TREE_RUN: usize = 2_000;
/// `associationMode`: 1 `CHAIN_DERIVED`, 2 `NAMED_ASP`; `ragequitMode` 1 `CREATOR`; `source` 1 hidden, 2 public; `status` 1 in
/// the sink, 2 in the tree.
pub(crate) const CHAIN_DERIVED: u8 = 1;
pub(crate) const NAMED_ASP: u8 = 2;
pub(super) const CREATOR: u8 = 1;
pub(crate) const HIDDEN: u8 = 1;
pub(crate) const SUNK: u8 = 1;
pub(crate) const LANDED: u8 = 2;
/// The spend log's last event this SDK follows: a later release may write one it would leave out of a balance.
pub(super) const EVENTS: u8 = SECOND_TAXED_STEP_B;
/// The events of a landed step A and of its link, whose entry has no payout of its own, and of a taxed step B.
const STEP_A: u8 = 3;
const LINK: u8 = 4;
pub(crate) const TAXED_STEP_B: u8 = 6;
/// The four events with a second auditor (SAU-0033): step A, step B, the merged payout, the taxed step B.
const SECOND_STEP_B: u8 = 8;
const SECOND_MERGED: u8 = 9;
pub(crate) const SECOND_TAXED_STEP_B: u8 = 10;
/// `kind` of a nullifier: a step A's, the same made with a second auditor, a merged payout with one.
pub(crate) const KIND_STEP_A: u8 = 3;
pub(crate) const KIND_SECOND_STEP_A: u8 = 4;
pub(crate) const KIND_SECOND_MERGED: u8 = 5;
/// `scaas.pqz`'s root and the slots of `entrySecondAuditor` and `entrySecondAuditorMeta` in it (the same file).
const PQZ_ROOT: W =
    alloy::primitives::b256!("0xda865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521500")
        .0;
const SECOND_AUDITOR: u64 = 38;
const SECOND_AUDITOR_META: u64 = 39;
/// `scaas.pqz.pool`'s root and `sinkCredit`'s slot in it (`test/v2/layout/namespaces.json`).
pub(super) const POOL_ROOT: W =
    alloy::primitives::b256!("0x997b267b1521885216829dbe1f28e2ddf10c1e4e8d7d3605ae7d1a677a885100")
        .0;
const SINK_CREDIT: u64 = 332;
/// `spends`' and `links`' slots there, each by a nullifier key.
pub(super) const SPENDS: u64 = 129;
pub(super) const STEPS_A: u64 = 130;
pub(super) const LINKS: u64 = 135;

/// A pool element's 64 bytes.
pub(crate) type El = B512;

pub(crate) fn el(d: &Digest) -> El {
    El::from_slice(&[d.w0.to_be_bytes::<32>(), d.w1.to_be_bytes::<32>()].concat())
}

/// The slot of `sinkCredit[no]`.
pub(crate) fn sink_slot(no: u64) -> W {
    map_slot(&be(no), &add(&POOL_ROOT, SINK_CREDIT))
}

/// The first slots of `stepsA[key]`, `spends[key]` and `links[key]`.
pub(crate) fn step_a_slot(key: &W) -> W {
    map_slot(key, &add(&POOL_ROOT, STEPS_A))
}

pub(crate) fn spend_slot(key: &W) -> W {
    map_slot(key, &add(&POOL_ROOT, SPENDS))
}

pub(crate) fn link_slot(key: &W) -> W {
    map_slot(key, &add(&POOL_ROOT, LINKS))
}

/// The slots of the two words of an entry with a second auditor (SAU-0038).
pub(crate) fn second_slots(entry_ref: &W) -> [W; 2] {
    [SECOND_AUDITOR, SECOND_AUDITOR_META].map(|n| map_slot(entry_ref, &add(&PQZ_ROOT, n)))
}

/// Whether `s` is of a step A, made with a second auditor or without one.
pub(crate) fn step_a(s: &Spend) -> bool {
    [KIND_STEP_A, KIND_SECOND_STEP_A].contains(&s.nullifier.kind)
}

/// Whether `s` was made with a second auditor.
pub(crate) fn seconded(s: &Spend) -> bool {
    [KIND_SECOND_STEP_A, KIND_SECOND_MERGED].contains(&s.nullifier.kind)
}

/// What the chain says of a pool payout not landed yet: the parts a verifier request's statement is rebuilt from (`of`, as
/// `poolSignVerifyRequest` takes them), and the two parties that may sign it (VS-0003).
#[derive(Clone, Debug)]
pub(crate) struct Payout {
    pub of: Value,
    /// the struct's relayer as its native id; zero: none is bound
    pub relayer: W,
    pub recipient: W,
}

/// A hidden deposit's step-1 credit: its word as its page's read found it, and the UA of its entry's auditor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sink {
    pub no: u64,
    pub word: W,
    pub auditor: W,
}

impl Sink {
    pub(crate) fn blob(&self) -> Address {
        Address::from_slice(self.word.get(12..).unwrap_or_default())
    }
}

/// A PQZ key at a version a blob of the pages records, as the registry holds it: public.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KeyAt {
    pub ptr: Address,
    pub pop_hash: W,
    pub proven: bool,
    /// the key's bytes and, on an opening scope, its opening KEM key, as hex
    pub key: String,
    pub open_kem: Option<String>,
}

/// The pool's lists as read so far, each from position 0.
// ponytail: whole in memory (a delivery about 1.9 kB); per page when a pool passes ~10^6 records
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Held {
    pub leaves: Vec<El>,
    pub deposits: Vec<Deposit>,
    /// the deposits a read that stopped found excluded: not so at the last whole scan's block
    pub since: BTreeSet<u64>,
    pub completions: Vec<u64>,
    pub deliveries: Vec<Delivery>,
    pub spends: Vec<Spend>,
    pub sinks: Vec<Sink>,
    /// the record of every blob of a taxed payout, main and fee, and the payment KEM key of every envelope in them (PPX-0044)
    pub taxed: BTreeMap<Address, TaxedBlobView>,
    pub kems: BTreeMap<(W, u64), Vec<u8>>,
    /// every spend with a second auditor, by its key
    pub second: BTreeMap<B256, SecondSpend>,
    /// what each delivery's last trial rested on, by position ([`super::scan`])
    pub evidence: Vec<W>,
    /// the code of each pointer and the key at each version the pages named, of this read; an earlier one's is in the store
    pub codes: BTreeMap<Address, Vec<u8>>,
    pub keys: BTreeMap<(W, u64), KeyAt>,
    /// those the store has
    pub stored: (BTreeSet<Address>, BTreeSet<(W, u64)>),
}

/// A final block as its source named it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Block {
    pub number: u64,
    pub hash: W,
    pub time: u64,
}

/// Where the read stands: public, kept beside the lists.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Pos {
    /// the last pin, and the source that gave it
    pub at: Option<Block>,
    pub source: Option<ReadBy>,
    /// how every kept answer was read
    pub by: BTreeSet<ReadBy>,
    /// the association epoch the deposits' flags are of
    pub epoch: Option<u64>,
    /// the block time of the last sweep
    pub swept: u64,
    /// the completions applied
    pub applied: usize,
    /// the trees' states over the leaves and over the deposits settled for good
    pub tree: Value,
    pub assoc: Value,
    /// the UAs the pages named whose key list is still to read, and the versions their blobs record, not read yet
    pub named: BTreeSet<W>,
    pub recorded: BTreeSet<(W, u64)>,
    /// the payment KEM versions their envelopes name, not read yet
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub sealed: BTreeSet<(W, u64)>,
    /// PKR-0005's round: the sources asked in it, by their places in the list, and the endpoint that did not answer
    pub asked: Vec<Vec<usize>>,
    pub silent: Option<usize>,
    /// the reader's payment KEM versions every kept delivery was tried under
    pub tried: Vec<(u64, W)>,
    /// a blob, of any record and whoever reads, names a key version without its key: the next scan reads every list from position 0
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unread: bool,
}

impl Pos {
    /// A version a blob names has no key in the source's answers: one of the two is false.
    pub(crate) fn lacks(&self) -> bool {
        !(self.recorded.is_empty() && self.sealed.is_empty())
    }
}

/// What a scan keeps of the public state.
#[derive(Clone, Debug, Default)]
pub(crate) struct State {
    pub held: Held,
    pub keys: Keys,
    pub pos: Pos,
}

impl State {
    /// Drops the deliveries and the spends past the first `deliveries` and `spends`, before another source goes on with the read: no root
    /// proves them, so those of a read are its last source's own (PQP-0117's Change of 2026-12-23).
    pub(crate) fn unproved_since(&mut self, (deliveries, spends): (usize, usize)) {
        let h = &mut self.held;
        h.deliveries.truncate(deliveries);
        h.spends.truncate(spends);
        let of = h
            .spends
            .iter()
            .flat_map(|s| [s.nullifier.outBlob, s.link.blob]);
        let mut left: BTreeSet<Address> = of.chain(h.sinks.iter().map(Sink::blob)).collect();
        let fees = h.taxed.iter().filter(|(a, _)| left.contains(*a));
        let fees: Vec<Address> = fees.map(|(_, r)| r.other).collect();
        left.extend(fees);
        h.taxed.retain(|a, _| left.contains(a));
        let keys: BTreeSet<B256> = h.spends.iter().map(|s| s.key).collect();
        h.second.retain(|k, _| keys.contains(k));
        h.codes.retain(|a, _| left.contains(a));
    }
}

/// What a pin's source says of the token at its block, beside the lists' lengths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Facts {
    pub time: u64,
    /// the block of the read's last pin is still there
    canonical: bool,
    /// the word of the token's modes, whole: what an auditor's read is checked against
    pub mode: W,
    pub matrix: u8,
    pub creator: bool,
    pub association: u8,
    step: u8,
    pub psid: W,
    /// the token's own PQZ proof system
    pub system: W,
    pub opening: bool,
    pub space: KeySpace,
    line: Vec<Address>,
    /// the auditor's UA of every epoch, the last the active one's; none without an auditor
    pub auditors: Vec<W>,
    pub leaves: u64,
    pub deposits: u64,
    pub deliveries: u64,
    pub completions: u64,
    pub spends: u64,
    root: El,
    assoc_root: El,
    pub epoch: u64,
    /// the ASP's roots, newest first
    pub asp: Vec<El>,
    pub asp_seq: u64,
    /// the reader's own payment KEM versions of this pool's family, each with its key's hash
    pub versions: Vec<(u64, W)>,
}

impl Facts {
    /// `(opening, auditor)`: what the lengths of the token's blobs follow from.
    fn form(&self) -> (bool, bool) {
        (self.opening, !self.auditors.is_empty())
    }
}

/// What an issuance reads of its token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Issuance {
    pub token: super::door::Token,
    /// the UA's own current key, where a hidden payout is offered
    pub own: Option<super::keys::Current>,
}

/// A pin's answer to [`Reader::facts`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum Told {
    Facts(Box<Facts>),
    /// what the token or its registry is: no source is asked again
    Refused(Refusal),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    Uncatalogued,
    OtherChain,
    NoPool,
    ManyVersions,
    /// a registry without the rotation lists' views (PKR-0003)
    NoLists,
    /// to its auditor, who did not accept it: an `OFFCHAIN` token with its own key and no opening (CTR-PQZ-0037)
    KeyExposed,
}

/// [`Reader::pooled`].
pub(super) struct Pooled {
    pub config: PqzPoolConfig,
    pub offchain: bool,
    pub opening: bool,
    pub step: u8,
    pub known: Known,
}

/// What the token's state says of the slots a later entry finds written (contract spec §10, "Admission counts what the known state
/// allows").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Known {
    /// the association tree's root node is written: an insertion or an exclusion wrote it, never the token's creation
    pub rooted: bool,
    /// created with an auditor list (bit 32, ABS-0008): an audited entry writes its own word
    pub listed: bool,
    /// a step 1 made now takes the last reservation, none outstanding
    pub last: bool,
}

impl From<Refusal> for SdkError {
    fn from(r: Refusal) -> SdkError {
        match r {
            Refusal::Uncatalogued => SdkError::TokenUncatalogued,
            Refusal::OtherChain => SdkError::ChainProfileMismatch,
            Refusal::NoPool | Refusal::ManyVersions => SdkError::Argument,
            Refusal::NoLists => SdkError::AbiMismatch,
            Refusal::KeyExposed => SdkError::TokenKeyExposureNotAccepted,
        }
    }
}

/// How one source ended.
#[derive(Debug)]
pub(crate) enum End {
    /// everything read at one final block, the trees equal to its roots
    Whole(Box<Facts>),
    /// the scan's pins are spent
    Spent(SdkError),
    /// this source failed: the next one is taken, on what was read
    Failed(SdkError),
    /// what was read is no prefix of this source's canonical state: from position 0 at it
    Fresh,
    /// what was read gives another tree than the block's roots, or its records contradict what this source answers of them
    Untrue,
}

/// One pool, read for one UA.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a> {
    pub pool: &'a EvmPool,
    pub factory: Address,
    pub chain_uid: W,
    pub token: Address,
    pub ua: W,
}

/// The node answered words that do not hold together.
pub(crate) fn node_fault() -> SdkError {
    SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed {
        last: None,
        failover_revert: None,
    })
}

/// The pages `(from, count)` of the positions `from..to`.
pub(super) fn pages(from: u64, to: u64) -> impl Iterator<Item = (u64, u64)> {
    (from..to)
        .step_by(PAGE as usize)
        .map(move |f| (f, PAGE.min(to - f)))
}

/// The ABI bytes of one record of a page.
pub(super) const DIGEST: usize = fixed::<Digest>();
pub(super) const DEPOSIT: usize = fixed::<Deposit>();
pub(super) const SPEND: usize = fixed::<Spend>();
const SECOND_STEP: usize = fixed::<PqzPoolStepASecondAuditorRecord>();
pub(super) const SECOND: usize = fixed::<SecondSpend>();
pub(super) const NUMBER: usize = 32;
/// Its offset, its two numbers and the offset of the delivery, that one's scheme and three offsets, then the three values.
pub(super) const DELIVERY: usize = 32 * 8
    + 32 * 3
    + POOL_KEM_CT.next_multiple_of(32)
    + POOL_SEALED_NOTE.next_multiple_of(32)
    + POOL_CREATOR_MEMO.next_multiple_of(32);

const fn fixed<T: alloy::sol_types::SolType>() -> usize {
    match T::ENCODED_SIZE {
        Some(n) => n,
        None => 0,
    }
}

/// The page view `c` of `n` records of `size` bytes each. The answer has at most the bytes of its list, the offset and the length of
/// it and one number beside: more is refused before any of it is decoded.
pub(super) async fn page<C: SolCall>(
    pool: &EvmPool,
    at: &At,
    token: Address,
    c: C,
    (n, size): (u64, usize),
) -> Result<C::Return, ReadError> {
    view_within(pool, at, token, c, 3 * 32 + n as usize * size).await
}

/// `r` as a page of `n` records.
pub(super) fn whole<T>(at: &At, r: Vec<T>, n: u64) -> Result<Vec<T>, ReadError> {
    match r.len() as u64 == n {
        true => Ok(r),
        false => Err(malformed(at, "a pool page short of its count")),
    }
}

/// The key versions an op blob records (its tail, op 1's layout): the recipient's, then the auditor's. `None`: a blob without the
/// origin of its payment (PFS-0003) too, whose tail says something else.
pub(crate) fn blob_versions(code: &[u8]) -> Option<Vec<u64>> {
    let t = pqz_path::tail(code.get(1..)?).ok()?;
    let least = 16 + PKP + VP + 32;
    ((1..=2).contains(&t.kv.len()) && t.r_len >= least).then_some(t.kv)
}

/// Whom the payout of the spend `s` is for, `code` its blob's: a step A's record names it; a merged or a ragequit's hidden payout
/// names it in the blob alone (`_payoutBlob`: `STOP ‖ salt ‖ P(u) ‖ P(v)` once or twice `‖ to`), as the nullifier's `recipient` is a
/// linked public withdraw's. A node's word until the wallet's own payout seed, which takes it, gives the blob's ciphertext again.
pub(crate) fn paid_to(s: &Spend, code: &[u8]) -> Option<W> {
    if !s.stepA.recipient.is_zero() {
        return Some(s.stepA.recipient.0);
    }
    let from = 1 + 16 + PKP + VP * blob_versions(code)?.len();
    code.get(from..from + 32)?.try_into().ok()
}

/// The head's rings, each newest first: what a proof is made against, never a note shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Head {
    pub number: u64,
    pub roots: Vec<El>,
    pub assoc: Vec<El>,
    pub epoch: u64,
    pub asp: Vec<El>,
}

/// The roots of a ring after `n` pushes, newest first.
fn ring(r: &[Digest; 30], n: u64) -> Vec<El> {
    let at = |i: u64| r.get(((n - 1 - i) % 30) as usize).map(el);
    (0..n.min(30)).filter_map(at).collect()
}

/// The payment KEM versions `ua` published in this pool's family, each with its key's hash, in the order of their publication. `None`:
/// more than [`VERSIONS_MAX`].
pub(crate) async fn kem_versions(
    pool: &EvmPool,
    at: &At,
    registry: Address,
    ua: W,
) -> Result<Option<Vec<(u64, W)>>, ReadError> {
    let kems = paymentKemCountCall {
        ua: ua.into(),
        family: FAMILY,
    };
    let kems = view_at(pool, at, registry, kems).await?;
    let Some(kems) = u64::try_from(kems).ok().filter(|n| *n <= VERSIONS_MAX) else {
        return Ok(None);
    };
    let versions = each(pages(0, kems), |(from, n)| async move {
        let c = paymentKemVersionsCall {
            ua: ua.into(),
            family: FAMILY,
            from: alloy::primitives::U256::from(from),
            n: alloy::primitives::U256::from(n),
        };
        whole(at, page(pool, at, registry, c, (n, NUMBER)).await?, n)
    });
    let versions = each(versions.await?.concat(), |version| async move {
        let c = paymentKemAtCall {
            ua: ua.into(),
            family: FAMILY,
            version,
        };
        let k = view_at(pool, at, registry, c).await?;
        Ok((version, k.kemPkHash.0))
    });
    Ok(Some(versions.await?))
}

async fn rings(pool: &EvmPool, at: &At, token: Address) -> Result<Head, ReadError> {
    let notes = view_at(pool, at, token, poolRootsCall {}).await?;
    let assoc = view_at(pool, at, token, poolAssocRootsCall {}).await?;
    let asp = view_at(pool, at, token, poolAspRootsCall {}).await?;
    Ok(Head {
        number: at.number,
        roots: ring(&notes.roots, notes.rootCount),
        assoc: ring(&assoc.roots, assoc.rootCount),
        epoch: assoc.assocEpoch,
        asp: ring(&asp.roots, asp.aspSeq),
    })
}

/// The records of [`Reader::payout`]: each by its name, its first slot and its words.
type Records = Vec<(&'static str, (W, Vec<W>))>;

#[derive(Clone, PartialEq)]
struct Read {
    rules: Value,
    records: Records,
    /// whom the payout is encrypted to, by its name in the rebuild's read
    to: Vec<(&'static str, W, super::keys::Current)>,
}

fn epoch_of(b: &[u8]) -> u64 {
    b.iter().fold(0, |a, b| (a << 8) | u64::from(*b))
}

impl Reader<'_> {
    /// The rings at the head, one node's answer for all of them. The answer names no label and no leaf.
    pub(crate) async fn head(&self) -> Result<Head, SdkError> {
        let (pool, token) = (self.pool, self.token);
        let a = pool.read_at_block(BlockChoice::Latest, PURPOSE, |at| async move {
            rings(pool, &at, token).await
        });
        Ok(a.await?.value)
    }

    /// `poolWithdrawForm()` and whether the token has the auditor link.
    pub(crate) async fn form(&self) -> Result<(u8, bool), SdkError> {
        let (pool, token) = (self.pool, self.token);
        let a = pool.read_at_block(BlockChoice::Latest, PURPOSE, |at| async move {
            let link = match self.config(&at).await? {
                Ok((config, _, _)) => config.auditorLink,
                Err(r) => return Ok(Err(r)),
            };
            let form = view_at(pool, &at, token, poolWithdrawFormCall {}).await?;
            Ok(Ok((form, link)))
        });
        Ok(a.await?.value?)
    }

    /// What a withdraw of any note is proved on at the head, in one read: the token's words and rings, the leaves after the `kept`
    /// ones, under `CHAIN_DERIVED` every deposit; `own`: the reader's own current key too, for a credit to itself. The same requests
    /// whatever the note.
    // ponytail: every deposit at one head block, as [`Self::exclusion_path`]; a cursor over kept pages when a pool outgrows a node's
    // head window
    pub(crate) async fn tip(&self, kept: usize, own: bool) -> Result<Tip, SdkError> {
        let (pool, token, kept) = (self.pool, self.token, kept as u64);
        let a = pool.read_at_block(BlockChoice::Latest, PURPOSE, |at| async move {
            let at = &at;
            let (config, slot0, space) = match self.config(at).await? {
                Ok(c) => c,
                Err(r) => return Ok(Err(r)),
            };
            let count = view_at(pool, at, token, poolNextIndexCall {}).await?;
            if count < kept {
                return Err(malformed(at, "a head behind the final block"));
            }
            let leaves = each(pages(kept, count), |(from, count)| async move {
                let c = poolLeavesCall { from, count };
                whole(at, page(pool, at, token, c, (count, DIGEST)).await?, count)
            });
            let deposits = match config.associationMode {
                CHAIN_DERIVED => {
                    let n = view_at(pool, at, token, poolDepositCountCall {}).await?;
                    let l = each(pages(0, n), |(from, count)| async move {
                        let c = poolDepositsCall { from, count };
                        whole(at, page(pool, at, token, c, (count, DEPOSIT)).await?, count)
                    });
                    l.await?.concat()
                }
                _ => vec![],
            };
            let auditor = field(&slot0, "auditorMode") != 0;
            let reader = match auditor {
                true => {
                    let ua = word(pool, at, token, &ns("auditorUA")).await?;
                    let key = super::keys::current(pool, at, &space, ua).await?;
                    key.map(|k| (ua, k))
                }
                false => None,
            };
            Ok(Ok(Tip {
                association: config.associationMode,
                creator: config.ragequitMode == CREATOR,
                link: config.auditorLink,
                own: match own {
                    true => super::keys::current(pool, at, &space, self.ua).await?,
                    false => None,
                },
                form: view_at(pool, at, token, poolWithdrawFormCall {}).await?,
                step: view_at(pool, at, token, poolAssocStepCall {}).await?,
                auditor,
                reader,
                opening: space.opening,
                scope: space.number(),
                head: rings(pool, at, token).await?,
                leaves: leaves.await?.iter().flatten().map(el).collect(),
                deposits,
            }))
        });
        Ok(a.await?.value?)
    }

    /// The key of a payout's second auditor `ua` at the head (`None`: none at the token's scope), and whether the token has the taxed step B
    /// (its kinds without the tax round have no `poolTaxPsid()`).
    pub(crate) async fn second_key(
        &self,
        ua: W,
    ) -> Result<(Option<super::keys::Current>, bool), SdkError> {
        let (pool, token) = (self.pool, self.token);
        let a = pool.read_at_block(BlockChoice::Latest, PURPOSE, |at| async move {
            let space = match self.config(&at).await? {
                Ok((_, _, space)) => space,
                Err(r) => return Ok(Err(r)),
            };
            let key = super::keys::current(pool, &at, &space, ua).await?;
            let taxed = match view_at(pool, &at, token, poolTaxPsidCall {}).await {
                Ok(id) => id.0 != [0; 32],
                Err(ReadError::Revert { .. }) => false,
                Err(e) => return Err(e),
            };
            Ok(Ok((key, taxed)))
        });
        Ok(a.await?.value?)
    }

    /// `poolWithdrawForm()`, fixed at the token's creation.
    pub(crate) async fn withdraw_form(&self) -> Result<u8, SdkError> {
        let (pool, token) = (self.pool, self.token);
        let a = pool.read_at_block(BlockChoice::Latest, PURPOSE, |at| async move {
            view_at(pool, &at, token, poolWithdrawFormCall {}).await
        });
        Ok(a.await?.value)
    }

    /// Who decides at the head that a payout lands, by views that name no payment.
    pub(crate) async fn verifier(&self) -> Result<super::tax::Verifier, SdkError> {
        let (pool, token) = (self.pool, self.token);
        let a = pool.read_at_block(BlockChoice::Latest, PURPOSE, |at| async move {
            let c = view_at(pool, &at, token, pqzVerifyConfigCall {}).await?;
            Ok(super::tax::Verifier {
                offchain: c.pqzVerifyMode == 1,
                fixed: c.fixed_,
                admin: view_at(pool, &at, token, adminCall {}).await?.0,
            })
        });
        Ok(a.await?.value)
    }

    /// [`Payout`] of the entry `entry` with its call's `args`, read at the head. `Argument`: another entry; `HandoffMismatch`: arguments
    /// without the entry's struct, or a step B or a link of a spend the chain has no recipient of.
    pub(crate) async fn payout(&self, entry: &str, args: &Value) -> Result<Payout, SdkError> {
        let (name, op) = match entry {
            "mtxPoolWithdraw" | "mtxPoolWithdrawStepA" => ("withdraw", "w"),
            "mtxPoolWithdrawStepB" => ("stepB", "b"),
            "mtxPoolPayWithTax" => ("payWithTax", "b"),
            "mtxPoolLink" => ("link", "l"),
            _ => return Err(SdkError::Argument),
        };
        let no = |_| SdkError::HandoffMismatch;
        let op = args.get(op).ok_or(SdkError::HandoffMismatch)?;
        let of = |k: &str| super::withdraw::field(op, k).map_err(no);
        let key = super::withdraw::nullifier_key(&of("nullifier")?);
        let relayer: [u8; 20] = of("relayer")?
            .try_into()
            .map_err(|_| SdkError::HandoffMismatch)?;
        // the taxed payout's own readers, as its struct names them; a payout without a hidden fee has no fee payee
        let mut named: Vec<(&'static str, W)> = vec![];
        if name == "payWithTax" {
            for (k, field) in [("taxAccount", "taxAccount"), ("feePayee", "feePayee")] {
                let ua = of(field)?.try_into();
                named.push((k, ua.map_err(|_| SdkError::HandoffMismatch)?));
            }
            named.retain(|(k, ua)| *k != "feePayee" || *ua != [0; 32]);
        }
        let named = &named;
        let (pool, token) = (self.pool, self.token);
        let a = pool.read_at_block(BlockChoice::Latest, PURPOSE, |at| async move {
            let at = &at;
            let (config, slot0, space) = match self.config(at).await? {
                Ok(c) => c,
                Err(r) => return Ok(Err(r)),
            };
            let form = view_at(pool, at, token, poolWithdrawFormCall {}).await?;
            let on = field(&slot0, "auditorMode") != 0;
            let rules = json!({"creator": config.ragequitMode == CREATOR, "association": config.associationMode != 0,
                "auditorLink": config.auditorLink, "withdrawForm": form, "auditor": on, "opening": space.opening,
                "keyScope": space.number(), "readsAgreed": true});
            let words = |map: u64, n: u64| async move {
                let slot = map_slot(&key, &add(&POOL_ROOT, map));
                let all = each(0..n, |i| async move { word(pool, at, token, &add(&slot, i)).await });
                Ok::<_, ReadError>((slot, all.await?))
            };
            let mut read = Read {
                rules,
                records: vec![],
                to: vec![],
            };
            if name == "withdraw" {
                return Ok(Ok(read));
            }
            let step_a = words(STEPS_A, 4).await?;
            let to = step_a.1.get(2).copied().unwrap_or_default();
            // the epoch whose auditor the payout is encrypted to, as the record holds it
            let epoch = match name {
                "stepB" | "payWithTax" => {
                    let readers = [&[("to", to)], &named[..]].concat();
                    for (k, ua) in readers {
                        let key = super::keys::current(pool, at, &space, ua).await?;
                        read.to.extend(key.map(|key| (k, ua, key)));
                    }
                    let w = step_a.1.get(3).copied().unwrap_or_default();
                    read.records = vec![("stepA", step_a)];
                    w.get(12..16).map(epoch_of)
                }
                _ => {
                    let link = words(LINKS, 4).await?;
                    let w = link.1.get(2).copied().unwrap_or_default();
                    let spend = words(SPENDS, 5).await?;
                    // a step A leaves the recipient to its own record (VS-0003)
                    if spend.1.get(3) == Some(&[0; 32]) {
                        read.records.push(("stepA", step_a));
                    }
                    read.records.extend([("link", link), ("spend", spend)]);
                    w.get(..4).map(epoch_of)
                }
            };
            if on {
                let epoch = epoch.unwrap_or_default();
                let slot = match epoch == field(&slot0, "auditorEpoch") {
                    true => ns("auditorUA"),
                    false => map_slot(&be(epoch), &ns("auditorUAs[E]")),
                };
                let ua = word(pool, at, token, &slot).await?;
                let key = super::keys::current(pool, at, &space, ua).await?;
                read.to.extend(key.map(|key| ("auditor", ua, key)));
            }
            Ok(Ok(read))
        });
        let read = a.await?.value?;
        let mut of = json!({"rules": read.rules});
        let mut recipient = None;
        for (k, (slot, words)) in &read.records {
            let l: Vec<String> = words.iter().map(|w| hex(w)).collect();
            super::door::set(&mut of, k, json!({"slot": hex(slot), "words": l}))?;
            let at = match *k {
                "stepA" => 2,
                "spend" => 3,
                _ => continue,
            };
            let named = words.get(at).copied().filter(|w| *w != [0; 32]);
            recipient = recipient.or(named);
        }
        for (k, ua, key) in &read.to {
            super::door::set(&mut of, k, super::spend::reader(ua, key)?)?;
        }
        let recipient = match name {
            "withdraw" => super::withdraw::field(op, "recipient")
                .map_err(no)?
                .try_into()
                .ok(),
            _ => recipient,
        };
        let mut named = json!({});
        super::door::set(&mut named, name, of)?;
        Ok(Payout {
            of: named,
            relayer: crate::confidential::words::pad(&relayer),
            recipient: recipient.ok_or(SdkError::HandoffMismatch)?,
        })
    }

    /// The token at `at`'s block: catalogued, of this chain, its pool on; its modes, the word of its disclosure, and where it reads
    /// a UA's key.
    async fn config(
        &self,
        at: &At,
    ) -> Result<Result<(PqzPoolConfig, W, KeySpace), Refusal>, ReadError> {
        let (pool, token) = (self.pool, self.token);
        let rec = word(pool, at, self.factory, &rec_slot(&token.into_array())).await?;
        let code = code_within(pool, at, token, CODE_MAX).await?;
        let (class, kind) = class_kind(&rec);
        let Some((_, env)) = scaas_ua::factory::clone_env(&code)
            .filter(|_| class == CLASS_TOKEN && PQZ_KINDS.contains(&kind))
        else {
            return Ok(Err(Refusal::Uncatalogued));
        };
        if env.chain_uid != self.chain_uid {
            return Ok(Err(Refusal::OtherChain));
        }
        if !view_at(pool, at, token, poolOnCall {}).await? {
            return Ok(Err(Refusal::NoPool));
        }
        let config = view_at(pool, at, token, poolConfigCall {}).await?;
        let slot0 = word(pool, at, token, &ns("disclosureMode")).await?;
        let space = KeySpace::of(&slot0, token, Address::from(env.registry));
        Ok(Ok((config, slot0, space)))
    }

    /// What a signed direct entry reads of the token at `choice`'s block.
    pub(crate) async fn terms(
        &self,
        choice: BlockChoice,
    ) -> Result<super::public::Terms, SdkError> {
        let (pool, token) = (self.pool, self.token);
        let a = pool.read_at_block(choice, PURPOSE, |at| async move {
            let at = &at;
            let (config, slot0, space) = match self.config(at).await? {
                Ok(c) => c,
                Err(r) => return Ok(Err(r)),
            };
            Ok(Ok(super::public::Terms {
                token: super::door::Token {
                    pool: (self.chain_uid, token.into_array()),
                    set: scaas_ua::facade::pqz::pqz_set().name,
                    hash_matrix: config.hashMatrix,
                    pool_psid: view_at(pool, at, token, poolPsidCall {}).await?.0,
                },
                association: config.associationMode,
                creator: config.ragequitMode == CREATOR,
                asp: config.aspUA.0,
                asp_seq: view_at(pool, at, token, poolAspRootsCall {}).await?.aspSeq,
                offchain: space.scope.is_some(),
                space,
                step: view_at(pool, at, token, poolAssocStepCall {}).await?,
                link: config.auditorLink,
                auditor: field(&slot0, "auditorMode") != 0,
                opening: space.opening,
                hash_carry: crate::confidential::pqz::hash_carry(&slot0),
                from: super::facts::start(pool, at, token).await?,
            }))
        });
        Ok(a.await?.value?)
    }

    /// The token's pool words a price reads, at `at`'s block.
    pub(super) async fn pooled(&self, at: &At) -> Result<Result<Pooled, Refusal>, ReadError> {
        let (pool, token) = (self.pool, self.token);
        let (config, slot0, space) = match self.config(at).await? {
            Ok(c) => c,
            Err(r) => return Ok(Err(r)),
        };
        let r = view_at(pool, at, token, poolAssocRootsCall {}).await?;
        let next = view_at(pool, at, token, poolNextIndexCall {}).await?;
        let reserved = view_at(pool, at, token, poolReservedLeavesCall {}).await?;
        Ok(Ok(Pooled {
            config,
            offchain: space.scope.is_some(),
            opening: space.opening,
            step: view_at(pool, at, token, poolAssocStepCall {}).await?,
            known: Known {
                // creation sets the ring's first root alone; an exclusion that writes the tree restarts the ring and moves the epoch
                rooted: r.rootCount > 1 || r.assocEpoch > 0,
                listed: crate::confidential::pqz::auditor_list(&slot0),
                last: reserved == 0 && next == u64::from(u32::MAX),
            },
        }))
    }

    /// The association path an exclusion of deposit `no` names now (PQP-0037), rebuilt from the token's deposit pages and checked
    /// against its newest association root: 32 siblings where the leaf goes in at step 1, none where at step 2. The number is in
    /// no request of its own. `None`: a pool that is not `CHAIN_DERIVED`, a deposit it does not hold or already excluded.
    // ponytail: the whole list at one head block, in one read; a cursor over kept pages when a pool outgrows a node's head window
    #[cfg_attr(not(feature = "admin"), allow(dead_code))]
    pub(crate) async fn exclusion_path(
        &self,
        no: u64,
    ) -> Result<Option<Vec<PqzPoolDigest>>, SdkError> {
        let (pool, token) = (self.pool, self.token);
        let a = pool.read_at_block(BlockChoice::Latest, PURPOSE, |at| async move {
            let at = &at;
            let (config, _, _) = match self.config(at).await? {
                Ok(c) => c,
                Err(r) => return Ok(Err(r)),
            };
            let count = view_at(pool, at, token, poolDepositCountCall {}).await?;
            if config.associationMode != CHAIN_DERIVED || no >= count {
                return Ok(Ok(None));
            }
            let rows = each(pages(0, count), |(from, count)| async move {
                let c = poolDepositsCall { from, count };
                whole(at, page(pool, at, token, c, (count, DEPOSIT)).await?, count)
            });
            let rows = rows.await?.concat();
            if usize::try_from(no)
                .ok()
                .and_then(|i| rows.get(i))
                .is_none_or(|d| d.excluded)
            {
                return Ok(Ok(None));
            }
            if view_at(pool, at, token, poolAssocStepCall {}).await? != 1 {
                return Ok(Ok(Some(vec![])));
            }
            let of = super::door::Token {
                pool: (self.chain_uid, token.into_array()),
                set: scaas_ua::facade::pqz::pqz_set().name,
                hash_matrix: config.hashMatrix,
                pool_psid: view_at(pool, at, token, poolPsidCall {}).await?.0,
            };
            let r = view_at(pool, at, token, poolAssocRootsCall {}).await?;
            let root = ring(&r.roots, r.rootCount).first().copied();
            let path = root.and_then(|root| path_of(&of.json(), &rows, no, &root).ok());
            path.map(|p| Ok(Some(p)))
                .ok_or_else(|| malformed(at, "deposits that are not the association root's"))
        });
        Ok(a.await?.value?)
    }

    /// What an issuance reads of the token at one block, the chain profile's final one `last`, and where it `offers` a hidden payout the UA's own current key record at
    /// the token's scope with the bundle that names it (PQP-0092). `PayoutBundleNotCurrent`: the UA has no such key.
    pub(crate) async fn issuance(
        &self,
        last: BlockChoice,
        offers: bool,
    ) -> Result<Issuance, SdkError> {
        let (pool, token) = (self.pool, self.token);
        let a = pool.read_at_block(last, PURPOSE, |at| async move {
            let at = &at;
            let (config, _, space) = match self.config(at).await? {
                Ok(c) => c,
                Err(r) => return Ok(Err(r)),
            };
            let t = super::door::Token {
                pool: (self.chain_uid, token.into_array()),
                set: scaas_ua::facade::pqz::pqz_set().name,
                hash_matrix: config.hashMatrix,
                pool_psid: view_at(pool, at, token, poolPsidCall {}).await?.0,
            };
            let own = match offers {
                true => super::keys::current(pool, at, &space, self.ua).await?,
                false => None,
            };
            Ok(Ok((t, own)))
        });
        let (token, own) = a.await?.value?;
        if offers && own.is_none() {
            return Err(SdkError::PayoutBundleNotCurrent);
        }
        Ok(Issuance { token, own })
    }

    /// The token, its registry and the lists' lengths at `at`'s block, in one unit. `guarded`, to an auditor who accepted no
    /// exposure: a token whose key only its holder's acceptance gives is refused on its configuration, before anything else of it is asked for.
    async fn facts(&self, at: At, last: Option<Block>, guarded: bool) -> Result<Told, ReadError> {
        let (pool, token, at) = (self.pool, self.token, &at);
        let refused = |r| Ok(Told::Refused(r));
        let (config, slot0, space) = match self.config(at).await? {
            Ok(c) => c,
            Err(r) => return refused(r),
        };
        if guarded && space.exposed() {
            return refused(Refusal::KeyExposed);
        }
        let (registry, opening) = (space.registry, space.opening);
        let line = Line::read(pool, at, registry).await?.gens().to_vec();
        for g in &line {
            match super::keys::length(pool, at, &space, *g).await {
                Err(ReadError::Revert { .. }) => return refused(Refusal::NoLists),
                r => r?,
            };
        }
        let mut auditors = vec![];
        if field(&slot0, "auditorMode") != 0 {
            let epoch = field(&slot0, "auditorEpoch");
            let earlier = each(0..epoch, |e| async move {
                word(pool, at, token, &map_slot(&be(e), &ns("auditorUAs[E]"))).await
            });
            auditors = earlier.await?;
            auditors.push(word(pool, at, token, &ns("auditorUA")).await?);
        }
        let Some(versions) = kem_versions(pool, at, registry, self.ua).await? else {
            return refused(Refusal::ManyVersions);
        };
        let notes = view_at(pool, at, token, poolRootsCall {}).await?;
        let assoc = view_at(pool, at, token, poolAssocRootsCall {}).await?;
        let asp = view_at(pool, at, token, poolAspRootsCall {}).await?;
        let count = |from, count| poolSpendsCall { from, count };
        let done = poolCompletionsCall { from: 0, count: 0 };
        Ok(Told::Facts(Box::new(Facts {
            time: pool.timestamp_at(at).await?,
            canonical: match last {
                Some(b) if b.number <= at.number => pool.hash_at(at, b.number).await?.0 == b.hash,
                _ => true,
            },
            mode: slot0,
            matrix: config.hashMatrix,
            creator: config.ragequitMode == CREATOR,
            association: config.associationMode,
            step: view_at(pool, at, token, poolAssocStepCall {}).await?,
            psid: view_at(pool, at, token, poolPsidCall {}).await?.0,
            system: word(pool, at, token, &ns("psid")).await?,
            opening,
            space,
            line,
            auditors,
            leaves: view_at(pool, at, token, poolNextIndexCall {}).await?,
            deposits: view_at(pool, at, token, poolDepositCountCall {}).await?,
            deliveries: view_at(pool, at, token, poolDeliveryCountCall {}).await?,
            completions: view_at(pool, at, token, done).await?.completionCount,
            spends: view_at(pool, at, token, count(0, 0)).await?.spendCount,
            root: ring(&notes.roots, notes.rootCount)
                .first()
                .copied()
                .ok_or_else(|| malformed(at, "a root ring with no root"))?,
            assoc_root: ring(&assoc.roots, assoc.rootCount)
                .first()
                .copied()
                .unwrap_or_default(),
            epoch: assoc.assocEpoch,
            asp: ring(&asp.roots, asp.aspSeq),
            asp_seq: asp.aspSeq,
            versions,
        })))
    }

    /// `st` read on at the source `src`, to its end at one block, the chain profile's final one `fin`; `guarded`: as [`Self::facts`].
    pub(crate) async fn at_source(
        &self,
        fin: BlockChoice,
        src: &[usize],
        st: &mut State,
        pins: &mut u32,
        guarded: bool,
    ) -> Result<End, SdkError> {
        let mut lost: Option<(u64, SdkError)> = None;
        loop {
            if *pins == PINS {
                return Ok(End::Spent(lost.map_or_else(node_fault, |(_, e)| e)));
            }
            *pins += 1;
            let last = st.pos.at;
            let told = self
                .pool
                .read_at_block_from(fin, PURPOSE, Source::These(src), |at| {
                    self.facts(at, last, guarded)
                })
                .await;
            let a = match told {
                Ok(a) => a,
                Err(e) => return Ok(End::Failed(e.into())),
            };
            let f = match a.value {
                Told::Facts(f) => *f,
                Told::Refused(r) => return Err(r.into()),
            };
            // the block it failed at is still its last one: no state was lost, the source failed
            if let Some((n, e)) = lost.take() {
                if a.number <= n {
                    return Ok(End::Failed(e));
                }
            }
            if last.is_some_and(|b| a.number < b.number) {
                return Ok(End::Failed(node_fault()));
            }
            let by = self.pool.read_by(&a.members);
            let h = &st.held;
            let short = f.leaves < h.leaves.len() as u64
                || f.deposits < h.deposits.len() as u64
                || f.deliveries < h.deliveries.len() as u64
                || f.completions < h.completions.len() as u64
                || f.spends < h.spends.len() as u64;
            if short && st.pos.source.as_ref() == Some(&by) && f.canonical {
                return Ok(End::Failed(node_fault()));
            }
            if short || !f.canonical {
                return Ok(End::Fresh);
            }
            let pin = Pin {
                pool: self.pool,
                number: a.number,
                hash: a.hash,
                source: Source::These(src),
            };
            st.pos.source = Some(by.clone());
            st.pos.by.insert(by.clone());
            st.pos.at = Some(Block {
                number: a.number,
                hash: a.hash.0,
                time: f.time,
            });
            match self.pin(&pin, &f, &by, st).await {
                Ok(Taken::Whole) => {
                    return Ok(match rooted(self, &f, st)? {
                        true => End::Whole(Box::new(f)),
                        false => End::Untrue,
                    })
                }
                Ok(Taken::Restart) => return Ok(End::Fresh),
                Ok(Taken::Failed) => return Ok(End::Failed(node_fault())),
                Ok(Taken::Untrue) => return Ok(End::Untrue),
                Err(e @ SdkError::PoolReleaseUnsupported) => return Err(e),
                Err(e) => lost = Some((a.number, e)),
            }
        }
    }

    /// Everything not read yet, at one pin. What was answered stands, also where the pin is lost.
    async fn pin(
        &self,
        pin: &Pin<'_>,
        f: &Facts,
        by: &ReadBy,
        st: &mut State,
    ) -> Result<Taken, SdkError> {
        let State { held: h, keys, pos } = st;
        if h.deposits.is_empty() {
            pos.swept = f.time;
        }
        pos.epoch.get_or_insert(f.epoch);
        let next = |have: usize, end: u64| {
            let from = have as u64;
            (from < end).then(|| (from, end.min(from + RUN)))
        };
        while let Some(r) = next(h.leaves.len(), f.leaves) {
            h.leaves.extend(self.leaves(pin, r).await?);
        }
        while let Some(r) = next(h.deposits.len(), f.deposits) {
            let recs = self.deposits(pin, r).await?;
            let (sinks, codes) = self.sinks(pin, r.0, &recs, f.form()).await?;
            for (s, code) in sinks.iter().zip(&codes) {
                let auditor = blob_versions(code).and_then(|v| v.get(1).copied());
                if let Some(v) = auditor.filter(|_| s.auditor != [0; 32]) {
                    pos.named.insert(s.auditor);
                    pos.recorded.insert((s.auditor, v));
                }
            }
            // the reader's own step 1s, by the records' public depositor: what reads an amount of its own again
            let own = recs
                .iter()
                .filter(|d| d.source == HIDDEN && d.depositor.0 == self.ua);
            pos.recorded.extend(own.map(|d| (self.ua, d.keyVersion)));
            h.codes.extend(sinks.iter().map(Sink::blob).zip(codes));
            h.sinks.extend(sinks);
            h.deposits.extend(recs);
        }
        while let Some(r) = next(h.completions.len(), f.completions) {
            h.completions.extend(self.completions(pin, r).await?);
        }
        while let Some(r) = next(h.deliveries.len(), f.deliveries) {
            h.deliveries.extend(self.deliveries(pin, r).await?);
        }
        while let Some(r) = next(h.spends.len(), f.spends) {
            let Landed {
                recs,
                codes,
                taxed,
                named,
                second,
            } = self.spends(pin, r, h, f).await?;
            // the blob's parties are what its landing's own entry tells: a step A's or a link's names it once step B landed
            for s in recs.iter().filter(|s| pays(s)) {
                let n = &s.nullifier;
                let Some(code) = codes.get(&n.outBlob).or(h.codes.get(&n.outBlob)) else {
                    continue;
                };
                let auditor = f.auditors.get(n.auditorEpoch as usize).copied();
                let v = blob_versions(code).unwrap_or_default();
                for (ua, v) in [paid_to(s, code), auditor].into_iter().zip(v) {
                    let Some(ua) = ua else { continue };
                    pos.named.insert(ua);
                    pos.recorded.insert((ua, v));
                }
            }
            // a landed link's auditor at the version its ciphertext is under, for every reader
            for l in recs.iter().map(|s| &s.link).filter(|l| l.linked) {
                if let Some(a) = f.auditors.get(l.auditorEpoch as usize) {
                    pos.named.insert(*a);
                    pos.recorded.insert((*a, l.keyVersion));
                }
            }
            // a taxed one's, matched or not
            pos.named.extend(named.keys.iter().map(|(ua, _)| *ua));
            pos.recorded.extend(named.keys);
            pos.sealed.extend(named.kems);
            h.codes.extend(codes);
            h.taxed.extend(taxed);
            h.second.extend(second);
            h.spends.extend(recs);
        }
        if !self.moved(pin, f, h, pos).await? {
            return Ok(Taken::Untrue);
        }
        self.recorded(pin, f, h, pos).await?;
        let followed = followed(h, f);
        let (pool, space, line) = (self.pool, f.space, &f.line[..]);
        // each pin takes its tails first, whatever is left of them
        loop {
            let (k, n) = (&*keys, followed.len());
            let (l, _) = pin
                .read(|at| async move { lists(pool, &at, &space, line, k, n, 1).await })
                .await?;
            let more = l.tails.is_some();
            match keys.take(&l, &followed, by) {
                Taken::Whole if more && !keys.at_the_ends() => continue,
                Taken::Whole => break,
                t => return Ok(t),
            }
        }
        let (code, plain) = (
            |uas: &[B256], words: bool| space.code(uas, words),
            |ua: &B256| (space.registry, space.call(ua.0).into()),
        );
        read_words(pin, &BatchCall::new(&code, &plain, super::keys::WORD), keys).await?;
        read_parts(pin, &space, keys).await?;
        Ok(Taken::Whole)
    }

    async fn leaves(&self, pin: &Pin<'_>, (from, to): (u64, u64)) -> Result<Vec<El>, SdkError> {
        let (pool, token) = (self.pool, self.token);
        let unit = pin.read(|at| async move {
            let at = &at;
            let l = each(pages(from, to), |(from, count)| async move {
                let c = poolLeavesCall { from, count };
                whole(at, page(pool, at, token, c, (count, DIGEST)).await?, count)
            });
            Ok(l.await?.concat().iter().map(el).collect())
        });
        Ok(unit.await?.0)
    }

    async fn deposits(
        &self,
        pin: &Pin<'_>,
        (from, to): (u64, u64),
    ) -> Result<Vec<Deposit>, SdkError> {
        let (pool, token) = (self.pool, self.token);
        let unit = pin.read(|at| async move {
            let at = &at;
            let l = each(pages(from, to), |(from, count)| async move {
                let c = poolDepositsCall { from, count };
                whole(at, page(pool, at, token, c, (count, DEPOSIT)).await?, count)
            });
            Ok(l.await?.concat())
        });
        Ok(unit.await?.0)
    }

    /// The step-1 credits of the hidden deposits of `recs`, the first of them deposit `from`, each with its blob's code.
    async fn sinks(
        &self,
        pin: &Pin<'_>,
        from: u64,
        recs: &[Deposit],
        form: (bool, bool),
    ) -> Result<(Vec<Sink>, Vec<Vec<u8>>), SdkError> {
        let (pool, token, most) = (self.pool, self.token, op_blob(form) + 32 + 8 + 1);
        let hidden: Vec<(u64, B256)> = (from..)
            .zip(recs)
            .filter(|(_, d)| d.source == HIDDEN)
            .map(|(no, d)| (no, d.entryRef))
            .collect();
        let hidden = &hidden;
        let unit = pin.read(|at| async move {
            let at = &at;
            let l = each(hidden.iter().copied(), |(no, entry)| async move {
                let sink = Sink {
                    no,
                    word: word(pool, at, token, &sink_slot(no)).await?,
                    auditor: view_at(pool, at, token, auditorUAOfCall { entryRef: entry })
                        .await?
                        .0,
                };
                Ok((sink, blob(pool, at, sink.blob(), most).await?))
            });
            l.await
        });
        Ok(unit.await?.0.into_iter().unzip())
    }

    async fn completions(
        &self,
        pin: &Pin<'_>,
        (from, to): (u64, u64),
    ) -> Result<Vec<u64>, SdkError> {
        let (pool, token) = (self.pool, self.token);
        let unit = pin.read(|at| async move {
            let at = &at;
            let l = each(pages(from, to), |(from, count)| async move {
                let c = poolCompletionsCall { from, count };
                whole(
                    at,
                    page(pool, at, token, c, (count, NUMBER)).await?.depositNos,
                    count,
                )
            });
            Ok(l.await?.concat())
        });
        Ok(unit.await?.0)
    }

    async fn deliveries(
        &self,
        pin: &Pin<'_>,
        (from, to): (u64, u64),
    ) -> Result<Vec<Delivery>, SdkError> {
        let (pool, token) = (self.pool, self.token);
        let unit = pin.read(|at| async move {
            let at = &at;
            let l = each(pages(from, to), |(from, count)| async move {
                let c = poolDeliveriesCall { from, count };
                let page = whole(
                    at,
                    page(pool, at, token, c, (count, DELIVERY)).await?,
                    count,
                )?;
                let ok = page.iter().all(|d| {
                    let d = &d.delivery;
                    // an empty delivery leaves no record (PQP-0081)
                    (d.kemCt.len(), d.sealedNote.len(), d.creatorMemo.len())
                        == (POOL_KEM_CT, POOL_SEALED_NOTE, POOL_CREATOR_MEMO)
                });
                let short = || malformed(at, "a delivery record of another length");
                ok.then_some(page).ok_or_else(short)
            });
            Ok(l.await?.concat())
        });
        Ok(unit.await?.0)
    }

    /// The spend log's records with the code of every pointer they name that is not held: a hidden payout's blob, a link's; and for
    /// every taxed payout, whoever paid it, its record, its fee blob with that one's, and whose keys the two name (PPX-0044).
    async fn spends(
        &self,
        pin: &Pin<'_>,
        (from, to): (u64, u64),
        held: &Held,
        f: &Facts,
    ) -> Result<Landed, SdkError> {
        let (pool, token, form) = (self.pool, self.token, f.form());
        let unit = pin.read(|at| async move {
            let at = &at;
            let l = each(pages(from, to), |(from, count)| async move {
                let c = poolSpendsCall { from, count };
                let mut l = whole(
                    at,
                    page(pool, at, token, c, (count, SPEND)).await?.spends,
                    count,
                )?;
                // the step-A records made with a second auditor stand in a page of their own (SAU-0038), asked for where the log's page
                // has one, whoever made it
                let mut second = vec![];
                if l.iter().any(|s| s.nullifier.kind == KIND_SECOND_STEP_A) {
                    let c = poolSecondAuditorSpendsCall { from, count };
                    let with = page(pool, at, token, c, (count, SECOND_STEP)).await?;
                    for (s, w) in l.iter_mut().zip(whole(at, with.records, count)?) {
                        if (s.nullifier.kind == KIND_SECOND_STEP_A) == w.secondAuditorUA.is_zero() {
                            return Err(malformed(at, "a step A not its kind's"));
                        }
                        if w.secondAuditorUA.is_zero() {
                            continue;
                        }
                        s.stepA = w.stepA;
                        second.push(SecondSpend {
                            key: s.key,
                            secondAuditorUA: w.secondAuditorUA,
                            payId: w.payId,
                            ..Default::default()
                        });
                    }
                }
                Ok((l, second))
            });
            let (recs, second): (Vec<_>, Vec<_>) = l.await?.into_iter().unzip();
            let recs = recs.concat();
            let mut second: BTreeMap<B256, SecondSpend> =
                second.into_iter().flatten().map(|s| (s.key, s)).collect();
            // an entry after the landing gives its step A's names again, and none of the landing's own words
            let landed = |k: &B256| held.second.get(k).is_some_and(|s| !s.entryRef.is_zero());
            second.retain(|k, _| !landed(k));
            if recs.iter().any(|s| !(1..=EVENTS).contains(&s.spendEvent)) {
                return Ok(None);
            }
            let mut seen = BTreeSet::new();
            let payout = op_blob(form).max(taxed_blob(form)) + 64 + 1;
            // the second auditor's copy, its key version, its opening
            let more = VP + 8 + usize::from(form.0) * OPENING;
            let named = recs.iter().flat_map(|s| {
                let most = payout + usize::from(seconded(s)) * more;
                [
                    (s.nullifier.outBlob, most, pays(s) || seconds(s)),
                    (s.link.blob, 1 + PKP + VP, false),
                ]
            });
            // an earlier entry of the same key named it too: held in memory, or read by an earlier scan and kept. Its landing's own
            // entry reads its parties from it
            let new: Vec<(Address, usize)> = named
                .filter(|(a, _, lands)| !a.is_zero() && !held.names(a, *lands) && seen.insert(*a))
                .map(|(a, most, _)| (a, most))
                .collect();
            let codes = each(new, |(a, most)| async move {
                Ok((a, blob(pool, at, a, most).await?))
            });
            let mut codes: BTreeMap<Address, Vec<u8>> = codes.await?.into_iter().collect();
            let of = |blob: Address| async move {
                let record = view_at(pool, at, token, taxedBlobCall { blob }).await?;
                Ok::<_, ReadError>((blob, record))
            };
            let taxed = recs.iter().filter(|s| s.spendEvent == TAXED_STEP_B);
            let taxed: Vec<Address> = taxed.map(|s| s.nullifier.outBlob).collect();
            let read = each(taxed, |a| async move {
                let main = of(a).await?;
                let other = main.1.other;
                if other.is_zero() {
                    return Ok((main, None));
                }
                let code = blob(pool, at, other, payout).await?;
                Ok((main, Some((of(other).await?, code))))
            });
            let (mut named, mut taxed) = (PageReads::default(), BTreeMap::new());
            for ((a, main), fee) in read.await? {
                let code = codes.get(&a).or(held.codes.get(&a));
                let own = record(&main);
                let r = fee.as_ref().map(|((_, r), code)| (record(r), code));
                let r = r.as_ref().map(|(r, code)| (&code[..], r));
                // its landing wrote the two together: bytes that are not their record's are a false answer
                let reads = code.and_then(|c| page_reads((c, &own), r).ok());
                let reads =
                    reads.ok_or_else(|| malformed(at, "a taxed payout not its record's"))?;
                named.keys.extend(reads.keys);
                named.kems.extend(reads.kems);
                taxed.insert(a, main);
                if let Some(((a, r), code)) = fee {
                    codes.insert(a, code);
                    taxed.insert(a, r);
                }
            }
            let landed = recs.iter().filter(|s| seconds(s));
            let landed: Vec<(&Spend, Vec<u8>)> = landed
                .map(|s| {
                    let a = &s.nullifier.outBlob;
                    let code = codes.get(a).or(held.codes.get(a)).cloned();
                    let code = code.ok_or_else(|| malformed(at, "a payout with no blob"))?;
                    Ok((s, code))
                })
                .collect::<Result<_, ReadError>>()?;
            let read = each(landed, |(s, code)| async move {
                self.second(at, s, code, f, payout).await
            });
            for l in read.await? {
                named.keys.extend(l.reads.keys);
                named.kems.extend(l.reads.kems);
                taxed.extend(l.taxed);
                codes.extend(l.other);
                // a step B lands under its step A's names, which its own page gives again
                let made = second.get(&l.spend.key).or(held.second.get(&l.spend.key));
                let same = made.is_none_or(|m| {
                    (m.secondAuditorUA, m.payId) == (l.spend.secondAuditorUA, l.spend.payId)
                });
                if !same {
                    return Err(malformed(at, "a payout to another second auditor"));
                }
                second.insert(l.spend.key, l.spend);
            }
            Ok(Some(Landed {
                recs,
                codes,
                taxed,
                named,
                second,
            }))
        });
        unit.await?.0.ok_or(SdkError::PoolReleaseUnsupported)
    }

    /// The words of the landed payout `s` with a second auditor, whose main blob's code is `code`: under the reference the blob's origin
    /// gives, its two words, its record, a taxed one's own with the second blob (SAU-0038's read set). Its bytes are held to them.
    async fn second(
        &self,
        at: &At,
        s: &Spend,
        code: Vec<u8>,
        f: &Facts,
        most: usize,
    ) -> Result<SecondLanded, ReadError> {
        let (pool, token) = (self.pool, self.token);
        let bad = || malformed(at, "a payout with a second auditor not its words'");
        let (chain_id, uid, to) = (pool.number(), self.chain_uid, token.into_array());
        let r = SecondAt::reference_of(&code, chain_id, &uid, &to);
        let entry_ref = r.ok().flatten().ok_or_else(bad)?;
        let [ua, meta] = second_slots(&entry_ref);
        let (ua, meta) = (
            word(pool, at, token, &ua).await?,
            word(pool, at, token, &meta).await?,
        );
        let blob_ = s.nullifier.outBlob;
        let c = secondAuditorOfCall {
            r#ref: entry_ref.into(),
        };
        let of = view_at(pool, at, token, c).await?;
        if of.blob != blob_ || of.secondAuditorUA.0 != ua {
            return Err(bad());
        }
        let mut spend = SecondSpend {
            key: s.key,
            secondAuditorUA: of.secondAuditorUA,
            payId: of.payId,
            entryRef: entry_ref.into(),
            meta: meta.into(),
            split: false,
        };
        let (mut taxed, mut other) = (None, None);
        if s.spendEvent == SECOND_TAXED_STEP_B {
            let c = secondAuditorTaxedEntryCall {
                r#ref: entry_ref.into(),
            };
            let t = view_at(pool, at, token, c).await?;
            if t.blob != blob_ {
                return Err(bad());
            }
            spend.split = t.split;
            let two = t.record.other;
            if !two.is_zero() {
                other = Some((two, blob(pool, at, two, most).await?));
            }
            taxed = Some((blob_, t.record));
        }
        let record = taxed.as_ref().map(|(_, r)| record(r));
        let auditor = f.auditors.get(s.nullifier.auditorEpoch as usize).copied();
        let words = SecondWordsOf {
            chain: (chain_id, uid, to),
            modes: (f.mode, f.system),
            auditor,
        };
        let e = words.entry(&spend, &code, other.as_ref().map(|(_, c)| &c[..]), &record);
        let stored = e.stored().map_err(|_| bad())?;
        let reads = PageReads {
            keys: stored.keys().collect(),
            kems: stored.kems.into_iter().collect(),
        };
        Ok(SecondLanded {
            spend,
            reads,
            taxed,
            other,
        })
    }

    /// The deposit records that moved behind the cursor (module doc), each page of them read again whole at the pin. `false`: what is
    /// held and what this source answers contradict each other; which of the two is false is not known.
    async fn moved(
        &self,
        pin: &Pin<'_>,
        f: &Facts,
        h: &mut Held,
        pos: &mut Pos,
    ) -> Result<bool, SdkError> {
        let excluded = pos.epoch != Some(f.epoch);
        let sweep = f.time >= pos.swept.saturating_add(SWEEP);
        let done = h.completions.get(pos.applied..).unwrap_or_default();
        let landed = |no: &u64| {
            h.deposits
                .get(*no as usize)
                .is_some_and(|d| d.status == LANDED)
        };
        let pages: BTreeSet<u64> = if excluded {
            (0..h.deposits.len() as u64).map(|n| n / PAGE).collect()
        } else {
            let sunk = (0..)
                .zip(&h.deposits)
                .filter(|(_, d)| sweep && d.status == SUNK);
            let named = done.iter().copied().filter(|n| !landed(n));
            named
                .chain(sunk.map(|(n, _)| n))
                .map(|n| n / PAGE)
                .collect()
        };
        let last = h.deposits.len() as u64;
        let mut fresh: Vec<(u64, Vec<Deposit>)> = vec![];
        for p in pages {
            let from = p * PAGE;
            // a page past what was read names no deposit of it: a completion log is false
            if from >= last {
                return Ok(false);
            }
            fresh.push((
                from,
                self.deposits(pin, (from, last.min(from + PAGE))).await?,
            ));
        }
        for (from, recs) in fresh {
            for (old, new) in h.deposits.iter_mut().skip(from as usize).zip(recs) {
                let same = Deposit {
                    leafIndex: old.leafIndex,
                    status: old.status,
                    excluded: old.excluded,
                    excludeRef: old.excludeRef,
                    // CTR-PQZ-0083: step 2 writes its proof's hash as it lands, and nothing writes it again
                    proofHash: match new.status > old.status {
                        true => old.proofHash,
                        false => new.proofHash,
                    },
                    ..new.clone()
                };
                if same != *old || new.status < old.status {
                    return Ok(false);
                }
                *old = new;
            }
        }
        if !h.completions.iter().skip(pos.applied).all(|no| {
            h.deposits
                .get(*no as usize)
                .is_some_and(|d| d.status == LANDED)
        }) {
            return Ok(false);
        }
        if excluded {
            (pos.epoch, pos.assoc) = (Some(f.epoch), Value::Null);
        }
        if sweep || excluded {
            pos.swept = f.time;
        }
        pos.applied = h.completions.len();
        Ok(true)
    }

    /// The key-version list of every UA the new pages named, and the key at every version their blobs record. The token writes a
    /// version only where the registry has its key (`_usable`) and no key goes again, so an answer without one, or without the
    /// opening KEM key a token with openings requires beside it, is not kept: its version stays in `pos.recorded`.
    async fn recorded(
        &self,
        pin: &Pin<'_>,
        f: &Facts,
        h: &mut Held,
        pos: &mut Pos,
    ) -> Result<(), SdkError> {
        let (pool, space) = (self.pool, f.space);
        while let Some(ua) = pos.named.first().copied() {
            let unit = pin.read(|at| async move {
                let at = &at;
                let latest = match space.scope {
                    None => {
                        view_at(pool, at, space.registry, pqzKeyLatestCall { ua: ua.into() })
                            .await?
                    }
                    Some(scope) => {
                        let c = pqzScopedKeyLatestCall {
                            ua: ua.into(),
                            scope,
                        };
                        view_at(pool, at, space.registry, c).await?
                    }
                };
                let list = latest.saturating_sub(VERSIONS_MAX)..=latest;
                each(
                    list,
                    |v| async move { key_word(pool, at, &space, ua, v).await },
                )
                .await
            });
            unit.await?;
            pos.named.remove(&ua);
        }
        for (ua, version) in pos.recorded.clone() {
            if !h.keys.contains_key(&(ua, version)) && !h.stored.1.contains(&(ua, version)) {
                let unit = pin.read(|at| async move {
                    let at = &at;
                    let (ptr, pop_hash, proven) = key_word(pool, at, &space, ua, version).await?;
                    let code = code_within(pool, at, ptr, super::keys::KEY_CODE).await?;
                    let open_kem = match space.opening {
                        true => Some(super::keys::open_kem(pool, at, &space, ua, version).await?),
                        false => None,
                    };
                    Ok(KeyAt {
                        ptr,
                        pop_hash,
                        proven,
                        key: hex(code.get(1..).unwrap_or_default()),
                        open_kem: open_kem.map(|b| hex(&b)),
                    })
                });
                let k = unit.await?.0;
                if k.key == "0x" || k.open_kem.as_deref() == Some("0x") {
                    continue;
                }
                h.keys.insert((ua, version), k);
            }
            pos.recorded.remove(&(ua, version));
        }
        for (ua, version) in pos.sealed.clone() {
            if let Entry::Vacant(e) = h.kems.entry((ua, version)) {
                let unit = pin.read(|at| async move {
                    payment_kem_at(pool, &at, space.registry, &ua, FAMILY, version).await
                });
                let Some(k) = unit.await?.0 else { continue };
                e.insert(k);
            }
            pos.sealed.remove(&(ua, version));
        }
        Ok(())
    }
}

/// A run of the spend log as one source answered it.
#[derive(Clone, PartialEq)]
struct Landed {
    recs: Vec<Spend>,
    codes: BTreeMap<Address, Vec<u8>>,
    taxed: BTreeMap<Address, TaxedBlobView>,
    /// whose keys the taxed payouts' blobs name, and those of the payouts with a second auditor
    named: PageReads,
    second: BTreeMap<B256, SecondSpend>,
}

/// What [`Reader::second`] read.
struct SecondLanded {
    spend: SecondSpend,
    reads: PageReads,
    taxed: Option<(Address, TaxedBlobView)>,
    other: Option<(Address, Vec<u8>)>,
}

/// The words every entry with a second auditor of one token is read with.
pub(crate) struct SecondWordsOf {
    pub chain: (u64, W, [u8; 20]),
    /// slot 0 and the proof system's id
    pub modes: (W, W),
    /// the state's auditor of the landing
    pub auditor: Option<W>,
}

impl SecondWordsOf {
    /// The landed payout `s` as `ua-rs` takes it; no reader here is C, so no word of its list is given.
    pub(crate) fn entry<'a>(
        &self,
        s: &SecondSpend,
        code: &'a [u8],
        other: Option<&'a [u8]>,
        record: &'a Option<TaxedBlob>,
    ) -> SecondAt<'a> {
        let tax = record.as_ref().map(|record| SecondTax {
            record,
            split: s.split,
        });
        SecondAt {
            chain_id: self.chain.0,
            chain_uid: self.chain.1,
            token: self.chain.2,
            slot0: self.modes.0,
            slot2: self.modes.1,
            entry_ref: s.entryRef.0,
            second_auditor: s.secondAuditorUA.0,
            second_auditor_meta: s.meta.0,
            pay_id: s.payId.0,
            list_word: None,
            auditor_ua: self.auditor,
            code,
            other,
            tax,
        }
    }
}

/// Whether `s` is the landing's own entry of a payout with a second auditor.
pub(super) fn seconds(s: &Spend) -> bool {
    [SECOND_STEP_B, SECOND_MERGED, SECOND_TAXED_STEP_B].contains(&s.spendEvent)
}

/// Whether `s` is the entry of a hidden payout in the untaxed layout, whose blob its landing wrote.
fn pays(s: &Spend) -> bool {
    let own = ![STEP_A, LINK, TAXED_STEP_B].contains(&s.spendEvent);
    !s.nullifier.outBlob.is_zero() && own && !seconded(s)
}

/// The code of the longest op blob of a token's `(opening, auditor)`, a step 1's or a payout's (`_transferBlob`, `_payoutBlob`): the salt,
/// `u`, a `v` for each reader, whom it is for, the sender's `v`, on an opening token its own `u` and an opening for each reader, the own
/// tag, the versions, their count; the origin (PFS-0003) is the caller's to add, 41 bytes of a step 1, 65 of a payout.
fn op_blob((opening, auditor): (bool, bool)) -> usize {
    let n = 1 + usize::from(auditor);
    let open = usize::from(opening) * (PKP + n * OPENING);
    1 + 16 + PKP + VP * (n + 1) + 32 + open + 32 + 8 * n + 1
}

/// The same of a taxed payout's main blob (`PqzPoolTaxLib._mainBlob`) with a shared fee leg: `terms` is 44 bytes, `sealedRef` 80, an
/// envelope 1,680 with its version. A record does not say which of the two forms its payout has.
fn taxed_blob((opening, auditor): (bool, bool)) -> usize {
    let n = 1 + usize::from(auditor);
    let more = match opening {
        true => 80 + (1 + n) * OPENING,
        false => 2 * (1_680 + 8),
    };
    1 + 16 + PKP + 3 * (VP * n + 32) + 32 + 44 + more + 32 + 8 * (2 + n) + 1
}

/// The code of a blob a record names, at most `most` bytes: written in the record's own transaction (SSTORE2), so an account without code
/// is a false answer.
async fn blob(pool: &EvmPool, at: &At, ptr: Address, most: usize) -> Result<Vec<u8>, ReadError> {
    let code = code_within(pool, at, ptr, most).await?;
    match code.is_empty() {
        true => Err(malformed(at, "a recorded blob with no code")),
        false => Ok(code),
    }
}

/// `ua`'s key record at `version`: its pointer, its proof's hash, whether it is proven.
async fn key_word(
    pool: &EvmPool,
    at: &At,
    space: &KeySpace,
    ua: W,
    version: u64,
) -> Result<(Address, W, bool), ReadError> {
    let ua = ua.into();
    Ok(match space.scope {
        None => {
            let k = view_at(pool, at, space.registry, pqzKeyAtCall { ua, version }).await?;
            (k.ptr, k.pqzPopHash.0, k.proven)
        }
        Some(scope) => {
            let c = pqzScopedKeyAtCall { ua, scope, version };
            let k = view_at(pool, at, space.registry, c).await?;
            (k.ptr, k.pqzPopHash.0, k.proven)
        }
    })
}

/// PKR-0002's followed set at the pin: the recipient of every pending step A, the active auditor, and the auditor of every epoch
/// that a pending step A or an unlanded link names.
pub(crate) fn followed(h: &Held, f: &Facts) -> BTreeSet<W> {
    // the last entry of a key is its state
    let last: BTreeMap<B256, &Spend> = h.spends.iter().map(|s| (s.key, s)).collect();
    let mut uas: BTreeSet<W> = f.auditors.last().copied().into_iter().collect();
    for s in last.values() {
        let (a, l) = (&s.stepA, &s.link);
        let mut epoch = |e: u32| uas.extend(f.auditors.get(e as usize));
        let pending = !a.recipient.is_zero() && !a.consumed;
        if pending {
            epoch(a.auditorEpoch);
        }
        if l.linkCommit != Digest::default() && !l.linked {
            epoch(l.auditorEpoch);
        }
        if pending {
            uas.insert(a.recipient.0);
        }
    }
    uas.remove(&[0; 32]);
    uas
}

/// The token as the pool door takes it.
pub(crate) fn token_json(r: &Reader<'_>, f: &Facts) -> Value {
    super::door::Token {
        pool: (r.chain_uid, r.token.into_array()),
        set: scaas_ua::facade::pqz::pqz_set().name,
        hash_matrix: f.matrix,
        pool_psid: f.psid,
    }
    .json()
}

/// The path of `index` in the tree that `cmd` builds of `rows`, held to `root`. Another root is [`SdkError::Internal`].
fn tree_path<T: Serialize>(
    (cmd, token): (&str, &Value),
    rows: &[T],
    index: u64,
    root: &El,
) -> Result<Value, SdkError> {
    let (mut state, mut follow, mut last) = (Value::Null, json!({"index": index}), Value::Null);
    for rows in rows.chunks(TREE_RUN) {
        let pages: Vec<&[T]> = rows.chunks(PAGE as usize).collect();
        let mut body = json!({"token": token, "pages": pages, "follow": follow});
        if cmd == "poolAssociationTree" {
            super::door::set(&mut body, "step", 1.into())?;
            super::door::set(&mut body, "completions", json!([]))?;
        }
        if !state.is_null() {
            super::door::set(&mut body, "from", state)?;
        }
        last = free(cmd, &body, &PqzPoolHandles::default())?;
        let mut take = |k: &str| last.get_mut(k).map(Value::take).ok_or(SdkError::Internal);
        (state, follow) = (take("state")?, take("follow")?);
    }
    if last.get("root") != Some(&json!(hex(root.as_slice()))) {
        return Err(SdkError::Internal);
    }
    let p = last.get_mut("path").map(Value::take);
    p.filter(|p| !p.is_null()).ok_or(SdkError::Internal)
}

/// The path of leaf `index` in the note tree of `leaves`, whose root is `root`.
pub(super) fn leaf_path(
    token: &Value,
    leaves: impl Iterator<Item = El>,
    index: u64,
    root: &El,
) -> Result<Value, SdkError> {
    let leaves: Vec<String> = leaves.map(|l| hex(l.as_slice())).collect();
    tree_path(("poolLeafTree", token), &leaves, index, root)
}

/// The path of deposit `no` in the association tree of `rows`, whose root is `root`. Under step 2 a pending deposit's leaf is the empty
/// one, as an excluded one's under step 1.
pub(super) fn deposit_path(
    token: &Value,
    step: u8,
    rows: &[Deposit],
    no: u64,
    root: &El,
) -> Result<Value, SdkError> {
    let out = |d: &Deposit| d.excluded || (step == 2 && d.status != LANDED);
    let rows: Vec<Value> = rows
        .iter()
        .map(|d| json!({"public": true, "excluded": out(d)}))
        .collect();
    tree_path(("poolAssociationTree", token), &rows, no, root)
}

/// The siblings of [`deposit_path`] under step 1.
fn path_of(
    token: &Value,
    rows: &[Deposit],
    no: u64,
    root: &El,
) -> Result<Vec<PqzPoolDigest>, SdkError> {
    let p = deposit_path(token, 1, rows, no, root)?;
    let l = p.get("siblings").and_then(Value::as_array);
    let one = |v: &Value| {
        let b = crate::op::unhex(v.as_str().ok_or(SdkError::Internal)?)?;
        let (w0, w1) = b.split_at_checked(32).ok_or(SdkError::Internal)?;
        let word =
            |w: &[u8]| alloy::primitives::U256::try_from_be_slice(w).ok_or(SdkError::Internal);
        Ok(PqzPoolDigest {
            w0: word(w0)?,
            w1: word(w1)?,
        })
    };
    l.ok_or(SdkError::Internal)?.iter().map(one).collect()
}

/// Whether the trees of what `st` holds are the block's: each state goes on from the last read's.
fn rooted(r: &Reader<'_>, f: &Facts, st: &mut State) -> Result<bool, SdkError> {
    let (token, State { held: h, pos, .. }) = (token_json(r, f), st);
    let next = |state: &Value| -> usize {
        let n = state.get("next").and_then(Value::as_str);
        n.and_then(|n| n.parse().ok()).unwrap_or(0)
    };
    let run = |cmd: &str, body: Value| -> Result<(Value, Value), SdkError> {
        let mut a = free(cmd, &body, &PqzPoolHandles::default())?;
        let mut take = |k: &str| a.get_mut(k).map(Value::take).ok_or(SdkError::Internal);
        Ok((take("state")?, take("root")?))
    };
    let left: Vec<String> = h
        .leaves
        .iter()
        .skip(next(&pos.tree))
        .map(|l| hex(l.as_slice()))
        .collect();
    // a call with no page at all gives the state's own root
    let mut runs: Vec<&[String]> = left.chunks(TREE_RUN).collect();
    if runs.is_empty() {
        runs.push(&[]);
    }
    let (mut state, mut root) = (pos.tree.clone(), Value::Null);
    for leaves in runs {
        let pages: Vec<&[String]> = leaves.chunks(PAGE as usize).collect();
        let mut body = json!({"token": token, "pages": pages});
        if !state.is_null() {
            super::door::set(&mut body, "from", state)?;
        }
        (state, root) = run("poolLeafTree", body)?;
    }
    if root != json!(hex(f.root.as_slice())) {
        return Ok(false);
    }
    pos.tree = state;
    if f.association != CHAIN_DERIVED {
        return Ok(true);
    }
    // Under step 2 a pending deposit has no leaf: the empty one at its number, as an excluded one's under step 1. The state kept
    // ends below the first of them, whose leaf is still to come.
    // ponytail: a step 1 left pending for good keeps every later deposit in this run (one hash each); the stored form if it matters
    let settled = |d: &Deposit| f.step != 2 || d.status == LANDED;
    let from = next(pos.assoc.get("frontier").unwrap_or(&Value::Null));
    let rest = h.deposits.get(from..).unwrap_or_default();
    let first = rest.iter().take_while(|d| settled(d)).count();
    let (closed, open) = rest.split_at(first);
    let mut state = pos.assoc.clone();
    let mut root = Value::Null;
    for (part, keep) in [(closed, true), (open, false)] {
        let rows: Vec<Value> = part
            .iter()
            .map(|d| json!({"public": true, "excluded": d.excluded || !settled(d)}))
            .collect();
        let mut runs: Vec<&[Value]> = rows.chunks(TREE_RUN).collect();
        if runs.is_empty() {
            runs.push(&[]);
        }
        for rows in runs {
            let pages: Vec<&[Value]> = rows.chunks(PAGE as usize).collect();
            let mut body = json!({"token": token, "step": 1, "pages": pages, "completions": []});
            if !state.is_null() {
                super::door::set(&mut body, "from", state)?;
            }
            (state, root) = run("poolAssociationTree", body)?;
        }
        if keep {
            pos.assoc = state.clone();
        }
    }
    Ok(root == json!(hex(f.assoc_root.as_slice())))
}

impl Held {
    /// Whether the code of the pointer `a` was read; `here`: by this read.
    fn names(&self, a: &Address, here: bool) -> bool {
        self.codes.contains_key(a) || !here && self.stored.0.contains(a)
    }

    /// The record of the taxed payout's blob `a`.
    pub(crate) fn taxed(&self, a: &Address) -> Option<TaxedBlob> {
        self.taxed.get(a).map(record)
    }
}
