// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool's reads (Zether anonymity L4 Task 4; ZAP-0056 "Integrity", "Which block", "Privacy"; ZAP-0078
//! "Reads"), over the Zether reading layer ([`super::read`]'s rules R1 to R5): storage words and code only, at one block,
//! every request `Purpose::FeedsDecryption` through the chain profile's list (named or default nodes; discovered ones
//! only under the majority option with at least three).
//!
//! - **Whole pages.** A read asks the counters, the root rings, and every position from the reader's last one to the
//!   end: `leaves`, the delivery records (and the code of each record's pointer), at the head the deposits' labels and
//!   their `excluded` flags. Nothing is keyed by a value of the reader's notes: no nullifier, label, leaf or change
//!   index of its own, and no page chosen around its position. The slots are `zether-prover`'s [`POOL_LAYOUT`] rows
//!   (pinned against `test/v2/layout/namespaces.json`), the reading layer's map and array rules.
//! - **The final read** ([`final_pages`]) feeds a scan, an acceptance, a recovery or a shown value: at the chain
//!   profile's final block; the leaves since the reader's tree state rebuilt by `ua-rs`'s tree call, accepted only when
//!   that root is the newest of `poolRoots()` read with them.
//! - **The head read** ([`head_roots`]) gives a proof its roots only: the note root rebuilt from the leaves since the
//!   last final checkpoint and checked against the newest note root there (with a followed leaf, its path); under
//!   `CHAIN_DERIVED` the association tree rebuilt from that checkpoint's deposit position (from position 0 when the
//!   head's `assocEpoch` is not the checkpoint's) and checked against the newest association root; under `NAMED_ASP`
//!   the ASP ring as read, which only a verified list may witness (Task 8). It returns no leaf and no delivery record:
//!   nothing of a head read is decapsulated or shown.
//!
//! A page run that rebuilds no ring root, or a ring with no root, is the node's fault: the read is refused as a failed
//! read, nothing returned. UNAUDITED.
// the pool's calls (Tasks 6 to 28) take these reads; until they land only the reads' tests (Task 4) do
#![cfg_attr(not(test), allow(dead_code))]
use super::words::{add, be, class_kind, map_slot, rec_slot, word, CLASS_TOKEN, PURPOSE, W};
use crate::op::{addr20, evm, final_block, unhex};
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadBy;
use scaas_rpc::pool::{BlockChoice, ReadAt, ReadError};
use scaas_rpc::{EndpointFailure, FailureKind};
use scaas_ua::facade::zether_pool::tree::{
    association_tree, note_tree, DepositPosition, PathFollow, TreeRun, TreeState, DEPTH, PAGE_MAX,
    RUN_MAX_PAGES,
};
use zether_prover::state::{LAYOUT as ZETHER_LAYOUT, POOL_LAYOUT, POOL_ROOT, ROOT as ZETHER_ROOT};

/// The Zether kinds of the factory record (R5), as the reading layer's.
const ZETHER_KINDS: [u16; 4] = [2, 3, 10, 11];
/// A root ring's slots (ZAP-0007's window).
const RING: u64 = 30;
/// `associationMode`: 1 `CHAIN_DERIVED`, 2 `NAMED_ASP` (ZAP-0044).
const CHAIN_DERIVED: u64 = 1;
const NAMED_ASP: u64 = 2;
/// `ragequitMode`: 0 `LINEAGE`, 1 `CREATOR` (ZAP-0055).
const RAGEQUIT_CREATOR: u64 = 1;
/// The most new positions one read takes (leaves, delivery records, deposits each).
// ponytail: one read per call up to 2^16 new positions, so a node's `nextIndex` bounds no loop past it; a pool that
// grows faster between two reads needs reads chunked under a later root (the checkpoints of Task 6).
const READ_MAX: u64 = 1 << 16;
/// The most bytes of one `bytes` value a read takes (an entry, a memo, an auditor key, a credit's record), checked
/// before any of its data slots is read.
const BYTES_MAX: u64 = 1 << 14;
/// A deposit record's `source` of a hidden deposit (ZAP-0010).
pub(crate) const HIDDEN: u8 = 1;
/// A spend record's kind of a hidden-amount withdraw, its credit in `poolCredits[nf]` (ZAP-0013).
const KIND_CREDIT: u8 = 3;

fn lay(label: &str) -> Result<(u64, u64, usize, usize), SdkError> {
    POOL_LAYOUT
        .iter()
        .find(|r| r.0 == label)
        .map(|r| (r.1, r.2, r.3, r.4))
        .ok_or(SdkError::Internal)
}

/// The namespace slot of `label`.
fn ns(label: &str) -> Result<W, SdkError> {
    Ok(add(&POOL_ROOT, lay(label)?.0))
}

/// The byte field `label` of word `w` (its `width` bytes at `byte` from the low end).
fn field(w: &W, label: &str) -> Result<u64, SdkError> {
    let (_, _, byte, width) = lay(label)?;
    let b = w
        .get(32 - byte - width..32 - byte)
        .ok_or(SdkError::Internal)?;
    Ok(b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)))
}

/// The slot of mapping `label` at `key`, `inner` slots into the value.
fn slot_of(label: &str, key: &W) -> Result<W, SdkError> {
    Ok(add(&map_slot(key, &ns(label)?), lay(label)?.1))
}

/// A ring's 30 slots from its first row `label`.
fn ring(label: &str) -> Result<Vec<W>, SdkError> {
    let first = ns(label)?;
    Ok((0..RING).map(|i| add(&first, i)).collect())
}

/// The `scaas.zether` slot of `label` (zether-prover's [`ZETHER_LAYOUT`]), at `key` for a mapping.
fn zslot(label: &str, key: Option<&W>) -> Result<W, SdkError> {
    let r = ZETHER_LAYOUT
        .iter()
        .find(|r| r.0 == label)
        .ok_or(SdkError::Internal)?;
    let base = add(&ZETHER_ROOT, r.1);
    Ok(key.map_or(base, |k| add(&map_slot(k, &base), r.2)))
}

/// A `bytes` value's `(slot, word)`s in zether-prover `state`'s form: its length slot, then its data slots.
pub(crate) type Words = Vec<(W, W)>;

/// A hidden deposit's transfer at its `entryRef` (ZAP-0053 (1), CTR-ZTH-0095): `entries[ref]`, `entryPtrs[ref]`,
/// `entryAuditorEpoch[ref]`, the auditor key of that epoch, and on a pointer its code and `memos[ref]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TransferWords {
    pub entry: Words,
    pub ptr: W,
    pub epoch: W,
    pub key: Words,
    /// the pointer's code and the memo's words
    pub blob: Option<(Vec<u8>, Words)>,
}

/// A kind-3 spend's credit (ZAP-0053 (3)): `poolCredits[nf]`'s first word, its `record`, and on a pointer its code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CreditWords {
    pub head: (W, W),
    pub record: Words,
    pub blob: Option<Vec<u8>>,
}

impl CreditWords {
    /// `R_w`'s first bytes: its public receiver key `Y_rcpt` leads them.
    pub(crate) fn leads_with(&self, y: &[u8]) -> bool {
        match &self.blob {
            Some(c) => c.get(1..).is_some_and(|b| b.starts_with(y)),
            // a record is longer than 31 bytes: its bytes are in the data slots
            None => {
                let b: Vec<u8> = self.record.iter().skip(1).flat_map(|(_, w)| *w).collect();
                b.starts_with(y)
            }
        }
    }
}

/// The words of the `bytes` at `slot` of `who`.
async fn bytes_at(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    who: Address,
    slot: W,
) -> Result<Words, ReadError> {
    let len = word(pool, at, who, &slot).await?;
    let mut out = vec![(slot, len)];
    if len[31] & 1 == 1 {
        let n = u64::try_from(alloy::primitives::U256::from_be_bytes(len))
            .map(|x| x / 2)
            .ok()
            .filter(|n| *n <= BYTES_MAX)
            .ok_or_else(|| malformed(at, "a bytes value past the read's bound"))?;
        let data = scaas_ua::keccak256(&slot);
        for i in 0..n.div_ceil(32) {
            let s = add(&data, i);
            out.push((s, word(pool, at, who, &s).await?));
        }
    }
    Ok(out)
}

/// The code at the pointer in the low 20 bytes of `w` (none: a zero pointer).
async fn pointed(pool: &EvmPool, at: &ReadAt<B256>, w: &W) -> Result<Option<Vec<u8>>, ReadError> {
    let a = Address::from_slice(&w[12..]);
    Ok(if a.is_zero() {
        None
    } else {
        Some(pool.code_at(at, a).await?.to_vec())
    })
}

async fn transfer_at(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    token: Address,
    modes: &W,
    reference: &W,
) -> Result<TransferWords, ReadError> {
    let z = |label: &str, key: Option<&W>| zslot(label, key).map_err(|_| malformed(at, "layout"));
    let r = Some(reference);
    let entry = bytes_at(pool, at, token, z("entries[V]", r)?).await?;
    let ptr = word(pool, at, token, &z("entryPtrs[V]", r)?).await?;
    let epoch = word(pool, at, token, &z("entryAuditorEpoch[V]", r)?).await?;
    // CTR-ZTH-0095: the token's key at the token's epoch, else the key kept for the entry's
    let key_slot = if epoch[28..] == modes[6..10] {
        z("auditorKey", None)?
    } else {
        let mut e = [0u8; 32];
        e[28..].copy_from_slice(&epoch[28..]);
        z("auditorKeys[E]", Some(&e))?
    };
    let key = bytes_at(pool, at, token, key_slot).await?;
    let blob = match pointed(pool, at, &ptr).await? {
        Some(c) => Some((c, bytes_at(pool, at, token, z("memos[V]", r)?).await?)),
        None => None,
    };
    Ok(TransferWords {
        entry,
        ptr,
        epoch,
        key,
        blob,
    })
}

async fn credit_at(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    token: Address,
    nf: &W,
) -> Result<CreditWords, ReadError> {
    let slot = |l: &str| slot_of(l, nf).map_err(|_| malformed(at, "layout"));
    let s = slot("poolCredits[V].pointer")?;
    let w = word(pool, at, token, &s).await?;
    Ok(CreditWords {
        head: (s, w),
        record: bytes_at(pool, at, token, slot("poolCredits[V].record")?).await?,
        blob: pointed(pool, at, &w).await?,
    })
}

/// The node answered words that do not hold together (a page run rebuilding no ring root, a ring with no root).
pub(crate) fn node_fault() -> SdkError {
    SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed {
        last: None,
        failover_revert: None,
    })
}

/// A reader's position: the note tree's state after the leaves it read (its `next` the first leaf not read), the first
/// delivery record not read, and the association tree's state after the deposits it read with the `assocEpoch` they
/// were read under. A first read starts from [`Cursor::default`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    pub tree: TreeState,
    pub delivery: u64,
    pub assoc: TreeState,
    pub epoch: u32,
    /// the first `depositLabels` position and the first `spends` record not read (a final read's)
    pub deposit: u64,
    pub spend: u64,
}

/// A final checkpoint's block and position (ZAP-0056 "Checkpoints"): the block it was read at, by number and hash, and
/// the reader's cursor after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mark {
    pub number: u64,
    pub hash: W,
    pub cursor: Cursor,
}

impl Default for Cursor {
    fn default() -> Self {
        Cursor {
            tree: TreeState::empty(),
            delivery: 0,
            assoc: TreeState::empty(),
            epoch: 0,
            deposit: 0,
            spend: 0,
        }
    }
}

/// What one endpoint returned at one block, unchecked (compared whole under the majority option).
#[derive(Clone, Debug, PartialEq)]
struct Raw {
    rec: W,
    code: Vec<u8>,
    modes: W,
    counters: W,
    roots: Vec<W>,
    leaves: Vec<W>,
    /// each record's word and its pointer's code
    deliveries: Vec<(W, Vec<u8>)>,
    assoc: Option<Assoc>,
    asp: Option<(W, Vec<W>)>,
    /// a final read's deposit records from `deposit_from`: each label, `depositor`, `ref` and the record's third word
    deposit_from: u64,
    deposits: Vec<([W; 4], Option<TransferWords>)>,
    /// a final read's spend records from the cursor's: each `nf`, `nullifiers[nf]` and `withdrawMemos[nf]`
    spends: Vec<([W; 3], Option<CreditWords>)>,
    /// a final read's `scaas.zether` `psid` and modes words
    zether: Option<(W, W)>,
    /// the plan's UA's `poolNonce` word
    nonce: Option<W>,
    /// a final read from a mark: its block is still canonical at this endpoint (else the read is from 0)
    resumed: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct Assoc {
    word: W,
    roots: Vec<W>,
    /// the position of the first label read
    from: u64,
    /// each label and its record's third word (`excluded` in it)
    labels: Vec<(W, W)>,
}

/// Which words a read takes beside the counters, the note ring and the leaves.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Final,
    Head,
}

struct Plan<'a> {
    factory: Address,
    token: Address,
    from: &'a Cursor,
    /// a final read's checkpoint: the read resumes from it while its block is canonical, else from 0 (ZAP-0056)
    mark: Option<&'a Mark>,
    kind: Kind,
    /// a final read for this UA: its `poolNonce` too (a read keyed by the reader's own UA, ZAP-0056)
    ua: Option<W>,
}

/// A spend record word's change index (the bytes after its kind, ZAP-0013).
pub(crate) fn change_index(record: &W) -> u64 {
    record
        .get(27..31)
        .map_or(0, |b| b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)))
}

/// An answer of the endpoint `at` the read cannot take.
fn malformed(at: &ReadAt<B256>, text: &str) -> ReadError {
    ReadError::Failure(EndpointFailure::new(
        at.endpoint,
        FailureKind::AnswerMalformed,
        text,
    ))
}

/// The positions `from..end` a read takes, bounded by [`READ_MAX`] before any is read.
fn span(at: &ReadAt<B256>, from: u64, end: u64) -> Result<std::ops::Range<u64>, ReadError> {
    if end.saturating_sub(from) > READ_MAX {
        return Err(malformed(at, "a pool page run past the read's bound"));
    }
    Ok(from..end.max(from))
}

async fn fetch(pool: &EvmPool, at: ReadAt<B256>, p: &Plan<'_>) -> Result<Raw, ReadError> {
    let at = &at;
    let zero = Cursor::default();
    let mut resumed = false;
    let mut from = p.from;
    if let Some(m) = p.mark {
        // ZAP-0078 "Behind": a final block below the checkpoint's says nothing about it: this node's failed read
        if at.number < m.number {
            return Err(ReadError::Failure(EndpointFailure::new(
                at.endpoint,
                FailureKind::BehindHead,
                "a final block below the checkpoint's",
            )));
        }
        resumed = pool.hash_at(at, m.number).await?.0 == m.hash;
        from = if resumed { &m.cursor } else { &zero };
    }
    let w = |slot: W| async move { word(pool, at, p.token, &slot).await };
    let internal = |_| malformed(at, "layout");
    // ZAP-0078 "A read's own pages are whole": a position below its count that holds nothing is this node's fault, for
    // every reader alike, before anything is matched
    let short = || malformed(at, "a pool page short of its count");
    let rec = word(pool, at, p.factory, &rec_slot(&p.token.into_array())).await?;
    let code = pool.code_at(at, p.token).await?.to_vec();
    let modes = w(ns("associationMode").map_err(internal)?).await?;
    let counters = w(ns("nextIndex").map_err(internal)?).await?;
    let mut roots = Vec::with_capacity(RING as usize);
    for s in ring("roots[0]").map_err(internal)? {
        roots.push(w(s).await?);
    }
    let next = field(&counters, "nextIndex").map_err(internal)?;
    let mut leaves = vec![];
    for i in span(at, from.tree.next, next)? {
        leaves.push(w(slot_of("leaves[U]", &be(i)).map_err(internal)?).await?);
    }
    let mut deliveries: Vec<(W, Vec<u8>)> = vec![];
    if p.kind == Kind::Final {
        let end = field(&counters, "deliveryCount").map_err(internal)?;
        let mut above = None;
        for i in span(at, from.delivery, end)? {
            let r = w(slot_of("deliveries[U].leafIndex", &be(i)).map_err(internal)?).await?;
            let ptr = Address::from_slice(&r[8..28]);
            if ptr.is_zero() {
                return Err(short());
            }
            let c = pool.code_at(at, ptr).await?.to_vec();
            // one record per leaf at most, in rising leaf order (ZAP-0011)
            let leaf = field(&r, "deliveries[U].leafIndex").map_err(internal)?;
            if c.is_empty() || leaf >= next || above.is_some_and(|a| leaf <= a) {
                return Err(short());
            }
            above = Some(leaf);
            deliveries.push((r, c));
        }
    }
    let mode = field(&modes, "associationMode").map_err(internal)?;
    let (mut assoc, mut asp) = (None, None);
    let final_read = p.kind == Kind::Final;
    let len_slot = ns("depositLabels.length").map_err(internal)?;
    let data = scaas_ua::keccak256(&len_slot);
    let count = |x: W| u64::try_from(alloy::primitives::U256::from_be_bytes(x)).unwrap_or(u64::MAX);
    let zether = if final_read {
        Some((
            w(zslot("psid", None).map_err(internal)?).await?,
            w(zslot("disclosureMode", None).map_err(internal)?).await?,
        ))
    } else {
        None
    };
    let zmodes = zether.map_or([0; 32], |z| z.1);
    // a final read's deposit record at `label`, its third word `w2` already read; a hidden one's transfer words too,
    // whoever deposited it: nothing in the trace tells the reader's own (ZAP-0056 "Privacy")
    let record = |label: W, w2: W| async move {
        if label == [0; 32] {
            return Err(short());
        }
        let d = w(slot_of("deposits[V].depositor", &label).map_err(internal)?).await?;
        let r = w(slot_of("deposits[V].ref", &label).map_err(internal)?).await?;
        let source = field(&w2, "deposits[V].source").map_err(internal)?;
        let t = if source == u64::from(HIDDEN) {
            Some(transfer_at(pool, at, p.token, &zmodes, &r).await?)
        } else {
            None
        };
        Ok::<_, ReadError>(([label, d, r, w2], t))
    };
    let (mut deposit_from, mut deposits) = (from.deposit, vec![]);
    // ZAP-0056: the association pages at the head (a proof's root) and at the final block (a scan's `excluded` flags)
    if mode == CHAIN_DERIVED {
        let aw = w(ns("assocEpoch").map_err(internal)?).await?;
        let mut ar = Vec::with_capacity(RING as usize);
        for s in ring("assocRoots[0]").map_err(internal)? {
            ar.push(w(s).await?);
        }
        let n = count(w(len_slot).await?);
        let epoch = field(&aw, "assocEpoch").map_err(internal)?;
        // ZAP-0056: from the checkpoint's position at its epoch, else (an exclusion rewrote a leaf behind it) from 0
        let from = if epoch == u64::from(from.epoch) {
            from.assoc.next
        } else {
            0
        };
        let mut labels = vec![];
        for i in span(at, from, n)? {
            let label = w(add(&data, i)).await?;
            let w2 = w(slot_of("deposits[V].excluded", &label).map_err(internal)?).await?;
            if final_read {
                deposits.push(record(label, w2).await?);
            }
            labels.push((label, w2));
        }
        deposit_from = from;
        assoc = Some(Assoc {
            word: aw,
            roots: ar,
            from,
            labels,
        });
    }
    // ZAP-0056 "Privacy": every deposit record and every spend record from the reader's last position, whole pages
    // (the association pages above hold them under `CHAIN_DERIVED`)
    let mut spends = vec![];
    if final_read {
        if mode != CHAIN_DERIVED {
            for i in span(at, from.deposit, count(w(len_slot).await?))? {
                let label = w(add(&data, i)).await?;
                let w2 = w(slot_of("deposits[V].excluded", &label).map_err(internal)?).await?;
                deposits.push(record(label, w2).await?);
            }
        }
        for i in span(
            at,
            from.spend,
            field(&counters, "spendCount").map_err(internal)?,
        )? {
            let nf = w(slot_of("spends[U]", &be(i)).map_err(internal)?).await?;
            let rec = w(slot_of("nullifiers[V]", &nf).map_err(internal)?).await?;
            let memo = w(slot_of("withdrawMemos[V]", &nf).map_err(internal)?).await?;
            // its record written with it, its change's leaf in this read's tree (kind 2, a ragequit, has none)
            if nf == [0; 32]
                || !(1..=3).contains(&rec[31])
                || (rec[31] != 2 && change_index(&rec) >= next)
            {
                return Err(short());
            }
            // every hidden-amount withdraw's credit, whoever it pays (ZAP-0056 "Privacy")
            let credit = if rec[31] == KIND_CREDIT {
                Some(credit_at(pool, at, p.token, &nf).await?)
            } else {
                None
            };
            spends.push(([nf, rec, memo], credit));
        }
    }
    let nonce = match (final_read, p.ua) {
        (true, Some(ua)) => Some(w(slot_of("poolNonce[U]", &ua).map_err(internal)?).await?),
        _ => None,
    };
    // ZAP-0056: at the final block for a note's state, at the head for a proof's root
    if mode == NAMED_ASP {
        let mut ar = Vec::with_capacity(RING as usize);
        for s in ring("aspRoots[0]").map_err(internal)? {
            ar.push(w(s).await?);
        }
        asp = Some((w(ns("aspSeq").map_err(internal)?).await?, ar));
    }
    Ok(Raw {
        rec,
        code,
        modes,
        counters,
        roots,
        leaves,
        deliveries,
        assoc,
        asp,
        deposit_from,
        deposits,
        spends,
        zether,
        nonce,
        resumed,
    })
}

/// R2, R4, R5 as the reading layer's: catalogued by the chain profile's factory as a Zether kind, a clone of a
/// chain-neutral release whose `ChainEnv` is the chain profile's chain.
fn token_checked(r: &Raw, chain_uid: &W) -> Result<(), SdkError> {
    let (class, kind) = class_kind(&r.rec);
    if class != CLASS_TOKEN || !ZETHER_KINDS.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(&r.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != *chain_uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    Ok(())
}

/// The newest root of a ring of `count` pushes (slot `(count − 1) mod 30`); none before the first push.
fn newest(ring: &[W], count: u64) -> Result<W, SdkError> {
    let i = count.checked_sub(1).ok_or_else(node_fault)? % RING;
    let r = *ring.get(i as usize).ok_or(SdkError::Internal)?;
    if r == [0; 32] {
        return Err(node_fault());
    }
    Ok(r)
}

/// The roots of `ring` after `count` posts, newest first. A slot the count says is written and holds none is the node's
/// fault.
fn window(ring: &[W], count: u64) -> Result<Vec<W>, SdkError> {
    (0..count.min(RING))
        .map(|i| newest(ring, count - i))
        .collect()
}

/// The ASP window at the head (ZAP-0056: for the lists kept for proving alone), newest first.
pub(crate) async fn asp_window_at_head(
    sdk: &Sdk,
    chain: &str,
    token: &str,
) -> Result<Vec<W>, SdkError> {
    let (_, _, pool) = evm(sdk, chain)?;
    let t = Address::from(addr20(&token.to_ascii_lowercase())?);
    let slots = (ns("aspSeq")?, ns("aspRoots[0]")?);
    let (pool, slots) = (&pool, &slots);
    let a = pool
        .read_at_block(BlockChoice::Latest, PURPOSE, |at| async move {
            let mut ring = Vec::with_capacity(RING as usize);
            for i in 0..RING {
                ring.push(word(pool, &at, t, &add(&slots.1, i)).await?);
            }
            Ok((word(pool, &at, t, &slots.0).await?, ring))
        })
        .await?;
    window(&a.value.1, field(&a.value.0, "aspSeq")?)
}

/// `pages` appended to `from` through `ua-rs`'s tree call, in runs of its bound; with `follow`, that position's path.
fn rebuild<T>(
    from: &TreeState,
    items: &[T],
    follow: Option<u64>,
    run: impl Fn(&TreeState, &[&[T]], Option<&PathFollow>) -> scaas_ua::wallet::Result<TreeRun>,
) -> Result<TreeRun, SdkError> {
    let mut follow = follow
        .map(|i| u32::try_from(i).map(PathFollow::new))
        .transpose()
        .map_err(|_| SdkError::Argument)?;
    let mut state = from.clone();
    let mut last = None;
    let mut chunks: Vec<&[T]> = items.chunks(RUN_MAX_PAGES * PAGE_MAX).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    for c in chunks {
        let pages: Vec<&[T]> = c.chunks(PAGE_MAX).collect();
        let r = run(&state, &pages, follow.as_ref()).map_err(|_| node_fault())?;
        state = r.state.clone();
        follow = r.follow.clone();
        last = Some(r);
    }
    last.ok_or(SdkError::Internal)
}

fn note_run(from: &TreeState, leaves: &[W], follow: Option<u64>) -> Result<TreeRun, SdkError> {
    rebuild(from, leaves, follow, |s, pages, f| {
        let flat: Vec<Vec<u8>> = pages.iter().map(|p| p.concat()).collect();
        let refs: Vec<&[u8]> = flat.iter().map(Vec::as_slice).collect();
        note_tree(s, &refs, f)
    })
}

/// A final read: the pages from the reader's position to the end at the chain profile's final block, the note root
/// rebuilt from them checked against the newest of `poolRoots()`.
#[derive(Clone, Debug)]
pub(crate) struct Pages {
    pub block: u64,
    pub hash: W,
    /// the cursor the pages start from: the one given, or the canonical mark's (`resumed`), or 0
    pub from: Cursor,
    pub resumed: bool,
    /// how this read was made
    pub by: ReadBy,
    pub next_index: u64,
    pub delivery_count: u64,
    /// `leaves` from the cursor's tree position to `next_index`
    pub leaves: Vec<W>,
    /// the delivery records from the cursor's position: each one's leaf index and its pointer's code
    pub deliveries: Vec<(u64, Vec<u8>)>,
    /// the note tree after these leaves, and its root (the newest ring root)
    pub tree: TreeState,
    pub root: W,
    /// under `CHAIN_DERIVED`: the association tree rebuilt and checked against the block's newest association root,
    /// and the deposits read (from the cursor's position at its epoch, else from 0) with their `excluded` flags
    pub assoc: Option<FinalAssoc>,
    /// under `NAMED_ASP`: the ASP window's roots, newest first
    pub asp: Vec<W>,
    /// the deposit records from `deposit_from` (under `CHAIN_DERIVED` the association pages' first position) to
    /// `depositLabels.length`, and the spend records from the cursor's to `spendCount` (ZAP-0010, ZAP-0013)
    pub deposit_from: u64,
    pub deposits: Vec<DepositRow>,
    pub spend_count: u64,
    pub spends: Vec<SpendRow>,
    /// `ragequitMode` is `CREATOR` (ZAP-0055), and `associationMode`
    pub creator: bool,
    pub mode: u64,
    /// the read's UA's `poolNonce` (a read for a UA)
    pub pool_nonce: Option<u64>,
    /// the token's `scaas.zether` `psid` and modes words, the location of the transfer and credit words
    pub psid: W,
    pub zether_modes: W,
}

/// A deposit record of the `poolDeposits` pages (ZAP-0010), as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DepositRow {
    pub label: W,
    pub depositor: W,
    pub reference: W,
    pub leaf_index: u64,
    /// 1 hidden, 2 public
    pub source: u8,
    pub excluded: bool,
    /// a hidden deposit's transfer
    pub transfer: Option<TransferWords>,
}

/// A spend record of the `poolSpends` pages (ZAP-0013), as read: the nullifier, its record word and its `wMemo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpendRow {
    pub nf: W,
    pub record: W,
    pub w_memo: W,
    /// a hidden-amount withdraw's credit
    pub credit: Option<CreditWords>,
}

impl Pages {
    /// The cursor after these pages, for the next read from them (a checkpoint's).
    pub(crate) fn cursor(&self) -> Cursor {
        let (assoc, epoch) = match &self.assoc {
            Some(a) => (a.head.tree.clone(), a.head.epoch),
            None => (self.from.assoc.clone(), self.from.epoch),
        };
        Cursor {
            tree: self.tree.clone(),
            delivery: self.delivery_count,
            assoc,
            epoch,
            deposit: self.deposit_from + self.deposits.len() as u64,
            spend: self.spend_count,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct FinalAssoc {
    pub head: HeadAssoc,
    /// the position of the first deposit read
    pub start: u64,
    pub deposits: Vec<DepositPosition>,
}

/// The pool of Zether token `token` on `chain` read at the chain profile's final block from `from` (ZAP-0056).
/// `ChainUnknown`; `Argument`: no factory in the chain profile or a malformed address; `TokenUncatalogued`,
/// `ChainProfileMismatch` (R5, R2); a read the node's words do not hold together, or the pool's codes, as a failed read.
pub(crate) async fn final_pages(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    from: &Cursor,
) -> Result<Pages, SdkError> {
    pages_of(sdk, chain, token, from, None, None).await
}

/// [`final_pages`] from the checkpoint `mark` while its block is canonical at the read's node, else every list from 0
/// (owner 2026-12-22: a discarded checkpoint rereads from position 0). A final block below the checkpoint's is that
/// node's failed read.
pub(crate) async fn final_resume(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    mark: Option<&Mark>,
) -> Result<Pages, SdkError> {
    pages_of(sdk, chain, token, &Cursor::default(), mark, None).await
}

/// [`final_resume`] for `ua`'s scan: its `poolNonce` read with the pages.
pub(crate) async fn final_scan(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    ua: &W,
    mark: Option<&Mark>,
) -> Result<Pages, SdkError> {
    pages_of(sdk, chain, token, &Cursor::default(), mark, Some(*ua)).await
}

async fn pages_of(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    given: &Cursor,
    mark: Option<&Mark>,
    ua: Option<W>,
) -> Result<Pages, SdkError> {
    let (r, number, hash, by) = read(sdk, chain, token, given, mark, Kind::Final, ua).await?;
    let from = match mark {
        None => given.clone(),
        Some(m) if r.resumed => m.cursor.clone(),
        Some(_) => Cursor::default(),
    };
    let next_index = field(&r.counters, "nextIndex")?;
    let run = note_run(&from.tree, &r.leaves, None)?;
    let root = newest(&r.roots, field(&r.counters, "rootCount")?)?;
    if run.root != root || run.state.next != next_index {
        return Err(node_fault());
    }
    let deliveries = r
        .deliveries
        .iter()
        .map(|(w, c)| Ok((field(w, "deliveries[U].leafIndex")?, c.clone())))
        .collect::<Result<_, SdkError>>()?;
    let assoc = match &r.assoc {
        None => None,
        Some(a) => {
            let (head, deposits) = assoc_run(&from, a, None)?;
            Some(FinalAssoc {
                head,
                start: a.from,
                deposits,
            })
        }
    };
    let deposits = r
        .deposits
        .iter()
        .map(|([label, depositor, reference, w2], transfer)| {
            Ok(DepositRow {
                label: *label,
                depositor: *depositor,
                reference: *reference,
                leaf_index: field(w2, "deposits[V].leafIndex")?,
                source: u8::try_from(field(w2, "deposits[V].source")?)
                    .map_err(|_| SdkError::Internal)?,
                excluded: field(w2, "deposits[V].excluded")? != 0,
                transfer: transfer.clone(),
            })
        })
        .collect::<Result<_, SdkError>>()?;
    let spends = r
        .spends
        .iter()
        .map(|([nf, record, w_memo], credit)| SpendRow {
            nf: *nf,
            record: *record,
            w_memo: *w_memo,
            credit: credit.clone(),
        })
        .collect();
    let (psid, zether_modes) = r.zether.ok_or(SdkError::Internal)?;
    Ok(Pages {
        psid,
        zether_modes,
        block: number,
        hash: hash.0,
        deposit_from: r.deposit_from,
        deposits,
        spend_count: field(&r.counters, "spendCount")?,
        spends,
        creator: field(&r.modes, "ragequitMode")? == RAGEQUIT_CREATOR,
        mode: field(&r.modes, "associationMode")?,
        pool_nonce: r.nonce.map(|w| field(&w, "poolNonce[U]")).transpose()?,
        from,
        resumed: r.resumed,
        by,
        assoc,
        asp: match &r.asp {
            Some((w, ring)) => window(ring, field(w, "aspSeq")?)?,
            None => vec![],
        },
        next_index,
        delivery_count: field(&r.counters, "deliveryCount")?,
        leaves: r.leaves,
        deliveries,
        tree: run.state,
        root,
    })
}

/// A head read: a proof's roots, nothing to decapsulate or show.
#[derive(Clone, Debug)]
pub(crate) struct HeadRoots {
    pub block: u64,
    /// the newest note root, and the followed leaf's path to it
    pub root: W,
    pub path: Option<[W; DEPTH]>,
    /// under `CHAIN_DERIVED`: the newest association root, the followed position's path, the tree after the deposits
    /// read and the epoch they were read under
    pub assoc: Option<HeadAssoc>,
    /// under `NAMED_ASP`: `aspSeq` and the ASP ring as read (a held list must rebuild one of its roots, Task 8)
    pub asp: Option<(u64, Vec<W>)>,
}

#[derive(Clone, Debug)]
pub(crate) struct HeadAssoc {
    pub root: W,
    pub path: Option<[W; DEPTH]>,
    pub tree: TreeState,
    pub epoch: u32,
}

/// The pool's roots at the head for a proof from the final checkpoint `from` (ZAP-0056 "Which block"): the leaf pages
/// since it, rebuilt and checked against the newest note root, with `note`'s path; under `CHAIN_DERIVED` the deposit
/// pages since it (from 0 at another epoch), rebuilt and checked against the newest association root, with the path
/// of position `deposit`. Refusals as [`final_pages`]'.
pub(crate) async fn head_roots(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    from: &Cursor,
    note: Option<u64>,
    deposit: Option<u64>,
) -> Result<HeadRoots, SdkError> {
    let (r, number, ..) = read(sdk, chain, token, from, None, Kind::Head, None).await?;
    let run = note_run(&from.tree, &r.leaves, note)?;
    let root = newest(&r.roots, field(&r.counters, "rootCount")?)?;
    if run.root != root || run.state.next != field(&r.counters, "nextIndex")? {
        return Err(node_fault());
    }
    let assoc = match &r.assoc {
        None => None,
        Some(a) => Some(assoc_run(from, a, deposit)?.0),
    };
    let asp = match &r.asp {
        None => None,
        Some((w, ring)) => Some((field(w, "aspSeq")?, ring.clone())),
    };
    Ok(HeadRoots {
        block: number,
        root,
        path: run.path(),
        assoc,
        asp,
    })
}

/// The association pages `a` read from `from` (from 0 at another epoch), rebuilt and checked against the newest
/// association root read with them; with `deposit`, that position's path.
fn assoc_run(
    from: &Cursor,
    a: &Assoc,
    deposit: Option<u64>,
) -> Result<(HeadAssoc, Vec<DepositPosition>), SdkError> {
    let epoch = u32::try_from(field(&a.word, "assocEpoch")?).map_err(|_| SdkError::Internal)?;
    let start = if a.from == 0 {
        TreeState::empty()
    } else {
        from.assoc.clone()
    };
    let positions = a
        .labels
        .iter()
        .map(|(label, w)| {
            Ok(DepositPosition {
                label: *label,
                excluded: field(w, "deposits[V].excluded")? != 0,
            })
        })
        .collect::<Result<Vec<_>, SdkError>>()?;
    let run = rebuild(&start, &positions, deposit, association_tree)?;
    let want = newest(&a.roots, field(&a.word, "assocWindow")?)?;
    if run.root != want {
        return Err(node_fault());
    }
    Ok((
        HeadAssoc {
            root: want,
            path: run.path(),
            tree: run.state,
            epoch,
        },
        positions,
    ))
}

/// One read of the plan's words at the block `kind` names, the token checked; `(words, block number, block hash)`.
async fn read(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    from: &Cursor,
    mark: Option<&Mark>,
    kind: Kind,
    ua: Option<W>,
) -> Result<(Raw, u64, B256, ReadBy), SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let factory = addr20(
        &chain_profile
            .factory
            .clone()
            .ok_or(SdkError::Argument)?
            .to_ascii_lowercase(),
    )?;
    let t = addr20(&token.to_ascii_lowercase())?;
    let uid: W = unhex(&chain_profile.chain_uid)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    let plan = Plan {
        factory: Address::from(factory),
        token: Address::from(t),
        from,
        mark,
        kind,
        ua,
    };
    let block = match kind {
        Kind::Final => final_block(&chain_profile),
        // ZAP-0056: a proof's roots alone are read at the head
        Kind::Head => BlockChoice::Latest,
    };
    let (pool, plan) = (&pool, &plan);
    let a = pool
        .read_at_block(block, PURPOSE, |at| fetch(pool, at, plan))
        .await?;
    token_checked(&a.value, &uid)?;
    let by = pool.read_by(&a.members);
    Ok((a.value, a.number, a.hash, by))
}

/// Whether the chain profile's current list and policy would take the answers of the reads made `by`
/// ([ARCH-POS-0031](../../../../docs/decisions/ARCH-POS-0031.md#delivery-replay-policy)).
pub(crate) fn accepts<'a>(
    sdk: &Sdk,
    chain: &str,
    by: impl IntoIterator<Item = &'a ReadBy>,
) -> Result<bool, SdkError> {
    let (_, _, pool) = evm(sdk, chain)?;
    Ok(by.into_iter().all(|b| pool.accepts(b, PURPOSE)))
}

#[cfg(test)]
#[path = "pool_read_tests.rs"]
pub(crate) mod tests;
