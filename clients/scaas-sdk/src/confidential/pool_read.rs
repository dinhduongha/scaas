// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool's reads (Zether anonymity L4 Task 4; ZAP-0056 "Integrity", "Which block", "Privacy"; ZAP-0078
//! "Reads"), over the Zether reading layer ([`super::read`]'s rules R1 to R5): storage words and code only, but for the
//! address a UA's payment KEM versions are read at (`holderOf`, R4's exception), at one block, every request
//! `Purpose::FeedsDecryption` through the chain profile's list (named or default nodes; discovered ones only under the
//! majority option with at least three).
//!
//! - **Whole pages.** A read asks the counters, the root rings, and every position from the reader's last one to the
//!   end: `leaves`, the delivery records (and the code of each record's pointer), at the head the deposits' labels and
//!   their `excluded` flags. Nothing is keyed by a value of the reader's notes: no nullifier, label, leaf or change
//!   index of its own, and no page chosen around its position. The slots are `zether-prover`'s [`POOL_LAYOUT`] rows
//!   (pinned against `test/v2/layout/namespaces.json`), the reading layer's map and array rules.
//! - **The final read** ([`Reader`]) feeds a scan, an acceptance, a recovery or a shown value: at the chain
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
use super::pool_gas::PoolFacts;
use super::receive::{kem_list, Versions};
use super::words::{
    add, be, bytes_at, class_kind, code_within, held_at, map_slot, pointed, rec_slot, word, Words,
    CLASS_TOKEN, CODE_MAX, PURPOSE, W,
};
use super::zether_second::{RawSecond, Second};
use super::zether_tax_sent::{second_at, set_second, SecondWords};
use crate::line::{each, malformed, AHEAD};
use crate::op::{addr20, evm, final_block, unhex};
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{BlockChoice, ReadAt, ReadBy, ReadError, Source};
use scaas_rpc::{EndpointFailure, FailureKind};
use scaas_ua::facade::zether_pool::tree::{
    association_tree, note_tree, DepositPosition, PathFollow, TreeRun, TreeState, DEPTH, PAGE_MAX,
    RUN_MAX_PAGES,
};
use scaas_ua::wallet::POOL_KNOWN_VERSIONS_MAX;
use std::collections::BTreeSet;
use zether_prover::aud2_state::POOL_SECOND_LAYOUT;
use zether_prover::state::{
    LAYOUT as ZETHER_LAYOUT, POOL_LAYOUT, POOL_ROOT, POOL_TAX_LAYOUT, ROOT as ZETHER_ROOT,
};

/// The Zether kinds of the factory record (R5), as the reading layer's.
const ZETHER_KINDS: [u16; 4] = [2, 3, 10, 11];
/// A root ring's slots (ZAP-0007's window).
const RING: u64 = 30;
/// `associationMode`: 1 `CHAIN_DERIVED`, 2 `NAMED_ASP` (ZAP-0044).
const CHAIN_DERIVED: u64 = 1;
const NAMED_ASP: u64 = 2;
/// A regulated token's pause (`RegulatedLib.paused`): the namespace's first slot holds `controls` (its bit 2: a pause counts)
/// and `pausedUntil`; it counts while the governance keeps a live root of bit 7 (`counts[7].roots`). Another kind's token
/// holds zeros there: never paused. Pinned by `namespaces.json`'s `regulated` and `governance` rows.
const REGULATED_ROOT: W =
    alloy::primitives::b256!("0xb2c09f76d73c73fd19cb676c5bc2ea2b05d0674d12ed1b6dc6508457a3913d00")
        .0;
const GOVERNANCE_ROOT: W =
    alloy::primitives::b256!("0x0a3a361961b35589cdb03530b6f9e23a4db6ca9a0dad5ddf5d7761c7fabc8700")
        .0;
const CONTROL_PAUSE: u8 = 1 << 2;
const BIT_PAUSE: u64 = 7;

/// The slots a pause is told from: the control word, the counts of its governance bit.
pub(crate) fn pause_slots() -> [W; 2] {
    [
        REGULATED_ROOT,
        map_slot(&be(BIT_PAUSE), &add(&GOVERNANCE_ROOT, 6)),
    ]
}

/// The end of the pause those words tell of (unix seconds), past or not; `None`: none counts.
fn pause_end([control, counts]: &[W; 2]) -> Option<u64> {
    let counted = control[11] & CONTROL_PAUSE != 0 && counts[..16] != [0; 16];
    let until = control[3..11]
        .iter()
        .fold(0u64, |a, x| (a << 8) | u64::from(*x));
    (counted && until != 0).then_some(until)
}

/// `ragequitMode`: 0 `LINEAGE`, 1 `CREATOR` (ZAP-0055).
const RAGEQUIT_CREATOR: u64 = 1;
/// The leaves of one run (ZAP-0056's Change of 2026-12-23), and with them the records of those leaves; the same for every
/// reader. A longer history takes more runs, each a read of its own under its own deadline. A leaf and its records take 5
/// requests (a public deposit) to about 60 (a hidden one, its entry in words), so a run is at most about 2^15 of them, in
/// about 2^10 round trips at [`AHEAD`]: a count of leaves and never a time, so that every node ends a run at one leaf.
pub(crate) const RUN: u64 = 1 << 9;
/// The positions from `at` that a read asks for together, below `end`.
fn group(at: u64, end: u64) -> std::ops::Range<u64> {
    at..end.min(at.saturating_add(AHEAD as u64))
}
/// The pins in a row under which what is left to read did not shrink, after which a source counts as failed (ZAP-0056's
/// Change of 2026-12-23 (6)).
const PINS: u32 = 3;
/// The pool's payment KEM family.
const FAMILY: u8 = 1;
/// The registration record (`records[ua]`), its `kind` the low 16 bits; the kinds of several holders: MuSig2 and FROST
/// keys, `msig`, `bls12381-multi` (CTR-UA-0011).
const RECORDS: u64 = 0;
const GROUP_KINDS: [u16; 6] = [0x0110, 0x0111, 0x0112, 0x0113, 0x0120, 0x0121];
/// A delivery record's code (ZAP-0011, ZAP-0055): SSTORE2's STOP, the scheme byte, `kemCt` and `sealedNote`; under `CREATOR`
/// the creator memo after them. Any other length is no record the contract wrote.
const DELIVERY_LEN: usize = 2 + 1_600 + 93;
const CREATOR_MEMO_LEN: usize = 49;
/// A deposit record's `source` of a hidden deposit (ZAP-0010).
pub(crate) const HIDDEN: u8 = 1;
/// A spend record's kind of a hidden-amount withdraw, its credit in `poolCredits[nf]` (ZAP-0013).
pub(crate) const KIND_CREDIT: u8 = 3;
/// A taxed payment's, its credits in `poolTaxCredits[nf]` and its terms in `poolTaxRecords[nf]` (ZPX-0012).
pub(crate) const KIND_TAX: u8 = 4;
/// The same two with a second auditor (SAU-0033, SAU-0039), in `poolCreditsSecondAuditor[nf]` and in `poolTaxCreditsSecondAuditor[nf]` with
/// `poolTaxRecordsSecondAuditor[nf]`. No entry of the releases below writes a kind after them.
pub(crate) const KIND_CREDIT_SECOND: u8 = 5;
const KIND_TAX_SECOND: u8 = 6;

/// Whether the spend record `rec` is a hidden-amount withdraw's; whether a taxed payment's; whether either has a second auditor.
pub(crate) fn is_credit(rec: &W) -> bool {
    matches!(rec[31], KIND_CREDIT | KIND_CREDIT_SECOND)
}
pub(crate) fn is_taxed(rec: &W) -> bool {
    matches!(rec[31], KIND_TAX | KIND_TAX_SECOND)
}
pub(super) fn is_second(rec: &W) -> bool {
    matches!(rec[31], KIND_CREDIT_SECOND | KIND_TAX_SECOND)
}
/// The token releases whose spend kinds this SDK follows (ZPX-0012), by the `version` of the factory's record: the factory's
/// first release of each pool kind, and 0, a token made without one. A later release may write a kind this SDK would leave out
/// of a balance.
const RELEASES: [u64; 2] = [0, 1];

/// The release `_rec[token]`'s word 1 names: after the class and the kind.
fn release(rec: &W) -> u64 {
    rec[20..28].iter().fold(0, |a, x| (a << 8) | u64::from(*x))
}

fn lay(label: &str) -> Result<(u64, u64, usize, usize), SdkError> {
    POOL_LAYOUT
        .iter()
        .chain(POOL_TAX_LAYOUT)
        .chain(POOL_SECOND_LAYOUT)
        .find(|r| r.0 == label)
        .map(|r| (r.1, r.2, r.3, r.4))
        .ok_or(SdkError::Internal)
}

/// The namespace slot of `label`.
pub(super) fn ns(label: &str) -> Result<W, SdkError> {
    Ok(add(&POOL_ROOT, lay(label)?.0))
}

/// The byte field `label` of word `w` (its `width` bytes at `byte` from the low end).
pub(super) fn field(w: &W, label: &str) -> Result<u64, SdkError> {
    let (_, _, byte, width) = lay(label)?;
    let b = w
        .get(32 - byte - width..32 - byte)
        .ok_or(SdkError::Internal)?;
    Ok(b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)))
}

/// `w` with its byte field `label` cleared.
pub(super) fn without(w: &W, label: &str) -> Result<W, SdkError> {
    let (_, _, byte, width) = lay(label)?;
    let mut w = *w;
    let b = w.get_mut(32 - byte - width..32 - byte);
    b.ok_or(SdkError::Internal)?.fill(0);
    Ok(w)
}

/// The slot of mapping `label` at `key`, `inner` slots into the value.
pub(super) fn slot_of(label: &str, key: &W) -> Result<W, SdkError> {
    Ok(add(&map_slot(key, &ns(label)?), lay(label)?.1))
}

/// The slot of the label at `index` of the pool's list of deposits.
pub(super) fn deposit_label_slot(index: u64) -> Result<W, SdkError> {
    let data = scaas_ua::keccak256(&ns("depositLabels.length")?);
    Ok(add(&data, index))
}

/// A ring's 30 slots from its first row `label`.
fn ring(label: &str) -> Result<Vec<W>, SdkError> {
    let first = ns(label)?;
    Ok((0..RING).map(|i| add(&first, i)).collect())
}

/// The `scaas.zether` slot of `label` (zether-prover's [`ZETHER_LAYOUT`]), at `key` for a mapping.
pub(super) fn zslot(label: &str, key: Option<&W>) -> Result<W, SdkError> {
    let r = ZETHER_LAYOUT
        .iter()
        .find(|r| r.0 == label)
        .ok_or(SdkError::Internal)?;
    let base = add(&ZETHER_ROOT, r.1);
    Ok(key.map_or(base, |k| add(&map_slot(k, &base), r.2)))
}

/// A hidden deposit's transfer at its `entryRef` (ZAP-0053 (1), CTR-ZTH-0095): `entries[ref]`, `entryPtrs[ref]`,
/// the two words of its auditor (`entryAuditorMeta[ref]`, `entryAuditorUA[ref]`, ABS-0008), that auditor's key, and on a pointer
/// its code and `memos[ref]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TransferWords {
    pub entry: Words,
    pub ptr: W,
    pub auditor_meta: W,
    pub auditor_ua: W,
    pub key: Words,
    pub second: SecondWords,
    /// the pointer's code and the memo's words
    pub blob: Option<(Vec<u8>, Words)>,
}

/// A kind-3 spend's credit (ZAP-0053 (3)): `poolCredits[nf]`'s first word, its `record`, and on a pointer its code; a kind-5
/// one's `poolCreditsSecondAuditor[nf]`'s, with the word of its reference (SAU-0034).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CreditWords {
    pub head: (W, W),
    pub record: Words,
    pub blob: Option<Vec<u8>>,
    pub pay_id: Option<(W, W)>,
}

/// A kind-4 spend's records (ZPX-0012): `poolTaxCredits[nf]` and its pointer's code (one `R_w` a leg), the six words of
/// `poolTaxRecords[nf]` and, on a pointer, the envelopes' code. A kind-6 one's are in the two mappings with a second auditor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TaxedWords {
    pub credit: (W, W),
    pub record: Vec<u8>,
    /// class and flags, payee, tax account, fee payee, `payId`, `splitMemo`
    pub tax: [(W, W); 6],
    pub envelopes: Option<Vec<u8>>,
    /// by role: the recipient's payment KEM key at the envelope's version, in a wallet's read alone; none: not published
    pub kems: [Option<Vec<u8>>; 2],
}

/// `poolTaxRecords[nf]`'s flags.
const FEE_LEG: u8 = 1;
const COPIES: u8 = 2;
const ENVELOPES: [u8; 2] = [4, 8];

impl TaxedWords {
    fn flags(&self) -> u8 {
        self.tax[0].1[30]
    }

    /// Each envelope's recipient and payment KEM version, by role.
    pub(crate) fn sealed(&self) -> [Option<(W, u64)>; 2] {
        let data = self.envelopes.as_deref().and_then(|c| c.get(1..));
        let mut left = data.unwrap_or_default().as_chunks::<SEALED_LEN>().0.iter();
        let mut one = |flag: u8, to: W| {
            let e = (self.flags() & flag != 0).then(|| left.next())??;
            Some((to, u64::from_be_bytes(*e.last_chunk::<8>()?)))
        };
        let [_, (_, payee), (_, tax), ..] = self.tax;
        [one(ENVELOPES[0], payee), one(ENVELOPES[1], tax)]
    }

    /// Whether the state's auditor has its copies.
    pub(super) fn copied(&self) -> bool {
        self.flags() & COPIES != 0
    }

    /// Whether they hold together: a leg a party, the first one's a point longer with a `second` auditor, the envelopes the flags
    /// name.
    fn whole(&self, second: bool) -> bool {
        let (class, flags) = (self.tax[0].1[31], self.flags());
        let legs = 2 + usize::from(flags & FEE_LEG != 0);
        let sealed = ENVELOPES.iter().filter(|f| flags & **f != 0).count();
        let envelopes = match &self.envelopes {
            Some(c) => sealed > 0 && c.len() == 1 + sealed * SEALED_LEN,
            None => sealed == 0,
        };
        let record = 1 + legs * LEG + if second { Y_LEN } else { 0 };
        (1..=16).contains(&class) && flags < 16 && envelopes && self.record.len() == record
    }

    /// Of every value that names the payment (ZPX-0012's landed predicate): the credit record's bytes, the tax record's
    /// fields and the envelopes.
    fn hash(&self) -> W {
        let tax = self.tax.map(|(_, w)| w);
        let envelopes = self.envelopes.as_deref().unwrap_or_default();
        taxed_hash(
            self.record.get(1..).unwrap_or_default(),
            &tax,
            envelopes.get(1..).unwrap_or_default(),
        )
    }
}

/// [`TaxedWords::hash`] of a build's own values; the pointer in the first word is the chain's.
pub(crate) fn taxed_hash(record: &[u8], tax: &[W; 6], envelopes: &[u8]) -> W {
    let mut tax = *tax;
    tax[0][..30].fill(0);
    let parts = [record, tax.as_flattened(), envelopes].map(scaas_ua::keccak256);
    scaas_ua::keccak256(parts.as_flattened())
}

/// `R_w`'s bytes, five points; an envelope with its version.
pub(crate) const Y_LEN: usize = 128;
const LEG: usize = 5 * Y_LEN;
const SEALED_LEN: usize = zether_prover::tax_build::ENVELOPE_LEN + 8;

pub(super) async fn taxed_at(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    token: Address,
    nf: &W,
    second: bool,
) -> Result<TaxedWords, ReadError> {
    let slot = |l: &str| slot_of(l, nf).map_err(|_| malformed(at, "layout"));
    let (credit, terms) = match second {
        false => ("poolTaxCredits[V].pointer", "poolTaxRecords[V].taxClass"),
        true => (
            "poolTaxCreditsSecondAuditor[V].pointer",
            "poolTaxRecordsSecondAuditor[V].taxClass",
        ),
    };
    let s = slot(credit)?;
    let w = word(pool, at, token, &s).await?;
    let base = slot(terms)?;
    let mut tax = [([0; 32], [0; 32]); 6];
    for (i, x) in (0..).zip(&mut tax) {
        let s = add(&base, i);
        *x = (s, word(pool, at, token, &s).await?);
    }
    // a record longer than any the contract writes is not read whole
    let data = |ptr: &[u8], most: usize| {
        let ptr = Address::from_slice(ptr);
        async move {
            match ptr.is_zero() {
                true => Ok(None),
                false => code_within(pool, at, ptr, 1 + most).await.map(Some),
            }
        }
    };
    let t = TaxedWords {
        record: data(&w[12..], 3 * LEG + if second { Y_LEN } else { 0 })
            .await?
            .unwrap_or_default(),
        envelopes: data(&tax[0].1[10..30], 2 * SEALED_LEN).await?,
        credit: (s, w),
        tax,
        kems: [None, None],
    };
    match t.whole(second) {
        true => Ok(t),
        false => Err(malformed(at, "a pool page short of its count")),
    }
}

mod abi {
    alloy::sol! {
        struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }
        function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view returns (KemKey kem, bytes32 kemPkHash, bytes sig);
    }
}

/// `ua`'s payment KEM key published as `version`; none: the registry has none. What a wallet re-opens with it says whether it
/// is the envelope's own.
async fn kem_at(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    reg: Address,
    (ua, version): (W, u64),
) -> Result<Option<Vec<u8>>, ReadError> {
    let c = abi::paymentKemAtCall {
        ua: ua.into(),
        family: FAMILY,
        version,
    };
    match crate::line::view_at(pool, at, reg, c).await {
        Ok(k) => {
            let k = k.kem;
            Ok(Some(
                [&[k.scheme][..], &k.mlkemEk, k.x25519.as_slice()].concat(),
            ))
        }
        Err(ReadError::Revert { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

impl CreditWords {
    /// `keccak256(R_w)`.
    fn hash(&self) -> W {
        match &self.blob {
            Some(c) => scaas_ua::keccak256(c.get(1..).unwrap_or_default()),
            None => {
                let words = self.record.iter().skip(1);
                scaas_ua::keccak256(&words.flat_map(|(_, w)| *w).collect::<Vec<u8>>())
            }
        }
    }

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

/// The token's auditor key of `epoch` (CTR-ZTH-0095): its own at its epoch, else the one kept for that epoch.
async fn auditor_key(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    token: Address,
    modes: &W,
    epoch: &[u8],
) -> Result<Words, ReadError> {
    let slot = if *epoch == modes[6..10] {
        zslot("auditorKey", None)
    } else {
        let mut e = [0u8; 32];
        e[28..].copy_from_slice(epoch);
        zslot("auditorKeys[E]", Some(&e))
    };
    let slot = slot.map_err(|_| malformed(at, "layout"))?;
    bytes_at(pool, at, token, slot).await
}

/// What an auditor's read adds to a spend: the slot and word of `auditorLinks[nf]`, its pointer's code, and the token's
/// auditor key of the epoch the link, else the credit, names (none: neither is there).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LinkWords {
    pub link: (W, W),
    pub blob: Option<Vec<u8>>,
    pub key: Option<Words>,
}

async fn link_at(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    token: Address,
    modes: &W,
    nf: &W,
    credited: Option<&W>,
) -> Result<LinkWords, ReadError> {
    let s = slot_of("auditorLinks[V].pointer", nf).map_err(|_| malformed(at, "layout"))?;
    let w = word(pool, at, token, &s).await?;
    let blob = pointed(pool, at, &w).await?;
    // `keyEpoch` is at the same bytes of the three records' first words
    let of = match w == [0; 32] {
        true => credited.map(|c| &c[8..12]),
        false => Some(&w[8..12]),
    };
    let key = match of {
        None => None,
        Some(e) => Some(auditor_key(pool, at, token, modes, e).await?),
    };
    Ok(LinkWords {
        link: (s, w),
        blob,
        key,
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
    // the epoch is the low four bytes of the word that holds `auditorCheck` and `shared` too
    let auditor_meta = word(pool, at, token, &z("entryAuditorEpoch[V]", r)?).await?;
    let auditor_ua = word(pool, at, token, &z("entryAuditorUA[V]", r)?).await?;
    let key = if auditor_ua == [0; 32] {
        auditor_key(pool, at, token, modes, &auditor_meta[28..]).await?
    } else {
        let listed = z("listedAuditors[V].key", Some(&auditor_ua))?;
        bytes_at(pool, at, token, listed).await?
    };
    let blob = match pointed(pool, at, &ptr).await? {
        Some(c) => Some((c, bytes_at(pool, at, token, z("memos[V]", r)?).await?)),
        None => None,
    };
    Ok(TransferWords {
        entry,
        ptr,
        auditor_meta,
        auditor_ua,
        key,
        second: second_at(pool, at, token, reference).await?,
        blob,
    })
}

pub(super) async fn credit_at(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    token: Address,
    nf: &W,
    second: bool,
) -> Result<CreditWords, ReadError> {
    let slot = |l: &str| slot_of(l, nf).map_err(|_| malformed(at, "layout"));
    let (credit, record) = match second {
        false => ("poolCredits[V].pointer", "poolCredits[V].record"),
        true => (
            "poolCreditsSecondAuditor[V].pointer",
            "poolCreditsSecondAuditor[V].record",
        ),
    };
    let s = slot(credit)?;
    let w = word(pool, at, token, &s).await?;
    Ok(CreditWords {
        head: (s, w),
        record: bytes_at(pool, at, token, slot(record)?).await?,
        blob: pointed(pool, at, &w).await?,
        pay_id: match second {
            false => None,
            true => {
                let s = super::read::ns("entrySecondAuditorPayId[V]");
                let s = map_slot(nf, &s.map_err(|_| malformed(at, "layout"))?);
                Some((s, word(pool, at, token, &s).await?))
            }
        },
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

impl Cursor {
    /// This position with every deposit still to read: what a proof that asks for a deposit's path starts from.
    pub(crate) fn deposits_from_0(&self) -> Cursor {
        Cursor {
            assoc: TreeState::empty(),
            deposit: 0,
            ..self.clone()
        }
    }
}

// the FRB scan would give it to the public `wallet::Cursor`, which it knows by the same name
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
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
    deposits: Vec<([W; 5], Option<TransferWords>)>,
    /// the `depositLabels` position the read stands at after these
    deposit_to: u64,
    /// a final read's spend records from the cursor's: each `nf`, `nullifiers[nf]` and `withdrawMemos[nf]`
    spends: Vec<SpendWords>,
    /// a final read's `scaas.zether` `psid` and modes words
    zether: Option<(W, W)>,
    /// the last run of a final read: the words of [`pause_slots`]
    pause: Option<[W; 2]>,
    /// the plan's UA's `poolNonce` word
    nonce: Option<W>,
    /// a final read from a mark: its block is still canonical at this endpoint (else the read is from 0)
    resumed: bool,
    /// further runs are to come: no root was read
    more: bool,
    /// the first run at a block for a UA: what its registry holds of it ([`registered`])
    registered: Option<Registered>,
    /// the first delivery record of this run: the reader's, or 0 when a version is listed that it does not know
    delivery_from: u64,
    /// what the pool's counts leave to read, from where this run starts
    left: u64,
    /// `depositLabels.length` at the block
    deposit_count: u64,
}

/// A spend record's `nf`, `nullifiers[nf]` and `withdrawMemos[nf]`, its credit, a taxed payment's records, for an auditor its link,
/// and the two second-auditor words of a payout read here.
type SpendWords = (
    [W; 3],
    Option<CreditWords>,
    Option<TaxedWords>,
    Option<LinkWords>,
    Option<SecondWords>,
);

/// What the registry holds of a scanned UA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Registered {
    /// a UA of several holders: an `msig` or a group key (ZAP-0053: a deposit of another of them is `Unattributed`)
    pub group: bool,
    pub versions: Versions,
    /// the versions in the order of their publication
    pub order: Vec<u64>,
}

/// `family:version:kemPkHash`: a listed version as a checkpoint names it.
pub(crate) fn version_key(version: u64, hash: &W) -> String {
    format!("{FAMILY}:{version}:{}", crate::text::hex(hash))
}

/// What one endpoint answered to a run's plan.
#[derive(Clone, Debug, PartialEq)]
enum Got {
    Run(Box<Raw>),
    /// the newer block does not hold what the runs before it read as its lists' prefix
    OtherPrefix,
    /// more versions than a scan takes: nothing read past the list's length
    ManyVersions,
    /// a release of the token this SDK does not list: no page read
    OtherRelease,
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
    /// a final read whose spends carry their auditor links (ZAP-0040), every spend alike, whoever reads
    Audit,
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
    /// a further run: the block the one before it stood at
    after: Option<After>,
    /// the first run at its block: the UA's versions are read, and with one that is not among these the deliveries start at 0
    known: Option<&'a BTreeSet<String>>,
}

/// The block a further run goes on from, and whether it stands there too or at a newer final one.
#[derive(Clone, Copy)]
struct After {
    number: u64,
    hash: W,
    same: bool,
}

/// A spend record word's change index (the bytes after its kind, ZAP-0013).
pub(crate) fn change_index(record: &W) -> u64 {
    record
        .get(27..31)
        .map_or(0, |b| b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)))
}

/// The payment KEM versions of family 1 `ua` published, as the registry on `reg`'s line that holds it lists them, each with
/// its `payKemHash` (ZAP-0056's Change of 2026-12-22), and the UA's kind: keyed by the reader's own UA. `None`: more than
/// [`POOL_KNOWN_VERSIONS_MAX`], nothing read past the length.
pub(super) async fn registered(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    reg: Address,
    ua: &W,
) -> Result<Option<Registered>, ReadError> {
    let (held, _) = held_at(pool, at, reg, ua).await?;
    let max = POOL_KNOWN_VERSIONS_MAX as u64;
    let Some((versions, order)) = kem_list(pool, at, held, (ua, FAMILY), max).await? else {
        return Ok(None);
    };
    let record = word(pool, at, held, &map_slot(ua, &be(RECORDS))).await?;
    Ok(Some(Registered {
        group: GROUP_KINDS.contains(&u16::from_be_bytes([record[30], record[31]])),
        versions,
        order,
    }))
}

async fn fetch(pool: &EvmPool, at: ReadAt<B256>, p: &Plan<'_>) -> Result<Got, ReadError> {
    let at = &at;
    if let Some(a) = p.after {
        if (a.same && at.hash.0 != a.hash) || (!a.same && at.number <= a.number) {
            return Err(ReadError::Failure(EndpointFailure::new(
                at.endpoint,
                FailureKind::BlockChanged,
                "not the block a further run asks for",
            )));
        }
        if !a.same && pool.hash_at(at, a.number).await?.0 != a.hash {
            return Ok(Got::OtherPrefix);
        }
    }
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
    if !RELEASES.contains(&release(&rec)) {
        return Ok(Got::OtherRelease);
    }
    let code = code_within(pool, at, p.token, CODE_MAX).await?;
    let env = scaas_ua::factory::clone_env(&code).map(|(_, env)| Address::from(env.registry));
    // before any page, and so before any trial (ZAP-0056's Change of 2026-12-23 (4))
    let registered = match (p.known, p.ua, env) {
        (Some(_), Some(ua), Some(reg)) => match registered(pool, at, reg, &ua).await? {
            Some(v) => Some(v),
            None => return Ok(Got::ManyVersions),
        },
        _ => None,
    };
    let fresh = |known: &BTreeSet<String>| {
        let mut listed = registered.iter().flat_map(|r| &r.versions);
        listed.any(|(v, h)| !known.contains(&version_key(*v, h)))
    };
    // a version listed since: every delivery record from the first (ZAP-0056 (4)), whoever holds its key
    let delivery_from = match p.known {
        Some(known) if fresh(known) => 0,
        _ => from.delivery,
    };
    let modes = w(ns("associationMode").map_err(internal)?).await?;
    let counters = w(ns("nextIndex").map_err(internal)?).await?;
    let next = field(&counters, "nextIndex").map_err(internal)?;
    let mode = field(&modes, "associationMode").map_err(internal)?;
    let final_read = p.kind != Kind::Head;
    let len_slot = ns("depositLabels.length").map_err(internal)?;
    let data = scaas_ua::keccak256(&len_slot);
    let count = |x: W| u64::try_from(alloy::primitives::U256::from_be_bytes(x)).unwrap_or(u64::MAX);
    let delivery_count = field(&counters, "deliveryCount").map_err(internal)?;
    let spend_count = field(&counters, "spendCount").map_err(internal)?;
    let deposit_count = match final_read || mode == CHAIN_DERIVED {
        true => count(w(len_slot).await?),
        false => 0,
    };
    // ZAP-0056: the association pages from the checkpoint's position at its epoch, else (an exclusion rewrote a leaf behind
    // it) from 0; the runs after the first go on from it
    let aw = match mode == CHAIN_DERIVED {
        true => Some(w(ns("assocEpoch").map_err(internal)?).await?),
        false => None,
    };
    let deposit_from = match &aw {
        Some(aw) if field(aw, "assocEpoch").map_err(internal)? == u64::from(from.epoch) => {
            from.assoc.next
        }
        Some(_) => 0,
        None => from.deposit,
    };
    // a list below what the runs before read of it (ZAP-0056 (3)): the older block is not this one's prefix
    if p.after.is_some()
        && (next < from.tree.next
            || (final_read && (delivery_count < from.delivery || spend_count < from.spend))
            || ((final_read || mode == CHAIN_DERIVED) && deposit_count < from.deposit))
    {
        return Ok(Got::OtherPrefix);
    }
    let left = [
        (next, from.tree.next),
        (delivery_count, delivery_from),
        (deposit_count, deposit_from),
        (spend_count, from.spend),
    ];
    let left = left.iter().fold(0u64, |a, (count, read)| {
        a.saturating_add(count.saturating_sub(*read))
    });
    // the records behind the leaves this run starts at (a version listed since, an epoch that moved) come first, a run of them
    // at a time; the leaves wait until none is left
    let mut paused = false;
    let mut deliveries: Vec<(W, Vec<u8>)> = vec![];
    let mut labels: Vec<(W, W)> = vec![];
    let mut deposits = vec![];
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
        let d = w(slot_of("deposits[V].depositor", &label).map_err(internal)?).await?;
        let r = w(slot_of("deposits[V].ref", &label).map_err(internal)?).await?;
        let source = field(&w2, "deposits[V].source").map_err(internal)?;
        let t = if source == u64::from(HIDDEN) {
            Some(transfer_at(pool, at, p.token, &zmodes, &r).await?)
        } else {
            None
        };
        // PFS-0024: an excluded one's reference, as public as the flag that says it is there
        let x = match field(&w2, "deposits[V].excluded").map_err(internal)? {
            0 => [0; 32],
            _ => w(slot_of("deposits[V].excludeRef", &label).map_err(internal)?).await?,
        };
        Ok::<_, ReadError>(([label, d, r, w2, x], t))
    };
    let labelled = |i: u64| async move {
        let label = w(add(&data, i)).await?;
        if label == [0; 32] {
            return Err(short());
        }
        let w2 = w(slot_of("deposits[V].excluded", &label).map_err(internal)?).await?;
        Ok((label, w2))
    };
    let behind = from.deposit.min(deposit_count);
    let mut deposit_to = deposit_from.max(behind.min(deposit_from.saturating_add(RUN)));
    if deposit_to < behind {
        paused = true;
    }
    labels.extend(each(deposit_from..deposit_to, labelled).await?);
    if final_read {
        deposits.extend(each(labels.clone(), |(label, w2)| record(label, w2)).await?);
    }
    let creator = field(&modes, "ragequitMode").map_err(internal)? == RAGEQUIT_CREATOR;
    let record_len = DELIVERY_LEN + if creator { CREATOR_MEMO_LEN } else { 0 };
    let delivery = |i: u64| async move {
        let r = w(slot_of("deliveries[U].leafIndex", &be(i)).map_err(internal)?).await?;
        let ptr = Address::from_slice(&r[8..28]);
        let leaf = field(&r, "deliveries[U].leafIndex").map_err(internal)?;
        if ptr.is_zero() || leaf >= next {
            return Err(short());
        }
        Ok((r, ptr, leaf))
    };
    let mut above = None;
    let mut delivery_to = delivery_from;
    let leaf_end = loop {
        // where the leaves of this run end, once no record behind them is left
        let end = match paused {
            true => from.tree.next,
            false => next
                .min(from.tree.next.saturating_add(RUN))
                .max(from.tree.next),
        };
        if !final_read || delivery_to >= delivery_count {
            break end;
        }
        let mut stop = None;
        let mut taken = vec![];
        // none past a run of the records behind but the one that says there are more
        let room = match deliveries.len() as u64 {
            RUN => 1,
            n => RUN - n % RUN,
        };
        let asked = group(delivery_to, delivery_count.min(delivery_to + room));
        for (r, ptr, leaf) in each(asked, delivery).await? {
            if leaf >= from.tree.next && leaf >= end {
                stop = Some(end);
                break;
            }
            // one record per leaf at most, in rising leaf order (ZAP-0011)
            if above.is_some_and(|a| leaf <= a) {
                return Err(short());
            }
            if leaf < from.tree.next && (deliveries.len() + taken.len()) as u64 == RUN {
                paused = true;
                stop = Some(from.tree.next);
                break;
            }
            above = Some(leaf);
            taken.push((r, ptr));
        }
        delivery_to += taken.len() as u64;
        let codes = each(taken, |(r, ptr)| async move {
            let c = code_within(pool, at, ptr, record_len).await?;
            if c.len() != record_len {
                return Err(short());
            }
            Ok((r, c))
        });
        deliveries.extend(codes.await?);
        if let Some(end) = stop {
            break end;
        }
    };
    let leaf_at = |i: u64| async move { w(slot_of("leaves[U]", &be(i)).map_err(internal)?).await };
    let leaves = each(from.tree.next..leaf_end, leaf_at).await?;
    // ZAP-0056 "Privacy": every deposit record and every spend record of these leaves, whole
    let within = |leaf: u64| leaf < leaf_end || leaf_end == next;
    while !paused && deposit_to < deposit_count {
        // a head read takes no leaf order: its labels alone, a run of them at a time
        let end = match final_read {
            true => deposit_count,
            false => deposit_count.min(deposit_from.saturating_add(RUN)),
        };
        let mut rows = each(group(deposit_to, end), labelled).await?;
        let asked = rows.len();
        if final_read {
            let mut own = 0;
            for (_, w2) in &rows {
                if !within(field(w2, "deposits[V].leafIndex").map_err(internal)?) {
                    break;
                }
                own += 1;
            }
            rows.truncate(own);
            deposits.extend(each(rows.clone(), |(label, w2)| record(label, w2)).await?);
        }
        deposit_to += rows.len() as u64;
        let last = asked == 0 || rows.len() < asked;
        labels.extend(rows);
        if last {
            break;
        }
    }
    let mut spends = vec![];
    // the records a later change may still order after this run's leaves: a ragequit has no leaf of its own
    // ponytail: ragequits between two changes have no bound of their own; a run holds them all (96 bytes and 3 requests each)
    let mut settled = 0;
    let mut spend_to = from.spend;
    let mut last = !final_read || paused;
    // each change is appended after every leaf before it, so a record's lies above the one before it and above the leaves of the
    // reads before this one, which held every record of theirs
    let mut above = from.tree.next.checked_sub(1);
    while !last && spend_to < spend_count {
        let mut taken = vec![];
        let heads = each(group(spend_to, spend_count), |i| async move {
            let nf = w(slot_of("spends[U]", &be(i)).map_err(internal)?).await?;
            let rec = w(slot_of("nullifiers[V]", &nf).map_err(internal)?).await?;
            Ok((nf, rec))
        });
        for (nf, rec) in heads.await? {
            // its record written with it, its change's leaf in this read's tree (kind 2, a ragequit, has none)
            if nf == [0; 32]
                || !(1..=KIND_TAX_SECOND).contains(&rec[31])
                || (rec[31] != 2
                    && (change_index(&rec) >= next
                        || above.is_some_and(|a| change_index(&rec) <= a)))
            {
                return Err(short());
            }
            if rec[31] != 2 {
                if !within(change_index(&rec)) {
                    last = true;
                    break;
                }
                above = Some(change_index(&rec));
            }
            taken.push((nf, rec));
        }
        spend_to += taken.len() as u64;
        let rows = each(taken, |(nf, rec)| async move {
            let memo = w(slot_of("withdrawMemos[V]", &nf).map_err(internal)?).await?;
            // every hidden-amount withdraw's credit, whoever it pays (ZAP-0056 "Privacy")
            let audit = p.kind == Kind::Audit;
            let credit = if audit || is_credit(&rec) {
                let second = rec[31] == KIND_CREDIT_SECOND;
                Some(credit_at(pool, at, p.token, &nf, second).await?)
            } else {
                None
            };
            // and every taxed payment's records
            let taxed = match is_taxed(&rec) {
                true => Some(taxed_at(pool, at, p.token, &nf, is_second(&rec)).await?),
                false => None,
            };
            let link = match audit {
                true => {
                    // a credit's record is never empty
                    let c = credit.as_ref();
                    let c = c.filter(|c| c.blob.is_some() || c.record.len() > 1);
                    let epoch = taxed.as_ref().map(|t| &t.credit.1);
                    let epoch = epoch.or(c.map(|c| &c.head.1));
                    Some(link_at(pool, at, p.token, &zmodes, &nf, epoch).await?)
                }
                false => None,
            };
            let second = match credit.is_some() || taxed.is_some() {
                true => Some(second_at(pool, at, p.token, &nf).await?),
                false => None,
            };
            Ok(([nf, rec, memo], credit, taxed, link, second))
        });
        for row in rows.await? {
            let change = row.0[1][31] != 2;
            spends.push(row);
            if change || leaf_end == next {
                settled = spends.len();
            }
        }
    }
    spends.truncate(settled);
    // ZPX-0012: the payment KEM record of every envelope of these pages, in their order and then the role's, one call an
    // envelope: whoever paid, whatever this wallet holds, a recipient named twice asked twice. Its keys are looked at after the
    // last request of the scan
    if let (Kind::Final, Some(reg)) = (p.kind, env) {
        let taxed = || spends.iter().filter_map(|s: &SpendWords| s.2.as_ref());
        let asked: Vec<(W, u64)> = taxed().flat_map(|t| t.sealed()).flatten().collect();
        let mut keys = each(asked, |s| kem_at(pool, at, reg, s)).await?.into_iter();
        for t in spends.iter_mut().filter_map(|s| s.2.as_mut()) {
            t.kems = t.sealed().map(|s| s.and_then(|_| keys.next()?));
        }
    }
    let more = paused
        || leaf_end < next
        || ((final_read || mode == CHAIN_DERIVED) && deposit_to < deposit_count);
    // the roots, at the block of the last run alone (ZAP-0056 (2)): the note tree's, the association
    // pages' at the head (a proof's root) and at the final block (a scan's `excluded` flags), the ASP's
    let ring_at = |label: &'static str| async move {
        match more {
            true => Ok(vec![]),
            false => each(ring(label).map_err(internal)?, w).await,
        }
    };
    let roots = ring_at("roots[0]").await?;
    let assoc = match aw {
        Some(word) => Some(Assoc {
            word,
            roots: ring_at("assocRoots[0]").await?,
            from: deposit_from,
            labels,
        }),
        None => None,
    };
    let nonce = match (final_read, p.ua) {
        (true, Some(ua)) => Some(w(slot_of("poolNonce[U]", &ua).map_err(internal)?).await?),
        _ => None,
    };
    let pause = match final_read && !more {
        true => {
            let [a, b] = pause_slots();
            Some([w(a).await?, w(b).await?])
        }
        false => None,
    };
    let asp = match mode == NAMED_ASP && !more {
        true => {
            let ring = ring_at("aspRoots[0]").await?;
            Some((w(ns("aspSeq").map_err(internal)?).await?, ring))
        }
        false => None,
    };
    Ok(Got::Run(Box::new(Raw {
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
        deposit_to,
        spends,
        zether,
        pause,
        nonce,
        resumed,
        more,
        registered,
        delivery_from,
        left,
        deposit_count,
    })))
}

/// R2, R4, R5 as the reading layer's: catalogued by the chain profile's factory as a Zether kind, a clone of a
/// chain-neutral release whose `ChainEnv` is the chain profile's chain.
fn token_checked(rec: &W, code: &[u8], chain_uid: &W) -> Result<(), SdkError> {
    let (class, kind) = class_kind(rec);
    if class != CLASS_TOKEN || !ZETHER_KINDS.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != *chain_uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    Ok(())
}

/// What an entry's prepare reads of the token beside an account's words (ZAP-0056: by the caller's own UA alone).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Terms {
    /// `ragequitMode` is `CREATOR`; `associationMode`; `depositProofSystem`; the token's `DisclosureMode` is `COMPACT`
    pub creator: bool,
    pub association: u8,
    pub proof_system: u8,
    pub compact: bool,
    pub confidential_fee: u64,
    pub next_index: u64,
    pub deposit_count: u64,
    pub spend_count: u64,
    pub pool_nonce: u64,
}

impl Terms {
    /// What an entry's gas row depends on.
    pub(crate) fn facts(&self) -> PoolFacts {
        PoolFacts {
            association: self.association,
            creator: self.creator,
            proof_system: self.proof_system,
            compact: self.compact,
            next_index: self.next_index,
            deposit_count: self.deposit_count,
        }
    }
}

/// What a withdraw's proof takes of the token's auditor (ZAP-0040, ZAP-0065), as the head has it: the contract checks both
/// at the inclusion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Audited {
    /// the token's `auditorLink`
    pub link: bool,
    /// `auditorMode` is `FULL`; the key and its epoch, none under `NONE`
    pub full: bool,
    pub key: Option<(Vec<u8>, u64)>,
}

/// [`Audited`] of `token` at the head, and at the same block the key of the payout's second auditor `second` where it has one
/// (SAU-0004): [`RawSecond::resolve`]'s refusals.
pub(crate) async fn audited(
    sdk: &Sdk,
    chain: &str,
    token: [u8; 20],
    second: Option<W>,
) -> Result<(Audited, Option<Second>), SdkError> {
    let (_, _, pool) = evm(sdk, chain)?;
    let t = Address::from(token);
    let slots = [ns("auditorLink")?, zslot("auditorMode", None)?];
    let lists = (
        super::read::ListSlots::new()?,
        super::read::ns("auditorKey")?,
    );
    let (pool, slots, lists) = (&pool, &slots, &lists);
    let a = pool
        .read_at_block(BlockChoice::Latest, PURPOSE, |at| async move {
            let modes = word(pool, &at, t, &slots[1]).await?;
            let key = auditor_key(pool, &at, t, &modes, &modes[6..10]).await?;
            let config = word(pool, &at, t, &slots[0]).await?;
            let Some(ua) = second else {
                return Ok::<_, ReadError>((config, modes, key, None));
            };
            let code = code_within(pool, &at, t, CODE_MAX).await?;
            let reg = scaas_ua::factory::clone_env(&code).map(|(_, e)| Address::from(e.registry));
            let shared = super::read::point_words(pool, &at, t, &lists.1).await?;
            let raw = RawSecond::fetch(pool, &at, (t, reg), &lists.0, ua).await?;
            Ok((config, modes, key, Some((shared, raw))))
        })
        .await?;
    let (config, modes, key, second) = a.value;
    let second = match second {
        None => None,
        Some((shared, raw)) => {
            let shared = super::read::auditor_key(&shared)?;
            let none = super::read::RawList::default();
            let all = super::read::Auditors::new(shared.as_deref(), none)?;
            Some(raw.resolve(all.shared())?)
        }
    };
    let mode = zfield(&modes, "auditorMode")?;
    let key: Vec<u8> = key.iter().skip(1).flat_map(|(_, w)| *w).collect();
    let epoch = zfield(&modes, "auditorEpoch")?;
    let audited = Audited {
        link: field(&config, "auditorLink")? != 0,
        full: mode == 1,
        key: (mode != 0 && !key.is_empty()).then_some((key, epoch)),
    };
    Ok((audited, second))
}

/// The byte field `label` of the `scaas.zether` word `w`.
fn zfield(w: &W, label: &str) -> Result<u64, SdkError> {
    let r = ZETHER_LAYOUT
        .iter()
        .find(|r| r.0 == label)
        .ok_or(SdkError::Internal)?;
    let b = w.get(32 - r.3 - r.4..32 - r.3).ok_or(SdkError::Internal)?;
    Ok(b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x)))
}

/// [`Terms`] of `token` for `ua` at the block `choice` names: a fixed set of words, the token checked.
pub(crate) async fn terms(
    sdk: &Sdk,
    chain: &str,
    token: [u8; 20],
    ua: &W,
    choice: BlockChoice,
) -> Result<Terms, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let factory = chain_profile.factory.clone().ok_or(SdkError::Argument)?;
    let factory = Address::from(addr20(&factory.to_ascii_lowercase())?);
    let uid: W = unhex(&chain_profile.chain_uid)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    let t = Address::from(token);
    let slots = [
        ns("associationMode")?,
        ns("nextIndex")?,
        ns("depositLabels.length")?,
        slot_of("poolNonce[U]", ua)?,
        zslot("disclosureMode", None)?,
        zslot("confidentialFee", None)?,
    ];
    let (pool, slots) = (&pool, &slots);
    let a = pool
        .read_at_block(choice, PURPOSE, |at| async move {
            let rec = word(pool, &at, factory, &rec_slot(&token)).await?;
            let code = code_within(pool, &at, t, CODE_MAX).await?;
            let mut w = vec![];
            for s in slots {
                w.push(word(pool, &at, t, s).await?);
            }
            Ok::<_, ReadError>((rec, code, w))
        })
        .await?;
    let (rec, code, w) = a.value;
    token_checked(&rec, &code, &uid)?;
    let [modes, counters, deposits, nonce, zmodes, fee] = w.as_slice() else {
        return Err(SdkError::Internal);
    };
    let small = |v: u64| u8::try_from(v).map_err(|_| SdkError::Internal);
    let whole = |w: &W| {
        u64::try_from(alloy::primitives::U256::from_be_bytes(*w)).map_err(|_| SdkError::Internal)
    };
    Ok(Terms {
        creator: field(modes, "ragequitMode")? == RAGEQUIT_CREATOR,
        association: small(field(modes, "associationMode")?)?,
        proof_system: small(field(modes, "depositProofSystem")?)?,
        compact: zfield(zmodes, "disclosureMode")? == 1,
        confidential_fee: whole(fee)?,
        next_index: field(counters, "nextIndex")?,
        deposit_count: whole(deposits)?,
        spend_count: field(counters, "spendCount")?,
        pool_nonce: field(nonce, "poolNonce[U]")?,
    })
}

/// What tells an entry's end at one final block (ZAP-0077 "When an operation ends"): every deposit and spend record past
/// the positions a prepare read, whoever's, each with its leaf; the UA's own counters; the ASP ring.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Since {
    /// each label and the leaf at its record's index
    pub deposits: Vec<(W, W)>,
    /// each nullifier and its record word
    pub spends: Vec<(W, W)>,
    pub pool_nonce: u64,
    pub send_counter: u64,
    pub asp_seq: u64,
    pub asp_roots: Vec<W>,
    /// for a withdraw's look, beside each of `spends`: what the record's change wrote
    pub changes: Vec<Change>,
    /// for a withdraw's look: each delivery record's leaf index and the hash of its bytes
    pub deliveries: Vec<(u64, W)>,
    /// where the look goes on: the records past these [`RUN`] of each list; none: read to the end
    pub next: Option<LookFrom>,
}

impl Since {
    /// The records of both, `s` the look from where this one ended; the words are the later one's.
    pub(crate) fn and(self, s: Since) -> Since {
        Since {
            deposits: [self.deposits, s.deposits].concat(),
            spends: [self.spends, s.spends].concat(),
            changes: [self.changes, s.changes].concat(),
            deliveries: [self.deliveries, s.deliveries].concat(),
            ..s
        }
    }
}

/// Where a look starts: the first deposit and spend record, and for a withdraw's the first delivery record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LookFrom {
    pub deposit: u64,
    pub spend: u64,
    pub delivery: Option<u64>,
}

/// What a withdraw's record left beside its word.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Change {
    pub leaf: W,
    pub w_memo: W,
    /// a kind-3 record's: the hash of its `R_w`; a kind-4 one's: [`taxed_hash`]
    pub credit: Option<W>,
}

/// [`Since`] at `at`, at most [`RUN`] records of each list: nothing asked tells which record is the caller's.
// ponytail: every record since the prepare is read at each look; a kept position per row if a busy pool makes it long
pub(crate) async fn since(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    token: [u8; 20],
    ua: &W,
    from: LookFrom,
) -> Result<Since, ReadError> {
    let t = Address::from(token);
    let w = |slot: Result<W, SdkError>| async move {
        let slot = slot.map_err(|_| malformed(at, "layout"))?;
        word(pool, at, t, &slot).await
    };
    let of = |w: &W, label: &str| field(w, label).map_err(|_| malformed(at, "layout"));
    let count = |x: W| u64::try_from(alloy::primitives::U256::from_be_bytes(x)).unwrap_or(u64::MAX);
    let len = ns("depositLabels.length").map_err(|_| malformed(at, "layout"))?;
    let data = scaas_ua::keccak256(&len);
    let mut out = Since::default();
    let mut more = false;
    let mut run = |from: u64, count: u64| {
        let end = count.min(from.saturating_add(RUN));
        more |= end < count;
        from..end.max(from)
    };
    let deposits = run(from.deposit, count(w(Ok(len)).await?));
    let counters = w(ns("nextIndex")).await?;
    let spends = run(from.spend, of(&counters, "spendCount")?);
    let deliveries = match from.delivery {
        Some(first) => Some(run(first, of(&counters, "deliveryCount")?)),
        None => None,
    };
    out.next = more.then_some(LookFrom {
        deposit: deposits.end,
        spend: spends.end,
        delivery: deliveries.as_ref().map(|d| d.end),
    });
    let deposit = |i: u64| async move {
        let label = w(Ok(add(&data, i))).await?;
        let r = w(slot_of("deposits[V].leafIndex", &label)).await?;
        let i = of(&r, "deposits[V].leafIndex")?;
        Ok((label, w(slot_of("leaves[U]", &be(i))).await?))
    };
    out.deposits = each(deposits, deposit).await?;
    let spend = |i: u64| async move {
        let nf = w(slot_of("spends[U]", &be(i))).await?;
        Ok((nf, w(slot_of("nullifiers[V]", &nf)).await?))
    };
    out.spends = each(spends, spend).await?;
    if let Some(deliveries) = deliveries {
        let change = |(nf, record): (W, W)| async move {
            let second = is_second(&record);
            let credit = match (is_credit(&record), is_taxed(&record)) {
                (true, _) => Some(credit_at(pool, at, t, &nf, second).await?.hash()),
                (_, true) => Some(taxed_at(pool, at, t, &nf, second).await?.hash()),
                _ => None,
            };
            Ok(Change {
                leaf: w(slot_of("leaves[U]", &be(change_index(&record)))).await?,
                w_memo: w(slot_of("withdrawMemos[V]", &nf)).await?,
                credit,
            })
        };
        out.changes = each(out.spends.clone(), change).await?;
        let delivery = |i: u64| async move {
            let d = w(slot_of("deliveries[U].leafIndex", &be(i))).await?;
            // `leafIndex ‖ pointer` from the low end
            let mut who = [0u8; 32];
            who[12..].copy_from_slice(&d[8..28]);
            let code = pointed(pool, at, &who).await?.unwrap_or_default();
            let hash = scaas_ua::keccak256(code.get(1..).unwrap_or_default());
            Ok((of(&d, "deliveries[U].leafIndex")?, hash))
        };
        out.deliveries = each(deliveries, delivery).await?;
    }
    out.pool_nonce = of(&w(slot_of("poolNonce[U]", ua)).await?, "poolNonce[U]")?;
    let c = w(zslot("acct[U].sendCounter", Some(ua))).await?;
    out.send_counter = zfield(&c, "acct[U].sendCounter").map_err(|_| malformed(at, "layout"))?;
    out.asp_seq = of(&w(ns("aspSeq")).await?, "aspSeq")?;
    let ring = ring("aspRoots[0]").map_err(|_| malformed(at, "layout"))?;
    out.asp_roots = each(ring, |s| w(Ok(s))).await?;
    Ok(out)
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
    mut follow: Option<PathFollow>,
    run: impl Fn(&TreeState, &[&[T]], Option<&PathFollow>) -> scaas_ua::wallet::Result<TreeRun>,
) -> Result<TreeRun, SdkError> {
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

fn note_run(
    from: &TreeState,
    leaves: &[W],
    follow: Option<PathFollow>,
) -> Result<TreeRun, SdkError> {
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
    /// further runs are to come: these are the pool as it stood at `next_index` leaves, held to no root yet
    pub more: bool,
    /// the first run at its block: what its registry holds of the UA there
    pub registered: Option<Registered>,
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
    /// the end of the token's pause as of the last run, past or not (none: not paused): while it lasts no withdraw passes
    pub paused_until: Option<u64>,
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
    /// the record's third word
    pub word: W,
    pub leaf_index: u64,
    /// 1 hidden, 2 public
    pub source: u8,
    pub excluded: bool,
    /// the reference of its exclusion (PFS-0023)
    pub exclude_ref: Option<W>,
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
    /// a taxed payment's records
    pub taxed: Option<TaxedWords>,
    /// an auditor's read: its link
    pub link: Option<LinkWords>,
    /// the two second-auditor words, beside a credit or a taxed payment
    pub second: Option<SecondWords>,
}

impl SpendRow {
    /// The three words of its spend record.
    pub(crate) fn words(&self) -> [W; 3] {
        [self.nf, self.record, self.w_memo]
    }

    /// The two words in its words request `v`.
    pub(super) fn set_second(&self, v: &mut serde_json::Value) -> Result<(), SdkError> {
        set_second(v, self.second.as_ref().ok_or(SdkError::Internal)?)
    }

    /// Whether the two words say that the state's auditor has its copy; words that say neither do not deny it.
    pub(super) fn state_copy(&self) -> Result<bool, SdkError> {
        let mut v = serde_json::json!({});
        self.set_second(&mut v)?;
        let s = zether_prover::aud2_state::second(&v);
        Ok(!matches!(s, Ok(Some(s)) if !s.state_copy))
    }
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
            deposit: (self.deposit_from + self.deposits.len() as u64).max(self.from.deposit),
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

/// Who gives the runs of one read, across its restarts (ZAP-0056's Change of 2026-12-23 (3), (6)): the endpoint, or under the
/// majority the agreeing group, of the first run gives them all.
#[derive(Default)]
pub(crate) struct Sources {
    /// the endpoints that agreed on the first run, and the group of them that gives the runs
    agreed: Vec<usize>,
    these: Option<Vec<usize>>,
    failed: Vec<Vec<usize>>,
    /// why the last of them failed
    why: Option<SdkError>,
    /// what was left to read at this source's last block, and the blocks in a row at which that had not shrunk
    left: Option<u64>,
    stuck: u32,
    /// a newer block of this source did not hold what an older one's runs read: the read starts from position 0
    pub zero: bool,
}

/// A read of the pool of a Zether token in as many runs as its history takes (ZAP-0056's Change of 2026-12-23): each goes on from
/// the cursor of the one before, at the block that one stood at or, once its source serves that block no more, at the source's
/// newer final block, as an incremental read from the older one. A run holds every list up to one leaf, so it reads as the
/// whole pool did when it had that many; the last one checks all of them: the tree they lead to against the newest root,
/// every list against its count, at its block. The blocks, the runs, their sources and their order come from the pool, the
/// starting checkpoint and the UA alone.
pub(crate) struct Reader<'a> {
    sdk: &'a Sdk,
    chain: &'a str,
    token: &'a str,
    kind: Kind,
    ua: Option<W>,
    /// the checkpoint the first run resumes from while its block is canonical at its node, else from 0 (owner 2026-12-22: a
    /// discarded checkpoint rereads from position 0). A final block below the checkpoint's is that node's failed read
    mark: Option<&'a Mark>,
    /// the block of the last run
    pin: Option<(u64, W)>,
    /// whether the runs stood at more than one block
    moved: bool,
    /// the listed versions whose trials cover what was read, or that are not this reader's
    known: BTreeSet<String>,
    src: &'a mut Sources,
}

impl<'a> Reader<'a> {
    /// At the chain profile's final block for `ua`'s scan, its `poolNonce` and its payment KEM versions read with the pages:
    /// one listed that is not among `known` starts the deliveries from the first record.
    pub(crate) fn scan(
        sdk: &'a Sdk,
        chain: &'a str,
        token: &'a str,
        ua: Option<&W>,
        mark: Option<&'a Mark>,
        known: BTreeSet<String>,
        src: &'a mut Sources,
    ) -> Reader<'a> {
        Reader {
            sdk,
            chain,
            token,
            kind: Kind::Final,
            ua: ua.copied(),
            mark,
            pin: None,
            moved: false,
            known,
            src,
        }
    }

    /// An auditor's read from position 0, of no UA and no checkpoint
    /// ([ARCH-POS-0031](../../../../docs/decisions/ARCH-POS-0031.md#zether-auditor-scan)).
    pub(crate) fn audit(
        sdk: &'a Sdk,
        chain: &'a str,
        token: &'a str,
        src: &'a mut Sources,
    ) -> Reader<'a> {
        Reader {
            kind: Kind::Audit,
            ..Reader::scan(sdk, chain, token, None, None, BTreeSet::new(), src)
        }
    }

    /// The run from `from` at the block after `after`, or at the pass's first one.
    async fn at(
        &self,
        from: &Cursor,
        after: Option<After>,
    ) -> Result<(Got, u64, B256, Vec<usize>, ReadBy), SdkError> {
        let first = !after.is_some_and(|a| a.same);
        let plan = |factory, token| Plan {
            factory,
            token,
            from,
            mark: self.mark.filter(|_| after.is_none()),
            kind: self.kind,
            ua: self.ua,
            after,
            known: first.then_some(&self.known),
        };
        let source = match &self.src.these {
            Some(g) => Source::These(g),
            None if self.src.failed.is_empty() => Source::Any,
            None => Source::Not(&self.src.failed),
        };
        read(self.sdk, self.chain, self.token, plan, source).await
    }

    /// The run from `from` (the first one's: from the mark, if any). `None`: the read starts again, as [`Reader::next`]'s.
    async fn raw(
        &mut self,
        from: &Cursor,
    ) -> Result<Option<(Box<Raw>, u64, B256, ReadBy)>, SdkError> {
        let pin = self.pin.map(|(number, hash)| After {
            number,
            hash,
            same: true,
        });
        let mut got = self.at(from, pin).await;
        let mut new = pin.is_none();
        if let (Err(SdkError::Rpc(_)), Some(a)) = (&got, pin) {
            (new, self.moved) = (true, true);
            got = self.at(from, Some(After { same: false, ..a })).await;
        }
        let (got, number, hash, members, by) = match got {
            Err(SdkError::Rpc(e)) => return self.leave(SdkError::Rpc(e)).map(|()| None),
            got => got?,
        };
        if self.src.these.is_none() {
            let (_, _, pool) = evm(self.sdk, self.chain)?;
            self.src.these = pool.group_of(&members, &self.src.failed, PURPOSE);
            self.src.agreed = members;
        }
        let r = match got {
            Got::Run(r) => r,
            Got::OtherPrefix => return self.denied(),
            Got::ManyVersions => return Err(SdkError::Argument),
            Got::OtherRelease => return Err(SdkError::PoolReleaseUnsupported),
        };
        self.pin = Some((number, hash.0));
        if new {
            let listed = r.registered.iter().flat_map(|r| &r.versions);
            self.known.extend(listed.map(|(v, h)| version_key(*v, h)));
            self.src.stuck = match self.src.left {
                Some(l) if r.left >= l => self.src.stuck + 1,
                _ => 0,
            };
            self.src.left = Some(r.left);
            if r.more && self.src.stuck == PINS {
                return self.leave(node_fault()).map(|()| None);
            }
        }
        Ok(Some((r, number, hash, by)))
    }

    /// The source failed with `e`: the next pass, from the checkpoint, asks another group of the same agreement, then any
    /// other source of the list. With none left, the refusal.
    fn leave(&mut self, e: SdkError) -> Result<(), SdkError> {
        let Some(these) = self.src.these.take() else {
            // every source of the list was asked
            let none = |e: &SdkError| {
                matches!(
                    e,
                    SdkError::Rpc(scaas_rpc::RpcError::EndpointAllFailed { last: None, .. })
                )
            };
            return Err(self.src.why.take().filter(|_| none(&e)).unwrap_or(e));
        };
        let (_, _, pool) = evm(self.sdk, self.chain)?;
        let mut failed = std::mem::take(&mut self.src.failed);
        failed.push(these);
        *self.src = Sources {
            these: pool.group_of(&self.src.agreed, &failed, PURPOSE),
            agreed: std::mem::take(&mut self.src.agreed),
            failed,
            why: Some(e),
            ..Sources::default()
        };
        Ok(())
    }

    /// The source's newer block is not the older one's: once, the read starts from position 0; a source that says so again is
    /// a failed one (a final block is never undone).
    fn denied<T>(&mut self) -> Result<Option<T>, SdkError> {
        if self.src.zero {
            self.leave(node_fault())?;
        } else {
            self.src.zero = true;
        }
        Ok(None)
    }

    /// The next run's pages, from `from` (the first one's: from the mark, if any). `ChainUnknown`; `Argument`: no factory in
    /// the chain profile or a malformed address, a UA with more versions than a scan takes; `PoolReleaseUnsupported`: a release
    /// this SDK does not list, no page read; `TokenUncatalogued`,
    /// `ChainProfileMismatch` (R5, R2); a read the node's words do not hold together, or the pool's codes, as a failed read.
    /// `None`: nothing of the runs before counts, the read starts again with the same [`Sources`]: from the checkpoint with
    /// another source, or from position 0 ([`Sources::zero`]).
    pub(crate) async fn next(&mut self, from: &Cursor) -> Result<Option<Pages>, SdkError> {
        let mark = self.mark.filter(|_| self.pin.is_none());
        let Some((r, number, hash, by)) = self.raw(from).await? else {
            return Ok(None);
        };
        self.held(pages(from, mark, *r, number, hash, by))
    }

    /// `checked`, the runs' words held to the roots. Of the runs of two blocks, a root they do not lead to says the older is
    /// not the newer one's prefix (ZAP-0056 (3)); of one block's, that its source is at fault.
    fn held<T>(&mut self, checked: Result<T, SdkError>) -> Result<Option<T>, SdkError> {
        match checked {
            Err(SdkError::Rpc(_)) if self.moved => self.denied(),
            Err(SdkError::Rpc(e)) => self.leave(SdkError::Rpc(e)).map(|()| None),
            got => got.map(Some),
        }
    }
}

/// A run's words as pages, from the cursor it started at, its trees rebuilt; the last one's held to the roots.
fn pages(
    from: &Cursor,
    mark: Option<&Mark>,
    r: Raw,
    number: u64,
    hash: B256,
    by: ReadBy,
) -> Result<Pages, SdkError> {
    let mut from = match mark {
        None => from.clone(),
        Some(m) if r.resumed => m.cursor.clone(),
        Some(_) => Cursor::default(),
    };
    from.delivery = r.delivery_from;
    let run = note_run(&from.tree, &r.leaves, None)?;
    if !r.more
        && (run.root != newest(&r.roots, field(&r.counters, "rootCount")?)?
            || run.state.next != field(&r.counters, "nextIndex")?)
    {
        return Err(node_fault());
    }
    let assoc = match &r.assoc {
        None => None,
        Some(a) => {
            let mut head = assoc_run(&from, a)?;
            if !r.more && head.root != newest(&a.roots, field(&a.word, "assocWindow")?)? {
                return Err(node_fault());
            }
            Some(FinalAssoc {
                start: a.from,
                deposits: std::mem::take(&mut head.positions),
                head,
            })
        }
    };
    let deliveries: Vec<(u64, Vec<u8>)> = r
        .deliveries
        .into_iter()
        .map(|(w, c)| Ok((field(&w, "deliveries[U].leafIndex")?, c)))
        .collect::<Result<_, SdkError>>()?;
    let deposits = r
        .deposits
        .into_iter()
        .map(|([label, depositor, reference, w2, x], transfer)| {
            Ok(DepositRow {
                label,
                depositor,
                reference,
                word: w2,
                leaf_index: field(&w2, "deposits[V].leafIndex")?,
                source: u8::try_from(field(&w2, "deposits[V].source")?)
                    .map_err(|_| SdkError::Internal)?,
                excluded: field(&w2, "deposits[V].excluded")? != 0,
                exclude_ref: (x != [0; 32]).then_some(x),
                transfer,
            })
        })
        .collect::<Result<_, SdkError>>()?;
    let spends: Vec<SpendRow> = r
        .spends
        .into_iter()
        .map(
            |([nf, record, w_memo], credit, taxed, link, second)| SpendRow {
                nf,
                record,
                w_memo,
                credit,
                taxed,
                link,
                second,
            },
        )
        .collect();
    let (psid, zether_modes) = r.zether.ok_or(SdkError::Internal)?;
    let pool_nonce = r.nonce.map(|w| field(&w, "poolNonce[U]")).transpose()?;
    // each public deposit takes one
    if pool_nonce.is_some_and(|n| n > r.deposit_count) {
        return Err(node_fault());
    }
    Ok(Pages {
        psid,
        zether_modes,
        block: number,
        hash: hash.0,
        deposit_from: r.deposit_from,
        deposits,
        spend_count: from.spend + spends.len() as u64,
        spends,
        creator: field(&r.modes, "ragequitMode")? == RAGEQUIT_CREATOR,
        mode: field(&r.modes, "associationMode")?,
        paused_until: r.pause.as_ref().and_then(pause_end),
        pool_nonce,
        next_index: run.state.next,
        delivery_count: from.delivery + deliveries.len() as u64,
        from,
        resumed: r.resumed,
        more: r.more,
        registered: r.registered,
        by,
        assoc,
        asp: match &r.asp {
            Some((w, ring)) => window(ring, field(w, "aspSeq")?)?,
            None => vec![],
        },
        leaves: r.leaves,
        deliveries,
        tree: run.state,
        root: run.root,
    })
}

/// Every run of a read as one page set: what a test asks of a short history.
#[cfg(test)]
async fn joined(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    ua: Option<&W>,
    mark: Option<&Mark>,
    from: &Cursor,
) -> Result<Pages, SdkError> {
    let mut src = Sources::default();
    'pass: loop {
        let mark = mark.filter(|_| !src.zero);
        let mut r = Reader::scan(sdk, chain, token, ua, mark, BTreeSet::new(), &mut src);
        let Some(mut out) = r.next(from).await? else {
            continue;
        };
        while out.more {
            let Some(p) = r.next(&out.cursor()).await? else {
                continue 'pass;
            };
            out.leaves.extend(p.leaves);
            out.deliveries.extend(p.deliveries);
            out.deposits.extend(p.deposits);
            out.spends.extend(p.spends);
            if let (Some(a), Some(b)) = (&mut out.assoc, p.assoc) {
                a.head = b.head;
                a.deposits.extend(b.deposits);
            }
            (out.block, out.hash, out.asp, out.more) = (p.block, p.hash, p.asp, p.more);
            out.paused_until = p.paused_until;
            (out.next_index, out.delivery_count, out.spend_count) =
                (p.next_index, p.delivery_count, p.spend_count);
            (out.tree, out.root) = (p.tree, p.root);
        }
        return Ok(out);
    }
}

#[cfg(test)]
pub(crate) async fn final_pages(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    from: &Cursor,
) -> Result<Pages, SdkError> {
    joined(sdk, chain, token, None, None, from).await
}

#[cfg(test)]
pub(crate) async fn final_resume(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    mark: Option<&Mark>,
) -> Result<Pages, SdkError> {
    joined(sdk, chain, token, None, mark, &Cursor::default()).await
}

#[cfg(test)]
pub(crate) async fn final_scan(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    ua: &W,
    mark: Option<&Mark>,
) -> Result<Pages, SdkError> {
    joined(sdk, chain, token, Some(ua), mark, &Cursor::default()).await
}

/// A head read: a proof's roots, nothing to decapsulate or show.
#[derive(Clone)]
pub(crate) struct HeadRoots {
    pub block: u64,
    /// the newest note root, and the leaf's path to it that [`HeadRoots::follow`] was asked for
    pub root: W,
    pub path: Option<[W; DEPTH]>,
    /// the note tree the read went on from, and the leaves since
    base: TreeState,
    leaves: Vec<W>,
    /// the note roots and the association roots (`CHAIN_DERIVED`) the contract still takes
    pub roots: Vec<W>,
    pub assoc_roots: Vec<W>,
    /// under `CHAIN_DERIVED`: the newest association root, the followed position's path, the tree after the deposits
    /// read and the epoch they were read under
    pub assoc: Option<HeadAssoc>,
    /// under `NAMED_ASP`: `aspSeq` and the ASP ring as read (a held list must rebuild one of its roots, Task 8)
    pub asp: Option<(u64, Vec<W>)>,
}

crate::text::name_only!(HeadRoots);

impl HeadRoots {
    /// The ASP roots the contract still takes, the newest first; none without a list.
    pub(crate) fn asp_window(&self) -> Result<Vec<W>, SdkError> {
        match &self.asp {
            Some((seq, ring)) => window(ring, *seq),
            None => Ok(vec![]),
        }
    }

    /// The path of the leaf `note` and, under `CHAIN_DERIVED`, of the position `deposit`, over what was read: nothing asked. A
    /// note below the read's start has its path from the kept leaves `below` it; the deposits must have been read from 0.
    /// `Argument`: a note below the start without the leaves; `VaultFormat`: leaves that are not the start's.
    pub(crate) fn follow(
        &mut self,
        below: &[W],
        note: Option<u64>,
        deposit: Option<u64>,
    ) -> Result<(), SdkError> {
        let at = |i: u64| {
            u32::try_from(i)
                .map(PathFollow::new)
                .map_err(|_| SdkError::Argument)
        };
        if let Some(i) = note {
            let mut follow = Some(at(i)?);
            if i < self.base.next {
                if below.len() as u64 != self.base.next {
                    return Err(SdkError::Argument);
                }
                let run = note_run(&TreeState::empty(), below, follow)?;
                if run.state != self.base {
                    return Err(SdkError::VaultFormat);
                }
                follow = run.follow;
            }
            self.path = note_run(&self.base, &self.leaves, follow)?.path();
        }
        if let (Some(i), Some(a)) = (deposit, &mut self.assoc) {
            let from = TreeState::empty();
            let run = rebuild(&from, &a.positions, Some(at(i)?), association_tree)?;
            a.path = run.path();
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct HeadAssoc {
    pub root: W,
    pub path: Option<[W; DEPTH]>,
    pub tree: TreeState,
    pub epoch: u32,
    /// the deposits read, from 0 at another epoch; a final read's are [`FinalAssoc::deposits`]
    pub positions: Vec<DepositPosition>,
}

crate::text::name_only!(HeadAssoc);

/// The pool's roots at the head for a proof from the final checkpoint `from` (ZAP-0056 "Which block"): the leaf pages
/// since it, rebuilt and checked against the newest note root; under `CHAIN_DERIVED` the deposit pages since it (from 0 at
/// another epoch), rebuilt and checked against the newest association root. The paths are [`HeadRoots::follow`]'s, which asks
/// nothing: no request here depends on a note. Refusals as [`Reader::next`]'s.
pub(crate) async fn head_read(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    from: &Cursor,
) -> Result<HeadRoots, SdkError> {
    let mut src = Sources::default();
    loop {
        if let Some(roots) = head_pass(sdk, chain, token, from, &mut src).await? {
            return Ok(roots);
        }
    }
}

/// [`head_read`] and [`HeadRoots::follow`] as one call: with `deposit`, every deposit from 0.
#[cfg(test)]
pub(crate) async fn head_roots(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    from: &Cursor,
    below: &[W],
    note: Option<u64>,
    deposit: Option<u64>,
) -> Result<HeadRoots, SdkError> {
    let from = match deposit {
        Some(_) => from.deposits_from_0(),
        None => from.clone(),
    };
    let mut roots = head_read(sdk, chain, token, &from).await?;
    roots.follow(below, note, deposit)?;
    Ok(roots)
}

/// One pass of [`head_read`]'s runs over the source `src` names. `None`: another pass is due.
async fn head_pass(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    from: &Cursor,
    src: &mut Sources,
) -> Result<Option<HeadRoots>, SdkError> {
    let mut reader = Reader {
        kind: Kind::Head,
        ..Reader::scan(sdk, chain, token, None, None, BTreeSet::new(), src)
    };
    // the leaves and labels since the checkpoint, run by run: a proof's path is rebuilt over them all
    let mut at = from.clone();
    let (mut leaves, mut labels, mut first) = (vec![], vec![], None);
    let (r, number) = loop {
        let Some((mut r, number, ..)) = reader.raw(&at).await? else {
            return Ok(None);
        };
        leaves.append(&mut r.leaves);
        at.tree.next = from.tree.next + leaves.len() as u64;
        if let Some(a) = &mut r.assoc {
            let epoch = u32::try_from(field(&a.word, "assocEpoch")?);
            let epoch = epoch.map_err(|_| SdkError::Internal)?;
            // the first run's, or an epoch that moved between two blocks: the labels start again from 0
            if a.from == 0 || first.is_none() {
                labels.clear();
                first = Some(a.from);
            }
            labels.append(&mut a.labels);
            at.epoch = epoch;
            at.assoc.next = first.unwrap_or(0) + labels.len() as u64;
            at.deposit = at.deposit.max(at.assoc.next);
        }
        if !r.more {
            break (r, number);
        }
    };
    let roots = || {
        let run = note_run(&from.tree, &leaves, None)?;
        let root = newest(&r.roots, field(&r.counters, "rootCount")?)?;
        if run.root != root || run.state.next != field(&r.counters, "nextIndex")? {
            return Err(node_fault());
        }
        let mut assoc_roots = vec![];
        let assoc = match &r.assoc {
            None => None,
            Some(a) => {
                assoc_roots = window(&a.roots, field(&a.word, "assocWindow")?)?;
                let a = Assoc {
                    word: a.word,
                    roots: a.roots.clone(),
                    from: first.unwrap_or(0),
                    labels,
                };
                let head = assoc_run(from, &a)?;
                if head.root != newest(&a.roots, field(&a.word, "assocWindow")?)? {
                    return Err(node_fault());
                }
                Some(head)
            }
        };
        let asp = match &r.asp {
            None => None,
            Some((w, ring)) => Some((field(w, "aspSeq")?, ring.clone())),
        };
        Ok(HeadRoots {
            block: number,
            root,
            path: None,
            base: from.tree.clone(),
            leaves,
            roots: window(&r.roots, field(&r.counters, "rootCount")?)?,
            assoc_roots,
            assoc,
            asp,
        })
    };
    reader.held(roots())
}

/// The path an exclusion of `label` proves (ZAP-0025): the siblings of its association leaf at the head, rebuilt from every
/// deposit page and checked against the newest association root; the label is in no request. `Argument`: a pool that is not
/// `CHAIN_DERIVED`, a label it does not hold, one already excluded.
#[cfg(feature = "admin")]
pub(crate) async fn exclusion_path(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    label: &W,
) -> Result<[W; DEPTH], SdkError> {
    let mut head = head_read(sdk, chain, token, &Cursor::default()).await?;
    let positions = head.assoc.iter().flat_map(|a| &a.positions);
    let at = positions
        .enumerate()
        .find(|(_, p)| p.label == *label && !p.excluded);
    let at = at.map(|(i, _)| i as u64).ok_or(SdkError::Argument)?;
    head.follow(&[], None, Some(at))?;
    let path = head.assoc.and_then(|a| a.path);
    path.ok_or(SdkError::Internal)
}

/// The association pages `a` read from `from` (from 0 at another epoch), rebuilt. The root is the caller's to check.
fn assoc_run(from: &Cursor, a: &Assoc) -> Result<HeadAssoc, SdkError> {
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
    let run = rebuild(&start, &positions, None, association_tree)?;
    Ok(HeadAssoc {
        root: run.root,
        path: None,
        tree: run.state,
        epoch,
        positions,
    })
}

/// One run of `plan`'s words given by `source`, at the block its kind names or the one it goes on from, the token checked;
/// with the block's number and hash, the endpoints that gave it and how.
async fn read<'a>(
    sdk: &Sdk,
    chain: &str,
    token: &str,
    plan: impl FnOnce(Address, Address) -> Plan<'a>,
    source: Source<'_>,
) -> Result<(Got, u64, B256, Vec<usize>, ReadBy), SdkError> {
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
    let plan = plan(Address::from(factory), Address::from(t));
    let block = match (plan.after, plan.kind) {
        (Some(a), _) if a.same => BlockChoice::Number(a.number),
        (_, Kind::Final | Kind::Audit) => final_block(&chain_profile),
        // ZAP-0056: a proof's roots alone are read at the head
        (_, Kind::Head) => BlockChoice::Latest,
    };
    let (pool, plan) = (&pool, &plan);
    let a = pool
        .read_at_block_from(block, PURPOSE, source, |at| fetch(pool, at, plan))
        .await?;
    if let Got::Run(r) = &a.value {
        token_checked(&r.rec, &r.code, &uid)?;
    }
    let by = pool.read_by(&a.members);
    Ok((a.value, a.number, a.hash, a.members, by))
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
