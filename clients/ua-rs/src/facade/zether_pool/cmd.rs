// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's command door (zether-pool L3 Task 24; ZAP-0076's first paragraph, plan review U-13): one command per call of
//! ZAP-0076, each a JSON object of named fields read by the bounded reader ([`CMD_MAX`], [`CMD_DEPTH`], the Zether
//! facade's caps), then checked against the command's own allow-list ([`POOL_COMMANDS`]) before anything else, and each
//! nested object against its own; bytes are `0x` hex, one crypto object per field, never a bundle. No command takes a
//! `key` object, a nonce, a seed, a secret-returning flag or the transcript: the keys are the ABI's handles
//! ([`PoolHandles`], the spend and view handles' own doors), the proving keys the process-wide slot [`pool_keys_load`]
//! fills from the transcript's bytes. A command's lists are bounded by counts ([`POOL_RUN_PAGES`], [`POOL_KEPT_MAX`],
//! the delivery and record counts below), checked before any element is read, so that the largest command fits the
//! cap (controller call 12; measured in `tests/zether_pool_cmd.rs`). A caller with more takes them in successive runs,
//! by the public outputs (a tree state, the positions reached) and the sealed entries a run returns. UNAUDITED.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::keys::PoolKeys;
use super::tree::{
    self, AspEntry, AspPath, DepositPosition, PathFollow, TreeRun, TreeState, Word, DEPTH,
    PAGE_MAX, RUN_MAX_PAGES,
};
use super::typed::{self, PayeeTerms, PoolDomain, PoolTyped};
use super::wire::{self, PaymentRequest};
use crate::facade::zether::{ZetherKey, CMD_DEPTH, CMD_MAX};
use crate::json::{members_json, sig_json};
use crate::ua_portable::{Inner, MsigAt, PaymentRequestRecord};
use crate::wallet::{
    bounded, custody_check, from_hex, pool_custody, sign_asp_root, sign_exclude,
    sign_group_kem_record, sign_group_request, sign_ragequit, to_hex, zether_pool_view_import,
    AspRootShown, CustodyAsked, CustodyAttestation, CustodyMember, CustodyRecord, CustodyShown,
    CustodyVerdict, Dedication, DeliveryRecord, DepositShown, DepositSignature, DepositSigner,
    Error, ExcludeShown, KemRecordPair, KemVersionShown, KeptRead, LabelRecord, LineEnd, LineRoot,
    NotOwnSeed, NoteOpening, PaymentKemKey, PaymentKemRecord, PoolAmount, PoolDepositRecord,
    PoolPages, PoolSpendRecord, PublicDepositArgs, RagequitArgs, RagequitShown, RecordSigner,
    RecoverInput, RecoverOut, RequestShown, ResendFrom, Result, ScanNote, Signer, Slot,
    TransferShown, UaKey, ViewFull, ViewIncoming, ViewKeyExport, ViewKeyImported, ViewKeyNamed,
    WithdrawArgs, WithdrawAuditor, WithdrawPayout, ZetherPoolSpend, ZetherPoolView,
    ZetherPoolViewHandle, POOL_KEPT_MAX, POOL_KNOWN_VERSIONS_MAX,
};
use crate::Domain;
use serde_json::{json, Map, Value};
use std::sync::OnceLock;
use zeroize::Zeroizing;

/// The doors a command is on: [`pool_call`] (no pool handle), a spend handle's, a full view handle's, an incoming one's.
pub const FREE: u8 = 1;
pub const SPEND: u8 = 2;
pub const FULL: u8 = 4;
pub const INCOMING: u8 = 8;
const VIEW: u8 = FULL | INCOMING;
const HANDLE: u8 = SPEND | VIEW;

/// The most pages of a run in the commands that take delivery records or kept entries beside it (`poolScan`,
/// `poolImport`, `poolRecover`, `poolKeptRead`): one page of [`PAGE_MAX`] leaves, its delivery records at their largest
/// (1,744 bytes of code) and [`POOL_KEPT_MAX`] entries fit [`CMD_MAX`] (controller call 12, measured in
/// `tests/zether_pool_cmd.rs`). The tree calls and the proving calls, which take no entry, keep [`RUN_MAX_PAGES`].
pub const POOL_RUN_PAGES: usize = 1;
/// A run's delivery records, deposit records and spend records: one per leaf of the run at most.
pub const POOL_RUN_RECORDS: usize = POOL_RUN_PAGES * PAGE_MAX;
/// A recovery's own transfers and credits, each a words request (zether-prover `state`).
pub const POOL_RUN_WORDS: usize = 16;
/// The members of an `msig` a custody command names, and the structures and inner members a slot names.
const MEMBERS_MAX: usize = 256;

/// One command: its name, its doors and its top-level allow-list.
#[derive(Clone, Copy, Debug)]
pub struct PoolCommand {
    pub name: &'static str,
    pub doors: u8,
    pub fields: &'static [&'static str],
}

const fn c(name: &'static str, doors: u8, fields: &'static [&'static str]) -> PoolCommand {
    PoolCommand {
        name,
        doors,
        fields,
    }
}

const BUILD: &[&str] = &["domain", "fields"];
const PAGES: &[&str] = &["start", "pages", "nextIndex", "deliveries"];

/// Every pool command (ZAP-0076's list): the wrappers read their command list from here (Task 25's `surface_is_full`).
pub const POOL_COMMANDS: &[PoolCommand] = &[
    // the builders and both digests (§5, the exclusion, the custody records, the two payment records)
    c("poolTypeString", FREE, &["name"]),
    c("poolTypedDepositHidden", FREE, BUILD),
    c("poolTypedDepositPublic", FREE, BUILD),
    c("poolTypedWithdraw", FREE, BUILD),
    c("poolTypedWithdrawHidden", FREE, BUILD),
    c("poolTypedRagequit", FREE, BUILD),
    c("poolTypedAspRoot", FREE, BUILD),
    c(
        "poolTypedExclude",
        FREE,
        &["router", "chainId", "chainUid", "message"],
    ),
    c(
        "poolTypedCustody",
        FREE,
        &["msig", "member", "role", "recordDigest"],
    ),
    c(
        "poolTypedCustodyDeposit",
        FREE,
        &["msig", "member", "domain", "deposit", "payee"],
    ),
    c("poolPaymentKemRecord", FREE, &["record"]),
    c("poolPaymentRequestRecord", FREE, &["record"]),
    // the public tree calls
    c("poolNoteTree", FREE, &["from", "pages", "follow"]),
    c("poolAssociationTree", FREE, &["from", "pages", "follow"]),
    c("poolAspTree", FREE, &["list", "label"]),
    c("poolAssociationLeaf", FREE, &["label"]),
    c("poolPathRoot", FREE, &["leaf", "index", "siblings"]),
    // the payer's checks and the published-request check
    c("poolRequestCheck", FREE, &["request", "chainUid", "token"]),
    c("poolResendCheck", FREE, &["resend"]),
    c(
        "poolPublishedRequestCheck",
        FREE,
        &[
            "words", "code", "chainUid", "payee", "token", "seq", "agreed",
        ],
    ),
    // the proving keys' digest and the ragequit's verifier
    c("poolKeyDigest", FREE, &["circuitId"]),
    c(
        "poolVerifyRagequit",
        FREE,
        &["circuitId", "public", "proof"],
    ),
    // the custody attestation's check and the signing calls on key handles
    c(
        "poolCustodyCheck",
        FREE,
        &[
            "msig",
            "first",
            "structures",
            "members",
            "asked",
            "attestation",
        ],
    ),
    c(
        "poolCosignDepositPublic",
        FREE,
        &["domain", "deposit", "shown", "by"],
    ),
    c(
        "poolSignRagequit",
        FREE,
        &["domain", "ragequit", "record", "shown", "by"],
    ),
    c(
        "poolSignAspRoot",
        FREE,
        &["domain", "fields", "shown", "by"],
    ),
    c(
        "poolSignExclude",
        FREE,
        &["router", "chainId", "chainUid", "message", "shown"],
    ),
    c("poolSignGroupKemRecord", FREE, &["record", "shown", "by"]),
    c(
        "poolSignGroupRequest",
        FREE,
        &["record", "registered", "shown", "count", "by"],
    ),
    c(
        "poolCosignPaymentRequest",
        FREE,
        &["record", "registered", "shown", "count"],
    ),
    c("poolSignPaymentKemRecord", FREE, &["shown"]),
    c("zetherPoolLinkRead", FREE, &["words", "labels"]),
    c("zetherPoolDepositRead", FREE, &["words"]),
    c("poolViewKeyImport", FREE, &["named", "kemRecords"]),
    // the handles' calls
    c("poolAddress", HANDLE, &["version", "k"]),
    c("poolIssueRequest", HANDLE, &["version", "k", "registered"]),
    c(
        "poolSignPaymentRequest",
        HANDLE,
        &["record", "registered", "shown", "count"],
    ),
    c(
        "poolSealDelivery",
        SPEND,
        &[
            "request", "v", "label", "passed", "source", "nonce", "creator",
        ],
    ),
    c("poolDummyDelivery", SPEND, &["leaf", "creator"]),
    c(
        "poolOpenDelivery",
        HANDLE,
        &["version", "leafIndex", "leaf", "kemCt", "sealedNote"],
    ),
    c(
        "poolKeptRead",
        HANDLE,
        &["positions", "entries", "start", "pages", "nextIndex"],
    ),
    c(
        "poolSealRecord",
        HANDLE,
        &["recordType", "uaScope", "plaintext"],
    ),
    c(
        "poolOpenRecord",
        HANDLE,
        &["recordType", "uaScope", "record"],
    ),
    c("poolOutgoingName", SPEND, &["entry"]),
    c(
        "poolScan",
        HANDLE,
        &["versions", "creator", "run", "entries"],
    ),
    c(
        "poolImport",
        HANDLE,
        &["resend", "creator", "run", "entries"],
    ),
    c(
        "poolResend",
        SPEND,
        &[
            "request",
            "keptKemPkHash",
            "from",
            "leafIndex",
            "run",
            "creator",
        ],
    ),
    c(
        "poolRecover",
        SPEND | FULL,
        &[
            "creator",
            "group",
            "run",
            "words",
            "deliveryFirst",
            "deliveryCount",
            "deposits",
            "spends",
            "publicNonceFirst",
            "publicNonces",
            "transfers",
            "credits",
            "zetherY",
            "versions",
            "entries",
        ],
    ),
    c(
        "poolViewKeyExport",
        HANDLE,
        &[
            "tier",
            "version",
            "dedications",
            "knownVersions",
            "confirmed",
        ],
    ),
    c("poolDepositPublic", SPEND, &["args", "shown", "by"]),
    c("poolDepositHidden", SPEND, &["args", "shown"]),
    c("poolWithdraw", SPEND, &["args", "shown"]),
    c("poolRagequit", SPEND, &["args", "shown"]),
    c("poolCustodyAttest", SPEND, &["record", "shown"]),
];

/// [`POOL_COMMANDS`] as the JSON text `[{name, doors, fields}]` (`doors` the bits 1 free, 2 spend, 4 and 8 a viewing
/// handle): the list a wrapper's surface test reads, one text for every binding (review B-10). Names and fields are
/// ASCII identifiers: no escape is needed.
pub fn pool_commands_json() -> String {
    let q = |s: &&str| format!("\"{s}\"");
    let list: Vec<String> = POOL_COMMANDS
        .iter()
        .map(|c| {
            let f: Vec<String> = c.fields.iter().map(q).collect();
            format!(
                "{{\"name\":\"{}\",\"doors\":{},\"fields\":[{}]}}",
                c.name,
                c.doors,
                f.join(",")
            )
        })
        .collect();
    format!("[{}]", list.join(","))
}

/// The handles a command may use beside its door's own: the signers a `by` names by position, a UA key, the Zether key
/// (a hidden deposit's, an auditor's link read, a recovery's hidden amounts), a payment KEM key. No secret crosses: each
/// is a handle of the wallet's store.
#[derive(Clone, Copy, Default)]
pub struct PoolHandles<'a> {
    pub signers: &'a [&'a dyn Signer],
    pub ua: Option<&'a UaKey>,
    pub zether: Option<&'a ZetherKey>,
    pub payment_kem: Option<&'a PaymentKemKey>,
}

static KEYS: OnceLock<PoolKeys> = OnceLock::new();

/// The process-wide proving keys, from the release transcript's bytes (an ABI byte input, never a command field;
/// `PoolTranscript` unless [`PoolKeys::from_transcript`] takes them). A second load changes nothing and is checked as
/// the first (`PoolKeys::check`): `Ok` for the release's bytes only (review A-8).
pub fn pool_keys_load(transcript: &[u8]) -> Result<()> {
    if KEYS.get().is_some() {
        return PoolKeys::check(transcript);
    }
    let k = PoolKeys::from_transcript(transcript)?;
    let _ = KEYS.set(k);
    Ok(())
}

#[cfg(feature = "vectors")]
mod vectors;
#[cfg(feature = "vectors")]
pub use vectors::vectors_pool_call;

/// Test-only (feature `vectors`): the seeded test string's keys in the process-wide slot.
#[cfg(feature = "vectors")]
pub fn vectors_pool_keys_test_string() {
    if KEYS.get().is_none() {
        let _ = KEYS.set(PoolKeys::vectors_test_string());
    }
}

fn keys() -> Result<&'static PoolKeys> {
    KEYS.get().ok_or(Error::Argument)
}

thread_local! {
    static DISPATCHED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    static COUNT_REFUSED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many commands on this thread passed the reader and their allow-list (an unknown
/// field, a too-deep object or an oversized body never does).
#[cfg(feature = "vectors")]
pub fn vectors_pool_dispatched() -> usize {
    DISPATCHED.with(|n| n.get())
}

/// Test-only (feature `vectors`): how many lists on this thread the door itself refused by their count (a page run, an
/// entry list, any bounded list), before any element was read; the wallet's own bounds behind it are not counted.
#[cfg(feature = "vectors")]
pub fn vectors_pool_count_refusals() -> usize {
    COUNT_REFUSED.with(|n| n.get())
}

/// The bounded read and the command's allow-list, on `door`.
fn read(cmd: &str, json: &[u8], door: u8) -> Result<(&'static str, Map<String, Value>)> {
    let c = POOL_COMMANDS
        .iter()
        .find(|c| c.name == cmd && c.doors & door != 0)
        .ok_or(Error::Argument)?;
    let Value::Object(v) = bounded::json(json, CMD_MAX, CMD_DEPTH)? else {
        return Err(Error::Argument);
    };
    if !v.keys().all(|k| c.fields.contains(&k.as_str())) {
        return Err(Error::Argument);
    }
    DISPATCHED.with(|n| n.set(n.get() + 1));
    Ok((c.name, v))
}

// --- the field reader: named fields, `0x` hex, counts before elements ---

struct F<'a>(&'a Map<String, Value>);

fn of<'a>(v: &'a Value, list: &[&str]) -> Result<F<'a>> {
    let o = v.as_object().ok_or(Error::Argument)?;
    if !o.keys().all(|k| list.contains(&k.as_str())) {
        return Err(Error::Argument);
    }
    Ok(F(o))
}

fn hexv(v: &Value) -> Result<Vec<u8>> {
    from_hex(v.as_str().ok_or(Error::Argument)?).ok_or(Error::Argument)
}
fn arrv<const N: usize>(v: &Value) -> Result<[u8; N]> {
    hexv(v)?.try_into().map_err(|_| Error::Argument)
}
/// A `u64`: a JSON number, or its decimal digits as a string (the rows' form, exact past 2^53).
fn u64v(v: &Value) -> Result<u64> {
    match v {
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().map_err(|_| Error::Argument)
        }
        _ => v.as_u64().ok_or(Error::Argument),
    }
}
fn listv(v: &Value, max: usize) -> Result<&Vec<Value>> {
    let a = v.as_array().ok_or(Error::Argument)?;
    if a.len() > max {
        COUNT_REFUSED.with(|n| n.set(n.get() + 1));
        return Err(Error::Argument);
    }
    Ok(a)
}

impl<'a> F<'a> {
    fn v(&self, k: &str) -> Result<&'a Value> {
        self.0.get(k).ok_or(Error::Argument)
    }
    /// `None` for an absent field or `null`.
    fn opt(&self, k: &str) -> Option<&'a Value> {
        self.0.get(k).filter(|v| !v.is_null())
    }
    fn hex(&self, k: &str) -> Result<Vec<u8>> {
        hexv(self.v(k)?)
    }
    fn arr<const N: usize>(&self, k: &str) -> Result<[u8; N]> {
        arrv(self.v(k)?)
    }
    fn word(&self, k: &str) -> Result<Word> {
        self.arr::<32>(k)
    }
    fn u64(&self, k: &str) -> Result<u64> {
        u64v(self.v(k)?)
    }
    fn u32(&self, k: &str) -> Result<u32> {
        u32::try_from(self.u64(k)?).map_err(|_| Error::Argument)
    }
    fn u16(&self, k: &str) -> Result<u16> {
        u16::try_from(self.u64(k)?).map_err(|_| Error::Argument)
    }
    fn u8(&self, k: &str) -> Result<u8> {
        u8::try_from(self.u64(k)?).map_err(|_| Error::Argument)
    }
    fn bool(&self, k: &str) -> Result<bool> {
        self.v(k)?.as_bool().ok_or(Error::Argument)
    }
    /// `false` for an absent field or `null`.
    fn opt_bool(&self, k: &str) -> Result<bool> {
        self.opt(k)
            .map_or(Ok(false), |v| v.as_bool().ok_or(Error::Argument))
    }
    fn list(&self, k: &str, max: usize) -> Result<&'a Vec<Value>> {
        listv(self.v(k)?, max)
    }
    fn obj(&self, k: &str, list: &[&str]) -> Result<F<'a>> {
        of(self.v(k)?, list)
    }
    fn words(&self, k: &str, max: usize) -> Result<Vec<Word>> {
        self.list(k, max)?.iter().map(arrv::<32>).collect()
    }
    fn u64s(&self, k: &str, max: usize) -> Result<Vec<u64>> {
        self.list(k, max)?.iter().map(u64v).collect()
    }
    fn strings(&self, k: &str, max: usize) -> Result<Vec<String>> {
        self.list(k, max)?
            .iter()
            .map(|v| v.as_str().map(str::to_string).ok_or(Error::Argument))
            .collect()
    }
}

fn hx(b: &[u8]) -> Value {
    to_hex(b).into()
}

// --- the named inputs ---

fn pool_domain(v: &Value) -> Result<PoolDomain> {
    let f = of(v, &["contract", "chainId", "chainUid"])?;
    Ok(PoolDomain {
        contract: f.arr("contract")?,
        chain_id: f.u64("chainId")?,
        chain_uid: f.word("chainUid")?,
    })
}

fn registry_domain(v: &Value) -> Result<Domain> {
    let f = of(v, &["generation", "chainId", "registry", "chainUid"])?;
    Ok(Domain {
        generation: f.u32("generation")?,
        chain_id: f.u64("chainId")?,
        registry: f.arr("registry")?,
        chain_uid: f.word("chainUid")?,
    })
}

fn payee_terms(v: &Value) -> Result<PayeeTerms> {
    let f = of(v, &["recipient", "kemVersion", "kemPkHash", "k", "aK"])?;
    Ok(PayeeTerms {
        recipient: f.word("recipient")?,
        kem_version: f.u64("kemVersion")?,
        kem_pk_hash: f.word("kemPkHash")?,
        k: f.u32("k")?,
        a_k: f.word("aK")?,
    })
}

fn opt_payee(v: Option<&Value>) -> Result<Option<PayeeTerms>> {
    v.map(payee_terms).transpose()
}

fn deposit_shown(v: &Value) -> Result<DepositShown> {
    let f = of(
        v,
        &[
            "amount",
            "fee",
            "auditor",
            "payee",
            "groupTerms",
            "attesting",
        ],
    )?;
    Ok(DepositShown {
        amount: f.u64("amount")?,
        fee: f.u64("fee")?,
        auditor: f.bool("auditor")?,
        payee: opt_payee(f.opt("payee"))?,
        group_terms: f.bool("groupTerms")?,
        attesting: f.opt("attesting").map(arrv::<32>).transpose()?,
    })
}

fn tree_state(v: Option<&Value>) -> Result<TreeState> {
    let Some(v) = v else {
        return Ok(TreeState::empty());
    };
    let f = of(v, &["next", "frontier"])?;
    let fr = f.words("frontier", DEPTH)?;
    Ok(TreeState {
        next: f.u64("next")?,
        frontier: fr.try_into().map_err(|_| Error::Argument)?,
    })
}

/// A run of leaf pages, `[[word…]…]`: at most `max` pages of at most [`PAGE_MAX`] words, counted before any word is read.
fn leaf_pages(v: &Value, max: usize) -> Result<Vec<Vec<u8>>> {
    let pages = listv(v, max)?;
    if pages
        .iter()
        .any(|p| p.as_array().is_none_or(|a| a.len() > PAGE_MAX))
    {
        return Err(Error::Argument);
    }
    pages
        .iter()
        .map(|p| {
            let mut out = vec![];
            for w in listv(p, PAGE_MAX)? {
                out.extend(arrv::<32>(w)?);
            }
            Ok(out)
        })
        .collect()
}

fn page_refs(p: &[Vec<u8>]) -> Vec<&[u8]> {
    p.iter().map(Vec::as_slice).collect()
}

fn words_of(p: &[Vec<u8>]) -> Vec<Word> {
    p.iter()
        .flat_map(|x| x.as_chunks::<32>().0.iter().copied())
        .collect()
}

/// A run as the reading calls take it: `{start, pages, nextIndex, deliveries: [{leafIndex, code}]}`.
struct Run {
    start: u64,
    leaves: Vec<Word>,
    next_index: u64,
    deliveries: Vec<(u64, Vec<u8>)>,
}

fn run_of(v: &Value) -> Result<Run> {
    let f = of(v, PAGES)?;
    let pages = leaf_pages(f.v("pages")?, POOL_RUN_PAGES)?;
    let d = f.list("deliveries", POOL_RUN_RECORDS)?;
    let deliveries = d
        .iter()
        .map(|r| {
            let r = of(r, &["leafIndex", "code"])?;
            Ok((r.u64("leafIndex")?, r.hex("code")?))
        })
        .collect::<Result<_>>()?;
    Ok(Run {
        start: f.u64("start")?,
        leaves: words_of(&pages),
        next_index: f.u64("nextIndex")?,
        deliveries,
    })
}

impl Run {
    fn records(&self) -> Vec<DeliveryRecord<'_>> {
        self.deliveries
            .iter()
            .map(|(leaf_index, code)| DeliveryRecord {
                leaf_index: *leaf_index,
                code,
            })
            .collect()
    }
}

/// An opening's bytes decoded (the call takes bytes): a delivery's two sealed fields, a creator opening's memo (first,
/// the second empty); empty for the other forms.
fn delivery_bytes(v: &Value) -> Result<(Vec<u8>, Vec<u8>)> {
    let f = of(v, &OPENINGS)?;
    if let Some(d) = f.opt("delivery") {
        let d = of(d, &["version", "kemCt", "sealedNote"])?;
        return Ok((d.hex("kemCt")?, d.hex("sealedNote")?));
    }
    if let Some(d) = f.opt("created") {
        return Ok((of(d, &CREATED)?.hex("creatorMemo")?, vec![]));
    }
    Ok((vec![], vec![]))
}

const OPENINGS: [&str; 4] = ["deposit", "delivery", "kept", "created"];
const CREATED: [&str; 6] = ["v", "label", "source", "nonce", "salt", "creatorMemo"];

/// A note's opening: exactly one of `{deposit: {v, label, source, nonce, salt}}`, `{delivery: {version, kemCt,
/// sealedNote}}`, `{kept: {version, entry}}`, `{created: {v, label, source, nonce, salt, creatorMemo}}` (the depositor's
/// `CREATOR` ragequit only); `b` the opening's bytes ([`delivery_bytes`]).
fn note_opening<'a>(v: &'a Value, b: &'a (Vec<u8>, Vec<u8>)) -> Result<NoteOpening<'a>> {
    let f = of(v, &OPENINGS)?;
    if f.0.len() != 1 {
        return Err(Error::Argument);
    }
    if let Some(d) = f.opt("deposit") {
        let d = of(d, &["v", "label", "source", "nonce", "salt"])?;
        return Ok(NoteOpening::Deposit {
            v: d.u64("v")?,
            label: d.word("label")?,
            source: d.u8("source")?,
            nonce: d.u64("nonce")?,
            salt: d.arr("salt")?,
        });
    }
    if let Some(d) = f.opt("delivery") {
        return Ok(NoteOpening::Delivery {
            version: of(d, &["version", "kemCt", "sealedNote"])?.u64("version")?,
            kem_ct: &b.0,
            sealed_note: &b.1,
        });
    }
    if let Some(d) = f.opt("created") {
        let d = of(d, &CREATED)?;
        return Ok(NoteOpening::Created {
            v: d.u64("v")?,
            label: d.word("label")?,
            source: d.u8("source")?,
            nonce: d.u64("nonce")?,
            salt: d.arr("salt")?,
            creator_memo: &b.0,
        });
    }
    let d = f.obj("kept", &["version", "entry"])?;
    Ok(NoteOpening::Kept {
        version: d.u64("version")?,
        entry: d.v("entry")?.as_str().ok_or(Error::Argument)?,
    })
}

/// An auditor copy as the commands name it.
fn copy_json(c: super::link::LinkCredit) -> Value {
    match c {
        super::link::LinkCredit::Absent => json!("absent"),
        super::link::LinkCredit::Value(w) => json!({"value": w}),
        super::link::LinkCredit::AboveBound => json!("aboveBound"),
    }
}

fn label_record(v: &Value) -> Result<LabelRecord> {
    let f = of(v, &["depositor", "source", "nonce"])?;
    Ok(LabelRecord {
        depositor: f.word("depositor")?,
        source: f.u8("source")?,
        nonce: f.u64("nonce")?,
    })
}

fn ragequit_shown(v: &Value) -> Result<RagequitShown> {
    let f = of(v, &["depositor", "value"])?;
    Ok(RagequitShown {
        depositor: f.word("depositor")?,
        value: f.u64("value")?,
    })
}

fn kem_record(v: &Value) -> Result<PaymentKemRecord> {
    let f = of(v, &["ua", "family", "version", "kemPk", "kemPkHash"])?;
    Ok(PaymentKemRecord {
        ua: f.word("ua")?,
        family: f.u8("family")?,
        version: f.u64("version")?,
        kem_pk: f.hex("kemPk")?,
        kem_pk_hash: f.word("kemPkHash")?,
    })
}

fn request_record(v: &Value) -> Result<PaymentRequestRecord> {
    let f = of(
        v,
        &[
            "ua",
            "family",
            "chainUid",
            "token",
            "seq",
            "kemVersion",
            "kemPkHash",
            "k",
            "aK",
        ],
    )?;
    Ok(PaymentRequestRecord {
        ua: f.word("ua")?,
        family: f.u8("family")?,
        chain_uid: f.word("chainUid")?,
        token: f.arr("token")?,
        seq: f.u32("seq")?,
        kem_version: f.u64("kemVersion")?,
        kem_pk_hash: f.word("kemPkHash")?,
        k: f.u32("k")?,
        a_k: f.hex("aK")?,
    })
}

fn request_shown(v: &Value) -> Result<RequestShown> {
    let f = of(
        v,
        &[
            "chainUid",
            "token",
            "version",
            "k",
            "kemPkHash",
            "zeroLimit",
            "notOwnSeed",
        ],
    )?;
    // absent: the address is the signing wallet's own; "differs" / "noSeed": the statement shown (owner ruling 2026-12-23)
    let not_own_seed = match f.opt("notOwnSeed").map(|v| v.as_str()) {
        None => None,
        Some(Some("differs")) => Some(NotOwnSeed::Differs),
        Some(Some("noSeed")) => Some(NotOwnSeed::NoSeed),
        _ => return Err(Error::Argument),
    };
    Ok(RequestShown {
        chain_uid: f.word("chainUid")?,
        token: f.arr("token")?,
        version: f.u64("version")?,
        k: f.u32("k")?,
        kem_pk_hash: f.word("kemPkHash")?,
        zero_limit: f.bool("zeroLimit")?,
        not_own_seed,
    })
}

fn kem_shown(v: &Value) -> Result<KemVersionShown> {
    let f = of(v, &["family", "version", "kemPkHash", "custodyTerms"])?;
    Ok(KemVersionShown {
        family: f.u8("family")?,
        version: f.u64("version")?,
        kem_pk_hash: f.word("kemPkHash")?,
        custody_terms: f.bool("custodyTerms")?,
    })
}

fn custody_member(v: &Value) -> Result<CustodyMember> {
    let f = of(v, &["kind", "id", "keyData"])?;
    Ok(CustodyMember {
        kind: f.u16("kind")?,
        id: f.word("id")?,
        key_data: f.hex("keyData")?,
    })
}

fn attestation(v: &Value) -> Result<CustodyAttestation> {
    let f = of(v, &["msig", "member", "role", "recordDigest", "signature"])?;
    Ok(CustodyAttestation {
        msig: f.word("msig")?,
        member: f.word("member")?,
        role: f.u8("role")?,
        record_digest: f.word("recordDigest")?,
        signature: f.hex("signature")?,
    })
}

fn attestation_json(a: &CustodyAttestation) -> Value {
    json!({"msig": hx(&a.msig), "member": hx(&a.member), "role": a.role,
        "recordDigest": hx(&a.record_digest), "signature": hx(&a.signature)})
}

fn signer<'a>(h: &PoolHandles<'a>, v: &Value) -> Result<&'a dyn Signer> {
    let i = usize::try_from(u64v(v)?).map_err(|_| Error::Argument)?;
    h.signers.get(i).copied().ok_or(Error::Argument)
}

/// An `msig`'s public structures as `msig_slot_sig_current` reads them: `structures` ([`structures`]), `inner` `[{id, keyData}]`, the slot `{index, signer}` or `{index, members: [{index,
/// signer}]}` (the signers by position in [`PoolHandles::signers`]).
/// One structure: the id, its version (`None`: the current one), key data, `enabled` word, version tag.
type Structure = (Word, Option<u64>, Vec<u8>, Word, u64);

struct Msig<'a> {
    first: Vec<u8>,
    structures: Vec<Structure>,
    inner: Vec<(Word, Vec<u8>)>,
    slot: Slot<'a>,
}

/// `structures` `[{id, version, keyData, enabled, tag}]`, [`MsigAt`]'s answers (CTR-UA-0074): `version` null is the
/// `msig`'s current structure, `tag` its version (0 or none listed: never updated, the first with every slot); a number
/// is that version's. Re-review RR1-4: an `msig` with a numbered structure and no current one, or two structures of one
/// `(id, version)`, is `Argument` (never read as "not updated").
fn structures(f: &F<'_>) -> Result<Vec<Structure>> {
    let ss: Vec<Structure> = f
        .list("structures", MEMBERS_MAX)?
        .iter()
        .map(|s| {
            let s = of(s, &["id", "version", "keyData", "enabled", "tag"])?;
            Ok((
                s.word("id")?,
                s.opt("version").map(u64v).transpose()?,
                s.hex("keyData")?,
                s.word("enabled")?,
                s.u64("tag")?,
            ))
        })
        .collect::<Result<_>>()?;
    // ponytail: O(n²) over at most MEMBERS_MAX entries
    for (i, s) in ss.iter().enumerate() {
        if ss.iter().take(i).any(|t| (t.0, t.1) == (s.0, s.1))
            || (s.1.is_some() && !ss.iter().any(|t| t.0 == s.0 && t.1.is_none()))
        {
            return Err(Error::Argument);
        }
    }
    Ok(ss)
}

/// The [`MsigAt`] read of `structures`: the structure of `(id, version)`, its `enabled` word and version tag.
fn at_of(
    structures: &[Structure],
) -> impl Fn(Word, Option<u64>) -> Option<(Vec<u8>, Word, u64)> + '_ {
    |id, v| {
        structures
            .iter()
            .find(|s| s.0 == id && s.1 == v)
            .map(|s| (s.2.clone(), s.3, s.4))
    }
}

fn msig<'a>(h: &PoolHandles<'a>, f: &F<'_>) -> Result<Msig<'a>> {
    let structures = structures(f)?;
    let inner = f
        .list("inner", MEMBERS_MAX)?
        .iter()
        .map(|s| {
            let s = of(s, &["id", "keyData"])?;
            Ok((s.word("id")?, s.hex("keyData")?))
        })
        .collect::<Result<_>>()?;
    let s = f.obj("slot", &["index", "signer", "members"])?;
    let slot = match s.opt("members") {
        None => Slot::Member {
            index: s.u16("index")?,
            key: signer(h, s.v("signer")?)?,
        },
        Some(m) => Slot::Msig {
            index: s.u16("index")?,
            members: listv(m, MEMBERS_MAX)?
                .iter()
                .map(|x| {
                    let x = of(x, &["index", "signer"])?;
                    Ok((x.u16("index")?, signer(h, x.v("signer")?)?))
                })
                .collect::<Result<_>>()?,
        },
    };
    Ok(Msig {
        first: f.hex("first")?,
        structures,
        inner,
        slot,
    })
}

impl Msig<'_> {
    fn at(&self) -> impl Fn(Word, Option<u64>) -> Option<(Vec<u8>, Word, u64)> + '_ {
        at_of(&self.structures)
    }
    fn inner(&self) -> impl Fn(Word) -> Option<Vec<u8>> + '_ {
        |id| self.inner.iter().find(|s| s.0 == id).map(|s| s.1.clone())
    }
}

const MSIG_BY: &[&str] = &[
    "first",
    "structures",
    "inner",
    "slot",
    "registry",
    "attestation",
    "members",
];

/// `by` of a deposit, a ragequit or an ASP root: exactly one of `{ua: signer}`, `{zether: {}}` (a ragequit's, by the door's
/// own Zether key), `{native: {signer, registry}}`,
/// `{group: {signer, keyData}}`, `{msig: {first, structures, inner, slot, registry, attestation, members}}` (`attestation`
/// and `members` read by a cosigned deposit only, optional elsewhere); then `f` with the signer.
fn with_deposit_signer<T>(
    h: &PoolHandles<'_>,
    v: &Value,
    f: impl FnOnce(&DepositSigner<'_>) -> Result<T>,
) -> Result<T> {
    let b = of(v, &["ua", "zether", "native", "group", "msig"])?;
    if b.0.len() != 1 {
        return Err(Error::Argument);
    }
    if let Some(z) = b.opt("zether") {
        of(z, &[])?;
        return f(&DepositSigner::Zether(h.zether.ok_or(Error::Argument)?));
    }
    if let Some(s) = b.opt("ua") {
        return f(&DepositSigner::Ua(signer(h, s)?));
    }
    if let Some(n) = b.opt("native") {
        let n = of(n, &["signer", "registry"])?;
        let registry = registry_domain(n.v("registry")?)?;
        return f(&DepositSigner::Native {
            key: signer(h, n.v("signer")?)?,
            registry: &registry,
        });
    }
    if let Some(g) = b.opt("group") {
        let g = of(g, &["signer", "keyData"])?;
        let key_data = g.hex("keyData")?;
        return f(&DepositSigner::Group {
            key: signer(h, g.v("signer")?)?,
            key_data: &key_data,
        });
    }
    let m = b.obj("msig", MSIG_BY)?;
    let ms = msig(h, &m)?;
    let registry = m.opt("registry").map(registry_domain).transpose()?;
    // re-review FR1-3: a ragequit or an ASP root has no custody record, so `attestation` and `members` may be absent;
    // absent, a cosigned deposit's custody check refuses (no attestation of the msig verifies)
    let attestation = match m.opt("attestation") {
        Some(a) => attestation(a)?,
        None => CustodyAttestation {
            msig: [0; 32],
            member: [0; 32],
            role: 0,
            record_digest: [0; 32],
            signature: vec![],
        },
    };
    let members = match m.opt("members") {
        Some(_) => m
            .list("members", MEMBERS_MAX)?
            .iter()
            .map(custody_member)
            .collect::<Result<Vec<_>>>()?,
        None => vec![],
    };
    let (at, inner) = (ms.at(), ms.inner());
    f(&DepositSigner::Msig {
        first: &ms.first,
        current: &at as &MsigAt,
        inner: &inner as &Inner,
        slot: &ms.slot,
        registry: registry.as_ref(),
        attestation: &attestation,
        members: &members,
    })
}

/// `by` of a payment record: `{group: {signer, keyData}}` or `{msig: {first, structures, inner, slot}}`.
fn with_record_signer<T>(
    h: &PoolHandles<'_>,
    v: &Value,
    f: impl FnOnce(&RecordSigner<'_>) -> Result<T>,
) -> Result<T> {
    let b = of(v, &["group", "msig"])?;
    if b.0.len() != 1 {
        return Err(Error::Argument);
    }
    if let Some(g) = b.opt("group") {
        let g = of(g, &["signer", "keyData"])?;
        let key_data = g.hex("keyData")?;
        return f(&RecordSigner::Group {
            key: signer(h, g.v("signer")?)?,
            key_data: &key_data,
        });
    }
    let m = b.obj("msig", &["first", "structures", "inner", "slot"])?;
    let ms = msig(h, &m)?;
    let (at, inner) = (ms.at(), ms.inner());
    f(&RecordSigner::Msig {
        first: &ms.first,
        current: &at as &MsigAt,
        inner: &inner as &Inner,
        slot: &ms.slot,
    })
}

// --- the named outputs ---

fn typed_json(t: &PoolTyped) -> Result<Value> {
    let digest = |d: &Option<crate::wallet::TypedData>| -> Result<Value> {
        Ok(match d {
            Some(d) => hx(&d.digest()?),
            None => Value::Null,
        })
    };
    Ok(json!({
        "statement": t.statement.as_ref().map(|d| d.to_value()),
        "statementDigest": digest(&t.statement)?,
        "ctx": t.ctx.map(|c| hx(&c)),
        "signed": t.signed.as_ref().map(|d| d.to_value()),
        "signedDigest": digest(&t.signed)?,
        "purpose": t.purpose.map(|p| hx(&p)),
    }))
}

fn deposit_sig_json(s: &DepositSignature) -> Value {
    match s {
        DepositSignature::Ua(u) => json!({"ua": sig_json(u)}),
        DepositSignature::Partial(p) => json!({"partial": hx(p)}),
        DepositSignature::Member(m) => {
            json!({"member": members_json(core::slice::from_ref(m)).get(0).cloned()})
        }
    }
}

fn state_json(s: &TreeState) -> Value {
    json!({"next": s.next, "frontier": s.frontier.iter().map(|w| hx(w)).collect::<Vec<_>>()})
}

fn run_json(r: &TreeRun) -> Value {
    json!({"state": state_json(&r.state), "root": hx(&r.root),
        "path": r.path().map(|p| p.iter().map(|w| hx(w)).collect::<Vec<_>>())})
}

fn request_json(r: &PaymentRequest) -> Value {
    json!({"recipient": hx(&r.recipient()), "kemVersion": r.kem_version(), "kemPkHash": hx(&r.kem_pk_hash()),
        "k": r.k(), "aK": hx(&r.a_k())})
}

fn kept_json(r: &KeptRead) -> Value {
    let notes: Vec<Value> = r
        .notes
        .iter()
        .map(|n| {
            json!({"position": n.position, "mark": n.mark, "v": n.v, "label": hx(&n.label), "passed": n.passed,
                "k": n.k})
        })
        .collect();
    json!({"notes": notes, "kept": r.kept, "stale": r.stale})
}

fn note_json(n: &ScanNote) -> Value {
    let mut j = json!({"position": n.position, "v": n.v, "label": hx(&n.label), "passed": n.passed, "k": n.k,
        "nullifier": n.nullifier.map(|w| hx(&w))});
    // review A-8: absent when no own version opens it
    if let (Some(v), Some(o)) = (n.kem_version, j.as_object_mut()) {
        o.insert("kemVersion".into(), json!(v));
    }
    j
}

fn amount_json(a: &PoolAmount) -> Value {
    match a {
        PoolAmount::Value(v) => json!({"value": v}),
        PoolAmount::Unknown => "unknown".into(),
        PoolAmount::AboveBound => "aboveBound".into(),
        PoolAmount::Unverified(v) => json!({"unverified": v}),
    }
}

fn recover_json(o: &RecoverOut) -> Value {
    let lines: Vec<Value> = o
        .lines
        .iter()
        .map(|l| {
            let outcome = match l.outcome {
                LineRoot::Own => json!("own"),
                LineRoot::Received { kem_version } => json!({"received": kem_version}),
                LineRoot::Outgoing => json!("outgoing"),
                LineRoot::Unattributed => json!("unattributed"),
                LineRoot::Undetermined => json!("undetermined"),
                LineRoot::Continued => json!("continued"),
            };
            let end = match l.end {
                LineEnd::Live(p) => json!({"live": p}),
                LineEnd::Ragequit => json!("ragequit"),
                LineEnd::NotFollowed => json!("notFollowed"),
                LineEnd::Untraversed => json!("untraversed"),
                LineEnd::Waiting(p) => json!({"waiting": p}),
            };
            let spends: Vec<Value> = l
                .spends
                .iter()
                .map(|s| {
                    json!({"nf": hx(&s.nf), "kind": s.kind, "changeIndex": s.change_index, "w": amount_json(&s.w),
                        "fee": s.fee})
                })
                .collect();
            json!({"root": l.root, "from": l.from, "label": l.label.map(|w| hx(&w)), "v": amount_json(&l.v),
                "passed": l.passed, "k": l.k, "outcome": outcome, "spends": spends, "end": end,
                "liveV": amount_json(&l.live_v), "nullifier": l.nullifier.map(|w| hx(&w))})
        })
        .collect();
    let kept: Vec<Value> = o
        .kept
        .iter()
        .map(|k| json!({"root": k.root, "from": k.from, "position": k.position, "mark": k.mark, "entry": k.entry}))
        .collect();
    let credits: Vec<Value> = o
        .credits
        .iter()
        .map(|c| json!({"nf": hx(&c.nf), "w": amount_json(&c.w)}))
        .collect();
    json!({"lines": lines, "kept": kept, "stale": o.stale, "credits": credits})
}

fn export_json(e: &ViewKeyExport) -> Value {
    let t = &e.terms;
    json!({"terms": {"tier": t.tier, "scope": t.scope, "version": t.version, "ua": hx(&t.ua),
        "chainUid": hx(&t.chain_uid), "token": hx(&t.token), "check": hx(&t.check),
        "pointAndVersionsKnown": t.point_and_versions_known, "issues": t.issues}})
}

// --- the free door ---

fn build(name: &str, f: &F<'_>) -> Result<String> {
    let d = pool_domain(f.v("domain")?)?;
    let fields = f.v("fields")?;
    let t = match name {
        "poolTypedDepositHidden" => typed::deposit_hidden(&d, fields),
        "poolTypedDepositPublic" => typed::deposit_public(&d, fields),
        "poolTypedWithdraw" => typed::withdraw(&d, fields),
        "poolTypedWithdrawHidden" => typed::withdraw_hidden(&d, fields),
        "poolTypedRagequit" => typed::ragequit(&d, fields),
        _ => typed::asp_root(&d, fields),
    }?;
    Ok(typed_json(&t)?.to_string())
}

fn dedications(f: &F<'_>) -> Result<Vec<Dedication>> {
    f.list("dedications", crate::wallet::POOL_DEDICATIONS_MAX)?
        .iter()
        .map(|d| {
            let d = of(d, &["chainUid", "token", "version"])?;
            Ok(Dedication {
                chain_uid: d.word("chainUid")?,
                token: d.arr("token")?,
                version: d.u64("version")?,
            })
        })
        .collect()
}

/// A command of the free door (no pool handle): the builders, the tree calls, the checks, the verifier, the signing
/// calls on the key handles `h` names. `poolViewKeyImport` returns its handle beside the JSON: use
/// [`pool_view_import`].
pub fn pool_call(cmd: &str, json: &[u8], h: &PoolHandles<'_>) -> Result<String> {
    let (name, m) = read(cmd, json, FREE)?;
    let f = F(&m);
    let out = match name {
        "poolTypeString" => {
            json!({"typeString": typed::type_string(f.v("name")?.as_str().ok_or(Error::Argument)?)?})
        }
        "poolTypedDepositHidden"
        | "poolTypedDepositPublic"
        | "poolTypedWithdraw"
        | "poolTypedWithdrawHidden"
        | "poolTypedRagequit"
        | "poolTypedAspRoot" => return build(name, &f),
        "poolTypedExclude" => typed_json(&typed::exclude(
            &f.arr("router")?,
            f.u64("chainId")?,
            &f.word("chainUid")?,
            f.v("message")?,
        )?)?,
        "poolTypedCustody" => {
            let td = pool_custody(
                crate::wallet::PoolFamily::Zether,
                &f.word("msig")?,
                &f.word("member")?,
                f.u8("role")?,
                &f.word("recordDigest")?,
            )?;
            json!({"typed": td.to_value(), "digest": hx(&td.digest()?)})
        }
        "poolTypedCustodyDeposit" => {
            let d = pool_domain(f.v("domain")?)?;
            let dep = typed::deposit_public(&d, f.v("deposit")?)?;
            let signed = dep.signed.ok_or(Error::Argument)?;
            typed_json(&typed::custody_deposit(
                &f.word("msig")?,
                &f.word("member")?,
                &signed,
                opt_payee(f.opt("payee"))?.as_ref(),
            )?)?
        }
        "poolPaymentKemRecord" => {
            let r = kem_record(f.v("record")?)?;
            json!({"digest": hx(&crate::ua_portable::payment_kem_record_digest(&r.ua, r.family, r.version, &r.kem_pk)?)})
        }
        "poolPaymentRequestRecord" => {
            let r = request_record(f.v("record")?)?;
            json!({"hash": hx(&r.hash()?), "digest": hx(&r.digest()?)})
        }
        "poolNoteTree" => {
            let pages = leaf_pages(f.v("pages")?, RUN_MAX_PAGES)?;
            let follow = f.opt("follow").map(u64v).transpose()?;
            let follow = follow
                .map(|i| u32::try_from(i).map(PathFollow::new))
                .transpose()
                .map_err(|_| Error::Argument)?;
            run_json(&tree::note_tree(
                &tree_state(f.opt("from"))?,
                &page_refs(&pages),
                follow.as_ref(),
            )?)
        }
        "poolAssociationTree" => {
            let pages = listv(f.v("pages")?, RUN_MAX_PAGES)?;
            if pages
                .iter()
                .any(|p| p.as_array().is_none_or(|a| a.len() > PAGE_MAX))
            {
                return Err(Error::Argument);
            }
            let pages = pages
                .iter()
                .map(|p| {
                    listv(p, PAGE_MAX)?
                        .iter()
                        .map(|d| {
                            let d = of(d, &["label", "excluded"])?;
                            Ok(DepositPosition {
                                label: d.word("label")?,
                                excluded: d.bool("excluded")?,
                            })
                        })
                        .collect::<Result<Vec<_>>>()
                })
                .collect::<Result<Vec<_>>>()?;
            let refs: Vec<&[DepositPosition]> = pages.iter().map(Vec::as_slice).collect();
            let follow = f
                .opt("follow")
                .map(u64v)
                .transpose()?
                .map(|i| u32::try_from(i).map(PathFollow::new))
                .transpose()
                .map_err(|_| Error::Argument)?;
            run_json(&tree::association_tree(
                &tree_state(f.opt("from"))?,
                &refs,
                follow.as_ref(),
            )?)
        }
        "poolAspTree" => {
            let list = f
                .list("list", RUN_MAX_PAGES * PAGE_MAX)?
                .iter()
                .map(|e| {
                    let e = of(e, &["position", "label"])?;
                    Ok(AspEntry {
                        position: e.u32("position")?,
                        label: e.word("label")?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let label = f.opt("label").map(arrv::<32>).transpose()?;
            let (root, path) = tree::asp_tree(&list, label.as_ref())?;
            json!({"root": hx(&root), "path": path.map(|p: AspPath| json!({"position": p.position,
                "siblings": p.siblings.iter().map(|w| hx(w)).collect::<Vec<_>>()}))})
        }
        "poolAssociationLeaf" => json!({"leaf": hx(&tree::association_leaf(&f.word("label")?)?)}),
        "poolPathRoot" => {
            let s = f.words("siblings", DEPTH)?;
            json!({"root": hx(&tree::path_root(&f.word("leaf")?, f.u32("index")?,
                &s.try_into().map_err(|_| Error::Argument)?)?)})
        }
        "poolRequestCheck" => request_json(&wire::request_check(
            f.v("request")?,
            &f.word("chainUid")?,
            &f.arr("token")?,
        )?),
        "poolResendCheck" => {
            let r = wire::resend_check(f.v("resend")?)?;
            json!({"leafIndex": r.leaf_index(), "kemVersion": r.kem_version()})
        }
        "poolPublishedRequestCheck" => {
            let words = f
                .list("words", super::published::PUB_WORDS_MAX)?
                .iter()
                .map(|p| {
                    let p = listv(p, 2)?;
                    Ok((
                        arrv::<32>(p.first().ok_or(Error::Argument)?)?,
                        arrv::<32>(p.get(1).ok_or(Error::Argument)?)?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            let code = f
                .list("code", super::published::PUB_CODE_MAX)?
                .iter()
                .map(|p| {
                    let p = listv(p, 2)?;
                    Ok((
                        arrv::<20>(p.first().ok_or(Error::Argument)?)?,
                        hexv(p.get(1).ok_or(Error::Argument)?)?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            request_json(&super::published::published_request_check(
                &words,
                &code,
                &f.word("chainUid")?,
                &f.word("payee")?,
                &f.arr("token")?,
                f.u32("seq")?,
                f.bool("agreed")?,
            )?)
        }
        "poolKeyDigest" => json!({"digest": hx(&keys()?.key_digest(f.u8("circuitId")?)?)}),
        "poolVerifyRagequit" => {
            super::ragequit::pool_verify_ragequit(
                keys()?,
                f.u8("circuitId")?,
                &f.hex("public")?,
                &f.hex("proof")?,
            )?;
            json!({"verified": true})
        }
        "poolCustodyCheck" => {
            let members = f
                .list("members", MEMBERS_MAX)?
                .iter()
                .map(custody_member)
                .collect::<Result<Vec<_>>>()?;
            let a = attestation(f.v("attestation")?)?;
            // review E-5 (ZAP-0053): the member is read from the `msig`'s own structure, `first` and its current one
            let (msig, first, structures) = (f.word("msig")?, f.hex("first")?, structures(&f)?);
            let at = at_of(&structures);
            let check =
                |asked: &CustodyAsked<'_>| custody_check(&msig, &first, &at, &members, asked, &a);
            let asked = f.obj("asked", &["deposit", "kemRecord", "request"])?;
            if asked.0.len() != 1 {
                return Err(Error::Argument);
            }
            let verdict = if let Some(d) = asked.opt("deposit") {
                let d = of(d, &["domain", "deposit", "payee"])?;
                let payee = opt_payee(d.opt("payee"))?;
                check(&CustodyAsked::Deposit {
                    domain: &pool_domain(d.v("domain")?)?,
                    deposit: d.v("deposit")?,
                    payee: payee.as_ref(),
                })?
            } else if let Some(k) = asked.opt("kemRecord") {
                check(&CustodyAsked::KemRecord(&kem_record(k)?))?
            } else {
                let r = asked.obj("request", &["record", "kept", "registered"])?;
                let record = request_record(r.v("record")?)?;
                let kept = r.opt("kept").map(attestation).transpose()?;
                check(&CustodyAsked::Request {
                    record: &record,
                    kept: kept.as_ref(),
                    registered: r.word("registered")?,
                })?
            };
            match verdict {
                CustodyVerdict::Verified { member } => json!({"verified": hx(&member)}),
                CustodyVerdict::NotVerified => json!("notVerified"),
            }
        }
        "poolCosignDepositPublic" => {
            let d = pool_domain(f.v("domain")?)?;
            let shown = deposit_shown(f.v("shown")?)?;
            let dep = f.v("deposit")?;
            deposit_sig_json(&with_deposit_signer(h, f.v("by")?, |by| {
                crate::wallet::cosign_deposit_public(&d, dep, &shown, by)
            })?)
        }
        "poolSignRagequit" => {
            let d = pool_domain(f.v("domain")?)?;
            let record = label_record(f.v("record")?)?;
            let shown = ragequit_shown(f.v("shown")?)?;
            let rq = f.v("ragequit")?;
            deposit_sig_json(&with_deposit_signer(h, f.v("by")?, |by| {
                sign_ragequit(&d, rq, &record, &shown, by)
            })?)
        }
        "poolSignAspRoot" => {
            let d = pool_domain(f.v("domain")?)?;
            let s = f.obj("shown", &["root", "seq", "token"])?;
            let shown = AspRootShown {
                root: s.word("root")?,
                seq: s.u64("seq")?,
                token: s.arr("token")?,
            };
            let fields = f.v("fields")?;
            deposit_sig_json(&with_deposit_signer(h, f.v("by")?, |by| {
                sign_asp_root(&d, fields, &shown, by)
            })?)
        }
        "poolSignExclude" => {
            let s = f.obj("shown", &["label", "reference", "chainUid"])?;
            let shown = ExcludeShown {
                label: s.word("label")?,
                reference: s.word("reference")?,
                chain_uid: s.word("chainUid")?,
            };
            let key = *h.signers.first().ok_or(Error::Argument)?;
            sig_json(&sign_exclude(
                key,
                &f.arr("router")?,
                f.u64("chainId")?,
                &f.word("chainUid")?,
                f.v("message")?,
                &shown,
            )?)
        }
        "poolSignGroupKemRecord" => {
            let record = kem_record(f.v("record")?)?;
            let shown = kem_shown(f.v("shown")?)?;
            deposit_sig_json(&with_record_signer(h, f.v("by")?, |by| {
                sign_group_kem_record(&record, &shown, by)
            })?)
        }
        "poolSignGroupRequest" => {
            let record = request_record(f.v("record")?)?;
            let shown = request_shown(f.v("shown")?)?;
            let (registered, count) = (f.word("registered")?, f.u32("count")?);
            deposit_sig_json(&with_record_signer(h, f.v("by")?, |by| {
                sign_group_request(&record, &registered, &shown, count, by)
            })?)
        }
        "poolCosignPaymentRequest" => {
            let key = h.ua.ok_or(Error::Argument)?;
            json!({"signature": hx(&key.cosign_payment_request(
                &request_record(f.v("record")?)?,
                &f.word("registered")?,
                &request_shown(f.v("shown")?)?,
                f.u32("count")?,
            )?)})
        }
        "poolSignPaymentKemRecord" => {
            let kem = h.payment_kem.ok_or(Error::Argument)?;
            let shown = kem_shown(f.v("shown")?)?;
            // the UA's own key: a UA key, or the Zether key of a Zether UA; one of them
            let sig = match (h.ua, h.zether) {
                (Some(k), None) => k.sign_payment_kem_record(kem, &shown)?,
                (None, Some(k)) => k.sign_payment_kem_record(kem, &shown)?,
                _ => return Err(Error::Argument),
            };
            json!({"signature": hx(&sig)})
        }
        "zetherPoolLinkRead" => {
            let key = h.zether.ok_or(Error::Argument)?;
            let r =
                key.pool_link_read(f.v("words")?, &f.words("labels", RUN_MAX_PAGES * PAGE_MAX)?)?;
            let link = match r.link {
                super::link::LinkLabel::Absent => json!("absent"),
                super::link::LinkLabel::Present(l) => json!({"present": l.map(|w| hx(&w))}),
            };
            json!({"nf": hx(&r.nf), "link": link, "credit": copy_json(r.credit)})
        }
        "zetherPoolDepositRead" => {
            let key = h.zether.ok_or(Error::Argument)?;
            let (label, copy) = key.pool_deposit_read(f.v("words")?)?;
            json!({"label": hx(&label), "amount": copy_json(copy)})
        }
        // a handle, not JSON: `pool_view_import`
        _ => return Err(Error::Argument),
    };
    Ok(out.to_string())
}

/// `poolViewKeyImport` (ZAP-0087): the view key's `bytes` (a secret: each binding's secret route, never the JSON; review
/// cx-F-7) and the command's fields `{named: {ua, chainUid, token, tier, scope, version}, kemRecords: [{version,
/// kemPkHash}]}` through the reader and its allow-list; the handle and its JSON
/// `{check, dedications, knownVersions, rebuilt, outside}`.
pub fn pool_view_import(bytes: &[u8], json: &[u8]) -> Result<(ZetherPoolViewHandle, String)> {
    let (_, m) = read("poolViewKeyImport", json, FREE)?;
    let f = F(&m);
    let n = f.obj(
        "named",
        &["ua", "chainUid", "token", "tier", "scope", "version"],
    )?;
    let named = ViewKeyNamed {
        ua: n.word("ua")?,
        chain_uid: n.word("chainUid")?,
        token: n.arr("token")?,
        tier: n.u8("tier")?,
        scope: n.u8("scope")?,
        version: n.opt("version").map(u64v).transpose()?,
    };
    let records = f
        .list("kemRecords", POOL_KNOWN_VERSIONS_MAX)?
        .iter()
        .map(|r| {
            let r = of(r, &["version", "kemPkHash"])?;
            Ok(KemRecordPair {
                version: r.u64("version")?,
                kem_pk_hash: r.word("kemPkHash")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let ViewKeyImported {
        handle,
        check,
        dedications,
        known_versions,
        rebuilt,
        outside,
    } = zether_pool_view_import(bytes, &named, &records)?;
    let d: Vec<Value> = dedications
        .iter()
        .map(|d| json!({"chainUid": hx(&d.chain_uid), "token": hx(&d.token), "version": d.version}))
        .collect();
    let out = json!({"check": hx(&check), "dedications": d, "knownVersions": known_versions,
        "rebuilt": rebuilt, "outside": outside});
    Ok((handle, out.to_string()))
}

// --- the handles' doors ---

/// What every handle reads: the calls of [`HANDLE`] shared by the spend and the view handles.
trait Reads {
    fn address(&self, version: u64, k: u32) -> Result<Word>;
    fn issue(&self, version: u64, k: u32, registered: &Word) -> Result<Value>;
    fn sign_request(
        &self,
        key: &UaKey,
        r: &PaymentRequestRecord,
        registered: &Word,
        shown: &RequestShown,
        count: u32,
    ) -> Result<Vec<u8>>;
    fn open(
        &self,
        version: u64,
        leaf_index: u64,
        leaf: &Word,
        kem_ct: &[u8],
        sealed_note: &[u8],
    ) -> Result<crate::wallet::Opened>;
    fn kept(
        &self,
        positions: &[u64],
        entries: &[String],
        start: u64,
        leaves: &[Word],
        next_index: Option<u64>,
    ) -> Result<KeptRead>;
    fn seal_rec(&self, t: u8, ua_scope: bool, p: &[u8]) -> Result<String>;
    fn open_rec(&self, t: u8, ua_scope: bool, r: &str) -> Result<zeroize::Zeroizing<Vec<u8>>>;
    fn scan(
        &self,
        versions: &[u64],
        creator: bool,
        pages: &PoolPages<'_>,
        entries: &[String],
    ) -> Result<crate::wallet::ScanOut>;
    fn import(
        &self,
        resend: &Value,
        creator: bool,
        pages: &PoolPages<'_>,
        entries: &[String],
    ) -> Result<crate::wallet::ImportOut>;
}

macro_rules! reads {
    ($t:ty) => {
        impl Reads for $t {
            fn address(&self, version: u64, k: u32) -> Result<Word> {
                <$t>::address(self, version, k)
            }
            fn issue(&self, version: u64, k: u32, registered: &Word) -> Result<Value> {
                self.issue_request(version, k, registered)
            }
            fn sign_request(
                &self,
                key: &UaKey,
                r: &PaymentRequestRecord,
                registered: &Word,
                shown: &RequestShown,
                count: u32,
            ) -> Result<Vec<u8>> {
                self.sign_payment_request(key, r, registered, shown, count)
            }
            fn open(
                &self,
                version: u64,
                leaf_index: u64,
                leaf: &Word,
                kem_ct: &[u8],
                sealed_note: &[u8],
            ) -> Result<crate::wallet::Opened> {
                self.open_delivery(version, leaf_index, leaf, kem_ct, sealed_note)
            }
            fn kept(
                &self,
                positions: &[u64],
                entries: &[String],
                start: u64,
                leaves: &[Word],
                next_index: Option<u64>,
            ) -> Result<KeptRead> {
                self.kept_read(positions, entries, start, leaves, next_index)
            }
            fn seal_rec(&self, t: u8, ua_scope: bool, p: &[u8]) -> Result<String> {
                self.seal_record(t, ua_scope, p)
            }
            fn open_rec(
                &self,
                t: u8,
                ua_scope: bool,
                r: &str,
            ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
                self.open_record(t, ua_scope, r)
            }
            fn scan(
                &self,
                versions: &[u64],
                creator: bool,
                pages: &PoolPages<'_>,
                entries: &[String],
            ) -> Result<crate::wallet::ScanOut> {
                self.pool_scan(versions, creator, pages, entries)
            }
            fn import(
                &self,
                resend: &Value,
                creator: bool,
                pages: &PoolPages<'_>,
                entries: &[String],
            ) -> Result<crate::wallet::ImportOut> {
                self.pool_import(resend, creator, pages, entries)
            }
        }
    };
}
reads!(ZetherPoolSpend);
reads!(ZetherPoolView<ViewFull>);
reads!(ZetherPoolView<ViewIncoming>);

fn entries(f: &F<'_>) -> Result<Vec<String>> {
    f.strings("entries", POOL_KEPT_MAX)
}

fn pages_of(r: &Run) -> (Vec<DeliveryRecord<'_>>, u64, u64) {
    (r.records(), r.start, r.next_index)
}

/// The commands every handle has; `None` when `name` is not one of them.
fn shared(x: &dyn Reads, name: &str, f: &F<'_>, h: &PoolHandles<'_>) -> Result<Option<Value>> {
    Ok(Some(match name {
        "poolAddress" => json!({"address": hx(&x.address(f.u64("version")?, f.u32("k")?)?)}),
        "poolIssueRequest" => x.issue(f.u64("version")?, f.u32("k")?, &f.word("registered")?)?,
        "poolSignPaymentRequest" => json!({"signature": hx(&x.sign_request(
            h.ua.ok_or(Error::Argument)?,
            &request_record(f.v("record")?)?,
            &f.word("registered")?,
            &request_shown(f.v("shown")?)?,
            f.u32("count")?,
        )?)}),
        "poolOpenDelivery" => {
            let o = x.open(
                f.u64("version")?,
                f.u64("leafIndex")?,
                &f.word("leaf")?,
                &f.hex("kemCt")?,
                &f.hex("sealedNote")?,
            )?;
            json!({"position": o.position, "v": o.v, "label": hx(&o.label), "passed": o.passed, "k": o.k,
                "entry": o.entry})
        }
        "poolKeptRead" => {
            let e = entries(f)?;
            let pages = leaf_pages(f.v("pages")?, POOL_RUN_PAGES)?;
            kept_json(&x.kept(
                &f.u64s("positions", POOL_KEPT_MAX)?,
                &e,
                f.u64("start")?,
                &words_of(&pages),
                f.opt("nextIndex").map(u64v).transpose()?,
            )?)
        }
        "poolSealRecord" => json!({"record": x.seal_rec(
            f.u8("recordType")?,
            f.bool("uaScope")?,
            &f.hex("plaintext")?,
        )?}),
        "poolOpenRecord" => {
            let p = x.open_rec(
                f.u8("recordType")?,
                f.bool("uaScope")?,
                f.v("record")?.as_str().ok_or(Error::Argument)?,
            )?;
            json!({"plaintext": hx(&p)})
        }
        "poolScan" => {
            let e = entries(f)?;
            let run = run_of(f.v("run")?)?;
            let (d, start, next_index) = pages_of(&run);
            let o = x.scan(
                &f.u64s("versions", POOL_KNOWN_VERSIONS_MAX)?,
                f.bool("creator")?,
                &PoolPages {
                    start,
                    leaves: &run.leaves,
                    next_index,
                    deliveries: &d,
                },
                &e,
            )?;
            json!({"notes": o.notes.iter().map(note_json).collect::<Vec<_>>(), "kept": o.kept, "stale": o.stale})
        }
        "poolImport" => {
            let e = entries(f)?;
            let run = run_of(f.v("run")?)?;
            let (d, start, next_index) = pages_of(&run);
            let o = x.import(
                f.v("resend")?,
                f.bool("creator")?,
                &PoolPages {
                    start,
                    leaves: &run.leaves,
                    next_index,
                    deliveries: &d,
                },
                &e,
            )?;
            json!({"note": note_json(&o.note), "kept": o.kept, "stale": o.stale})
        }
        _ => return Ok(None),
    }))
}

fn recover_with(
    f: &F<'_>,
    run: impl FnOnce(&RecoverInput<'_>) -> Result<RecoverOut>,
) -> Result<String> {
    let e = entries(f)?;
    let r = run_of(f.v("run")?)?;
    let (d, start, next_index) = pages_of(&r);
    let deposits = f
        .list("deposits", POOL_RUN_RECORDS)?
        .iter()
        .map(|x| {
            let x = of(
                x,
                &["label", "depositor", "reference", "leafIndex", "source"],
            )?;
            Ok(PoolDepositRecord {
                label: x.word("label")?,
                depositor: x.word("depositor")?,
                reference: x.word("reference")?,
                leaf_index: x.u64("leafIndex")?,
                source: x.u8("source")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let spends = f
        .list("spends", POOL_RUN_RECORDS)?
        .iter()
        .map(|x| {
            let x = of(x, &["nf", "record", "wMemo"])?;
            Ok(PoolSpendRecord {
                nf: x.word("nf")?,
                record: x.word("record")?,
                w_memo: x.word("wMemo")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // at most one word per entry and one per spend record, counted before any is read (ZAP-0074's Change of 2026-12-22)
    let words = match f.opt("words") {
        None => Vec::new(),
        Some(_) => f
            .list("words", e.len() + spends.len())?
            .iter()
            .map(|x| {
                let x = of(x, &["index", "word"])?;
                Ok((x.u64("index")?, x.word("word")?))
            })
            .collect::<Result<Vec<_>>>()?,
    };
    let transfers = f.list("transfers", POOL_RUN_WORDS)?.clone();
    let credits = f.list("credits", POOL_RUN_WORDS)?.clone();
    let zether_y = f.opt("zetherY").map(hexv).transpose()?;
    let versions = f.u64s("versions", POOL_KNOWN_VERSIONS_MAX)?;
    let o = run(&RecoverInput {
        creator: f.bool("creator")?,
        group: f.bool("group")?,
        pages: PoolPages {
            start,
            leaves: &r.leaves,
            next_index,
            deliveries: &d,
        },
        words: &words,
        delivery_first: f.opt("deliveryFirst").map(u64v).transpose()?,
        delivery_count: f.opt("deliveryCount").map(u64v).transpose()?,
        deposits: &deposits,
        spends: &spends,
        public_nonce_first: f
            .opt("publicNonceFirst")
            .map(u64v)
            .transpose()?
            .unwrap_or(0),
        public_nonces: f.u64("publicNonces")?,
        transfers: &transfers,
        credits: &credits,
        zether_y: zether_y.as_deref(),
        versions: &versions,
        entries: &e,
    })?;
    Ok(recover_json(&o).to_string())
}

fn withdraw_auditor(v: Option<&Value>) -> Result<Option<([u8; 128], u64, bool)>> {
    v.map(|a| {
        let a = of(a, &["key", "epoch", "full"])?;
        Ok((a.arr::<128>("key")?, a.u64("epoch")?, a.bool("full")?))
    })
    .transpose()
}

impl ZetherPoolSpend {
    /// A command of the spend handle's door (`h`: the signers a `by` names, the Zether key of a hidden deposit or of
    /// a recovery's hidden amounts, the UA key a published request is signed with).
    pub fn pool_call(&self, cmd: &str, json: &[u8], h: &PoolHandles<'_>) -> Result<String> {
        let (name, m) = read(cmd, json, SPEND)?;
        let f = F(&m);
        if let Some(v) = shared(self, name, &f, h)? {
            return Ok(v.to_string());
        }
        let out = match name {
            "poolSealDelivery" => {
                let req = wire::request_check(f.v("request")?, &self.chain_uid(), &self.token())?;
                let s = self.seal_delivery(
                    &req,
                    f.u64("v")?,
                    &f.word("label")?,
                    f.bool("passed")?,
                    f.u8("source")?,
                    f.u64("nonce")?,
                    f.bool("creator")?,
                )?;
                json!({"delivery": delivery_json(&s.delivery), "leaf": hx(&s.leaf), "salt": hx(&s.salt)})
            }
            "poolDummyDelivery" => {
                delivery_json(&self.dummy_delivery(&f.word("leaf")?, f.bool("creator")?)?)
            }
            "poolOutgoingName" => {
                let (label, leaf) =
                    self.outgoing_name(f.v("entry")?.as_str().ok_or(Error::Argument)?)?;
                json!({"label": hx(&label), "leaf": hx(&leaf)})
            }
            "poolResend" => {
                let run = run_of(f.v("run")?)?;
                let (d, start, next_index) = pages_of(&run);
                let fr = f.obj("from", &["entries", "deposit", "change"])?;
                if fr.0.len() != 1 {
                    return Err(Error::Argument);
                }
                let e;
                let from = if fr.opt("entries").is_some() {
                    e = fr.strings("entries", POOL_KEPT_MAX)?;
                    ResendFrom::Entries(&e)
                } else if let Some(x) = fr.opt("deposit") {
                    let x = of(x, &["v", "source", "nonce", "salt"])?;
                    ResendFrom::Deposit {
                        v: x.u64("v")?,
                        source: x.u8("source")?,
                        nonce: x.u64("nonce")?,
                        salt: x.arr("salt")?,
                    }
                } else {
                    let x = fr.obj("change", &["v", "label", "nf"])?;
                    ResendFrom::Change {
                        v: x.u64("v")?,
                        label: x.word("label")?,
                        nf: x.word("nf")?,
                    }
                };
                let r = self.pool_resend(
                    f.v("request")?,
                    &f.word("keptKemPkHash")?,
                    &from,
                    f.u64("leafIndex")?,
                    &PoolPages {
                        start,
                        leaves: &run.leaves,
                        next_index,
                        deliveries: &d,
                    },
                    f.bool("creator")?,
                )?;
                let stale: Vec<Value> = r
                    .stale
                    .iter()
                    .map(|(l, w)| json!({"label": hx(l), "leaf": hx(w)}))
                    .collect();
                json!({"resend": r.resend, "stale": stale})
            }
            "poolRecover" => return recover_with(&f, |i| self.pool_recover(i, h.zether)),
            "poolViewKeyExport" => export_json(&self.export_of(&f)?),
            "poolDepositPublic" => {
                let a = f.obj(
                    "args",
                    &[
                        "domain",
                        "denomination",
                        "payee",
                        "nonce",
                        "validUntilBlock",
                        "creator",
                        "dummy",
                    ],
                )?;
                let domain = pool_domain(a.v("domain")?)?;
                let payee = a
                    .opt("payee")
                    .map(|p| wire::request_check(p, &self.chain_uid(), &self.token()))
                    .transpose()?;
                let args = PublicDepositArgs {
                    domain: &domain,
                    denomination: a.u64("denomination")?,
                    payee: payee.as_ref(),
                    nonce: a.u64("nonce")?,
                    valid_until_block: a.u64("validUntilBlock")?,
                    creator: a.bool("creator")?,
                    dummy: a.bool("dummy")?,
                };
                let shown = deposit_shown(f.v("shown")?)?;
                let d = match f.opt("by") {
                    Some(by) => {
                        with_deposit_signer(h, by, |b| self.deposit_public(&args, &shown, Some(b)))?
                    }
                    None => self.deposit_public(&args, &shown, None)?,
                };
                json!({"typed": d.typed.to_value(), "digest": hx(&d.typed.digest()?), "fields": d.fields,
                    "label": hx(&d.label), "leaf": hx(&d.leaf),
                    "signature": d.signature.as_ref().map(deposit_sig_json),
                    "outgoing": d.outgoing.as_ref().map(|o| json!({"label": hx(&o.label), "leaf": hx(&o.leaf),
                        "entry": o.entry}))})
            }
            "poolDepositHidden" => {
                let zkey = h.zether.ok_or(Error::Argument)?;
                let a = f.obj(
                    "args",
                    &[
                        "domain",
                        "amount",
                        "payee",
                        "compact",
                        "hPool",
                        "auditor",
                        "fee",
                        "beneficiary",
                        "validUntilBlock",
                        "creator",
                        "dummy",
                        "account",
                    ],
                )?;
                let domain = pool_domain(a.v("domain")?)?;
                let payee = a
                    .opt("payee")
                    .map(|p| wire::request_check(p, &self.chain_uid(), &self.token()))
                    .transpose()?;
                let h_pool = a.hex("hPool")?;
                let auditor = a.opt("auditor").map(hexv).transpose()?;
                let args = crate::wallet::HiddenDepositArgs {
                    domain: &domain,
                    amount: a.u64("amount")?,
                    payee: payee.as_ref(),
                    compact: a.bool("compact")?,
                    h_pool: &h_pool,
                    auditor: auditor.as_deref(),
                    fee: a.u64("fee")?,
                    beneficiary: a.word("beneficiary")?,
                    valid_until_block: a.u64("validUntilBlock")?,
                    creator: a.bool("creator")?,
                    dummy: a.bool("dummy")?,
                    account: a.v("account")?,
                };
                let d =
                    self.deposit_hidden(zkey, keys()?, &args, &deposit_shown(f.v("shown")?)?)?;
                let p = &d.deposit;
                json!({"typed": d.typed.to_value(), "digest": hx(&d.typed.digest()?), "fields": d.fields,
                    "statementDigest": hx(&d.statement_digest), "label": hx(&d.label), "leaf": hx(&d.leaf),
                    "entryRef": hx(&d.entry_ref), "transfer": hx(&d.transfer), "memo": hx(&d.memo),
                    "transferProof": hx(&d.transfer_proof),
                    "deposit": {"leaf": hx(&p.leaf), "proof": hx(&p.proof), "cCp": hx(&p.ccp), "a1": hx(&p.a1),
                        "a2": hx(&p.a2), "zV": hx(&p.z_v), "zS": hx(&p.z_s), "zR0": hx(&p.z_r0), "zR1": hx(&p.z_r1),
                        "pok": hx(&p.pok)},
                    "signature": sig_json(&d.signature),
                    "outgoing": d.outgoing.as_ref().map(|o| json!({"label": hx(&o.label), "leaf": hx(&o.leaf),
                        "entry": o.entry}))})
            }
            "poolWithdraw" => self.withdraw_cmd(&f)?,
            "poolRagequit" => {
                let a = f.obj(
                    "args",
                    &[
                        "domain",
                        "creator",
                        "index",
                        "from",
                        "pages",
                        "opening",
                        "record",
                        "validUntilBlock",
                    ],
                )?;
                let domain = pool_domain(a.v("domain")?)?;
                let from = tree_state(a.opt("from"))?;
                let pages = leaf_pages(a.v("pages")?, RUN_MAX_PAGES)?;
                let refs = page_refs(&pages);
                let ob = delivery_bytes(a.v("opening")?)?;
                let r = self.ragequit(
                    keys()?,
                    &RagequitArgs {
                        domain: &domain,
                        creator: a.bool("creator")?,
                        index: a.u32("index")?,
                        from: &from,
                        pages: &refs,
                        opening: note_opening(a.v("opening")?, &ob)?,
                        record: label_record(a.v("record")?)?,
                        valid_until_block: a.u64("validUntilBlock")?,
                    },
                    &ragequit_shown(f.v("shown")?)?,
                )?;
                json!({"circuitId": r.circuit_id, "fields": r.fields, "public": hx(&r.public)})
            }
            "poolCustodyAttest" => {
                let r = f.obj("record", &["deposit", "kemRecord", "request"])?;
                if r.0.len() != 1 {
                    return Err(Error::Argument);
                }
                let (domain, payee, kem, req, registered);
                let record = if let Some(d) = r.opt("deposit") {
                    let d = of(d, &["domain", "deposit", "payee", "delivery", "creator"])?;
                    domain = pool_domain(d.v("domain")?)?;
                    payee = opt_payee(d.opt("payee"))?;
                    CustodyRecord::Deposit {
                        domain: &domain,
                        deposit: d.v("deposit")?,
                        payee: payee.as_ref(),
                        delivery: d.v("delivery")?,
                        // absent: `LINEAGE` (a `CREATOR` deposit for another owner then does not rebuild: refused)
                        creator: d.opt_bool("creator")?,
                    }
                } else if let Some(k) = r.opt("kemRecord") {
                    kem = kem_record(k)?;
                    CustodyRecord::KemRecord(&kem)
                } else {
                    let q = r.obj("request", &["record", "registered"])?;
                    (req, registered) = (request_record(q.v("record")?)?, q.word("registered")?);
                    CustodyRecord::Request {
                        record: &req,
                        registered: &registered,
                    }
                };
                // the decoded fields the member is shown first (Codex P4-3): `shown` without its `record` is that call,
                // which signs nothing; the attestation takes them back as `shown.record`
                let s = f.obj("shown", &["msig", "member", "role", "record"])?;
                let Some(confirmed) = s.opt("record") else {
                    return Ok(json!({"record": self.custody_decode(record)?}).to_string());
                };
                let key = *h.signers.first().ok_or(Error::Argument)?;
                let shown = CustodyShown {
                    msig: s.word("msig")?,
                    member: s.word("member")?,
                    role: s.u8("role")?,
                };
                let a = self.custody_attest(key, record, &shown, confirmed)?;
                json!({"attestation": attestation_json(&a.attestation), "record": a.record})
            }
            _ => return Err(Error::Argument),
        };
        Ok(out.to_string())
    }

    fn withdraw_cmd(&self, f: &F<'_>) -> Result<Value> {
        let a = f.obj(
            "args",
            &[
                "domain",
                "creator",
                "auditorLink",
                "auditor",
                "index",
                "from",
                "pages",
                "path",
                "opening",
                "association",
                "payout",
                "recipient",
                "amount",
                "relayer",
                "fee",
                "validUntilBlock",
                "payee",
            ],
        )?;
        let domain = pool_domain(a.v("domain")?)?;
        let from = tree_state(a.opt("from"))?;
        let pages = leaf_pages(a.v("pages")?, RUN_MAX_PAGES)?;
        let refs = page_refs(&pages);
        let path = a
            .opt("path")
            .map(|_| {
                a.words("path", DEPTH)?
                    .try_into()
                    .map_err(|_| Error::Argument)
            })
            .transpose()?;
        let ob = delivery_bytes(a.v("opening")?)?;
        let aud = withdraw_auditor(a.opt("auditor"))?;
        let association = a
            .opt("association")
            .map(|v| {
                let p = of(v, &["position", "siblings"])?;
                Ok::<_, Error>(AspPath {
                    position: p.u32("position")?,
                    siblings: p
                        .words("siblings", DEPTH)?
                        .try_into()
                        .map_err(|_| Error::Argument)?,
                })
            })
            .transpose()?;
        let p = a.obj("payout", &["public", "hidden"])?;
        if p.0.len() != 1 {
            return Err(Error::Argument);
        }
        let y_rcpt;
        let payout = if let Some(x) = p.opt("public") {
            WithdrawPayout::Public {
                leg: of(x, &["leg"])?.u8("leg")?,
            }
        } else {
            let x = p.obj("hidden", &["yRcpt", "auditorCopy"])?;
            y_rcpt = x.arr::<128>("yRcpt")?;
            WithdrawPayout::Hidden {
                y_rcpt: &y_rcpt,
                auditor_copy: x.bool("auditorCopy")?,
            }
        };
        let payee = a
            .opt("payee")
            .map(|p| wire::request_check(p, &self.chain_uid(), &self.token()))
            .transpose()?;
        let shown = f
            .opt("shown")
            .map(|s| {
                let s = of(s, &["payee", "amount"])?;
                Ok::<_, Error>(TransferShown {
                    payee: payee_terms(s.v("payee")?)?,
                    amount: s.u64("amount")?,
                })
            })
            .transpose()?;
        let w = self.withdraw(
            keys()?,
            &WithdrawArgs {
                domain: &domain,
                creator: a.bool("creator")?,
                auditor_link: a.bool("auditorLink")?,
                auditor: aud.as_ref().map(|(key, epoch, full)| WithdrawAuditor {
                    key,
                    epoch: *epoch,
                    full: *full,
                }),
                index: a.u32("index")?,
                from: &from,
                pages: &refs,
                path: path.as_ref(),
                opening: note_opening(a.v("opening")?, &ob)?,
                association: association.as_ref(),
                payout,
                recipient: a.word("recipient")?,
                amount: a.u64("amount")?,
                relayer: a.word("relayer")?,
                fee: a.u64("fee")?,
                valid_until_block: a.u64("validUntilBlock")?,
                payee: payee.as_ref(),
            },
            shown.as_ref(),
        )?;
        let o = &w.out;
        let credit = o.credit.as_ref().map(|c| {
            json!({"cW": hx(&c.c_w), "dW": hx(&c.d_w), "cWa": hx(&c.c_wa), "dWa": hx(&c.d_wa),
                "cCpW": hx(&c.ccp_w), "a": c.a.iter().map(|x| hx(x)).collect::<Vec<_>>(), "zW": hx(&c.z_w),
                "zS": hx(&c.z_s), "zT": hx(&c.z_t), "zR0": hx(&c.z_r0), "zR1": hx(&c.z_r1), "pok": hx(&c.pok)})
        });
        let link = o.link.as_ref().map(|l| {
            json!({"cA": hx(&l.c_a), "dA": hx(&l.d_a), "cCp": hx(&l.ccp), "a1": hx(&l.a1), "a2": hx(&l.a2),
                "a3": hx(&l.a3), "zL": hx(&l.z_l), "zT": hx(&l.z_t), "zR0": hx(&l.z_r0), "zR1": hx(&l.z_r1),
                "pok": hx(&l.pok)})
        });
        let s = &w.statement;
        Ok(json!({"circuitId": w.circuit_id,
            "statement": {"poolId": hx(&s.pool_id), "deliveryHash": hx(&s.delivery_hash),
                "yA": s.y_a.map(|y| hx(&y)), "keyEpoch": s.key_epoch, "creditCopy": s.credit_copy},
            "out": {"root": hx(&o.root), "nf": hx(&o.nf), "changeLeaf": hx(&o.change_leaf), "w": hx(&o.w),
                "wMemo": hx(&o.wmemo), "ctx": hx(&o.ctx), "aspRoot": hx(&o.asp_root), "digest": hx(&o.digest),
                "proof": hx(&o.proof), "credit": credit, "link": link},
            "delivery": w.delivery.as_ref().map(delivery_json), "entry": w.entry_args()}))
    }
}

fn delivery_json(d: &crate::wallet::Delivery) -> Value {
    json!({"kemCt": hx(&d.kem_ct), "sealedNote": hx(&d.sealed_note), "creatorMemo": hx(&d.creator_memo)})
}

impl ZetherPoolView<ViewFull> {
    /// A command of the full view handle's door: no proving and no signing call but a published request's.
    pub fn pool_call(&self, cmd: &str, json: &[u8], h: &PoolHandles<'_>) -> Result<String> {
        let (name, m) = read(cmd, json, FULL)?;
        let f = F(&m);
        if let Some(v) = shared(self, name, &f, h)? {
            return Ok(v.to_string());
        }
        let out = match name {
            "poolRecover" => return recover_with(&f, |i| self.pool_recover(i)),
            "poolViewKeyExport" => export_json(&self.export_of(&f)?),
            _ => return Err(Error::Argument),
        };
        Ok(out.to_string())
    }
}

impl ZetherPoolView<ViewIncoming> {
    /// A command of the incoming view handle's door: no proving, no signing but a published request's, no recovery.
    pub fn pool_call(&self, cmd: &str, json: &[u8], h: &PoolHandles<'_>) -> Result<String> {
        let (name, m) = read(cmd, json, INCOMING)?;
        let f = F(&m);
        if let Some(v) = shared(self, name, &f, h)? {
            return Ok(v.to_string());
        }
        let out = match name {
            "poolViewKeyExport" => export_json(&self.export_of(&f)?),
            _ => return Err(Error::Argument),
        };
        Ok(out.to_string())
    }
}

impl ZetherPoolViewHandle {
    /// The door of the tier this handle has.
    pub fn pool_call(&self, cmd: &str, json: &[u8], h: &PoolHandles<'_>) -> Result<String> {
        match self {
            ZetherPoolViewHandle::Full(v) => v.pool_call(cmd, json, h),
            ZetherPoolViewHandle::Incoming(v) => v.pool_call(cmd, json, h),
        }
    }
}

// --- a view key's bytes: the secret route (review cx-F-7) ---

fn known_of(f: &F<'_>) -> Result<Option<Vec<u64>>> {
    f.opt("knownVersions")
        .map(|v| {
            listv(v, POOL_KNOWN_VERSIONS_MAX)?
                .iter()
                .map(u64v)
                .collect::<Result<Vec<_>>>()
        })
        .transpose()
}

fn confirmed_of(f: &F<'_>) -> Result<Option<[u8; 32]>> {
    f.opt("confirmed").map(arrv::<32>).transpose()
}

/// The bytes of an export whose `confirmed` equals the `check` shown; none confirmed: `Argument`.
fn bytes_of(e: ViewKeyExport) -> Result<Zeroizing<Vec<u8>>> {
    e.bytes.ok_or(Error::Argument)
}

impl ZetherPoolSpend {
    fn export_of(&self, f: &F<'_>) -> Result<ViewKeyExport> {
        self.view_key_export(
            f.u8("tier")?,
            f.opt("version").map(u64v).transpose()?,
            &dedications(f)?,
            known_of(f)?.as_deref(),
            confirmed_of(f)?.as_ref(),
        )
    }

    /// `poolViewKeyExport`'s bytes (ZAP-0087), on the command's own fields with `confirmed` the `check` the user
    /// confirmed: returned as a secret, for each binding's secret route, never in JSON (CLI-UAL-0005; review cx-F-7).
    /// The JSON door answers the terms only.
    pub fn pool_view_key_export(&self, json: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (_, m) = read("poolViewKeyExport", json, SPEND)?;
        bytes_of(self.export_of(&F(&m))?)
    }
}

impl ZetherPoolView<ViewFull> {
    fn export_of(&self, f: &F<'_>) -> Result<ViewKeyExport> {
        if f.opt("tier").is_some() {
            return Err(Error::Argument);
        }
        self.view_key_export(
            f.opt("version").map(u64v).transpose()?,
            &dedications(f)?,
            known_of(f)?.as_deref(),
            confirmed_of(f)?.as_ref(),
        )
    }
}

impl ZetherPoolView<ViewIncoming> {
    fn export_of(&self, f: &F<'_>) -> Result<ViewKeyExport> {
        if f.opt("tier").is_some() || f.opt("knownVersions").is_some() {
            return Err(Error::Argument);
        }
        self.view_key_export(
            f.u64("version")?,
            &dedications(f)?,
            confirmed_of(f)?.as_ref(),
        )
    }
}

impl ZetherPoolViewHandle {
    /// `poolViewKeyExport`'s bytes on the door of this handle's tier, as [`ZetherPoolSpend::pool_view_key_export`].
    pub fn pool_view_key_export(&self, json: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            ZetherPoolViewHandle::Full(v) => {
                let (_, m) = read("poolViewKeyExport", json, FULL)?;
                bytes_of(v.export_of(&F(&m))?)
            }
            ZetherPoolViewHandle::Incoming(v) => {
                let (_, m) = read("poolViewKeyExport", json, INCOMING)?;
                bytes_of(v.export_of(&F(&m))?)
            }
        }
    }
}
