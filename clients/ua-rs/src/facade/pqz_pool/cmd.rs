// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ pool's command door (pqz-pool L3 Task 22; PQP-0115, controller calls 3, 8 and 11): one command per call of
//! PQP-0115, each a JSON object of named fields read by the bounded reader ([`CMD_MAX`], [`CMD_DEPTH`], the PQZ facade's
//! caps), then checked against the command's own allow-list ([`PQZ_POOL_COMMANDS`]) before anything else, and each nested
//! object against its own. Bytes are `0x` hex, one crypto object per field; a pool element (`aK`, a leaf, a root, a
//! nullifier) is its 64 bytes, eight `u64` big-endian; a number past 32 bits is answered as decimal digits and taken in
//! either form. No field takes a key, a seed, a salt, a nonce of a seal or a witness: the keys are the ABI's handles
//! ([`PqzPoolHandles`], the pool handles' own doors), and a command given a handle it does not take is `Argument`, as one
//! without the handle it needs. A view key's bytes never enter or leave through the JSON ([`pqz_pool_view_import`],
//! [`PqzPoolSpend::pool_view_key_export`]).
//!
//! A build whose set has no pool (`n2816-kmax65536`) answers every command `PqzSetMismatch`, before its fields and before
//! any key. The pool's checks are the calls' own (`super`): this file reads names, never a rule. PQZ ≠ Zether. UNAUDITED.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::request::instance;
use super::tree::{
    AspRecord, AssocCompletion, AssocDeposit, AssocState, AssocStep, StoredNode, TreeFollow,
    TreePath, TreeRun, TreeState, Trees, PAGE_MAX, RUN_PAGES_MAX, STORED_MAX, TREE_DEPTH,
};
use super::*;
use crate::facade::pool_door::{
    arrv, at_of, attestation, attestation_json, custody_member, deposit_sig_json, hexv, hx,
    kem_record, kem_shown, listv, msig, of, registry_domain, request_record, request_shown,
    sign_exclusion, signer, structures, u64v, with_record_signer, with_request_custody, F,
    KEM_CUSTODY, MEMBERS_MAX,
};
use crate::facade::pqz::{
    AcceptTokenKeyExposure, Mode, PqzHolderKey, PqzTokenKey, Verification, CMD_DEPTH, CMD_MAX,
};
use crate::json::{members_json, sig_json};
use crate::pqz3k::PqzKeyHandle;
use crate::ua_portable::{InnerSig, MemberSig};
use crate::wallet::published::{CODE_MAX, WORDS_MAX};
use crate::wallet::{
    bounded, pqz_pool_form, scaas_typed_data, sign_group_kem_record, sign_group_request,
    CustodyMember, Error, Expect, PaymentKemKey, PqzPoolPayee, PqzPoolRagequitPayout, Result,
    Signer, TypedData, UaKey, Wallet,
};
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use serde_json::{json, Map, Value};
use std::sync::OnceLock;
use zeroize::Zeroizing;

type Word = [u8; 32];

/// The doors a command is on: [`pqz_pool_call`] (no pool handle), a spend handle's, a full view handle's, an incoming
/// one's.
const FREE: u8 = 1;
const SPEND: u8 = 2;
const FULL: u8 = 4;
const INCOMING: u8 = 8;
const HANDLE: u8 = SPEND | FULL | INCOMING;

/// The key handles a command takes beside its door's own ([`PqzPoolHandles`]).
const SIGNERS: u8 = 1;
const UA_KEY: u8 = 2;
const PQZ_KEY: u8 = 4;
const AUDITOR: u8 = 8;
const PAYMENT_KEM: u8 = 16;

/// The most roots a spend's `roots` names: the token's rings hold 30 each (`PqzPoolTree.RING`).
const ROOTS_MAX: usize = 64;
/// The most statements a deposit or a pass shows.
const LINES_MAX: usize = 16;

/// One command: its name, its doors, the key handles it takes, its top-level allow-list.
#[derive(Clone, Copy, Debug)]
pub struct PqzPoolCommand {
    pub name: &'static str,
    /// 1 no pool handle, 2 a spend handle's, 4 a full view handle's, 8 an incoming view handle's
    pub doors: u8,
    /// 1 signers, 2 a UA key, 4 a PQZ key, 8 a three-key PQZ handle, 16 a payment KEM key
    pub keys: u8,
    pub fields: &'static [&'static str],
}

const fn c(
    name: &'static str,
    doors: u8,
    keys: u8,
    fields: &'static [&'static str],
) -> PqzPoolCommand {
    PqzPoolCommand {
        name,
        doors,
        keys,
        fields,
    }
}

const CUSTODY: &[&str] = &[
    "msig",
    "first",
    "structures",
    "members",
    "asked",
    "attestation",
];

/// Every command of the PQZ pool (PQP-0115's list): the wrappers read their command list from here.
pub const PQZ_POOL_COMMANDS: &[PqzPoolCommand] = &[
    // the builders and digests: PQP-0109's structs, the exclusion, the custody records, the verifier request, the two
    // payment records
    c(
        "poolTypedData",
        FREE,
        0,
        &["struct", "domain", "message", "kind"],
    ),
    c(
        "poolTypedExclude",
        FREE,
        0,
        &["router", "chainId", "chainUid", "message", "kind"],
    ),
    c(
        "poolTypedCustody",
        FREE,
        0,
        &["msig", "member", "role", "recordDigest", "kind"],
    ),
    c(
        "poolTypedCustodyDeposit",
        FREE,
        0,
        &["depositDigest", "payee"],
    ),
    c(
        "poolTypedVerifyRequest",
        FREE,
        0,
        &["domain", "class", "requestId", "request", "kind"],
    ),
    c("poolRequestId", FREE, 0, &["request"]),
    c("poolPaymentKemRecord", FREE, 0, &["record"]),
    c("poolPaymentRequestRecord", FREE, 0, &["record"]),
    // the public tree calls
    c("poolLabel", FREE, 0, &["token", "depositNo"]),
    c("poolAssociationLeaf", FREE, 0, &["token", "label"]),
    c(
        "poolLeafTree",
        FREE,
        0,
        &["token", "from", "pages", "follow"],
    ),
    c(
        "poolAssociationTree",
        FREE,
        0,
        &["token", "step", "from", "pages", "completions", "follow"],
    ),
    c("poolWriteLeaves", FREE, 0, &["token", "nodes", "writes"]),
    c("poolAspTree", FREE, 0, &["token", "from", "list", "follow"]),
    c("poolPathRoot", FREE, 0, &["token", "path"]),
    c(
        "poolExclusionPath",
        FREE,
        0,
        &["token", "step", "depositNo", "root", "path"],
    ),
    // the wire forms, the payer's checks, the published-request check
    c("poolRequestRead", FREE, 0, &["request", "origin"]),
    c("poolResendRead", FREE, 0, &["resend"]),
    c(
        "poolPayerCheck",
        FREE,
        0,
        &["token", "request", "origin", "payout"],
    ),
    c(
        "poolPublishedRequest",
        FREE,
        0,
        &["token", "words", "code", "payee", "seq", "agreed", "carry"],
    ),
    // the custody attestation's check and the signing calls on key handles
    c("poolCustodyCheck", FREE, 0, CUSTODY),
    c("poolHiddenDepositAmount", FREE, PQZ_KEY, &["stmt"]),
    c(
        "poolCosignHiddenDeposit",
        FREE,
        SIGNERS | PQZ_KEY,
        &[
            "stmt",
            "proof",
            "keyVersion",
            "modes",
            "shown",
            "custody",
            "by",
        ],
    ),
    c(
        "poolCosignPublicDeposit",
        FREE,
        SIGNERS,
        &[
            "domain", "deposit", "modes", "shown", "lines", "custody", "by",
        ],
    ),
    c(
        "poolSignRagequit",
        FREE,
        SIGNERS,
        &["domain", "op", "proof", "shown", "by"],
    ),
    c(
        "poolSignRagequitHandoff",
        FREE,
        SIGNERS,
        &[
            "token",
            "domain",
            "creator",
            "leaf",
            "readsAgreed",
            "op",
            "proof",
            "shown",
            "by",
        ],
    ),
    c(
        "poolSignAspRoot",
        FREE,
        SIGNERS,
        &["domain", "root", "shown", "by"],
    ),
    c(
        "poolSignExclude",
        FREE,
        SIGNERS,
        &["router", "chainId", "chainUid", "message", "shown", "by"],
    ),
    c(
        "poolSignEnvelope",
        FREE,
        SIGNERS,
        &["domain", "stmt", "message", "step1", "shown", "by"],
    ),
    c(
        "poolSignVerifyRequest",
        FREE | SPEND,
        SIGNERS | PQZ_KEY,
        &[
            "domain", "token", "request", "of", "verifier", "shown", "by", "registry",
        ],
    ),
    c(
        "poolSignGroupKemRecord",
        FREE,
        SIGNERS,
        &["record", "shown", "by"],
    ),
    c(
        "poolSignGroupRequest",
        FREE,
        SIGNERS,
        &["record", "registered", "shown", "count", "by"],
    ),
    c(
        "poolCosignPaymentRequest",
        FREE,
        UA_KEY,
        &["record", "registered", "shown", "msig", "count"],
    ),
    c(
        "poolSignPaymentKemRecord",
        FREE,
        UA_KEY | PAYMENT_KEM,
        &["shown"],
    ),
    c(
        "poolAssembleVerdict",
        FREE,
        0,
        &[
            "domain",
            "verdict",
            "first",
            "structures",
            "members",
            "accepted",
            "registry",
            "parts",
        ],
    ),
    // the auditor's read of a link: its PQZ handle, no pool handle's
    c(
        "poolLinkRead",
        FREE,
        PQZ_KEY | AUDITOR,
        &["ua", "words", "record", "domain", "op", "proof"],
    ),
    // a constructor: the bytes beside it, [`pqz_pool_view_import`]
    c(
        "poolViewKeyImport",
        FREE,
        0,
        &["ua", "chainUid", "records", "readsAgreed"],
    ),
    // the pool handles' calls
    c("poolAddress", HANDLE, 0, &["token", "version", "k"]),
    c(
        "poolIssueRequest",
        HANDLE,
        0,
        &["token", "version", "k", "read", "bundle"],
    ),
    c("poolScan", HANDLE, 0, SCAN),
    c("poolImport", HANDLE, 0, &["resend", "pages"]),
    c("poolSealRecord", HANDLE, 0, &["type", "scope", "plaintext"]),
    c("poolOpenRecord", HANDLE, 0, &["type", "scope", "record"]),
    c("poolViewKeyExport", HANDLE, 0, EXPORT),
    c("poolRecover", SPEND | FULL, PQZ_KEY, RECOVER),
    c(
        "poolSignPaymentRequest",
        SPEND,
        UA_KEY,
        &["token", "record", "read", "shown"],
    ),
    c(
        "poolDepositHidden",
        SPEND,
        SIGNERS | PQZ_KEY,
        &[
            "token",
            "modes",
            "account",
            "terms",
            "auditorKey",
            "auditor",
            "acceptTokenKeyExposure",
            "payee",
            "shown",
            "by",
        ],
    ),
    c(
        "poolDepositComplete",
        SPEND,
        PQZ_KEY,
        &[
            "token",
            "domain",
            "creator",
            "depositNo",
            "commitment",
            "creatorMemo",
            "credit",
            "validUntilBlock",
        ],
    ),
    c(
        "poolDepositPublic",
        SPEND,
        SIGNERS,
        &[
            "token",
            "domain",
            "modes",
            "denomination",
            "payee",
            "batch",
            "nonce",
            "validUntilBlock",
            "shown",
            "lines",
            "by",
        ],
    ),
    c(
        "poolWithdraw",
        SPEND,
        PQZ_KEY,
        &["args", "recipient", "amount"],
    ),
    c(
        "poolWithdrawStepA",
        SPEND,
        PQZ_KEY,
        &["args", "to", "amount", "feeB"],
    ),
    c(
        "poolWithdrawHidden",
        SPEND,
        PQZ_KEY,
        &["args", "to", "auditor", "amount"],
    ),
    c(
        "poolWithdrawStepB",
        SPEND,
        0,
        &[
            "token", "domain", "rules", "record", "amount", "to", "auditor", "sender",
        ],
    ),
    c(
        "poolRagequit",
        SPEND,
        PQZ_KEY,
        &[
            "token",
            "domain",
            "rules",
            "depositor",
            "depositNo",
            "leaf",
            "leafIndex",
            "leafCount",
            "opening",
            "line",
            "to",
            "validUntilBlock",
        ],
    ),
    c(
        "poolLink",
        SPEND,
        0,
        &[
            "token",
            "domain",
            "rules",
            "record",
            "depositNo",
            "auditor",
            "sender",
            "stored",
        ],
    ),
    c("poolResend", SPEND, 0, &["request", "paid", "pages"]),
    c("poolCustodyDecode", SPEND, 0, &["record"]),
    c(
        "poolCustodyAttest",
        SPEND,
        SIGNERS,
        &["record", "shown", "confirmed"],
    ),
];

const SCAN: &[&str] = &[
    "token",
    "creator",
    "opening",
    "readsAgreed",
    "nextIndex",
    "depositCount",
    "deliveryCount",
    "firstDelivery",
    "deliveries",
    "leaves",
    "deposits",
    "sinkCredits",
    "versions",
    "kept",
];
const EXPORT: &[&str] = &[
    "tier",
    "version",
    "dedications",
    "knownVersions",
    "confirmed",
];
const RECOVER: &[&str] = &[
    "token",
    "creator",
    "opening",
    "readsAgreed",
    "nextIndex",
    "depositCount",
    "leafPage",
    "leaves",
    "deposits",
    "sinkCredits",
    "own",
    "spends",
    "deliveries",
    "firstDelivery",
    "deliveryCount",
    "carries",
    "entries",
];

/// [`PQZ_POOL_COMMANDS`] as the JSON text `[{name, doors, keys, fields}]`: the list a wrapper's surface test reads.
pub fn pqz_pool_commands_json() -> String {
    let l: Vec<Value> = PQZ_POOL_COMMANDS
        .iter()
        .map(|c| json!({"name": c.name, "doors": c.doors, "keys": c.keys, "fields": c.fields}))
        .collect();
    Value::from(l).to_string()
}

/// The key handles a command may take beside its door's own: the signers a `by` names by position, a UA key, the PQZ key
/// (a depositor's or a cosigner's, of whichever class the token reads; the registry-class auditor's), the auditor's three-key handle, a payment KEM key. No
/// secret crosses: each is a handle of the wallet's store.
#[derive(Clone, Copy, Default)]
pub struct PqzPoolHandles<'a> {
    pub signers: &'a [&'a dyn Signer],
    pub ua: Option<&'a UaKey>,
    pub pqz: Option<PqzHolderKey<'a>>,
    pub auditor: Option<&'a PqzKeyHandle>,
    pub payment_kem: Option<&'a PaymentKemKey>,
    /// `poolSignVerifyRequest`'s alone, no key: what a call verified, handed back to the next one over the same proof
    pub verified: Option<&'a OnceLock<PqzPoolVerifiedProof>>,
}

impl PqzPoolHandles<'_> {
    fn given(&self) -> u8 {
        [
            (!self.signers.is_empty(), SIGNERS),
            (self.ua.is_some(), UA_KEY),
            (self.pqz.is_some(), PQZ_KEY),
            (self.auditor.is_some(), AUDITOR),
            (self.payment_kem.is_some(), PAYMENT_KEM),
        ]
        .iter()
        .filter(|g| g.0)
        .fold(0, |a, g| a | g.1)
    }
}

#[cfg(feature = "vectors")]
mod vectors;
#[cfg(feature = "vectors")]
pub use vectors::vectors_pqz_pool_call;

thread_local! {
    static DISPATCHED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many commands on this thread passed the reader, their allow-list and their handles.
#[cfg(feature = "vectors")]
pub fn vectors_pqz_pool_dispatched() -> usize {
    DISPATCHED.with(|n| n.get())
}

/// The command on `door`, then the build's pool, the key handles, the bounded read and the allow-list.
fn read(
    cmd: &str,
    json: &[u8],
    door: u8,
    h: &PqzPoolHandles<'_>,
) -> Result<(&'static str, Map<String, Value>)> {
    let c = PQZ_POOL_COMMANDS
        .iter()
        .find(|c| c.name == cmd && c.doors & door != 0)
        .ok_or(Error::Argument)?;
    super::wire::pool_set()?;
    if h.given() & !c.keys != 0 {
        return Err(Error::Argument);
    }
    let Value::Object(v) = bounded::json(json, CMD_MAX, CMD_DEPTH)? else {
        return Err(Error::Argument);
    };
    if !v.keys().all(|k| c.fields.contains(&k.as_str())) {
        return Err(Error::Argument);
    }
    DISPATCHED.with(|n| n.set(n.get() + 1));
    Ok((c.name, v))
}

// --- the named inputs ---

fn elemv(v: &Value) -> Result<Elem> {
    let b = arrv::<64>(v)?;
    let mut e = [0; 8];
    for (e, w) in e.iter_mut().zip(b.as_chunks::<8>().0) {
        *e = u64::from_be_bytes(*w);
    }
    Ok(e)
}

/// An element's 64 bytes.
fn ex(e: &Elem) -> Value {
    hx(&e.map(u64::to_be_bytes).concat())
}

/// A number past 32 bits, as its decimal digits (exact in every host's JSON).
fn n(x: u64) -> Value {
    x.to_string().into()
}

/// Decimal digits, or a JSON number, of a `uint256` the callee parses.
fn dec(v: &Value) -> Result<String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        _ => Ok(u64v(v)?.to_string()),
    }
}

fn text(v: &Value) -> Result<&str> {
    v.as_str().ok_or(Error::Argument)
}

fn elem(f: &F<'_>, k: &str) -> Result<Elem> {
    elemv(f.v(k)?)
}

fn elems(f: &F<'_>, k: &str, max: usize) -> Result<Vec<Elem>> {
    f.list(k, max)?.iter().map(elemv).collect()
}

/// The one field of `v`, an object of exactly one of `names`.
fn one<'a>(v: &'a Value, names: &[&str]) -> Result<(&'a str, &'a Value)> {
    let o = of(v, names)?;
    match (o.0.iter().next(), o.0.len()) {
        (Some((k, v)), 1) => Ok((k, v)),
        _ => Err(Error::Argument),
    }
}

fn token(f: &F<'_>) -> Result<PqzPoolToken> {
    PqzPoolToken::read(f.v("token")?)
}

impl PqzPoolToken {
    /// The token as every command names it, `{chainUid, token, set, hashMatrix, poolPsid}`, for a call of the crate alone
    /// ([`check_ragequit_handoff`](super::check_ragequit_handoff)). It is the commands' own reader: every field is required and
    /// checked as they check it, and an unknown one is refused. `Argument`: a field missing, unknown or of another form;
    /// `PqzSetMismatch`: another set's name.
    pub fn read(v: &Value) -> Result<PqzPoolToken> {
        let t = of(v, &["chainUid", "token", "set", "hashMatrix", "poolPsid"])?;
        Ok(PqzPoolToken {
            chain_uid: t.word("chainUid")?,
            token: t.arr("token")?,
            set: PoolSet::from_name(text(t.v("set")?)?).ok_or(Error::PqzSetMismatch)?,
            matrix: PoolMatrix::from_u8(t.u8("hashMatrix")?).ok_or(Error::Argument)?,
            pool_psid: t.word("poolPsid")?,
        })
    }
}

fn domain_of(v: &Value) -> Result<PqzPoolDomain> {
    let f = of(v, &["contract", "chainId", "chainUid"])?;
    Ok(PqzPoolDomain {
        contract: f.arr("contract")?,
        chain_id: f.u64("chainId")?,
        chain_uid: f.word("chainUid")?,
    })
}

fn domain(f: &F<'_>) -> Result<PqzPoolDomain> {
    domain_of(f.v("domain")?)
}

fn payee_of(v: &Value) -> Result<PqzPoolPayee> {
    let f = of(v, &["recipient", "kemVersion", "kemPkHash", "k", "aK"])?;
    Ok(PqzPoolPayee {
        recipient: f.word("recipient")?,
        kem_version: f.u64("kemVersion")?,
        kem_pk_hash: f.word("kemPkHash")?,
        k: f.u32("k")?,
        a_k: elem(&f, "aK")?,
    })
}

/// `null` or absent: "self".
fn opt_payee(f: &F<'_>) -> Result<Option<PqzPoolPayee>> {
    f.opt("payee").map(payee_of).transpose()
}

/// A payment request paid, in PQP-0115's named fields (a published one, as `poolPublishedRequest` answers it, has no
/// bundle and reads alike).
fn request(v: &Value) -> Result<PqzPoolRequest> {
    PqzPoolRequest::read(v, PqzPoolRequestOrigin::OffChain)
}

fn key_record(v: &Value) -> Result<PqzPoolKeyRecord> {
    let f = of(v, &["scope", "version", "pqzKeyHash", "openKemHash"])?;
    Ok(PqzPoolKeyRecord {
        scope: f.u8("scope")?,
        version: f.u64("version")?,
        pqz_key_hash: f.word("pqzKeyHash")?,
        open_kem_hash: f.word("openKemHash")?,
    })
}

/// A reader's PQZ key with its registry record.
struct ReaderKey {
    ua: Word,
    key: Vec<u8>,
    open_kem: Option<Vec<u8>>,
    record: PqzPoolKeyRecord,
}

fn reader_key(v: &Value) -> Result<ReaderKey> {
    let f = of(v, &["ua", "pqzKey", "openKem", "record"])?;
    Ok(ReaderKey {
        ua: f.word("ua")?,
        key: f.hex("pqzKey")?,
        open_kem: f.opt("openKem").map(hexv).transpose()?,
        record: key_record(f.v("record")?)?,
    })
}

fn opt_reader(f: &F<'_>, k: &str) -> Result<Option<ReaderKey>> {
    f.opt(k).map(reader_key).transpose()
}

impl ReaderKey {
    fn get(&self) -> PqzPoolReaderKey<'_> {
        PqzPoolReaderKey {
            ua: self.ua,
            key: &self.key,
            open_kem: self.open_kem.as_deref(),
            record: &self.record,
        }
    }
}

fn modes(f: &F<'_>) -> Result<PqzPoolModes> {
    let m = f.obj("modes", &["creator", "namedAsp", "readsAgreed"])?;
    Ok(PqzPoolModes {
        creator: m.bool("creator")?,
        named_asp: m.bool("namedAsp")?,
        reads_agreed: m.bool("readsAgreed")?,
    })
}

fn rules(f: &F<'_>) -> Result<PqzPoolRules> {
    let r = f.obj(
        "rules",
        &[
            "creator",
            "association",
            "auditorLink",
            "withdrawForm",
            "auditor",
            "opening",
            "keyScope",
            "readsAgreed",
        ],
    )?;
    Ok(PqzPoolRules {
        creator: r.bool("creator")?,
        association: r.bool("association")?,
        auditor_link: r.bool("auditorLink")?,
        withdraw_form: r.u8("withdrawForm")?,
        auditor: r.bool("auditor")?,
        opening: r.bool("opening")?,
        key_scope: r.u8("keyScope")?,
        reads_agreed: r.bool("readsAgreed")?,
    })
}

fn sender(f: &F<'_>) -> Result<PqzPoolSender> {
    let s = f.obj("sender", &["relayer", "feeRecipient", "validUntilBlock"])?;
    Ok(PqzPoolSender {
        relayer: s.arr("relayer")?,
        fee_recipient: s.word("feeRecipient")?,
        valid_until_block: s.u64("validUntilBlock")?,
    })
}

/// A deposit's terms by name: `verification` is `"precompile"` or `{"offchain": {"verifierFee"}}`, `mode` the token's
/// default form `"hash"` or `"bundle"`.
fn step1_terms(v: &Value) -> Result<PqzPoolStep1Terms> {
    let t = of(
        v,
        &[
            "pool",
            "registry",
            "depositor",
            "amount",
            "fee",
            "beneficiary",
            "shieldIn",
            "auditor",
            "mode",
            "verification",
            "envelope",
            "validUntilBlock",
        ],
    )?;
    Ok(PqzPoolStep1Terms {
        pool: domain_of(t.v("pool")?)?,
        registry: t.arr("registry")?,
        depositor: t.word("depositor")?,
        amount: t.u64("amount")?,
        fee: t.u64("fee")?,
        beneficiary: t.word("beneficiary")?,
        shield_in: t.u64("shieldIn")?,
        auditor: t.bool("auditor")?,
        mode: match text(t.v("mode")?)? {
            "hash" => Mode::Hash,
            "bundle" => Mode::Bundle,
            _ => return Err(Error::Argument),
        },
        verification: match t.v("verification")? {
            Value::String(s) if s == "precompile" => Verification::Precompile,
            v => Verification::Offchain {
                verifier_fee: of(one(v, &["offchain"])?.1, &["verifierFee"])?.u64("verifierFee")?,
            },
        },
        envelope: t.word("envelope")?,
        valid_until_block: t.u64("validUntilBlock")?,
    })
}

/// The statements shown. `checked`: the amount this cosigner's own PQZ key recovers from the statement
/// ([`hidden_deposit_amount`]), called when a line says `checked`; a checked amount is never made from the JSON
/// ([`PqzPoolAmount`]).
fn lines(v: &Value, checked: impl Fn() -> Result<PqzPoolAmount>) -> Result<Vec<PqzPoolLine>> {
    listv(v, LINES_MAX)?
        .iter()
        .map(|l| {
            if let Value::String(s) = l {
                return match s.as_str() {
                    "step2Unsigned" => Ok(PqzPoolLine::Step2Unsigned),
                    "noLoneRagequit" => Ok(PqzPoolLine::NoLoneRagequit),
                    "associationLock" => Ok(PqzPoolLine::AssociationLock),
                    "revocable" => Ok(PqzPoolLine::Revocable),
                    "verificationStated" => Ok(PqzPoolLine::VerificationStated),
                    _ => Err(Error::Argument),
                };
            }
            match one(l, &["vaultEntry", "amount", "attested"])? {
                ("vaultEntry", v) => {
                    let e = of(v, &["keyVersion", "pqzKeyHash"])?;
                    Ok(PqzPoolLine::VaultEntry {
                        key_version: e.u64("keyVersion")?,
                        pqz_key_hash: e.word("pqzKeyHash")?,
                    })
                }
                ("amount", v) => {
                    let a = of(v, &["amount", "checked"])?;
                    let shown = a.u64("amount")?;
                    if !a.bool("checked")? {
                        return Ok(PqzPoolLine::Amount(PqzPoolAmount::stated(shown)));
                    }
                    let own = checked()?;
                    if own.amount() != shown {
                        return Err(Error::PolicyRefused);
                    }
                    Ok(PqzPoolLine::Amount(own))
                }
                (_, v) => {
                    let a = of(v, &["member", "payeeSpends"])?;
                    Ok(PqzPoolLine::Attested {
                        member: a.word("member")?,
                        payee_spends: a.bool("payeeSpends")?,
                    })
                }
            }
        })
        .collect()
}

/// No amount is checked in a depositor's own call.
fn unchecked() -> Result<PqzPoolAmount> {
    Err(Error::Argument)
}

fn step1_shown(
    f: &F<'_>,
    checked: impl Fn() -> Result<PqzPoolAmount>,
) -> Result<PqzPoolStep1Shown> {
    let s = f.obj("shown", &["terms", "payee", "lines"])?;
    Ok(PqzPoolStep1Shown {
        terms: step1_terms(s.v("terms")?)?,
        payee: opt_payee(&s)?,
        lines: lines(s.v("lines")?, checked)?,
    })
}

fn public_shown(f: &F<'_>) -> Result<Expect> {
    let s = f.obj(
        "shown",
        &[
            "token",
            "chainId",
            "chainUid",
            "depositor",
            "denomination",
            "creator",
            "payee",
            "batch",
            "nonce",
            "validUntilBlock",
        ],
    )?;
    Ok(Expect::PqzPoolPublicDeposit {
        token: s.arr("token")?,
        chain_id: s.u64("chainId")?,
        chain_uid: s.word("chainUid")?,
        depositor: s.word("depositor")?,
        denomination: s.u64("denomination")?,
        creator: s.bool("creator")?,
        payee: opt_payee(&s)?,
        batch: dec(s.v("batch")?)?,
        nonce: dec(s.v("nonce")?)?,
        valid_until_block: s.u64("validUntilBlock")?,
    })
}

fn ragequit_shown(f: &F<'_>) -> Result<Expect> {
    let s = f.obj(
        "shown",
        &[
            "token",
            "chainId",
            "chainUid",
            "depositor",
            "depositNo",
            "payout",
            "validUntilBlock",
        ],
    )?;
    let payout = match one(s.v("payout")?, &["public", "credit"])? {
        ("public", v) => PqzPoolRagequitPayout::Public {
            value: of(v, &["value"])?.u64("value")?,
        },
        (_, v) => PqzPoolRagequitPayout::Credit {
            key_version: of(v, &["keyVersion"])?.u64("keyVersion")?,
        },
    };
    Ok(Expect::PqzPoolRagequit {
        token: s.arr("token")?,
        chain_id: s.u64("chainId")?,
        chain_uid: s.word("chainUid")?,
        depositor: s.word("depositor")?,
        deposit_no: s.u64("depositNo")?,
        payout,
        valid_until_block: s.u64("validUntilBlock")?,
    })
}

fn asp_shown(f: &F<'_>) -> Result<Expect> {
    let s = f.obj(
        "shown",
        &[
            "token",
            "chainId",
            "chainUid",
            "root",
            "batch",
            "nonce",
            "validUntilBlock",
        ],
    )?;
    Ok(Expect::PqzPoolAspRoot {
        token: s.arr("token")?,
        chain_id: s.u64("chainId")?,
        chain_uid: s.word("chainUid")?,
        root: elem(&s, "root")?,
        batch: dec(s.v("batch")?)?,
        nonce: dec(s.v("nonce")?)?,
        valid_until_block: s.u64("validUntilBlock")?,
    })
}

/// A relayed op's terms (`Expect::Op`, by the names of its JSON form; the envelope is past that form's 16 KiB).
fn op_shown(f: &F<'_>) -> Result<Expect> {
    let s = f.obj(
        "shown",
        &[
            "op",
            "contract",
            "chainId",
            "chainUid",
            "message",
            "maxFee",
            "feeRecipient",
            "relayer",
            "now",
            "maxWindow",
        ],
    )?;
    Ok(Expect::Op {
        op: text(s.v("op")?)?.into(),
        contract: s.arr("contract")?,
        chain_id: s.u64("chainId")?,
        chain_uid: s.word("chainUid")?,
        message: s.v("message")?.clone(),
        max_fee: dec(s.v("maxFee")?)?,
        fee_recipient: s.opt("feeRecipient").map(arrv).transpose()?,
        relayer: s.opt("relayer").map(arrv).transpose()?,
        now: s.u64("now")?,
        max_window: s.u64("maxWindow")?,
    })
}

/// `by` of a pool struct: `{ua: signer}` or `{msig: {first, structures, inner, slot, registry}}`, the signers by position
/// in [`PqzPoolHandles::signers`]; then `f` with the signer.
fn with_by<T>(
    h: &PqzPoolHandles<'_>,
    v: &Value,
    f: impl FnOnce(&PqzPoolSigner<'_>) -> Result<T>,
) -> Result<T> {
    let (name, v) = one(v, &["ua", "msig"])?;
    if name == "ua" {
        return f(&PqzPoolSigner::Ua(signer(h.signers, v)?));
    }
    let m = of(v, &["first", "structures", "inner", "slot", "registry"])?;
    let ms = msig(h.signers, &m)?;
    let registry = m.opt("registry").map(registry_domain).transpose()?;
    let (at, inner) = (ms.at(), ms.inner());
    f(&PqzPoolSigner::Msig {
        first: &ms.first,
        current: &at,
        inner: &inner,
        slot: &ms.slot,
        registry: registry.as_ref(),
    })
}

fn members(f: &F<'_>) -> Result<Vec<CustodyMember>> {
    f.list("members", MEMBERS_MAX)?
        .iter()
        .map(custody_member)
        .collect()
}

/// A deposit as its depositor signs it: `{hidden: {auth, opMemoHash, commitment, delivery}}` or `{public: {deposit}}`.
fn with_deposit<T>(v: &Value, f: impl FnOnce(PqzPoolDepositRecord<'_>) -> Result<T>) -> Result<T> {
    match one(v, &["hidden", "public"])? {
        ("hidden", v) => {
            let d = of(v, &["auth", "opMemoHash", "commitment", "delivery"])?;
            f(PqzPoolDepositRecord::Hidden {
                auth: d.v("auth")?,
                op_memo_hash: &d.word("opMemoHash")?,
                commitment: &elem(&d, "commitment")?,
                delivery: d.v("delivery")?,
            })
        }
        (_, v) => f(PqzPoolDepositRecord::Public {
            deposit: of(v, &["deposit"])?.v("deposit")?,
        }),
    }
}

/// `custody` of a published request, as this pool's `custody_check` asks it.
const REQUEST_CUSTODY: &[&str] = &["attestation", "members", "member", "kept", "readsAgreed"];

/// The cosigner's check over the fields of [`CUSTODY`]: `asked` is exactly one of `{deposit: {domain, record, payee}}`,
/// `{kemRecord}`, `{request: {record, registered, readsAgreed, kept}}`.
fn custody_of(f: &F<'_>) -> Result<PqzPoolCustodyVerdict> {
    let (group, first, structures) = (f.word("msig")?, f.hex("first")?, structures(f)?);
    let (members, a) = (members(f)?, attestation(f.v("attestation")?)?);
    let at = at_of(&structures);
    let check =
        |asked: &PqzPoolCustodyAsked<'_>| custody_check(&group, &first, &at, &members, asked, &a);
    match one(f.v("asked")?, &["deposit", "kemRecord", "request"])? {
        ("deposit", v) => {
            let d = of(v, &["domain", "record", "payee"])?;
            let (domain, payee) = (domain(&d)?, opt_payee(&d)?);
            with_deposit(d.v("record")?, |deposit| {
                check(&PqzPoolCustodyAsked::Deposit {
                    domain: &domain,
                    deposit,
                    payee: payee.as_ref(),
                })
            })
        }
        ("kemRecord", v) => check(&PqzPoolCustodyAsked::KemRecord(&kem_record(v)?)),
        (_, v) => {
            let r = of(v, &["record", "registered", "readsAgreed", "kept"])?;
            let kept = r.opt("kept").map(attestation).transpose()?;
            check(&PqzPoolCustodyAsked::Request {
                record: &request_record(r.v("record")?)?,
                registered: r.word("registered")?,
                reads_agreed: r.bool("readsAgreed")?,
                kept: kept.as_ref(),
            })
        }
    }
}

/// The verified attestation a cosigner's call takes, checked here from `custody`'s own fields (a "verified" of the JSON is
/// no input: [`PqzPoolCustodyVerified`] is made by the check alone).
fn verified(v: &Value) -> Result<PqzPoolCustodyVerified> {
    match custody_of(&of(v, CUSTODY)?)? {
        PqzPoolCustodyVerdict::Verified(v) => Ok(v),
        PqzPoolCustodyVerdict::NotVerified => Err(Error::Argument),
    }
}

/// A record its member attests: `{deposit: {token, domain, record, payee, creator}}` (`payee` the request paid),
/// `{kemRecord}` or `{request: {token, record, read}}`.
fn with_custody_record<T>(
    v: &Value,
    f: impl FnOnce(&PqzPoolCustodyRecord<'_>) -> Result<T>,
) -> Result<T> {
    match one(v, &["deposit", "kemRecord", "request"])? {
        ("deposit", v) => {
            let d = of(v, &["token", "domain", "record", "payee", "creator"])?;
            let (token, domain, creator) = (token(&d)?, domain(&d)?, d.bool("creator")?);
            let payee = d.opt("payee").map(request).transpose()?;
            with_deposit(d.v("record")?, |deposit| {
                f(&PqzPoolCustodyRecord::Deposit {
                    token: &token,
                    domain: &domain,
                    deposit,
                    payee: payee.as_ref(),
                    creator,
                })
            })
        }
        ("kemRecord", v) => f(&PqzPoolCustodyRecord::KemRecord(&kem_record(v)?)),
        (_, v) => {
            let r = of(v, &["token", "record", "read"])?;
            f(&PqzPoolCustodyRecord::Request {
                token: &token(&r)?,
                record: &request_record(r.v("record")?)?,
                read: &publish_read(&r)?,
            })
        }
    }
}

fn publish_read(f: &F<'_>) -> Result<PqzPoolPublishRead> {
    let r = f.obj("read", &["kemPkHash", "requestCount", "readsAgreed"])?;
    Ok(PqzPoolPublishRead {
        kem_pk_hash: r.word("kemPkHash")?,
        request_count: r.u32("requestCount")?,
        reads_agreed: r.bool("readsAgreed")?,
    })
}

// --- the tree calls' inputs and answers ---

fn trees(t: &PqzPoolToken) -> Result<Trees> {
    let (set, m) = instance(t)?;
    Ok(Trees::new(set, m, &t.chain_uid, &t.token))
}

fn tree_state(v: Option<&Value>) -> Result<TreeState> {
    let Some(v) = v else {
        return Ok(TreeState::empty());
    };
    let f = of(v, &["next", "frontier"])?;
    Ok(TreeState {
        next: f.u64("next")?,
        frontier: elems(&f, "frontier", TREE_DEPTH + 1)?,
    })
}

/// A followed leaf: `{index}` at first, then the `follow` the last run answered.
fn follow(f: &F<'_>) -> Result<Option<TreeFollow>> {
    f.opt("follow")
        .map(|v| {
            let w = of(v, &["index", "leaf", "siblings"])?;
            let mut t = TreeFollow::new(w.u32("index")?);
            t.leaf = w.opt("leaf").map(elemv).transpose()?;
            if let Some(s) = w.opt("siblings") {
                let s: Vec<Option<Elem>> = listv(s, TREE_DEPTH)?
                    .iter()
                    .map(|v| (!v.is_null()).then(|| elemv(v)).transpose())
                    .collect::<Result<_>>()?;
                t.siblings = s.try_into().map_err(|_| Error::Argument)?;
            }
            Ok(t)
        })
        .transpose()
}

fn path_of(v: &Value) -> Result<TreePath> {
    let f = of(v, &["index", "leaf", "siblings"])?;
    Ok(TreePath {
        index: f.u32("index")?,
        leaf: elem(&f, "leaf")?,
        siblings: elems(&f, "siblings", TREE_DEPTH)?
            .try_into()
            .map_err(|_| Error::Argument)?,
    })
}

fn nodes(f: &F<'_>) -> Result<Vec<StoredNode>> {
    f.list("nodes", STORED_MAX)?
        .iter()
        .map(|v| {
            let x = of(v, &["level", "index", "node"])?;
            Ok(StoredNode {
                level: x.u8("level")?,
                index: x.u32("index")?,
                node: elem(&x, "node")?,
            })
        })
        .collect()
}

/// `max` pages of at most [`PAGE_MAX`] records each, every count before any record.
fn pages<T>(f: &F<'_>, item: impl Fn(&Value) -> Result<T>) -> Result<Vec<Vec<T>>> {
    let p = f.list("pages", RUN_PAGES_MAX)?;
    for x in p {
        listv(x, PAGE_MAX)?;
    }
    p.iter()
        .map(|x| listv(x, PAGE_MAX)?.iter().map(&item).collect())
        .collect()
}

fn refs<T>(p: &[Vec<T>]) -> Vec<&[T]> {
    p.iter().map(Vec::as_slice).collect()
}

fn nodes_json(l: &[StoredNode]) -> Value {
    l.iter()
        .map(|x| json!({"level": x.level, "index": x.index, "node": ex(&x.node)}))
        .collect()
}

fn state_json(s: &TreeState) -> Value {
    json!({"next": n(s.next), "frontier": s.frontier.iter().map(ex).collect::<Vec<_>>()})
}

fn run_json<S>(r: &TreeRun<S>, state: Value) -> Value {
    let follow = r.follow.as_ref().map(|w| {
        json!({"index": w.index, "leaf": w.leaf.as_ref().map(ex),
            "siblings": w.siblings.iter().map(|s| s.as_ref().map(ex)).collect::<Vec<_>>()})
    });
    let path = r.path.as_ref().map(|p| {
        json!({"index": p.index, "leaf": ex(&p.leaf),
            "siblings": p.siblings.iter().map(ex).collect::<Vec<_>>()})
    });
    json!({"state": state, "root": ex(&r.root), "follow": follow, "path": path})
}

// --- the free door ---

/// A struct's typed data with both digests: `digest`, and for a `kind` that signs `uaMessage` the `message` it signs
/// under `purpose`.
fn typed_json(td: &TypedData, purpose: Option<Word>, f: &F<'_>) -> Result<Value> {
    let (ty, digest) = (td.encode_type(), td.digest()?);
    let message = match (f.opt("kind"), purpose) {
        (None, _) => None,
        (Some(_), None) => return Err(Error::Argument),
        (Some(_), Some(t)) => Some(crate::ua_message(f.u16("kind")?, &t, &digest)?),
    };
    Ok(
        json!({"typed": td.to_value(), "typeString": ty, "typehash": hx(&crate::keccak256(ty.as_bytes())),
        "structHash": hx(&td.struct_hash()?), "digest": hx(&digest), "purpose": purpose.map(|t| hx(&t)),
        "message": message.map(|m| hx(&m))}),
    )
}

/// The struct `name`'s typed data and the purpose its signer signs under (`None`: a proof's `ctx`, nobody signs it).
fn typed_struct(f: &F<'_>) -> Result<Value> {
    let (name, m) = (text(f.v("struct")?)?, f.v("message")?);
    let x = f.obj("domain", &["contract", "chainId", "chainUid"])?;
    // a chain id is a `uint256`: one past `u64` is set in the domain once the struct is built
    let (chain, wide) = match x.u64("chainId") {
        Ok(c) => (c, None),
        Err(_) => (0, Some(dec(x.v("chainId")?)?)),
    };
    let d = PqzPoolDomain {
        contract: x.arr("contract")?,
        chain_id: chain,
        chain_uid: x.word("chainUid")?,
    };
    let wide_id = |td: TypedData| match &wide {
        None => Ok(td),
        Some(c) => {
            let mut v = td.to_value();
            if let Some(o) = v.get_mut("domain").and_then(Value::as_object_mut) {
                o.insert("chainId".into(), c.as_str().into());
            }
            TypedData::from_json(v.to_string().as_bytes())
        }
    };
    if name == "UAPqzPoolDepositHidden" {
        let td = scaas_typed_data(
            name,
            Some("SCaaS PqzToken"),
            &d.contract,
            d.chain_id,
            &d.chain_uid,
            m,
        )?;
        pqz_pool_form(&td, m)?;
        return typed_json(&wide_id(td)?, Some(crate::purpose_tag("metatx")?), f);
    }
    let signed = matches!(
        name,
        "PqzPoolPublicDeposit" | "PqzPoolRagequitAuth" | "PqzPoolAspRoot"
    );
    typed_json(
        &wide_id(d.typed_data(name, m)?)?,
        signed.then(crate::pqz_pool_purpose_tag),
        f,
    )
}

fn class(v: &Value) -> Result<PqzPoolVerifyClass> {
    match text(v)? {
        "poolNoteIn" => Ok(PqzPoolVerifyClass::NoteIn),
        "poolNoteOut" => Ok(PqzPoolVerifyClass::NoteOut),
        "disclose" => Ok(PqzPoolVerifyClass::Disclose),
        _ => Err(Error::Argument),
    }
}

fn origin(f: &F<'_>) -> Result<PqzPoolRequestOrigin> {
    match text(f.v("origin")?)? {
        "offchain" => Ok(PqzPoolRequestOrigin::OffChain),
        "published" => Ok(PqzPoolRequestOrigin::Published),
        _ => Err(Error::Argument),
    }
}

/// A request read: its five terms as a wallet shows them, and its bundle's scope and version.
fn request_json(r: &PqzPoolRequest) -> Value {
    json!({"recipient": hx(&r.recipient), "kemVersion": n(r.kem_version), "kemPkHash": hx(&r.kem_pk_hash), "k": r.k,
        "aK": ex(&r.a_k), "bundle": r.bundle.as_ref().map(|b| json!({"scope": b.scope, "version": n(b.version)}))})
}

/// A checked published request in the named fields every call that pays one takes (no bundle).
fn request_fields(r: &PqzPoolRequest) -> Value {
    json!({"recipient": hx(&r.recipient), "family": "0x02", "kemVersion": hx(&r.kem_version.to_be_bytes()),
        "kemPkHash": hx(&r.kem_pk_hash), "chainUid": hx(&r.chain_uid), "token": hx(&r.token),
        "k": hx(&r.k.to_be_bytes()), "aK": ex(&r.a_k), "kemPk": hx(&r.kem_pk)})
}

/// `[a, b]`.
fn pair(v: &Value) -> Result<(&Value, &Value)> {
    match listv(v, 2)?.as_slice() {
        [a, b] => Ok((a, b)),
        _ => Err(Error::Argument),
    }
}

fn blob_at(v: &Value) -> Result<([u8; 20], u64)> {
    let f = of(v, &["pointer", "version"])?;
    Ok((f.arr("pointer")?, f.u64("version")?))
}

fn blob_json(b: &([u8; 20], u64)) -> Value {
    json!({"pointer": hx(&b.0), "version": n(b.1)})
}

fn published(f: &F<'_>) -> Result<Value> {
    let words = f
        .list("words", WORDS_MAX)?
        .iter()
        .map(|p| pair(p).and_then(|(a, b)| Ok((arrv(a)?, arrv(b)?))))
        .collect::<Result<Vec<_>>>()?;
    let code = f
        .list("code", CODE_MAX)?
        .iter()
        .map(|p| pair(p).and_then(|(a, b)| Ok((arrv(a)?, hexv(b)?))))
        .collect::<Result<Vec<_>>>()?;
    let carry = f
        .opt("carry")
        .map(|v| {
            let x = of(v, &["current", "lowest", "next", "found"])?;
            let found = x
                .list("found", CODE_MAX)?
                .iter()
                .map(|b| blob_at(b).map(|(p, v)| (v, p)))
                .collect::<Result<_>>()?;
            Ok::<_, Error>(PublishedCarry {
                current: blob_at(x.v("current")?)?,
                lowest: x.u64("lowest")?,
                next: blob_at(x.v("next")?)?,
                found,
            })
        })
        .transpose()?;
    Ok(
        match PqzPoolRequest::published_step(
            &words,
            &code,
            &token(f)?,
            &f.word("payee")?,
            f.u32("seq")?,
            f.bool("agreed")?,
            carry.as_ref(),
        )? {
            PqzPoolPublishedStep::Done(r) => json!({"request": request_fields(&r)}),
            PqzPoolPublishedStep::More(c) => json!({"carry": {"current": blob_json(&c.current),
            "lowest": n(c.lowest), "next": blob_json(&c.next),
            "found": c.found.iter().map(|(v, p)| blob_json(&(*p, *v))).collect::<Vec<_>>()}}),
        },
    )
}

fn payer_check(f: &F<'_>) -> Result<Value> {
    let r = PqzPoolRequest::read(f.v("request")?, origin(f)?)?;
    let held;
    let payout = match f.v("payout")? {
        Value::String(s) if s == "note" => PqzPoolPayout::Note,
        v => {
            let p = of(one(v, &["hiddenAccount"])?.1, &["scope", "held", "opening"])?;
            held = p.opt("held").map(hexv).transpose()?;
            PqzPoolPayout::HiddenAccount {
                scope: p.u8("scope")?,
                held: held.as_deref(),
                opening: p.bool("opening")?,
            }
        }
    };
    r.payer_check(&token(f)?, &payout)?;
    Ok(request_json(&r))
}

fn signature_json(s: &PqzPoolSignature) -> Value {
    match s {
        PqzPoolSignature::Ua(u) => json!({"ua": sig_json(u)}),
        PqzPoolSignature::Member(m) => {
            json!({"member": members_json(core::slice::from_ref(m)).get(0).cloned()})
        }
    }
}

fn custody_json(v: &PqzPoolCustodyVerdict) -> Value {
    let PqzPoolCustodyVerdict::Verified(v) = v else {
        return "notVerified".into();
    };
    let record = match v.record() {
        PqzPoolVerifiedRecord::Deposit { digest, payee } => {
            json!({"deposit": {"digest": hx(digest), "payee": payee.as_ref().map(payee_json)}})
        }
        PqzPoolVerifiedRecord::KemRecord { digest } => {
            json!({"kemRecord": {"digest": hx(digest)}})
        }
        PqzPoolVerifiedRecord::Request { digest } => json!({"request": {"digest": hx(digest)}}),
    };
    json!({"verified": {"msig": hx(&v.msig()), "member": hx(&v.member()), "record": record}})
}

fn payee_json(p: &PqzPoolPayee) -> Value {
    json!({"recipient": hx(&p.recipient), "kemVersion": n(p.kem_version), "kemPkHash": hx(&p.kem_pk_hash), "k": p.k,
        "aK": ex(&p.a_k)})
}

fn link_auditor(f: &F<'_>) -> Result<PqzPoolLinkAuditor> {
    let a = f.obj("auditor", &["mode", "uaSlot", "ua"])?;
    Ok(PqzPoolLinkAuditor {
        mode: a.word("mode")?,
        ua_slot: a.word("uaSlot")?,
        ua: a.word("ua")?,
    })
}

/// The auditor's read: a three-key handle with the link's own `domain`, `op` and `proof`, or a registry-class key with
/// the registry's `record`; exactly the handle and the fields of one of the two.
fn link_read(f: &F<'_>, h: &PqzPoolHandles<'_>) -> Result<Value> {
    let ua = f.word("ua")?;
    let evidence = ["domain", "op", "proof"].map(|k| f.opt(k).is_some());
    let no = link_words(f, |words| match (h.auditor, h.pqz, f.opt("record")) {
        (Some(a), None, None) => {
            a.pool_link_read(&ua, words, &domain(f)?, f.v("op")?, &f.hex("proof")?)
        }
        (None, Some(PqzHolderKey::Registry(k)), Some(r)) if evidence == [false; 3] => {
            k.pool_link_read(&ua, words, &key_record(r)?)
        }
        _ => Err(Error::Argument),
    })?;
    Ok(json!({ "depositNo": no }))
}

/// `keccak256` of the op-14 statement that `poolLinkRead`'s body `json` names, rebuilt for the auditor `k` over the record's words
/// and the body's `op`: what a verdict's `statementHash` is, so a refused proof is told to be the landed call's own (PFS-0031). `k`
/// gives its public key alone. `Argument` for every public check of the read.
pub fn pqz_pool_link_statement(json: &[u8], k: &PqzKeyHandle) -> Result<[u8; 32]> {
    let h = PqzPoolHandles {
        auditor: Some(k),
        ..Default::default()
    };
    let (_, m) = read("poolLinkRead", json, FREE, &h)?;
    let f = F(&m);
    let (_, stmt) = link_words(&f, |words| {
        k.pool_link_statement(&f.word("ua")?, words, &domain(&f)?, f.v("op")?)
    })?;
    Ok(crate::keccak256(&stmt))
}

/// `go` over the link record's words in the body `f`.
fn link_words<T>(f: &F<'_>, go: impl FnOnce(&PqzPoolLinkWords<'_>) -> Result<T>) -> Result<T> {
    let w = f.obj(
        "words",
        &[
            "token",
            "nullifierKey",
            "slot",
            "words",
            "pointer",
            "code",
            "auditor",
            "readsAgreed",
        ],
    )?;
    let (token, code) = (token(&w)?, w.hex("code")?);
    let words = PqzPoolLinkWords {
        token: &token,
        nullifier_key: w.word("nullifierKey")?,
        slot: w.word("slot")?,
        words: w
            .words("words", 5)?
            .try_into()
            .map_err(|_| Error::Argument)?,
        pointer: w.arr("pointer")?,
        code: &code,
        auditor: link_auditor(&w)?,
        reads_agreed: w.bool("readsAgreed")?,
    };
    go(&words)
}

/// `poolLinkRead` under the key of a token with its own key and no opening ([`PqzTokenKey::pool_link_read`]), its fields all
/// given: `record` beside the link's own `domain`, `op` and `proof`. The deposit number. `accept`: the holder's, of that key's exposure.
pub fn pqz_pool_token_link_read(
    json: &[u8],
    key: &PqzTokenKey,
    accept: Option<&AcceptTokenKeyExposure>,
) -> Result<u32> {
    let (_, v) = read("poolLinkRead", json, FREE, &PqzPoolHandles::default())?;
    let f = &F(&v);
    let ua = f.word("ua")?;
    link_words(f, |w| {
        let r = key_record(f.v("record")?)?;
        let proof = f.hex("proof")?;
        key.pool_link_read(&ua, w, &r, &domain(f)?, f.v("op")?, &proof, accept)
    })
}

/// [`pqz_pool_link_statement`] over the body of [`pqz_pool_token_link_read`], for that read's `key`.
pub fn pqz_pool_token_link_statement(json: &[u8], key: &PqzTokenKey) -> Result<[u8; 32]> {
    let (_, v) = read("poolLinkRead", json, FREE, &PqzPoolHandles::default())?;
    let f = &F(&v);
    let (_, stmt) = link_words(f, |w| {
        let r = key_record(f.v("record")?)?;
        key.pool_link_statement(&f.word("ua")?, w, &r, &domain(f)?, f.v("op")?)
    })?;
    Ok(crate::keccak256(&stmt))
}

fn cosign_hidden(f: &F<'_>, h: &PqzPoolHandles<'_>) -> Result<Value> {
    let stmt = f.hex("stmt")?;
    let shown = step1_shown(f, || {
        hidden_deposit_amount(&stmt, h.pqz.ok_or(Error::Argument)?)
    })?;
    let v = verified(f.v("custody")?)?;
    Ok(signature_json(&with_by(h, f.v("by")?, |by| {
        cosign_hidden_deposit(
            &stmt,
            &f.hex("proof")?,
            f.u64("keyVersion")?,
            h.pqz,
            modes(f)?,
            &shown,
            &v,
            by,
        )
    })?))
}

fn sign_step1_envelope(f: &F<'_>, h: &PqzPoolHandles<'_>) -> Result<Value> {
    let (shown_digest, attested);
    let step1 = match one(f.v("step1")?, &["shown", "attested"])? {
        ("shown", v) => {
            shown_digest = arrv(v)?;
            PqzPoolStep1Ref::Shown(&shown_digest)
        }
        (_, v) => {
            attested = verified(v)?;
            PqzPoolStep1Ref::Attested(&attested)
        }
    };
    Ok(signature_json(&with_by(h, f.v("by")?, |by| {
        sign_envelope(
            &domain(f)?,
            &f.hex("stmt")?,
            f.v("message")?,
            &step1,
            &op_shown(f)?,
            by,
        )
    })?))
}

fn record_words<const N: usize>(f: &F<'_>, k: &str) -> Result<PqzPoolRecordWords<N>> {
    let r = f.obj(k, &["slot", "words"])?;
    Ok(PqzPoolRecordWords {
        slot: r.word("slot")?,
        words: r
            .words("words", N)?
            .try_into()
            .map_err(|_| Error::Argument)?,
    })
}

/// The verifier request's signature; `own`: the depositor's spend handle on its own door (a step 2's note rebuilt from
/// this seed), none on the free door.
fn sign_verify(f: &F<'_>, h: &PqzPoolHandles<'_>, own: Option<&PqzPoolSpend>) -> Result<Value> {
    let (to, auditor, key, memo, code);
    let v = f.v("of")?;
    let names = [
        "noteIn",
        "withdraw",
        "hidden",
        "stepB",
        "payWithTax",
        "link",
        "disclose",
    ];
    let (tax, fee);
    let of_what = match one(v, &names)? {
        ("noteIn", v) => {
            let x = of(
                v,
                &[
                    "creator",
                    "depositor",
                    "commitment",
                    "credit",
                    "creatorMemo",
                ],
            )?;
            memo = x.opt("creatorMemo").map(hexv).transpose()?;
            let own = match (own, h.pqz) {
                (Some(handle), Some(key)) => Some(PqzPoolOwnNote {
                    handle,
                    key,
                    creator_memo: memo.as_deref(),
                }),
                (None, None) if memo.is_none() => None,
                _ => return Err(Error::Argument),
            };
            PqzPoolVerifyOf::NoteIn {
                creator: x.bool("creator")?,
                depositor: x.word("depositor")?,
                commitment: elem(&x, "commitment")?,
                credit: x.v("credit")?,
                own,
            }
        }
        // the depositor's handle and PQZ key are a step 2's alone
        _ if own.is_some() || h.pqz.is_some() => return Err(Error::Argument),
        ("withdraw", v) => PqzPoolVerifyOf::Withdraw {
            rules: rules(&of(v, &["rules"])?)?,
        },
        (name @ ("hidden" | "stepB"), v) => {
            let x = of(v, &["rules", "to", "auditor", "stepA"])?;
            to = reader_key(x.v("to")?)?;
            auditor = opt_reader(&x, "auditor")?;
            let (rules, to, auditor) = (rules(&x)?, to.get(), auditor.as_ref().map(ReaderKey::get));
            match (name, x.opt("stepA")) {
                ("hidden", None) => PqzPoolVerifyOf::Hidden {
                    rules,
                    to,
                    auditor,
                    second: None,
                },
                ("stepB", Some(_)) => PqzPoolVerifyOf::StepB {
                    rules,
                    to,
                    auditor,
                    step_a: record_words(&x, "stepA")?,
                },
                _ => return Err(Error::Argument),
            }
        }
        ("payWithTax", v) => {
            let x = of(
                v,
                &["rules", "to", "taxAccount", "feePayee", "auditor", "stepA"],
            )?;
            (to, tax) = (reader_key(x.v("to")?)?, reader_key(x.v("taxAccount")?)?);
            (fee, auditor) = (opt_reader(&x, "feePayee")?, opt_reader(&x, "auditor")?);
            PqzPoolVerifyOf::PayWithTax {
                rules: rules(&x)?,
                to: PqzPoolTaxReaders {
                    payee: to.get(),
                    tax_account: tax.get(),
                    fee_payee: fee.as_ref().map(ReaderKey::get),
                    auditor: auditor.as_ref().map(ReaderKey::get),
                },
                step_a: record_words(&x, "stepA")?,
            }
        }
        ("link", v) => {
            let x = of(v, &["rules", "auditor", "spend", "link", "stepA"])?;
            key = reader_key(x.v("auditor")?)?;
            PqzPoolVerifyOf::Link {
                rules: rules(&x)?,
                auditor: key.get(),
                spend: record_words(&x, "spend")?,
                link: record_words(&x, "link")?,
                step_a: x
                    .opt("stepA")
                    .map(|_| record_words(&x, "stepA"))
                    .transpose()?,
            }
        }
        (_, v) => {
            let x = of(
                v,
                &[
                    "psid",
                    "registry",
                    "nullifierKey",
                    "spendSlot",
                    "spendWord",
                    "code",
                    "auditor",
                    "reader",
                ],
            )?;
            key = reader_key(x.v("reader")?)?;
            code = x.hex("code")?;
            PqzPoolVerifyOf::Disclose(PqzPoolPayoutWords {
                psid: x.word("psid")?,
                registry: x.arr("registry")?,
                nullifier_key: x.word("nullifierKey")?,
                spend_slot: x.word("spendSlot")?,
                spend_word: x.word("spendWord")?,
                code: &code,
                auditor: link_auditor(&x)?,
                key: key.get(),
            })
        }
    };
    let q = f.obj(
        "verifier",
        &[
            "ua",
            "epoch",
            "now",
            "requestMaxSecs",
            "validMaxSecs",
            "readsAgreed",
        ],
    )?;
    let verifier = PqzPoolVerifier {
        ua: q.word("ua")?,
        epoch: q.u32("epoch")?,
        now: q.u64("now")?,
        request_max_secs: q.u64("requestMaxSecs")?,
        valid_max_secs: q.u64("validMaxSecs")?,
        reads_agreed: q.bool("readsAgreed")?,
    };
    let s = f.obj(
        "shown",
        &[
            "class",
            "entry",
            "token",
            "verifier",
            "epoch",
            "expiresAt",
            "verdictValidUntil",
            "statementHash",
            "proofHash",
            "deposit",
            "linksRecipient",
            "amountInClear",
        ],
    )?;
    let deposit = s
        .opt("deposit")
        .map(|v| {
            let d = of(v, &["depositNo", "leaf"])?;
            Ok::<_, Error>((d.u64("depositNo")?, elem(&d, "leaf")?))
        })
        .transpose()?;
    let shown = PqzPoolVerifyShown {
        class: class(s.v("class")?)?,
        entry: text(s.v("entry")?)?,
        token: s.arr("token")?,
        verifier: s.word("verifier")?,
        epoch: s.u32("epoch")?,
        expires_at: s.u64("expiresAt")?,
        verdict_valid_until: s.u64("verdictValidUntil")?,
        statement_hash: s.word("statementHash")?,
        proof_hash: s.word("proofHash")?,
        deposit,
        links_recipient: s.bool("linksRecipient")?,
        amount_in_clear: s.bool("amountInClear")?,
    };
    let registry = f.opt("registry").map(registry_domain).transpose()?;
    Ok(signature_json(&with_by(h, f.v("by")?, |by| {
        sign_verify_request(
            &domain(f)?,
            &token(f)?,
            f.v("request")?,
            &of_what,
            &verifier,
            &shown,
            by,
            registry.as_ref(),
            h.verified,
        )
    })?))
}

fn verdict(f: &F<'_>) -> Result<Value> {
    let (structures, members) = (structures(f)?, members(f)?);
    let accepted = f
        .list("accepted", MEMBERS_MAX)?
        .iter()
        .map(|v| {
            let a = of(v, &["id", "index"])?;
            Ok((a.word("id")?, a.u16("index")?))
        })
        .collect::<Result<Vec<(Word, u16)>>>()?;
    let parts = f
        .list("parts", MEMBERS_MAX)?
        .iter()
        .map(|v| {
            let p = of(v, &["index", "members", "sig"])?;
            let inner = p
                .list("members", MEMBERS_MAX)?
                .iter()
                .map(|v| {
                    let i = of(v, &["index", "sig"])?;
                    Ok(InnerSig {
                        index: i.u16("index")?,
                        sig: i.hex("sig")?,
                    })
                })
                .collect::<Result<_>>()?;
            Ok(MemberSig {
                index: p.u16("index")?,
                members: inner,
                sig: p.hex("sig")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let who = |id: Word| {
        members
            .iter()
            .find(|m| m.id == id)
            .map(|m| (m.kind, m.key_data.clone()))
    };
    let s = assemble_verdict(
        &domain(f)?,
        f.v("verdict")?,
        &f.hex("first")?,
        &at_of(&structures),
        &who,
        &|id, i| accepted.contains(&(id, i)),
        &registry_domain(f.v("registry")?)?,
        &parts,
    )?;
    Ok(json!({"signature": s.as_ref().map(sig_json)}))
}

fn tree_call(name: &str, f: &F<'_>) -> Result<Option<Value>> {
    let step = || AssocStep::from_word(f.u8("step")?);
    let trees = || trees(&token(f)?);
    Ok(Some(match name {
        "poolLabel" => json!({"label": ex(&trees()?.label(f.u32("depositNo")?))}),
        "poolAssociationLeaf" => {
            json!({"leaf": ex(&trees()?.association_leaf(&elem(f, "label")?)?)})
        }
        "poolLeafTree" => {
            let p = pages(f, elemv)?;
            let r =
                trees()?.leaf_run(&tree_state(f.opt("from"))?, &refs(&p), follow(f)?.as_ref())?;
            run_json(&r, state_json(&r.state))
        }
        "poolAssociationTree" => {
            let start = AssocState::start(step()?);
            let from = match (f.opt("from"), &start) {
                (None, _) => start,
                (Some(v), AssocState::Frontier(_)) => {
                    AssocState::Frontier(tree_state(Some(one(v, &["frontier"])?.1))?)
                }
                (Some(v), AssocState::Stored { .. }) => {
                    let s = of(one(v, &["stored"])?.1, &["next", "nodes"])?;
                    AssocState::Stored {
                        next: s.u64("next")?,
                        nodes: nodes(&s)?,
                    }
                }
            };
            let p = pages(f, |v| {
                let d = of(v, &["public", "excluded"])?;
                Ok(AssocDeposit {
                    public: d.bool("public")?,
                    excluded: d.bool("excluded")?,
                })
            })?;
            let completions = f
                .list("completions", RUN_PAGES_MAX * PAGE_MAX)?
                .iter()
                .map(|v| {
                    let d = of(v, &["depositNo", "excluded"])?;
                    Ok(AssocCompletion {
                        deposit_no: d.u32("depositNo")?,
                        excluded: d.bool("excluded")?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let r =
                trees()?.association_run(&from, &refs(&p), &completions, follow(f)?.as_ref())?;
            let state = match &r.state {
                AssocState::Frontier(s) => json!({"frontier": state_json(s)}),
                AssocState::Stored { next, nodes } => {
                    json!({"stored": {"next": n(*next), "nodes": nodes_json(nodes)}})
                }
            };
            run_json(&r, state)
        }
        "poolWriteLeaves" => {
            let writes = f
                .list("writes", STORED_MAX)?
                .iter()
                .map(|v| {
                    let w = of(v, &["index", "leaf"])?;
                    Ok((w.u32("index")?, elem(&w, "leaf")?))
                })
                .collect::<Result<Vec<_>>>()?;
            let (root, written) = trees()?.write_leaves(&nodes(f)?, &writes)?;
            json!({"root": ex(&root), "nodes": nodes_json(&written)})
        }
        "poolAspTree" => {
            let list = f
                .list("list", RUN_PAGES_MAX * PAGE_MAX)?
                .iter()
                .map(|v| {
                    let e = of(v, &["position", "label"])?;
                    Ok(AspRecord {
                        position: e.u32("position")?,
                        label: elem(&e, "label")?,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            let r = trees()?.asp_run(&tree_state(f.opt("from"))?, &list, follow(f)?.as_ref())?;
            run_json(&r, state_json(&r.state))
        }
        "poolPathRoot" => json!({"root": ex(&trees()?.path_root(&path_of(f.v("path")?)?)?)}),
        "poolExclusionPath" => {
            let path = f.opt("path").map(path_of).transpose()?;
            let p = trees()?.exclusion_path(
                step()?,
                f.u32("depositNo")?,
                &elem(f, "root")?,
                path.as_ref(),
            )?;
            json!({"path": p.iter().map(ex).collect::<Vec<_>>()})
        }
        _ => return Ok(None),
    }))
}

/// A command of the free door (no pool handle): the builders, the tree calls, the checks, the signing calls on the key
/// handles `h` names, the auditor's link read. `poolViewKeyImport` returns its handle beside the JSON:
/// [`pqz_pool_view_import`].
pub fn pqz_pool_call(cmd: &str, json: &[u8], h: &PqzPoolHandles<'_>) -> Result<String> {
    let (name, m) = read(cmd, json, FREE, h)?;
    let f = F(&m);
    if let Some(v) = tree_call(name, &f)? {
        return Ok(v.to_string());
    }
    let out = match name {
        "poolTypedData" => typed_struct(&f)?,
        "poolTypedExclude" => {
            let td = scaas_typed_data(
                "UAPqzPoolExclude",
                None,
                &f.arr("router")?,
                f.u64("chainId")?,
                &f.word("chainUid")?,
                f.v("message")?,
            )?;
            typed_json(&td, Some(crate::purpose_tag("metatx")?), &f)?
        }
        "poolTypedCustody" => {
            let td = custody_typed_data(
                &f.word("msig")?,
                &f.word("member")?,
                f.u8("role")?,
                &f.word("recordDigest")?,
            )?;
            typed_json(&td, Some(crate::pqz_pool_purpose_tag()), &f)?
        }
        "poolTypedCustodyDeposit" => typed_json(
            &custody_deposit_typed_data(&f.word("depositDigest")?, opt_payee(&f)?.as_ref())?,
            None,
            &f,
        )?,
        "poolTypedVerifyRequest" => typed_json(
            &verify_request_typed_data(
                &domain(&f)?,
                class(f.v("class")?)?,
                &f.word("requestId")?,
                f.v("request")?,
            )?,
            Some(crate::pqz_verify_request_purpose_tag()),
            &f,
        )?,
        "poolRequestId" => json!({"requestId": hx(&pqz_request_id(f.v("request")?)?)}),
        "poolPaymentKemRecord" => {
            // `kemPkHash` is built from the bytes: the caller's is no field here
            let r = f.obj("record", &["ua", "family", "version", "kemPk"])?;
            let (ua, pk) = (r.word("ua")?, r.hex("kemPk")?);
            let d = crate::ua_portable::payment_kem_record_digest(
                &ua,
                r.u8("family")?,
                r.u64("version")?,
                &pk,
            )?;
            json!({"digest": hx(&d)})
        }
        "poolPaymentRequestRecord" => {
            let r = request_record(f.v("record")?)?;
            json!({"hash": hx(&r.hash()?), "digest": hx(&r.digest()?)})
        }
        "poolRequestRead" => request_json(&PqzPoolRequest::read(f.v("request")?, origin(&f)?)?),
        "poolResendRead" => {
            let r = PqzPoolResend::read(f.v("resend")?)?;
            json!({"depositNo": n(r.deposit_no()), "leafIndex": r.leaf_index(), "kemVersion": n(r.kem_version())})
        }
        "poolPayerCheck" => payer_check(&f)?,
        "poolPublishedRequest" => published(&f)?,
        "poolCustodyCheck" => custody_json(&custody_of(&f)?),
        "poolHiddenDepositAmount" => {
            let a = hidden_deposit_amount(&f.hex("stmt")?, h.pqz.ok_or(Error::Argument)?)?;
            json!({"amount": n(a.amount()), "checked": a.checked()})
        }
        "poolCosignHiddenDeposit" => cosign_hidden(&f, h)?,
        "poolCosignPublicDeposit" => {
            let v = verified(f.v("custody")?)?;
            signature_json(&with_by(h, f.v("by")?, |by| {
                cosign_public_deposit(
                    &domain(&f)?,
                    f.v("deposit")?,
                    modes(&f)?,
                    &public_shown(&f)?,
                    &lines(f.v("lines")?, unchecked)?,
                    &v,
                    by,
                )
            })?)
        }
        "poolSignRagequit" => signature_json(&with_by(h, f.v("by")?, |by| {
            sign_ragequit(
                &domain(&f)?,
                f.v("op")?,
                &f.hex("proof")?,
                &ragequit_shown(&f)?,
                by,
            )
        })?),
        "poolSignRagequitHandoff" => signature_json(&with_by(h, f.v("by")?, |by| {
            sign_ragequit_handoff(
                &PqzPoolHandoffArgs {
                    token: &token(&f)?,
                    domain: &domain(&f)?,
                    creator: f.bool("creator")?,
                    leaf: elem(&f, "leaf")?,
                    reads_agreed: f.bool("readsAgreed")?,
                    op: f.v("op")?,
                    proof: &f.hex("proof")?,
                },
                &ragequit_shown(&f)?,
                by,
            )
        })?),
        "poolSignAspRoot" => signature_json(&with_by(h, f.v("by")?, |by| {
            sign_asp_root(&domain(&f)?, f.v("root")?, &asp_shown(&f)?, by)
        })?),
        "poolSignExclude" => {
            let uid = f.word("chainUid")?;
            let (router, chain) = (f.arr("router")?, f.u64("chainId")?);
            let x = check_exclude(&router, chain, &uid, f.v("message")?, &op_shown(&f)?)?;
            sign_exclusion(h.signers, f.opt("by"), &x, &uid)?
        }
        "poolSignEnvelope" => sign_step1_envelope(&f, h)?,
        "poolSignVerifyRequest" => sign_verify(&f, h, None)?,
        "poolSignGroupKemRecord" => {
            let (record, shown) = (kem_record(f.v("record")?)?, kem_shown(f.v("shown")?)?);
            deposit_sig_json(&with_record_signer(
                h.signers,
                f.v("by")?,
                KEM_CUSTODY,
                |by| sign_group_kem_record(&record, &shown, by),
            )?)
        }
        "poolSignGroupRequest" => {
            let (record, shown) = (
                request_record(f.v("record")?)?,
                request_shown(f.v("shown")?)?,
            );
            let (registered, count) = (f.word("registered")?, f.u32("count")?);
            deposit_sig_json(&with_record_signer(
                h.signers,
                f.v("by")?,
                REQUEST_CUSTODY,
                |by| sign_group_request(&record, &registered, &shown, count, by),
            )?)
        }
        "poolCosignPaymentRequest" => with_request_custody(f.v("msig")?, REQUEST_CUSTODY, |c| {
            let key = h.ua.ok_or(Error::Argument)?;
            Ok(json!({"signature": hx(&key.cosign_payment_request(
                &request_record(f.v("record")?)?,
                &f.word("registered")?,
                &request_shown(f.v("shown")?)?,
                c,
                f.u32("count")?,
            )?)}))
        })?,
        "poolSignPaymentKemRecord" => {
            let (key, kem) = (
                h.ua.ok_or(Error::Argument)?,
                h.payment_kem.ok_or(Error::Argument)?,
            );
            json!({"signature": hx(&key.sign_payment_kem_record(kem, &kem_shown(f.v("shown")?)?)?)})
        }
        "poolAssembleVerdict" => verdict(&f)?,
        "poolLinkRead" => link_read(&f, h)?,
        // a handle, not JSON: `pqz_pool_view_import`
        _ => return Err(Error::Argument),
    };
    Ok(out.to_string())
}

fn dedications(f: &F<'_>) -> Result<Vec<Dedication>> {
    f.list("dedications", POOL_VIEW_DEDICATIONS_MAX)?
        .iter()
        .map(|v| {
            let d = of(v, &["chainUid", "token", "version"])?;
            Ok(Dedication {
                chain_uid: d.word("chainUid")?,
                token: d.arr("token")?,
                version: d.u64("version")?,
            })
        })
        .collect()
}

fn dedications_json(l: &[Dedication]) -> Value {
    l.iter()
        .map(|d| json!({"chainUid": hx(&d.chain_uid), "token": hx(&d.token), "version": n(d.version)}))
        .collect()
}

fn versions_json(l: &[u64]) -> Value {
    l.iter().copied().map(n).collect()
}

/// `{version, kemPkHash}` records, at most `max`.
fn kem_records(f: &F<'_>, k: &str, max: usize) -> Result<Vec<(u64, Word)>> {
    f.list(k, max)?
        .iter()
        .map(|v| {
            let r = of(v, &["version", "kemPkHash"])?;
            Ok((r.u64("version")?, r.word("kemPkHash")?))
        })
        .collect()
}

/// `poolViewKeyImport` (PQP-0126): the view key's `bytes` (a secret: each binding's secret route, never the JSON) and the
/// command's fields through the reader and its allow-list; the handle, and its JSON `{tier, scope, version, chainUid,
/// check, dedications, knownVersions, rebuilt, outside}`. The caller compares `check` with the exporting device's.
pub fn pqz_pool_view_import(
    w: &Wallet,
    bytes: &[u8],
    json: &[u8],
) -> Result<(PqzPoolViewHandle, String)> {
    let (handle, out) = pqz_pool_view_import_within(w, bytes, json, usize::MAX)?;
    Ok((handle.ok_or(Error::InternalFault)?, out))
}

/// [`pqz_pool_view_import`] for a caller with room for `max` bytes of the JSON (ua-c's buffer): a longer answer comes without a
/// handle, the arena unchanged (CLI-UAL-0005).
#[doc(hidden)]
pub fn pqz_pool_view_import_within(
    w: &Wallet,
    bytes: &[u8],
    json: &[u8],
    max: usize,
) -> Result<(Option<PqzPoolViewHandle>, String)> {
    let (_, m) = read("poolViewKeyImport", json, FREE, &PqzPoolHandles::default())?;
    let f = F(&m);
    let records: Vec<PqzPoolKemRecord> = kem_records(&f, "records", POOL_VIEW_KNOWN_VERSIONS_MAX)?
        .into_iter()
        .map(|(version, kem_pk_hash)| PqzPoolKemRecord {
            version,
            kem_pk_hash,
        })
        .collect();
    let chain_uid = f.word("chainUid")?;
    let read = PqzPoolKemRead {
        records: &records,
        reads_agreed: f.bool("readsAgreed")?,
    };
    let mut out = String::new();
    let ua = f.word("ua")?;
    let i = w.pqz_pool_view_import_if(bytes, ua, chain_uid, &read, |k, rebuilt, outside| {
        let version = (k.scope == 1).then(|| n(k.version));
        let known = k.known.as_deref().map(versions_json);
        out = json!({"tier": k.tier, "scope": k.scope, "version": version,
            "chainUid": hx(&chain_uid), "check": hx(&k.check),
            "dedications": dedications_json(&k.entries), "knownVersions": known,
            "rebuilt": versions_json(rebuilt), "outside": versions_json(outside)})
        .to_string();
        out.len() <= max
    })?;
    Ok((i.map(|i| i.handle), out))
}

// --- the pool handles' doors ---

/// The owned lists of a scan's read ([`PqzPoolPages`]).
struct Pages<'a> {
    token: PqzPoolToken,
    deliveries: Vec<PqzPoolDeliveryWords>,
    leaves: Vec<(u32, Elem)>,
    deposits: Vec<(u64, PqzPoolDepositWords)>,
    sinks: Vec<SinkIn>,
    versions: Vec<(u64, Word)>,
    kept: Vec<&'a str>,
}

/// A step-1 credit's `{depositNo, word, code, auditor}`, `auditor` a reader's key with its record.
struct SinkIn {
    no: u64,
    word: Word,
    code: Vec<u8>,
    auditor: Option<ReaderKey>,
}

/// `sinkCredits`, absent on a token without openings.
fn sink_words(f: &F<'_>) -> Result<Vec<SinkIn>> {
    if f.opt("sinkCredits").is_none() {
        return Ok(vec![]);
    }
    f.list("sinkCredits", POOL_RECOVER_BLOBS_MAX)?
        .iter()
        .map(sink_word)
        .collect()
}

fn sink_word(v: &Value) -> Result<SinkIn> {
    let s = of(v, &["depositNo", "word", "code", "auditor"])?;
    Ok(SinkIn {
        no: s.u64("depositNo")?,
        word: s.word("word")?,
        code: s.hex("code")?,
        auditor: opt_reader(&s, "auditor")?,
    })
}

fn sinks_of(s: &[SinkIn]) -> Vec<(u64, PqzPoolSinkWords<'_>)> {
    s.iter()
        .map(|s| {
            let w = PqzPoolSinkWords {
                word: s.word,
                code: &s.code,
                auditor: s.auditor.as_ref().map(ReaderKey::get),
            };
            (s.no, w)
        })
        .collect()
}

fn delivery_words(f: &F<'_>) -> Result<Vec<PqzPoolDeliveryWords>> {
    f.list("deliveries", POOL_SCAN_MAX)?
        .iter()
        .map(|v| {
            let d = of(
                v,
                &[
                    "leafIndex",
                    "depositNo",
                    "kemScheme",
                    "kemCt",
                    "sealedNote",
                    "creatorMemo",
                ],
            )?;
            Ok(PqzPoolDeliveryWords {
                leaf_index: d.u32("leafIndex")?,
                deposit_no: d.u64("depositNo")?,
                kem_scheme: d.u8("kemScheme")?,
                kem_ct: d.hex("kemCt")?,
                sealed_note: d.hex("sealedNote")?,
                creator_memo: d.hex("creatorMemo")?,
            })
        })
        .collect()
}

fn leaf_words(f: &F<'_>) -> Result<Vec<(u32, Elem)>> {
    // one per own deposit, entry and spend handed, at most (`PqzPoolRecoverRead::leaves`)
    f.list("leaves", 3 * POOL_SCAN_MAX)?
        .iter()
        .map(|v| {
            let l = of(v, &["index", "leaf"])?;
            Ok((l.u32("index")?, elem(&l, "leaf")?))
        })
        .collect()
}

fn deposit_words(f: &F<'_>) -> Result<Vec<(u64, PqzPoolDepositWords)>> {
    // a recovery names twice a scan's; each call holds its own cap
    f.list("deposits", 2 * POOL_SCAN_MAX)?
        .iter()
        .map(deposit_word)
        .collect()
}

fn deposit_word(v: &Value) -> Result<(u64, PqzPoolDepositWords)> {
    let d = of(
        v,
        &["depositNo", "commitment", "leafIndex", "source", "status"],
    )?;
    Ok((
        d.u64("depositNo")?,
        PqzPoolDepositWords {
            commitment: elem(&d, "commitment")?,
            leaf_index: d.u32("leafIndex")?,
            source: d.u8("source")?,
            status: d.u8("status")?,
        },
    ))
}

/// A received note's `line`, absent where none is needed: `{depositCount, deposit, sinkCredit}`, a `deposits` row and a `sinkCredits`
/// row of the reads.
struct LineIn {
    deposit_count: u64,
    deposit: (u64, PqzPoolDepositWords),
    credit: Vec<SinkIn>,
}

fn line_in(f: &F<'_>) -> Result<Option<LineIn>> {
    let Some(v) = f.opt("line") else {
        return Ok(None);
    };
    let l = of(v, &["depositCount", "deposit", "sinkCredit"])?;
    Ok(Some(LineIn {
        deposit_count: l.u64("depositCount")?,
        deposit: deposit_word(l.v("deposit")?)?,
        credit: l
            .opt("sinkCredit")
            .map(sink_word)
            .transpose()?
            .into_iter()
            .collect(),
    }))
}

impl LineIn {
    fn get(&self) -> PqzPoolLineWords<'_> {
        PqzPoolLineWords {
            deposit_count: self.deposit_count,
            deposit: self.deposit,
            credit: sinks_of(&self.credit).pop(),
        }
    }
}

fn entries<'a>(f: &F<'a>, k: &str) -> Result<Vec<&'a str>> {
    f.list(k, POOL_SCAN_MAX)?.iter().map(text).collect()
}

fn opt_u64(f: &F<'_>, k: &str) -> Result<Option<u64>> {
    f.opt(k).map(u64v).transpose()
}

impl<'a> Pages<'a> {
    fn read(f: &F<'a>) -> Result<Self> {
        Ok(Pages {
            token: token(f)?,
            deliveries: delivery_words(f)?,
            leaves: leaf_words(f)?,
            deposits: deposit_words(f)?,
            sinks: sink_words(f)?,
            versions: kem_records(f, "versions", POOL_VIEW_KNOWN_VERSIONS_MAX)?,
            kept: entries(f, "kept")?,
        })
    }

    fn get(
        &'a self,
        f: &F<'_>,
        sinks: &'a [(u64, PqzPoolSinkWords<'a>)],
    ) -> Result<PqzPoolPages<'a>> {
        Ok(PqzPoolPages {
            token: &self.token,
            creator: f.bool("creator")?,
            opening: f.bool("opening")?,
            reads_agreed: f.bool("readsAgreed")?,
            next_index: opt_u64(f, "nextIndex")?,
            deposit_count: opt_u64(f, "depositCount")?,
            delivery_count: f.u64("deliveryCount")?,
            first_delivery: f.u64("firstDelivery")?,
            deliveries: &self.deliveries,
            leaves: &self.leaves,
            deposits: &self.deposits,
            sinks,
            versions: &self.versions,
            kept: &self.kept,
        })
    }
}

fn identity_json(i: &PqzPoolIdentity) -> Value {
    match i {
        PqzPoolIdentity::Deposit(d) => json!({"deposit": n(*d)}),
        PqzPoolIdentity::Leaf(l) => json!({ "leaf": l }),
    }
}

fn kept_json(k: &PqzPoolKept) -> Value {
    json!({"identity": identity_json(&k.identity), "mark": k.mark, "entry": k.entry})
}

fn scanned_json(s: &PqzPoolScanned) -> Value {
    let notes: Vec<Value> = s
        .notes
        .iter()
        .map(|x| {
            json!({"identity": identity_json(&x.identity), "position": x.position, "v": n(x.v), "beta": x.beta,
                "k": x.k, "kemVersion": n(x.kem_version), "depositNo": n(x.deposit_no),
                "nullifier": x.nullifier.as_ref().map(ex)})
        })
        .collect();
    json!({"notes": notes, "kept": s.kept.iter().map(kept_json).collect::<Vec<_>>(),
        "unmatched": s.unmatched.iter().map(identity_json).collect::<Vec<_>>(),
        "needs": s.needs.iter().map(|x| n(*x)).collect::<Vec<_>>()})
}

/// `"ua"`, or `{pool: {chainUid, token}}`.
fn record_scope(f: &F<'_>) -> Result<PqzPoolRecordScope> {
    match f.v("scope")? {
        Value::String(s) if s == "ua" => Ok(PqzPoolRecordScope::Ua),
        v => {
            let p = of(one(v, &["pool"])?.1, &["chainUid", "token"])?;
            Ok(PqzPoolRecordScope::Pool {
                chain_uid: p.word("chainUid")?,
                token: p.arr("token")?,
            })
        }
    }
}

fn issue_read(f: &F<'_>) -> Result<PqzPoolIssueRead> {
    let r = f.obj("read", &["kemPkHash", "record", "readsAgreed"])?;
    Ok(PqzPoolIssueRead {
        kem_pk_hash: r.word("kemPkHash")?,
        record: r.opt("record").map(key_record).transpose()?,
        reads_agreed: r.bool("readsAgreed")?,
    })
}

fn terms_json(t: &PqzPoolViewTerms) -> Value {
    json!({"tier": t.tier, "scope": t.scope, "version": t.version.map(n), "ua": hx(&t.ua),
        "dedications": dedications_json(&t.dedications), "knownVersions": t.known_versions.as_deref().map(versions_json),
        "check": hx(&t.check), "publishStep": t.publish_step})
}

/// An export's terms, and its bytes once `confirmed` is those terms as the JSON door answered them (all of them, or
/// `PolicyRefused`); without `confirmed` the terms alone.
fn export(
    f: &F<'_>,
    call: impl Fn(&ViewKeyAsk<'_>) -> Result<PqzPoolViewExport>,
) -> Result<PqzPoolViewExport> {
    let known = f
        .opt("knownVersions")
        .map(|_| f.u64s("knownVersions", POOL_VIEW_KNOWN_VERSIONS_MAX))
        .transpose()?;
    let d = dedications(f)?;
    let mut ask = ViewKeyAsk {
        tier: f.u8("tier")?,
        version: opt_u64(f, "version")?,
        dedications: &d,
        known_versions: known.as_deref(),
        confirmed: None,
    };
    let e = call(&ask)?;
    let Some(confirmed) = f.opt("confirmed") else {
        return Ok(e);
    };
    if *confirmed != terms_json(&e.terms) {
        return Err(Error::PolicyRefused);
    }
    ask.confirmed = Some(&e.terms);
    call(&ask)
}

/// The commands every pool handle has, and its view key's bytes by the secret route.
macro_rules! shared {
    ($t:ty, $door:expr) => {
        impl $t {
            /// `None` when `name` is not one of them.
            fn shared(&self, name: &str, f: &F<'_>) -> Result<Option<Value>> {
                Ok(Some(match name {
                    "poolAddress" => {
                        let (set, m) = instance(&token(f)?)?;
                        json!({"address": ex(&self.address(set, m, f.u64("version")?, f.u32("k")?)?)})
                    }
                    "poolIssueRequest" => self.issue_request(
                        &token(f)?,
                        f.u64("version")?,
                        f.u32("k")?,
                        &issue_read(f)?,
                        f.opt("bundle"),
                    )?,
                    "poolScan" => {
                        let p = Pages::read(f)?;
                        scanned_json(&self.pool_scan(&p.get(f, &sinks_of(&p.sinks))?)?)
                    }
                    "poolImport" => {
                        let r = PqzPoolResend::read(f.v("resend")?)?;
                        let x = f.obj("pages", SCAN)?;
                        let p = Pages::read(&x)?;
                        scanned_json(&self.pool_import(&r, &p.get(&x, &sinks_of(&p.sinks))?)?)
                    }
                    "poolSealRecord" => {
                        let plain = Zeroizing::new(f.hex("plaintext")?);
                        json!({"record": self.pool_record_seal(f.u8("type")?, &record_scope(f)?, &plain)?})
                    }
                    "poolOpenRecord" => {
                        let p = self.pool_record_open(
                            f.u8("type")?,
                            &record_scope(f)?,
                            text(f.v("record")?)?,
                        )?;
                        json!({"plaintext": hx(&p)})
                    }
                    // the terms only: the bytes leave by `pool_view_key_export`
                    "poolViewKeyExport" => {
                        json!({"terms": terms_json(&export(f, |a| self.view_key_export(a))?.terms)})
                    }
                    _ => return Ok(None),
                }))
            }

            /// `poolViewKeyExport`'s bytes (PQP-0126) on the command's own fields with `confirmed` the terms the user
            /// confirmed: a secret, for each binding's secret route, never in JSON (CLI-UAL-0005).
            pub fn pool_view_key_export(&self, json: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
                let (_, m) = read("poolViewKeyExport", json, $door, &PqzPoolHandles::default())?;
                export(&F(&m), |a| self.view_key_export(a))?
                    .bytes
                    .ok_or(Error::Argument)
            }
        }
    };
}
shared!(PqzPoolSpend, SPEND);
shared!(PqzPoolFull, FULL);
shared!(PqzPoolIncoming, INCOMING);

fn recover_json(r: &PqzPoolRecovered) -> Value {
    let lines: Vec<Value> = r
        .lines
        .iter()
        .map(|l| {
            let notes: Vec<Value> = l
                .notes
                .iter()
                .map(|x| {
                    let spent = x.spent.as_ref().map(|s| {
                        json!({"nullifier": ex(&s.nullifier), "kind": s.kind, "w": s.w.map(n),
                            "wVerified": s.w_verified})
                    });
                    json!({"position": x.position, "v": x.v.map(n), "beta": x.beta, "passed": x.passed, "k": x.k,
                        "kemVersion": n(x.kem_version), "spent": spent})
                })
                .collect();
            let end = match l.end {
                PqzPoolLineEnd::Live => json!("live"),
                PqzPoolLineEnd::Pending => json!("pending"),
                PqzPoolLineEnd::Waiting { position, on } => {
                    let on = match on {
                        PqzPoolWaits::Leaf => "leaf",
                        PqzPoolWaits::Deposit => "deposit",
                        PqzPoolWaits::Deliveries => "deliveries",
                        PqzPoolWaits::Payout => "payout",
                    };
                    json!({"waiting": {"position": position, "on": on}})
                }
                PqzPoolLineEnd::Ragequit => json!("ragequit"),
                PqzPoolLineEnd::Outgoing => json!("outgoing"),
                PqzPoolLineEnd::Dropped => json!("dropped"),
            };
            json!({"depositNo": n(l.deposit_no), "from": l.from.as_ref().map(identity_json), "notes": notes, "end": end,
                "nullifier": l.nullifier.as_ref().map(ex), "entry": l.entry.as_ref().map(kept_json)})
        })
        .collect();
    let carries: Vec<Value> = r
        .carries
        .iter()
        .map(|c| json!({"position": c.position, "deliveryCount": n(c.delivery_count), "next": n(c.next)}))
        .collect();
    json!({"lines": lines, "unmatched": r.unmatched.iter().map(identity_json).collect::<Vec<_>>(), "carries": carries})
}

/// `poolRecover` over `run`. An own hidden deposit's `credit` is read with the PQZ key given, one key version a run.
fn recover(
    f: &F<'_>,
    h: &PqzPoolHandles<'_>,
    run: impl FnOnce(&PqzPoolRecoverRead<'_>) -> Result<PqzPoolRecovered>,
) -> Result<Value> {
    let token = token(f)?;
    let page = f.obj("leafPage", &["first", "leaves"])?;
    let (first, page_leaves) = (page.u32("first")?, elems(&page, "leaves", POOL_SCAN_MAX)?);
    let own_in: Vec<F<'_>> = f
        .list("own", POOL_SCAN_MAX)?
        .iter()
        .map(|v| {
            of(
                v,
                &["depositNo", "salt", "denomination", "credit", "creatorMemo"],
            )
        })
        .collect::<Result<_>>()?;
    let memos: Vec<Option<Vec<u8>>> = own_in
        .iter()
        .map(|o| o.opt("creatorMemo").map(hexv).transpose())
        .collect::<Result<_>>()?;
    let own = own_in
        .iter()
        .zip(&memos)
        .map(|(o, memo)| {
            let credit = match o.opt("credit") {
                Some(v) => Some((h.pqz.ok_or(Error::Argument)?, v)),
                None => None,
            };
            Ok(PqzPoolOwnDeposit {
                deposit_no: o.u64("depositNo")?,
                salt: o.arr("salt")?,
                denomination: o.u64("denomination")?,
                credit,
                creator_memo: memo.as_deref(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let spends_in: Vec<F<'_>> = f
        .list("spends", POOL_SCAN_MAX)?
        .iter()
        .map(|v| {
            of(
                v,
                &[
                    "nullifierKey",
                    "kind",
                    "changeIndex",
                    "w",
                    "fee",
                    "feeB",
                    "feeL",
                    "salt",
                    "vMemo",
                    "cw",
                    "wMemo",
                    "hidden",
                    "paid",
                ],
            )
        })
        .collect::<Result<_>>()?;
    if spends_in.iter().filter(|s| s.opt("paid").is_some()).count()
        + own.iter().filter(|o| o.credit.is_some()).count()
        > POOL_RECOVER_BLOBS_MAX
    {
        return Err(Error::Argument);
    }
    type Paid = (PqzPoolPayoutKeys, Vec<u8>, Vec<u8>);
    let paid: Vec<Option<Paid>> = spends_in
        .iter()
        .map(|s| {
            s.opt("paid")
                .map(|v| {
                    let p = of(v, &["keys", "u", "vRecipient"])?;
                    Ok((
                        PqzPoolPayoutKeys::read(p.v("keys")?)?,
                        p.hex("u")?,
                        p.hex("vRecipient")?,
                    ))
                })
                .transpose()
        })
        .collect::<Result<_>>()?;
    let spends = spends_in
        .iter()
        .zip(&paid)
        .map(|(s, paid)| {
            Ok(PqzPoolSpendWords {
                key: s.word("nullifierKey")?,
                kind: s.u8("kind")?,
                change_index: s.u32("changeIndex")?,
                w: s.u64("w")?,
                fee: s.u64("fee")?,
                fee_b: s.u64("feeB")?,
                fee_l: s.u64("feeL")?,
                salt: s.arr("salt")?,
                v_memo: s
                    .u64s("vMemo", 2)?
                    .try_into()
                    .map_err(|_| Error::Argument)?,
                cw: elem(s, "cw")?,
                w_memo: s.arr("wMemo")?,
                hidden: s.bool("hidden")?,
                paid: paid.as_ref().map(|(keys, u, v)| PqzPoolPaidWords {
                    keys,
                    u,
                    v_recipient: v,
                }),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let carries = f
        .list("carries", POOL_SCAN_MAX)?
        .iter()
        .map(|v| {
            let c = of(v, &["position", "deliveryCount", "next"])?;
            Ok(PqzPoolCarry {
                position: c.u32("position")?,
                delivery_count: c.u64("deliveryCount")?,
                next: c.u64("next")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let sinks = sink_words(f)?;
    let r = run(&PqzPoolRecoverRead {
        token: &token,
        creator: f.bool("creator")?,
        opening: f.bool("opening")?,
        reads_agreed: f.bool("readsAgreed")?,
        next_index: opt_u64(f, "nextIndex")?,
        deposit_count: opt_u64(f, "depositCount")?,
        leaf_page: (first, &page_leaves),
        leaves: &leaf_words(f)?,
        deposits: &deposit_words(f)?,
        sinks: &sinks_of(&sinks),
        own: &own,
        spends: &spends,
        deliveries: &delivery_words(f)?,
        first_delivery: opt_u64(f, "firstDelivery")?,
        delivery_count: opt_u64(f, "deliveryCount")?,
        carries: &carries,
        entries: &entries(f, "entries")?,
    })?;
    Ok(recover_json(&r))
}

/// A note's opening by its source: exactly one of `{publicDeposit: {depositNo, salt, denomination}}`, `{hiddenDeposit:
/// {depositNo, credit}}` (with the depositor's PQZ key), `{delivered: {…}}` and `{kept: entry}`. `at`: the delivery's slot.
fn opening<'a>(
    v: &'a Value,
    h: &PqzPoolHandles<'a>,
    at: &'a mut Option<PqzPoolDeliveryAt>,
) -> Result<PqzPoolOpening<'a>> {
    let names = ["publicDeposit", "hiddenDeposit", "delivered", "kept"];
    let (name, v) = one(v, &names)?;
    // the depositor's PQZ key is a hidden deposit's opening alone
    if (name == "hiddenDeposit") != h.pqz.is_some() {
        return Err(Error::Argument);
    }
    Ok(match name {
        "publicDeposit" => {
            let d = of(v, &["depositNo", "salt", "denomination"])?;
            PqzPoolOpening::PublicDeposit {
                deposit_no: d.u32("depositNo")?,
                salt: d.arr("salt")?,
                denomination: d.u64("denomination")?,
            }
        }
        "hiddenDeposit" => {
            let d = of(v, &["depositNo", "credit"])?;
            PqzPoolOpening::HiddenDeposit {
                deposit_no: d.u32("depositNo")?,
                key: h.pqz.ok_or(Error::Argument)?,
                credit: d.v("credit")?,
            }
        }
        "delivered" => {
            let d = of(
                v,
                &[
                    "chainUid",
                    "token",
                    "depositNo",
                    "kemVersion",
                    "kemCt",
                    "sealedNote",
                    "commitment",
                    "leaf",
                ],
            )?;
            PqzPoolOpening::Delivered(at.insert(PqzPoolDeliveryAt {
                chain_uid: d.word("chainUid")?,
                token: d.arr("token")?,
                deposit_no: d.u64("depositNo")?,
                kem_version: d.u64("kemVersion")?,
                kem_ct: d.hex("kemCt")?,
                sealed_note: d.hex("sealedNote")?,
                commitment: d.opt("commitment").map(elemv).transpose()?,
                leaf: d.opt("leaf").map(elemv).transpose()?,
            }))
        }
        _ => PqzPoolOpening::Kept(text(v)?),
    })
}

/// A spend's `args`: `{token, domain, rules, note: {path, roots, leafCount, opening, line, association}, sender, fee, feeL,
/// pass}`; then `call` with them.
fn with_spend<T>(
    f: &F<'_>,
    h: &PqzPoolHandles<'_>,
    call: impl FnOnce(&PqzPoolSpendArgs<'_>) -> Result<T>,
) -> Result<T> {
    let a = f.obj(
        "args",
        &[
            "token", "domain", "rules", "note", "sender", "fee", "feeL", "pass",
        ],
    )?;
    let note = a.obj(
        "note",
        &[
            "path",
            "roots",
            "leafCount",
            "opening",
            "line",
            "association",
        ],
    )?;
    let (path, roots) = (path_of(note.v("path")?)?, elems(&note, "roots", ROOTS_MAX)?);
    let association = note
        .opt("association")
        .map(|v| {
            let s = of(v, &["path", "roots"])?;
            Ok::<_, Error>((path_of(s.v("path")?)?, elems(&s, "roots", ROOTS_MAX)?))
        })
        .transpose()?;
    let pass = a
        .opt("pass")
        .map(|v| {
            let p = of(v, &["request", "hiddenLine", "shown"])?;
            let s = p.obj("shown", &["payee", "change", "lines"])?;
            let lines = s
                .list("lines", LINES_MAX)?
                .iter()
                .map(|l| match text(l)? {
                    "publishesDelivery" => Ok(PqzPoolPassLine::PublishesDelivery),
                    "learnsDeposit" => Ok(PqzPoolPassLine::LearnsDeposit),
                    _ => Err(Error::Argument),
                })
                .collect::<Result<_>>()?;
            let shown = PqzPoolPassShown {
                payee: payee_of(s.v("payee")?)?,
                change: s.u64("change")?,
                lines,
            };
            Ok::<_, Error>((request(p.v("request")?)?, p.bool("hiddenLine")?, shown))
        })
        .transpose()?;
    let (mut at, line) = (None, line_in(&note)?);
    call(&PqzPoolSpendArgs {
        token: &token(&a)?,
        domain: &domain(&a)?,
        rules: rules(&a)?,
        note: PqzPoolNoteSpent {
            path: &path,
            roots: &roots,
            leaf_count: note.u64("leafCount")?,
            opening: opening(note.v("opening")?, h, &mut at)?,
            line: line.as_ref().map(LineIn::get),
            association: association.as_ref().map(|(p, r)| (p, r.as_slice())),
        },
        sender: sender(&a)?,
        fee: a.u64("fee")?,
        fee_l: a.u64("feeL")?,
        pass: pass
            .as_ref()
            .map(|(request, hidden_line, shown)| PqzPoolPass {
                request,
                hidden_line: *hidden_line,
                shown,
            }),
    })
}

/// `{request, held}`: whom a hidden payout pays; then `call`.
fn with_pay_to<T>(v: &Value, call: impl FnOnce(PqzPoolPayTo<'_>) -> Result<T>) -> Result<T> {
    let p = of(v, &["request", "held"])?;
    let held = p.opt("held").map(hexv).transpose()?;
    call(PqzPoolPayTo {
        request: &request(p.v("request")?)?,
        held: held.as_deref(),
    })
}

fn withdraw_json(w: &PqzPoolWithdrawBuilt) -> Value {
    let out = w.out.as_ref().map(|o| {
        json!({"u": hx(&o.u), "vRecipient": hx(&o.v_recipient), "vAuditor": hx(&o.v_auditor),
            "openingTo": o.opening_to, "openingAuditor": o.opening_auditor})
    });
    json!({"op": w.op, "stmt": hx(&w.stmt), "proof": hx(&w.proof), "out": out})
}

impl PqzPoolSpend {
    /// `call` with the typed args of the command's `{"args": …}`, for a build that no command makes: the taxed payment's.
    pub fn with_spend_args<T>(
        &self,
        args: &Value,
        h: &PqzPoolHandles<'_>,
        call: impl FnOnce(&PqzPoolSpendArgs<'_>) -> T,
    ) -> Result<T> {
        with_spend(&of(args, &["args"])?, h, |a| Ok(call(a)))
    }

    /// A command of the spend handle's door; `h`: the signers a `by` names, the UA key a published request is signed with,
    /// the depositor's PQZ key.
    pub fn pool_call(&self, cmd: &str, json: &[u8], h: &PqzPoolHandles<'_>) -> Result<String> {
        let (name, m) = read(cmd, json, SPEND, h)?;
        let f = F(&m);
        if let Some(v) = self.shared(name, &f)? {
            return Ok(v.to_string());
        }
        let pqz = || h.pqz.ok_or(Error::Argument);
        let out = match name {
            "poolRecover" => recover(&f, h, |r| self.pool_recover(r))?,
            "poolSignVerifyRequest" => sign_verify(&f, h, Some(self))?,
            "poolSignPaymentRequest" => {
                json!({"signature": hx(&self.sign_payment_request(
                    h.ua.ok_or(Error::Argument)?,
                    &token(&f)?,
                    &request_record(f.v("record")?)?,
                    &publish_read(&f)?,
                    &request_shown(f.v("shown")?)?,
                )?)})
            }
            "poolDepositHidden" => self.deposit_hidden_cmd(&f, h)?,
            "poolDepositComplete" => {
                let memo = f.opt("creatorMemo").map(hexv).transpose()?;
                let d = self.prove_deposit_complete(&PqzPoolCompleteArgs {
                    token: &token(&f)?,
                    domain: &domain(&f)?,
                    creator: f.bool("creator")?,
                    key: pqz()?,
                    deposit_no: f.u32("depositNo")?,
                    commitment: &elem(&f, "commitment")?,
                    creator_memo: memo.as_deref(),
                    credit: f.v("credit")?,
                    valid_until_block: f.u64("validUntilBlock")?,
                })?;
                json!({"stmt": hx(&d.stmt), "proof": hx(&d.proof), "noteIn": d.note_in, "leaf": ex(&d.leaf)})
            }
            "poolDepositPublic" => self.deposit_public_cmd(&f, h)?,
            "poolResend" => self.resend_cmd(&f)?,
            "poolWithdraw" => {
                let (recipient, amount) = (f.word("recipient")?, f.u64("amount")?);
                withdraw_json(&with_spend(&f, h, |a| {
                    self.prove_withdraw(a, recipient, amount)
                })?)
            }
            "poolWithdrawStepA" => {
                let (amount, fee_b) = (f.u64("amount")?, f.u64("feeB")?);
                withdraw_json(&with_spend(&f, h, |a| {
                    with_pay_to(f.v("to")?, |to| {
                        self.prove_withdraw_step_a(a, &to, amount, fee_b)
                    })
                })?)
            }
            "poolWithdrawHidden" => {
                let (amount, auditor) = (f.u64("amount")?, opt_reader(&f, "auditor")?);
                let auditor = auditor.as_ref().map(ReaderKey::get);
                withdraw_json(&with_spend(&f, h, |a| {
                    with_pay_to(f.v("to")?, |to| {
                        self.prove_withdraw_hidden(a, &to, auditor.as_ref(), amount)
                    })
                })?)
            }
            "poolWithdrawStepB" => self.step_b_cmd(&f)?,
            "poolRagequit" => self.ragequit_cmd(&f, h)?,
            "poolLink" => {
                let r = f.obj("record", &["nullifier", "salt", "linkCommit"])?;
                let auditor = reader_key(f.v("auditor")?)?;
                let stored = f.opt("stored").map(hexv).transpose()?;
                // one of the two, never both: a link that landed has no sender, one to land no stored ciphertext
                let made_for = match (&stored, f.opt("sender")) {
                    (Some(stored), None) => PqzPoolLinkFor::Evidence { stored },
                    (None, Some(_)) => PqzPoolLinkFor::Landing(sender(&f)?),
                    _ => return Err(Error::Argument),
                };
                let l = self.prove_link(&PqzPoolLinkArgs {
                    token: &token(&f)?,
                    domain: &domain(&f)?,
                    rules: rules(&f)?,
                    record: &PqzPoolLinkRecord {
                        nullifier: elem(&r, "nullifier")?,
                        salt: r.arr("salt")?,
                        link_commit: elem(&r, "linkCommit")?,
                    },
                    deposit_no: f.u32("depositNo")?,
                    auditor: auditor.get(),
                    made_for,
                })?;
                json!({"op": l.op, "stmt": hx(&l.stmt), "proof": hx(&l.proof), "u": hx(&l.u), "v": hx(&l.v)})
            }
            "poolCustodyDecode" => {
                json!({"record": with_custody_record(f.v("record")?, |r| self.custody_decode(r))?})
            }
            "poolCustodyAttest" => {
                let s = f.obj("shown", &["msig", "member", "role", "payee"])?;
                let shown = PqzPoolCustodyShown {
                    msig: s.word("msig")?,
                    member: s.word("member")?,
                    role: s.u8("role")?,
                    payee: opt_payee(&s)?,
                };
                let (key, confirmed) = (
                    *h.signers.first().ok_or(Error::Argument)?,
                    f.v("confirmed")?,
                );
                let a = with_custody_record(f.v("record")?, |r| {
                    self.custody_attest(key, r, &shown, confirmed)
                })?;
                json!({"attestation": attestation_json(&a.attestation), "record": a.record})
            }
            _ => return Err(Error::Argument),
        };
        Ok(out.to_string())
    }

    /// `by` absent: built unsigned, for an `msig`.
    fn deposit_hidden_cmd(&self, f: &F<'_>, h: &PqzPoolHandles<'_>) -> Result<Value> {
        let auditor_key = f.opt("auditorKey").map(hexv).transpose()?;
        let auditor = opt_reader(f, "auditor")?;
        let accept = f.opt("acceptTokenKeyExposure").map(|v| -> Result<_> {
            let x = of(v, &["chainUid", "token"])?;
            Ok(AcceptTokenKeyExposure {
                chain_uid: x.word("chainUid")?,
                token: x.arr("token")?,
            })
        });
        let accept = accept.transpose()?;
        let payee = f.opt("payee").map(request).transpose()?;
        let token = token(f)?;
        let a = PqzPoolStep1Args {
            token: &token,
            modes: modes(f)?,
            key: h.pqz.ok_or(Error::Argument)?,
            account: f.v("account")?,
            terms: step1_terms(f.v("terms")?)?,
            accept: accept.as_ref(),
            auditor_key: auditor_key.as_deref(),
            auditor: auditor.as_ref().map(ReaderKey::get),
            payee: payee.as_ref(),
        };
        let shown = step1_shown(f, unchecked)?;
        let d = match f.opt("by") {
            Some(by) => with_by(h, by, |b| {
                self.prove_and_sign_hidden_deposit(&a, &shown, Some(b))
            })?,
            None => self.prove_and_sign_hidden_deposit(&a, &shown, None)?,
        };
        Ok(
            json!({"stmt": hx(&d.stmt), "proof": hx(&d.proof), "p": n(d.p), "ownTag": hx(&d.own_tag), "memo": hx(&d.memo),
            "openingAuditor": super::withdraw::opening_fields(d.opening_auditor.as_deref())?,
            "salt": hx(&d.salt), "commitment": ex(&d.commitment), "delivery": d.delivery,
            "opMemoHash": hx(&d.op_memo_hash), "auth": d.auth, "digest": hx(&d.digest), "keyVersion": n(d.key_version),
            "pqzKeyHash": hx(&d.pqz_key_hash), "signature": d.signature.as_ref().map(signature_json)}),
        )
    }

    /// The payer's resend of `paid`, one of `{deposit: {depositNo, salt, value}}` and `{change: {entry}}`.
    fn resend_cmd(&self, f: &F<'_>) -> Result<Value> {
        let request = PqzPoolRequest::read(f.v("request")?, PqzPoolRequestOrigin::OffChain)?;
        let x = f.obj("pages", SCAN)?;
        let p = Pages::read(&x)?;
        let one = f.obj("paid", &["deposit", "change"])?;
        let paid = match (one.opt("deposit"), one.opt("change")) {
            (Some(d), None) => {
                let d = of(d, &["depositNo", "salt", "value"])?;
                PqzPoolPaid::Deposit {
                    deposit_no: d.u64("depositNo")?,
                    salt: d.arr("salt")?,
                    value: d.u64("value")?,
                }
            }
            (None, Some(c)) => {
                let c = of(c, &["entry"])?;
                PqzPoolPaid::Change {
                    entry: text(c.v("entry")?)?,
                }
            }
            _ => return Err(Error::Argument),
        };
        let r = self.pool_resend(&request, &paid, &p.get(&x, &sinks_of(&p.sinks))?)?;
        Ok(json!({"resend": r.fields()}))
    }

    fn deposit_public_cmd(&self, f: &F<'_>, h: &PqzPoolHandles<'_>) -> Result<Value> {
        let payee = f.opt("payee").map(request).transpose()?;
        let (batch, nonce) = (dec(f.v("batch")?)?, dec(f.v("nonce")?)?);
        let (token, domain) = (token(f)?, domain(f)?);
        let a = PqzPoolPublicArgs {
            token: &token,
            domain: &domain,
            modes: modes(f)?,
            denomination: f.u64("denomination")?,
            payee: payee.as_ref(),
            batch: &batch,
            nonce: &nonce,
            valid_until_block: f.u64("validUntilBlock")?,
        };
        let (shown, lines) = (public_shown(f)?, lines(f.v("lines")?, unchecked)?);
        let d = match f.opt("by") {
            Some(by) => with_by(h, by, |b| {
                self.seal_and_sign_public_deposit(&a, &shown, &lines, Some(b))
            })?,
            None => self.seal_and_sign_public_deposit(&a, &shown, &lines, None)?,
        };
        Ok(json!({"deposit": d.deposit, "digest": hx(&d.digest),
            "signature": d.signature.as_ref().map(signature_json)}))
    }

    fn step_b_cmd(&self, f: &F<'_>) -> Result<Value> {
        let r = f.obj("record", &["nullifier", "salt", "cw", "wMemo", "recipient"])?;
        let record = PqzPoolStepARecord {
            nullifier: elem(&r, "nullifier")?,
            salt: r.arr("salt")?,
            cw: elem(&r, "cw")?,
            w_memo: r.arr("wMemo")?,
            recipient: r.word("recipient")?,
        };
        let auditor = opt_reader(f, "auditor")?;
        let (token, domain) = (token(f)?, domain(f)?);
        let build = |to: PqzPoolStepBTo<'_>| {
            self.prove_withdraw_step_b(&PqzPoolStepBArgs {
                token: &token,
                domain: &domain,
                rules: rules(f)?,
                record: &record,
                amount: opt_u64(f, "amount")?,
                to,
                auditor: auditor.as_ref().map(ReaderKey::get),
                sender: sender(f)?,
            })
        };
        let w = match one(f.v("to")?, &["request", "registered"])? {
            ("request", v) => with_pay_to(v, |p| build(PqzPoolStepBTo::Request(p)))?,
            (_, v) => build(PqzPoolStepBTo::Registered(reader_key(v)?.get()))?,
        };
        Ok(withdraw_json(&w))
    }

    /// `to`: `{public: {}}`, `{credit: {value, reader, auditor}}` or `{cooperative: {depositor, value}}`.
    fn ragequit_cmd(&self, f: &F<'_>, h: &PqzPoolHandles<'_>) -> Result<Value> {
        let (key, auditor);
        let to = match one(f.v("to")?, &["public", "credit", "cooperative"])? {
            ("public", v) => {
                of(v, &[])?;
                PqzPoolRagequitTo::Public
            }
            ("credit", v) => {
                let x = of(v, &["value", "reader", "auditor"])?;
                key = reader_key(x.v("reader")?)?;
                auditor = opt_reader(&x, "auditor")?;
                PqzPoolRagequitTo::Credit {
                    value: x.u64("value")?,
                    key: key.get(),
                    auditor: auditor.as_ref().map(ReaderKey::get),
                }
            }
            (_, v) => {
                let x = of(v, &["depositor", "value"])?;
                PqzPoolRagequitTo::Cooperative {
                    depositor: x.word("depositor")?,
                    value: x.u64("value")?,
                }
            }
        };
        let (mut at, line) = (None, line_in(f)?);
        let w = self.prove_ragequit(&PqzPoolRagequitArgs {
            token: &token(f)?,
            domain: &domain(f)?,
            rules: rules(f)?,
            depositor: f.word("depositor")?,
            deposit_no: f.u32("depositNo")?,
            leaf: elem(f, "leaf")?,
            leaf_index: f.u32("leafIndex")?,
            leaf_count: f.u64("leafCount")?,
            opening: opening(f.v("opening")?, h, &mut at)?,
            line: line.as_ref().map(LineIn::get),
            to,
            valid_until_block: f.u64("validUntilBlock")?,
        })?;
        Ok(withdraw_json(&w))
    }
}

impl PqzPoolFull {
    /// A command of the full view handle's door: no proving and no signing call.
    pub fn pool_call(&self, cmd: &str, json: &[u8], h: &PqzPoolHandles<'_>) -> Result<String> {
        let (name, m) = read(cmd, json, FULL, h)?;
        let f = F(&m);
        Ok(match self.shared(name, &f)? {
            Some(v) => v,
            None if name == "poolRecover" => recover(&f, h, |r| self.pool_recover(r))?,
            None => return Err(Error::Argument),
        }
        .to_string())
    }
}

impl PqzPoolIncoming {
    /// A command of the incoming view handle's door: no proving, no signing, no recovery.
    pub fn pool_call(&self, cmd: &str, json: &[u8], h: &PqzPoolHandles<'_>) -> Result<String> {
        let (name, m) = read(cmd, json, INCOMING, h)?;
        let v = self.shared(name, &F(&m))?.ok_or(Error::Argument)?;
        Ok(v.to_string())
    }
}

impl PqzPoolViewHandle {
    /// The door of the tier this handle has.
    pub fn pool_call(&self, cmd: &str, json: &[u8], h: &PqzPoolHandles<'_>) -> Result<String> {
        match self {
            PqzPoolViewHandle::Full(v) => v.pool_call(cmd, json, h),
            PqzPoolViewHandle::Incoming(v) => v.pool_call(cmd, json, h),
        }
    }

    /// `poolViewKeyExport`'s bytes on the door of this handle's tier ([`PqzPoolSpend::pool_view_key_export`]).
    pub fn pool_view_key_export(&self, json: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            PqzPoolViewHandle::Full(v) => v.pool_view_key_export(json),
            PqzPoolViewHandle::Incoming(v) => v.pool_view_key_export(json),
        }
    }
}
