// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The wire of the lean routes (VS-0001, VS-0005, VS-0007, VS-0010, VS-0020): a request, or a mailbox's request row, in JSON or in
//! ABI, read within its bounds and strictly (step 1 of VS-0018); its `requestId`; a result written in both encodings; the routes'
//! codes and statuses. Both encodings decode to one [`Request`], and one encoder writes the ABI form of it: the `requestId` is that
//! form's hash, and ABI bytes that are not that form are refused. The generator of `pqz/verdict_wire.json` writes the file's `lean`
//! rows with it (VWF-0012). Its known answers from another implementation are clientkeys' (`pqz-pool/<set>/typed-signer.json`, and
//! `pqz/verify_request.json` for the payments from a balance). UNAUDITED.

use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use alloy::sol_types::abi::token::TokenSeq;
use alloy::sol_types::abi::AbiDecoderConfig;
use alloy::sol_types::{SolType, SolValue};
use pqz_ffi::stmt;
use serde::de::{DeserializeOwned, Error as _};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::abi::{
    MemberSig, PqzBurnArgs, PqzMultiArgs, PqzPayWithTaxArgs, PqzPoolDelivery, PqzPoolDigest,
    PqzPoolLink, PqzPoolLinkOpen, PqzPoolNoteIn, PqzPoolOutput, PqzPoolPayWithTax,
    PqzPoolPayWithTaxSecondAuditor, PqzPoolRagequit, PqzPoolTaxOutput,
    PqzPoolTaxSecondAuditorOutput, PqzPoolWithdraw, PqzPoolWithdrawHidden,
    PqzPoolWithdrawHiddenSecondAuditorArgs, PqzPoolWithdrawStepA,
    PqzPoolWithdrawStepASecondAuditorArgs, PqzPoolWithdrawStepB,
    PqzPoolWithdrawStepBSecondAuditorArgs, PqzSecondAuditorArgs, PqzTaxSecondAuditorArgs,
    PqzTransferArgs, PqzVerdict, UASig, Unwrap,
};
use crate::checks::{max_proof, pool_lengths};
use crate::http::{named, shape};
use crate::{refuse, statement_lengths, DisclosureArgs, NamedAuditor, Plan, Pool, Refusal};

pub use scaas_rpc::verify::Encoding;

/// JSON nesting below the request object: `pqzAuth` → `members` → a member → `members` → an inner slot (VS-0005).
pub const DEPTH: usize = 5;
/// The shortest `sig_max`: the longest fixed-length signature of a kind the registry accepts (`slhdsa128s`).
pub const SIG_MAX_LEAST: usize = 7_856;
/// The registry's largest `keyData` (a `bls12381-minsig` key).
const KEY_DATA_MAX: usize = 256;
const SLOTS: usize = 16;
/// An `msig`'s version tag, where its signature would stand (CTR-UA-0074).
const VERSION_TAG: usize = 8;

/// `G` (VS-0005): the ABI payload of the largest `UASig` admitted.
pub fn sig_payload(sig_max: usize) -> usize {
    4_064 + 256 * (128 + sig_max.next_multiple_of(32))
}

/// The byte limit of a request's body (VS-0005).
pub fn body_limit(encoding: Encoding, sig_max: usize) -> usize {
    let tax = stmt::tax::TAX_FORMS.iter().map(|f| f.4);
    let second = stmt::aud2::AUD2_FORMS.iter().map(|f| f.stmt);
    let pool = pool_lengths().map(|(_, n)| n);
    let all = statement_lengths().into_iter().chain(tax).chain(second);
    let s = all.chain(pool).max().unwrap_or(0);
    let abi = 2 * s + max_proof() + sig_payload(sig_max) + 4_096;
    match encoding {
        Encoding::Abi => abi,
        Encoding::Json => 2 * abi + 8_192,
    }
}

/// The byte limit of a mailbox's request row: the request, 1 KiB and a `signedForm` (VS-0005).
pub fn row_limit(encoding: Encoding, sig_max: usize) -> usize {
    let form = 256 + sig_payload(sig_max);
    let twice = if encoding == Encoding::Json { 2 } else { 1 };
    body_limit(encoding, sig_max) + 1_024 + twice * form
}

/// A request (VS-0001), decoded and not yet checked against the configuration.
#[derive(Debug)]
pub struct Request {
    pub v: u8,
    pub chain_id: U256,
    pub token: Address,
    pub verifier: B256,
    pub pqz_verifier_epoch: u32,
    pub op: Operation,
    pub statement: Bytes,
    pub proof: Bytes,
    pub verdict_valid_until: u64,
    pub expires_at: u64,
    pub subject: B256,
    /// the one signature VS-0003 names for the entry: its `pqzAuth`, `poolAuth` or `requestSig`, never empty
    pub auth: UASig,
    /// VS-0002's, computed here and never read from a request
    pub id: B256,
}

/// `op` by its entry: the operation as the statement view takes it, and a disclosure's two fields that no view takes.
#[derive(Debug)]
pub struct Operation {
    pub entry: &'static str,
    pub(crate) plan: Plan,
    pub binding: B256,
    pub subject_role: u8,
    pub sender_counter: u64,
}

/// VS-0003's map: every entry this service can name.
pub const ENTRIES: [&str; 24] = [
    SINGLE,
    "mtxConfidentialTransferSingleCompact",
    MULTI,
    "mtxConfidentialTransferCompact",
    TAX,
    BURN,
    UNWRAP,
    HIDDEN,
    "mtxPoolDepositComplete",
    "mtxPoolWithdraw",
    "mtxPoolWithdrawStepA",
    "mtxPoolWithdrawHidden",
    "mtxPoolWithdrawStepB",
    "mtxPoolRagequit",
    "mtxPoolLink",
    "mtxPoolPayWithTax",
    DISCLOSE,
    // the twins of an entry with a second auditor (SAU-0073)
    SECOND,
    TAX_SECOND,
    "mtxPoolWithdrawHiddenSecondAuditor",
    "mtxPoolWithdrawStepASecondAuditor",
    "mtxPoolWithdrawStepBSecondAuditor",
    "mtxPoolPayWithTaxSecondAuditor",
    DISCLOSE_SECOND,
];
const SECOND: &str = "mtxConfidentialTransferSecondAuditor";
const TAX_SECOND: &str = "mtxConfidentialPayWithTaxSecondAuditor";
const SINGLE: &str = "mtxConfidentialTransferSingle";
const MULTI: &str = "mtxConfidentialTransfer";
const TAX: &str = "mtxConfidentialPayWithTax";
const BURN: &str = "mtxUnshield";
const UNWRAP: &str = "mtxUnshieldUnwrap";
/// The step 1 of a hidden pool deposit: a debit, authenticated by `pqzAuth`.
const HIDDEN: &str = "mtxPoolDepositHidden";
const DISCLOSE: &str = "verifyTransferAmount";
/// The disclosure of an entry with a second auditor, whose kind 3 is that auditor's copy.
const DISCLOSE_SECOND: &str = "verifyTransferAmountSecondAuditor";
/// The disclosures, which name an amount: no store carries one (VS-0031).
pub const DISCLOSURES: [&str; 2] = [DISCLOSE, DISCLOSE_SECOND];

pub(crate) fn entry_of(name: &str) -> Result<&'static str, Refusal> {
    let known = ENTRIES.into_iter().find(|e| *e == name);
    known.ok_or_else(|| refuse("UNKNOWN_ENTRY", name.chars().take(64).collect::<String>()))
}

fn bad(what: impl Into<String>) -> Refusal {
    refuse("BAD_REQUEST", what)
}

pub(crate) fn not_served(what: &str) -> Refusal {
    refuse("OP_NOT_SERVED", what)
}

fn too_large(limit: usize) -> Refusal {
    refuse("BODY_TOO_LARGE", format!("over {limit} B"))
}

/// Step 1 (VS-0018): the body within its limit, its JSON nesting on the raw bytes, then the strict decode, a `UASig` within VS-0005's
/// maxima.
pub fn read(body: &[u8], encoding: Encoding, sig_max: usize) -> Result<Request, Refusal> {
    let limit = body_limit(encoding, sig_max);
    if body.len() > limit {
        return Err(too_large(limit));
    }
    let r = match encoding {
        Encoding::Abi => from_abi(body)?,
        Encoding::Json => from_json(&tree(body, DEPTH)?)?,
    };
    if !bounded(&r.auth, sig_max) {
        return Err(bad("the UASig: over the bounds of VS-0005"));
    }
    Ok(r)
}

/// `s` within VS-0005's maxima: two levels (the type's), 16 slots each, a key of 256 B, a version tag of 8 B where slots stand in the
/// signature's place, a leaf of `sig_max`.
fn bounded(s: &UASig, sig_max: usize) -> bool {
    let sig = |slots: usize, sig: &Bytes| {
        slots <= SLOTS && sig.len() <= if slots == 0 { sig_max } else { VERSION_TAG }
    };
    s.keyData.len() <= KEY_DATA_MAX
        && sig(s.members.len(), &s.signature)
        && s.members
            .iter()
            .all(|m| sig(m.members.len(), &m.sig) && m.members.iter().all(|i| sig(0, &i.sig)))
}

// ------------------------------------------------------------------ JSON

/// A JSON body as a tree: its nesting and its values bounded on the raw bytes before anything is built, a key given twice refused
/// (serde_json's own tree keeps the last), named fields only.
fn tree(body: &[u8], depth: usize) -> Result<Value, Refusal> {
    shape(body, depth, "the outer object")?;
    let Tree(v) = serde_json::from_slice(body).map_err(|e| bad(e.to_string()))?;
    if !named(&v) {
        return Err(bad("named fields only: a struct as an array, or a null"));
    }
    Ok(v)
}

struct Tree(Value);

impl<'d> Deserialize<'d> for Tree {
    fn deserialize<D: serde::Deserializer<'d>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'d> serde::de::Visitor<'d> for V {
            type Value = Tree;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, x: bool) -> Result<Tree, E> {
                Ok(Tree(x.into()))
            }
            fn visit_i64<E>(self, x: i64) -> Result<Tree, E> {
                Ok(Tree(x.into()))
            }
            fn visit_u64<E>(self, x: u64) -> Result<Tree, E> {
                Ok(Tree(x.into()))
            }
            fn visit_f64<E>(self, x: f64) -> Result<Tree, E> {
                Ok(Tree(x.into()))
            }
            fn visit_str<E>(self, x: &str) -> Result<Tree, E> {
                Ok(Tree(x.into()))
            }
            fn visit_unit<E>(self) -> Result<Tree, E> {
                Ok(Tree(Value::Null))
            }
            fn visit_seq<A: serde::de::SeqAccess<'d>>(self, mut a: A) -> Result<Tree, A::Error> {
                let mut v = vec![];
                while let Some(Tree(x)) = a.next_element()? {
                    v.push(x);
                }
                Ok(Tree(v.into()))
            }
            fn visit_map<A: serde::de::MapAccess<'d>>(self, mut a: A) -> Result<Tree, A::Error> {
                let mut m = Map::new();
                while let Some((k, Tree(x))) = a.next_entry::<String, Tree>()? {
                    if m.contains_key(&k) {
                        return Err(A::Error::custom(format!("the field `{k}` twice")));
                    }
                    m.insert(k, x);
                }
                Ok(Tree(m.into()))
            }
        }
        d.deserialize_any(V)
    }
}

/// VS-0001's request, `op.args` left to its entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RequestJson {
    v: u8,
    chain_id: u64,
    token: Address,
    verifier: B256,
    pqz_verifier_epoch: u32,
    op: OpJson,
    statement: Bytes,
    proof: Bytes,
    #[serde(deserialize_with = "decimal")]
    verdict_valid_until: u64,
    #[serde(deserialize_with = "decimal")]
    expires_at: u64,
    subject: B256,
    pqz_auth: Option<UASig>,
    pool_auth: Option<UASig>,
    request_sig: Option<UASig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct OpJson {
    entry: String,
    args: Value,
    binding: Option<B256>,
    #[serde(default, deserialize_with = "some_decimal")]
    amount: Option<U256>,
    recipient: Option<B256>,
    unwrap: Option<Value>,
    // a payment's alone, all three (VS-0001)
    #[serde(rename = "auditorUA")]
    auditor_ua: Option<B256>,
    #[serde(default, deserialize_with = "some_decimal")]
    auditor_key_version: Option<u64>,
    auditor_check: Option<u8>,
}

/// The disclosure's `<Args>` (VS-0007).
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DiscloseJson {
    entry_ref: B256,
    #[serde(deserialize_with = "decimal")]
    leg: U256,
    #[serde(deserialize_with = "decimal")]
    amount: U256,
    kind: u8,
    #[serde(deserialize_with = "decimal")]
    key_version: u64,
    subject_role: u8,
    #[serde(deserialize_with = "decimal")]
    sender_counter: u64,
}

/// An integer of 64 bits or more outside `chainId`: a decimal string `0|[1-9][0-9]*`, never a number (VS-0007).
pub fn decimal<'d, T: std::str::FromStr, D: serde::Deserializer<'d>>(d: D) -> Result<T, D::Error> {
    let s = String::deserialize(d)?;
    let canonical =
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    let n = s.parse().ok().filter(|_| canonical);
    n.ok_or_else(|| D::Error::custom("not a decimal string"))
}

fn some_decimal<'d, T: std::str::FromStr, D: serde::Deserializer<'d>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    decimal(d).map(Some)
}

/// The integers of a debit's arguments of 64 bits and more: the kept route's structs, which these values are read into, take the
/// first as numbers and the second in any spelling.
const U64S: [&str; 8] = [
    "p",
    "keyVersion",
    "taxFloor",
    "taxCap",
    "minAmt",
    "feeFloor",
    "kemVersionPayee",
    "kemVersionTax",
];
const U256S: [&str; 5] = [
    "validUntilBlock",
    "shieldIn",
    "decoyFee",
    // an unwrap's
    "amount",
    "minOut",
];

/// A struct of the kept route, its wide integers decimal strings.
fn numbers<T: DeserializeOwned>(args: &Value) -> Result<T, Refusal> {
    let mut args = args.clone();
    let of = args.as_object_mut().ok_or_else(|| bad("op.args"))?;
    for (k, v) in of.iter_mut() {
        if U64S.contains(&&**k) {
            *v = decimal::<u64, _>(&*v)
                .map_err(|e| bad(format!("{k}: {e}")))?
                .into();
        } else if U256S.contains(&&**k) {
            decimal::<U256, _>(&*v).map_err(|e| bad(format!("{k}: {e}")))?;
        }
    }
    of_json(&args)
}

fn of_json<T: DeserializeOwned>(v: &Value) -> Result<T, Refusal> {
    T::deserialize(v).map_err(|e| bad(e.to_string()))
}

/// Exactly the parameters `names` of a view.
fn params<const N: usize>(args: &Value, names: [&str; N]) -> Result<[Value; N], Refusal> {
    let m = args.as_object().filter(|m| m.len() == N);
    let v = names.map(|n| m.and_then(|m| m.get(n)).cloned());
    if v.iter().any(Option::is_none) {
        return Err(bad(format!("op.args: not {}", names.join(", "))));
    }
    Ok(v.map(Option::unwrap_or_default))
}

fn from_json(v: &Value) -> Result<Request, Refusal> {
    let r: RequestJson = of_json(v)?;
    let op = op_json(r.op)?;
    let mut auths = [r.pqz_auth, r.pool_auth, r.request_sig];
    let (entry, auth) = (op.entry, auths[op.plan.auth()].take());
    let auth = auth.filter(|_| auths.iter().all(Option::is_none));
    let mut r = Request {
        v: r.v,
        chain_id: U256::from(r.chain_id),
        token: r.token,
        verifier: r.verifier,
        pqz_verifier_epoch: r.pqz_verifier_epoch,
        op,
        statement: r.statement,
        proof: r.proof,
        verdict_valid_until: r.verdict_valid_until,
        expires_at: r.expires_at,
        subject: r.subject,
        auth: signed(auth, entry)?,
        id: B256::ZERO,
    };
    r.id = r.compute_id();
    Ok(r)
}

/// Exactly the signature the entry names: another beside it, none, or an empty one is `BAD_REQUEST`.
fn signed(auth: Option<UASig>, entry: &str) -> Result<UASig, Refusal> {
    let auth = auth.filter(|s| !s.signature.is_empty() || !s.members.is_empty());
    auth.ok_or_else(|| bad(format!("not the one signature of {entry}")))
}

fn op_json(op: OpJson) -> Result<Operation, Refusal> {
    let entry = entry_of(&op.entry)?;
    let other = || bad(format!("op: not the fields of {entry}"));
    let a = &op.args;
    let named = match (op.auditor_ua, op.auditor_key_version, op.auditor_check) {
        (None, None, None) => None,
        (Some(ua), Some(key_version), Some(check)) => Some(auditor(ua, key_version, check)?),
        _ => return Err(other()),
    };
    let (mut subject_role, mut sender_counter) = (0, 0);
    let plan = match (entry, named, op.amount, op.recipient, op.unwrap) {
        (BURN, None, Some(m), Some(r), None) => Plan::Burn(numbers(a)?, m, r),
        (UNWRAP, None, None, None, Some(x)) => Plan::Unwrap(numbers(a)?, numbers(&x)?),
        (SECOND, None, None, None, None) => {
            let [t, c] = params(a, ["t", "a"])?;
            let c: PqzSecondAuditorArgs = of_json(&c)?;
            auditor(c.auditorUA, c.auditorKeyVersion, c.auditorCheck)?;
            Plan::TransferSecond(numbers(&t)?, c)
        }
        (TAX_SECOND, None, None, None, None) => {
            let [t, c] = params(a, ["t", "a"])?;
            let c: PqzTaxSecondAuditorArgs = of_json(&c)?;
            auditor(c.auditorUA, c.auditorKeyVersion, c.auditorCheck)?;
            Plan::TaxSecond(Box::new((numbers(&t)?, c)))
        }
        (BURN | UNWRAP | SECOND | TAX_SECOND, ..) => return Err(other()),
        (e, Some(n), None, None, None) if e.starts_with(SINGLE) => Plan::Single(numbers(a)?, n),
        (TAX, Some(n), None, None, None) => Plan::Tax(Box::new(numbers(a)?), n),
        (e, Some(n), None, None, None) if e.starts_with(MULTI) => Plan::Multi(numbers(a)?, n),
        (e, None, None, None, None) if e != TAX && !e.starts_with(MULTI) => match e {
            DISCLOSE | DISCLOSE_SECOND => {
                let d: DiscloseJson = of_json(a)?;
                (subject_role, sender_counter) = (d.subject_role, d.sender_counter);
                let of = [Plan::Disclose, Plan::DiscloseSecond][usize::from(e != DISCLOSE)];
                of(DisclosureArgs {
                    entry_ref: d.entry_ref,
                    leg: d.leg,
                    amount: d.amount,
                    kind: d.kind,
                    key_version: d.key_version,
                })
            }
            _ => Plan::Pool(pool_json(e, a)?),
        },
        _ => return Err(other()),
    };
    if op.binding.is_some() != plan.debit() {
        return Err(other());
    }
    Ok(Operation {
        entry,
        plan,
        binding: op.binding.unwrap_or_default(),
        subject_role,
        sender_counter,
    })
}

/// The auditor a payment names (VS-0003's Change of 2026-12-25): no state lifts a check above 2.
fn auditor(ua: B256, key_version: u64, check: u8) -> Result<NamedAuditor, Refusal> {
    if check > 2 {
        return Err(bad(format!("auditorCheck: {check} is no flag (0, 1 or 2)")));
    }
    Ok(NamedAuditor {
        ua,
        key_version,
        check,
    })
}

fn pool_json(entry: &str, a: &Value) -> Result<Pool, Refusal> {
    macro_rules! of {
        ($v:ident, $($name:literal),+) => {{
            let p = params(a, [$($name),+])?;
            let mut p = p.iter();
            Pool::$v(($(of_json({ let _ = $name; p.next().unwrap_or(&Value::Null) })?,)+))
        }};
    }
    Ok(match entry {
        HIDDEN => {
            let [t, c, d] = params(a, ["t", "commitment", "delivery"])?;
            Pool::Hidden((numbers(&t)?, of_json(&c)?, of_json(&d)?))
        }
        "mtxPoolDepositComplete" => of!(NoteIn, "n"),
        "mtxPoolWithdraw" => of!(Withdraw, "w"),
        "mtxPoolWithdrawStepA" => of!(StepA, "w"),
        "mtxPoolWithdrawHidden" => of!(WithdrawHidden, "w", "out"),
        "mtxPoolWithdrawStepB" => of!(StepB, "b", "out"),
        "mtxPoolRagequit" => of!(Ragequit, "r", "out"),
        "mtxPoolLink" => of!(Link, "l", "link"),
        "mtxPoolPayWithTax" => of!(PayWithTax, "b", "out"),
        "mtxPoolWithdrawHiddenSecondAuditor" => of!(WithdrawHiddenSecond, "w", "out", "a"),
        "mtxPoolWithdrawStepASecondAuditor" => of!(StepASecond, "w", "a"),
        "mtxPoolWithdrawStepBSecondAuditor" => of!(StepBSecond, "b", "out", "a"),
        "mtxPoolPayWithTaxSecondAuditor" => of!(PayWithTaxSecond, "b", "out"),
        e => return Err(refuse("UNKNOWN_ENTRY", e)),
    })
}

// ------------------------------------------------------------------ ABI

/// A component of an ABI tuple: its words, or a dynamic one's encoding without the offset to it.
enum Part {
    Static(Vec<u8>),
    Dynamic(Vec<u8>),
}

fn word(x: impl Into<u64>) -> Part {
    wide(U256::from(x.into()))
}

fn wide(x: U256) -> Part {
    Part::Static(x.to_be_bytes::<32>().to_vec())
}

fn fixed(x: B256) -> Part {
    Part::Static(x.to_vec())
}

/// A value's own encoding as a dynamic component.
fn dynamic(x: &impl SolValue) -> Part {
    Part::Dynamic(x.abi_encode()[32..].to_vec())
}

fn tuple(parts: &[Part]) -> Vec<u8> {
    let head: usize = parts
        .iter()
        .map(|p| if let Part::Static(w) = p { w.len() } else { 32 })
        .sum();
    let (mut out, mut tail) = (Vec::with_capacity(head), Vec::<u8>::new());
    for p in parts {
        match p {
            Part::Static(w) => out.extend(w),
            Part::Dynamic(x) => {
                out.extend(U256::from(head + tail.len()).to_be_bytes::<32>());
                tail.extend(x);
            }
        }
    }
    out.extend(tail);
    out
}

/// [`tuple`]'s inverse, no byte copied: `n` static words or, for 0, a dynamic component, which ends where the next one begins. A layout
/// out of order or out of bounds is `None`; what else is not canonical (a gap, a dirty word) the re-encoding finds.
fn split<const N: usize>(b: &[u8], layout: [usize; N]) -> Option<[&[u8]; N]> {
    let (mut out, mut at, mut dynamics) = ([&b[..0]; N], 0, vec![]);
    for (i, n) in layout.into_iter().enumerate() {
        out[i] = b.get(at..at + 32 * n.max(1))?;
        at += out[i].len();
        if n == 0 {
            dynamics.push((i, usize::try_from(U256::from_be_slice(out[i])).ok()?));
        }
    }
    for (k, (i, from)) in dynamics.iter().enumerate() {
        let to = dynamics.get(k + 1).map_or(b.len(), |next| next.1);
        out[*i] = b.get(*from..to)?;
    }
    Some(out)
}

fn int<T: TryFrom<U256>>(w: &[u8]) -> Option<T> {
    T::try_from(U256::from_be_slice(w)).ok()
}

/// A `bytes` or `string` component.
fn octets(b: &[u8]) -> Option<&[u8]> {
    let n: usize = int(b.get(..32)?)?;
    b.get(32..n.checked_add(32)?)
}

/// A dynamic struct or a tuple of parameters, whose decoder may allocate no more than the bytes it reads: an offset used twice makes no
/// copy of a large value a second time.
fn value<T: SolType>(b: &[u8]) -> Option<T::RustType>
where
    for<'d> T::Token<'d>: TokenSeq<'d>,
{
    T::abi_decode_sequence_with_config(b, AbiDecoderConfig::new().memory_limit(b.len())).ok()
}

/// VS-0007's `PqzVerifyRequestWire`, its `op` and three signatures dynamic.
const REQUEST: [usize; 14] = [1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0];

/// `op.entry` at `Op`'s fixed head first, then the whole object by that entry's type, then its own encoding again (VS-0007).
fn from_abi(b: &[u8]) -> Result<Request, Refusal> {
    let not = || bad("not the ABI encoding of a request");
    let [whole] = split(b, [0]).ok_or_else(not)?;
    let r = request_abi(whole)?;
    if r.abi() != b {
        return Err(bad("ABI bytes that are not their own encoding"));
    }
    Ok(r)
}

fn request_abi(b: &[u8]) -> Result<Request, Refusal> {
    let not = || bad("not the ABI encoding of a request");
    let [v, chain, token, verifier, epoch, op, st, proof, until, expires, subject, a, p, q] =
        split(b, REQUEST).ok_or_else(not)?;
    let head = octets(split(op, [0, 1]).ok_or_else(not)?[0]);
    let entry = head.and_then(|e| std::str::from_utf8(e).ok());
    let entry = entry_of(entry.ok_or_else(not)?)?;
    let op = op_abi(entry, op).ok_or_else(not)?;
    // a signature in another entry's slot is dropped here, so it does not survive the re-encoding
    let auth = value::<UASig>([a, p, q][op.plan.auth()]);
    let auth = signed(Some(auth.ok_or_else(not)?), entry)?;
    let read = || {
        let mut r = Request {
            v: int(v)?,
            chain_id: U256::from_be_slice(chain),
            token: Address::from_slice(&token[12..]),
            verifier: B256::from_slice(verifier),
            pqz_verifier_epoch: int(epoch)?,
            op,
            statement: Bytes::copy_from_slice(octets(st)?),
            proof: Bytes::copy_from_slice(octets(proof)?),
            verdict_valid_until: int(until)?,
            expires_at: int(expires)?,
            subject: B256::from_slice(subject),
            auth,
            id: B256::ZERO,
        };
        r.id = r.compute_id();
        Some(r)
    };
    read().ok_or_else(not)
}

/// `None`: no encoding of `Op` with this entry's arguments. A slot the entry does not name is dropped here, so a value in it does not
/// survive the re-encoding.
fn op_abi(entry: &'static str, b: &[u8]) -> Option<Operation> {
    // a struct whose every field is static stands in the head, without an offset
    let args = match entry {
        "mtxPoolDepositComplete" => 6,
        DISCLOSE | DISCLOSE_SECOND => 7,
        _ => 0,
    };
    let [_, a, binding, amount, recipient, unwrap] = split(b, [0, args, 1, 1, 1, 4])?;
    let payment = || {
        let [t, ua, version, check] = split(a, [0, 1, 1, 1])?;
        let n = auditor(B256::from_slice(ua), int(version)?, int(check)?);
        Some((t, n.ok()?))
    };
    let (mut subject_role, mut sender_counter) = (0, 0);
    let plan = match entry {
        BURN => Plan::Burn(
            value::<PqzBurnArgs>(a)?,
            U256::from_be_slice(amount),
            B256::from_slice(recipient),
        ),
        UNWRAP => Plan::Unwrap(value::<PqzBurnArgs>(a)?, value::<Unwrap>(unwrap)?),
        SECOND => {
            let (t, c) = value::<(PqzMultiArgs, PqzSecondAuditorArgs)>(a)?;
            auditor(c.auditorUA, c.auditorKeyVersion, c.auditorCheck).ok()?;
            Plan::TransferSecond(t, c)
        }
        TAX_SECOND => {
            let [t, c] = split(a, [0, 0])?;
            let c = value::<PqzTaxSecondAuditorArgs>(c)?;
            auditor(c.auditorUA, c.auditorKeyVersion, c.auditorCheck).ok()?;
            Plan::TaxSecond(Box::new((PqzPayWithTaxArgs::abi_decode(t)?, c)))
        }
        DISCLOSE | DISCLOSE_SECOND => {
            let [entry_ref, leg, amount, kind, version, role, counter] = split(a, [1; 7])?;
            (subject_role, sender_counter) = (int(role)?, int(counter)?);
            let of = [Plan::Disclose, Plan::DiscloseSecond][usize::from(entry != DISCLOSE)];
            of(DisclosureArgs {
                entry_ref: B256::from_slice(entry_ref),
                leg: U256::from_be_slice(leg),
                amount: U256::from_be_slice(amount),
                kind: int(kind)?,
                key_version: int(version)?,
            })
        }
        HIDDEN => Plan::Pool(Pool::Hidden(value::<(
            PqzTransferArgs,
            PqzPoolDigest,
            PqzPoolDelivery,
        )>(a)?)),
        "mtxPoolDepositComplete" => Plan::Pool(Pool::NoteIn(value::<(PqzPoolNoteIn,)>(a)?)),
        "mtxPoolWithdraw" => Plan::Pool(Pool::Withdraw(value::<(PqzPoolWithdraw,)>(a)?)),
        "mtxPoolWithdrawStepA" => Plan::Pool(Pool::StepA(value::<(PqzPoolWithdrawStepA,)>(a)?)),
        "mtxPoolWithdrawHidden" => Plan::Pool(Pool::WithdrawHidden(value::<(
            PqzPoolWithdrawHidden,
            PqzPoolOutput,
        )>(a)?)),
        "mtxPoolWithdrawStepB" => Plan::Pool(Pool::StepB(value::<(
            PqzPoolWithdrawStepB,
            PqzPoolOutput,
        )>(a)?)),
        "mtxPoolRagequit" => Plan::Pool(Pool::Ragequit(value::<(PqzPoolRagequit, PqzPoolOutput)>(
            a,
        )?)),
        "mtxPoolLink" => Plan::Pool(Pool::Link(value::<(PqzPoolLinkOpen, PqzPoolLink)>(a)?)),
        "mtxPoolPayWithTax" => Plan::Pool(Pool::PayWithTax(value::<(
            PqzPoolPayWithTax,
            PqzPoolTaxOutput,
        )>(a)?)),
        "mtxPoolWithdrawHiddenSecondAuditor" => {
            type Args = (
                PqzPoolWithdrawHidden,
                PqzPoolOutput,
                PqzPoolWithdrawHiddenSecondAuditorArgs,
            );
            Plan::Pool(Pool::WithdrawHiddenSecond(value::<Args>(a)?))
        }
        "mtxPoolWithdrawStepASecondAuditor" => {
            type Args = (PqzPoolWithdrawStepA, PqzPoolWithdrawStepASecondAuditorArgs);
            Plan::Pool(Pool::StepASecond(value::<Args>(a)?))
        }
        "mtxPoolWithdrawStepBSecondAuditor" => {
            type Args = (
                PqzPoolWithdrawStepB,
                PqzPoolOutput,
                PqzPoolWithdrawStepBSecondAuditorArgs,
            );
            Plan::Pool(Pool::StepBSecond(value::<Args>(a)?))
        }
        "mtxPoolPayWithTaxSecondAuditor" => {
            type Args = (
                PqzPoolPayWithTaxSecondAuditor,
                PqzPoolTaxSecondAuditorOutput,
            );
            Plan::Pool(Pool::PayWithTaxSecond(value::<Args>(a)?))
        }
        _ => {
            let (t, n) = payment()?;
            match entry {
                TAX => Plan::Tax(Box::new(PqzPayWithTaxArgs::abi_decode(t)?), n),
                e if e.starts_with(SINGLE) => Plan::Single(value::<PqzTransferArgs>(t)?, n),
                _ => Plan::Multi(value::<PqzMultiArgs>(t)?, n),
            }
        }
    };
    Some(Operation {
        entry,
        plan,
        binding: B256::from_slice(binding),
        subject_role,
        sender_counter,
    })
}

impl Operation {
    fn part(&self) -> Part {
        let named = |t: Part, n: &NamedAuditor| {
            Part::Dynamic(tuple(&[t, fixed(n.ua), word(n.key_version), word(n.check)]))
        };
        let (zero, none) = (U256::ZERO, B256::ZERO);
        let nothing = Part::Static(vec![0; 4 * 32]);
        let (args, amount, recipient, unwrap) = match &self.plan {
            Plan::Single(t, n) => (named(dynamic(t), n), zero, none, nothing),
            Plan::Multi(t, n) => (named(dynamic(t), n), zero, none, nothing),
            Plan::Tax(t, n) => (named(Part::Dynamic(t.abi_encode()), n), zero, none, nothing),
            Plan::Burn(b, amount, recipient) => (dynamic(b), *amount, *recipient, nothing),
            Plan::Unwrap(b, x) => (dynamic(b), zero, none, Part::Static(x.abi_encode())),
            Plan::TransferSecond(t, a) => {
                let args = tuple(&[dynamic(t), dynamic(a)]);
                (Part::Dynamic(args), zero, none, nothing)
            }
            Plan::TaxSecond(x) => {
                let args = tuple(&[Part::Dynamic(x.0.abi_encode()), dynamic(&x.1)]);
                (Part::Dynamic(args), zero, none, nothing)
            }
            Plan::Disclose(d) | Plan::DiscloseSecond(d) => {
                let words = [
                    fixed(d.entry_ref),
                    wide(d.leg),
                    wide(d.amount),
                    word(d.kind),
                    word(d.key_version),
                    word(self.subject_role),
                    word(self.sender_counter),
                ];
                (Part::Static(tuple(&words)), zero, none, nothing)
            }
            Plan::Pool(p @ Pool::NoteIn(_)) => (Part::Static(p.params()), zero, none, nothing),
            Plan::Pool(p) => (Part::Dynamic(p.params()), zero, none, nothing),
        };
        let binding = if self.plan.debit() {
            self.binding
        } else {
            none
        };
        Part::Dynamic(tuple(&[
            dynamic(&self.entry.to_owned()),
            args,
            fixed(binding),
            wide(amount),
            fixed(recipient),
            unwrap,
        ]))
    }
}

/// What a signer checks a proof against, by either route, and keeps of it.
pub(crate) struct Call<'a> {
    pub chain_id: U256,
    pub token: Address,
    pub op: &'a Operation,
    pub statement: &'a Bytes,
    pub proof: &'a Bytes,
}

impl Call<'_> {
    /// What a signer keeps of it once answered valid (VS-0027): `abi.encode(chainId, token, op, proof)`, `op` as the request has it. No
    /// party, authentication, id or time beside what the operation itself spells.
    pub fn kept(&self) -> Vec<u8> {
        tuple(&[
            wide(self.chain_id),
            fixed(self.token.into_word()),
            self.op.part(),
            dynamic(self.proof),
        ])
    }
}

impl Request {
    pub(crate) fn call(&self) -> Call<'_> {
        Call {
            chain_id: self.chain_id,
            token: self.token,
            op: &self.op,
            statement: &self.statement,
            proof: &self.proof,
        }
    }

    fn tuple(&self, auth: bool) -> Vec<u8> {
        let sig = |slot| {
            if auth && self.op.plan.auth() == slot {
                dynamic(&self.auth)
            } else {
                dynamic(&UASig::default())
            }
        };
        tuple(&[
            word(self.v),
            wide(self.chain_id),
            fixed(self.token.into_word()),
            fixed(self.verifier),
            word(self.pqz_verifier_epoch),
            self.op.part(),
            dynamic(&self.statement),
            dynamic(&self.proof),
            word(self.verdict_valid_until),
            word(self.expires_at),
            fixed(self.subject),
            sig(0),
            sig(1),
            sig(2),
        ])
    }

    /// `abi.encode(PqzVerifyRequestWire)`.
    pub fn abi(&self) -> Vec<u8> {
        tuple(&[Part::Dynamic(self.tuple(true))])
    }

    /// VS-0002's id: the hash of the same bytes, the authentication empty.
    fn compute_id(&self) -> B256 {
        keccak256(tuple(&[Part::Dynamic(self.tuple(false))]))
    }
}

// ------------------------------------------------------------------ a mailbox's request row

/// VS-0032's `signedForm`: decoded within the row's bounds and used by nobody here.
#[derive(Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedForm {
    envelope: Envelope,
    auth: UASig,
}

alloy::sol! {
    /// `MetaTxLib.UAEnvelope`.
    #[derive(Debug, Default, PartialEq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        bytes32 from;
        #[serde(deserialize_with = "decimal")]
        uint256 batch;
        #[serde(deserialize_with = "decimal")]
        uint256 nonce;
        #[serde(deserialize_with = "decimal")]
        uint256 validUntil;
        uint32 mode;
        address relayer;
        #[serde(deserialize_with = "decimal")]
        uint256 fee;
        address feeRecipient;
    }

    struct RefusalWire { string error; string code; string detail; }
    struct ResultWire {
        uint8 v; bytes32 requestId; bytes32 writer; uint8 outcome; PqzVerdict pqzVerdict; UASig pqzVerdictSig; MemberSig part;
        RefusalWire refusal;
    }
    /// Of a token whose transactions may carry the proof's hash alone (VS-0081).
    struct HeldResultWire {
        uint8 v; bytes32 requestId; bytes32 writer; uint8 outcome; PqzVerdict pqzVerdict; UASig pqzVerdictSig; MemberSig part;
        RefusalWire refusal; bool kept; string keptReason;
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RowJson {
    v: u8,
    verifier: B256,
    #[serde(deserialize_with = "decimal")]
    expires_at: u64,
    request: Value,
    signed_form: Option<SignedForm>,
}

/// The ABI form of a request row: its three head words, the request with its signature, the signed form (all zero without one).
pub(crate) fn row_abi(head: Vec<u8>, r: &Request, form: &SignedForm) -> Vec<u8> {
    let form = tuple(&[
        Part::Static(form.envelope.abi_encode()),
        dynamic(&form.auth),
    ]);
    tuple(&[Part::Dynamic(tuple(&[
        Part::Static(head),
        Part::Dynamic(r.tuple(true)),
        Part::Dynamic(form),
    ]))])
}

/// A mailbox's request row (VS-0032) as its request; `None`: a row a reader skips, for whatever reason (VS-0018 step 1).
pub fn read_row(row: &[u8], encoding: Encoding, sig_max: usize) -> Option<Request> {
    if row.len() > row_limit(encoding, sig_max) {
        return None;
    }
    let (v, verifier, expires_at, r, form) = match encoding {
        Encoding::Json => {
            let j: RowJson = of_json(&tree(row, DEPTH + 1).ok()?).ok()?;
            let r = from_json(&j.request).ok()?;
            (j.v, j.verifier, j.expires_at, r, j.signed_form)
        }
        Encoding::Abi => {
            let [whole] = split(row, [0])?;
            let [v, verifier, expires, r, f] = split(whole, [1, 1, 1, 0, 0])?;
            let [e, s] = split(f, [8, 0])?;
            let form = SignedForm {
                envelope: value::<Envelope>(e)?,
                auth: value::<UASig>(s)?,
            };
            let r = request_abi(r).ok()?;
            if row_abi([v, verifier, expires].concat(), &r, &form) != row {
                return None;
            }
            let form = (form != SignedForm::default()).then_some(form);
            (int(v)?, B256::from_slice(verifier), int(expires)?, r, form)
        }
    };
    let signed = r.op.plan.debit() && !r.op.binding.is_zero();
    let mut sigs = std::iter::once(&r.auth).chain(form.iter().map(|f| &f.auth));
    let ok = v == 1
        && (verifier, expires_at) == (r.verifier, r.expires_at)
        && (form.is_none() || signed)
        && sigs.all(|s| bounded(s, sig_max));
    ok.then_some(r)
}

// ------------------------------------------------------------------ a result

/// Whether the proof behind a verdict is kept (VS-0081), or why not: said where the token's transactions may carry the hash alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    Yes,
    No(&'static str),
}

impl Held {
    /// No room is left for it.
    pub const FULL: Self = Self::No("PROOF_STORE_FULL");
    /// The signer keeps none, or never one of this entry: a disclosure's.
    pub const OFF: Self = Self::No("PROOFS_NOT_KEPT");

    fn json(self) -> String {
        match self {
            Self::Yes => r#""kept": true"#.into(),
            Self::No(why) => format!(r#""kept": false, "keptReason": "{why}""#),
        }
    }
}

/// The answer to a proof handed over again.
pub(crate) fn held_json(h: Held) -> String {
    format!("{{{}}}", h.json())
}

/// VS-0010's outcomes.
#[derive(Clone, Debug)]
pub enum Outcome {
    Verdict {
        verdict: PqzVerdict,
        key_data: Bytes,
        signature: Bytes,
        /// `None`: the chain carries the token's proofs, and the result says nothing of it
        held: Option<Held>,
    },
    Part {
        verdict: PqzVerdict,
        index: u16,
        sig: Bytes,
        held: Option<Held>,
    },
    Refusal {
        code: String,
        detail: String,
    },
}

impl Outcome {
    /// A refusal as a result states it: `detail` at most 300 characters, and none that holds a URL.
    pub fn refusal(code: &str, detail: &str) -> Self {
        Outcome::Refusal {
            code: code.into(),
            detail: stated(detail),
        }
    }

    pub(crate) fn held(&self) -> Option<Held> {
        match self {
            Outcome::Verdict { held, .. } | Outcome::Part { held, .. } => *held,
            Outcome::Refusal { .. } => None,
        }
    }
}

fn stated(detail: &str) -> String {
    let detail = if detail.contains("://") { "" } else { detail };
    detail.chars().take(300).collect()
}

/// A refusal's JSON, in a result and as the error body of a request refused before its record (VS-0020).
fn refusal_json(code: &str, detail: &str) -> String {
    let detail = Value::from(detail);
    format!(r#"{{"error": "{code}", "code": "{code}", "detail": {detail}}}"#)
}

/// The error body of `code`, its detail bounded as a result's.
pub fn error_body(code: &str, detail: &str) -> String {
    refusal_json(code, &stated(detail))
}

fn verdict_json(v: &PqzVerdict) -> String {
    format!(
        r#"{{"token": "{:#x}", "chainId": {}, "proofSystemId": "{}", "statementHash": "{}", "proofHash": "{}", "pqzVerifierEpoch": {}, "validUntil": "{}"}}"#,
        v.token,
        v.chainId,
        v.proofSystemId,
        v.statementHash,
        v.proofHash,
        v.pqzVerifierEpoch,
        v.validUntil
    )
}

/// The result in VS-0010's fixed JSON form.
pub fn result_json(id: B256, writer: B256, o: &Outcome) -> String {
    let (name, rest) = match o {
        Outcome::Verdict {
            verdict,
            key_data,
            signature,
            ..
        } => {
            let sig = format!(
                r#"{{"keyData": "{key_data}", "signature": "{signature}", "members": []}}"#
            );
            let v = verdict_json(verdict);
            (
                "verdict",
                format!(r#""pqzVerdict": {v}, "pqzVerdictSig": {sig}"#),
            )
        }
        Outcome::Part {
            verdict,
            index,
            sig,
            ..
        } => {
            let part = format!(r#"{{"index": {index}, "members": [], "sig": "{sig}"}}"#);
            (
                "part",
                format!(r#""pqzVerdict": {}, "part": {part}"#, verdict_json(verdict)),
            )
        }
        Outcome::Refusal { code, detail } => {
            let r = refusal_json(code, detail);
            ("refusal", format!(r#""refusal": {r}"#))
        }
    };
    let rest = match o.held() {
        Some(h) => format!("{rest}, {}", h.json()),
        None => rest,
    };
    format!(r#"{{"v": 1, "requestId": "{id}", "writer": "{writer}", "outcome": "{name}", {rest}}}"#)
}

/// The same result as `abi.encode(PqzVerifyResultWire)`: a field the outcome does not name is zero or empty. One that says whether the
/// proof is kept is the longer struct, with the two fields of it at its end.
pub fn result_abi(id: B256, writer: B256, o: &Outcome) -> Vec<u8> {
    let mut w = ResultWire {
        v: 1,
        requestId: id,
        writer,
        pqzVerdict: PqzVerdict::default(),
        pqzVerdictSig: UASig::default(),
        part: MemberSig::default(),
        outcome: 0,
        refusal: RefusalWire {
            error: String::new(),
            code: String::new(),
            detail: String::new(),
        },
    };
    match o {
        Outcome::Verdict {
            verdict,
            key_data,
            signature,
            ..
        } => {
            (w.outcome, w.pqzVerdict) = (1, verdict.clone());
            (w.pqzVerdictSig.keyData, w.pqzVerdictSig.signature) =
                (key_data.clone(), signature.clone());
        }
        Outcome::Part {
            verdict,
            index,
            sig,
            ..
        } => {
            (w.outcome, w.pqzVerdict) = (2, verdict.clone());
            (w.part.index, w.part.sig) = (*index, sig.clone());
        }
        Outcome::Refusal { code, detail } => {
            w.outcome = 3;
            w.refusal = RefusalWire {
                error: code.clone(),
                code: code.clone(),
                detail: detail.clone(),
            };
        }
    }
    let Some(h) = o.held() else {
        return w.abi_encode();
    };
    HeldResultWire {
        v: w.v,
        requestId: w.requestId,
        writer: w.writer,
        outcome: w.outcome,
        pqzVerdict: w.pqzVerdict,
        pqzVerdictSig: w.pqzVerdictSig,
        part: w.part,
        refusal: w.refusal,
        kept: h == Held::Yes,
        keptReason: match h {
            Held::Yes => String::new(),
            Held::No(why) => why.into(),
        },
    }
    .abi_encode()
}

const LEAN: &[&str] = &["/v1/pqz-verify"];
const OLD: &[&str] = &["/v1/pqz-verdict"];
const BOTH: &[&str] = &["/v1/pqz-verify", "/v1/pqz-verdict"];
/// The route of the kept proofs (VS-0081), which takes one handed over again and answers one kept; with the routes before it.
const KEPT: &[&str] = &["/v1/pqz-kept-proof"];
const OLD_KEPT: &[&str] = &["/v1/pqz-verdict", "/v1/pqz-kept-proof"];
const ALL: &[&str] = &["/v1/pqz-verify", "/v1/pqz-verdict", "/v1/pqz-kept-proof"];

/// VS-0034's row of the result `result`, bytes as its record keeps them, in the record's encoding.
pub fn result_row(e: Encoding, id: B256, writer: B256, expires_at: u64, result: &[u8]) -> Vec<u8> {
    match e {
        Encoding::Json => {
            let head = format!(
                r#"{{"v": 1, "requestId": "{id}", "writer": "{writer}", "expiresAt": "{expires_at}", "result": "#
            );
            [head.as_bytes(), result, b"}"].concat()
        }
        Encoding::Abi => {
            let n = |n: u64| B256::from(U256::from(n));
            tuple(&[Part::Dynamic(tuple(&[
                Part::Static([n(1), id, writer, n(expires_at)].concat()),
                // a result alone stands behind an offset word
                Part::Dynamic(result.get(32..).unwrap_or_default().to_vec()),
            ]))])
        }
    }
}

/// VS-0018's codes with the status and the routes that write each as an error body (VS-0020's last paragraph). A code of steps 5 to 9
/// ends in a record: `/v1/pqz-verify` answers it inside a `200` result, the old route alone as an error body. 404: an id the signer
/// does not hold. The two of a second auditor are in no error body: the lean route ends them in a record, and the old one has no such
/// entry.
pub const CODES: [(&str, u16, &[&str]); 47] = [
    ("AUDITOR_KEY_MOVED", 422, OLD),
    ("AUDITOR_REFUSED", 422, OLD),
    ("BAD_REQUEST", 400, ALL),
    ("BODY_TIMEOUT", 408, ALL),
    ("BODY_TOO_LARGE", 413, ALL),
    ("BUSY", 503, ALL),
    ("CHAIN_MISMATCH", 422, ALL),
    ("FOREIGN_CHAIN_UID", 422, ALL),
    ("FOREIGN_REGISTRY", 422, ALL),
    ("HAND_OVER_LIMITED", 429, KEPT),
    ("JSON_TOO_DEEP", 400, ALL),
    ("KEY_MISMATCH", 422, OLD),
    ("KEY_NOT_STORED", 422, OLD),
    ("KEY_OWNED_ELSEWHERE", 422, OLD),
    ("KEY_RECORD_FULL", 503, OLD),
    ("KEY_SINK_MISMATCH", 422, OLD),
    ("NOT_A_TOKEN", 422, ALL),
    ("NOT_THIS_VERIFIER", 422, ALL),
    ("OP_NOT_SERVED", 422, ALL),
    ("POP_HASH", 422, OLD),
    ("POP_INVALID", 422, OLD),
    ("POP_NOT_STORED", 422, OLD),
    ("PROOF_NOT_LANDED", 422, KEPT),
    ("PROOF_ON_CHAIN", 422, KEPT),
    ("PROOF_SYSTEM", 422, ALL),
    ("PROOF_TOO_LARGE", 422, ALL),
    ("RATE_LIMITED", 429, ALL),
    ("REQUEST_EXPIRED", 422, BOTH),
    ("RESULT_TOO_LARGE", 422, OLD),
    ("RPC_NO_MAJORITY", 503, ALL),
    ("RPC_UNAVAILABLE", 503, ALL),
    ("SECOND_AUDITOR_KEY_MOVED", 422, &[]),
    ("SECOND_AUDITOR_REFUSED", 422, &[]),
    ("STATEMENT_BLOCK", 422, KEPT),
    ("STATEMENT_LENGTH", 422, ALL),
    ("STATEMENT_MISMATCH", 422, OLD_KEPT),
    ("STATEMENT_PROOF_SYSTEM", 422, ALL),
    ("STATEMENT_VIEW_REVERTED", 422, OLD_KEPT),
    ("SUBJECT_MISMATCH", 422, BOTH),
    ("SUBJECT_SIG_INVALID", 422, BOTH),
    ("UNKNOWN_ENTRY", 400, ALL),
    ("UNKNOWN_KEPT_PROOF", 404, KEPT),
    ("UNKNOWN_RELEASE", 422, ALL),
    ("UNKNOWN_REQUEST", 404, LEAN),
    ("VALID_UNTIL_RANGE", 422, BOTH),
    ("VERDICT_ZERO", 422, OLD_KEPT),
    ("VERIFIER_FAULT", 503, ALL),
];

/// A pending record's answer, whatever the request's encoding.
pub fn pending() -> Value {
    json!({"status": "pending"})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors(f: &str) -> Value {
        serde_json::from_str(f).unwrap()
    }
    /// clientkeys' known answers, one row per payment op.
    fn payments() -> Vec<Value> {
        let f = vectors(include_str!(
            "../../smartcontracts/vectors/pqz/verify_request.json"
        ));
        let l = f["payments"].as_array().unwrap().clone();
        let ops = l.iter().map(|r| r["op"].as_u64().unwrap());
        assert_eq!(ops.collect::<Vec<_>>(), [1, 7, 16]);
        l
    }
    /// clientkeys' request of every entry, and an `msig`'s.
    fn entries() -> Vec<Value> {
        let f = vectors(include_str!(
            "../../smartcontracts/vectors/pqz-pool/n2304-kmax4096/typed-signer.json"
        ));
        f["verifyWire"].as_array().unwrap().clone()
    }

    /// Another implementation's bytes and ids, through both decoders and within VS-0005's maxima.
    #[test]
    fn request_ids_of_verify_wire_rows() {
        for r in payments() {
            let q = from_json(&r["request"]).unwrap();
            assert_eq!(json!(q.id), r["requestId"], "op {}", r["op"]);
            assert_eq!(json!(Bytes::from(q.abi())), r["abi"], "op {}", r["op"]);
        }
        let mut seen = vec![];
        for r in entries() {
            let q = from_json(&r["request"]).unwrap();
            let abi = q.abi();
            assert_eq!(json!(q.id), r["requestId"], "{}", r["name"]);
            assert_eq!(json!(abi.len()), r["abiBytes"], "{}", r["name"]);
            assert_eq!(json!(keccak256(&abi)), r["abiKeccak256"], "{}", r["name"]);
            let back = from_abi(&abi).unwrap();
            assert_eq!((back.id, back.op.entry), (q.id, q.op.entry));
            read(&abi, Encoding::Abi, SIG_MAX_LEAST).unwrap();
            seen.push(q.op.entry);
        }
        seen.sort();
        seen.dedup();
        // the seven of a second auditor: `tests/lean_second_auditor.rs`
        let built = ENTRIES.iter().filter(|e| !e.ends_with("SecondAuditor"));
        assert_eq!((entries().len(), seen.len()), (18, built.count()));
    }

    fn auditor() -> [(&'static str, Value); 3] {
        let ua = json!(B256::repeat_byte(0x5a));
        [
            ("auditorUA", ua),
            ("auditorKeyVersion", json!("3")),
            ("auditorCheck", json!(1)),
        ]
    }

    #[test]
    fn request_id_moves_with_each_auditor_field() {
        // two values beside the row's own: a word left out or pinned gives one id for both
        let others = [json!(B256::repeat_byte(0x6b)), json!("4"), json!(2)];
        for r in payments() {
            for ((k, v), other) in auditor().into_iter().zip(&others) {
                let mut x = r["request"].clone();
                x["op"][k] = other.clone();
                let two = from_json(&x).unwrap();
                x["op"][k] = v;
                let q = from_json(&x).unwrap();
                assert_ne!(q.id, two.id, "op {}: {k}", r["op"]);
                assert_ne!(q.abi(), two.abi(), "op {}: {k}", r["op"]);
                assert_ne!(json!(q.id), r["requestId"], "op {}: {k}", r["op"]);
            }
        }
    }

    #[test]
    fn payment_without_an_auditor_field_is_bad_request() {
        for r in payments() {
            for (k, _) in auditor() {
                let mut x = r["request"].clone();
                x["op"].as_object_mut().unwrap().remove(k).unwrap();
                assert!(from_json(&x).is_err(), "op {}: {k}", r["op"]);
            }
            // a check above 2, and an integer of 64 bits or more as a number
            for (at, v) in [
                ("/op/auditorCheck", json!(3)),
                ("/op/auditorKeyVersion", json!(3)),
                ("/op/args/keyVersion", json!(3)),
                ("/op/args/shieldIn", json!(3)),
            ] {
                let mut x = r["request"].clone();
                *x.pointer_mut(at).unwrap() = v;
                assert!(from_json(&x).is_err(), "op {}: {at}", r["op"]);
            }
        }
    }

    /// A field or an authentication beside the entry's own is refused, never dropped.
    #[test]
    fn payment_with_another_field_or_signature_is_bad_request() {
        for r in payments() {
            let word = json!(B256::repeat_byte(7));
            let sig = r["request"]["pqzAuth"].clone();
            type Change<'a> = &'a dyn Fn(&mut Value);
            let changes: [(&str, Change); 8] = [
                ("amount", &|x| x["op"]["amount"] = "1".into()),
                ("recipient", &|x| x["op"]["recipient"] = word.clone()),
                ("unwrap", &|x| x["op"]["unwrap"] = json!({})),
                ("no binding", &|x| {
                    drop(x["op"].as_object_mut().unwrap().remove("binding"))
                }),
                ("no signature", &|x| {
                    drop(x.as_object_mut().unwrap().remove("pqzAuth"))
                }),
                ("an empty one", &|x| x["pqzAuth"]["signature"] = "0x".into()),
                ("another's", &|x| {
                    x["requestSig"] = sig.clone();
                    x.as_object_mut().unwrap().remove("pqzAuth");
                }),
                ("two", &|x| x["poolAuth"] = sig.clone()),
            ];
            for (what, change) in changes {
                let mut x = r["request"].clone();
                assert!(from_json(&x).is_ok());
                change(&mut x);
                assert!(from_json(&x).is_err(), "op {}: {what}", r["op"]);
            }
        }
    }

    #[test]
    fn auditor_field_on_another_entry_is_bad_request() {
        let mut others = 0;
        for r in entries() {
            let q = &r["request"];
            if q["op"].get("auditorUA").is_some() {
                continue;
            }
            others += 1;
            for (k, v) in auditor() {
                let mut x = q.clone();
                x["op"][k] = v;
                assert!(from_json(&x).is_err(), "{}: {k}", r["name"]);
            }
            // all three, a payment's whole auditor
            let mut x = q.clone();
            for (k, v) in auditor() {
                x["op"][k] = v;
            }
            assert!(from_json(&x).is_err(), "{}", r["name"]);
        }
        assert_eq!(others, 13);
    }
}
