// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The verifier request of an `OFFCHAIN` token and the assembly of a verdict (pqz-pool L3 Task 21; PQP-0113, PQP-0104, PQP-0099,
//! VS-0002, VS-0003, VS-0007). A `PqzVerifyRequest` admits a request to a verifier and authorizes nothing on chain; it is signed
//! under its own purpose by [`sign_verify_request`] alone, for the entries `requestSig` authenticates. A debit, the pool's step 1 and
//! a ragequit carry the operation's own `pqzAuth` or `poolAuth`: they have a `requestId` and an ABI form here, and nothing to sign
//! (`Argument`). The subjects:
//!
//! ```text
//! step 2                       poolNoteIn    the deposit record's depositor
//! withdraws, step A, step B,   poolNoteOut   the struct's relayer (an EOA as its native id), or the recipient: the struct's, or the
//!   the link                                 one read from the step-A record or the nullifier record; never the note's owner
//! a disclosure of a payout     disclose      the leg-0 receiver read from the blob, or the auditor of its epoch where the blob has
//!                                            the copies; its role fits its kind
//! ```
//!
//! A payout with the payer's second auditor C (SAU-0073) has its own entry in the same class and the same subjects; its later step names
//! C by the record of the step A made with one. Of its disclosure C itself is a subject too, in role 4.
//!
//! Before the signature: the proof's length (nothing hashed before), `requestId` and both hashes computed here, the verifier, its epoch
//! and the two times against the caller's reads, the statement rebuilt from the entry's struct by the prover's own builders and
//! byte-equal, the subject, the terms shown, the proof verified here; a single key's step 2 is rebuilt from its seed too, its leaf and
//! all. A second member of an `msig` holds another seed and cannot: its leaf is bound by the record's commitment, which the statement
//! holds, and the proof. A verifier that could not run is this process's fault, never a refusal of the request. Whether an endpoint
//! lied is not seen here (ARCH-POS-0015 is the caller's statement). UNAUDITED.
use super::derive::Elem;
use super::exit::{link_hash, link_statement, LinkParts};
use super::keys::PqzPoolSpend;
use super::link::PqzPoolLinkAuditor;
use super::request::{agreed, instance, key_on_record, PqzPoolToken};
use super::tax::PqzPoolTaxReaders;
use super::typed::{digest_elem, word, PqzPoolDomain, PqzPoolSignature, PqzPoolSigner};
use super::verify::{self, disclosed};
use super::withdraw::{
    lanes, number, opening_fields, openings_hash, payout_psid, readers, registered,
    step_b_statement, with_words, withdraw_statement, Hash, PaidCt, PqzPoolReaderKey, PqzPoolRules,
    PqzPoolSecondAuditor,
};
use super::PqzPoolCompleteArgs;
use crate::facade::pqz::{
    pool_slot, PaidLeg, PqzHolderKey, SecondAt, SinkCredit, TokenModes, POOL_LINKS, POOL_SPENDS,
    POOL_STEP_A, POOL_STEP_A_SECOND,
};
use crate::facade::pqz_pack::unpack;
use crate::ua_portable::{
    abi_bytes, msig_prefix, version_tag, Accepted, MemberSig, Members, MsigAt, UASig,
};
use crate::wallet::entries::{abi_call, abi_encode, abi_fields, spelled};
use crate::wallet::{
    encode_atom, from_hex, pqz_verdict_typed_data, pqz_verify_request_typed_data, to_hex, Error,
    Result, TypedData,
};
use crate::Domain;
use pqz_ffi::stmt::{max_proof, u64_word, MAX_INPUT};
use serde_json::{json, Map, Value};
use std::borrow::Cow;
use std::sync::OnceLock;

type Word = [u8; 32];

/// VS-0003's class of an entry `requestSig` authenticates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqzPoolVerifyClass {
    /// `poolNoteIn`
    NoteIn,
    /// `poolNoteOut`
    NoteOut,
    /// `disclose`
    Disclose,
}

/// What authenticates an entry's request (VS-0003).
#[derive(Clone, Copy)]
enum Auth {
    /// the operation's own `pqzAuth`: a debit or the pool's step 1
    Pqz,
    /// the operation's own `poolAuth`: a ragequit
    Pool,
    /// a `PqzVerifyRequest`, made here: its class and the entry's op byte (a disclosure's follows its kind)
    Request(PqzPoolVerifyClass, u8),
}
impl Auth {
    fn field(self) -> &'static str {
        match self {
            Auth::Pqz => "pqzAuth",
            Auth::Pool => "poolAuth",
            Auth::Request(..) => "requestSig",
        }
    }
}

/// One row of VS-0003's map.
struct Entry {
    name: &'static str,
    auth: Auth,
    /// Its `<Args>` (VS-0007; `wallet::entries`): a pool entry's or a payment's statement view's parameters without
    /// `binding`, a burn's argument struct.
    args: &'static str,
    /// The fields of `op` it names beside `entry` and `args`; any other is refused, and zero in the ABI form (VS-0001).
    named: &'static [&'static str],
}
const fn e(
    name: &'static str,
    auth: Auth,
    args: &'static str,
    named: &'static [&'static str],
) -> Entry {
    Entry {
        name,
        auth,
        args,
        named,
    }
}
const BINDING: &[&str] = &["binding"];
/// The auditor a payment names: `op`'s own fields in JSON, `<Args>`' last three in ABI, so in `requestId` (VS-0007's Change of
/// 2026-12-26).
const AUDITOR: [&str; 3] = ["auditorUA", "auditorKeyVersion", "auditorCheck"];
/// What a burn names in `op` beside its struct, by type.
const BURN: [(&str, &str); 3] = [
    ("uint256", "amount"),
    ("bytes32", "recipient"),
    ("PqzVerifyUnwrap", "unwrap"),
];
const PAYMENT: &[&str] = &["binding", AUDITOR[0], AUDITOR[1], AUDITOR[2]];
const fn out(op: u8) -> Auth {
    Auth::Request(PqzPoolVerifyClass::NoteOut, op)
}
#[rustfmt::skip]
static MAP: [Entry; 24] = [
    e("mtxConfidentialTransferSingle", Auth::Pqz, "PqzVerifySingle", PAYMENT),
    e("mtxConfidentialTransferSingleCompact", Auth::Pqz, "PqzVerifySingle", PAYMENT),
    e("mtxConfidentialTransfer", Auth::Pqz, "PqzVerifyMulti", PAYMENT),
    e("mtxConfidentialTransferCompact", Auth::Pqz, "PqzVerifyMulti", PAYMENT),
    e("mtxConfidentialPayWithTax", Auth::Pqz, "PqzVerifyTax", PAYMENT),
    e("mtxUnshield", Auth::Pqz, "PqzBurnArgs", &["binding", "amount", "recipient"]),
    e("mtxUnshieldUnwrap", Auth::Pqz, "PqzBurnArgs", &["binding", "unwrap"]),
    e("mtxPoolDepositHidden", Auth::Pqz, "PqzVerifyDepositHidden", BINDING),
    e("mtxPoolRagequit", Auth::Pool, "PqzVerifyRagequit", &[]),
    e("mtxPoolDepositComplete", Auth::Request(PqzPoolVerifyClass::NoteIn, 8), "PqzVerifyNoteIn", &[]),
    e("mtxPoolWithdraw", out(9), "PqzVerifyWithdraw", &[]),
    e("mtxPoolWithdrawStepA", out(9), "PqzVerifyStepA", &[]),
    e("mtxPoolWithdrawHidden", out(10), "PqzVerifyHidden", &[]),
    e("mtxPoolWithdrawStepB", out(11), "PqzVerifyStepB", &[]),
    e("mtxPoolLink", out(14), "PqzVerifyLink", &[]),
    e("mtxPoolPayWithTax", out(17), "PqzVerifyPayWithTax", &[]),
    e("verifyTransferAmount", Auth::Request(PqzPoolVerifyClass::Disclose, 0), "PqzVerifyDisclose", &[]),
    // SAU-0073: with a second auditor
    e("mtxConfidentialTransferSecondAuditor", Auth::Pqz, "PqzVerifyTransferSecondAuditor", BINDING),
    e("mtxConfidentialPayWithTaxSecondAuditor", Auth::Pqz, "PqzVerifyTaxSecondAuditor", BINDING),
    e("mtxPoolWithdrawStepASecondAuditor", out(9), "PqzVerifyStepASecondAuditor", &[]),
    e("mtxPoolWithdrawStepBSecondAuditor", out(20), "PqzVerifyStepBSecondAuditor", &[]),
    e("mtxPoolWithdrawHiddenSecondAuditor", out(21), "PqzVerifyHiddenSecondAuditor", &[]),
    e("mtxPoolPayWithTaxSecondAuditor", out(22), "PqzVerifyPayWithTaxSecondAuditor", &[]),
    e(DISCLOSE_SECOND, Auth::Request(PqzPoolVerifyClass::Disclose, 0), "PqzVerifyDisclose", &[]),
];
/// The disclosure of an entry with a second auditor.
const DISCLOSE_SECOND: &str = "verifyTransferAmountSecondAuditor";
/// The entries whose operation can carry a verdict request, VS-0003's map's own.
pub fn pqz_request_entries() -> impl Iterator<Item = &'static str> {
    MAP.iter().map(|e| e.name)
}
/// Test-only: the names of the fields that every entry's request holds in its `op`, nested structs' own among them.
#[cfg(feature = "vectors")]
pub fn vectors_pqz_request_fields() -> Vec<(&'static str, Vec<&'static str>)> {
    let of = |e: &Entry| {
        let mut l = crate::wallet::entries::leaves(e.args);
        for n in e.named {
            match *n {
                "unwrap" => l.extend(crate::wallet::entries::leaves("PqzVerifyUnwrap")),
                n => l.push(n),
            }
        }
        (e.name, l)
    };
    MAP.iter().map(of).collect()
}
/// `PqzVerifyRequestWire`'s authentication fields, zeroed in `requestId`.
const AUTH: [&str; 3] = ["pqzAuth", "poolAuth", "requestSig"];
/// Its static fields in order, the three dynamic ones at `None`.
const FIELDS: [(&str, Option<&str>); 11] = [
    ("v", Some("uint8")),
    ("chainId", Some("uint256")),
    ("token", Some("address")),
    ("verifier", Some("bytes32")),
    ("pqzVerifierEpoch", Some("uint32")),
    ("op", None),
    ("statement", None),
    ("proof", None),
    ("verdictValidUntil", Some("uint64")),
    ("expiresAt", Some("uint64")),
    ("subject", Some("bytes32")),
];

/// A request's parts, its field names checked: every field but the authentication's, and no unknown one (VS-0001).
struct Parts<'a> {
    r: &'a Value,
    of: &'static Entry,
    op: &'a Map<String, Value>,
    args: &'a Value,
    stmt: Vec<u8>,
    proof: Vec<u8>,
}

/// The row of `op`'s entry, whose fields it names and no other.
fn entry_of(op: &Map<String, Value>) -> Result<&'static Entry> {
    let name = op.get("entry").and_then(Value::as_str);
    let of = MAP.iter().find(|m| Some(m.name) == name);
    let of = of.ok_or(Error::Argument)?;
    if op.len() != 2 + of.named.len() || of.named.iter().any(|n| !op.contains_key(*n)) {
        return Err(Error::Argument);
    }
    Ok(of)
}

/// `<Args>` of `op` by its named fields: `op.args`, or a payment's with the auditor it names. `Argument`: a check flag above 2, which
/// the service refuses.
fn view_args<'a>(of: &Entry, op: &'a Map<String, Value>) -> Result<Cow<'a, Value>> {
    let args = op.get("args").ok_or(Error::Argument)?;
    let checked = |v: &Value| {
        let flag = encode_atom("uint8", v.get(AUDITOR[2]))?;
        (flag <= u64_word(2)).then_some(()).ok_or(Error::Argument)
    };
    if of.named != PAYMENT {
        if matches!(of.auth, Auth::Pqz) && of.name.ends_with("SecondAuditor") {
            // it names the auditor in the struct of its second one
            checked(args.get("a").ok_or(Error::Argument)?)?;
        }
        return Ok(Cow::Borrowed(args));
    }
    let mut v = json!({"t": args});
    for k in AUDITOR {
        v[k] = op.get(k).ok_or(Error::Argument)?.clone();
    }
    checked(&v)?;
    Ok(Cow::Owned(v))
}

/// The parameters an entry and its statement view both begin with, by type and value: `args` ([`view_args`]) field by field, then what
/// a burn names beside its struct.
fn params<'a>(
    of: &Entry,
    op: &'a Map<String, Value>,
    args: &'a Value,
) -> Result<Vec<(String, &'a Value)>> {
    let mut out = vec![];
    match of.args {
        // a burn's view takes its struct alone; the rest is `op`'s
        "PqzBurnArgs" => out.push(("PqzBurnArgs".to_owned(), args)),
        t => {
            for (ty, name) in abi_fields(t)? {
                out.push((ty, args.get(&name).ok_or(Error::Argument)?));
            }
        }
    }
    for (ty, name) in BURN {
        out.extend(op.get(name).map(|v| (ty.to_owned(), v)));
    }
    Ok(out)
}

fn bytes(v: &Value, name: &str) -> Result<Vec<u8>> {
    let s = v.get(name).and_then(Value::as_str);
    s.and_then(from_hex).ok_or(Error::Argument)
}

impl<'a> Parts<'a> {
    fn of(r: &'a Value) -> Result<Parts<'a>> {
        let o = r.as_object().ok_or(Error::Argument)?;
        let known = |k: &str| AUTH.contains(&k) || FIELDS.iter().any(|f| f.0 == k);
        let op = r.get("op").and_then(Value::as_object);
        let op = op.ok_or(Error::Argument)?;
        let of = entry_of(op)?;
        // an atom left out would be encoded as 0
        let missing = FIELDS.iter().any(|f| r.get(f.0).is_none_or(Value::is_null));
        if missing
            || o.keys().any(|k| !known(k))
            || encode_atom("uint8", r.get("v"))? != u64_word(1)
        {
            return Err(Error::Argument);
        }
        Ok(Parts {
            r,
            of,
            op,
            args: op.get("args").ok_or(Error::Argument)?,
            stmt: bytes(r, "statement")?,
            proof: bytes(r, "proof")?,
        })
    }

    /// The class and the op byte of an entry `requestSig` authenticates; `Argument` for one with a signature of its own.
    fn class(&self) -> Result<(PqzPoolVerifyClass, u8)> {
        match self.of.auth {
            Auth::Request(c, op) => Ok((c, op)),
            Auth::Pqz | Auth::Pool => Err(Error::Argument),
        }
    }

    /// Whether the request is of the signed form: its proof is over an envelope, `op.binding` not 0.
    fn signed(&self) -> Result<bool> {
        match self.op.get("binding") {
            Some(b) => Ok(encode_atom("bytes32", Some(b))? != [0; 32]),
            None => Ok(false),
        }
    }

    /// VS-0002: `keccak256(abi.encode(PqzVerifyRequestWire))`, the three `UASig`s empty.
    fn id(&self) -> Result<Word> {
        Ok(crate::keccak256(&self.wire(None)?))
    }

    /// `abi.encode(PqzVerifyRequestWire)` (VS-0007), `sig` (a `UASig`'s tuple) in the entry's own authentication field.
    fn wire(&self, sig: Option<&[u8]>) -> Result<Vec<u8>> {
        let zero: Value = to_hex(&[0; 32]).into();
        let unwrap =
            json!({"underlying": to_hex(&[0; 20]), "recipient": zero, "amount": 0, "minOut": 0});
        // a field the entry does not name is not there (`of`)
        let named = |k: &str, or| self.op.get(k).unwrap_or(or);
        let args = view_args(self.of, self.op)?;
        let op = abi_encode(
            &[
                "string",
                self.of.args,
                "bytes32",
                "uint256",
                "bytes32",
                "PqzVerifyUnwrap",
            ],
            &[
                &self.of.name.into(),
                &args,
                named("binding", &zero),
                named("amount", &0.into()),
                named("recipient", &zero),
                named("unwrap", &unwrap),
            ],
        )?;
        let (mut stmt, mut proof) = (vec![], vec![]);
        abi_bytes(&mut stmt, &self.stmt);
        abi_bytes(&mut proof, &self.proof);
        let head = 32 * (FIELDS.len() + AUTH.len());
        let (mut out, mut tail) = (u64_word(32).to_vec(), vec![]);
        let mut dynamic = [op, stmt, proof].into_iter();
        for (name, ty) in FIELDS {
            match ty {
                Some(ty) => out.extend(encode_atom(ty, self.r.get(name))?),
                None => {
                    out.extend(u64_word((head + tail.len()) as u64));
                    tail.extend(dynamic.next().ok_or(Error::InternalFault)?);
                }
            }
        }
        let empty = empty_sig();
        for name in AUTH {
            out.extend(u64_word((head + tail.len()) as u64));
            let own = sig.filter(|_| name == self.of.auth.field());
            tail.extend(own.unwrap_or(&empty));
        }
        out.extend(tail);
        Ok(out)
    }

    /// The `PqzVerifyRequest` in the token's domain, which the request's own chain and token must be.
    fn typed_data(&self, d: &PqzPoolDomain, id: &Word) -> Result<TypedData> {
        let r = self.r;
        if encode_atom("uint256", r.get("chainId"))? != u64_word(d.chain_id)
            || encode_atom("address", r.get("token"))? != native(&d.contract)
        {
            return Err(Error::Argument);
        }
        let hash = |b: &[u8]| to_hex(&crate::keccak256(b));
        let m = json!({"requestId": to_hex(id), "statementHash": hash(&self.stmt), "proofHash": hash(&self.proof),
            "verifier": r.get("verifier"), "subject": r.get("subject"), "pqzVerifierEpoch": r.get("pqzVerifierEpoch"),
            "verdictValidUntil": r.get("verdictValidUntil"), "expiresAt": r.get("expiresAt")});
        pqz_verify_request_typed_data(&d.contract, d.chain_id, &d.chain_uid, &m)
    }
}

/// An empty `UASig`'s ABI tuple.
fn empty_sig() -> Vec<u8> {
    [96, 128, 160, 0, 0, 0].map(u64_word).concat()
}

/// An EVM address as its native id, and as an ABI word.
fn native(a: &[u8; 20]) -> Word {
    let mut w = [0; 32];
    w[12..].copy_from_slice(a);
    w
}

/// VS-0002's `requestId` of a request by its named fields (VS-0001's JSON), of every entry of VS-0003's map: every field bound but
/// its authentication, which may be there or not. `Argument` for an unknown field, one missing (a debit's `op.binding` among them,
/// 0 in a direct call), one its entry does not name, or an entry outside the map.
pub fn pqz_request_id(request: &Value) -> Result<[u8; 32]> {
    Parts::of(request)?.id()
}

/// `op` (a request's `{entry, args, …}`, each value in any form its type takes) as VS-0007's JSON writes it and the service alone
/// takes it: each value by its type in the entry's `<Args>`, an integer of more than 32 bits a canonical decimal string, a shorter one
/// a number. [`pqz_request_id`] is the same over both. `Argument` as there.
pub fn pqz_request_op(op: &Value) -> Result<Value> {
    op_spelled(op, 32)
}

/// [`pqz_request_op`] as the kept route `POST /v1/pqz-verdict` takes it (VS-0020): an integer of 64 bits a number too.
pub fn pqz_verdict_op(op: &Value) -> Result<Value> {
    op_spelled(op, 64)
}

fn op_spelled(op: &Value, bits: usize) -> Result<Value> {
    let op = op.as_object().ok_or(Error::Argument)?;
    let of = entry_of(op)?;
    let mut all = spelled(of.args, view_args(of, op)?.as_ref(), bits)?;
    let mut out = Map::new();
    if of.named == PAYMENT {
        // the auditor's three are the type's last and `op`'s own
        let o = all.as_object_mut().ok_or(Error::InternalFault)?;
        let t = o.remove("t").ok_or(Error::InternalFault)?;
        out.extend(std::mem::take(o));
        all = t;
    }
    out.insert("entry".into(), of.name.into());
    out.insert("args".into(), all);
    for (ty, name) in [("bytes32", "binding")].into_iter().chain(BURN) {
        if let Some(v) = op.get(name) {
            out.insert(name.into(), spelled(ty, v, bits)?);
        }
    }
    Ok(Value::Object(out))
}

/// VS-0007's binary form of a whole request, what an endpoint takes as `application/x-scaas-pqzv-abi`: [`pqz_request_id`]'s fields
/// and the entry's authentication (`pqzAuth` of a debit or step 1, `poolAuth` of a ragequit, `requestSig` of any other), a `UASig` by
/// its named fields. It encodes; it checks no signature. `Argument` as [`pqz_request_id`], and for that authentication missing, empty
/// or beside another, of more than 16 slots at a level or with a version tag over 8 bytes (VS-0005).
pub fn pqz_request_abi(request: &Value) -> Result<Vec<u8>> {
    Ok(whole(request)?.1)
}

/// VS-0032's row of a request in ABI (VS-0007's `RequestRowWire`), what a store takes as `application/x-scaas-pqzv-abi`: the JSON
/// row's named fields, `{v, verifier, expiresAt, request}` and, of an operation in the signed form alone, `signedForm`. `Argument` as
/// [`pqz_request_abi`], and for a copied field that is not the request's, a field beside these, a `signedForm` on an entry no
/// `pqzAuth` authenticates, on a request that is not of the signed form (`binding` 0) or with an empty signature.
pub fn pqz_request_row_abi(row: &Value) -> Result<Vec<u8>> {
    let o = row.as_object().ok_or(Error::Argument)?;
    let of = |k: &str| o.get(k).ok_or(Error::Argument);
    let r = of("request")?;
    let (p, request) = whole(r)?;
    let form = o.get("signedForm");
    let word = |k: &str, ty: &str| {
        let w = encode_atom(ty, Some(of(k)?))?;
        (w == encode_atom(ty, r.get(k))?)
            .then_some(w)
            .ok_or(Error::Argument)
    };
    let head = [
        word("v", "uint8")?,
        word("verifier", "bytes32")?,
        word("expiresAt", "uint64")?,
    ];
    if o.len() != 4 + usize::from(form.is_some()) {
        return Err(Error::Argument);
    }
    let form = match form {
        Some(f) if p.of.auth.field() == "pqzAuth" && p.signed()? => {
            let auth = f.get("auth").ok_or(Error::Argument)?;
            let sig = abi_encode(&["UASig"], &[auth])?;
            tags_fit(auth)?;
            if sig.get(32..) == Some(&empty_sig()[..]) {
                return Err(Error::Argument);
            }
            abi_encode(&["PqzRowSignedForm"], &[f])?
        }
        Some(_) => return Err(Error::Argument),
        // every word 0 but the offset of the empty signature
        None => [
            u64_word(32).to_vec(),
            vec![0; 8 * 32],
            u64_word(9 * 32).to_vec(),
            empty_sig(),
        ]
        .concat(),
    };
    // both tuples without the offset of a lone dynamic value
    let tuple = |b: &'_ [u8]| b.get(32..).map(<[u8]>::to_vec).ok_or(Error::InternalFault);
    let (request, form) = (tuple(&request)?, tuple(&form)?);
    let mut out = u64_word(32).to_vec();
    out.extend(head.concat());
    out.extend(u64_word(5 * 32));
    out.extend(u64_word((5 * 32 + request.len()) as u64));
    out.extend(request);
    out.extend(form);
    Ok(out)
}

/// The calldata of the token's statement view for `op` (a request's `{entry, args, …}`; VS-0003's map): the statement the token
/// builds from its state at the block the view is called at. It encodes. `Argument`: a field unknown or missing, an entry outside
/// VS-0003's map, and a disclosure, which has no view here.
pub fn pqz_statement_calldata(op: &Value) -> Result<Vec<u8>> {
    let op = op.as_object().ok_or(Error::Argument)?;
    let of = entry_of(op)?;
    let view = match (of.args, op.contains_key("unwrap")) {
        ("PqzVerifySingle", _) => "transferSingleStatement",
        ("PqzVerifyMulti", _) => "transferStatement",
        ("PqzBurnArgs", false) => "burnStatement",
        ("PqzBurnArgs", true) => "unshieldUnwrapStatement",
        ("PqzVerifyDepositHidden", _) => "poolDepositHiddenStatement",
        ("PqzVerifyRagequit", _) => "poolRagequitStatement",
        ("PqzVerifyTax", _) => "taxStatement",
        ("PqzVerifyNoteIn", _) => "poolNoteInStatement",
        ("PqzVerifyWithdraw", _) => "poolWithdrawStatement",
        ("PqzVerifyStepA", _) => "poolStepAStatement",
        ("PqzVerifyHidden", _) => "poolWithdrawHiddenStatement",
        ("PqzVerifyStepB", _) => "poolStepBStatement",
        ("PqzVerifyLink", _) => "poolLinkStatement",
        ("PqzVerifyPayWithTax", _) => "poolPayWithTaxStatement",
        ("PqzVerifyTransferSecondAuditor", _) => "transferSecondAuditorStatement",
        ("PqzVerifyTaxSecondAuditor", _) => "taxSecondAuditorStatement",
        ("PqzVerifyHiddenSecondAuditor", _) => "poolWithdrawHiddenSecondAuditorStatement",
        ("PqzVerifyStepASecondAuditor", _) => "poolStepASecondAuditorStatement",
        ("PqzVerifyStepBSecondAuditor", _) => "poolStepBSecondAuditorStatement",
        ("PqzVerifyPayWithTaxSecondAuditor", _) => "poolPayWithTaxSecondAuditorStatement",
        _ => return Err(Error::Argument),
    };
    let (args, empty) = (view_args(of, op)?, Value::from("0x"));
    let mut all = params(of, op, &args)?;
    if view == "transferSecondAuditorStatement" {
        // the one view that takes an `accHint`, empty as in the direct call
        all.push(("bytes".to_owned(), &empty));
    }
    all.extend(op.get("binding").map(|b| ("bytes32".to_owned(), b)));
    let (tys, vals): (Vec<&str>, Vec<&Value>) = all.iter().map(|(t, v)| (t.as_str(), *v)).unzip();
    abi_call(view, &tys, &vals)
}

/// The calldata of the direct form of `request`'s operation with the signed verdict `verdict` (`{pqzVerdict, sig}`; CTR-PQZ-0028): the
/// entry's own arguments, the proof, the operation's own authentication where it has one and an empty `accHint` beside a `pqzAuth`, the
/// verdict. It encodes; whether the verdict is the request's is the caller's check. `Argument` as [`pqz_request_abi`], and for a signed
/// form, whose proof is over its envelope (`binding` not 0), and a disclosure, which is no entry.
pub fn pqz_direct_calldata(request: &Value, verdict: &Value) -> Result<Vec<u8>> {
    let (p, _) = whole(request)?;
    if p.signed()? || p.of.args == "PqzVerifyDisclose" {
        return Err(Error::Argument);
    }
    let args = view_args(p.of, p.op)?;
    let empty: Value = "0x".into();
    let begin = params(p.of, p.op, &args)?;
    let mut call: Vec<(&str, &Value)> = begin.iter().map(|(ty, v)| (ty.as_str(), *v)).collect();
    let of = |k: &str| request.get(k).ok_or(Error::Argument);
    call.push(("bytes", of("proof")?));
    match p.of.auth {
        Auth::Pqz => call.extend([("UASig", of("pqzAuth")?), ("bytes", &empty)]),
        Auth::Pool => call.push(("UASig", of("poolAuth")?)),
        Auth::Request(..) => {}
    }
    call.push(("PqzSignedVerdict", verdict));
    let (tys, vals): (Vec<&str>, Vec<&Value>) = call.into_iter().unzip();
    abi_call(p.of.name, &tys, &vals)
}

/// VS-0005: what stands in the signature's place beside `members`, in `sig` (an encoded `UASig`) and in each of its slots, is a version
/// tag of at most 8 bytes (CTR-UA-0074); `Argument` otherwise.
fn tags_fit(sig: &Value) -> Result<()> {
    let list = |v: &'_ Value| v["members"].as_array().cloned().unwrap_or_default();
    let fits =
        |v: &Value, tag: &str| list(v).is_empty() || v[tag].as_str().is_some_and(|t| t.len() <= 18);
    let ok = fits(sig, "signature") && list(sig).iter().all(|m| fits(m, "sig"));
    ok.then_some(()).ok_or(Error::Argument)
}

/// A whole request's parts and its ABI form.
fn whole(request: &Value) -> Result<(Parts<'_>, Vec<u8>)> {
    let p = Parts::of(request)?;
    let own = p.of.auth.field();
    if AUTH.iter().any(|n| *n != own && request.get(*n).is_some()) {
        return Err(Error::Argument);
    }
    let auth = request.get(own).ok_or(Error::Argument)?;
    let sig = abi_encode(&["UASig"], &[auth])?;
    tags_fit(auth)?;
    // the tuple alone, without the offset of a lone dynamic value
    let sig = sig.get(32..).ok_or(Error::InternalFault)?;
    if sig == empty_sig() {
        return Err(Error::Argument);
    }
    let abi = p.wire(Some(sig))?;
    Ok((p, abi))
}

/// The `PqzVerifyRequest` of `request` sent as class `class` under `request_id`, for a reader of one (never signed from here).
/// `Argument` for an id its content does not recompute, a class that is not its entry's (an entry with a signature of its own has none),
/// another chain or token.
pub fn verify_request_typed_data(
    domain: &PqzPoolDomain,
    class: PqzPoolVerifyClass,
    request_id: &[u8; 32],
    request: &Value,
) -> Result<TypedData> {
    let p = Parts::of(request)?;
    let id = p.id()?;
    if id != *request_id || class != p.class()?.0 {
        return Err(Error::Argument);
    }
    p.typed_data(domain, &id)
}

/// The verifier asked, as the caller read it, and its operator's caps (VS-0004), with the caller's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolVerifier {
    pub ua: [u8; 32],
    pub epoch: u32,
    /// Unix seconds.
    pub now: u64,
    pub request_max_secs: u64,
    pub valid_max_secs: u64,
    /// The caller's statement that these reads and every record handed beside them met ARCH-POS-0015; without it `Argument`.
    pub reads_agreed: bool,
}

/// What the signer was shown (PQP-0114's verifier request row), compared whole: `PolicyRefused` on any difference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolVerifyShown<'a> {
    pub class: PqzPoolVerifyClass,
    pub entry: &'a str,
    pub token: [u8; 20],
    pub verifier: [u8; 32],
    pub epoch: u32,
    pub expires_at: u64,
    pub verdict_valid_until: u64,
    pub statement_hash: [u8; 32],
    pub proof_hash: [u8; 32],
    /// `poolNoteIn`: the deposit and its leaf.
    pub deposit: Option<(u64, Elem)>,
    /// Signed by a recipient: the request links it to the withdraw before that lands (§13).
    pub links_recipient: bool,
    /// `disclose`: the request carries the amount in clear to the verifier asked, its RPC nodes and a TLS terminator, and goes on
    /// no store (VS-0062).
    pub amount_in_clear: bool,
}

/// A record's first slot and its words from there, as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolRecordWords<const N: usize> {
    pub slot: [u8; 32],
    pub words: [[u8; 32]; N],
}

impl<const N: usize> PqzPoolRecordWords<N> {
    /// Its words, once `slot` is the record of `nf` in the pool's mapping `map`.
    fn of(&self, nf: &Elem, map: u64) -> Result<&[Word; N]> {
        let key: Vec<u8> = nf.iter().flat_map(|w| w.to_be_bytes()).collect();
        if self.slot != pool_slot(&crate::keccak256(&key), map) {
            return Err(Error::Argument);
        }
        Ok(&self.words)
    }
}

/// The depositor's own seed over its step 2: the note is rebuilt from it.
pub struct PqzPoolOwnNote<'a> {
    pub handle: &'a PqzPoolSpend,
    /// The depositor's PQZ key of the version step 1 debited.
    pub key: PqzHolderKey<'a>,
    /// The delivery record's `creatorMemo` of a deposit for another owner.
    pub creator_memo: Option<&'a [u8]>,
}

/// A pool payout as the pages give it, for a disclosure of its one leg. Public words.
pub struct PqzPoolPayoutWords<'a> {
    /// The token's `proofSystemId()`.
    pub psid: [u8; 32],
    pub registry: [u8; 20],
    /// `keccak256(abi.encode(nf))`, the slot of its nullifier record and the word there (`outBlob ‖ auditorEpoch ‖ w`).
    pub nullifier_key: [u8; 32],
    pub spend_slot: [u8; 32],
    pub spend_word: [u8; 32],
    /// The SSTORE2 code read at `outBlob`.
    pub code: &'a [u8],
    /// The token's slot 0, and the auditor of the payout's epoch at its slot (read only where the blob has its copies).
    pub auditor: PqzPoolLinkAuditor,
    /// The PQZ key the kind opens under: the receiver's, for `AUDITOR` the auditor's.
    pub key: PqzPoolReaderKey<'a>,
}

/// A pool payout with a second auditor as the pages give it, for a disclosure of one of its legs (SAU-0073). Public words.
pub struct PqzPoolSecondPayoutWords<'a> {
    pub at: SecondAt<'a>,
    pub registry: [u8; 20],
    /// The PQZ key the kind opens under: the leg's receiver's, for kind 2 the auditor's, for kind 3 C's.
    pub key: PqzPoolReaderKey<'a>,
}

/// The entry's operation as the chain and its readers' records state it: what the statement is rebuilt from beside the request.
// one borrowed view a call, never kept or listed
#[allow(clippy::large_enum_variant)]
pub enum PqzPoolVerifyOf<'a> {
    /// Step 2 of a hidden deposit: the token's `ragequitMode`, the deposit record's `depositor` and `commitment`, step 1's entry (as
    /// [`PqzPoolCompleteArgs::credit`]). `own`: needed from a single key; an `msig` member that did not build the deposit has none.
    NoteIn {
        creator: bool,
        depositor: [u8; 32],
        commitment: Elem,
        credit: &'a Value,
        own: Option<PqzPoolOwnNote<'a>>,
    },
    /// A public withdraw or a step A.
    Withdraw { rules: PqzPoolRules },
    /// The merged hidden withdraw. `second`: whom the struct names as the payer's second auditor, on the entry with one alone.
    Hidden {
        rules: PqzPoolRules,
        to: PqzPoolReaderKey<'a>,
        auditor: Option<PqzPoolReaderKey<'a>>,
        second: Option<PqzPoolReaderKey<'a>>,
    },
    /// Step B: the step-A record's four words.
    StepB {
        rules: PqzPoolRules,
        to: PqzPoolReaderKey<'a>,
        auditor: Option<PqzPoolReaderKey<'a>>,
        step_a: PqzPoolRecordWords<4>,
    },
    /// Step B of a step A made with a second auditor (op 20): that record's first six words, the last whom `second` is the key of.
    StepBSecondAuditor {
        rules: PqzPoolRules,
        to: PqzPoolReaderKey<'a>,
        auditor: Option<PqzPoolReaderKey<'a>>,
        second: PqzPoolReaderKey<'a>,
        step_a: PqzPoolRecordWords<6>,
    },
    /// The taxed step B (op 17, PPX-0063): the step-A record's four words.
    PayWithTax {
        rules: PqzPoolRules,
        to: PqzPoolTaxReaders<'a>,
        step_a: PqzPoolRecordWords<4>,
    },
    /// The taxed step B of a step A made with a second auditor (op 22): that record's first six words, and the reference kept beside it.
    PayWithTaxSecondAuditor {
        rules: PqzPoolRules,
        to: PqzPoolTaxReaders<'a>,
        second: PqzPoolSecondAuditor<'a>,
        step_a: PqzPoolRecordWords<6>,
    },
    /// The auditor link: the nullifier record's five words and the link record's first four; its fifth, the proof's hash (PFS-0031), is
    /// written by the call this request is for. `step_a`: the step-A record's four words where the nullifier's record names no recipient,
    /// as a step A leaves it (VS-0003), and there alone.
    Link {
        rules: PqzPoolRules,
        auditor: PqzPoolReaderKey<'a>,
        spend: PqzPoolRecordWords<5>,
        link: PqzPoolRecordWords<4>,
        step_a: Option<PqzPoolRecordWords<4>>,
    },
    /// A disclosure of a pool payout's leg.
    Disclose(PqzPoolPayoutWords<'a>),
    /// A disclosure of a leg of a pool payout with a second auditor.
    DiscloseSecondAuditor(PqzPoolSecondPayoutWords<'a>),
}

/// The entry rebuilt: its op byte, its statement, and who VS-0003 lets ask.
struct Rebuilt {
    op: u8,
    stmt: Vec<u8>,
    relayer: Option<Word>,
    /// The depositor, the recipient or the disclosure's subject.
    party: Word,
}

/// A hidden payout's keys and ciphertext as its statement holds them: the readers' keys on their records, the ciphertext unpacked
/// from the entry's `out`, and a second auditor's from its `a`, `openingsHash` recomputed.
fn paid<T>(
    rules: &PqzPoolRules,
    (to, auditor): (&PqzPoolReaderKey<'_>, Option<&PqzPoolReaderKey<'_>>),
    second: Option<(&PqzPoolReaderKey<'_>, &Value)>,
    op: &Value,
    out: &Value,
    then: impl FnOnce(&PaidCt<'_>) -> Result<T>,
) -> Result<T> {
    let mut keys = readers(rules, registered(rules, to)?, auditor)?;
    if let Some((c, _)) = second {
        keys = keys.with_second(registered(rules, c)?)?;
    }
    let (version, pk_r, pk_a) = keys.stated();
    let part = |n: &str| unpack(&bytes(out, n)?).ok_or(Error::Argument);
    let (u, v_r, v_a) = (part("u")?, part("vRecipient")?, part("vAuditor")?);
    let open = |n: &str| out.get(n).ok_or(Error::Argument);
    let mut openings = vec![open("openingTo")?, open("openingAuditor")?];
    let mut v_c = vec![];
    if let Some((c, a)) = second {
        openings.push(a.get("openingSecondAuditor").ok_or(Error::Argument)?);
        v_c = unpack(&bytes(a, "vSecondAuditor")?).ok_or(Error::Argument)?;
        if c.record.version != number(a, "secondAuditorKeyVersion")? {
            return Err(Error::Argument);
        }
    }
    let hash = if rules.opening {
        openings_hash(&openings)?
    } else {
        let none = opening_fields(None)?;
        if openings.iter().any(|o| **o != none) {
            return Err(Error::Argument);
        }
        [0; 32]
    };
    if version != number(op, "recipientKeyVersion")?
        || hash != word(op, "openingsHash")?
        || pk_a.is_some() == v_a.is_empty()
    {
        return Err(Error::Argument);
    }
    then(&PaidCt {
        pk_r,
        pk_a,
        u: &u,
        v_r: &v_r,
        v_a: pk_a.map(|_| &v_a[..]),
        // no length but a ciphertext part's own is one (`lanes`)
        second: second.map(|(c, _)| (c.key, &v_c[..])),
    })
}

/// The struct a payout with a second auditor is proved over: the entry's own `op` with the words `names` of its `a`.
fn bound<const N: usize>(op: &Value, a: &Value, names: [&str; N]) -> Result<Value> {
    if names.iter().any(|k| a.get(k).is_none()) {
        return Err(Error::Argument);
    }
    Ok(with_words(op, names.map(|k| (k, a[k].clone()))))
}

/// The recipient a record names; none on a record that is not there.
fn landed(recipient: &Word) -> Result<Word> {
    (*recipient != [0; 32])
        .then_some(*recipient)
        .ok_or(Error::Argument)
}

impl PqzPoolVerifyOf<'_> {
    fn rebuild(&self, p: &Parts<'_>, t: &PqzPoolToken, d: &PqzPoolDomain) -> Result<Rebuilt> {
        let chain = u64_word(d.chain_id);
        let arg = |k: &str| p.args.get(k).ok_or(Error::Argument);
        let h = Hash::of(t)?;
        let relayer = |op: &Value| encode_atom("address", op.get("relayer")).map(Some);
        let nf = |op: &Value| digest_elem(op.get("nullifier").ok_or(Error::Argument)?);
        let (stmt, relayer, party) = match (p.of.name, self) {
            (
                "mtxPoolDepositComplete",
                PqzPoolVerifyOf::NoteIn {
                    creator,
                    depositor,
                    commitment,
                    credit,
                    ..
                },
            ) => {
                let s = SinkCredit::of(credit, None)?;
                if (s.chain_id, s.chain_uid, s.token, s.from_ua)
                    != (d.chain_id, d.chain_uid, d.contract, *depositor)
                {
                    return Err(Error::Argument);
                }
                let n = arg("n")?;
                let stmt =
                    super::deposit::note_in_statement(t, chain, *creator, n, commitment, &s.ct)?;
                (stmt, None, *depositor)
            }
            (
                entry @ ("mtxPoolWithdraw"
                | "mtxPoolWithdrawStepA"
                | "mtxPoolWithdrawStepASecondAuditor"),
                PqzPoolVerifyOf::Withdraw { rules },
            ) => {
                let (name, form) = match entry {
                    "mtxPoolWithdraw" => ("PqzPoolWithdraw", None),
                    "mtxPoolWithdrawStepA" => ("PqzPoolWithdrawStepA", Some(2)),
                    _ => ("PqzPoolWithdrawStepASecondAuditor", Some(2)),
                };
                rules.check(form)?;
                let w = arg("w")?;
                let bound = match entry {
                    "mtxPoolWithdrawStepASecondAuditor" => {
                        Cow::Owned(bound(w, arg("a")?, ["secondAuditorUA", "payId"])?)
                    }
                    _ => Cow::Borrowed(w),
                };
                let stmt = withdraw_statement(t, chain, &h, rules, name, &bound, None)?;
                (stmt, relayer(w)?, word(w, "recipient")?)
            }
            (
                entry @ ("mtxPoolWithdrawHidden" | "mtxPoolWithdrawHiddenSecondAuditor"),
                PqzPoolVerifyOf::Hidden {
                    rules,
                    to,
                    auditor,
                    second,
                },
            ) => {
                rules.check(Some(1))?;
                let w = arg("w")?;
                let recipient = word(w, "recipient")?;
                if to.ua != recipient || second.is_some() != entry.ends_with("SecondAuditor") {
                    return Err(Error::Argument);
                }
                let c = second.as_ref().map(|c| Ok::<_, Error>((c, arg("a")?)));
                let c = c.transpose()?;
                let (name, op) = match c {
                    None => ("PqzPoolWithdrawHidden", Cow::Borrowed(w)),
                    Some((c, a)) => {
                        if word(a, "secondAuditorUA")? != c.ua {
                            return Err(Error::Argument);
                        }
                        let words = ["secondAuditorUA", "secondAuditorKeyVersion", "payId"];
                        let name = "PqzPoolWithdrawHiddenSecondAuditor";
                        (name, Cow::Owned(bound(w, a, words)?))
                    }
                };
                let stmt = paid(rules, (to, auditor.as_ref()), c, w, arg("out")?, |c| {
                    withdraw_statement(t, chain, &h, rules, name, &op, Some(c))
                })?;
                (stmt, relayer(w)?, recipient)
            }
            (
                "mtxPoolWithdrawStepB",
                PqzPoolVerifyOf::StepB {
                    rules,
                    to,
                    auditor,
                    step_a,
                },
            ) => {
                rules.check(Some(2))?;
                let b = arg("b")?;
                let [c0, c1, recipient, _] = step_a.of(&nf(b)?, POOL_STEP_A)?;
                let (cw, recipient) = (lanes(&[*c0, *c1].concat())?, landed(recipient)?);
                if to.ua != recipient {
                    return Err(Error::Argument);
                }
                let to = (to, auditor.as_ref());
                let stmt = paid(rules, to, None, b, arg("out")?, |c| {
                    step_b_statement(t, chain, &h, b, &cw, c)
                })?;
                (stmt, relayer(b)?, recipient)
            }
            (
                "mtxPoolWithdrawStepBSecondAuditor",
                PqzPoolVerifyOf::StepBSecondAuditor {
                    rules,
                    to,
                    auditor,
                    second,
                    step_a,
                },
            ) => {
                rules.check(Some(2))?;
                let (b, a) = (arg("b")?, arg("a")?);
                let [c0, c1, recipient, _, _, named] = step_a.of(&nf(b)?, POOL_STEP_A_SECOND)?;
                let (cw, recipient) = (lanes(&[*c0, *c1].concat())?, landed(recipient)?);
                if to.ua != recipient || second.ua != *named {
                    return Err(Error::Argument);
                }
                let op = bound(b, a, ["secondAuditorKeyVersion"])?;
                let to = (to, auditor.as_ref());
                let stmt = paid(rules, to, Some((second, a)), b, arg("out")?, |c| {
                    step_b_statement(t, chain, &h, &op, &cw, c)
                })?;
                (stmt, relayer(b)?, recipient)
            }
            ("mtxPoolPayWithTax", PqzPoolVerifyOf::PayWithTax { rules, to, step_a }) => {
                let b = arg("b")?;
                let [c0, c1, recipient, _] = step_a.of(&nf(b)?, POOL_STEP_A)?;
                let (cw, recipient) = (lanes(&[*c0, *c1].concat())?, landed(recipient)?);
                let of = (b, arg("out")?);
                let stmt = super::tax::rebuilt((t, chain), rules, of, (&cw, &recipient), to, None)?;
                (stmt, relayer(b)?, recipient)
            }
            (
                "mtxPoolPayWithTaxSecondAuditor",
                PqzPoolVerifyOf::PayWithTaxSecondAuditor {
                    rules,
                    to,
                    second,
                    step_a,
                },
            ) => {
                let b = arg("b")?;
                let [c0, c1, recipient, _, _, named] = step_a.of(&nf(b)?, POOL_STEP_A_SECOND)?;
                let (cw, recipient) = (lanes(&[*c0, *c1].concat())?, landed(recipient)?);
                if second.key.ua != *named {
                    return Err(Error::Argument);
                }
                let (of, at, c) = ((b, arg("out")?), (&cw, &recipient), Some(second));
                let stmt = super::tax::rebuilt((t, chain), rules, of, at, to, c)?;
                (stmt, relayer(b)?, recipient)
            }
            (
                "mtxPoolLink",
                PqzPoolVerifyOf::Link {
                    rules,
                    auditor,
                    spend,
                    link,
                    step_a,
                },
            ) => {
                rules.check(None)?;
                let (l, packed) = (arg("l")?, arg("link")?);
                let nf = nf(l)?;
                let spent = spend.of(&nf, POOL_SPENDS)?[3];
                let recipient = match step_a {
                    None => landed(&spent)?,
                    Some(a) if spent == [0; 32] => landed(&a.of(&nf, POOL_STEP_A)?[2])?,
                    Some(_) => return Err(Error::Argument),
                };
                let [c0, c1, ..] = link.of(&nf, POOL_LINKS)?;
                key_on_record(
                    rules.key_scope,
                    auditor.key,
                    auditor.open_kem,
                    auditor.record,
                )?;
                let (u, v) = (bytes(packed, "u")?, bytes(packed, "v")?);
                if !rules.auditor_link || link_hash(&u, &v)? != word(l, "linkHash")? {
                    return Err(Error::Argument);
                }
                let part = |b: &[u8]| unpack(b).ok_or(Error::Argument);
                let parts = LinkParts {
                    link_commit: lanes(&[*c0, *c1].concat())?,
                    pk_a: auditor.key,
                    ct: &[part(&u)?, part(&v)?].concat(),
                };
                (
                    link_statement(t, chain, &h, l, &parts)?,
                    relayer(l)?,
                    recipient,
                )
            }
            ("verifyTransferAmount", PqzPoolVerifyOf::Disclose(w)) => return w.rebuild(p.args, d),
            (DISCLOSE_SECOND, PqzPoolVerifyOf::DiscloseSecondAuditor(w)) => {
                return w.rebuild(p.args, d)
            }
            _ => return Err(Error::Argument),
        };
        Ok(Rebuilt {
            op: p.class()?.1,
            stmt,
            relayer,
            party,
        })
    }
}

impl PqzPoolPayoutWords<'_> {
    fn rebuild(&self, args: &Value, d: &PqzPoolDomain) -> Result<Rebuilt> {
        let a = &self.auditor;
        let leg = PaidLeg::of(
            (&d.chain_uid, &d.contract),
            [&self.nullifier_key, &self.spend_slot, &self.spend_word],
            self.code,
            &a.mode,
            [&a.ua_slot, &a.ua],
        )?;
        let (kind, role) = (
            encode_atom("uint8", args.get("kind"))?[31],
            encode_atom("uint8", args.get("subjectRole"))?[31],
        );
        // VS-0003: the role fits the kind; a pool payout has no sender (role 1), one leg and no `senderCounter`
        let fits = match (leg.opening, kind) {
            (true, 0) => matches!(role, 2 | 3),
            (false, 1 | 2) => role == kind + 1,
            _ => false,
        };
        if !fits
            || encode_atom("uint256", args.get("leg"))? != [0; 32]
            || number(args, "senderCounter")? != 0
        {
            return Err(Error::Argument);
        }
        let of = |auditor: bool| match auditor {
            true => leg.auditor.ok_or(Error::Argument),
            false => Ok(leg.receiver),
        };
        let party = landed(&of(role == 3)?)?;
        let k = &self.key;
        key_on_record(leg.scope, k.key, k.open_kem, k.record)?;
        if k.ua != of(kind == 2)? || k.record.version != number(args, "keyVersion")? {
            return Err(Error::Argument);
        }
        let entry_ref = word(args, "entryRef")?;
        if entry_ref != *leg.entry_ref() {
            return Err(Error::Argument);
        }
        let at = [
            u64_word(d.chain_id),
            d.chain_uid,
            native(&d.contract),
            native(&self.registry),
            entry_ref,
        ];
        let amount = number(args, "amount")?;
        let (op, stmt) = leg.disclosure(&self.psid, at, amount, kind, k.key)?;
        Ok(Rebuilt {
            op,
            stmt,
            relayer: None,
            party,
        })
    }
}

impl PqzPoolSecondPayoutWords<'_> {
    fn rebuild(&self, args: &Value, d: &PqzPoolDomain) -> Result<Rebuilt> {
        let at = &self.at;
        if (at.chain_id, at.chain_uid, at.token) != (d.chain_id, d.chain_uid, d.contract) {
            return Err(Error::Argument);
        }
        // the two words name the form before a byte of the blob is read (SAU-0038)
        let (e, m) = (at.entry()?, TokenModes::of(&at.slot0)?);
        let (kind, role) = (
            encode_atom("uint8", args.get("kind"))?[31],
            encode_atom("uint8", args.get("subjectRole"))?[31],
        );
        // SAU-0073: a pool payout has no sender (role 1) and no `senderCounter`; role 4 is C's
        let fits = match (m.opening, kind) {
            (true, 0) => (2..=4).contains(&role),
            (false, 1..=3) => role == kind + 1,
            _ => false,
        };
        if !fits
            || !e.words.pool()
            || number(args, "senderCounter")? != 0
            || word(args, "entryRef")? != at.entry_ref
        {
            return Err(Error::Argument);
        }
        let leg = usize::try_from(number(args, "leg")?).map_err(|_| Error::Argument)?;
        let receiver = e.legs.get(leg).ok_or(Error::Argument)?.ua;
        let of = |who: u8| match who {
            3 => at.state_auditor(&e)?.ok_or(Error::Argument),
            4 => Ok(e.words.ua),
            _ => Ok(receiver),
        };
        let k = &self.key;
        let scope = match (m.offchain, m.own_key) {
            (false, _) => 1,
            (true, false) => 2,
            (true, true) => 3,
        };
        key_on_record(scope, k.key, k.open_kem, k.record)?;
        // whose key the kind opens under: the receiver's for the kinds 0 and 1
        if k.ua != of(kind + 1)? || k.record.version != number(args, "keyVersion")? {
            return Err(Error::Argument);
        }
        let what = (leg, number(args, "amount")?, kind);
        let key = (k.record.version, k.key);
        let (op, stmt) = at.opening_statement(&e, &self.registry, what, key)?;
        Ok(Rebuilt {
            op,
            stmt,
            relayer: None,
            party: landed(&of(role)?)?,
        })
    }
}

/// `e`, a refusal without a name of its own as `name`; a fault stays one.
fn named(e: Error, name: Error) -> Error {
    if e == Error::Argument {
        name
    } else {
        e
    }
}

/// `t` in `(now, now + max]` and a multiple of 60 (VS-0004, PQP-0105).
fn in_time(t: u64, now: u64, max: u64) -> bool {
    now < t && t <= now.saturating_add(max) && t.is_multiple_of(60)
}

/// A proof that [`sign_verify_request`] verified, by what it verified: its system, its op, its statement and itself. Handed back, the
/// same proof is not verified again; nothing else makes one, and its fields are not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqzPoolVerifiedProof {
    psid: Word,
    op: u8,
    statement: Word,
    proof: Word,
}

/// The signature of the `PqzVerifyRequest` of `request` (VS-0001's named fields) by its subject (module doc). `of` is what the chain
/// and the readers' records say of the operation, `registry` the domain a native relayer signs in (an `msig`'s is its signer's).
/// `verified`: empty, it takes what this call verified; filled by an earlier one with this very proof, the verification is left out,
/// every other check made again (PQP-0104: a handed proof is verified once, whatever is sent again).
///
/// Nothing signed: `HandoffMismatch` for a statement that is not the one rebuilt or of no relation of the pool's, or a step 2 that is
/// not this seed's (another deposit or leaf); `ProofNotValid` for a proof that is empty, over its relation's bound (before anything is
/// hashed) or does not verify (PQP-0104); `Argument` for reads not agreed, a request that does not parse, an entry with a signature of
/// its own, another token, verifier, epoch or a time outside the caps, records no statement is rebuilt from, a subject that is not
/// VS-0003's or not this signer; `PolicyRefused` for a term that is not the one shown; `PqzSetMismatch`; `PqzKeyMismatch`
/// for a step 2 on an `OFFCHAIN` token whose credit names another key than the one handed; `InternalFault` when the verifier could
/// not run; the signer's own codes.
#[allow(clippy::too_many_arguments)]
pub fn sign_verify_request(
    domain: &PqzPoolDomain,
    token: &PqzPoolToken,
    request: &Value,
    of: &PqzPoolVerifyOf<'_>,
    verifier: &PqzPoolVerifier,
    shown: &PqzPoolVerifyShown<'_>,
    by: &PqzPoolSigner<'_>,
    registry: Option<&Domain>,
    verified: Option<&OnceLock<PqzPoolVerifiedProof>>,
) -> Result<PqzPoolSignature> {
    agreed(verifier.reads_agreed)?;
    if (token.chain_uid, token.token) != (domain.chain_uid, domain.contract) {
        return Err(Error::Argument);
    }
    let p = Parts::of(request)?;
    let (class, op) = p.class()?;
    instance(token)?;
    let disclose = class == PqzPoolVerifyClass::Disclose;
    let head = |i: usize| {
        let w = p.stmt.get(32 * i..32 * (i + 1));
        w.and_then(|w| <Word>::try_from(w).ok())
    };
    let most = if disclose {
        head(1).and_then(|id| max_proof(&id))
    } else {
        // the taxed payout has a proof system of its own, which its bound is asked by
        let psid = payout_psid(token, op);
        head(0).and_then(|tag| pqz_ffi::pool::max_proof_len(op, &tag, &psid))
    };
    // a statement no relation here has bounds no proof
    let most = most.filter(|_| p.stmt.len() <= MAX_INPUT);
    let most = most.ok_or(Error::HandoffMismatch)?;
    if p.proof.is_empty() || p.proof.len() > most {
        return Err(Error::ProofNotValid);
    }

    let digest = p.typed_data(domain, &p.id()?)?.digest()?;
    let (expires_at, valid) = (
        number(request, "expiresAt")?,
        number(request, "verdictValidUntil")?,
    );
    if word(request, "verifier")? != verifier.ua
        || encode_atom("uint32", request.get("pqzVerifierEpoch"))?
            != u64_word(verifier.epoch.into())
        || !in_time(expires_at, verifier.now, verifier.request_max_secs)
        || !in_time(valid, verifier.now, verifier.valid_max_secs)
        // no verdict ends before the request that asks for it
        || valid < expires_at
    {
        return Err(Error::Argument);
    }

    let built = of.rebuild(&p, token, domain)?;
    if built.stmt != p.stmt {
        return Err(Error::HandoffMismatch);
    }
    let subject = word(request, "subject")?;
    if (subject != built.party && Some(subject) != built.relayer)
        || by.subject(&domain.chain_uid, registry)? != subject
    {
        return Err(Error::Argument);
    }

    let note_in = match class {
        PqzPoolVerifyClass::NoteIn => {
            let n = p.args.get("n").ok_or(Error::Argument)?;
            let leaf = digest_elem(n.get("leaf").ok_or(Error::Argument)?)?;
            Some((number(n, "depositNo")?, leaf, number(n, "validUntilBlock")?))
        }
        _ => None,
    };
    let terms = PqzPoolVerifyShown {
        class,
        entry: p.of.name,
        token: domain.contract,
        verifier: verifier.ua,
        epoch: verifier.epoch,
        expires_at,
        verdict_valid_until: valid,
        statement_hash: crate::keccak256(&p.stmt),
        proof_hash: crate::keccak256(&p.proof),
        deposit: note_in.map(|(no, leaf, _)| (no, leaf)),
        links_recipient: class == PqzPoolVerifyClass::NoteOut && subject == built.party,
        amount_in_clear: disclose,
    };
    if *shown != terms {
        return Err(Error::PolicyRefused);
    }

    let this = PqzPoolVerifiedProof {
        psid: token.pool_psid,
        op: built.op,
        statement: terms.statement_hash,
        proof: terms.proof_hash,
    };
    if verified.and_then(OnceLock::get) != Some(&this) {
        let valid = if disclose {
            disclosed(built.op, &p.stmt, &p.proof)
        } else {
            verify::verified(built.op, &p.stmt, &p.proof)
        };
        valid.map_err(|e| named(e, Error::ProofNotValid))?;
        if let Some(cell) = verified {
            _ = cell.set(this);
        }
    }
    if let (
        Some((no, leaf, until)),
        PqzPoolVerifyOf::NoteIn {
            creator,
            commitment,
            credit,
            own,
            ..
        },
    ) = (note_in, of)
    {
        match own {
            Some(o) => {
                o.handle.signs_here(by)?;
                let a = PqzPoolCompleteArgs {
                    token,
                    domain,
                    creator: *creator,
                    key: o.key,
                    deposit_no: no.try_into().map_err(|_| Error::Argument)?,
                    commitment,
                    creator_memo: o.creator_memo,
                    credit,
                    valid_until_block: until,
                };
                // one name for every `Argument` of the rebuild: which check failed is not told (ARCH-POS-0013); another key than the
                // credit's keeps its own, a comparison of public keys
                let own = o.handle.completed(&a, |_, _, _, _, _| Ok(vec![]));
                let own = own.map_err(|e| named(e, Error::HandoffMismatch))?;
                if own.leaf != leaf || own.stmt != p.stmt {
                    return Err(Error::HandoffMismatch);
                }
            }
            None if matches!(by, PqzPoolSigner::Ua(_)) => return Err(Error::Argument),
            None => {}
        }
    }
    by.sign_verify(registry, &digest)
}

/// PQP-0099: the `UASig` of the `msig` verifier whose first structure is `first` over `verdict` (`PqzVerdict` by its named fields), from
/// its members' `parts`: the parts at enabled and `accepted` slots that verify over this verdict's digest, one a slot, by index, the
/// shortest prefix whose weight reaches the threshold, under the tag of the structure's `current` version. `None`: they do not reach
/// it. The function assembles what it is handed: which members' parts those are is the caller's choice, and so is the `eth_call` of
/// `requireAuthorized` before the verdict is used. `Argument` for a verdict of another chain or token.
#[allow(clippy::too_many_arguments)]
pub fn assemble_verdict(
    domain: &PqzPoolDomain,
    verdict: &Value,
    first: &[u8],
    current: &MsigAt<'_>,
    members: &Members<'_>,
    accepted: &Accepted<'_>,
    registry: &Domain,
    parts: &[MemberSig],
) -> Result<Option<UASig>> {
    let (d, uid) = (domain, &domain.chain_uid);
    if registry.chain_uid != *uid {
        return Err(Error::Argument);
    }
    let digest = pqz_verdict_typed_data(&d.contract, d.chain_id, uid, verdict)?.digest()?;
    let ua = crate::derive_ua(0x0120, first, false)?;
    let tag = version_tag(current(ua, None).map_or(0, |(_, _, v)| v));
    let kept = msig_prefix(
        first,
        &crate::purpose_tag("pqz-verdict")?,
        &digest,
        &tag,
        parts,
        registry,
        members,
        current,
        accepted,
    )?;
    Ok(kept.map(|members| UASig {
        key_data: vec![],
        signature: tag,
        members,
    }))
}
