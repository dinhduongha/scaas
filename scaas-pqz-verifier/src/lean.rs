// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The wire of the lean routes (VS-0001, VS-0007, VS-0010, VS-0020): the request's head decoded strictly, the request of a step 2, of
//! a taxed pool payment (PPX-0063) and of a payment from a balance (op 1, 7, 16, with the auditor it names) in ABI, a result written in both encodings, the routes' codes and statuses. SPECIFIED: no route serves
//! it yet; the generator of `pqz/verdict_wire.json` writes the file's `lean` rows with it (VWF-0012), and the round that builds the routes
//! takes it over and answers the same rows. Its independent known answers are clientkeys' (`pqz-pool/<set>/typed-signer.json`, and
//! `pqz/verify_request.json` for the payments from a balance). UNAUDITED.

use crate::abi::{PqzMultiArgs, PqzPayWithTaxArgs, PqzTransferArgs};
use alloy::primitives::{keccak256, Address, Bytes, B256, U256};
use alloy::sol_types::SolValue;
use serde::Deserialize;
use serde_json::{json, Value};

alloy::sol! {
    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Digest { uint256 w0; uint256 w1; }
    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NoteIn {
        bytes32 chainUid;
        address token;
        #[serde(deserialize_with = "decimal")]
        uint64 depositNo;
        Digest leaf;
        #[serde(deserialize_with = "decimal")]
        uint64 validUntilBlock;
    }
    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct NoteInArgs { NoteIn n; }
    /// PPX-0041's struct and output
    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PayWithTax {
        bytes32 chainUid;
        address token;
        Digest nullifier;
        bytes16 salt;
        bytes32 taxAccount;
        bytes32 feePayee;
        #[serde(deserialize_with = "decimal")]
        uint64 payeeKeyVersion;
        #[serde(deserialize_with = "decimal")]
        uint64 taxKeyVersion;
        #[serde(deserialize_with = "decimal")]
        uint64 feeKeyVersion;
        uint8 taxClass;
        uint32 taxRateLo;
        #[serde(deserialize_with = "decimal")]
        uint64 taxFloor;
        uint32 taxRateHi;
        #[serde(deserialize_with = "decimal")]
        uint64 taxCap;
        #[serde(deserialize_with = "decimal")]
        uint64 minAmt;
        uint32 feeRateLo;
        #[serde(deserialize_with = "decimal")]
        uint64 feeFloor;
        bytes32 payId;
        bytes32 openingsHash;
        address relayer;
        bytes32 feeRecipient;
        #[serde(deserialize_with = "decimal")]
        uint64 validUntilBlock;
    }
    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Opening { bytes mlkemCt; bytes32 x25519Eph; bytes sealedSeed; }
    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TaxOutput {
        bytes uPay;
        bytes vNet;
        bytes vTax;
        bytes vNetAuditor;
        bytes vTaxAuditor;
        bytes vFee;
        bytes vFeeAuditor;
        bytes uFee;
        Opening openingPayee;
        Opening openingTax;
        Opening openingAuditor;
        Opening openingFee;
        Opening openingFeeAuditor;
        bytes envPayee;
        #[serde(deserialize_with = "decimal")]
        uint64 envPayeeKemVersion;
        bytes envTax;
        #[serde(deserialize_with = "decimal")]
        uint64 envTaxKemVersion;
        bytes sealedRef;
    }
    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PayWithTaxArgs { PayWithTax b; TaxOutput out; }
    #[derive(Debug, Default)]
    struct Inner { uint16 index; bytes sig; }
    #[derive(Debug, Default)]
    struct Member { uint16 index; Inner[] members; bytes sig; }
    #[derive(Debug, Default)]
    struct Sig { bytes keyData; bytes signature; Member[] members; }
    #[derive(Debug, Default)]
    struct Verdict {
        address token; uint256 chainId; bytes32 proofSystemId; bytes32 statementHash; bytes32 proofHash; uint32 pqzVerifierEpoch;
        uint64 validUntil;
    }
    #[derive(Debug, Default)]
    struct Refusal { string error; string code; string detail; }
    #[derive(Debug, Default)]
    struct ResultWire {
        uint8 v; bytes32 requestId; bytes32 writer; uint8 outcome; Verdict pqzVerdict; Sig pqzVerdictSig; Member part;
        Refusal refusal;
    }
}

/// VS-0001's request, `op.args` left to its entry.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[allow(dead_code)] // decoded for its strictness; read whole by the service
pub struct Request {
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
    pqz_auth: Option<SigJson>,
    pool_auth: Option<Value>,
    request_sig: Option<SigJson>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[allow(dead_code)]
struct OpJson {
    entry: String,
    args: Value,
    binding: Option<B256>,
    amount: Option<String>,
    recipient: Option<B256>,
    unwrap: Option<Value>,
    // a payment's alone, all three (VS-0001)
    #[serde(rename = "auditorUA")]
    auditor_ua: Option<B256>,
    #[serde(default, deserialize_with = "some_decimal")]
    auditor_key_version: Option<u64>,
    auditor_check: Option<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SigJson {
    key_data: Bytes,
    signature: Bytes,
    members: Vec<Value>,
}

/// A `uint64` outside `chainId`: a decimal string, never a number (VS-0007).
fn decimal<'d, D: serde::Deserializer<'d>>(d: D) -> Result<u64, D::Error> {
    let s = String::deserialize(d)?;
    let canonical =
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    let n = s.parse().ok().filter(|_| canonical);
    n.ok_or_else(|| serde::de::Error::custom("not a decimal string"))
}

fn some_decimal<'d, D: serde::Deserializer<'d>>(d: D) -> Result<Option<u64>, D::Error> {
    decimal(d).map(Some)
}

/// The entries that name an auditor (op 1, op 7, op 16; VS-0007's Change of 2026-12-26).
const PAYMENTS: [&str; 5] = [
    "mtxConfidentialTransferSingle",
    "mtxConfidentialTransferSingleCompact",
    "mtxConfidentialTransfer",
    "mtxConfidentialTransferCompact",
    "mtxConfidentialPayWithTax",
];

/// VS-0001's request, `BAD_REQUEST` for an unknown field, and for the auditor's three on an entry that is no payment, one of them missing
/// on a payment, or a check flag above 2.
pub fn request(body: &Value) -> Result<Request, String> {
    let r: Request = serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
    let op = &r.op;
    let named = [
        op.auditor_ua.is_some(),
        op.auditor_key_version.is_some(),
        op.auditor_check.is_some(),
    ];
    if named != [PAYMENTS.contains(&&*op.entry); 3] || op.auditor_check > Some(2) {
        return Err(format!("op: not the auditor of {}", op.entry));
    }
    Ok(r)
}

/// A component of an ABI tuple: its words, or a dynamic one's encoding without the offset to it.
enum Part {
    Static(Vec<u8>),
    Dynamic(Vec<u8>),
}

fn word(x: impl Into<u64>) -> Part {
    Part::Static(U256::from(x.into()).to_be_bytes::<32>().to_vec())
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

/// `abi.encode(PqzVerifyRequestWire)` of the request `r` whose `<Args>` is `args`, and its `requestId` (VS-0002: the same bytes, the
/// authentication empty). Refused: a field of `op` that the entry does not name and that these bytes would drop, another version, and any
/// authentication but the entry's own, a single key's (the fixture's only form).
fn wire(r: Request, args: Part) -> Result<(Vec<u8>, B256), String> {
    let debit = PAYMENTS.contains(&&*r.op.entry);
    let beside = r.op.amount.is_some() || r.op.recipient.is_some() || r.op.unwrap.is_some();
    if r.v != 1 || beside || r.op.binding.is_some() != debit {
        return Err(format!("op, v: not a request of {}", r.op.entry));
    }
    let single = |s: &SigJson| s.members.is_empty() && !s.signature.is_empty();
    let one = match (&r.pqz_auth, &r.pool_auth, &r.request_sig) {
        (Some(s), None, None) => debit && single(s),
        (None, None, Some(s)) => !debit && single(s),
        _ => false,
    };
    if !one {
        return Err(format!("not the one signature of {}", r.op.entry));
    }
    let unwrap = Part::Static(vec![0; 4 * 32]);
    let op = Part::Dynamic(tuple(&[
        dynamic(&r.op.entry),
        args,
        Part::Static(r.op.binding.unwrap_or_default().to_vec()),
        word(0u8),
        word(0u8),
        unwrap,
    ]));
    let sig = |s: Option<SigJson>| {
        let s = s.map(|s| Sig {
            keyData: s.key_data,
            signature: s.signature,
            members: vec![],
        });
        dynamic(&s.unwrap_or_default())
    };
    let mut parts = vec![
        word(r.v),
        word(r.chain_id),
        Part::Static(r.token.into_word().to_vec()),
        Part::Static(r.verifier.to_vec()),
        word(r.pqz_verifier_epoch),
        op,
        dynamic(&r.statement),
        dynamic(&r.proof),
        word(r.verdict_valid_until),
        word(r.expires_at),
        Part::Static(r.subject.to_vec()),
    ];
    let whole = |p: &[Part]| [&U256::from(32).to_be_bytes::<32>()[..], &tuple(p)].concat();
    let bare = parts.len();
    parts.extend([sig(None), sig(None), sig(None)]);
    let id = keccak256(whole(&parts));
    parts.truncate(bare);
    parts.extend([sig(r.pqz_auth), sig(None), sig(r.request_sig)]);
    Ok((whole(&parts), id))
}

/// A taxed pool payment's request in ABI and its `requestId`.
pub fn pay_with_tax(body: &Value) -> Result<(Vec<u8>, B256), String> {
    let r = request(body)?;
    let args = PayWithTaxArgs::deserialize(&r.op.args).map_err(|e| e.to_string())?;
    wire(r, dynamic(&args))
}

/// A step 2's request in ABI and its `requestId`.
pub fn note_in(body: &Value) -> Result<(Vec<u8>, B256), String> {
    let r = request(body)?;
    let args = NoteInArgs::deserialize(&r.op.args).map_err(|e| e.to_string())?;
    // every field static: no offset
    wire(r, Part::Static(args.abi_encode()))
}

/// The integers of a payment's arguments of 64 bits and more, decimal strings here and never numbers (VS-0007): the `uint64`s, which the
/// kept route takes as numbers, and the `uint256`s.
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
const U256S: [&str; 3] = ["validUntilBlock", "shieldIn", "decoyFee"];

/// `op.args` of a payment as the kept route's structs read it.
fn numbers<T: serde::de::DeserializeOwned>(args: &Value) -> Result<T, String> {
    let mut args = args.clone();
    let of = args.as_object_mut().ok_or("op.args")?;
    for k in U64S {
        if let Some(v) = of.get_mut(k) {
            *v = decimal(&*v).map_err(|e| e.to_string())?.into();
        }
    }
    for k in U256S {
        let canonical = |v: &Value| {
            let n = v.as_str().and_then(|s| Some((s, s.parse::<U256>().ok()?)));
            n.is_some_and(|(s, n)| n.to_string() == s)
        };
        if of.get(k).is_some_and(|v| !canonical(v)) {
            return Err(format!("{k}: not a decimal string"));
        }
    }
    serde_json::from_value(args).map_err(|e| e.to_string())
}

/// The request of a payment from a balance (op 1, op 7, op 16) in ABI and its `requestId`: `<Args>` its statement view's tuple without
/// `binding`, `(t, auditorUA, auditorKeyVersion, auditorCheck)`, the three beside `args` in JSON.
pub fn payment(body: &Value) -> Result<(Vec<u8>, B256), String> {
    let r = request(body)?;
    let a = &r.op.args;
    let t = match &*r.op.entry {
        "mtxConfidentialTransferSingle" | "mtxConfidentialTransferSingleCompact" => {
            dynamic(&numbers::<PqzTransferArgs>(a)?)
        }
        "mtxConfidentialTransfer" | "mtxConfidentialTransferCompact" => {
            dynamic(&numbers::<PqzMultiArgs>(a)?)
        }
        "mtxConfidentialPayWithTax" => Part::Dynamic(numbers::<PqzPayWithTaxArgs>(a)?.abi_encode()),
        e => return Err(format!("{e} is no payment")),
    };
    let (Some(ua), Some(version), Some(check), Some(_)) = (
        r.op.auditor_ua,
        r.op.auditor_key_version,
        r.op.auditor_check,
        r.op.binding,
    ) else {
        return Err("op: the auditor, binding".into());
    };
    let args = tuple(&[t, Part::Static(ua.to_vec()), word(version), word(check)]);
    wire(r, Part::Dynamic(args))
}

/// VS-0010's outcomes.
pub enum Outcome {
    Verdict {
        verdict: Verdict,
        key_data: Bytes,
        signature: Bytes,
    },
    Part {
        verdict: Verdict,
        index: u16,
        sig: Bytes,
    },
    Refusal {
        code: &'static str,
        detail: &'static str,
    },
}

fn verdict_json(v: &Verdict) -> String {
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
        } => {
            let part = format!(r#"{{"index": {index}, "members": [], "sig": "{sig}"}}"#);
            (
                "part",
                format!(r#""pqzVerdict": {}, "part": {part}"#, verdict_json(verdict)),
            )
        }
        Outcome::Refusal { code, detail } => {
            let detail = serde_json::Value::from(*detail);
            let r = format!(r#"{{"error": "{code}", "code": "{code}", "detail": {detail}}}"#);
            ("refusal", format!(r#""refusal": {r}"#))
        }
    };
    format!(r#"{{"v": 1, "requestId": "{id}", "writer": "{writer}", "outcome": "{name}", {rest}}}"#)
}

/// The same result as `abi.encode(PqzVerifyResultWire)`: a field the outcome does not name is zero or empty.
pub fn result_abi(id: B256, writer: B256, o: &Outcome) -> Vec<u8> {
    let mut w = ResultWire {
        v: 1,
        requestId: id,
        writer,
        ..ResultWire::default()
    };
    match o {
        Outcome::Verdict {
            verdict,
            key_data,
            signature,
        } => {
            (w.outcome, w.pqzVerdict) = (1, verdict.clone());
            (w.pqzVerdictSig.keyData, w.pqzVerdictSig.signature) =
                (key_data.clone(), signature.clone());
        }
        Outcome::Part {
            verdict,
            index,
            sig,
        } => {
            (w.outcome, w.pqzVerdict) = (2, verdict.clone());
            (w.part.index, w.part.sig) = (*index, sig.clone());
        }
        Outcome::Refusal { code, detail } => {
            w.outcome = 3;
            w.refusal = Refusal {
                error: (*code).into(),
                code: (*code).into(),
                detail: (*detail).into(),
            };
        }
    }
    w.abi_encode()
}

const LEAN: &[&str] = &["/v1/pqz-verify"];
const OLD: &[&str] = &["/v1/pqz-verdict"];
const BOTH: &[&str] = &["/v1/pqz-verify", "/v1/pqz-verdict"];

/// VS-0018's codes with the status and the routes that write each as an error body (VS-0020's last paragraph). A code of steps 5 to 9
/// ends in a record: `/v1/pqz-verify` answers it inside a `200` result, the old route alone as an error body. 404: an id the signer
/// does not hold.
pub const CODES: [(&str, u16, &[&str]); 37] = [
    ("BAD_REQUEST", 400, BOTH),
    ("BODY_TIMEOUT", 408, BOTH),
    ("BODY_TOO_LARGE", 413, BOTH),
    ("BUSY", 503, BOTH),
    ("CHAIN_MISMATCH", 422, BOTH),
    ("FOREIGN_CHAIN_UID", 422, BOTH),
    ("FOREIGN_REGISTRY", 422, BOTH),
    ("JSON_TOO_DEEP", 400, BOTH),
    ("KEY_MISMATCH", 422, OLD),
    ("KEY_NOT_STORED", 422, OLD),
    ("KEY_OWNED_ELSEWHERE", 422, OLD),
    ("KEY_RECORD_FULL", 503, OLD),
    ("KEY_SINK_MISMATCH", 422, OLD),
    ("NOT_A_TOKEN", 422, BOTH),
    ("NOT_THIS_VERIFIER", 422, BOTH),
    ("OP_NOT_SERVED", 422, BOTH),
    ("POP_HASH", 422, OLD),
    ("POP_INVALID", 422, OLD),
    ("POP_NOT_STORED", 422, OLD),
    ("PROOF_SYSTEM", 422, BOTH),
    ("PROOF_TOO_LARGE", 422, BOTH),
    ("RATE_LIMITED", 429, BOTH),
    ("REQUEST_EXPIRED", 422, BOTH),
    ("RESULT_TOO_LARGE", 422, OLD),
    ("RPC_NO_MAJORITY", 503, BOTH),
    ("RPC_UNAVAILABLE", 503, BOTH),
    ("STATEMENT_LENGTH", 422, BOTH),
    ("STATEMENT_MISMATCH", 422, OLD),
    ("STATEMENT_PROOF_SYSTEM", 422, BOTH),
    ("STATEMENT_VIEW_REVERTED", 422, OLD),
    ("SUBJECT_MISMATCH", 422, BOTH),
    ("SUBJECT_SIG_INVALID", 422, BOTH),
    ("UNKNOWN_RELEASE", 422, BOTH),
    ("UNKNOWN_REQUEST", 404, LEAN),
    ("VALID_UNTIL_RANGE", 422, BOTH),
    ("VERDICT_ZERO", 422, OLD),
    ("VERIFIER_FAULT", 503, OLD),
];

/// A pending record's answer, whatever the request's encoding.
pub fn pending() -> Value {
    json!({"status": "pending"})
}

#[cfg(test)]
mod tests {
    use super::*;

    /// clientkeys' known answers, one row per payment op.
    fn rows() -> Vec<Value> {
        let f = include_str!("../../smartcontracts/vectors/pqz/verify_request.json");
        let f: Value = serde_json::from_str(f).unwrap();
        let l = f["payments"].as_array().unwrap().clone();
        assert_eq!(
            l.iter()
                .map(|r| r["op"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            [1, 7, 16]
        );
        l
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
    fn payment_request_rows_agree() {
        for r in rows() {
            let (abi, id) = payment(&r["request"]).unwrap();
            assert_eq!(json!(id), r["requestId"], "op {}", r["op"]);
            assert_eq!(json!(Bytes::from(abi)), r["abi"], "op {}", r["op"]);
        }
    }

    #[test]
    fn request_id_moves_with_each_auditor_field() {
        // two values beside the row's own: a word left out or pinned gives one id for both
        let others = [json!(B256::repeat_byte(0x6b)), json!("4"), json!(2)];
        for r in rows() {
            for ((k, v), other) in auditor().into_iter().zip(&others) {
                let mut x = r["request"].clone();
                x["op"][k] = other.clone();
                let two = payment(&x).unwrap();
                x["op"][k] = v;
                let (abi, id) = payment(&x).unwrap();
                assert_ne!(id, two.1, "op {}: {k}", r["op"]);
                assert_ne!(abi, two.0, "op {}: {k}", r["op"]);
                assert_ne!(json!(id), r["requestId"], "op {}: {k}", r["op"]);
                assert_ne!(json!(Bytes::from(abi)), r["abi"], "op {}: {k}", r["op"]);
            }
        }
    }

    #[test]
    fn payment_without_an_auditor_field_is_bad_request() {
        for r in rows() {
            for (k, _) in auditor() {
                let mut x = r["request"].clone();
                x["op"].as_object_mut().unwrap().remove(k).unwrap();
                assert!(request(&x).is_err(), "op {}: {k}", r["op"]);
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
                assert!(payment(&x).is_err(), "op {}: {at}", r["op"]);
            }
        }
    }

    /// What these bytes have no place for is refused, never dropped; an authentication they cannot hold is an error, no panic.
    #[test]
    fn payment_with_another_field_or_signature_is_bad_request() {
        for r in rows() {
            let q = &r["request"];
            let changed = |f: &dyn Fn(&mut Value)| {
                let mut x = q.clone();
                f(&mut x);
                payment(&x).is_err()
            };
            let word = json!(B256::repeat_byte(7));
            let sig = &q["pqzAuth"];
            for (what, f) in [
                (
                    "amount",
                    &(|x: &mut Value| x["op"]["amount"] = "1".into()) as &dyn Fn(&mut Value),
                ),
                ("recipient", &|x| x["op"]["recipient"] = word.clone()),
                ("unwrap", &|x| x["op"]["unwrap"] = json!({})),
                ("no binding", &|x| {
                    drop(x["op"].as_object_mut().unwrap().remove("binding"))
                }),
                ("version", &|x| x["v"] = 2.into()),
                ("no signature", &|x| {
                    drop(x.as_object_mut().unwrap().remove("pqzAuth"))
                }),
                ("an empty one", &|x| x["pqzAuth"]["signature"] = "0x".into()),
                ("members", &|x| {
                    x["pqzAuth"]["members"] = json!([{"index": 0}])
                }),
                ("another's", &|x| {
                    x["requestSig"] = sig.clone();
                    x.as_object_mut().unwrap().remove("pqzAuth");
                }),
                ("two", &|x| x["poolAuth"] = sig.clone()),
            ] {
                assert!(changed(f), "op {}: {what}", r["op"]);
            }
        }
    }

    #[test]
    fn auditor_field_on_another_entry_is_bad_request() {
        let f =
            include_str!("../../smartcontracts/vectors/pqz-pool/n2304-kmax4096/typed-signer.json");
        let f: Value = serde_json::from_str(f).unwrap();
        let mut others = 0;
        for r in f["verifyWire"].as_array().unwrap() {
            let q = &r["request"];
            assert!(request(q).is_ok(), "{}", r["name"]);
            if q["op"].get("auditorUA").is_some() {
                continue;
            }
            others += 1;
            for (k, v) in auditor() {
                let mut x = q.clone();
                x["op"][k] = v;
                assert!(request(&x).is_err(), "{}: {k}", r["name"]);
            }
        }
        assert_eq!(others, 13);
    }
}
