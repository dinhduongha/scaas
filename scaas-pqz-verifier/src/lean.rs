// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The wire of the lean routes (VS-0001, VS-0007, VS-0010, VS-0020): the request's head decoded strictly, the request of a step 2 and of
//! a taxed pool payment (PPX-0063) in ABI, a result written in both encodings, the routes' codes and statuses. SPECIFIED: no route serves
//! it yet; the generator of `pqz/verdict_wire.json` writes the file's `lean` rows with it (VWF-0012), and the round that builds the routes
//! takes it over and answers the same rows. Its independent known answers are clientkeys' (`pqz-pool/<set>/typed-signer.json`); the taxed
//! payment has none there yet. UNAUDITED.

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
    struct Unwrap { address underlying; bytes32 recipient; uint256 amount; uint256 minOut; }
    #[derive(Debug, Default)]
    struct Op { string entry; NoteInArgs args; bytes32 binding; uint256 amount; bytes32 recipient; Unwrap unwrap; }
    #[derive(Debug, Default)]
    struct TaxOp { string entry; PayWithTaxArgs args; bytes32 binding; uint256 amount; bytes32 recipient; Unwrap unwrap; }
    #[derive(Debug, Default)]
    struct Inner { uint16 index; bytes sig; }
    #[derive(Debug, Default)]
    struct Member { uint16 index; Inner[] members; bytes sig; }
    #[derive(Debug, Default)]
    struct Sig { bytes keyData; bytes signature; Member[] members; }
    #[derive(Debug, Default)]
    struct RequestWire {
        uint8 v; uint256 chainId; address token; bytes32 verifier; uint32 pqzVerifierEpoch; Op op; bytes statement; bytes proof;
        uint64 verdictValidUntil; uint64 expiresAt; bytes32 subject; Sig pqzAuth; Sig poolAuth; Sig requestSig;
    }
    #[derive(Debug, Default)]
    struct TaxRequestWire {
        uint8 v; uint256 chainId; address token; bytes32 verifier; uint32 pqzVerifierEpoch; TaxOp op; bytes statement; bytes proof;
        uint64 verdictValidUntil; uint64 expiresAt; bytes32 subject; Sig pqzAuth; Sig poolAuth; Sig requestSig;
    }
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
    pqz_auth: Option<Value>,
    pool_auth: Option<Value>,
    request_sig: Option<SigJson>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct OpJson {
    entry: String,
    args: Value,
    binding: Option<B256>,
    amount: Option<String>,
    recipient: Option<B256>,
    unwrap: Option<Value>,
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

/// `abi.encode(PqzVerifyRequestWire)` of the request `r` whose arguments are `args`, and its `requestId` (VS-0002: the same bytes, the
/// authentication empty).
macro_rules! wire {
    ($wire:ident, $op:ident, $r:ident, $args:expr) => {{
        let mut w = $wire {
            v: $r.v,
            chainId: U256::from($r.chain_id),
            token: $r.token,
            verifier: $r.verifier,
            pqzVerifierEpoch: $r.pqz_verifier_epoch,
            op: $op {
                entry: $r.op.entry,
                args: $args,
                ..$op::default()
            },
            statement: $r.statement,
            proof: $r.proof,
            verdictValidUntil: $r.verdict_valid_until,
            expiresAt: $r.expires_at,
            subject: $r.subject,
            ..$wire::default()
        };
        let id = keccak256(w.abi_encode());
        if let Some(s) = $r.request_sig {
            assert!(s.members.is_empty(), "a single key's here");
            w.requestSig = Sig {
                keyData: s.key_data,
                signature: s.signature,
                members: vec![],
            };
        }
        Ok((w.abi_encode(), id))
    }};
}

/// A taxed pool payment's request in ABI and its `requestId`.
pub fn pay_with_tax(body: &Value) -> Result<(Vec<u8>, B256), String> {
    let r: Request = serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
    let args = PayWithTaxArgs::deserialize(&r.op.args).map_err(|e| e.to_string())?;
    wire!(TaxRequestWire, TaxOp, r, args)
}

/// A step 2's request in ABI and its `requestId`.
pub fn note_in(body: &Value) -> Result<(Vec<u8>, B256), String> {
    let r: Request = serde_json::from_value(body.clone()).map_err(|e| e.to_string())?;
    let args = NoteInArgs::deserialize(&r.op.args).map_err(|e| e.to_string())?;
    wire!(RequestWire, Op, r, args)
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
