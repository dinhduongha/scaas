// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The lean routes of a PQZ verifier service and the stores its requests may go through (VS-0007, VS-0010, VS-0020, VS-0036; the
//! client's bounds PQP-0101 and PQP-0102 (c)). A request's bytes are sent as the caller made them; a result is read within its bound,
//! its JSON nesting checked on the raw bytes, and only then parsed. Nothing here trusts a result: the caller checks its verdict and
//! its signature. SPECIFIED on the service's side (`pqz/verdict_wire.json`, `lean`). UNAUDITED.
use crate::endpoint::NodeList;
use crate::error::{EndpointFailure, FailureKind, RpcError};
use crate::http::Http;
use serde::Deserialize;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub const VERIFY_ROUTE: &str = "/v1/pqz-verify";
/// VS-0034: a result's bound, and what frames it in an answer or a store's row.
pub const RESULT_MAX: usize = 64 << 10;
pub(crate) const FRAMING: usize = 1 << 10;
/// A result row in ABI as an element of a store's reply: a JSON string of `0x` and its hex (VS-0036).
const ABI_ELEMENT: usize = 2 * (RESULT_MAX + FRAMING) + 4;
/// An element of a listing of request rows (VS-0036).
const LISTED_MAX: usize = 160;
/// The most a result's JSON nests (VS-0036).
pub(crate) const DEPTH: usize = 6;
/// A request row's: an `msig`'s member `msig` stands five containers below the request, which is one below the row (VS-0005).
pub(crate) const REQUEST_DEPTH: usize = 7;
/// The disclosures, of a built entry and of one with a second auditor: their requests carry the amount, so they go on no store (VS-0030).
const DISCLOSURES: [&str; 2] = ["verifyTransferAmount", "verifyTransferAmountSecondAuditor"];

/// VS-0007's encodings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Json,
    Abi,
}

impl Encoding {
    pub fn content_type(self) -> &'static str {
        match self {
            Encoding::Json => "application/json",
            Encoding::Abi => "application/x-scaas-pqzv-abi",
        }
    }
}

type W = [u8; 32];

/// `PqzVerdict` by its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqzVerdictFields {
    pub token: [u8; 20],
    pub chain_id: u64,
    pub proof_system_id: W,
    pub statement_hash: W,
    pub proof_hash: W,
    pub epoch: u32,
    pub valid_until: u64,
}

/// What a signer answered (VS-0010), as it says and unchecked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqzOutcome {
    /// a single key's verdict with its `UASig`
    Verdict {
        verdict: PqzVerdictFields,
        key_data: Vec<u8>,
        signature: Vec<u8>,
    },
    /// an `msig` member's signature
    Part {
        verdict: PqzVerdictFields,
        index: u16,
        sig: Vec<u8>,
    },
    /// a named code: a hint, it carries no signature
    Refusal { code: String },
}

/// Whether the signer kept the proof behind its verdict (VS-0081). No promise, and no word of it is signed: an endpoint or a store that
/// carries the result can change it. `GET /v1/pqz-kept-proof/…` answers the proof itself, or none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqzKept {
    Kept,
    /// the named reason, `PROOF_STORE_FULL` or `PROOFS_NOT_KEPT`: whoever needs the proof keeps its own copy
    NotKept(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqzResult {
    pub request_id: W,
    pub writer: W,
    pub outcome: PqzOutcome,
    /// `None`: a refusal, or a token whose transactions carry their proofs
    pub kept: Option<PqzKept>,
}

/// The two fields that say it, as a result has them: a reason where the proof is not kept and nowhere else, a name of 1 to 64 characters
/// of `A`-`Z`, `0`-`9` and `_`; `None`: neither form.
fn kept_of(kept: bool, reason: String) -> Option<PqzKept> {
    let name = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
    match (kept, reason.len()) {
        (true, 0) => Some(PqzKept::Kept),
        (false, 1..=64) if reason.bytes().all(name) => Some(PqzKept::NotKept(reason)),
        _ => None,
    }
}

/// An endpoint's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyAnswer {
    /// its record is not final yet
    Pending,
    Final(Box<PqzResult>),
    /// no record: the code of the error body, and its status
    Refused {
        status: u16,
        code: String,
    },
}

mod json {
    use super::*;
    use serde::de::Error;

    pub fn bytes<'d, D: serde::Deserializer<'d>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        let h = s.strip_prefix("0x").filter(|h| h.len() % 2 == 0);
        let h = h.ok_or_else(|| D::Error::custom("no 0x hex"))?.as_bytes();
        let nibble = |b: u8| (b as char).to_digit(16).map(|x| x as u8);
        h.chunks(2)
            .map(|c| match c {
                [a, b] => Some(nibble(*a)? << 4 | nibble(*b)?),
                _ => None,
            })
            .collect::<Option<_>>()
            .ok_or_else(|| D::Error::custom("no 0x hex"))
    }

    fn fixed<'d, const N: usize, D: serde::Deserializer<'d>>(d: D) -> Result<[u8; N], D::Error> {
        let b = bytes(d)?;
        b.try_into().map_err(|_| D::Error::custom("another length"))
    }

    fn decimal<'d, D: serde::Deserializer<'d>>(d: D) -> Result<u64, D::Error> {
        let s = String::deserialize(d)?;
        let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let n = s.parse().ok().filter(|_| digits);
        n.ok_or_else(|| D::Error::custom("no decimal string"))
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    pub struct Verdict {
        #[serde(deserialize_with = "fixed")]
        token: [u8; 20],
        chain_id: u64,
        #[serde(deserialize_with = "fixed")]
        proof_system_id: W,
        #[serde(deserialize_with = "fixed")]
        statement_hash: W,
        #[serde(deserialize_with = "fixed")]
        proof_hash: W,
        pqz_verifier_epoch: u32,
        #[serde(deserialize_with = "decimal")]
        valid_until: u64,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct Sig {
        #[serde(deserialize_with = "bytes")]
        key_data: Vec<u8>,
        #[serde(deserialize_with = "bytes")]
        signature: Vec<u8>,
        members: [(); 0],
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Part {
        index: u16,
        members: [(); 0],
        #[serde(deserialize_with = "bytes")]
        sig: Vec<u8>,
    }

    /// VS-0010's error body.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Refusal {
        error: String,
        code: String,
        #[serde(rename = "detail")]
        _detail: String,
    }

    impl Refusal {
        /// `None`: two names of one refusal.
        pub fn code(self) -> Option<String> {
            (self.error == self.code).then_some(self.code)
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    pub struct Wire {
        v: u8,
        #[serde(deserialize_with = "fixed")]
        request_id: W,
        #[serde(deserialize_with = "fixed")]
        writer: W,
        outcome: String,
        pqz_verdict: Option<Verdict>,
        pqz_verdict_sig: Option<Sig>,
        part: Option<Part>,
        refusal: Option<Refusal>,
        kept: Option<bool>,
        kept_reason: Option<String>,
    }

    /// VS-0034's row.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    pub struct Row {
        pub v: u8,
        #[serde(deserialize_with = "fixed")]
        pub request_id: W,
        #[serde(deserialize_with = "fixed")]
        pub writer: W,
        #[serde(rename = "expiresAt", deserialize_with = "decimal")]
        pub _expires_at: u64,
        pub result: Wire,
    }

    /// What a store reads of a request row, whatever else it holds.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct RequestHead {
        #[serde(deserialize_with = "fixed")]
        pub verifier: W,
        #[serde(deserialize_with = "decimal")]
        pub expires_at: u64,
    }

    /// The same of a result row.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ResultHead {
        #[serde(deserialize_with = "fixed")]
        pub writer: W,
        #[serde(deserialize_with = "fixed")]
        pub request_id: W,
        #[serde(deserialize_with = "decimal")]
        pub expires_at: u64,
    }

    /// An element of a listing.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    pub struct Listed {
        #[serde(deserialize_with = "fixed")]
        pub row_id: W,
        #[serde(deserialize_with = "decimal")]
        pub expires_at: u64,
    }

    impl Wire {
        /// `None`: another version, or a field the outcome does not name, or one it does and lacks.
        pub fn read(self) -> Option<PqzResult> {
            let of = |v: Verdict| PqzVerdictFields {
                token: v.token,
                chain_id: v.chain_id,
                proof_system_id: v.proof_system_id,
                statement_hash: v.statement_hash,
                proof_hash: v.proof_hash,
                epoch: v.pqz_verifier_epoch,
                valid_until: v.valid_until,
            };
            let fields = (
                self.pqz_verdict,
                self.pqz_verdict_sig,
                self.part,
                self.refusal,
            );
            let outcome = match (self.outcome.as_str(), fields) {
                ("verdict", (Some(v), Some(s), None, None)) => {
                    let [] = s.members;
                    PqzOutcome::Verdict {
                        verdict: of(v),
                        key_data: s.key_data,
                        signature: s.signature,
                    }
                }
                ("part", (Some(v), None, Some(p), None)) => {
                    let [] = p.members;
                    PqzOutcome::Part {
                        verdict: of(v),
                        index: p.index,
                        sig: p.sig,
                    }
                }
                ("refusal", (None, None, None, Some(r))) => PqzOutcome::Refusal { code: r.code()? },
                _ => return None,
            };
            let kept = match (self.kept, self.kept_reason) {
                (None, None) => None,
                (Some(_), _) if matches!(outcome, PqzOutcome::Refusal { .. }) => return None,
                (Some(true), None) => Some(PqzKept::Kept),
                (Some(false), Some(why)) => Some(kept_of(false, why)?),
                _ => return None,
            };
            (self.v == 1).then_some(PqzResult {
                request_id: self.request_id,
                writer: self.writer,
                outcome,
                kept,
            })
        }
    }
}

#[cfg(feature = "evm")]
mod abi {
    use super::*;
    use alloy::sol_types::SolValue;

    alloy::sol! {
        #[derive(Default, PartialEq)]
        struct Verdict {
            address token; uint256 chainId; bytes32 proofSystemId; bytes32 statementHash; bytes32 proofHash;
            uint32 pqzVerifierEpoch; uint64 validUntil;
        }
        #[derive(Default, PartialEq)]
        struct Inner { uint16 index; bytes sig; }
        #[derive(Default, PartialEq)]
        struct Member { uint16 index; Inner[] members; bytes sig; }
        #[derive(Default, PartialEq)]
        struct Sig { bytes keyData; bytes signature; Member[] members; }
        #[derive(Default, PartialEq)]
        struct Refusal { string error; string code; string detail; }
        #[derive(Default, PartialEq)]
        struct Wire {
            uint8 v; bytes32 requestId; bytes32 writer; uint8 outcome; Verdict pqzVerdict; Sig pqzVerdictSig; Member part;
            Refusal refusal;
        }
        struct Row { uint8 v; bytes32 requestId; bytes32 writer; uint64 expiresAt; Wire result; }
        // of a token whose transactions may carry the proof's hash alone (VS-0081)
        struct KeptWire {
            uint8 v; bytes32 requestId; bytes32 writer; uint8 outcome; Verdict pqzVerdict; Sig pqzVerdictSig; Member part;
            Refusal refusal; bool kept; string keptReason;
        }
        struct KeptRow { uint8 v; bytes32 requestId; bytes32 writer; uint64 expiresAt; KeptWire result; }
    }

    /// `T` of `b`, if `b` is its own encoding of what it holds.
    fn whole<T: SolValue + From<<T::SolType as alloy::sol_types::SolType>::RustType>>(
        b: &[u8],
    ) -> Option<T> {
        T::abi_decode(b).ok().filter(|w| w.abi_encode() == b)
    }

    /// `None`: bytes that are not the encoding of what they decode to, or a field set the outcome does not name.
    pub fn result(b: &[u8]) -> Option<PqzResult> {
        match whole::<Wire>(b) {
            Some(w) => read(w, None),
            None => kept(whole::<KeptWire>(b)?),
        }
    }

    /// The longer result: the shorter one's fields, and whether the proof is kept, which a refusal does not say.
    fn kept(w: KeptWire) -> Option<PqzResult> {
        let kept = kept_of(w.kept, w.keptReason)?;
        let w = Wire {
            v: w.v,
            requestId: w.requestId,
            writer: w.writer,
            outcome: w.outcome,
            pqzVerdict: w.pqzVerdict,
            pqzVerdictSig: w.pqzVerdictSig,
            part: w.part,
            refusal: w.refusal,
        };
        read(w, Some(kept)).filter(|r| !matches!(r.outcome, PqzOutcome::Refusal { .. }))
    }

    pub fn row(b: &[u8]) -> Option<(u8, W, W, PqzResult)> {
        if let Some(r) = whole::<Row>(b) {
            return Some((r.v, r.requestId.0, r.writer.0, read(r.result, None)?));
        }
        let r = whole::<KeptRow>(b)?;
        Some((r.v, r.requestId.0, r.writer.0, kept(r.result)?))
    }

    fn read(w: Wire, kept: Option<PqzKept>) -> Option<PqzResult> {
        let v = &w.pqzVerdict;
        let verdict = || {
            Some(PqzVerdictFields {
                token: v.token.into_array(),
                chain_id: v.chainId.try_into().ok()?,
                proof_system_id: v.proofSystemId.0,
                statement_hash: v.statementHash.0,
                proof_hash: v.proofHash.0,
                epoch: v.pqzVerifierEpoch,
                valid_until: v.validUntil,
            })
        };
        let (no_sig, no_part, no_refusal) = (
            w.pqzVerdictSig == Sig::default(),
            w.part == Member::default(),
            w.refusal == Refusal::default(),
        );
        let outcome = match w.outcome {
            1 if no_part && no_refusal && w.pqzVerdictSig.members.is_empty() => {
                PqzOutcome::Verdict {
                    verdict: verdict()?,
                    key_data: w.pqzVerdictSig.keyData.to_vec(),
                    signature: w.pqzVerdictSig.signature.to_vec(),
                }
            }
            2 if no_sig && no_refusal && w.part.members.is_empty() => PqzOutcome::Part {
                verdict: verdict()?,
                index: w.part.index,
                sig: w.part.sig.to_vec(),
            },
            3 if no_sig
                && no_part
                && *v == Verdict::default()
                && w.refusal.error == w.refusal.code =>
            {
                PqzOutcome::Refusal {
                    code: w.refusal.code,
                }
            }
            _ => return None,
        };
        (w.v == 1).then_some(PqzResult {
            request_id: w.requestId.0,
            writer: w.writer.0,
            outcome,
            kept,
        })
    }
}

/// Which encoding these bytes are in: a JSON object opens with a brace, an ABI tuple with its offset word.
pub(crate) fn encoding(b: &[u8]) -> Encoding {
    let first = b.iter().find(|c| !c.is_ascii_whitespace());
    if first.is_some_and(|c| *c == b'{') {
        Encoding::Json
    } else {
        Encoding::Abi
    }
}

fn shallow(b: &[u8]) -> Result<(), FailureKind> {
    nested_within(b, DEPTH)
}

/// The most containers, the outer one counted.
pub(crate) fn nested_within(b: &[u8], depth: usize) -> Result<(), FailureKind> {
    match scaas_ua::json::depth_within(b, depth) {
        Ok(()) => Ok(()),
        Err(scaas_ua::json::DepthError::Deep) => Err(FailureKind::AnswerTooDeep),
        Err(scaas_ua::json::DepthError::Unbalanced) => Err(FailureKind::AnswerMalformed),
    }
}

/// A result's bytes read: its bound and, for JSON, its nesting before any parse.
pub fn read_result(b: &[u8]) -> Result<PqzResult, FailureKind> {
    if b.len() > RESULT_MAX {
        return Err(FailureKind::AnswerTooLarge);
    }
    let r = match encoding(b) {
        Encoding::Json => {
            shallow(b)?;
            serde_json::from_slice::<json::Wire>(b)
                .ok()
                .and_then(json::Wire::read)
        }
        #[cfg(feature = "evm")]
        Encoding::Abi => abi::result(b),
        #[cfg(not(feature = "evm"))]
        Encoding::Abi => None,
    };
    r.ok_or(FailureKind::AnswerMalformed)
}

/// A result row of a store, for the request `id` of the signer `writer` (VS-0034); `None`: a row a reader skips.
pub fn read_row(b: &[u8], writer: &W, id: &W) -> Option<PqzResult> {
    if b.len() > RESULT_MAX + FRAMING {
        return None;
    }
    let (v, request_id, by, r) = match encoding(b) {
        Encoding::Json => {
            shallow(b).ok()?;
            let r: json::Row = serde_json::from_slice(b).ok()?;
            (r.v, r.request_id, r.writer, r.result.read()?)
        }
        #[cfg(feature = "evm")]
        Encoding::Abi => abi::row(b)?,
        #[cfg(not(feature = "evm"))]
        Encoding::Abi => return None,
    };
    let named = (request_id, by) == (*id, *writer) && (r.request_id, r.writer) == (*id, *writer);
    (v == 1 && named).then_some(r)
}

/// Word `i` of a row in ABI, a tuple behind its offset word.
fn word_at(b: &[u8], i: usize) -> Option<W> {
    let head = b.get(..32)?;
    let tuple = head[..31].iter().all(|x| *x == 0) && head[31] == 32;
    b.get(32 * i..32 * (i + 1))?
        .try_into()
        .ok()
        .filter(|_| tuple)
}

fn seconds(w: W) -> Option<u64> {
    let (high, low) = w.split_at(24);
    let low = u64::from_be_bytes(low.try_into().ok()?);
    high.iter().all(|x| *x == 0).then_some(low)
}

/// A request row's verifier and expiry, as a store reads them (VS-0032); its bound and its nesting are the caller's to check first.
pub(crate) fn request_head(b: &[u8], as_: Encoding) -> Option<(W, u64)> {
    match as_ {
        Encoding::Json => {
            let h: json::RequestHead = serde_json::from_slice(b).ok()?;
            Some((h.verifier, h.expires_at))
        }
        Encoding::Abi => Some((word_at(b, 2)?, seconds(word_at(b, 3)?)?)),
    }
}

/// A result row's writer, request and expiry (VS-0034), under the same rule.
pub(crate) fn result_head(b: &[u8], as_: Encoding) -> Option<(W, W, u64)> {
    match as_ {
        Encoding::Json => {
            let h: json::ResultHead = serde_json::from_slice(b).ok()?;
            Some((h.writer, h.request_id, h.expires_at))
        }
        Encoding::Abi => Some((word_at(b, 3)?, word_at(b, 2)?, seconds(word_at(b, 4)?)?)),
    }
}

/// The endpoints of one signer.
#[derive(Clone)]
pub struct VerifyClient {
    list: Arc<NodeList>,
    http: Http,
}

impl VerifyClient {
    /// `EndpointScheme`: an endpoint that is not HTTPS (a loopback one excepted: its request leaves the machine by no wire).
    pub fn new(list: NodeList) -> Result<Self, RpcError> {
        for e in list.endpoints() {
            let local = match e.url().host() {
                Some(url::Host::Ipv4(a)) => a.is_loopback(),
                Some(url::Host::Ipv6(a)) => a.is_loopback(),
                Some(url::Host::Domain(d)) => d == "localhost",
                None => false,
            };
            if e.url().scheme() != "https" && !local {
                return Err(RpcError::EndpointScheme);
            }
        }
        Ok(Self {
            http: Http::new(list.timeout_ms)?,
            list: Arc::new(list),
        })
    }

    /// How many endpoints; each call names one, so that the caller takes the next by the answer (PQP-0100).
    pub fn endpoints(&self) -> usize {
        self.list.len()
    }

    /// `POST /v1/pqz-verify` to endpoint `i`: `body` as it is, in `encoding`.
    pub async fn post(
        &self,
        i: usize,
        body: &[u8],
        encoding: Encoding,
    ) -> Result<VerifyAnswer, EndpointFailure> {
        let post = reqwest::Method::POST;
        self.ask(i, post, VERIFY_ROUTE, Some(body.to_vec()), encoding)
            .await
    }

    /// `GET /v1/pqz-verify/{requestId}` of endpoint `i`.
    pub async fn fetch(&self, i: usize, id: &W) -> Result<VerifyAnswer, EndpointFailure> {
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let route = format!("{VERIFY_ROUTE}/0x{hex}");
        self.ask(i, reqwest::Method::GET, &route, None, Encoding::Json)
            .await
    }

    async fn ask(
        &self,
        i: usize,
        method: reqwest::Method,
        route: &str,
        body: Option<Vec<u8>>,
        encoding: Encoding,
    ) -> Result<VerifyAnswer, EndpointFailure> {
        let ctype = encoding.content_type();
        let cap = RESULT_MAX + FRAMING;
        // a 5xx keeps its body: its code is what the caller acts on
        let (status, b) = self
            .http
            .raw_any(&self.list, i, method, route, body, ctype, cap, None, None)
            .await?;
        let bad = |k: FailureKind| EndpointFailure::new(i, k, "the verifier's answer");
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Pending {
            status: String,
        }

        match status {
            200 => read_result(&b)
                .map(|r| VerifyAnswer::Final(Box::new(r)))
                .map_err(bad),
            202 => {
                shallow(&b).map_err(bad)?;
                let p: Option<Pending> = serde_json::from_slice(&b).ok();
                let pending = p.is_some_and(|p| p.status == "pending");
                pending
                    .then_some(VerifyAnswer::Pending)
                    .ok_or_else(|| bad(FailureKind::AnswerMalformed))
            }
            400.. => {
                // the service's own body alone is its refusal; another's (a proxy's) is a transport fault
                let r = shallow(&b)
                    .ok()
                    .and_then(|()| serde_json::from_slice::<json::Refusal>(&b).ok());
                match r.and_then(json::Refusal::code) {
                    Some(code) => Ok(VerifyAnswer::Refused { status, code }),
                    None => Err(EndpointFailure::new(
                        i,
                        FailureKind::Http,
                        &format!("HTTP {status}"),
                    )),
                }
            }
            _ => Err(bad(FailureKind::AnswerMalformed)),
        }
    }
}

/// What a store answers with.
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, FailureKind>> + Send + 'a>>;
/// A store's reply as it arrives.
pub type StoreReply = Pin<Box<dyn futures::Stream<Item = Result<Vec<u8>, FailureKind>> + Send>>;

/// A reply an adapter holds whole.
pub fn whole(body: Vec<u8>) -> StoreReply {
    Box::pin(futures::stream::iter([Ok(body)]))
}

/// The result row `row` as an element of a reply of several (VS-0036): a JSON row as it was put, an ABI row a JSON string of `0x`
/// and its bytes in lowercase hex.
pub fn element(row: &[u8], as_: Encoding) -> Vec<u8> {
    match as_ {
        Encoding::Json => row.to_vec(),
        Encoding::Abi => {
            let hex: String = row.iter().map(|b| format!("{b:02x}")).collect();
            format!(r#""0x{hex}""#).into_bytes()
        }
    }
}

/// The row an element of a reply is, as [`element`] wrote it; `None`: a string that is no ABI row's, which a reader skips.
fn row_of(element: &[u8]) -> Option<Vec<u8>> {
    if element.first() != Some(&b'"') {
        return Some(element.to_vec());
    }
    // lowercase hex and nothing else: an escape is another spelling
    if element
        .iter()
        .any(|b| b.is_ascii_uppercase() || *b == b'\\')
    {
        return None;
    }
    let row = json::bytes(&mut serde_json::Deserializer::from_slice(element)).ok()?;
    (encoding(&row) == Encoding::Abi).then_some(row)
}

/// A store of requests and results as a client uses it (VS-0036): every backend is an adapter of it and none is named here. It may
/// withhold, delay or drop; nothing it returns is trusted.
pub trait VerifyStore: Send + Sync {
    /// Puts a request row, its bytes kept as they are.
    fn put_request<'a>(&'a self, row: &'a [u8], encoding: Encoding) -> StoreFuture<'a, ()>;
    /// The rows under `(writer, requestId)`: one row as it was put, or a JSON array of every row, whatever its encoding, each as
    /// [`element`] writes it (a store that cannot tell its writers apart).
    fn results<'a>(&'a self, writer: &'a W, id: &'a W) -> StoreFuture<'a, StoreReply>;
}

/// A request row as a listing names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListedRow {
    pub row_id: W,
    pub expires_at: u64,
}

/// The whole store as a signer uses it (VS-0036): [`VerifyStore`]'s two calls and these five. A credential belongs to a handle, never
/// to a call. Listing and reading take none, and neither does putting a request; deleting a request row and putting or deleting a
/// result row are `NoCredential` on a handle without the signer's, where the adapter has credentials. A row past its `expiresAt` is
/// refused, never listed and never returned.
pub trait Mailbox: VerifyStore {
    /// The request rows naming `verifier`: a JSON array of `{rowId, expiresAt}`, each within 160 bytes.
    fn list_requests<'a>(&'a self, verifier: &'a W) -> StoreFuture<'a, StoreReply>;
    /// The request row of the id `row_id` with the content type it was put in.
    fn request<'a>(&'a self, row_id: &'a W) -> StoreFuture<'a, Option<(StoreReply, Encoding)>>;
    fn delete_request<'a>(&'a self, row_id: &'a W) -> StoreFuture<'a, ()>;
    /// Puts a result row where its `(writer, requestId)` has none; where it has one, that one stays and the call is well.
    fn put_result<'a>(&'a self, row: &'a [u8], encoding: Encoding) -> StoreFuture<'a, ()>;
    fn delete_result<'a>(&'a self, writer: &'a W, id: &'a W) -> StoreFuture<'a, ()>;
}

/// The request rows a store lists for `verifier`, at most `list_max` of them, read as [`results`] reads its rows.
pub async fn listed(
    store: &dyn Mailbox,
    verifier: &W,
    list_max: usize,
) -> Result<Vec<ListedRow>, FailureKind> {
    let reply = store.list_requests(verifier).await?;
    let mut out = vec![];
    let mut take = |b: &[u8]| {
        let row: Option<json::Listed> = shallow(b)
            .ok()
            .and_then(|()| serde_json::from_slice(b).ok());
        out.extend(row.map(|r| ListedRow {
            row_id: r.row_id,
            expires_at: r.expires_at,
        }));
    };
    elements(
        reply,
        Rows::new(list_max, LISTED_MAX, LISTED_MAX),
        &mut take,
    )
    .await?;
    Ok(out)
}

/// The request row of the id `row_id`, no more of it read than `limit` allows its encoding; other bytes than the id's are
/// `AnswerMalformed`.
pub async fn request_row(
    store: &dyn Mailbox,
    row_id: &W,
    limit: impl Fn(Encoding) -> usize,
) -> Result<Option<(Vec<u8>, Encoding)>, FailureKind> {
    use futures::StreamExt;
    let Some((mut reply, encoding)) = store.request(row_id).await? else {
        return Ok(None);
    };
    let (max, mut row) = (limit(encoding), vec![]);
    while let Some(chunk) = reply.next().await {
        let chunk = chunk?;
        if chunk.len() > max - row.len() {
            return Err(FailureKind::AnswerTooLarge);
        }
        row.extend(chunk);
    }
    if scaas_ua::keccak256(&row) != *row_id {
        return Err(FailureKind::AnswerMalformed);
    }
    Ok(Some((row, encoding)))
}

/// Puts the request row of an operation of `entry`; `Argument`: a disclosure, which goes on no store.
pub async fn put(
    store: &dyn VerifyStore,
    entry: &str,
    row: &[u8],
    encoding: Encoding,
) -> Result<(), RpcError> {
    if DISCLOSURES.contains(&entry) {
        return Err(RpcError::argument(
            "a disclosure's request goes on no store",
        ));
    }
    store
        .put_request(row, encoding)
        .await
        .map_err(|k| RpcError::EndpointAllFailed {
            last: Some(EndpointFailure::new(0, k, "the store")),
            failover_revert: None,
        })
}

/// The results of `(writer, id)` a store returns, each within its own bound, at most `list_max` of them; a row that is over it, is
/// deeper, does not parse or names another request is skipped, and an element over its bound ends the reading there.
pub async fn results(
    store: &dyn VerifyStore,
    writer: &W,
    id: &W,
    list_max: usize,
) -> Result<Vec<PqzResult>, FailureKind> {
    let reply = store.results(writer, id).await?;
    let mut out = vec![];
    let mut take = |b: &[u8]| out.extend(row_of(b).and_then(|b| read_row(&b, writer, id)));
    let rows = Rows::new(list_max, RESULT_MAX + FRAMING, ABI_ELEMENT);
    elements(reply, rows, &mut take).await?;
    Ok(out)
}

/// Hands each element of `reply` to `take` as it is whole; the reading ends at the first bound of `rows` it meets.
async fn elements(
    mut reply: StoreReply,
    mut rows: Rows,
    take: &mut (impl FnMut(&[u8]) + Send),
) -> Result<(), FailureKind> {
    use futures::StreamExt;
    while let Some(chunk) = reply.next().await {
        if !rows.push(&chunk?, take) {
            return Ok(());
        }
    }
    rows.end(take);
    Ok(())
}

/// The elements of a collection reply cut out of its bytes as they arrive, never held whole: at most one element is kept.
struct Rows {
    left: usize,
    /// the most bytes of one element, and of one that is a string
    element: usize,
    text: usize,
    /// bytes still accepted: every element's bound and 1 KiB of framing
    budget: usize,
    held: Vec<u8>,
    array: Option<bool>,
    depth: usize,
    string: bool,
    escaped: bool,
}

impl Rows {
    fn new(list_max: usize, element: usize, text: usize) -> Self {
        Rows {
            left: list_max,
            element,
            text,
            budget: list_max
                .saturating_mul(element.max(text))
                .saturating_add(FRAMING),
            held: vec![],
            array: None,
            depth: 0,
            string: false,
            escaped: false,
        }
    }

    /// Whether the reading goes on.
    fn push(&mut self, chunk: &[u8], take: &mut impl FnMut(&[u8])) -> bool {
        for &b in chunk {
            let Some(left) = self.budget.checked_sub(1) else {
                return false;
            };
            self.budget = left;
            let array = *match self.array {
                None if b.is_ascii_whitespace() => continue,
                None => {
                    let array = self.array.insert(b == b'[');
                    if *array {
                        continue;
                    }
                    array
                }
                Some(ref a) => a,
            };
            if array && self.depth == 0 && !self.string {
                match b {
                    // the collection's end, or a close nothing opened
                    b']' | b'}' => return false,
                    // what no brace or quote closed is no row
                    b',' => {
                        self.held.clear();
                        continue;
                    }
                    b if b.is_ascii_whitespace() => continue,
                    _ => {}
                }
            }
            let text = array && self.held.first() == Some(&b'"');
            if self.held.len() == if text { self.text } else { self.element } {
                return false; // the element is over its bound: dropped unparsed, and nothing after it is read
            }
            self.held.push(b);
            if !array {
                continue;
            }
            let closes = match b {
                _ if self.escaped => {
                    self.escaped = false;
                    false
                }
                b'\\' if self.string => {
                    self.escaped = true;
                    false
                }
                b'"' => {
                    self.string = !self.string;
                    !self.string
                }
                b'{' | b'[' if !self.string => {
                    self.depth += 1;
                    false
                }
                b'}' | b']' if !self.string => {
                    self.depth -= 1;
                    true
                }
                _ => false,
            };
            if closes && self.depth == 0 {
                take(&self.held);
                self.held.clear();
                self.left = self.left.saturating_sub(1);
                if self.left == 0 {
                    return false;
                }
            }
        }
        true
    }

    fn end(self, take: &mut impl FnMut(&[u8])) {
        // a row on its own is its bytes as put, never a string
        if self.array == Some(false) && self.held.first() != Some(&b'"') {
            take(&self.held);
        }
    }
}
