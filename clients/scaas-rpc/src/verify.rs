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
const FRAMING: usize = 1 << 10;
/// The most a result's JSON nests (VS-0036).
const DEPTH: usize = 6;
/// The disclosure: its request carries the amount, so it goes on no store (VS-0030).
const DISCLOSURE: &str = "verifyTransferAmount";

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqzResult {
    pub request_id: W,
    pub writer: W,
    pub outcome: PqzOutcome,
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

    fn bytes<'d, D: serde::Deserializer<'d>>(d: D) -> Result<Vec<u8>, D::Error> {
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
            (self.v == 1).then_some(PqzResult {
                request_id: self.request_id,
                writer: self.writer,
                outcome,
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
    }

    /// `None`: bytes that are not the encoding of what they decode to, or a field set the outcome does not name.
    pub fn result(b: &[u8]) -> Option<PqzResult> {
        let w = Wire::abi_decode(b).ok()?;
        (w.abi_encode() == b).then(|| read(w))?
    }

    pub fn row(b: &[u8]) -> Option<(u8, W, W, PqzResult)> {
        let r = Row::abi_decode(b).ok()?;
        let whole = r.abi_encode() == b;
        whole.then_some((r.v, r.requestId.0, r.writer.0, read(r.result)?))
    }

    fn read(w: Wire) -> Option<PqzResult> {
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
        })
    }
}

/// Which encoding these bytes are in: a JSON object opens with a brace, an ABI tuple with its offset word.
fn encoding(b: &[u8]) -> Encoding {
    let first = b.iter().find(|c| !c.is_ascii_whitespace());
    if first.is_some_and(|c| *c == b'{') {
        Encoding::Json
    } else {
        Encoding::Abi
    }
}

fn shallow(b: &[u8]) -> Result<(), FailureKind> {
    match scaas_ua::json::depth_within(b, DEPTH) {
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

/// A store of requests and results as a client uses it (VS-0036): every backend is an adapter of it and none is named here. It may
/// withhold, delay or drop; nothing it returns is trusted.
pub trait VerifyStore: Send + Sync {
    /// Puts a request row, its bytes kept as they are.
    fn put_request<'a>(&'a self, row: &'a [u8], encoding: Encoding) -> StoreFuture<'a, ()>;
    /// The rows under `(writer, requestId)`: one row, or a JSON array of rows (a store that cannot tell its writers apart).
    fn results<'a>(&'a self, writer: &'a W, id: &'a W) -> StoreFuture<'a, StoreReply>;
}

/// Puts the request row of an operation of `entry`; `Argument`: a disclosure, which goes on no store.
pub async fn put(
    store: &dyn VerifyStore,
    entry: &str,
    row: &[u8],
    encoding: Encoding,
) -> Result<(), RpcError> {
    if entry == DISCLOSURE {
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
    use futures::StreamExt;
    let mut reply = store.results(writer, id).await?;
    let (mut rows, mut out) = (Rows::new(list_max), vec![]);
    while let Some(chunk) = reply.next().await {
        let more = rows.push(&chunk?, &mut |b| out.extend(read_row(b, writer, id)));
        if !more {
            return Ok(out);
        }
    }
    rows.end(&mut |b| out.extend(read_row(b, writer, id)));
    Ok(out)
}

/// The elements of a collection reply cut out of its bytes as they arrive, never held whole: at most one element is kept.
struct Rows {
    left: usize,
    /// bytes still accepted: every element's bound and 1 KiB of framing
    budget: usize,
    held: Vec<u8>,
    array: Option<bool>,
    depth: usize,
    string: bool,
    escaped: bool,
}

impl Rows {
    fn new(list_max: usize) -> Self {
        Rows {
            left: list_max,
            budget: list_max
                .saturating_mul(RESULT_MAX + FRAMING)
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
                    // what no brace closed is no row
                    b',' => {
                        self.held.clear();
                        continue;
                    }
                    b if b.is_ascii_whitespace() => continue,
                    _ => {}
                }
            }
            if self.held.len() == RESULT_MAX + FRAMING {
                return false; // the element is over its bound: dropped unparsed, and nothing after it is read
            }
            self.held.push(b);
            if !array {
                continue;
            }
            match b {
                _ if self.escaped => self.escaped = false,
                b'\\' if self.string => self.escaped = true,
                b'"' => self.string = !self.string,
                b'{' | b'[' if !self.string => self.depth += 1,
                b'}' | b']' if !self.string => {
                    self.depth -= 1;
                    if self.depth == 0 {
                        take(&self.held);
                        self.held.clear();
                        self.left = self.left.saturating_sub(1);
                        if self.left == 0 {
                            return false;
                        }
                    }
                }
                _ => {}
            }
        }
        true
    }

    fn end(self, take: &mut impl FnMut(&[u8])) {
        if self.array == Some(false) {
            take(&self.held);
        }
    }
}
