// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Cosmos (spec §5.3 cosmos row, plan T21) on the family client: the CometBFT RPC endpoints (`status`, `block`,
//! `block_results`: each answer's `result`) and the REST gateways (`params.rest`, a list: owner 2026-11-18), whose GET and POST
//! give each answer's status and JSON for the caller's classes (a smart query's error, a refused simulate, a broadcast's code).
//! The failover of `build`'s reads runs over the REST gateways: their identity is `node_info`'s network (the chain id), their
//! head the latest block's height. Protobuf, events and the transaction classes are the caller's to read.
//!
//! The chain's identity (chain-uid-derived T7b, NET-ALL-0022): set with [`Cosmos::with_genesis`] (the SDK's chain profile; the
//! node sets none), each list also compares the hash of the block at the chain's `initial_height` (never an assumed 1), CometBFT
//! `block?height=` in hex and REST `blocks/<height>` in base64, as 32 bytes. An endpoint whose error answer states that the
//! block is below its lowest height (`height <h> is not available, lowest height is <b>`, `b > h`: CometBFT's `error.data`, the
//! gateway's `message` with `code` 2) is this chain by its chain id, the chain profile constant (CLI-RPC-0003); one whose head is
//! below `initial_height` (CometBFT `status`, the gateway's `code` 3 and its latest block) is another chain; any other answer or
//! failure of the read leaves the identity unread (asked again).
use crate::family::{Client, FamilyError, ANSWER_MAX};
use crate::pool::{BlockChoice, Probe};
use crate::{EndpointFailure, FailureKind};
use serde_json::Value;
use web_time::Instant;

/// One Cosmos network: its CometBFT RPC endpoints and its REST gateways.
pub struct Cosmos {
    pub rpc: Client,
    pub rest: Rest,
}

/// The REST gateways of one Cosmos network, named by its chain id.
pub struct Rest {
    pub client: Client,
    chain_id: String,
    /// the chain's first block: its height (`initial_height`) and its hash, when configured
    genesis: Option<(u64, [u8; 32])>,
}

impl Cosmos {
    pub fn new(rpc: Client, rest: Client, chain_id: &str) -> Self {
        Self {
            rpc,
            rest: Rest {
                client: rest,
                chain_id: chain_id.into(),
                genesis: None,
            },
        }
    }

    /// The chain's identity on both lists: the hash of its first block, at `initial_height` (chain-uid-derived T7b).
    pub fn with_genesis(mut self, initial_height: u64, hash: [u8; 32]) -> Self {
        self.rest.genesis = Some((initial_height, hash));
        self
    }

    /// CometBFT RPC `path` (with its query) on endpoint `i`: its `result`; a status other than 200 or an `error` member is
    /// `FamilyError::Rpc` (the error, else the answer, whole); neither `result` nor `error` is the endpoint's `AnswerMalformed`.
    pub async fn rpc_at(&self, i: usize, path: &str) -> Result<Value, FamilyError> {
        crate::family::admit_first(&self.rpc, self, i).await?;
        self.comet(i, path).await
    }

    /// [`Cosmos::rpc_at`] without the identity check (the CometBFT probe's own reads).
    async fn comet(&self, i: usize, path: &str) -> Result<Value, FamilyError> {
        let (status, v) = json_at(&self.rpc, i, reqwest::Method::GET, path, None, None).await?;
        if status != 200 || v.get("error").is_some_and(|e| !e.is_null()) {
            return Err(FamilyError::Rpc {
                method: path.into(),
                error: v.get("error").cloned().unwrap_or(v),
            });
        }
        // review T26 B-10 (CLI-RPC-0007): an answer without its `result` is the endpoint's malformed answer, never a null result
        match v.get("result").filter(|r| !r.is_null()) {
            Some(r) => Ok(r.clone()),
            None => Err(FamilyError::Failure(EndpointFailure::new(
                i,
                FailureKind::AnswerMalformed,
                "a CometBFT answer without result",
            ))),
        }
    }
}

impl Rest {
    /// GET `path` on gateway `i`: the status and the JSON (`null` for no body).
    pub async fn get(&self, i: usize, path: &str) -> Result<(u16, Value), FamilyError> {
        crate::family::admit_first(&self.client, self, i).await?;
        json_at(&self.client, i, reqwest::Method::GET, path, None, None).await
    }

    /// [`Rest::get`] at block `height`: the request carries `x-cosmos-block-height`, so the gateway answers from the state at
    /// that height (a read set at one height, SDK plan T24.cosmos).
    pub async fn get_at_height(
        &self,
        i: usize,
        path: &str,
        height: u64,
    ) -> Result<(u16, Value), FamilyError> {
        crate::family::admit_first(&self.client, self, i).await?;
        let h = height.to_string();
        let header = Some((HEIGHT, h.as_str()));
        json_at(&self.client, i, reqwest::Method::GET, path, None, header).await
    }

    /// POST `body` (JSON) to `path` on gateway `i`: the status and the JSON.
    pub async fn post(
        &self,
        i: usize,
        path: &str,
        body: &Value,
    ) -> Result<(u16, Value), FamilyError> {
        let b = serde_json::to_vec(body).map_err(|e| {
            FamilyError::Failure(EndpointFailure::new(
                i,
                FailureKind::Transport,
                &e.to_string(),
            ))
        })?;
        crate::family::admit_first(&self.client, self, i).await?;
        json_at(&self.client, i, reqwest::Method::POST, path, Some(b), None).await
    }

    /// A 2xx answer of gateway `i` to `path`, else the endpoint's failure `kind`.
    async fn ok(&self, i: usize, path: &str, kind: FailureKind) -> Result<Value, EndpointFailure> {
        match json_at(&self.client, i, reqwest::Method::GET, path, None, None).await {
            Ok((200..=299, v)) => Ok(v),
            Ok((s, _)) => Err(EndpointFailure::new(i, kind, &format!("{path}: HTTP {s}"))),
            Err(FamilyError::Failure(f)) => Err(f),
            Err(e) => Err(EndpointFailure::new(
                i,
                FailureKind::Transport,
                &e.to_string(),
            )),
        }
    }
}

/// One request: its status (any: the gateway's error answer is its JSON at a 4xx or a 5xx, a refused simulate a 500 with its
/// code) and its JSON (bounded: 16 MiB, depth 64; an empty body is `null`; a body that is not JSON is the endpoint's failure).
async fn json_at(
    c: &Client,
    i: usize,
    method: reqwest::Method,
    path: &str,
    body: Option<Vec<u8>>,
    header: Option<(&str, &str)>,
) -> Result<(u16, Value), FamilyError> {
    let (status, b) = c
        .raw_any_at(
            i,
            method,
            path,
            body,
            "application/json",
            ANSWER_MAX,
            header,
        )
        .await?;
    if b.iter().all(u8::is_ascii_whitespace) {
        return Ok((status, Value::Null));
    }
    let v = crate::http::decode(&b, ANSWER_MAX)
        .map_err(|k| FamilyError::Failure(EndpointFailure::new(i, k, "the answer")))?;
    Ok((status, v))
}

/// The Cosmos SDK gateway's height header: a query answered from the state at that block.
pub const HEIGHT: &str = "x-cosmos-block-height";
const NODE_INFO: &str = "/cosmos/base/tendermint/v1beta1/node_info";
const LATEST: &str = "/cosmos/base/tendermint/v1beta1/blocks/latest";

impl Probe for Rest {
    type Hash = String;
    /// `node_info`'s `default_node_info.network` against the configured chain id.
    async fn same_chain(&self, i: usize, _: Option<Instant>) -> Result<bool, EndpointFailure> {
        let v = self.ok(i, NODE_INFO, FailureKind::IdentityUnread).await?;
        match v["default_node_info"]["network"].as_str() {
            Some(n) if n != self.chain_id => return Ok(false),
            Some(_) => {}
            None => {
                return Err(EndpointFailure::new(
                    i,
                    FailureKind::IdentityUnread,
                    "node_info without default_node_info.network",
                ))
            }
        }
        let Some((h, want)) = self.genesis else {
            return Ok(true);
        };
        let path = format!("/cosmos/base/tendermint/v1beta1/blocks/{h}");
        match json_at(&self.client, i, reqwest::Method::GET, &path, None, None).await {
            Ok((200..=299, v)) => {
                use base64::Engine as _;
                let got = v["block_id"]["hash"]
                    .as_str()
                    .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok());
                first_block(i, got, &want)
            }
            // the block is below the gateway's lowest height (a pruned gateway): the chain id, the chain profile constant
            Ok((_, v)) if v["code"] == 2 && pruned(&v["message"], h) => Ok(true),
            // above the gateway's head, and its head below the first block: not this chain (CLI-RPC-0003)
            Ok((_, v)) if v["code"] == 3 && self.head(i, None).await.is_ok_and(|n| n < h) => {
                Ok(false)
            }
            Ok((s, _)) => Err(EndpointFailure::new(
                i,
                FailureKind::IdentityUnread,
                &format!("{path}: HTTP {s}"),
            )),
            Err(e) => Err(comet_unread(i, e)),
        }
    }
    /// The latest block's height.
    async fn head(&self, i: usize, _: Option<Instant>) -> Result<u64, EndpointFailure> {
        let v = self.ok(i, LATEST, FailureKind::AnswerMalformed).await?;
        v["block"]["header"]["height"]
            .as_str()
            .and_then(|h| h.parse().ok())
            .ok_or_else(|| {
                EndpointFailure::new(
                    i,
                    FailureKind::AnswerMalformed,
                    "latest block without a height",
                )
            })
    }
    async fn named(
        &self,
        i: usize,
        _: BlockChoice,
        d: Option<Instant>,
    ) -> Result<u64, EndpointFailure> {
        self.head(i, d).await
    }
    async fn header(
        &self,
        i: usize,
        n: u64,
        _: Option<Instant>,
    ) -> Result<String, EndpointFailure> {
        let path = format!("/cosmos/base/tendermint/v1beta1/blocks/{n}");
        let v = self.ok(i, &path, FailureKind::AnswerMalformed).await?;
        v["block_id"]["hash"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| {
                EndpointFailure::new(i, FailureKind::AnswerMalformed, "a block without hash")
            })
    }
}

/// The CometBFT endpoints' probe (T24.8: endpoint 0 is checked before its reads, spec §5.3): `status`'s `node_info.network`
/// against the configured chain id, its latest block height, a block's hash.
impl Probe for Cosmos {
    type Hash = String;
    async fn same_chain(&self, i: usize, _: Option<Instant>) -> Result<bool, EndpointFailure> {
        let s = self
            .comet(i, "status")
            .await
            .map_err(|e| comet_unread(i, e))?;
        match s["node_info"]["network"].as_str() {
            Some(n) if n != self.rest.chain_id => return Ok(false),
            Some(_) => {}
            None => {
                return Err(EndpointFailure::new(
                    i,
                    FailureKind::IdentityUnread,
                    "status without node_info.network",
                ))
            }
        }
        let Some((h, want)) = self.rest.genesis else {
            return Ok(true);
        };
        match self.comet(i, &format!("block?height={h}")).await {
            Ok(b) => {
                let got = b["block_id"]["hash"].as_str().and_then(unhex);
                first_block(i, got, &want)
            }
            // the block is below the node's lowest height (a pruned node): the chain id, the chain profile constant
            Err(FamilyError::Rpc { error, .. }) if pruned(&error["data"], h) => Ok(true),
            // the node's head is below the first block: not this chain (CLI-RPC-0003)
            Err(FamilyError::Rpc { .. })
                if s["sync_info"]["latest_block_height"]
                    .as_str()
                    .and_then(|n| n.parse::<u64>().ok())
                    .is_some_and(|n| 0 < n && n < h) =>
            {
                Ok(false)
            }
            Err(FamilyError::Rpc { method, .. }) => Err(EndpointFailure::new(
                i,
                FailureKind::IdentityUnread,
                &format!("{method}: no block, and no statement that it is pruned"),
            )),
            Err(e) => Err(comet_unread(i, e)),
        }
    }
    async fn head(&self, i: usize, _: Option<Instant>) -> Result<u64, EndpointFailure> {
        let s = self
            .comet(i, "status")
            .await
            .map_err(|e| comet_unread(i, e))?;
        s["sync_info"]["latest_block_height"]
            .as_str()
            .and_then(|h| h.parse().ok())
            .ok_or_else(|| {
                EndpointFailure::new(i, FailureKind::AnswerMalformed, "status without a height")
            })
    }
    async fn named(
        &self,
        i: usize,
        _: BlockChoice,
        d: Option<Instant>,
    ) -> Result<u64, EndpointFailure> {
        self.head(i, d).await
    }
    async fn header(
        &self,
        i: usize,
        n: u64,
        _: Option<Instant>,
    ) -> Result<String, EndpointFailure> {
        let b = self
            .comet(i, &format!("block?height={n}"))
            .await
            .map_err(|e| comet_unread(i, e))?;
        b["block_id"]["hash"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| {
                EndpointFailure::new(i, FailureKind::AnswerMalformed, "a block without hash")
            })
    }
}

/// The first block's hash an endpoint served (`None`: absent or not decoded) against the configured one: exactly 32 bytes,
/// else the endpoint's malformed answer.
fn first_block(i: usize, got: Option<Vec<u8>>, want: &[u8; 32]) -> Result<bool, EndpointFailure> {
    match got {
        Some(g) if g.len() == 32 => Ok(g == want),
        _ => Err(EndpointFailure::new(
            i,
            FailureKind::AnswerMalformed,
            "a first block without a 32-byte hash",
        )),
    }
}

/// `text` is exactly the pruned statement for height `h`: `height {h} is not available, lowest height is {b}` with `b > h`
/// (CometBFT's text, which the gateway passes through).
fn pruned(text: &Value, h: u64) -> bool {
    text.as_str()
        .and_then(|t| t.strip_prefix(&format!("height {h} is not available, lowest height is ")))
        .and_then(|b| b.parse::<u64>().ok())
        .is_some_and(|b| b > h)
}

/// Hex (either case, no prefix) to bytes, else `None`.
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|j| u8::from_str_radix(s.get(j..j + 2)?, 16).ok())
        .collect()
}

/// A CometBFT error as the pool's endpoint failure.
fn comet_unread(i: usize, e: FamilyError) -> EndpointFailure {
    match e {
        FamilyError::Failure(f) => f,
        e => EndpointFailure::new(i, FailureKind::Transport, &e.to_string()),
    }
}
