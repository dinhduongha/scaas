// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The scaas-node client (CLI-RPC-0010, spec §6): the gateway routes the node serves, named-field bodies serialised once and never
//! rewritten, the node's error contract read by `code` (else the legacy `error` string), per-endpoint credentials (bearer or
//! NODE-GW-0002's HMAC), no redirects, bounded answers. A client call exists only for a route the node serves.

use crate::endpoint::NodeList;
use crate::error::{EndpointFailure, RpcError};
use crate::http::Http;
use serde_json::Value;
use std::sync::Arc;

/// The body cap of `/v1/ua-metatx` and the DEX routes (the gateway's `DefaultBodyLimit`).
pub const BODY_MAX: usize = 64 << 10;
/// The body cap of a job submission, `/v1/op` (NODE-GW-0008, the node's `OP_BODY_MAX`): the largest PQZ debit as JSON (its proof
/// and ciphertexts at most pqz-stmt's `MAX_INPUT`, 524,288 B, as hex, with the signatures and named fields) with ≈ 20 % headroom.
pub const OP_BODY_MAX: usize = 1_310_720;

/// The body cap of `route`.
fn cap_of(route: &str) -> usize {
    if matches!(route, "/v1/op" | "/v1/jobs") {
        OP_BODY_MAX
    } else {
        BODY_MAX
    }
}
/// A gateway answer's cap.
pub const ANSWER_MAX: usize = 1 << 20;

/// One gateway's answer to a submit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeOutcome {
    /// `202 {"status": "queued", "intent_id"?}`, or `200` (a duplicate)
    Queued {
        status: u16,
        intent_id: Option<String>,
    },
    /// the node's error contract (`NodeRefused`)
    Refused(RpcError),
    /// transport, timeout, a 3xx (never followed), a 5xx, `RPC_UNAVAILABLE`, a malformed answer
    Unreachable(EndpointFailure),
}

/// `POST /v1/ua-metatx`'s body: `{chain, token, contract?, struct?, m, auth}`, `m` and `auth` the values `ua-rs` builds.
#[derive(Debug, Clone, serde::Serialize)]
pub struct UaMetaTxReq {
    pub chain: u64,
    pub token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    #[serde(rename = "struct", skip_serializing_if = "Option::is_none")]
    pub struct_: Option<String>,
    pub m: Value,
    pub auth: Value,
}

/// NODE-SPN-0005's answer: the payer address to send as `x-paid-by` and the approval's expiry (Unix seconds).
#[cfg(feature = "arweave")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayerApproval {
    pub paid_by: String,
    pub expires_at: u64,
}

/// The client of a list of scaas-node gateways, each with its own credential.
#[derive(Clone)]
pub struct NodeClient {
    list: Arc<NodeList>,
    http: Http,
}

impl std::fmt::Debug for NodeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeClient")
            .field("list", &self.list)
            .finish()
    }
}

/// `{"chain": <key>, "op": <op>}`, the op serialised once.
fn ops_body(chain: &str, op: &Value) -> Result<Vec<u8>, RpcError> {
    object(op, "op")?;
    Ok(
        serde_json::to_vec(&serde_json::json!({"chain": chain, "op": op}))
            .expect("a Value serialises"),
    )
}

fn object(v: &Value, what: &str) -> Result<(), RpcError> {
    if v.is_object() {
        Ok(())
    } else {
        Err(RpcError::argument(&format!("{what} is not a JSON object")))
    }
}

impl NodeClient {
    pub fn new(list: NodeList) -> Result<Self, RpcError> {
        Ok(Self {
            http: Http::new(list.timeout_ms)?,
            list: Arc::new(list),
        })
    }

    pub fn list(&self) -> &NodeList {
        &self.list
    }

    /// `POST /v1/op {chain, op}` to gateway `i`: `op` the object `ua-rs` built, serialised once, byte for byte.
    pub async fn submit_op_at(
        &self,
        i: usize,
        chain: u64,
        op: &Value,
    ) -> Result<NodeOutcome, RpcError> {
        object(op, "op")?;
        let body = format!(
            r#"{{"chain":{chain},"op":{}}}"#,
            serde_json::to_string(op).expect("a Value serialises")
        )
        .into_bytes();
        self.submit_at(i, "/v1/op", body).await
    }

    /// `POST /v1/jobs` of the one job `job` to node `i` under its credential (job-api.md §5.1): the `uid` to follow, this job's, or that of
    /// the namespace's live job of the same operation (`DUPLICATE_DIGEST`). `NodeRefused`: any other refusal, of the request or the item.
    pub async fn submit_job_at(&self, i: usize, job: &Value) -> Result<u64, RpcError> {
        object(job, "a job")?;
        let body = format!(r#"{{"jobs":[{job}]}}"#).into_bytes();
        let cap = cap_of("/v1/jobs");
        if body.len() > cap {
            let len = body.len();
            return Err(RpcError::BodyTooLarge { len, cap });
        }
        let post = reqwest::Method::POST;
        let r = self
            .http
            .request(
                &self.list,
                i,
                post,
                "/v1/jobs",
                Some(body),
                ANSWER_MAX,
                None,
            )
            .await;
        let (status, v) = r.map_err(failed)?;
        let item = if (200..300).contains(&status) {
            v["results"][0].clone()
        } else {
            v
        };
        let code = item["code"].as_str().or(item["error"].as_str());
        match (code, item["uid"].as_u64()) {
            (None | Some("DUPLICATE_DIGEST"), Some(uid)) => Ok(uid),
            (Some(_), _) => Err(match answer(i, status.max(400), item) {
                NodeOutcome::Refused(e) => e,
                NodeOutcome::Unreachable(f) => failed(f),
                NodeOutcome::Queued { .. } => RpcError::argument("not a refusal"),
            }),
            (None, None) => Err(failed(EndpointFailure::new(
                i,
                crate::FailureKind::AnswerMalformed,
                "a job's answer without its uid",
            ))),
        }
    }

    /// `GET /v1/jobs/{uid}` of node `i`: the job's `state`, its word (a hint that ends nothing); `None`: none of this namespace.
    pub async fn job_at(&self, i: usize, uid: u64) -> Result<Option<String>, RpcError> {
        let (get, path) = (reqwest::Method::GET, format!("/v1/jobs/{uid}"));
        let r = self
            .http
            .request(&self.list, i, get, &path, None, ANSWER_MAX, None)
            .await;
        let malformed = || {
            let why = "a job without its state, or another job";
            failed(EndpointFailure::new(
                i,
                crate::FailureKind::AnswerMalformed,
                why,
            ))
        };
        match r.map_err(failed)? {
            (404, _) => Ok(None),
            (s, v) if (200..300).contains(&s) => match v["state"].as_str() {
                Some(state) if v["uid"].as_u64() == Some(uid) => {
                    Ok(Some(crate::error::endpoint_text(state)))
                }
                _ => Err(malformed()),
            },
            (s, v) => Err(match answer(i, s, v) {
                NodeOutcome::Refused(e) => e,
                NodeOutcome::Unreachable(f) => failed(f),
                NodeOutcome::Queued { .. } => malformed(),
            }),
        }
    }

    /// `POST /v1/ops {chain, op}` to gateway `i` (plan T28): `chain` a family chain key (`sui:testnet`), `op` the family's
    /// `signed_op` payload, serialised once, byte for byte.
    pub async fn submit_ops_at(
        &self,
        i: usize,
        chain: &str,
        op: &Value,
    ) -> Result<NodeOutcome, RpcError> {
        self.submit_at(i, "/v1/ops", ops_body(chain, op)?).await
    }

    /// `POST /v1/ua-metatx` to gateway `i`.
    pub async fn submit_ua_metatx_at(
        &self,
        i: usize,
        req: &UaMetaTxReq,
    ) -> Result<NodeOutcome, RpcError> {
        object(&req.m, "m")?;
        object(&req.auth, "auth")?;
        self.submit_at(
            i,
            "/v1/ua-metatx",
            serde_json::to_vec(req).expect("a request serialises"),
        )
        .await
    }

    /// `POST /v1/dex/orders` (`{chain, sellToken, order, signature | auth}`, the gateway's body) to gateway `i`.
    pub async fn dex_place_at(&self, i: usize, req: &Value) -> Result<NodeOutcome, RpcError> {
        self.dex_post(i, "/v1/dex/orders", req).await
    }
    /// `POST /v1/dex/cancel` (`{chain, orderHash, signature | auth}`).
    pub async fn dex_cancel_at(&self, i: usize, req: &Value) -> Result<NodeOutcome, RpcError> {
        self.dex_post(i, "/v1/dex/cancel", req).await
    }
    /// `POST /v1/dex/cancel-all` (`{chain, sellToken, from, batch, minNonce, signature | auth}`).
    pub async fn dex_cancel_all_at(&self, i: usize, req: &Value) -> Result<NodeOutcome, RpcError> {
        self.dex_post(i, "/v1/dex/cancel-all", req).await
    }

    async fn dex_post(&self, i: usize, route: &str, req: &Value) -> Result<NodeOutcome, RpcError> {
        object(req, "the DEX request")?;
        self.submit_at(
            i,
            route,
            serde_json::to_vec(req).expect("a Value serialises"),
        )
        .await
    }

    /// `GET /v1/dex/markets?chain=`, failed over.
    pub async fn dex_markets(&self, chain: u64) -> Result<Value, RpcError> {
        self.get(&format!("/v1/dex/markets?chain={chain}")).await
    }
    /// `GET /v1/dex/depth?chain=&market=&levels=`, failed over.
    pub async fn dex_depth(
        &self,
        chain: u64,
        market: i64,
        levels: Option<usize>,
    ) -> Result<Value, RpcError> {
        let l = levels.map(|l| format!("&levels={l}")).unwrap_or_default();
        self.get(&format!("/v1/dex/depth?chain={chain}&market={market}{l}"))
            .await
    }
    /// `GET /v1/dex/trades?chain=&market=`, failed over.
    pub async fn dex_trades(&self, chain: u64, market: i64) -> Result<Value, RpcError> {
        self.get(&format!("/v1/dex/trades?chain={chain}&market={market}"))
            .await
    }
    /// `GET /v1/dex/ticker?chain=&market=`, failed over.
    pub async fn dex_ticker(&self, chain: u64, market: i64) -> Result<Value, RpcError> {
        self.get(&format!("/v1/dex/ticker?chain={chain}&market={market}"))
            .await
    }
    /// `GET /v1/dex/orders?chain=&maker=` (an id or an address), failed over.
    pub async fn dex_orders(&self, chain: u64, maker: &str) -> Result<Value, RpcError> {
        if !maker.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(RpcError::argument("maker is an id or an address in hex"));
        }
        self.get(&format!("/v1/dex/orders?chain={chain}&maker={maker}"))
            .await
    }

    /// [`Self::gateway_at`] of each gateway of `at`, side by side: one that never answers costs one request's bound, not one a
    /// gateway.
    pub async fn gateways_at(&self, at: &[usize]) -> Vec<(usize, Result<Value, RpcError>)> {
        let each = at
            .iter()
            .map(|&i| async move { (i, self.gateway_at(i).await) });
        futures::future::join_all(each).await
    }

    /// `GET /v1/gateway` of gateway `i` alone (NODE-GW-0005): what it announces, never another gateway's answer (a client checks
    /// each gateway's `chain_uid` against its own pinned chain profile before it posts there).
    pub async fn gateway_at(&self, i: usize) -> Result<Value, RpcError> {
        match self
            .http
            .request(
                &self.list,
                i,
                reqwest::Method::GET,
                "/v1/gateway",
                None,
                ANSWER_MAX,
                None,
            )
            .await
        {
            Ok((s, v)) if (200..300).contains(&s) => Ok(v),
            Ok((s, v)) => match answer(i, s, v) {
                NodeOutcome::Refused(e) => Err(e),
                NodeOutcome::Unreachable(f) => Err(failed(f)),
                NodeOutcome::Queued { .. } => Err(RpcError::argument("not a 2xx")),
            },
            Err(f) => Err(failed(f)),
        }
    }

    /// NODE-SPN-0005's payer route, `POST /v1/arweave/payer {address, signatureType, bucket}`, failed over in list order (feature
    /// `arweave`): named fields only, no UA, no UA signature, no file bytes; the gateway's credential is the endpoint's own.
    /// `Ok(Some)` an approval (`paidBy`, `expiresAt`); `Ok(None)` no payer (the route answers 404 or 501 while the operator has
    /// it off, or no gateway serves it); a 4xx with the node's code (a budget, a refused field) is its refusal.
    #[cfg(feature = "arweave")]
    pub async fn arweave_payer(
        &self,
        address: &str,
        signature_type: u16,
        bucket: u64,
    ) -> Result<Option<PayerApproval>, RpcError> {
        if address.is_empty()
            || address.len() > 128
            || !address
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            || !matches!(signature_type, 2..=4)
            || !bucket.is_power_of_two()
        {
            return Err(RpcError::argument("a payer request out of form"));
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "address": address, "signatureType": signature_type, "bucket": bucket,
        }))
        .expect("a Value serialises");
        let mut last = None;
        let mut absent = 0;
        for i in 0..self.list.len() {
            match self
                .http
                .request(
                    &self.list,
                    i,
                    reqwest::Method::POST,
                    "/v1/arweave/payer",
                    Some(body.clone()),
                    ANSWER_MAX,
                    None,
                )
                .await
            {
                Ok((s, v)) if (200..300).contains(&s) => {
                    let paid_by = v["paidBy"].as_str().filter(|p| {
                        !p.is_empty()
                            && p.len() <= 128
                            && p.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                    });
                    match (paid_by, v["expiresAt"].as_u64()) {
                        (Some(p), Some(e)) => {
                            return Ok(Some(PayerApproval {
                                paid_by: p.to_string(),
                                expires_at: e,
                            }))
                        }
                        _ => {
                            last = Some(EndpointFailure::new(
                                i,
                                crate::FailureKind::AnswerMalformed,
                                "a payer approval without paidBy and expiresAt",
                            ))
                        }
                    }
                }
                Ok((404 | 501, _)) => absent += 1,
                Ok((s, v)) => match answer(i, s, v) {
                    NodeOutcome::Refused(e) => return Err(e),
                    NodeOutcome::Unreachable(f) => last = Some(f),
                    NodeOutcome::Queued { .. } => unreachable!("not a 2xx"),
                },
                Err(f) => last = Some(f),
            }
        }
        if absent > 0 && last.is_none() {
            return Ok(None);
        }
        Err(RpcError::EndpointAllFailed {
            last,
            failover_revert: None,
        })
    }

    /// One submit to gateway `i`: the body cap first (nothing sent above it), then the answer by the node's contract.
    async fn submit_at(
        &self,
        i: usize,
        route: &str,
        body: Vec<u8>,
    ) -> Result<NodeOutcome, RpcError> {
        if body.len() > cap_of(route) {
            return Err(RpcError::BodyTooLarge {
                len: body.len(),
                cap: cap_of(route),
            });
        }
        Ok(
            match self
                .http
                .request(
                    &self.list,
                    i,
                    reqwest::Method::POST,
                    route,
                    Some(body),
                    ANSWER_MAX,
                    None,
                )
                .await
            {
                Err(f) => NodeOutcome::Unreachable(f),
                // T13 S14: a submit route's 2xx carries the job's state (`queued`, or a duplicate's stored state, NODE-GW-0006);
                // any other 2xx JSON is no answer of the node's
                Ok((status, v))
                    if (200..300).contains(&status)
                        && matches!(route, "/v1/op" | "/v1/ops" | "/v1/ua-metatx")
                        && !v["status"].is_string() =>
                {
                    NodeOutcome::Unreachable(EndpointFailure::new(
                        i,
                        crate::FailureKind::AnswerMalformed,
                        &format!("HTTP {status} without the job's status"),
                    ))
                }
                Ok((status, v)) => answer(i, status, v),
            },
        )
    }

    /// A read route, failed over in list order: the first gateway that answers a 2xx; a 4xx is the node's refusal, final.
    async fn get(&self, path: &str) -> Result<Value, RpcError> {
        let mut last = None;
        for i in 0..self.list.len() {
            match self
                .http
                .request(
                    &self.list,
                    i,
                    reqwest::Method::GET,
                    path,
                    None,
                    ANSWER_MAX,
                    None,
                )
                .await
            {
                Ok((s, v)) if (200..300).contains(&s) => return Ok(v),
                Ok((s, v)) => match answer(i, s, v) {
                    NodeOutcome::Refused(e) => return Err(e),
                    NodeOutcome::Unreachable(f) => last = Some(f),
                    NodeOutcome::Queued { .. } => unreachable!("not a 2xx"),
                },
                Err(f) => last = Some(f),
            }
        }
        Err(RpcError::EndpointAllFailed {
            last,
            failover_revert: None,
        })
    }
}

/// One endpoint's failure as the call's.
fn failed(f: EndpointFailure) -> RpcError {
    RpcError::EndpointAllFailed {
        last: Some(f),
        failover_revert: None,
    }
}

/// The longest `revert_data` kept from a gateway (T13 S4): a custom error with 127 words of arguments.
const REVERT_DATA_MAX: usize = 4096;

/// The node's answer by its contract (NODE-GW-0006): 2xx `queued`; an error read by `code`, else the legacy `error` string, with
/// `detail` and `revert_data`; `RPC_UNAVAILABLE` is unreachable.
fn answer(i: usize, status: u16, v: Value) -> NodeOutcome {
    if (200..300).contains(&status) {
        return NodeOutcome::Queued {
            status,
            // T13 S4: the gateway's text (CLI-RPC-0011)
            intent_id: v["intent_id"].as_str().map(crate::error::endpoint_text),
        };
    }
    let code = v["code"]
        .as_str()
        .or(v["error"].as_str())
        .unwrap_or("")
        .to_string();
    if code == "RPC_UNAVAILABLE" {
        return NodeOutcome::Unreachable(EndpointFailure::new(
            i,
            crate::FailureKind::Http,
            &format!("HTTP {status} RPC_UNAVAILABLE"),
        ));
    }
    let text = |k: &str| v[k].as_str().map(crate::error::endpoint_text);
    NodeOutcome::Refused(RpcError::NodeRefused {
        status,
        code: crate::error::endpoint_text(&code),
        detail: text("detail"),
        revert_data: v["revert_data"]
            .as_str()
            .map(str::to_string)
            // T13 S4: hex only, at most REVERT_DATA_MAX bytes, else none (never cut: cut data is another error)
            .filter(|d| {
                d.strip_prefix("0x").is_some_and(|h| {
                    h.len() % 2 == 0
                        && h.len() <= 2 * REVERT_DATA_MAX
                        && h.bytes().all(|b| b.is_ascii_hexdigit())
                })
            }),
    })
}

// ---------------------------------------------------------------- plan T11: several nodes (spec §6.4, §4.8)

pub use crate::endpoint::Fanout;

/// The merge of one submit to several gateways (CLI-RPC-0008): neither arm is final.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// at least one gateway queued it
    Queued {
        by: Vec<usize>,
        refused: Vec<(usize, RpcError)>,
        unreachable: Vec<(usize, EndpointFailure)>,
    },
    /// none did: every gateway's outcome
    NotQueued { outcomes: Vec<(usize, NodeOutcome)> },
}

impl SubmitOutcome {
    /// Never: a refusal can be a dishonest node's, a queue is no landing (CLI-RPC-0009).
    pub fn is_terminal(&self) -> bool {
        false
    }
}

/// What one gateway reports of a submitted operation (its job states, job-api.md): `mined` / `final`, `dead`, still in its
/// pipeline, or it does not know the intent; `None` in [`NodeClient::merged_state`] is a gateway that could not be asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentState {
    Mined,
    Dead,
    InFlight,
    Unknown,
}

/// The merged state over several gateways (CLI-RPC-0009): never terminal. `Landed`: a gateway reports it mined (the caller then
/// reads the chain facts); `GivenUpByEveryNode`: every gateway the bytes were sent to reports `dead` or does not know it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergedState {
    Landed { by: Vec<usize> },
    InFlight,
    GivenUpByEveryNode,
}

impl MergedState {
    /// Never: only the chain's facts end a relayed operation.
    pub fn is_terminal(&self) -> bool {
        false
    }
}

impl NodeClient {
    /// `POST /v1/op {chain, op}`: the same bytes to the gateways `fanout` selects, concurrently, merged.
    pub async fn submit_op(
        &self,
        chain: u64,
        op: &Value,
        fanout: Fanout,
    ) -> Result<SubmitOutcome, RpcError> {
        object(op, "op")?;
        let body = format!(
            r#"{{"chain":{chain},"op":{}}}"#,
            serde_json::to_string(op).expect("a Value serialises")
        )
        .into_bytes();
        self.fan(fanout, "/v1/op", body).await
    }

    /// `POST /v1/ops {chain, op}` (plan T28): the same bytes to the gateways `fanout` selects, concurrently, merged as
    /// `submit_op`'s (CLI-RPC-0008).
    pub async fn submit_ops(
        &self,
        chain: &str,
        op: &Value,
        fanout: Fanout,
    ) -> Result<SubmitOutcome, RpcError> {
        self.fan(fanout, "/v1/ops", ops_body(chain, op)?).await
    }

    /// `POST /v1/ua-metatx`: the same bytes to the gateways `fanout` selects.
    pub async fn submit_ua_metatx(
        &self,
        req: &UaMetaTxReq,
        fanout: Fanout,
    ) -> Result<SubmitOutcome, RpcError> {
        object(&req.m, "m")?;
        object(&req.auth, "auth")?;
        self.fan(
            fanout,
            "/v1/ua-metatx",
            serde_json::to_vec(req).expect("a request serialises"),
        )
        .await
    }

    async fn fan(
        &self,
        fanout: Fanout,
        route: &str,
        body: Vec<u8>,
    ) -> Result<SubmitOutcome, RpcError> {
        let to: Vec<usize> = match fanout {
            Fanout::First => vec![0],
            Fanout::All => (0..self.list.len()).collect(),
        };
        self.post_to(&to, route, body).await
    }

    /// The same bytes to the gateways `to`, concurrently, merged.
    async fn post_to(
        &self,
        to: &[usize],
        route: &str,
        body: Vec<u8>,
    ) -> Result<SubmitOutcome, RpcError> {
        if body.len() > cap_of(route) {
            return Err(RpcError::BodyTooLarge {
                len: body.len(),
                cap: cap_of(route),
            });
        }
        let outcomes = futures::future::join_all(to.iter().map(|&i| {
            let body = body.clone();
            async move { (i, self.submit_at(i, route, body).await) }
        }))
        .await;
        let outcomes: Vec<(usize, NodeOutcome)> = outcomes
            .into_iter()
            .map(|(i, o)| (i, o.expect("the cap is checked once")))
            .collect();
        let by: Vec<usize> = outcomes
            .iter()
            .filter(|(_, o)| matches!(o, NodeOutcome::Queued { .. }))
            .map(|(i, _)| *i)
            .collect();
        if by.is_empty() {
            return Ok(SubmitOutcome::NotQueued { outcomes });
        }
        let (mut refused, mut unreachable) = (vec![], vec![]);
        for (i, o) in outcomes {
            match o {
                NodeOutcome::Refused(e) => refused.push((i, e)),
                NodeOutcome::Unreachable(f) => unreachable.push((i, f)),
                NodeOutcome::Queued { .. } => {}
            }
        }
        Ok(SubmitOutcome::Queued {
            by,
            refused,
            unreachable,
        })
    }

    /// `POST /v1/op {chain, intent_id, op}` of a pool entry (ZAP-0090): the same bytes to the gateways `to` by their index and to
    /// no other; `intent_id` the id the caller computed (`0x` + 64 hex), which a gateway's answer never replaces. `Argument`:
    /// no gateway, one not in the list, an id of another form; nothing sent.
    pub async fn submit_pool_op(
        &self,
        chain: u64,
        op: &Value,
        intent_id: &str,
        to: &[usize],
    ) -> Result<SubmitOutcome, RpcError> {
        object(op, "op")?;
        intent_form(intent_id)?;
        if to.is_empty() || to.iter().any(|&i| i >= self.list.len()) {
            return Err(RpcError::argument("a pool entry names its gateways"));
        }
        let body = format!(
            r#"{{"chain":{chain},"intent_id":"{intent_id}","op":{}}}"#,
            serde_json::to_string(op).expect("a Value serialises")
        )
        .into_bytes();
        self.post_to(to, "/v1/op", body).await
    }

    /// `GET /v1/intents/{intent_id}` of gateway `i` alone (ZAP-0091): what it reports of the job, a hint that ends nothing;
    /// `None`: it does not know the id. An answer of another id or without a state is malformed.
    pub async fn intent_at(
        &self,
        i: usize,
        intent_id: &str,
    ) -> Result<Option<IntentStatus>, RpcError> {
        intent_form(intent_id)?;
        let path = format!("/v1/intents/{intent_id}");
        let get = reqwest::Method::GET;
        let r = self
            .http
            .request(&self.list, i, get, &path, None, ANSWER_MAX, None)
            .await;
        match r {
            Err(f) => Err(failed(f)),
            Ok((404, _)) => Ok(None),
            Ok((s, v)) if (200..300).contains(&s) => {
                let of = v["intent_id"].as_str();
                let state = v["state"].as_str().filter(|s| !s.is_empty());
                match state {
                    Some(s) if of.is_some_and(|x| x.eq_ignore_ascii_case(intent_id)) => {
                        Ok(Some(IntentStatus {
                            state: crate::error::endpoint_text(s),
                            reason: v["reason"].as_str().map(crate::error::endpoint_text),
                        }))
                    }
                    _ => Err(failed(EndpointFailure::new(
                        i,
                        crate::FailureKind::AnswerMalformed,
                        "a job's status without its state, or of another job",
                    ))),
                }
            }
            Ok((s, v)) => match answer(i, s, v) {
                NodeOutcome::Refused(e) => Err(e),
                NodeOutcome::Unreachable(f) => Err(failed(f)),
                NodeOutcome::Queued { .. } => Err(RpcError::argument("not a 2xx")),
            },
        }
    }

    /// The merge over `sent_to`, every gateway the bytes were sent to (whatever it answered at submit); `states` what each one
    /// reports now (`None`: not reachable). Pure; never terminal.
    pub fn merged_state(sent_to: &[usize], states: &[(usize, Option<IntentState>)]) -> MergedState {
        let of = |i: usize| states.iter().find(|(j, _)| *j == i).and_then(|(_, s)| *s);
        let by: Vec<usize> = sent_to
            .iter()
            .copied()
            .filter(|&i| of(i) == Some(IntentState::Mined))
            .collect();
        if !by.is_empty() {
            return MergedState::Landed { by };
        }
        if !sent_to.is_empty()
            && sent_to
                .iter()
                .all(|&i| matches!(of(i), Some(IntentState::Dead | IntentState::Unknown)))
        {
            return MergedState::GivenUpByEveryNode;
        }
        MergedState::InFlight
    }
}

// ---------------------------------------------------------------- the Zether pool's door (ZAP-0089 to ZAP-0091)

/// What a gateway reports of a door-A pool job (ZAP-0091), its words (shown, never parsed for an end): `state`, and `reason`,
/// the waiting reason while `queued`, the error of a terminal row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntentStatus {
    pub state: String,
    pub reason: Option<String>,
}

fn intent_form(id: &str) -> Result<(), RpcError> {
    if is_hex(Some(&Value::from(id)), Some(64)) {
        Ok(())
    } else {
        Err(RpcError::argument("an intent id is 0x and 64 hex digits"))
    }
}

/// The least fee a gateway takes of each priced pool entry, in token units (ZAP-0089, controller call 302); `None`: the entry
/// is no fee token there, no minimum is announced and this gateway is no path for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZetherPoolFeeMin {
    #[serde(default, deserialize_with = "minimum")]
    pub withdraw: Option<u64>,
    #[serde(default, deserialize_with = "minimum")]
    pub withdraw_hidden: Option<u64>,
    #[serde(default, deserialize_with = "minimum")]
    pub deposit_hidden: Option<u64>,
    /// the taxed payment's (ZPX-0015), in token **base** units, over its public and its hidden fee together
    #[serde(default, deserialize_with = "minimum")]
    pub pay_with_tax: Option<u128>,
}

/// A Zether pool token as one gateway announces it (ZAP-0089): what the intake applies when it answers, authenticated by
/// nothing beyond the transport. `relayer` is the native id of the chain's `fee_recipient`, 32 zero bytes when it is unset.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZetherPoolToken {
    pub token: String,
    pub design: String,
    #[serde(deserialize_with = "native_id")]
    pub relayer: [u8; 32],
    pub fee_min: ZetherPoolFeeMin,
    pub fee0_entries: Vec<String>,
    /// the Zether account a taxed payment's hidden fee is paid to there (ZPX-0015); `None`: the gateway names none, or 32 zero
    /// bytes, and counts no hidden fee
    #[serde(default, deserialize_with = "account_id")]
    pub hidden_fee_ua: Option<[u8; 32]>,
}

/// A decimal string of a `T`.
fn minimum<'de, D: serde::Deserializer<'de>, T>(d: D) -> Result<Option<T>, D::Error>
where
    T: std::str::FromStr<Err: std::fmt::Display>,
{
    let s: String = serde::Deserialize::deserialize(d)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(serde::de::Error::custom("a minimum is a decimal string"));
    }
    s.parse().map(Some).map_err(serde::de::Error::custom)
}

/// `0x` + 64 hex digits; all zero is none.
fn account_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
    Ok(Some(id32(d)?).filter(|id| *id != [0; 32]))
}

/// `0x` + 64 hex digits whose first 12 bytes are zero.
fn native_id<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
    let id = id32(d)?;
    if id[..12] != [0; 12] {
        return Err(serde::de::Error::custom("not a native id"));
    }
    Ok(id)
}

fn id32<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
    let v: Value = serde::Deserialize::deserialize(d)?;
    let h = v.as_str().filter(|_| is_hex(Some(&v), Some(64)));
    let h = h.ok_or_else(|| serde::de::Error::custom("not a 32-byte id"))?;
    let mut id = [0u8; 32];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 + 2 * i..4 + 2 * i], 16).map_err(serde::de::Error::custom)?;
    }
    Ok(id)
}

/// The Zether object of `token` in the chain object `chain` of a gateway's announce (`GET /v1/gateway`); `None`: the gateway
/// lists no such pool token. `AnswerMalformed`: a missing or unknown field, a value out of form, the token listed twice.
pub fn zether_pool_token(
    chain: &Value,
    token: &[u8; 20],
) -> Result<Option<ZetherPoolToken>, crate::FailureKind> {
    // the other pool design's objects have their own fields
    pool_object(chain, token, |d| d.is_none_or(|d| d == "zether"))
}

/// The one object of `token` under the announce's `pool_tokens` whose `design` is `of`.
fn pool_object<T: serde::de::DeserializeOwned>(
    chain: &Value,
    token: &[u8; 20],
    of: impl Fn(Option<&str>) -> bool,
) -> Result<Option<T>, crate::FailureKind> {
    let malformed = crate::FailureKind::AnswerMalformed;
    let Some(list) = chain.get("pool_tokens") else {
        return Ok(None);
    };
    let want = format!(
        "0x{}",
        token.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let mut own = list.as_array().ok_or(malformed)?.iter().filter(|o| {
        o["token"]
            .as_str()
            .is_some_and(|t| t.eq_ignore_ascii_case(&want))
            && of(o["design"].as_str())
    });
    match (own.next(), own.next()) {
        (None, _) => Ok(None),
        (Some(o), None) => serde::Deserialize::deserialize(o)
            .map(Some)
            .map_err(|_| malformed),
        _ => Err(malformed),
    }
}

// ---------------------------------------------------------------- the PQZ pool's announce (PQP-0128)

/// The least fee a gateway takes of each priced PQZ pool entry, in token units (PQP-0128, controller call 302); `None`: the entry
/// is no fee token there, and this gateway is no path for it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqzPoolFeeMin {
    /// the public withdraw's
    #[serde(default, deserialize_with = "minimum")]
    pub fee: Option<u64>,
    /// the merged hidden withdraw's
    #[serde(default, rename = "feeHidden", deserialize_with = "minimum")]
    pub fee_hidden: Option<u64>,
    /// step A's
    #[serde(default, rename = "feeA", deserialize_with = "minimum")]
    pub fee_a: Option<u64>,
    /// step B's
    #[serde(default, rename = "feeB", deserialize_with = "minimum")]
    pub fee_b: Option<u64>,
    /// the link's
    #[serde(default, rename = "feeL", deserialize_with = "minimum")]
    pub fee_l: Option<u64>,
}

/// A PQZ pool token as one gateway announces it (PQP-0128): what the intake applies when it answers, authenticated by nothing
/// beyond the transport.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqzPoolToken {
    pub token: String,
    pub design: String,
    /// the chain's lane addresses: a relayer-bound entry names one of them
    #[serde(deserialize_with = "addresses")]
    pub relayers: Vec<[u8; 20]>,
    pub fee_min: PqzPoolFeeMin,
    pub release_margin_blocks: u64,
    pub fee0_entries: Vec<String>,
}

fn addresses<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<[u8; 20]>, D::Error> {
    let l: Vec<Value> = serde::Deserialize::deserialize(d)?;
    let one = |v: &Value| {
        let h = v.as_str().filter(|_| is_hex(Some(v), Some(40)))?;
        let mut a = [0u8; 20];
        for (i, b) in a.iter_mut().enumerate() {
            *b = u8::from_str_radix(h.get(2 + 2 * i..4 + 2 * i)?, 16).ok()?;
        }
        (a != [0; 20]).then_some(a)
    };
    l.iter()
        .map(|v| one(v).ok_or_else(|| serde::de::Error::custom("not a lane address")))
        .collect()
}

/// The PQZ object of `token` in the chain object `chain` of a gateway's announce; `None`: the gateway lists no such pool token.
/// `AnswerMalformed`: a missing or unknown field, a value out of form, the token listed twice.
pub fn pqz_pool_token(
    chain: &Value,
    token: &[u8; 20],
) -> Result<Option<PqzPoolToken>, crate::FailureKind> {
    pool_object(chain, token, |d| d == Some("pqz"))
}

// ---------------------------------------------------------------- the PQZ verifier client (spec §6.1; owner 2026-11-19, C1)

/// `POST /v1/pqz-verdict` of a PQZ verifier (`scaas-pqz-verifier`'s HTTP door, CTR-PQZ-0029).
pub const VERDICT_ROUTE: &str = "/v1/pqz-verdict";
/// `POST /v1/pqz-verdict/probe`: whether a verifier would serve a token's verifier-mode operation.
pub const PROBE_ROUTE: &str = "/v1/pqz-verdict/probe";
/// The body cap of a verdict request: a statement and a PQZ proof of the largest set fit (the verifier's own `body_limit()`
/// refuses above its set's figure). ponytail: one cap for every set; the verifier's per-set limit is the real bound.
pub const VERDICT_BODY_MAX: usize = 8 << 20;

/// `0x` hex of whole bytes, `n` hex digits when given.
fn is_hex(x: Option<&Value>, n: Option<usize>) -> bool {
    x.and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("0x"))
        .is_some_and(|h| {
            h.len() % 2 == 0
                && n.is_none_or(|n| h.len() == n)
                && h.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

/// Whether `v` is a well-formed signed answer (Q14; review CX-5): a `pqzVerdict` with every field of the `PqzVerdict` type
/// present and readable as its type (`address` and `bytes32` as `0x` hex of their length; the integers as a number, a
/// decimal string or a `0x` quantity of their width), and beside it a `pqzVerdictSig` of the `UASig` shape (`keyData` hex,
/// `signature` non-empty hex, `members` an array), whose bytes are never compared: the caller verifies them.
fn well_formed(v: &Value) -> bool {
    let Some(p) = v.get("pqzVerdict").and_then(Value::as_object) else {
        return false;
    };
    let Some(sig) = v.get("pqzVerdictSig").and_then(Value::as_object) else {
        return false;
    };
    if !(is_hex(sig.get("keyData"), None)
        && is_hex(sig.get("signature"), None)
        && sig.get("signature").and_then(Value::as_str) != Some("0x")
        && sig.get("members").is_some_and(Value::is_array))
    {
        return false;
    }
    let hex = |k: &str, n: usize| is_hex(p.get(k), Some(n));
    let uint = |k: &str, bits: u32| p.get(k).is_some_and(|x| uint_of(x, bits).is_some());
    hex("token", 40)
        && uint("chainId", 256)
        && hex("proofSystemId", 64)
        && hex("statementHash", 64)
        && hex("proofHash", 64)
        && uint("pqzVerifierEpoch", 32)
        && uint("validUntil", 64)
}

/// An unsigned integer of `bits` (at most 256) given as a JSON number, a decimal string or a `0x` quantity: its value when it
/// fits 64 bits, `u64::MAX` for a wider one that fits `bits`; `None` when unreadable or wider than `bits`.
fn uint_of(x: &Value, bits: u32) -> Option<u64> {
    let (digits, radix) = match x {
        Value::Number(n) => return n.as_u64().filter(|n| bits >= 64 || n >> bits == 0),
        Value::String(s) => match s.strip_prefix("0x") {
            Some(h) => (h, 16),
            None => (s.as_str(), 10),
        },
        _ => return None,
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    match u64::from_str_radix(digits, radix) {
        Ok(n) => (bits >= 64 || n >> bits == 0).then_some(n),
        // wider than 64 bits: only a uint256 holds it, up to 2^256 - 1 (review C-2: 64 hex digits, or 78 decimal ones up
        // to its value), leading zeros aside
        Err(_) => {
            const MAX: &str =
                "115792089237316195423570985008687907853269984665640564039457584007913129639935";
            let d = digits.trim_start_matches('0');
            let fits = if radix == 16 {
                d.len() <= 64
            } else {
                d.len() < MAX.len() || (d.len() == MAX.len() && d <= MAX)
            };
            (bits == 256 && fits).then_some(u64::MAX)
        }
    }
}

/// What `strict_majority` compares of a verifier's answer, on both routes (Q14, owner 2026-12-16): its `pqzVerdict` without
/// `validUntil`, which each verifier sets from its own clock (F14, review 2026-11-20), never the signature bytes (an ML-DSA
/// signature is randomized, so honest replicas of one key differ); the group's answer with the median `validUntil` is returned
/// (M3). The fields are compared as the replicas spell them (review C-1): replicas of one service version spell alike; two
/// that spell one value differently (`"0x7a69"` and `31337`, an address in two cases) do not agree, which fails closed.
/// `None`: no well-formed signed answer, a malformed answer, never a vote.
fn verdict_compared(v: &Value) -> Option<Value> {
    if !well_formed(v) {
        return None;
    }
    let mut c = v["pqzVerdict"].clone();
    if let Some(o) = c.as_object_mut() {
        o.remove("validUntil");
    }
    Some(c)
}

/// A verdict answer's `validUntil`; `u64::MAX` when absent or unreadable (never preferred).
fn valid_until(v: &Value) -> u64 {
    uint_of(&v["pqzVerdict"]["validUntil"], 64).unwrap_or(u64::MAX)
}

/// The client of a list of PQZ verifiers, each endpoint with its own credential (spec §6.1, §6.3: no redirect followed, answers
/// bounded by [`ANSWER_MAX`] and depth). ARCH-POS-0015 by the list's policy: `failover` (the default) takes the first endpoint's
/// 2xx answer in list order, moving on past an unreachable one (transport, timeout, 3xx, 5xx: the verifier's `BUSY`,
/// `RPC_UNAVAILABLE`), and a 4xx is the verifier's refusal, final (`NodeRefused` by its `error` code, never retried elsewhere);
/// `strict_majority` asks every endpoint and needs more than half of them to give a 2xx answer equal in what is compared (a
/// `pqzVerdict` without `validUntil`, the signature apart, on both routes, and of the group the answer whose `validUntil` is
/// the median; an answer without a well-formed `pqzVerdict` and `pqzVerdictSig` is `AnswerMalformed`, never a vote), else `EndpointNoMajority`. The answer is returned as the verifier sent it: the caller checks the verdict's typed data and its signer before it attaches it.
#[derive(Clone)]
pub struct VerifierClient {
    list: Arc<NodeList>,
    http: Http,
}

impl std::fmt::Debug for VerifierClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifierClient")
            .field("list", &self.list)
            .finish()
    }
}

impl VerifierClient {
    pub fn new(list: NodeList) -> Result<Self, RpcError> {
        Ok(Self {
            http: Http::new(list.timeout_ms)?,
            list: Arc::new(list),
        })
    }

    /// `POST /v1/pqz-verdict` with `req` (the verifier's named fields), serialised once and sent byte for byte: its
    /// `{pqzVerdict, pqzVerdictSig}`.
    pub async fn verdict(&self, req: &Value) -> Result<Value, RpcError> {
        self.post(VERDICT_ROUTE, req).await
    }

    /// `POST /v1/pqz-verdict/probe` with `req`: the verifier's answer.
    pub async fn probe(&self, req: &Value) -> Result<Value, RpcError> {
        self.post(PROBE_ROUTE, req).await
    }

    async fn post(&self, route: &str, req: &Value) -> Result<Value, RpcError> {
        object(req, "the verifier request")?;
        let body = serde_json::to_vec(req).expect("a Value serialises");
        if body.len() > VERDICT_BODY_MAX {
            return Err(RpcError::BodyTooLarge {
                len: body.len(),
                cap: VERDICT_BODY_MAX,
            });
        }
        let n = self.list.len();
        let majority = self.list.policy == crate::Policy::StrictMajority;
        let (mut last, mut failures, mut answers) = (None, vec![], Vec::<(Value, Value)>::new());
        for i in 0..n {
            let a = self
                .http
                .request(
                    &self.list,
                    i,
                    reqwest::Method::POST,
                    route,
                    Some(body.clone()),
                    ANSWER_MAX,
                    None,
                )
                .await;
            let f = match a {
                Ok((s, v)) if (200..300).contains(&s) && v.is_object() => {
                    if !majority {
                        return Ok(v);
                    }
                    match verdict_compared(&v) {
                        Some(c) => {
                            answers.push((c, v));
                            continue;
                        }
                        None => EndpointFailure::new(
                            i,
                            crate::FailureKind::AnswerMalformed,
                            "a 2xx answer without a well-formed pqzVerdict and pqzVerdictSig",
                        ),
                    }
                }
                Ok((s, _)) if (200..300).contains(&s) => EndpointFailure::new(
                    i,
                    crate::FailureKind::AnswerMalformed,
                    "a 2xx answer that is not an object",
                ),
                Ok((s, v)) => match answer(i, s, v) {
                    NodeOutcome::Refused(e) if !majority => return Err(e),
                    NodeOutcome::Refused(e) => {
                        EndpointFailure::new(i, crate::FailureKind::Http, e.code())
                    }
                    NodeOutcome::Unreachable(f) => f,
                    NodeOutcome::Queued { .. } => unreachable!("not a 2xx"),
                },
                Err(f) => f,
            };
            failures.push(f.clone());
            last = Some(f);
        }
        if !majority {
            return Err(RpcError::EndpointAllFailed {
                last,
                failover_revert: None,
            });
        }
        let need = n / 2 + 1;
        let mut largest = 0;
        for (c, _) in &answers {
            let mut group: Vec<&Value> = answers
                .iter()
                .filter(|(d, _)| d == c)
                .map(|(_, v)| v)
                .collect();
            let k = group.len();
            if k >= need {
                // each verifier sets `validUntil` from its own clock: the group's median answer, so no one replica (a clock
                // behind or far ahead) decides the outcome (merged-tree review M3)
                group.sort_by_key(|v| valid_until(v));
                if let Some(v) = group.get(k / 2) {
                    return Ok((*v).clone());
                }
            }
            largest = largest.max(k);
        }
        Err(RpcError::EndpointNoMajority {
            n,
            need,
            largest,
            failures,
        })
    }
}
