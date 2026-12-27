//! Cosmos (CosmWasm) dưới dạng `ChainAdapter` (R66). Lane = tài khoản secp256k1 `m/44'/118'/0'/0/i` gửi
//! `MsgExecuteContract{Relay{payload, auth}}` vào `scaas-token`; chủ thể không gửi tx nào nên không có
//! sequence chủ thể để kẹt (R30, R62). Sequence của lane đọc từ chain trước mỗi job (review S14).
//!
//! Mạng: CometBFT RPC (`rpc_urls`, read on the first: `status`, `block`, `block_results`) + REST gateways (`params.rest`, a
//! list, owner 2026-11-18: account, simulate, broadcast, tx), both through `scaas-rpc` (plan T21). Protobuf (TxBody/AuthInfo/SignDoc/TxRaw, SIGN_MODE_DIRECT) viết tay:
//! sáu kiểu, không kéo `cosmrs`.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use crate::adapters::evm::{building, BUILDING};
use scaas_rpc::family::FamilyError;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ripemd::Ripemd160;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::adapter::{
    op_of, recorded, Built, Cause, ChainAdapter, Expiry, Family, Head, Lane, NoReading, Rejected,
    Signed, TxStatus, Unused,
};
use crate::chain::SimError;
use crate::config::ChainCfg;
use crate::external_pull::Job;
use crate::signer::{LocalSigner, Signer};
use crate::typed::Bound;

// ------------------------------------------------------------------ bech32 / địa chỉ

const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

pub(crate) fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = (chk & 0x1ffffff) << 5 ^ v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// BIP-173 bech32 (không phải bech32m) — địa chỉ Cosmos SDK.
pub fn bech32(hrp: &str, data: &[u8]) -> String {
    let mut five = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            five.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        five.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut v: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|c| c & 31));
    v.extend(&five);
    v.extend([0u8; 6]);
    let pm = polymod(&v) ^ 1;
    let mut out = format!("{hrp}1");
    for d in five
        .iter()
        .copied()
        .chain((0..6).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8))
    {
        out.push(BECH32[d as usize] as char);
    }
    out
}

/// Địa chỉ tài khoản: bech32(prefix, ripemd160(sha256(pk33))).
pub fn account_address(prefix: &str, pk33: &[u8]) -> String {
    bech32(prefix, &Ripemd160::digest(Sha256::digest(pk33)))
}

/// The longest contract address and lane query together that are asked for: both go into the request's path, where one of any length
/// is refused for its length each time. An address is at most 90 characters (BIP-173), a lane 64 hex digits, a payer a few hundred.
const LANE_QUERY_MAX: usize = 1024;

/// The lane that the payload spends: the token, its `QueryMsg::Nonce` and the op's nonce; `None`: another op than `pay`, whose replay
/// guard this is not. The signed op decides, never the job's `op_kind`. JSON without an op is what a later release may read.
fn lane_of(job: &Job, chain_id: &str) -> Result<Option<(String, Value, u64)>> {
    let p = payload_of(op_of(job)?);
    let (_, p) = p.map_err(|e| NoReading::new(format!("its payload does not read here: {e:#}")))?;
    if !p["op"].is_string() {
        return Err(NoReading::new("its payload does not decode here: no op").into());
    }
    if p["network"] != chain_id {
        return Err(NoReading::new("its payload is of another chain").into());
    }
    // of a job this node refuses as well, so nothing of it was checked: the contract goes into the gateway's path
    let contract = p["contract"].as_str();
    let contract = contract.filter(|c| c.bytes().all(|b| b.is_ascii_alphanumeric()));
    let (Some(nonce), Some(contract)) = (p["nonce"].as_u64(), contract) else {
        return Ok(None);
    };
    let q = json!({"nonce": {"owner": p["from"], "lane": p["lane"]}});
    if contract.len() + q.to_string().len() > LANE_QUERY_MAX {
        return Err(NoReading::new("its payer and lane are longer than any on this chain").into());
    }
    Ok((p["op"] == "pay").then(|| (contract.to_string(), q, nonce)))
}

/// A CometBFT integer: a decimal string.
fn dec(v: &Value) -> Option<u64> {
    v.as_str()?.parse().ok()
}

/// The whole seconds of a block header's time, RFC 3339 in UTC (`2026-12-26T09:19:36.5Z`), as the contracts' `seconds()`.
fn unix_seconds(s: &str) -> Option<u64> {
    let b = s.strip_suffix('Z')?.as_bytes();
    let n = |r: std::ops::Range<usize>| std::str::from_utf8(b.get(r)?).ok()?.parse::<u64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    if y < 1970 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // the days since 1970-01-01, a year taken from March
    let (y, m) = if m < 3 { (y - 1, m + 9) } else { (y, m - 3) };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (m * 153 + 2) / 5 + d - 1 - 719_468;
    Some(days * 86_400 + n(11..13)? * 3600 + n(14..16)? * 60 + n(17..19)?)
}

// ------------------------------------------------------------------ protobuf tối thiểu

fn varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn bytes_field(n: u64, b: &[u8], out: &mut Vec<u8>) {
    varint(n << 3 | 2, out);
    varint(b.len() as u64, out);
    out.extend_from_slice(b);
}

fn opt_bytes(n: u64, b: &[u8], out: &mut Vec<u8>) {
    if !b.is_empty() {
        bytes_field(n, b, out);
    }
}

fn uint_field(n: u64, v: u64, out: &mut Vec<u8>) {
    if v != 0 {
        varint(n << 3, out);
        varint(v, out);
    }
}

#[derive(Debug, PartialEq)]
enum Pb<'a> {
    Int(u64),
    Bytes(&'a [u8]),
}

/// The first field `n` of a message made of varints and byte strings; `None`: absent, or bytes that are not such a message.
fn pb(mut b: &[u8], n: u64) -> Option<Pb<'_>> {
    fn int(b: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let (x, rest) = b.split_first()?;
            *b = rest;
            v |= u64::from(x & 0x7f) << shift;
            if x & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    while !b.is_empty() {
        let tag = int(&mut b)?;
        let v = int(&mut b)?;
        let field = match tag & 7 {
            0 => Pb::Int(v),
            2 => {
                let (x, rest) = b.split_at_checked(usize::try_from(v).ok()?)?;
                b = rest;
                Pb::Bytes(x)
            }
            _ => return None,
        };
        if tag >> 3 == n {
            return Some(field);
        }
    }
    None
}

/// The sequence in a `QueryAccountResponse`: an `Any` of a `BaseAccount` (field 4, left out at 0); `None` for another account.
fn sequence_of(answer: &[u8]) -> Option<u64> {
    let Pb::Bytes(any) = pb(answer, 1)? else {
        return None;
    };
    if pb(any, 1)? != Pb::Bytes(b"/cosmos.auth.v1beta1.BaseAccount") {
        return None;
    }
    let Pb::Bytes(account) = pb(any, 2)? else {
        return None;
    };
    pb(account, 1)?;
    match pb(account, 4) {
        Some(Pb::Int(n)) => Some(n),
        Some(_) => None,
        None => Some(0),
    }
}

fn any_msg(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    opt_bytes(1, type_url.as_bytes(), &mut o);
    opt_bytes(2, value, &mut o);
    o
}

/// `TxBody{messages:[MsgExecuteContract{sender, contract, msg}]}`.
pub fn tx_body(sender: &str, contract: &str, msg: &[u8]) -> Vec<u8> {
    let mut exec = Vec::new();
    opt_bytes(1, sender.as_bytes(), &mut exec);
    opt_bytes(2, contract.as_bytes(), &mut exec);
    opt_bytes(3, msg, &mut exec);
    let mut body = Vec::new();
    bytes_field(
        1,
        &any_msg("/cosmwasm.wasm.v1.MsgExecuteContract", &exec),
        &mut body,
    );
    body
}

/// `AuthInfo{signer_infos:[{secp256k1 pk, SIGN_MODE_DIRECT, sequence}], fee{[coin], gas_limit}}`.
pub fn auth_info(pk33: &[u8], sequence: u64, denom: &str, fee: u128, gas_limit: u64) -> Vec<u8> {
    let mut pk = Vec::new();
    opt_bytes(1, pk33, &mut pk);
    let mut single = Vec::new();
    uint_field(1, 1, &mut single); // SIGN_MODE_DIRECT
    let mut mode = Vec::new();
    bytes_field(1, &single, &mut mode);
    let mut si = Vec::new();
    bytes_field(1, &any_msg("/cosmos.crypto.secp256k1.PubKey", &pk), &mut si);
    bytes_field(2, &mode, &mut si);
    uint_field(3, sequence, &mut si);
    let mut coin = Vec::new();
    opt_bytes(1, denom.as_bytes(), &mut coin);
    opt_bytes(2, fee.to_string().as_bytes(), &mut coin);
    let mut f = Vec::new();
    if fee > 0 {
        bytes_field(1, &coin, &mut f);
    }
    uint_field(2, gas_limit, &mut f);
    let mut ai = Vec::new();
    bytes_field(1, &si, &mut ai);
    bytes_field(2, &f, &mut ai);
    ai
}

pub fn sign_doc(body: &[u8], auth: &[u8], chain_id: &str, account_number: u64) -> Vec<u8> {
    let mut o = Vec::new();
    opt_bytes(1, body, &mut o);
    opt_bytes(2, auth, &mut o);
    opt_bytes(3, chain_id.as_bytes(), &mut o);
    uint_field(4, account_number, &mut o);
    o
}

/// `TxRaw`; chữ ký rỗng vẫn được mã hoá (mô phỏng cần đúng một chữ ký mỗi signer).
pub fn tx_raw(body: &[u8], auth: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    opt_bytes(1, body, &mut o);
    opt_bytes(2, auth, &mut o);
    bytes_field(3, sig, &mut o);
    o
}

// ------------------------------------------------------------------ job → Relay, event → chuẩn hoá

fn hex_arg(s: &str) -> Result<Vec<u8>> {
    Ok(alloy::hex::decode(s.trim().trim_start_matches("0x"))?)
}

/// `Auth` JSON of a job. `signature`: base64 64 byte (ADR-036) hoặc JSON passkey `{signature, authenticator_data,
/// client_data_json}`.
fn auth_json(op: &Value) -> Result<Value> {
    let sig = op["signature"]
        .as_str()
        .ok_or_else(|| anyhow!("op.signature"))?
        .trim();
    let pk = B64.encode(hex_arg(
        op["public_key"]
            .as_str()
            .ok_or_else(|| anyhow!("op.public_key"))?,
    )?);
    Ok(if sig.starts_with('{') {
        let p: Value = serde_json::from_str(sig).context("passkey signature JSON")?;
        let field = |k: &str| {
            p[k].as_str()
                .map(str::to_string)
                .ok_or_else(|| anyhow!("passkey.{k}"))
        };
        json!({"scheme": "passkey", "pubkey": pk, "signature": field("signature")?,
               "authenticator_data": field("authenticator_data")?, "client_data_json": field("client_data_json")?})
    } else {
        if B64.decode(sig).map(|s| s.len()) != Ok(64) {
            bail!("adr036 signature is 64 bytes base64");
        }
        json!({"scheme": "adr036", "pubkey": pk, "signature": sig})
    })
}

/// Job `signed_op` ⇒ (contract, msg JSON `{"relay":{payload, auth}}`, valid_until).
pub fn relay_msg(op: &Value) -> Result<(String, Vec<u8>, u64)> {
    let contract = op["contract"]
        .as_str()
        .ok_or_else(|| anyhow!("op.contract"))?
        .to_string();
    let payload = hex_arg(
        op["payload"]
            .as_str()
            .ok_or_else(|| anyhow!("op.payload"))?,
    )?;
    let valid_until = op["valid_until"]
        .as_u64()
        .ok_or_else(|| anyhow!("op.valid_until"))?;
    let msg = json!({"relay": {"payload": B64.encode(&payload), "auth": auth_json(op)?}});
    Ok((contract, serde_json::to_vec(&msg)?, valid_until))
}

// ------------------------------------------------------------------ CTR-MTX-0026 / -0027 (spec §6.2, §7.2)

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    alloy::primitives::keccak256(parts.concat()).0
}

/// CTR-MTX-0026: `keccak256("scaas.pay.meta" ‖ salt ‖ keccak256(meta))`, the token's `meta_pay_id`.
pub fn meta_pay_id(salt: &[u8; 32], meta: &[u8]) -> [u8; 32] {
    keccak(&[b"scaas.pay.meta", salt, &keccak(&[meta])])
}

/// `keccak256("scaas.pay.lane" ‖ p)`.
pub fn pay_lane(p: &[u8; 32]) -> [u8; 32] {
    keccak(&[b"scaas.pay.lane", p])
}

/// CTR-MTX-0027 `ref = keccak256("scaas.relayfee" ‖ chain id ‖ target (canonical bytes) ‖ keccak256(msg))`, the
/// router's `relay_ref`.
pub fn relay_ref(chain_id: &str, target: &[u8], msg: &[u8]) -> [u8; 32] {
    keccak(&[
        b"scaas.relayfee",
        chain_id.as_bytes(),
        target,
        &keccak(&[msg]),
    ])
}

/// What the node accepts as a relay-fee job (controller call 2026-10-27, owner may override): the configured
/// router, a registered token, and a fee that reaches this lane and is at least `min_amount` (`adapter::relay_fee_ours`).
#[derive(Debug, Clone, Default)]
pub struct RelayFeePolicy {
    pub router: Option<String>,
    pub tokens: Vec<String>,
    pub params: crate::config::RelayParams,
}

impl RelayFeePolicy {
    /// `params.relay_fee = { router = "<bech32 contract>", min_amount = N, relay_bound_payee }`,
    /// `params.max_pay_meta_bytes` (`ChainCfg::relay_params`) and the chain's `tokens`. A `router` that is set but is
    /// not a 32-byte contract address of this prefix is a config error.
    pub fn from_cfg(cfg: &ChainCfg, prefix: &str) -> Result<Self> {
        let params = cfg.relay_params()?;
        let router = match params.router.as_deref() {
            None => None,
            Some(r) => {
                let (hrp, data) =
                    crate::addresses::bech32_decode(r).context("params.relay_fee.router")?;
                if hrp != prefix || data.len() != 32 || r != r.to_ascii_lowercase() {
                    bail!("params.relay_fee.router is not a lowercase {prefix}1… contract address");
                }
                Some(r.to_string())
            }
        };
        Ok(Self {
            router,
            tokens: cfg.tokens.iter().map(|t| t.address.clone()).collect(),
            params,
        })
    }
}

fn payload_of(op: &Value) -> Result<(Vec<u8>, Value)> {
    let raw = hex_arg(
        op["payload"]
            .as_str()
            .ok_or_else(|| anyhow!("op.payload"))?,
    )?;
    let p: Value = serde_json::from_slice(&raw).context("op.payload is not a MetaOp")?;
    Ok((raw, p))
}

fn field32(p: &Value, k: &str) -> Result<[u8; 32]> {
    hex_arg(p[k].as_str().ok_or_else(|| anyhow!("payload.{k}"))?)?
        .try_into()
        .map_err(|_| anyhow!("payload.{k} is 32 bytes"))
}

/// The job's message, checked before simulation (fail closed). `op.kind`: `"pay_meta"` (`op.salt`, `op.meta` hex:
/// `pay_ref == metaPayId(salt, meta)`, `lane == payLane(pay_ref)`, `nonce == 0`, `meta` within the cap; the token's
/// `RelayPayMeta`), `"relay_fee"` (`op.contract` = the router, `op.extra.target` bech32, `op.extra.msg` hex, optional
/// `op.ref`: the policy, and the payment commits to exactly this call; the router's `Relay`); else the plain `Relay`.
/// A job the router's executor must be known for: a relay-fee job, or a payload paying a contract (32-byte) address,
/// which could be the executor. A pay to an account (20 bytes) never is.
pub fn executor_needed(op: &Value) -> bool {
    op["kind"] == "relay_fee"
        || payload_of(op)
            .ok()
            .and_then(|(_, p)| p["to"].as_str().map(str::to_string))
            .is_some_and(|to| {
                crate::addresses::bech32_decode(&to).is_ok_and(|(_, d)| d.len() == 32)
            })
}

/// The one `op.kind` rule (`adapter::op_kind`); outside a relay, never a payment to the router or its executor (`lane`
/// = the submitting lane, `executor` = the router's `relayexec`, read from the router).
pub fn job_msg(
    op: &Value,
    chain_id: &str,
    policy: &RelayFeePolicy,
    lane: &str,
    executor: Option<&str>,
) -> Result<(String, Vec<u8>, u64)> {
    let kind = crate::adapter::op_kind(op, &crate::adapter::PAY_KINDS)?;
    if kind != Some("relay_fee") {
        let to = payload_of(op)
            .ok()
            .and_then(|(_, p)| p["to"].as_str().map(str::to_string));
        if to.is_some() && (to.as_deref() == policy.router.as_deref() || to.as_deref() == executor)
        {
            bail!(
                "a plain pay to the relay-fee router / executor {} is refused",
                to.unwrap_or_default()
            );
        }
    }
    match kind {
        Some("pay_meta") => pay_meta_msg(op, policy.params.max_pay_meta_bytes),
        Some(_) => relay_fee_msg(op, chain_id, policy, lane),
        None => relay_msg(op),
    }
}

fn pay_meta_msg(op: &Value, max_meta: usize) -> Result<(String, Vec<u8>, u64)> {
    let (contract, _, valid_until) = relay_msg(op)?;
    let (raw, p) = payload_of(op)?;
    if p["contract"].as_str() != Some(contract.as_str()) {
        bail!("op.contract is not the payload's contract");
    }
    let salt: [u8; 32] = hex_arg(op["salt"].as_str().ok_or_else(|| anyhow!("op.salt"))?)?
        .try_into()
        .map_err(|_| anyhow!("op.salt is 32 bytes"))?;
    let meta = hex_arg(op["meta"].as_str().ok_or_else(|| anyhow!("op.meta"))?)?;
    if meta.len() > max_meta {
        bail!(
            "meta is {} B, above max_pay_meta_bytes {max_meta}",
            meta.len()
        );
    }
    if p["op"] != "pay" {
        bail!("pay-meta: op is not pay");
    }
    let id = meta_pay_id(&salt, &meta);
    if field32(&p, "pay_ref")? != id
        || field32(&p, "lane")? != pay_lane(&id)
        || p["nonce"].as_u64() != Some(0)
    {
        bail!(
            "pay-meta: pay_ref / lane / nonce are not metaPayId(salt, meta) / payLane(pay_ref) / 0"
        );
    }
    let msg = json!({"relay_pay_meta": {"payload": B64.encode(&raw), "auth": auth_json(op)?,
                                         "salt": alloy::hex::encode(salt), "meta": B64.encode(&meta)}});
    Ok((contract, serde_json::to_vec(&msg)?, valid_until))
}

fn relay_fee_msg(
    op: &Value,
    chain_id: &str,
    policy: &RelayFeePolicy,
    lane: &str,
) -> Result<(String, Vec<u8>, u64)> {
    let router = policy
        .router
        .as_deref()
        .ok_or_else(|| anyhow!("params.relay_fee.router is not set"))?;
    let (contract, _, valid_until) = relay_msg(op)?;
    if contract != router {
        bail!("op.contract is not params.relay_fee.router");
    }
    let (raw, p) = payload_of(op)?;
    let token = p["contract"]
        .as_str()
        .ok_or_else(|| anyhow!("payload.contract"))?;
    if !policy.tokens.iter().any(|t| t == token) {
        bail!("token {token} is not registered on this chain");
    }
    if p["op"] != "pay" {
        bail!("the relay-fee payment is not a pay op");
    }
    // the amount's shape only: its floor is the fee file's `min_amount` (NODE-JOB-0037, PLANNED)
    let _: u128 = p["amount"]
        .as_str()
        .and_then(|a| a.parse().ok())
        .ok_or_else(|| anyhow!("payload.amount"))?;
    // open mode (`to` = the router) pays the submitter, this lane; a bound payee is `to` itself
    crate::adapter::relay_fee_ours(p["to"] == router, p["to"] == lane, &policy.params)?;
    let target = op["extra"]["target"]
        .as_str()
        .ok_or_else(|| anyhow!("op.extra.target"))?;
    let hrp = router.rsplit_once('1').map(|(h, _)| h);
    let target_bytes = match crate::addresses::bech32_decode(target) {
        Ok((h, data)) if Some(h.as_str()) == hrp && target == target.to_ascii_lowercase() => data,
        _ => bail!("op.extra.target is not a lowercase bech32 address of this chain"),
    };
    let call = hex_arg(
        op["extra"]["msg"]
            .as_str()
            .ok_or_else(|| anyhow!("op.extra.msg"))?,
    )?;
    let r = relay_ref(chain_id, &target_bytes, &call);
    if field32(&p, "pay_ref")? != r
        || field32(&p, "lane")? != pay_lane(&r)
        || p["nonce"].as_u64() != Some(0)
        || p["relayer"] != router
    {
        bail!(
            "the payment is not bound to this call (ref, payLane(ref), nonce 0, relayer = router)"
        );
    }
    if !op["ref"].is_null() && hex_arg(op["ref"].as_str().unwrap_or_default())? != r {
        bail!("op.ref != relay_ref(chain id, target, msg)");
    }
    let msg = json!({"relay": {"target": target, "msg": B64.encode(&call), "token": token,
                                "payload": B64.encode(&raw), "auth": auth_json(op)?}});
    Ok((contract, serde_json::to_vec(&msg)?, valid_until))
}

fn hash32(s: &str) -> Option<String> {
    let h = s.trim_start_matches("0x").to_ascii_lowercase();
    (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("0x{h}"))
}

/// Thuộc tính một event. CometBFT < 0.38 trả khoá/giá trị base64: phát hiện qua `_contract_address` mà wasmd
/// luôn gắn (contract không đặt được khoá `_…`) — không đoán theo chain (review L3).
fn attributes(ev: &Value) -> HashMap<String, String> {
    let pairs = || {
        ev["attributes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| Some((a["key"].as_str()?, a["value"].as_str().unwrap_or(""))))
    };
    let plain: HashMap<String, String> = pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    if plain.contains_key("_contract_address") {
        return plain;
    }
    let dec = |s: &str| B64.decode(s).ok().and_then(|b| String::from_utf8(b).ok());
    pairs()
        .filter_map(|(k, v)| Some((dec(k)?, dec(v)?)))
        .collect()
}

/// gRPC-gateway của `simulate`: lỗi thực thi (contract từ chối, tx hỏng) là Unknown(2)/InvalidArgument(3); còn lại
/// (Unavailable 14, DeadlineExceeded 4, ResourceExhausted 8, cổng không body…) là đường truyền ⇒ thử lại (review L2).
fn sim_error(http: u16, v: &Value) -> SimError {
    let why = v["message"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| format!("{http} {v}"));
    match v["code"].as_u64() {
        Some(2 | 3) if !why.contains("sequence mismatch") => SimError::Revert(why),
        _ => SimError::Transport(why),
    }
}

/// Phản hồi `broadcast` SYNC. 19 = đã có trong mempool/cache (gửi lại sau khi mất phản hồi); 20 = mempool đầy (cùng
/// bytes có thể qua sau). Mã khác ⇒ CheckTx từ chối, tx không vào mempool ⇒ `Rejected` (review L1).
fn broadcast_outcome(http: u16, v: &Value) -> Result<()> {
    let log = || {
        v["tx_response"]["raw_log"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| v.to_string())
    };
    match v["tx_response"]["code"].as_u64() {
        Some(0) if http == 200 => Ok(()),
        Some(19) => Ok(()),
        Some(c) if c != 0 && c != 20 => {
            Err(Rejected(format!("CheckTx code {c}: {}", log())).into())
        }
        _ => bail!("broadcast: {http} {}", log()),
    }
}

/// The lowest block an endpoint that pruned the one asked still has (CometBFT: `height 3 is not available, lowest height is 9`).
fn lowest_height(error: &str) -> Option<u64> {
    let (_, low) = error.split_once(" is not available, lowest height is ")?;
    low.split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// The byte string in field `n` of `b` ([`pb`]).
fn pb_bytes(b: &[u8], n: u64) -> Option<&[u8]> {
    match pb(b, n)? {
        Pb::Bytes(x) => Some(x),
        Pb::Int(_) => None,
    }
}

/// The amount of a `Coin`.
fn coin_amount(coin: &[u8]) -> Option<u128> {
    std::str::from_utf8(pb_bytes(coin, 2)?).ok()?.parse().ok()
}

/// The fee a transaction signs ([`auth_info`]).
fn fee_of(raw: &[u8]) -> Option<u128> {
    coin_amount(pb_bytes(pb_bytes(pb_bytes(raw, 2)?, 2)?, 1)?)
}

/// The key a transaction is signed with and the sequence it signs; `None`: not of the shape a lane signs ([`auth_info`]).
fn signer_of(raw: &[u8]) -> Option<(&[u8], u64)> {
    let info = pb_bytes(pb_bytes(raw, 2)?, 1)?;
    let key = pb_bytes(pb_bytes(pb_bytes(info, 1)?, 2)?, 1)?;
    match pb(info, 3) {
        Some(Pb::Int(n)) => Some((key, n)),
        Some(_) => None,
        None => Some((key, 0)),
    }
}

/// The Cosmos SDK's own code for a wrong sequence (`ErrWrongSequence`).
fn wrong_sequence(r: &Value) -> bool {
    r["codespace"] == "sdk" && r["code"] == 32
}

/// The Cosmos SDK's own code for a balance too low. In or before the ante handler only the fee raises it; a message may as well.
fn too_poor(r: &Value) -> bool {
    r["codespace"] == "sdk" && r["code"] == 5
}

/// Whether a failed result carries the ante handler's events, `tx` with `fee` and with `acc_seq`: they are written only once all of the
/// handler passed, so its sequence is used. Without them nothing follows: a chain's own handler may write none.
fn passed_handler(r: &Value) -> bool {
    let events = || r["events"].as_array().into_iter().flatten();
    let named = |key: &str| {
        let old = B64.encode(key); // CometBFT before 0.38
        let tx = events().filter(|e| e["type"] == "tx");
        tx.filter_map(|e| e["attributes"].as_array())
            .flatten()
            .any(|a| a["key"] == key || a["key"] == old)
    };
    named("fee") && named("acc_seq")
}

/// The results of the transaction with the hash `want`: a block may list the same bytes twice.
fn results_of<'a>(block: &Value, results: &'a Value, want: &str) -> Vec<&'a Value> {
    let txs = block["block"]["data"]["txs"]
        .as_array()
        .into_iter()
        .flatten();
    let all = results["txs_results"].as_array().into_iter().flatten();
    txs.zip(all)
        .filter(|(t, _)| {
            B64.decode(t.as_str().unwrap_or_default())
                .is_ok_and(|b| alloy::hex::encode(Sha256::digest(&b)) == want)
        })
        .map(|(_, r)| r)
        .collect()
}

/// NET-COS-0014: whether the transaction `tx_id` that `block` lists as failed used the sequence `s` it signs. `before` and `after`: its
/// lane's sequence one block below and at the block. `Err`: it did not, and whose the failure is: the slot's own, lost to another
/// transaction of the lane or not told apart from one; the lane's balance, which did not cover the fee; else the chain's (a node's
/// `CheckTx` passed the same bytes before). The code never says whether the sequence was used: a message fails under the same ones.
fn used_sequence(
    block: &Value,
    results: &Value,
    tx_id: &str,
    (before, after): (u64, u64),
) -> Result<std::result::Result<(), Cause>> {
    let want = tx_id.trim_start_matches("0x").to_ascii_lowercase();
    let txs = block["block"]["data"]["txs"].as_array();
    let raw: Vec<_> = txs
        .into_iter()
        .flatten()
        .map(|t| {
            B64.decode(t.as_str().unwrap_or_default())
                .unwrap_or_default()
        })
        .collect();
    let is_mine = |b: &[u8]| alloy::hex::encode(Sha256::digest(b)) == want;
    let bytes = raw.iter().find(|b| is_mine(b));
    let mine = bytes.and_then(|b| signer_of(b));
    let mine = mine.ok_or_else(|| anyhow!("{tx_id}: not a transaction of this node's lanes"))?;
    // the results of the transactions at its sequence: its own, and the lane's others
    let (mut own, mut others) = (vec![], vec![]);
    for (b, r) in raw
        .iter()
        .zip(results["txs_results"].as_array().into_iter().flatten())
    {
        match signer_of(b) == Some(mine) {
            true if is_mine(b) => own.push(r),
            true => others.push(r),
            false => {}
        }
    }
    let lost = own.iter().all(|r| wrong_sequence(r));
    Ok(if after <= mine.1 {
        let fee = bytes.and_then(|b| fee_of(b));
        Err(match fee.filter(|_| own.iter().any(|r| too_poor(r))) {
            _ if lost => Cause::Slot,
            Some(fee) => Cause::Balance(fee),
            None => Cause::Chain,
        })
    } else if before > mine.1 || lost || !others.iter().all(|r| wrong_sequence(r)) {
        Err(Cause::Slot)
    } else {
        Ok(())
    })
}

/// Trạng thái tx `tx_id` (= sha256 bytes) nếu nó nằm trong khối (`block` + `block_results` của RPC CometBFT).
/// `Reverted`: listed as failed; [`used_sequence`] tells whether that is an end.
pub fn tx_in_block(block: &Value, results: &Value, tx_id: &str) -> Option<TxStatus> {
    let want = tx_id.trim_start_matches("0x").to_ascii_lowercase();
    // a block may list the same bytes twice: one that ran decides
    let r = results_of(block, results, &want)
        .into_iter()
        .min_by_key(|r| r["code"].as_u64().unwrap_or(0))?;
    let height = block["block"]["header"]["height"].as_str()?.parse().ok()?;
    Some(match r["code"].as_u64().unwrap_or(0) {
        0 => TxStatus::Mined {
            height,
            tx_hash: None,
        },
        _ => TxStatus::Reverted {
            height: Some(height),
            reason: r["log"].as_str().unwrap_or("failed").to_string(),
        },
    })
}

/// Event của một tx (`block_results.txs_results[i].events`) ⇒ event chuẩn hoá (thiếu `block_hash`, adapter điền).
/// Chỉ contract trong `contracts`; tx lỗi (code ≠ 0) không có event. CTR-MTX-0026 / -0027: the token's `payment_meta` and
/// the router's `relay_fee_paid` (only from `router`, in a registered token) are joined to their `payment_settled`
/// (`indexer::join_pay_events`) and never sent alone.
/// The fields of one normalized event from its wasm attributes; `None` = malformed (dropped).
fn fill(kind: &str, attrs: &HashMap<String, String>, e: &mut Value) -> Option<()> {
    let a = |k: &str| attrs.get(k).cloned();
    let r32 = |k: &str| attrs.get(k).and_then(|r| hash32(r));
    match kind {
        "PaymentSettled" => {
            (e["from"], e["to"], e["amount"], e["entry_ref"]) = (
                json!(a("from")?),
                json!(a("to")?),
                json!(a("amount")?),
                json!(r32("pay_ref")?),
            );
        }
        "MetaTransactionExecuted" => {
            (e["from"], e["digest"]) = (json!(a("from").unwrap_or_default()), json!(r32("digest")?))
        }
        "PaymentMeta" => {
            let meta = a("meta")?;
            let meta = meta
                .strip_prefix("0x")
                .filter(|m| alloy::hex::decode(m).is_ok())?;
            (e["entry_ref"], e["meta"]) = (
                json!(r32("pay_id")?),
                json!(format!("0x{}", meta.to_ascii_lowercase())),
            );
        }
        _ => {
            (e["entry_ref"], e["target"], e["token"]) =
                (json!(r32("ref")?), json!(a("target")?), json!(a("token")?));
            (e["from"], e["to"], e["amount"]) =
                (json!(a("payer")?), json!(a("payee")?), json!(a("amount")?));
        }
    }
    Some(())
}

pub fn normalize_tx(tx: &Value, contracts: &[String], router: Option<&str>) -> Vec<Value> {
    let mut out = Vec::new();
    if tx["tx_result"]["code"].as_u64().unwrap_or(0) != 0 {
        return out;
    }
    let (Some(height), Some(hash)) = (
        tx["height"].as_str().and_then(|h| h.parse::<u64>().ok()),
        tx["hash"].as_str().and_then(hash32),
    ) else {
        return out;
    };
    let Some(events) = tx["tx_result"]["events"].as_array() else {
        return out;
    };
    for (i, ev) in events.iter().enumerate() {
        let kind = match ev["type"].as_str() {
            Some("wasm-payment_settled") => "PaymentSettled",
            Some("wasm-meta_tx_executed") => "MetaTransactionExecuted",
            Some("wasm-payment_meta") => "PaymentMeta",
            Some("wasm-relay_fee_paid") => "RelayFeePaid",
            _ => continue,
        };
        let attrs = attributes(ev);
        let Some(contract) = attrs.get("_contract_address") else {
            continue;
        };
        let ours = if kind == "RelayFeePaid" {
            Some(contract.as_str()) == router
                && attrs.get("token").is_some_and(|t| contracts.contains(t))
        } else {
            contracts.contains(contract)
        };
        if !ours {
            continue;
        }
        let mut e = json!({"event": kind, "contract": contract, "block_number": height, "tx_hash": hash, "log_index": i});
        if fill(kind, &attrs, &mut e).is_some() {
            out.push(e);
        }
    }
    crate::indexer::join_pay_events(out)
}

// ------------------------------------------------------------------ adapter

pub struct CosmosAdapter {
    key: String,
    chain_id: String,
    prefix: String,
    denom: String,
    gas_price: f64,
    max_gas: u64,
    /// the CometBFT RPC endpoints and the REST gateways (scaas-rpc T21: the family clients, bounded, 20 s per request)
    net: scaas_rpc::cosmos::Cosmos,
    lanes: Vec<Lane>,
    signers: Vec<LocalSigner>,
    account_numbers: Mutex<HashMap<usize, u64>>,
    relay_fee: RelayFeePolicy,
    /// The router's `relayexec` (`QueryMsg::Executor`, fixed at the router's instantiate): never a payee.
    executor: tokio::sync::OnceCell<String>,
    executor_warned: Mutex<Option<std::time::Instant>>,
    /// tx đã gửi ⇒ khối kế tiếp cần quét khi indexer tx không trả lời (review M2).
    /// ponytail: mục của tx chết hết hạn không bị xoá (vài byte mỗi job), dọn theo `valid_until` nếu cần.
    /// Beside it: no block since the send was missed.
    scan_from: Mutex<HashMap<String, (u64, bool)>>,
}

impl CosmosAdapter {
    pub fn new(cfg: &ChainCfg, signers: Vec<LocalSigner>) -> Result<Self> {
        let p = |k: &str| {
            cfg.params
                .get(k)
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };
        let prefix = p("prefix").ok_or_else(|| {
            anyhow!(
                "chain {}: params.prefix (bech32) is required",
                cfg.chain_key()
            )
        })?;
        // owner 2026-11-18 (ARCH-POS-0015): a list of REST gateways, no single-URL form
        let rest: Vec<String> = match cfg.params.get("rest") {
            Some(toml::Value::Array(a)) => a
                .iter()
                .map(|v| {
                    v.as_str().map(str::to_string).ok_or_else(|| {
                        anyhow!(
                            "chain {}: params.rest: a URL is not a string",
                            cfg.chain_key()
                        )
                    })
                })
                .collect::<Result<_>>()?,
            Some(_) => bail!(
                "chain {}: params.rest must be a list of REST gateway URLs",
                cfg.chain_key()
            ),
            None => bail!(
                "chain {}: params.rest (a list of REST gateway URLs) is required",
                cfg.chain_key()
            ),
        };
        let lanes = signers
            .iter()
            .zip(&cfg.lanes)
            .map(|(s, &i)| Lane {
                index: i,
                address: account_address(&prefix, &s.public_key()),
            })
            .collect();
        if signers
            .iter()
            .any(|s| s.curve() != crate::signer::Curve::Secp256k1)
        {
            bail!("chain {}: cosmos lanes are secp256k1", cfg.chain_key());
        }
        // Review L1: chain-id rỗng ⇒ mọi chữ ký sai (CheckTx 4); giá gas 0 ⇒ thiếu phí (13) trên chain có min-gas-prices.
        let chain_id = cfg.network.clone().filter(|n| !n.is_empty());
        let chain_id = chain_id.ok_or_else(|| {
            anyhow!(
                "chain {}: network (the chain-id) is required",
                cfg.chain_key()
            )
        })?;
        let gas_price: f64 = p("gas_price")
            .unwrap_or_else(|| "0".into())
            .parse()
            .context("params.gas_price")?;
        let zero_fee = cfg.params.get("zero_fee").and_then(|v| v.as_bool()) == Some(true);
        if !zero_fee && (gas_price.is_nan() || gas_price <= 0.0) {
            bail!("chain {}: params.gas_price must be > 0 (params.zero_fee = true only on a zero-fee devnet)", cfg.chain_key());
        }
        let relay_fee = RelayFeePolicy::from_cfg(cfg, &prefix)?;
        let net = scaas_rpc::cosmos::Cosmos::new(
            scaas_rpc::family::Client::of_urls(&cfg.rpc_urls, None)
                .map_err(|e| anyhow!("chain {}: rpc_urls: {e}", cfg.chain_key()))?,
            scaas_rpc::family::Client::of_urls(&rest, None)
                .map_err(|e| anyhow!("chain {}: params.rest: {e}", cfg.chain_key()))?,
            &chain_id,
        );
        Ok(Self {
            key: cfg.chain_key(),
            chain_id,
            prefix,
            denom: p("denom").unwrap_or_else(|| "stake".into()),
            gas_price,
            max_gas: cfg.max_gas_per_tx,
            net,
            lanes,
            signers,
            account_numbers: Mutex::new(HashMap::new()),
            relay_fee,
            executor: tokio::sync::OnceCell::new(),
            executor_warned: Mutex::new(None),
            scan_from: Mutex::new(HashMap::new()),
        })
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// REST GET `path` on the first gateway (scaas-rpc T21): the status and the JSON (`null` for no body). Inside `build`
    /// failed over ([`Self::failover`]); outside it the first gateway's (F3: a status, `op_consumed`, the lane sequence).
    async fn rest_get(&self, path: &str) -> Result<(u16, Value)> {
        if building() {
            return self.failover(path, |i| self.net.rest.get(i, path)).await;
        }
        self.rest_get_first(path).await
    }

    /// REST GET on the first gateway only (F3; a value kept for the process: the router's executor).
    async fn rest_get_first(&self, path: &str) -> Result<(u16, Value)> {
        self.net
            .rest
            .get(0, path)
            .await
            .map_err(|e| anyhow!("GET {path}: {e}"))
    }

    /// REST POST: inside `build` failed over (the simulate), outside it the first gateway's (the send).
    async fn rest_post(&self, path: &str, body: &Value) -> Result<(u16, Value)> {
        if building() {
            return self
                .failover(path, |i| self.net.rest.post(i, path, body))
                .await;
        }
        self.net
            .rest
            .post(0, path, body)
            .await
            .map_err(|e| anyhow!("POST {path}: {e}"))
    }

    /// ARCH-POS-0015 (CLI-RPC-0004, scaas-rpc T21b): the first gateway, then each next REST gateway of this chain (`node_info`'s
    /// network) not behind the height the first CometBFT endpoint last showed. An error with gRPC code 2 or 3 (a refused
    /// simulate, a smart query's error) is the first gateway's to classify as before (any other fails over, T24.3) (its status and body handed back), a later
    /// gateway's no verdict (the next is asked); every gateway failing after a later one's refusal is a transport error
    /// without its text; what a failover gateway's answer refuses `build` requeues.
    async fn failover<F, Fut>(&self, path: &str, f: F) -> Result<(u16, Value)>
    where
        F: Fn(usize) -> Fut,
        Fut: std::future::Future<Output = std::result::Result<(u16, Value), FamilyError>>,
    {
        use scaas_rpc::pool::ReadError;
        let a = self
            .net
            .rest
            .client
            .failover(&self.net.rest, |i| {
                let r = f(i);
                async move {
                    match r.await {
                        Ok((s, v)) if (200..300).contains(&s) => Ok((s, v)),
                        // T24.3: gRPC code 2 or 3 (a refused simulate, a smart query's error: `sim_error`'s verdicts) is the
                        // first gateway's to classify; any other answer (503 code 14, a rate limit, a 404) fails over
                        Ok((s, v)) if matches!(v["code"].as_u64(), Some(2 | 3)) => {
                            Err(ReadError::Revert {
                                data: vec![],
                                reason: format!("{s}\n{v}"),
                            })
                        }
                        Ok((s, _)) => Err(ReadError::Failure(scaas_rpc::EndpointFailure::new(
                            i,
                            scaas_rpc::FailureKind::Http,
                            &format!("{path}: HTTP {s}"),
                        ))),
                        Err(FamilyError::Failure(f)) => Err(ReadError::Failure(f)),
                        Err(e) => Err(ReadError::Failure(scaas_rpc::EndpointFailure::new(
                            i,
                            scaas_rpc::FailureKind::Transport,
                            &e.to_string(),
                        ))),
                    }
                }
            })
            .await;
        match a {
            Ok(a) => Ok(a.value),
            Err(scaas_rpc::RpcError::Revert { reason, .. }) => {
                let (s, v) = reason.split_once('\n').unwrap_or(("0", "null"));
                Ok((
                    s.parse().unwrap_or(0),
                    serde_json::from_str(v).unwrap_or(Value::Null),
                ))
            }
            Err(e) => Err(crate::adapters::evm::all_failed(path, &e)),
        }
    }

    fn failovers(&self) -> u64 {
        self.net.rest.client.pool().failover_answers()
    }

    /// CometBFT RPC on the first endpoint: the `result`; an error answer is `rpc {path}: {error}`.
    async fn rpc(&self, path: &str) -> Result<Value> {
        self.net.rpc_at(0, path).await.map_err(|e| match e {
            FamilyError::Rpc { error, .. } => anyhow!(
                "rpc {path}: {}",
                scaas_rpc::error::endpoint_text(&error.to_string())
            ),
            e => anyhow!("rpc {path}: {e}"),
        })
    }

    /// A module query in the state at `height`, of the first CometBFT endpoint, whose answer must name that height.
    async fn state_at(&self, path: &str, request: &[u8], height: u64) -> Result<Vec<u8>> {
        let a = self.answer_at(path, request, height).await?;
        a.map_err(|log| anyhow!("query at block {height}: {log}"))
    }

    /// [`Self::state_at`], a refusal's log apart: the application's own (a contract that refuses the query, or has not the state).
    async fn answer_at(
        &self,
        path: &str,
        request: &[u8],
        height: u64,
    ) -> Result<std::result::Result<Vec<u8>, String>> {
        let data = alloy::hex::encode(request);
        let path = format!("abci_query?path=%22{path}%22&data=0x{data}&height={height}");
        // a contract that a job names may answer it: read to a bound
        let (client, probe) = (&self.net.rpc, &self.net);
        let (status, mut v) = crate::adapter::view_first(client, probe, &path, None).await?;
        if status != 200 || !v["error"].is_null() || v["result"].is_null() {
            let said = scaas_rpc::error::endpoint_text(&v["error"].to_string());
            bail!("rpc {path}: HTTP {status}: {said}");
        }
        let v = v["result"]["response"].take();
        if dec(&v["height"]) != Some(height) {
            bail!("the state was not read at block {height}: {}", v["height"]);
        }
        if v["code"].as_u64().unwrap_or(0) != 0 {
            return Ok(Err(v["log"].to_string()));
        }
        Ok(Ok(B64.decode(v["value"].as_str().unwrap_or_default())?))
    }

    /// The next nonce of a lane in the state at `height`. The smart query's refusal has one generic code for every cause, so wasmd's
    /// own store tells them apart at that height: no contract there is an unused lane, a contract that is there answers nothing of
    /// a lane ([`NoReading`]), and a height the endpoint keeps no more answers neither.
    async fn nonce_at(&self, contract: &str, query: &Value, height: u64) -> Result<u64> {
        let mut q = vec![];
        bytes_field(1, contract.as_bytes(), &mut q);
        bytes_field(2, query.to_string().as_bytes(), &mut q);
        let smart = "/cosmwasm.wasm.v1.Query/SmartContractState";
        let a = match self.answer_at(smart, &q, height).await? {
            Ok(a) => a,
            Err(log) => {
                // `ContractKeyPrefix`, then the address (wasmd `x/wasm/types/keys.go`)
                if let Ok((_, address)) = crate::addresses::bech32_decode(contract) {
                    let key = [vec![0x02], address].concat();
                    let there = self.state_at("/store/wasm/key", &key, height).await?;
                    if there.is_empty() {
                        return Ok(0);
                    }
                }
                return Err(NoReading::new(format!("nonce query: {log}")).into());
            }
        };
        // field 1: the contract's JSON answer, a number
        let next = match pb(&a, 1) {
            Some(Pb::Bytes(json)) => serde_json::from_slice(json).ok(),
            _ => None,
        };
        next.ok_or_else(|| NoReading::new("nonce query: the answer is no number").into())
    }

    /// The sequence of account `address` in the state at `height`. Inner `Err`: the application refuses it (a state no longer kept).
    async fn sequence_at(
        &self,
        address: &str,
        height: u64,
    ) -> Result<std::result::Result<u64, String>> {
        let mut q = vec![];
        bytes_field(1, address.as_bytes(), &mut q);
        let path = "/cosmos.auth.v1beta1.Query/Account";
        Ok(match self.answer_at(path, &q, height).await? {
            Ok(a) => Ok(sequence_of(&a).ok_or_else(|| anyhow!("no account at block {height}"))?),
            Err(log) => Err(log),
        })
    }

    /// NET-COS-0014: what a transaction that block `height` lists as failed is. `None`: the endpoint keeps that block no more.
    async fn listed(&self, height: u64, tx_id: &str) -> Result<Option<TxStatus>> {
        let b = match self.rpc(&format!("block?height={height}")).await {
            Ok(b) => b,
            Err(e) if lowest_height(&e.to_string()).is_some() => return Ok(None),
            Err(e) => return Err(e),
        };
        let r = self.rpc(&format!("block_results?height={height}")).await?;
        let st = tx_in_block(&b, &r, tx_id);
        let st = st.ok_or_else(|| anyhow!("block {height} does not list {tx_id}"))?;
        self.judged(&b, &r, tx_id, st).await.map(Some)
    }

    /// `st` of [`tx_in_block`], a failure told by the lane's sequence at the block and one below. Where that state is kept no more, by
    /// the handler's events, which say that it was used, else by the head's sequence: not above the transaction's, it was never used; above it, nothing tells by which.
    async fn judged(&self, b: &Value, r: &Value, tx_id: &str, st: TxStatus) -> Result<TxStatus> {
        let TxStatus::Reverted {
            height: Some(height),
            reason,
        } = st
        else {
            return Ok(st);
        };
        let txs = b["block"]["data"]["txs"].as_array().into_iter().flatten();
        let raw = txs.map(|t| {
            B64.decode(t.as_str().unwrap_or_default())
                .unwrap_or_default()
        });
        let want = tx_id.trim_start_matches("0x").to_ascii_lowercase();
        let mut mine = raw.filter(|b| alloy::hex::encode(Sha256::digest(b)) == want);
        let mine = mine.next().unwrap_or_default();
        let key = signer_of(&mine).map(|k| k.0);
        let lane = (0..self.lanes.len()).find(|i| self.pk(*i).ok().as_deref() == key);
        let lane =
            lane.ok_or_else(|| anyhow!("{tx_id}: not a transaction of this node's lanes"))?;
        let address = &self.lanes[lane].address;
        let below = self.sequence_at(address, height.saturating_sub(1)).await?;
        let used = match (below, self.sequence_at(address, height).await?) {
            (Ok(before), Ok(after)) => used_sequence(b, r, tx_id, (before, after))?,
            _ if results_of(b, r, &want).into_iter().any(passed_handler) => Ok(()),
            _ => {
                let head = self.head_at().await?.0;
                let n = self.sequence_at(address, head).await?;
                let n = n.map_err(|log| anyhow!("query at block {head}: {log}"))?;
                used_sequence(b, r, tx_id, (n, n))?
            }
        };
        Ok(match used {
            Ok(()) => TxStatus::Reverted {
                height: Some(height),
                reason,
            },
            Err(cause) => TxStatus::Unused(Unused {
                height,
                reason,
                cause,
            }),
        })
    }

    /// The head's height and time, by the first CometBFT endpoint's `status`.
    async fn head_at(&self) -> Result<(u64, u64)> {
        let head = self.rpc("status").await?["sync_info"].take();
        let height = dec(&head["latest_block_height"]).ok_or_else(|| anyhow!("no head"))?;
        let t = head["latest_block_time"].as_str().and_then(unix_seconds);
        Ok((height, t.ok_or_else(|| anyhow!("the head has no time"))?))
    }

    /// (account_number, sequence đã commit).
    async fn account(&self, lane: usize) -> Result<(u64, u64)> {
        let addr = &self
            .lanes
            .get(lane)
            .ok_or_else(|| anyhow!("no lane {lane}"))?
            .address;
        let (code, v) = self
            .rest_get(&format!("/cosmos/auth/v1beta1/accounts/{addr}"))
            .await?;
        if code != 200 {
            bail!("lane {addr} not found on chain (fund it first): {code} {v}");
        }
        let num = |k: &str| {
            v["account"][k]
                .as_str()
                .unwrap_or("0")
                .parse::<u64>()
                .map_err(|e| anyhow!("{k}: {e}"))
        };
        let (an, seq) = (num("account_number")?, num("sequence")?);
        // T24.14: the signing account number is kept from the first gateway's answer only: a read outside `build` (inside it
        // a failover gateway may have answered); `sign` reads it there when none is kept
        if !building() {
            if let Ok(mut m) = self.account_numbers.lock() {
                m.insert(lane, an);
            }
        }
        Ok((an, seq))
    }

    /// The blocks below `next` hold no end of `tx`.
    fn seen_to(&self, tx: &str, next: u64) {
        if let Ok(mut m) = self.scan_from.lock() {
            let at = m.entry(tx.to_string()).or_insert((next, true));
            at.0 = at.0.max(next);
        }
    }

    /// At most one warning a minute while the router's executor does not answer.
    fn warn_executor(&self, e: &anyhow::Error) {
        if let Ok(mut at) = self.executor_warned.lock() {
            if at.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                *at = Some(std::time::Instant::now());
                tracing::warn!(chain = %self.key, "relay-fee router executor unresolved; relay-fee jobs wait: {e:#}");
            }
        }
    }

    /// The router's executor (one smart query on first need, then cached); `None` without a router.
    async fn executor(&self) -> Result<Option<&str>> {
        let Some(router) = &self.relay_fee.router else {
            return Ok(None);
        };
        let e = self
            .executor
            .get_or_try_init(|| async {
                let q = base64::engine::general_purpose::URL_SAFE
                    .encode(json!({"executor": {}}).to_string());
                let (code, v) = self
                    .rest_get_first(&format!("/cosmwasm/wasm/v1/contract/{router}/smart/{q}"))
                    .await?;
                v["data"]
                    .as_str()
                    .filter(|_| code == 200)
                    .map(str::to_string)
                    .ok_or_else(|| anyhow!("router executor query: {code} {v}"))
            })
            .await?;
        Ok(Some(e.as_str()))
    }

    async fn build_on(&self, job: &Job, lane: usize) -> std::result::Result<Built, SimError> {
        let op = job
            .op
            .as_ref()
            .ok_or_else(|| SimError::Revert("job has no op".into()))?;
        let sender = self
            .lanes
            .get(lane)
            .ok_or_else(|| SimError::Transport(format!("no lane {lane}")))?
            .address
            .clone();
        // T17 fix 2: the router's executor is read lazily, only by a job that needs it (a relay-fee job, or a pay to a
        // contract address that could be the executor), and cached; until it answers such a job is retried, every
        // other job flows (a down router never stalls plain pays)
        let executor = if self.relay_fee.router.is_some() && executor_needed(op) {
            Some(
                self.executor()
                    .await
                    .map_err(|e| {
                        self.warn_executor(&e);
                        SimError::Transport(format!(
                            "the relay-fee router's executor is not resolved yet: {e:#}"
                        ))
                    })?
                    .unwrap_or_default(),
            )
        } else {
            self.executor.get().map(String::as_str)
        };
        let (contract, msg, _) = job_msg(op, &self.chain_id, &self.relay_fee, &sender, executor)
            .map_err(|e| SimError::Revert(format!("bad payload: {e:#}")))?;
        let (_, seq) = self
            .account(lane)
            .await
            .map_err(|e| SimError::Transport(format!("{e:#}")))?;
        let pk = self
            .pk(lane)
            .map_err(|e| SimError::Transport(e.to_string()))?;
        let body = tx_body(&sender, &contract, &msg);
        let sim = tx_raw(&body, &auth_info(&pk, seq, &self.denom, 0, 0), &[]);
        let (code, v) = self
            .rest_post(
                "/cosmos/tx/v1beta1/simulate",
                &json!({"tx_bytes": B64.encode(&sim)}),
            )
            .await
            .map_err(|e| SimError::Transport(format!("{e:#}")))?;
        if code != 200 {
            return Err(sim_error(code, &v));
        }
        let used: u64 = v["gas_info"]["gas_used"]
            .as_str()
            .and_then(|g| g.parse().ok())
            .unwrap_or(0);
        let gas = used + used * 3 / 10 + 10_000;
        if gas > self.max_gas {
            return Err(SimError::Revert(format!("gas {gas} above max_gas_per_tx")));
        }
        Ok(Built {
            job_id: job.id,
            body,
            // the signed one: the job's own is anybody's word, and past it these bytes would not go out again
            valid_until: self.job_valid_until(job),
            meta: json!({"gas": gas}),
        })
    }

    fn pk(&self, lane: usize) -> Result<Vec<u8>> {
        Ok(self
            .signers
            .get(lane)
            .ok_or_else(|| anyhow!("no lane {lane}"))?
            .public_key())
    }
}

#[async_trait]
impl ChainAdapter for CosmosAdapter {
    /// G2's in-flight key on the pull path: the job's own field; this family computes no digest, so `/v1/ops` refuses it
    /// (`ops_digest`'s default).
    async fn digest(
        &self,
        job: &Job,
    ) -> std::result::Result<Option<alloy::primitives::B256>, SimError> {
        Ok(crate::submit::job_digest(job))
    }
    fn family(&self) -> Family {
        Family::Cosmos
    }

    fn chain_key(&self) -> &str {
        &self.key
    }

    fn lanes(&self) -> &[Lane] {
        &self.lanes
    }

    /// R80: `pay` ⇒ `QueryMsg::Nonce {owner, lane}` (`NONCES[(from, lane)]` của token) so với nonce đã ký. Token =
    /// `payload.contract` (một job relay-fee gửi tới router, không phải token).
    async fn op_consumed(&self, job: &Job) -> Result<Option<bool>> {
        let Some((contract, query, nonce)) = lane_of(job, &self.chain_id)? else {
            return Ok(None);
        };
        let q = base64::engine::general_purpose::URL_SAFE.encode(query.to_string());
        let path = format!("/cosmwasm/wasm/v1/contract/{contract}/smart/{q}");
        let (client, probe) = (&self.net.rest.client, &self.net.rest);
        let (code, v) = crate::adapter::view_first(client, probe, &path, None).await?;
        let next = match v["data"].as_u64().filter(|_| code == 200) {
            Some(next) => next,
            // the gateway says no cause the node could rest on: the state at the head does
            None => {
                let (height, _) = self.head_at().await?;
                self.nonce_at(&contract, &query, height).await?
            }
        };
        Ok(Some(next > nonce))
    }

    /// In the state at the head, which `status` names.
    async fn op_consumed_from(&self, job: &Job, height: u64) -> Result<Option<bool>> {
        let Some((contract, query, nonce)) = lane_of(job, &self.chain_id)? else {
            return Ok(None);
        };
        let (at, _) = self.head_at().await?;
        if at < height {
            bail!("read at block {at}, below {height}");
        }
        Ok(Some(self.nonce_at(&contract, &query, at).await? > nonce))
    }

    /// Of the denom the lane pays its fees in, in the bank's state at the head.
    async fn lane_balance(&self, lane: usize) -> Result<Option<u128>> {
        let key = self.lanes.get(lane);
        let key = key.ok_or_else(|| anyhow!("no lane {lane}"))?;
        let (at, _) = self.head_at().await?;
        let mut q = vec![];
        bytes_field(1, key.address.as_bytes(), &mut q);
        bytes_field(2, self.denom.as_bytes(), &mut q);
        let path = "/cosmos.bank.v1beta1.Query/Balance";
        let a = self.answer_at(path, &q, at).await?;
        let a = a.map_err(|log| anyhow!("query at block {at}: {log}"))?;
        let amount = pb_bytes(&a, 1).and_then(coin_amount);
        Ok(Some(amount.ok_or_else(|| {
            anyhow!("no balance in the bank's answer at block {at}")
        })?))
    }

    /// The lane's sequence at the head. Without a mark the blocks alone say that `tx` did not run, so none since its send may be missed,
    /// up to that head.
    async fn over(
        &self,
        lane: usize,
        tx: &str,
        nonce: u64,
        height: u64,
        marked: bool,
    ) -> Result<bool> {
        let (at, _) = self.head_at().await?;
        if at < height {
            bail!("read at block {at}, below {height}");
        }
        let key = self
            .lanes
            .get(lane)
            .ok_or_else(|| anyhow!("no lane {lane}"))?;
        let next = self.sequence_at(&key.address, at).await?;
        let next = next.map_err(|log| anyhow!("query at block {at}: {log}"))?;
        let seen = self.scan_from.lock().ok().and_then(|m| m.get(tx).copied());
        Ok(next > nonce && (marked || seen.is_some_and(|s| s.1 && s.0 > at)))
    }

    /// Its transactions sign no `timeout_height`.
    async fn unread_clock(&self) -> Result<(u64, u64)> {
        let v = self.rpc("status").await?;
        let t = v["sync_info"]["latest_block_time"].as_str();
        let t = t.and_then(unix_seconds);
        Ok((
            t.ok_or_else(|| anyhow!("the head has no time"))?,
            crate::adapter::UNREAD_S,
        ))
    }

    /// NODE-LANE-0009: the head's height and time (`status`), then the lane's nonce in the state at that height, both of the first
    /// CometBFT endpoint. The REST gateway names no height, so it is not asked. A nonce is never removed. An op with no nonce of its
    /// own: the lane key's sequence at that height.
    async fn expiry(&self, job: &Job, lane: usize) -> Result<Expiry> {
        let until = self.job_valid_until(job);
        let (height, t) = self.head_at().await?;
        let lane_read = recorded(lane_of(job, &self.chain_id))?;
        let Some((contract, query, nonce)) = lane_read else {
            let key = self.lanes.get(lane);
            let key = key.ok_or_else(|| anyhow!("no lane {lane}"))?;
            let next = self.sequence_at(&key.address, height).await?;
            let next = Some(next.map_err(|log| anyhow!("query at block {height}: {log}"))?);
            // its transaction signs no timeout: no time proves that it did not run
            return Ok(Expiry::NoRead(Bound::Time(until), t > until, next, None));
        };
        let next = self.nonce_at(&contract, &query, height).await?;
        Ok(Expiry::at(next > nonce, until, None, t))
    }

    /// A pay to the router's executor is refused once that is read, by `build`.
    fn unreadable(&self, job: &Job, lane: usize) -> Option<String> {
        let executor = self.executor.get().map(String::as_str);
        let read = |op: &Value, lane: &Lane| -> Result<()> {
            job_msg(op, &self.chain_id, &self.relay_fee, &lane.address, executor)?;
            match payload_of(op)?.1["valid_until"].as_u64() {
                None | Some(0) => bail!("it signs no valid_until"),
                Some(_) => Ok(()),
            }
        };
        let Some(op) = &job.op else {
            return Some("bad payload: job has no op".into());
        };
        let why = read(op, self.lanes.get(lane)?).err()?;
        // a fee bound to another lane of ours is that lane's to send, not a shape this build cannot read
        let ours = self.lanes.iter().any(|l| read(op, l).is_ok());
        (!ours).then(|| format!("bad payload: {why:#}"))
    }

    /// RC-1: the deadline the bytes sign, never `op.valid_until`; 0 for a payload this build cannot read.
    fn job_valid_until(&self, job: &Job) -> u64 {
        let op = job.op.as_ref();
        op.and_then(|o| payload_of(o).ok()?.1["valid_until"].as_u64())
            .unwrap_or(0)
    }

    /// `metaop::verify`'s own words: a mandate's refusals are others.
    fn says_expired(&self, reason: &str) -> bool {
        reason.contains("metaop: expired")
    }

    /// [`CosmosAdapter::build_on`], its REST reads failed over (scaas-rpc T21b, R4: a refusal read while a failover gateway
    /// answered is no verdict).
    async fn build(&self, job: &Job, lane: usize) -> std::result::Result<Built, SimError> {
        let mark = self.failovers();
        match BUILDING.scope((), self.build_on(job, lane)).await {
            Err(SimError::Revert(r)) if self.failovers() != mark => Err(SimError::Transport(
                crate::adapters::evm::failover_answer(&r),
            )),
            r => r,
        }
    }

    async fn sign(&self, built: Built, lane: usize, sequence: u64) -> Result<Signed> {
        let an = match self
            .account_numbers
            .lock()
            .ok()
            .and_then(|m| m.get(&lane).copied())
        {
            Some(n) => n,
            None => self.account(lane).await?.0,
        };
        let gas = built.meta["gas"].as_u64().unwrap_or(self.max_gas);
        let fee = (gas as f64 * self.gas_price).ceil() as u128;
        let auth = auth_info(&self.pk(lane)?, sequence, &self.denom, fee, gas);
        let doc = sign_doc(&built.body, &auth, &self.chain_id, an);
        let sig = self.signers[lane].sign(&Sha256::digest(&doc))?;
        let raw = tx_raw(&built.body, &auth, &sig[..64]);
        let tx_id = format!("0x{}", alloy::hex::encode(Sha256::digest(&raw)));
        Ok(Signed {
            job_id: built.job_id,
            tx_id,
            raw,
            valid_until: built.valid_until,
            sequence,
        })
    }

    async fn submit(&self, signed: &Signed) -> Result<()> {
        // Mốc quét khối cho `tx_status` (tx chỉ vào khối từ đỉnh hiện tại trở đi).
        if !self
            .scan_from
            .lock()
            .is_ok_and(|m| m.contains_key(&signed.tx_id))
        {
            let head = self.final_head().await?.map_or(1, |h| h.height);
            if let Ok(mut m) = self.scan_from.lock() {
                m.insert(signed.tx_id.clone(), (head, true));
            }
        }
        let body = json!({"tx_bytes": B64.encode(&signed.raw), "mode": "BROADCAST_MODE_SYNC"});
        // scaas-rpc T24.7: the send is the first gateway's, inside `build`'s scope too (never failed over)
        let (code, v) = self
            .net
            .rest
            .post(0, "/cosmos/tx/v1beta1/txs", &body)
            .await
            .map_err(|e| anyhow!("POST /cosmos/tx/v1beta1/txs: {e}"))?;
        broadcast_outcome(code, &v)
    }

    /// REST `GetTx` đọc indexer tx của CometBFT — có thể tắt (`indexer = "null"`) hay trễ: thấy là chắc, không thấy
    /// thì quét `block`/`block_results` (luôn có) từ mốc lúc gửi (review M2). RPC lỗi ⇒ `Err` ⇒ runner thử lại.
    async fn tx_status(&self, tx_id: &str) -> Result<TxStatus> {
        let st: Result<TxStatus> = async {
            // the last listing that left its sequence unused
            let mut listed = None;
            let h = tx_id.trim_start_matches("0x").to_ascii_uppercase();
            if let Ok((200, v)) = self.rest_get(&format!("/cosmos/tx/v1beta1/txs/{h}")).await {
                let r = &v["tx_response"];
                let height = r["height"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let known = self
                    .scan_from
                    .lock()
                    .ok()
                    .and_then(|m| m.get(tx_id).copied());
                let st = match r["code"].as_u64() {
                    Some(0) => Some(TxStatus::Mined {
                        height,
                        tx_hash: None,
                    }),
                    // judged already: the look goes on behind it
                    Some(_) if known.is_some_and(|k| k.0 > height) => None,
                    Some(_) => self.listed(height, tx_id).await?,
                    None => None,
                };
                match st {
                    Some(TxStatus::Unused(u)) => {
                        listed = Some(u);
                        self.seen_to(tx_id, height + 1);
                    }
                    Some(st) => {
                        if let Ok(mut m) = self.scan_from.lock() {
                            m.remove(tx_id);
                        }
                        return Ok(st);
                    }
                    None => {}
                }
            }
            let Some(from) = self
                .scan_from
                .lock()
                .ok()
                .and_then(|m| m.get(tx_id).map(|s| s.0))
            else {
                return Ok(TxStatus::Unknown);
            };
            let Some(head) = self.final_head().await? else {
                return Ok(TxStatus::Unknown);
            };
            for height in from..=head.height.min(from + 50) {
                let b = match self.rpc(&format!("block?height={height}")).await {
                    Ok(b) => b,
                    // the endpoint keeps no block so old, now or later: the look goes on at its lowest, and the job's own reads
                    // tell what the lost ones held
                    Err(e) => {
                        let low = lowest_height(&e.to_string()).ok_or(e)?;
                        if let Ok(mut m) = self.scan_from.lock() {
                            m.insert(tx_id.to_string(), (low, false));
                        }
                        return Ok(TxStatus::Unknown);
                    }
                };
                if b["block"]["data"]["txs"]
                    .as_array()
                    .is_some_and(|t| !t.is_empty())
                {
                    let r = self.rpc(&format!("block_results?height={height}")).await?;
                    if let Some(st) = tx_in_block(&b, &r, tx_id) {
                        match self.judged(&b, &r, tx_id, st).await? {
                            TxStatus::Unused(u) => listed = Some(u),
                            st => {
                                if let Ok(mut m) = self.scan_from.lock() {
                                    m.remove(tx_id);
                                }
                                return Ok(st);
                            }
                        }
                    }
                }
                self.seen_to(tx_id, height + 1);
            }
            Ok(match listed {
                Some(u) => TxStatus::Unused(u),
                // blocks are left to look at: nothing is said of it before
                None if head.height > from + 50 => TxStatus::Pending,
                None => TxStatus::Unknown,
            })
        }
        .await;
        // scaas-rpc T24.2 (CLI-RPC-0004): a block endpoint 0 showed raises the failover reads' floor
        if let Ok(TxStatus::Mined { height, .. }) = &st {
            self.net.rest.client.pool().saw_block(*height);
        }
        st
    }

    async fn sequence(&self, lane: usize) -> Result<u64> {
        Ok(self.account(lane).await?.1)
    }

    /// CometBFT: khối đã commit là final (BFT). ponytail: một endpoint, không quorum nhiều RPC.
    async fn final_head(&self) -> Result<Option<Head>> {
        let s = self.rpc("status").await?;
        let height: u64 = s["sync_info"]["latest_block_height"]
            .as_str()
            .unwrap_or("0")
            .parse()?;
        self.net.rest.client.pool().saw_block(height); // the failover reads' floor: the first CometBFT endpoint's height
        let hash = s["sync_info"]["latest_block_hash"]
            .as_str()
            .and_then(hash32);
        Ok(match hash {
            Some(hash) if height > 0 => Some(Head { height, hash }),
            _ => None,
        })
    }

    async fn block_hash(&self, height: u64) -> Result<String> {
        let b = self.rpc(&format!("block?height={height}")).await?;
        b["block_id"]["hash"]
            .as_str()
            .and_then(hash32)
            .ok_or_else(|| anyhow!("no block {height}"))
    }

    /// Đọc `block_results` từng khối (kết quả ABCI lưu cùng lúc commit), KHÔNG dùng `tx_search`: indexer tx của
    /// CometBFT chạy bất đồng bộ sau commit, nên khối mới nhất có thể chưa được index ⇒ event lọt mất vĩnh viễn.
    /// `tx_hash` = sha256(bytes tx trong `block`), chỉ đọc `block` khi khối có event của ta.
    async fn events(&self, from: u64, to: u64, contracts: &[String]) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        for h in from..=to {
            let br = self.rpc(&format!("block_results?height={h}")).await?;
            let results = br["txs_results"].as_array().cloned().unwrap_or_default();
            let router = self.relay_fee.router.as_deref();
            let probe = |r: &Value| {
                !normalize_tx(
                    &json!({"hash": "00".repeat(32), "height": h.to_string(), "tx_result": r}),
                    contracts,
                    router,
                )
                .is_empty()
            };
            if !results.iter().any(probe) {
                continue;
            }
            let b = self.rpc(&format!("block?height={h}")).await?;
            let hash = b["block_id"]["hash"]
                .as_str()
                .and_then(hash32)
                .ok_or_else(|| anyhow!("block {h}: no hash"))?;
            let txs = b["block"]["data"]["txs"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if txs.len() != results.len() {
                bail!("block {h}: {} txs but {} results", txs.len(), results.len());
            }
            for (raw, r) in txs.iter().zip(&results) {
                let bytes = B64
                    .decode(raw.as_str().unwrap_or_default())
                    .context("tx bytes")?;
                let tx = json!({"hash": alloy::hex::encode(Sha256::digest(&bytes)), "height": h.to_string(), "tx_result": r});
                for mut e in normalize_tx(&tx, contracts, router) {
                    e["block_hash"] = json!(hash);
                    out.push(e);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Vector chéo: cùng khoá/địa chỉ/digest như `smartcontracts/cosmos/tests/tests/vector.txt` và `test_fam_cosmos.py`.
    #[test]
    fn cross_implementation_vector() {
        let seed = crate::keys::Seed::from_words(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
            None,
        )
        .unwrap();
        let (curve, key) = crate::keys::lane_secret(&seed, "cosmos", 0).unwrap();
        let s = LocalSigner::new(curve, &key).unwrap();
        assert_eq!(
            account_address("wasm", &s.public_key()),
            "wasm1r5v5srda7xfth3hn2s26txvrcrntldju3hkw75"
        );
        assert_eq!(
            bech32("wasm", &[0x33; 20]),
            "wasm1xvenxvenxvenxvenxvenxvenxvenxvenkz5vxp"
        );
        assert_eq!(
            bech32("wasm", &[0x44; 32]),
            "wasm1g3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zqn0lflt"
        );
        let vector = include_str!("../../../smartcontracts/cosmos/tests/tests/vector.txt");
        let line = |k: &str| {
            vector
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{k}=")))
                .unwrap()
                .to_string()
        };
        let payload = line("payload");
        assert_eq!(
            alloy::hex::encode(Sha256::digest(payload.as_bytes())),
            line("digest")
        );
        let op = json!({"contract": line("contract"), "payload": alloy::hex::encode(&payload), "signature": line("sig"),
                        "public_key": alloy::hex::encode(s.public_key()), "valid_until": 2_000_000_000u64});
        let (contract, msg, vu) = relay_msg(&op).unwrap();
        assert_eq!(
            (contract.as_str(), vu),
            (line("contract").as_str(), 2_000_000_000)
        );
        let m: Value = serde_json::from_slice(&msg).unwrap();
        assert_eq!(
            B64.decode(m["relay"]["payload"].as_str().unwrap()).unwrap(),
            payload.as_bytes()
        );
        assert_eq!(m["relay"]["auth"]["scheme"], "adr036");
    }

    #[test]
    fn protobuf_and_bech32_basics() {
        let mut v = Vec::new();
        varint(300, &mut v);
        assert_eq!(v, [0xac, 0x02]);
        // BIP-173 vector.
        assert_eq!(bech32("a", &[]), "a12uel5l");
        // TxRaw keeps an empty signature slot for simulation.
        assert_eq!(
            tx_raw(b"b", b"a", &[]),
            [0x0a, 1, b'b', 0x12, 1, b'a', 0x1a, 0]
        );
        let ai = auth_info(&[2; 33], 5, "stake", 0, 0);
        assert!(ai.windows(2).any(|w| w == [0x18, 5]), "sequence 5 encoded");
    }

    #[test]
    fn passkey_signature_maps_to_passkey_auth() {
        let sig = r#"{"signature":"AQ==","authenticator_data":"Ag==","client_data_json":"{\"type\":\"webauthn.get\"}"}"#;
        let op = json!({"contract": "wasm1x", "payload": "7b7d", "signature": sig, "public_key": "04aa", "valid_until": 9});
        let (_, msg, _) = relay_msg(&op).unwrap();
        let m: Value = serde_json::from_slice(&msg).unwrap();
        assert_eq!(m["relay"]["auth"]["scheme"], "passkey");
        assert_eq!(
            m["relay"]["auth"]["client_data_json"],
            r#"{"type":"webauthn.get"}"#
        );
        let bad = json!({"contract": "c", "payload": "00", "signature": "AQ==", "public_key": "02", "valid_until": 1});
        assert!(
            relay_msg(&bad).is_err(),
            "adr036 signature must be 64 bytes"
        );
    }

    fn tx(events: Value) -> Value {
        json!({"hash": "AB".repeat(32), "height": "7", "tx_result": {"code": 0, "events": events}})
    }

    /// T17 (G): the token's `payment_meta` and the router's `relay_fee_paid` join the expected token's
    /// `payment_settled` of the same transaction; a fee in an unregistered token or from another contract joins nothing.
    #[test]
    fn cosmos_indexer_joins_pay_meta_and_relay_fee() {
        let attrs = |kv: &[(&str, String)]| {
            json!(kv
                .iter()
                .map(|(k, v)| json!({"key": k, "value": v}))
                .collect::<Vec<_>>())
        };
        let (pid, rf) = (
            format!("0x{}", "04".repeat(32)),
            format!("0x{}", "05".repeat(32)),
        );
        let fee = |token: &str| {
            json!({"type": "wasm-relay_fee_paid", "attributes": attrs(&[("_contract_address", "wasm1router".into()),
            ("ref", rf.clone()), ("target", "wasm1target".into()), ("token", token.into()), ("payer", "wasm1a".into()),
            ("payee", "wasm1lane".into()), ("amount", "5".into())])})
        };
        let ev = json!([
            // the router's own event first (wasmd lists it before the sub-messages' events)
            fee("wasm1tok"),
            fee("wasm1fake"),
            {"type": "wasm-payment_meta", "attributes": attrs(&[("_contract_address", "wasm1tok".into()), ("pay_id", pid.clone()), ("meta", "0xABcd".into())])},
            {"type": "wasm-payment_settled", "attributes": attrs(&[("_contract_address", "wasm1tok".into()), ("from", "wasm1a".into()),
                ("to", "wasm1b".into()), ("amount", "100".into()), ("pay_ref", pid.clone())])},
            {"type": "wasm-payment_settled", "attributes": attrs(&[("_contract_address", "wasm1tok".into()), ("from", "wasm1a".into()),
                ("to", "wasm1router".into()), ("amount", "5".into()), ("pay_ref", rf.clone())])},
        ]);
        let out = normalize_tx(&tx(ev.clone()), &["wasm1tok".into()], Some("wasm1router"));
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|e| e["event"] == "PaymentSettled"));
        assert_eq!(
            (out[0]["meta"].as_str(), out[1]["meta"].as_str()),
            (Some("0xabcd"), None)
        );
        assert_eq!(
            (
                out[1]["relay_target"].as_str(),
                out[1]["relay_payee"].as_str()
            ),
            (Some("wasm1target"), Some("wasm1lane")),
            "open mode"
        );
        assert!(
            normalize_tx(&tx(ev), &["wasm1tok".into()], None)
                .iter()
                .all(|e| e["relay_payee"].is_null()),
            "no router: nothing joins"
        );
    }

    #[test]
    fn events_are_normalized_and_filtered() {
        let ev = json!([
            {"type": "message", "attributes": []},
            {"type": "wasm-payment_settled", "attributes": [
                {"key": "_contract_address", "value": "wasm1tok"}, {"key": "from", "value": "wasm1a"},
                {"key": "to", "value": "wasm1b"}, {"key": "amount", "value": "5"},
                {"key": "pay_ref", "value": format!("0x{}", "22".repeat(32))}]},
            {"type": "wasm-meta_tx_executed", "attributes": [
                {"key": "_contract_address", "value": "wasm1tok"}, {"key": "from", "value": "wasm1a"},
                {"key": "digest", "value": format!("0x{}", "EE".repeat(32))}]},
            {"type": "wasm-payment_settled", "attributes": [{"key": "_contract_address", "value": "wasm1other"}]}
        ]);
        let out = normalize_tx(&tx(ev.clone()), &["wasm1tok".into()], None);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0]["event"], "PaymentSettled");
        assert_eq!(
            (
                out[0]["log_index"].as_u64(),
                out[0]["block_number"].as_u64()
            ),
            (Some(1), Some(7))
        );
        assert_eq!(out[0]["tx_hash"], format!("0x{}", "ab".repeat(32)));
        assert_eq!(out[1]["digest"], format!("0x{}", "ee".repeat(32)));
        let mut failed = tx(ev);
        failed["tx_result"]["code"] = json!(5);
        assert!(normalize_tx(&failed, &["wasm1tok".into()], None).is_empty());
    }

    /// Review L2: chỉ lỗi thực thi (gRPC Unknown/InvalidArgument) là `Revert`; lỗi cổng/gRPC thoáng qua thử lại.
    #[test]
    fn simulate_errors_are_classified() {
        let revert = |code: u16, v: Value| matches!(sim_error(code, &v), SimError::Revert(_));
        assert!(revert(
            500,
            json!({"code": 2, "message": "execute wasm contract failed: metaop: expired"})
        ));
        assert!(revert(400, json!({"code": 3, "message": "tx parse error"})));
        assert!(!revert(
            500,
            json!({"code": 2, "message": "account sequence mismatch, expected 4, got 3"})
        ));
        for c in [4, 8, 13, 14] {
            assert!(
                !revert(503, json!({"code": c, "message": "upstream"})),
                "grpc {c} is transport"
            );
        }
        assert!(!revert(502, Value::Null), "gateway without a body");
    }

    /// Review L1: CheckTx từ chối ⇒ tx không vào mempool, gửi lại cùng bytes vô ích ⇒ `Rejected`.
    #[test]
    fn checktx_rejections_are_not_retried_byte_for_byte() {
        let r = |code: u64| {
            broadcast_outcome(200, &json!({"tx_response": {"code": code, "raw_log": "x"}}))
        };
        assert!(r(0).is_ok() && r(19).is_ok());
        for c in [4, 5, 13, 32] {
            assert!(
                r(c).unwrap_err()
                    .downcast_ref::<crate::adapter::Rejected>()
                    .is_some(),
                "code {c}"
            );
        }
        let full = r(20).unwrap_err();
        assert!(
            full.downcast_ref::<crate::adapter::Rejected>().is_none(),
            "mempool full: same bytes may pass later"
        );
        assert!(broadcast_outcome(502, &Value::Null)
            .unwrap_err()
            .downcast_ref::<crate::adapter::Rejected>()
            .is_none());
    }

    fn chain(extra: &str) -> ChainCfg {
        toml::from_str(&format!(
            "family = \"cosmos\"\nrpc_urls = [\"http://r\"]\nlanes = [0]\nfinality = {{ mode = \"instant\" }}\n{extra}"
        ))
        .unwrap()
    }

    /// Review L1: chain-id rỗng (chữ ký sai mọi tx) hay giá gas 0 trên chain có phí tối thiểu ⇒ không khởi động.
    #[test]
    fn adapter_refuses_unsafe_config() {
        let k = || vec![LocalSigner::new(crate::signer::Curve::Secp256k1, &[1; 32]).unwrap()];
        let p = "params = { rest = [\"http://x\"], prefix = \"wasm\"";
        assert!(CosmosAdapter::new(
            &chain(&format!("network = \"c-1\"\n{p}, gas_price = \"0.025\" }}")),
            k()
        )
        .is_ok());
        let err = |cfg: &str| {
            CosmosAdapter::new(&chain(cfg), k())
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };
        assert!(err(&format!("{p}, gas_price = \"0.025\" }}")).contains("network"));
        assert!(err(&format!("network = \"c-1\"\n{p} }}")).contains("gas_price"));
        assert!(
            err(&format!("network = \"c-1\"\n{p}, gas_price = \"0\" }}")).contains("gas_price")
        );
        assert!(CosmosAdapter::new(
            &chain(&format!("network = \"c-1\"\n{p}, zero_fee = true }}")),
            k()
        )
        .is_ok());
    }

    /// Review L3: CometBFT 0.34 trả khoá/giá trị base64; phát hiện qua `_contract_address`, không theo chain.
    #[test]
    fn base64_attributes_are_detected() {
        let b = |s: &str| B64.encode(s);
        let ev = json!([{"type": "wasm-payment_settled", "attributes": [
            {"key": b("_contract_address"), "value": b("wasm1tok"), "index": true}, {"key": b("from"), "value": b("wasm1a")},
            {"key": b("to"), "value": b("wasm1b")}, {"key": b("amount"), "value": b("5")},
            {"key": b("pay_ref"), "value": b(&format!("0x{}", "22".repeat(32)))}]}]);
        let out = normalize_tx(&tx(ev), &["wasm1tok".into()], None);
        assert_eq!(out.len(), 1);
        assert_eq!(
            (out[0]["from"].as_str(), out[0]["amount"].as_str()),
            (Some("wasm1a"), Some("5"))
        );
    }

    /// Review M2: không có indexer tx, tx vẫn được tìm trong `block` + `block_results` theo sha256(bytes).
    #[test]
    fn tx_is_found_in_a_block_without_the_indexer() {
        let (a, b) = (b"tx-a".to_vec(), b"tx-b".to_vec());
        let block = json!({"block": {"header": {"height": "9"}, "data": {"txs": [B64.encode(&a), B64.encode(&b)]}}});
        let results = json!({"txs_results": [{"code": 0}, {"code": 5, "log": "out of funds"}]});
        let id = |t: &[u8]| format!("0x{}", alloy::hex::encode(Sha256::digest(t)));
        assert_eq!(
            tx_in_block(&block, &results, &id(&a)),
            Some(TxStatus::Mined {
                height: 9,
                tx_hash: None
            })
        );
        assert_eq!(
            tx_in_block(&block, &results, &id(&b)),
            Some(TxStatus::Reverted {
                height: Some(9),
                reason: "out of funds".into()
            })
        );
        assert_eq!(tx_in_block(&block, &results, &id(b"other")), None);
    }

    // ------------------------------------------------------------------ CTR-MTX-0026 / -0027 jobs

    const CHAIN: &str = "scaas-1";

    fn router() -> String {
        bech32("wasm", &[0x55; 32])
    }

    fn token() -> String {
        bech32("wasm", &[0x66; 32])
    }

    fn policy() -> RelayFeePolicy {
        RelayFeePolicy {
            router: Some(router()),
            tokens: vec![token()],
            params: Default::default(),
        }
    }

    fn lane_c() -> String {
        bech32("wasm", &[0x22; 20])
    }

    fn exec_c() -> String {
        bech32("wasm", &[0x77; 32])
    }

    /// `job_msg` on lane `lane_c()` with the router's executor `exec_c()`.
    fn jm(o: &Value, p: &RelayFeePolicy) -> Result<(String, Vec<u8>, u64)> {
        job_msg(o, CHAIN, p, &lane_c(), Some(&exec_c()))
    }

    /// A signed `pay` op as the token parses it (keys sorted, `HexBinary` without `0x`, `Uint128` as a string).
    fn pay_payload(
        pay_ref: &[u8; 32],
        lane: &[u8; 32],
        nonce: u64,
        relayer: &str,
        to: &str,
        amount: u128,
    ) -> Value {
        json!({"amount": amount.to_string(), "contract": token(), "domain": "scaas.metaop.v1", "extra": "",
               "from": bech32("wasm", &[0x33; 20]), "lane": alloy::hex::encode(lane), "network": CHAIN, "nonce": nonce,
               "op": "pay", "pay_ref": alloy::hex::encode(pay_ref), "relayer": relayer, "to": to, "valid_until": 2_000_000_000u64})
    }

    fn job(kind: &str, contract: &str, payload: &Value) -> Value {
        json!({"kind": kind, "contract": contract, "payload": alloy::hex::encode(serde_json::to_vec(payload).unwrap()),
               "signature": B64.encode([7u8; 64]), "public_key": alloy::hex::encode([2u8; 33]), "valid_until": 2_000_000_000u64})
    }

    fn rows() -> Vec<Value> {
        serde_json::from_str(include_str!(
            "../../../smartcontracts/vectors/metatx/legacy/ua-mtx-merge/paymeta.json"
        ))
        .unwrap()
    }

    fn unhex32(v: &Value) -> [u8; 32] {
        hex_arg(v.as_str().unwrap()).unwrap().try_into().unwrap()
    }

    #[test]
    fn cosmos_pay_meta_job_builds_msg() {
        for r in rows() {
            let id = meta_pay_id(
                &unhex32(&r["salt"]),
                &hex_arg(r["meta"].as_str().unwrap()).unwrap(),
            );
            assert_eq!(
                format!("0x{}", alloy::hex::encode(id)),
                r["payId"].as_str().unwrap()
            );
            assert_eq!(
                format!("0x{}", alloy::hex::encode(pay_lane(&id))),
                r["payLane"].as_str().unwrap()
            );
        }
        let r = &rows()[0];
        let (salt, meta) = (
            unhex32(&r["salt"]),
            hex_arg(r["meta"].as_str().unwrap()).unwrap(),
        );
        let id = meta_pay_id(&salt, &meta);
        let payee = bech32("wasm", &[0x44; 20]);
        let mk = |p: &Value, salt: &[u8], meta: &[u8]| {
            let mut o = job("pay_meta", &token(), p);
            o["salt"] = json!(alloy::hex::encode(salt));
            o["meta"] = json!(format!("0x{}", alloy::hex::encode(meta)));
            o
        };
        let good = pay_payload(&id, &pay_lane(&id), 0, "", &payee, 10);
        let (contract, msg, vu) = jm(&mk(&good, &salt, &meta), &policy()).unwrap();
        assert_eq!((contract, vu), (token(), 2_000_000_000));
        let m: Value = serde_json::from_slice(&msg).unwrap();
        let x = &m["relay_pay_meta"];
        assert_eq!(
            B64.decode(x["payload"].as_str().unwrap()).unwrap(),
            serde_json::to_vec(&good).unwrap()
        );
        assert_eq!(x["salt"].as_str().unwrap(), alloy::hex::encode(salt));
        assert_eq!(B64.decode(x["meta"].as_str().unwrap()).unwrap(), meta);
        assert_eq!(x["auth"]["scheme"], "adr036");
        let err = |o: Value| jm(&o, &policy()).unwrap_err().to_string();
        const SHAPE: &str =
            "pay-meta: pay_ref / lane / nonce are not metaPayId(salt, meta) / payLane(pay_ref) / 0";
        assert_eq!(err(mk(&good, &[1; 32], &meta)), SHAPE);
        assert_eq!(err(mk(&good, &salt, b"other")), SHAPE);
        assert_eq!(
            err(mk(
                &pay_payload(&id, &[3; 32], 0, "", &payee, 10),
                &salt,
                &meta
            )),
            SHAPE
        );
        assert_eq!(
            err(mk(
                &pay_payload(&id, &pay_lane(&id), 1, "", &payee, 10),
                &salt,
                &meta
            )),
            SHAPE
        );
        assert_eq!(err(mk(&good, &salt[..31], &meta)), "op.salt is 32 bytes");
        let mut revoke = good.clone();
        revoke["op"] = json!("revoke");
        assert_eq!(err(mk(&revoke, &salt, &meta)), "pay-meta: op is not pay");
        let long = vec![0u8; 2049];
        assert_eq!(
            err(mk(&good, &salt, &long)),
            "meta is 2049 B, above max_pay_meta_bytes 2048"
        );
        let wide = RelayFeePolicy {
            params: crate::config::RelayParams {
                max_pay_meta_bytes: 4096,
                ..Default::default()
            },
            ..policy()
        };
        let long_id = meta_pay_id(&salt, &long);
        assert!(
            jm(
                &mk(
                    &pay_payload(&long_id, &pay_lane(&long_id), 0, "", &payee, 10),
                    &salt,
                    &long
                ),
                &wide
            )
            .is_ok(),
            "the config raises the cap"
        );
        let mut other = mk(&good, &salt, &meta);
        other["contract"] = json!(router());
        assert_eq!(err(other), "op.contract is not the payload's contract");
    }

    /// The `vector.txt` ref (shared with the contract suite), and every check before simulation (fail closed).
    #[test]
    fn cosmos_relay_fee_job_checks_ref() {
        let vector = include_str!("../../../smartcontracts/cosmos/tests/tests/vector.txt");
        let line = |k: &str| {
            vector
                .lines()
                .find_map(|l| l.strip_prefix(&format!("{k}=")))
                .unwrap()
                .to_string()
        };
        let (target, call) = (line("contract"), line("relay_msg"));
        let rf: [u8; 32] = relay_ref(&line("relay_chain"), &[0x44; 32], call.as_bytes());
        assert_eq!(alloy::hex::encode(rf), line("relay_ref"));
        let mk = |p: &Value, target: &str, call: &[u8]| {
            let mut o = job("relay_fee", &router(), p);
            o["extra"] = json!({"target": target, "msg": alloy::hex::encode(call)});
            o
        };
        let good = pay_payload(&rf, &pay_lane(&rf), 0, &router(), &router(), 5);
        let (contract, msg, _) = jm(&mk(&good, &target, call.as_bytes()), &policy()).unwrap();
        assert_eq!(contract, router());
        let m: Value = serde_json::from_slice(&msg).unwrap();
        let x = &m["relay"];
        assert_eq!(
            (x["target"].as_str().unwrap(), x["token"].as_str().unwrap()),
            (target.as_str(), token().as_str())
        );
        assert_eq!(
            B64.decode(x["msg"].as_str().unwrap()).unwrap(),
            call.as_bytes()
        );
        assert_eq!(
            B64.decode(x["payload"].as_str().unwrap()).unwrap(),
            serde_json::to_vec(&good).unwrap()
        );
        let mut with_ref = mk(&good, &target, call.as_bytes());
        with_ref["ref"] = json!(format!("0x{}", line("relay_ref")));
        assert!(jm(&with_ref, &policy()).is_ok());
        let err = |o: &Value, p: &RelayFeePolicy| jm(o, p).unwrap_err().to_string();
        let o = mk(&good, &target, call.as_bytes());
        assert_eq!(
            err(
                &o,
                &RelayFeePolicy {
                    router: None,
                    ..policy()
                }
            ),
            "params.relay_fee.router is not set"
        );
        assert_eq!(
            err(
                &o,
                &RelayFeePolicy {
                    router: Some(token()),
                    ..policy()
                }
            ),
            "op.contract is not params.relay_fee.router"
        );
        assert_eq!(
            err(
                &o,
                &RelayFeePolicy {
                    tokens: vec![],
                    ..policy()
                }
            ),
            format!("token {} is not registered on this chain", token())
        );
        // T17: the fee reaches this lane (open, or bound to it), else only with relay_bound_payee (sponsored)
        let to = |payee: &str| {
            mk(
                &pay_payload(&rf, &pay_lane(&rf), 0, &router(), payee, 5),
                &target,
                call.as_bytes(),
            )
        };
        assert!(jm(&to(&lane_c()), &policy()).is_ok(), "bound to this lane");
        let elsewhere = bech32("wasm", &[0x44; 20]);
        assert!(err(&to(&elsewhere), &policy()).contains("relay_bound_payee"));
        let sponsored = RelayFeePolicy {
            params: crate::config::RelayParams {
                relay_bound_payee: true,
                ..Default::default()
            },
            ..policy()
        };
        assert!(jm(&to(&elsewhere), &sponsored).is_ok(), "sponsored");
        const BOUND: &str =
            "the payment is not bound to this call (ref, payLane(ref), nonce 0, relayer = router)";
        assert_eq!(
            err(&mk(&good, &target, b"{\"record\":{}}"), &policy()),
            BOUND
        );
        assert_eq!(
            err(
                &mk(&good, &bech32("wasm", &[0x45; 32]), call.as_bytes()),
                &policy()
            ),
            BOUND
        );
        assert_eq!(
            err(
                &mk(
                    &pay_payload(&rf, &[1; 32], 0, &router(), &router(), 5),
                    &target,
                    call.as_bytes()
                ),
                &policy()
            ),
            BOUND
        );
        assert_eq!(
            err(
                &mk(
                    &pay_payload(&rf, &pay_lane(&rf), 1, &router(), &router(), 5),
                    &target,
                    call.as_bytes()
                ),
                &policy()
            ),
            BOUND
        );
        assert_eq!(
            err(
                &mk(
                    &pay_payload(&rf, &pay_lane(&rf), 0, "", &router(), 5),
                    &target,
                    call.as_bytes()
                ),
                &policy()
            ),
            BOUND
        );
        let mut bad_ref = mk(&good, &target, call.as_bytes());
        bad_ref["ref"] = json!(format!("0x{}", "00".repeat(32)));
        assert_eq!(
            err(&bad_ref, &policy()),
            "op.ref != relay_ref(chain id, target, msg)"
        );
        assert_eq!(
            err(
                &mk(&good, &target.to_uppercase(), call.as_bytes()),
                &policy()
            ),
            "op.extra.target is not a lowercase bech32 address of this chain"
        );
        assert_eq!(
            err(
                &mk(&good, &bech32("cosmos", &[0x44; 32]), call.as_bytes()),
                &policy()
            ),
            "op.extra.target is not a lowercase bech32 address of this chain"
        );
        let mut revoke = good.clone();
        revoke["op"] = json!("revoke");
        assert_eq!(
            err(&mk(&revoke, &target, call.as_bytes()), &policy()),
            "the relay-fee payment is not a pay op"
        );
    }

    /// T17 (every adapter): the one `op.kind` rule; outside a relay, never a payment to the router or its executor.
    #[test]
    fn cosmos_kind_rule_and_never_pay_router_or_executor() {
        let payee = bech32("wasm", &[0x44; 20]);
        let plain = |to: &str| {
            let mut o = job(
                "x",
                &token(),
                &pay_payload(&[1; 32], &[2; 32], 0, "", to, 10),
            );
            o.as_object_mut().unwrap().remove("kind");
            o
        };
        assert!(jm(&plain(&payee), &policy()).is_ok());
        for k in [json!(7), json!(true), json!({}), json!("relay")] {
            let mut o = plain(&payee);
            o["kind"] = k.clone();
            assert!(
                jm(&o, &policy())
                    .unwrap_err()
                    .to_string()
                    .contains("unknown op.kind"),
                "{k}"
            );
        }
        let mut o = plain(&payee);
        o["salt"] = json!("00");
        assert!(jm(&o, &policy()).is_err(), "a kind-less job with salt");
        for to in [router(), exec_c()] {
            assert!(
                jm(&plain(&to), &policy())
                    .unwrap_err()
                    .to_string()
                    .contains("refused"),
                "{to}"
            );
        }
        assert!(
            job_msg(
                &plain(&router()),
                CHAIN,
                &RelayFeePolicy::default(),
                &lane_c(),
                None
            )
            .is_ok(),
            "no router configured"
        );
    }

    /// T17 fix 2: a router whose executor does not answer never stalls plain pays: a pay to an account builds, a
    /// relay-fee job (or a pay to a contract address, which could be the executor) is retried; once it answers, cached.
    #[tokio::test]
    async fn cosmos_executor_is_lazy_and_never_stalls_plain_pays() {
        let up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let u = up.clone();
        let exec = exec_c();
        let app = axum::Router::new()
            .route(
                "/cosmwasm/wasm/v1/contract/{c}/smart/{q}",
                axum::routing::get(move || {
                    let (e, u) = (exec.clone(), u.clone());
                    async move {
                        if u.load(std::sync::atomic::Ordering::SeqCst) {
                            (axum::http::StatusCode::OK, axum::Json(json!({"data": e})))
                        } else {
                            (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                axum::Json(json!({"code": 2, "message": "no such contract"})),
                            )
                        }
                    }
                }),
            )
            .route(
                "/cosmos/auth/v1beta1/accounts/{a}",
                axum::routing::get(|| async {
                    axum::Json(json!({"account": {"account_number": "1", "sequence": "0"}}))
                }),
            )
            .route(
                "/cosmos/tx/v1beta1/simulate",
                axum::routing::post(|| async {
                    axum::Json(json!({"gas_info": {"gas_used": "100000"}}))
                }),
            )
            // scaas-rpc T21b: the gateway's identity and head, read by `build`'s failover before its first answer
            .route(
                "/cosmos/base/tendermint/v1beta1/node_info",
                axum::routing::get(|| async {
                    axum::Json(json!({"default_node_info": {"network": "c-1"}}))
                }),
            )
            .route(
                "/cosmos/base/tendermint/v1beta1/blocks/latest",
                axum::routing::get(|| async {
                    axum::Json(json!({"block": {"header": {"height": "5"}}}))
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rest = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let k = vec![LocalSigner::new(crate::signer::Curve::Secp256k1, &[1; 32]).unwrap()];
        let mut cfg = chain(&format!("network = \"c-1\"\nparams = {{ rest = [\"{rest}\"], prefix = \"wasm\", gas_price = \"0.025\", \
                                  relay_fee = {{ router = \"{}\" }} }}", router()));
        cfg.tokens.push(crate::config::TokenCfg {
            address: token(),
            decimals: 6,
        });
        let a = CosmosAdapter::new(&cfg, k).unwrap();
        let plain = |to: &str| {
            let mut o = job(
                "x",
                &token(),
                &pay_payload(&[1; 32], &[2; 32], 0, "", to, 10),
            );
            o.as_object_mut().unwrap().remove("kind");
            Job {
                id: 1,
                op: Some(o),
                ..serde_json::from_value(json!({"id": 1})).unwrap()
            }
        };
        let rf = relay_ref("c-1", &[0x44; 32], b"{}");
        let mut fee = job(
            "relay_fee",
            &router(),
            &pay_payload(&rf, &pay_lane(&rf), 0, &router(), &router(), 5),
        );
        fee["extra"] = json!({"target": bech32("wasm", &[0x44; 32]), "msg": "7b7d"});
        let fee = Job {
            id: 2,
            op: Some(fee),
            ..serde_json::from_value(json!({"id": 2})).unwrap()
        };
        a.build(&plain(&bech32("wasm", &[0x44; 20])), 0)
            .await
            .expect("a plain pay builds while the router is down");
        assert!(
            matches!(a.build(&fee, 0).await, Err(SimError::Transport(_))),
            "a relay-fee job retries"
        );
        assert!(
            matches!(
                a.build(&plain(&exec_c()), 0).await,
                Err(SimError::Transport(_))
            ),
            "a pay to a contract waits too"
        );
        up.store(true, std::sync::atomic::Ordering::SeqCst);
        a.build(&fee, 0).await.expect("the router answers: relayed");
        assert_eq!(a.executor.get(), Some(&exec_c()), "cached");
        assert!(
            matches!(a.build(&plain(&exec_c()), 0).await, Err(SimError::Revert(e)) if e.contains("refused")),
            "never pay the executor"
        );
    }

    /// Rule 8: `params.relay_fee.router` set but unparsable is a startup error, never a silently disabled router.
    #[test]
    fn cosmos_relay_fee_policy_config() {
        let k = || vec![LocalSigner::new(crate::signer::Curve::Secp256k1, &[1; 32]).unwrap()];
        let cfg = |rf: &str| {
            chain(&format!("network = \"c-1\"\nparams = {{ rest = [\"http://x\"], prefix = \"wasm\", gas_price = \"0.025\"{rf} }}"))
        };
        assert!(CosmosAdapter::new(&cfg(""), k())
            .unwrap()
            .relay_fee
            .router
            .is_none());
        let ok = CosmosAdapter::new(
            &cfg(&format!(
                ", relay_fee = {{ router = \"{}\", \"{}\" = {{ min_amount = 7 }} }}",
                router(),
                token()
            )),
            k(),
        )
        .unwrap();
        assert_eq!(
            (
                ok.relay_fee.router.clone(),
                ok.relay_fee.params.tokens[&token()].rule.min_amount
            ),
            (Some(router()), 7)
        );
        for bad in [
            "\"wasm1notbech32\"",
            "12",
            &format!("\"{}\"", bech32("cosmos", &[0x55; 32])),
            &format!("\"{}\"", bech32("wasm", &[0x55; 20])),
        ] {
            let e = CosmosAdapter::new(&cfg(&format!(", relay_fee = {{ router = {bad} }}")), k())
                .err()
                .map(|e| format!("{e:#}"))
                .unwrap_or_default();
            assert!(e.contains("params.relay_fee.router"), "{bad}: {e}");
        }
        for bad in ["\"5x\"", "1.5", "-1"] {
            let e = CosmosAdapter::new(
                &cfg(&format!(
                    ", relay_fee = {{ router = \"{}\", \"{}\" = {{ min_amount = {bad} }} }}",
                    router(),
                    token()
                )),
                k(),
            )
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default();
            assert!(
                e.contains(".min_amount must be a non-negative integer"),
                "{bad}: {e}"
            );
        }
        for (rf, what) in [
            ("min_amount = 7".to_string(), "RELAY_FEE_OLD_KEY"),
            (
                format!(
                    "\"{}\" = {{ charge = true, convert = true, rate = 1 }}",
                    token()
                ),
                "RELAY_FEE_CONVERT_UNSUPPORTED",
            ),
        ] {
            let e = CosmosAdapter::new(
                &cfg(&format!(
                    ", relay_fee = {{ router = \"{}\", {rf} }}",
                    router()
                )),
                k(),
            )
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default();
            assert!(e.contains(what), "{rf}: {e}");
        }
    }

    proptest! {
        /// Decoder không bao giờ panic trên JSON bất kỳ (phản hồi RPC là đầu vào không tin cậy — R54).
        #[test]
        fn normalize_never_panics(s in "\\PC{0,300}") {
            if let Ok(v) = serde_json::from_str::<Value>(&s) {
                let _ = normalize_tx(&v, &["wasm1tok".into()], Some("wasm1router"));
                let _ = relay_msg(&v);
            }
        }

        /// Rule 8: the new jobs never panic on untrusted input (random fields, and a one-byte mutation of a valid job).
        #[test]
        fn cosmos_jobs_never_panic(payload in "\\PC{0,200}", extra in "\\PC{0,120}", salt in "[0-9a-f]{0,70}",
                                   meta in "[0-9a-fx]{0,80}", kind in 0usize..3, at in 0usize..2000, byte in any::<u8>()) {
            let kinds = ["pay_meta", "relay_fee", "relay"];
            let mut o = job(kinds[kind], &router(), &json!(payload));
            o["salt"] = json!(salt);
            o["meta"] = json!(meta);
            o["extra"] = serde_json::from_str(&extra).unwrap_or(json!({"target": extra, "msg": meta}));
            let _ = jm(&o, &policy());
            let rf = relay_ref(CHAIN, &[0x44; 32], b"{}");
            let mut good = job("relay_fee", &router(), &pay_payload(&rf, &pay_lane(&rf), 0, &router(), &router(), 5));
            good["extra"] = json!({"target": bech32("wasm", &[0x44; 32]), "msg": "7b7d"});
            let mut raw = serde_json::to_vec(&good).unwrap();
            let i = at % raw.len();
            raw[i] = byte;
            if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
                let _ = jm(&v, &policy());
            }
        }

        /// Thuộc tính đi qua nguyên vẹn: from/to/amount/pay_ref.
        #[test]
        fn payment_attributes_round_trip(amount in any::<u128>(), r in any::<[u8; 32]>(), log in 0usize..5) {
            let mut evs = vec![json!({"type": "x", "attributes": []}); log];
            evs.push(json!({"type": "wasm-payment_settled", "attributes": [
                {"key": "_contract_address", "value": "wasm1tok"}, {"key": "from", "value": "wasm1a"},
                {"key": "to", "value": "wasm1b"}, {"key": "amount", "value": amount.to_string()},
                {"key": "pay_ref", "value": format!("0x{}", alloy::hex::encode(r))}]}));
            let out = normalize_tx(&tx(json!(evs)), &["wasm1tok".into()], None);
            prop_assert_eq!(out.len(), 1);
            prop_assert_eq!(out[0]["amount"].as_str().unwrap(), amount.to_string());
            prop_assert_eq!(out[0]["entry_ref"].as_str().unwrap(), format!("0x{}", alloy::hex::encode(r)));
            prop_assert_eq!(out[0]["log_index"].as_u64().unwrap(), log as u64);
        }
    }

    /// Owner 2026-11-18 (ARCH-POS-0015): `params.rest` is a list of REST gateways; a single URL string, an empty list or a
    /// repeated URL is refused at start. Control: a list of two.
    #[test]
    fn cosmos_rest_is_a_list_of_gateways() {
        let k = || vec![LocalSigner::new(crate::signer::Curve::Secp256k1, &[1; 32]).unwrap()];
        let cfg = |rest: &str| {
            chain(&format!("network = \"c-1\"\nparams = {{ rest = {rest}, prefix = \"wasm\", gas_price = \"0.025\" }}"))
        };
        let err = |rest: &str| {
            CosmosAdapter::new(&cfg(rest), k())
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default()
        };
        assert!(err("\"http://x\"").contains("must be a list"));
        assert!(err("[]").contains("params.rest"));
        assert!(err("[\"http://x\", \"http://x\"]").contains("params.rest"));
        assert!(
            CosmosAdapter::new(&cfg("[\"http://x\", \"http://y\"]"), k()).is_ok(),
            "control"
        );
    }

    // ---- scaas-rpc T21b: ARCH-POS-0015 failover over the REST gateways, the first-endpoint carve-out first (F3) ----

    const DOWN: &str = "http://127.0.0.1:9";

    /// A REST gateway of chain `c-1` at height 5: `node_info`, the latest block, the lane's account (sequence 0), a smart
    /// query (the router's executor, the lane nonce 1), a landed transaction, and a simulate using `gas` (`None`: refused,
    /// 500 code 2). Counts every request but the failover's identity and head reads.
    async fn gateway(
        gas: Option<&'static str>,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let n = std::sync::Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let exec = exec_c();
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let (n2, exec) = (n2.clone(), exec.clone());
            async move {
                let p = uri.path().to_string();
                let ok = |v: Value| (axum::http::StatusCode::OK, axum::Json(v));
                match p.as_str() {
                    "/cosmos/base/tendermint/v1beta1/node_info" => return ok(json!({"default_node_info": {"network": "c-1"}})),
                    "/cosmos/base/tendermint/v1beta1/blocks/latest" => return ok(json!({"block": {"header": {"height": "5"}}})),
                    _ => {}
                }
                n2.fetch_add(1, SeqCst);
                if p.starts_with("/cosmos/auth/v1beta1/accounts/") {
                    ok(json!({"account": {"account_number": "1", "sequence": "0"}}))
                } else if p.starts_with(&format!("/cosmwasm/wasm/v1/contract/{}/smart/", router())) {
                    ok(json!({"data": exec}))
                } else if p.starts_with("/cosmwasm/wasm/v1/contract/") {
                    ok(json!({"data": 1}))
                } else if p.starts_with("/cosmos/tx/v1beta1/txs/") {
                    ok(json!({"tx_response": {"code": 0, "height": "5"}}))
                } else if p == "/cosmos/tx/v1beta1/simulate" {
                    match gas {
                        Some(g) => ok(json!({"gas_info": {"gas_used": g}})),
                        // a refused simulate: the gateway's 500 with its code (as wasmd's)
                        None => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({"code": 2, "message": "execute wasm contract failed: lane nonce"}))),
                    }
                } else {
                    (axum::http::StatusCode::NOT_FOUND, axum::Json(json!({"code": 5, "message": "not found"})))
                }
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, n)
    }

    /// The adapter on REST gateways `rest` (CometBFT unused here), with a router.
    fn adapter_on(rest: &[&str]) -> CosmosAdapter {
        adapter_rpc("http://r", rest)
    }

    /// Row M4: the blocks since a send, pruned, answer an error for ever: the transaction reads as not seen, so its job is held by no
    /// status, and the look goes on at the lowest block kept. Control: an error that names no lowest height stays unread.
    #[tokio::test]
    async fn a_cosmos_status_whose_blocks_are_pruned_is_not_seen() {
        for (text, seen) in [
            ("height 3 is not available, lowest height is 9", true),
            ("upstream unavailable", false),
        ] {
            let url = crate::adapters::stub(move |p, _| {
                let mut v = json!({"jsonrpc": "2.0", "id": -1});
                if p.contains("height=3") {
                    v["error"] = json!({"code": -32603, "message": "Internal error", "data": text});
                } else if p.contains("block") {
                    v["result"] = json!({"block": {"data": {"txs": []}}});
                } else {
                    v["result"] = json!({"node_info": {"network": "c-1"},
                        "sync_info": {"latest_block_height": "12", "latest_block_hash": "AA".repeat(32),
                            "latest_block_time": "2033-05-18T03:33:20Z"}});
                }
                (200, v)
            })
            .await;
            let a = adapter_rpc(&url, &[DOWN]);
            let tx = format!("0x{}", "11".repeat(32));
            a.scan_from.lock().unwrap().insert(tx.clone(), (3, true));
            for next in [9, 13] {
                let st = a.tx_status(&tx).await;
                assert_eq!(matches!(st, Ok(TxStatus::Unknown)), seen, "{text}: {st:?}");
                let at = a.scan_from.lock().unwrap()[&tx];
                assert_eq!(at.0, if seen { next } else { 3 }, "{text}");
                assert_eq!(at.1, !seen, "{text}: the blocks between are lost");
            }
        }
    }

    /// A chain at a head: the lane key's sequence and the payer's next nonce from a height on, and what its blocks list.
    #[derive(Clone, Default)]
    struct Chain {
        head: u64,
        sequences: Vec<(u64, u64)>,
        nonces: Vec<(u64, u64)>,
        blocks: HashMap<u64, Vec<(Vec<u8>, Value)>>,
        /// No state below this height is kept.
        kept: u64,
        balance: u128,
    }

    fn at(rows: &[(u64, u64)], height: u64) -> u64 {
        let below = rows.iter().rfind(|r| r.0 <= height);
        below.map_or(0, |r| r.1)
    }

    async fn on_chain(c: &std::sync::Arc<Mutex<Chain>>) -> CosmosAdapter {
        let c = c.clone();
        let url = crate::adapters::stub(move |p, _| {
            let c = c.lock().unwrap();
            let number = |k: &str| -> u64 {
                let v = p.split(k).nth(1).unwrap_or_else(|| panic!("{p}"));
                v.split('&').next().unwrap().parse().unwrap()
            };
            let v = if p.contains("abci_query") {
                let h = number("height=");
                let mut value = vec![];
                if p.contains("SmartContractState") {
                    bytes_field(1, at(&c.nonces, h).to_string().as_bytes(), &mut value);
                } else if p.contains("bank.v1beta1.Query/Balance") {
                    for asked in ["stake", &lane0_address()] {
                        assert!(p.contains(&alloy::hex::encode(asked)), "{asked}: {p}");
                    }
                    let mut coin = vec![];
                    bytes_field(1, b"stake", &mut coin);
                    bytes_field(2, c.balance.to_string().as_bytes(), &mut coin);
                    bytes_field(1, &coin, &mut value);
                } else {
                    let mut account = vec![];
                    bytes_field(1, b"wasm1lane", &mut account);
                    uint_field(4, at(&c.sequences, h), &mut account);
                    let any = any_msg("/cosmos.auth.v1beta1.BaseAccount", &account);
                    bytes_field(1, &any, &mut value);
                }
                let code = if h < c.kept { 38 } else { 0 };
                json!({"response": {"code": code, "log": "version does not exist", "value": B64.encode(value), "height": h.to_string()}})
            } else if p.contains("block_results") {
                let all = c.blocks.get(&number("height=")).cloned().unwrap_or_default();
                json!({"txs_results": all.into_iter().map(|t| t.1).collect::<Vec<_>>()})
            } else if p.contains("block?") {
                let h = number("height=");
                let all = c.blocks.get(&h).cloned().unwrap_or_default();
                let txs: Vec<_> = all.iter().map(|t| B64.encode(&t.0)).collect();
                json!({"block": {"header": {"height": h.to_string()}, "data": {"txs": txs}}})
            } else {
                json!({"node_info": {"network": "c-1"}, "sync_info": {"latest_block_height": c.head.to_string(),
                    "latest_block_hash": "AA".repeat(32), "latest_block_time": "2020-05-18T03:33:20Z"}})
            };
            (200, json!({"jsonrpc": "2.0", "id": -1, "result": v}))
        })
        .await;
        adapter_rpc(&url, &[DOWN])
    }

    /// A transaction of key `k` at `sequence`, told from others by `body`, and its id.
    fn signed(k: u8, sequence: u64, body: u8) -> (Vec<u8>, String) {
        let key = LocalSigner::new(crate::signer::Curve::Secp256k1, &[k; 32]).unwrap();
        let pk = key.public_key();
        let raw = tx_raw(&[body], &auth_info(&pk, sequence, "u", 1, 1), &[7; 64]);
        let id = format!("0x{}", alloy::hex::encode(Sha256::digest(&raw)));
        (raw, id)
    }

    /// NET-COS-0014: which transaction used the sequence is read from two heights and the block's own list, never from the sequence having
    /// passed alone; a result that would not tell it apart ends neither as `reverted`.
    #[tokio::test]
    async fn a_listed_failure_is_told_by_the_sequence_at_its_block() {
        let ok = json!({"code": 0});
        let fee = json!({"code": 13, "codespace": "sdk", "log": "insufficient fee"});
        let wrong = json!({"code": 32, "codespace": "sdk", "log": "sequence"});
        let theirs = json!({"code": 32, "codespace": "wasm", "log": "a contract's own"});
        // the same two codes from the handler and from a message
        let poor = json!({"code": 5, "codespace": "sdk", "log": "insufficient funds"});
        let gas = json!({"code": 11, "codespace": "sdk", "log": "out of gas"});
        let not_sdk =
            json!({"code": 5, "codespace": "wasm", "log": "execute wasm contract failed"});
        let events = |of: &[&str]| {
            let all = of
                .iter()
                .map(|k| json!({"type": "tx", "attributes": [{"key": k, "value": "x"}]}));
            json!({"code": 11, "codespace": "sdk", "log": "out of gas", "events": all.collect::<Vec<_>>()})
        };
        let passed = events(&["fee", "acc_seq"]);
        let passed_old = events(&["ZmVl", "YWNjX3NlcQ=="]);
        let half = events(&["fee"]);
        let balance = Some(Cause::Balance(1)); // the fee that `signed` signs
        let used = None;
        let (slot, chain) = (Some(Cause::Slot), Some(Cause::Chain));
        let (mine, tx) = signed(1, 4, 1);
        let beside = |k, s| signed(k, s, 2).0;
        // the lane's sequence below and at the block, the transaction's result, the others there, the first height kept
        for (n, (below, there, result, others, kept, want)) in [
            (4, 4, &fee, vec![], 0, chain),
            (4, 4, &wrong, vec![], 0, slot),
            (4, 4, &theirs, vec![], 0, chain),
            (4, 5, &fee, vec![], 0, used),
            (4, 5, &theirs, vec![], 0, used),
            (5, 5, &fee, vec![], 0, slot),
            (4, 5, &fee, vec![(beside(1, 4), &ok)], 0, slot),
            (4, 5, &fee, vec![(beside(1, 4), &fee)], 0, slot),
            (4, 5, &fee, vec![(beside(1, 4), &wrong)], 0, used),
            (4, 5, &wrong, vec![(beside(1, 4), &fee)], 0, slot),
            // used by one that the block does not show to be the lane's
            (4, 5, &wrong, vec![], 0, slot),
            (
                4,
                6,
                &fee,
                vec![(beside(1, 5), &ok), (beside(2, 4), &ok)],
                0,
                used,
            ),
            (4, 4, &poor, vec![], 0, balance),
            (4, 5, &poor, vec![], 0, used),
            (5, 5, &poor, vec![], 0, slot),
            (4, 4, &not_sdk, vec![], 0, chain),
            (4, 4, &gas, vec![], 0, chain),
            (4, 5, &gas, vec![], 0, used),
            // the heights decide where they are read, whatever the events say
            (4, 4, &passed, vec![], 0, chain),
            // the state below the block is kept no more: by the handler's events, else by the head's
            (4, 5, &passed, vec![], 9, used),
            (4, 5, &passed_old, vec![], 9, used),
            (4, 5, &half, vec![], 9, slot),
            (4, 5, &gas, vec![], 9, slot),
            (4, 4, &poor, vec![], 9, balance),
            (4, 5, &fee, vec![], 9, slot),
            (4, 4, &fee, vec![], 9, chain),
            // nor is the block's own state kept: the head is above it
            (4, 5, &gas, vec![], 10, slot),
            (4, 4, &fee, vec![], 10, chain),
        ]
        .into_iter()
        .enumerate()
        {
            let mut txs = vec![(mine.clone(), result.clone())];
            txs.extend(others.into_iter().map(|(b, r)| (b, r.clone())));
            let c = Chain {
                head: kept.max(9),
                sequences: vec![(8, below), (9, there)],
                blocks: [(9, txs)].into(),
                kept,
                ..Default::default()
            };
            let a = on_chain(&std::sync::Arc::new(Mutex::new(c))).await;
            a.scan_from.lock().unwrap().insert(tx.clone(), (7, true));
            let reason = result["log"].as_str().unwrap().to_string();
            let want = match want {
                None => TxStatus::Reverted {
                    height: Some(9),
                    reason,
                },
                Some(cause) => TxStatus::Unused(Unused {
                    height: 9,
                    reason,
                    cause,
                }),
            };
            assert_eq!(a.tx_status(&tx).await.unwrap(), want, "row {n}");
        }
    }

    /// NET-COS-0014: the look goes on behind a listing that left the sequence unused, a later one judged as the first was; the same bytes
    /// listed twice in a block are judged by the one that ran.
    #[tokio::test]
    async fn a_failed_cosmos_transaction_listed_again_is_mined() {
        let fee = json!({"code": 13, "codespace": "sdk", "log": "insufficient fee"});
        let ok = json!({"code": 0});
        let (raw, tx) = signed(1, 4, 1);
        let c = std::sync::Arc::new(Mutex::new(Chain {
            head: 9,
            sequences: vec![(0, 4)],
            blocks: [(9, vec![(raw.clone(), fee.clone())])].into(),
            ..Default::default()
        }));
        let a = on_chain(&c).await;
        a.scan_from.lock().unwrap().insert(tx.clone(), (7, true));
        assert!(matches!(a.tx_status(&tx).await.unwrap(), TxStatus::Unused(u) if u.height == 9));
        assert_eq!(a.tx_status(&tx).await.unwrap(), TxStatus::Unknown);
        {
            let mut c = c.lock().unwrap();
            c.head = 80; // more blocks than one look covers
            c.blocks.insert(70, vec![(raw.clone(), fee), (raw, ok)]);
            c.sequences.push((70, 5));
        }
        assert_eq!(a.tx_status(&tx).await.unwrap(), TxStatus::Pending);
        let mined = TxStatus::Mined {
            height: 70,
            tx_hash: None,
        };
        assert_eq!(a.tx_status(&tx).await.unwrap(), mined);
    }

    /// NODE-LANE-0026, 1: the sequence and the nonce behind an end are read at the head, not below the failure's block. Without a mark a
    /// passed sequence says enough only where every block since the send was looked at.
    #[tokio::test]
    async fn a_cosmos_end_reads_from_the_failures_block() {
        let c = Chain {
            head: 9,
            sequences: vec![(0, 4), (9, 5)],
            nonces: vec![(9, 1)],
            ..Default::default()
        };
        let a = on_chain(&std::sync::Arc::new(Mutex::new(c))).await;
        for (nonce, height, over) in [(4, 9, Some(true)), (5, 9, Some(false)), (4, 10, None)] {
            let r = a.over(0, "0x11", nonce, height, true).await.ok();
            assert_eq!(r, over, "{nonce} {height}");
        }
        for (seen, over) in [
            (None, false),
            (Some((10, true)), true),
            (Some((9, true)), false), // the head's own block is not looked at yet
            (Some((10, false)), false),
        ] {
            a.scan_from.lock().unwrap().clear();
            if let Some(s) = seen {
                a.scan_from.lock().unwrap().insert("0x11".into(), s);
            }
            let r = a.over(0, "0x11", 4, 9, false).await.unwrap();
            assert_eq!(r, over, "{seen:?}");
        }
        assert_eq!(
            a.op_consumed_from(&plain_pay(), 9).await.unwrap(),
            Some(true)
        );
        assert!(a.op_consumed_from(&plain_pay(), 10).await.is_err());
    }

    /// NODE-LANE-0026, 2: what a job short of the fee waits for is the lane's own balance of the fee's denom.
    #[tokio::test]
    async fn a_cosmos_lane_reads_its_balance() {
        let c = Chain {
            head: 9,
            balance: 7,
            ..Default::default()
        };
        let a = on_chain(&std::sync::Arc::new(Mutex::new(c))).await;
        assert_eq!(a.lane_balance(0).await.unwrap(), Some(7));
        assert!(a.lane_balance(1).await.is_err());
    }

    fn lane0_address() -> String {
        adapter_rpc(DOWN, &[DOWN]).lanes[0].address.clone()
    }

    /// NET-COS-0014, the whole way: the job stays `broadcast` while the sequence stands; once another transaction took it, the job is built
    /// again where its nonce is unused or, with no nonce of its own, where every block since its send was looked at.
    #[tokio::test]
    async fn a_listed_failure_that_lost_its_sequence_is_built_again() {
        use crate::adapter::tests::{fake_external_pull, look, restart, Fake};
        let fee = json!({"code": 13, "codespace": "sdk", "log": "insufficient fee"});
        let (raw, tx) = signed(1, 4, 1);
        let mut unmarked = plain_pay();
        let op = unmarked.op.as_mut().unwrap();
        let mut p = payload_of(op).unwrap().1;
        p["op"] = json!("revoke");
        op["payload"] = json!(alloy::hex::encode(p.to_string()));
        op["op_kind"] = json!("revoke");
        // the job, whether every block since its send was looked at, its nonce afterwards, its end
        for (job, whole, nonce, end) in [
            (plain_pay(), true, 0, Some("queued")),
            (plain_pay(), false, 0, Some("queued")),
            (plain_pay(), true, 1, Some("consumed")),
            (unmarked.clone(), true, 0, Some("queued")),
            (unmarked, false, 0, None),
        ] {
            let c = std::sync::Arc::new(Mutex::new(Chain {
                head: 9,
                sequences: vec![(0, 4)],
                blocks: [(9, vec![(raw.clone(), fee.clone())])].into(),
                ..Default::default()
            }));
            let a = on_chain(&c).await;
            a.scan_from.lock().unwrap().insert(tx.clone(), (7, whole));
            let payload = json!({"id": 5, "kind": "signed_op", "op": job.op, "sent": false});
            let (pull, o) = fake_external_pull(Fake {
                tokens: json!([]),
                inflight: json!([{"job_id": 5, "state": "broadcast", "tx_hash": tx, "nonce": 4, "payload": payload}]),
                ..Default::default()
            })
            .await;
            let mut open = crate::adapter::Unsettled::default();
            restart(&a, &pull, &mut open).await;
            look(&a, &pull, &mut open).await;
            let states = || {
                let o = o.lock().unwrap();
                let all = o
                    .reports
                    .iter()
                    .map(|r| r["chain_state"].as_str().unwrap().to_string());
                all.collect::<Vec<_>>()
            };
            let what = format!("{payload} {whole} {nonce}");
            assert_eq!(states(), ["broadcast"], "the sequence stands: {what}");
            {
                let mut c = c.lock().unwrap();
                c.head = 10;
                c.sequences.push((10, 5));
                c.nonces.push((10, nonce));
            }
            look(&a, &pull, &mut open).await;
            let all: Vec<_> = Some("broadcast").into_iter().chain(end).collect();
            assert_eq!(states(), all, "{what}");
        }
    }

    /// [`adapter_on`] with the CometBFT endpoint `rpc`.
    fn adapter_rpc(rpc: &str, rest: &[&str]) -> CosmosAdapter {
        let rest: Vec<String> = rest.iter().map(|u| format!("\"{u}\"")).collect();
        let k = vec![LocalSigner::new(crate::signer::Curve::Secp256k1, &[1; 32]).unwrap()];
        let mut cfg = chain(&format!("network = \"c-1\"\nparams = {{ rest = [{}], prefix = \"wasm\", gas_price = \"0.025\", \
                                  relay_fee = {{ router = \"{}\" }} }}", rest.join(", "), router()));
        cfg.tokens.push(crate::config::TokenCfg {
            address: token(),
            decimals: 6,
        });
        cfg.rpc_urls = vec![rpc.to_string()];
        CosmosAdapter::new(&cfg, k).unwrap()
    }

    /// A plain pay of 10 to an account (no executor needed), nonce 0.
    fn plain_pay() -> Job {
        let mut p = pay_payload(&[1; 32], &[2; 32], 0, "", &bech32("wasm", &[0x44; 20]), 10);
        p["network"] = json!("c-1"); // `adapter_rpc`'s
        let mut o = job("x", &token(), &p);
        o.as_object_mut().unwrap().remove("kind");
        o["op_kind"] = json!("pay");
        Job {
            id: 1,
            op: Some(o),
            ..serde_json::from_value(json!({"id": 1})).unwrap()
        }
    }

    /// F3: a status, `op_consumed` and the lane sequence are the first gateway's only: with it down none is endpoint 1's
    /// answer (here a landed transaction and a consumed lane), and endpoint 1 is asked nothing. Control: endpoint 0 up.
    #[tokio::test]
    async fn cosmos_tx_status_op_consumed_and_the_lane_sequence_never_fail_over() {
        let (url, n) = gateway(Some("100000")).await;
        let a = adapter_on(&[DOWN, &url]);
        let tx = format!("0x{}", "11".repeat(32));
        assert!(
            !matches!(a.tx_status(&tx).await, Ok(TxStatus::Mined { .. })),
            "never Mined from endpoint 1"
        );
        assert!(a.op_consumed(&plain_pay()).await.is_err());
        assert!(a.sequence(0).await.is_err());
        assert_eq!(
            (n.load(std::sync::atomic::Ordering::SeqCst), a.failovers()),
            (0, 0)
        );
        let a = adapter_on(&[&url]);
        assert!(
            matches!(
                a.tx_status(&tx).await.unwrap(),
                TxStatus::Mined { height: 5, .. }
            ),
            "control"
        );
        assert_eq!(a.op_consumed(&plain_pay()).await.unwrap(), Some(true));
        assert_eq!(a.sequence(0).await.unwrap(), 0);
    }

    /// Row L2, NET-COS-0008: the transaction is good to the deadline the payload signs, whatever the job says beside it, so the same bytes
    /// go out again until then.
    #[tokio::test]
    async fn a_cosmos_build_takes_the_signed_deadline() {
        let (url, _) = gateway(Some("100000")).await;
        let a = adapter_on(&[&url]);
        let signed = a.job_valid_until(&plain_pay());
        for beside in [signed, signed - 1, signed + 1, 5] {
            let mut job = plain_pay();
            job.op.as_mut().unwrap()["valid_until"] = json!(beside);
            let built = a.build(&job, 0).await.unwrap();
            assert_eq!(built.valid_until, signed, "{beside}");
        }
    }

    /// ARCH-POS-0015: `build`'s reads (the lane's account, the simulate) fail over: the first gateway down, endpoint 1 builds.
    /// A refused simulate there decides nothing (transport); a refusal read from its answer while it answered is no verdict
    /// (FAILOVER_ANSWER); both on endpoint 0 are the job's. The router's executor, kept for the process, is the first
    /// gateway's only: with it down a relay-fee job waits and endpoint 1 is never asked for it.
    #[tokio::test]
    async fn cosmos_build_reads_fail_over_and_a_failover_refusal_is_no_verdict() {
        let (url, _) = gateway(Some("100000")).await;
        let a = adapter_on(&[DOWN, &url]);
        a.build(&plain_pay(), 0).await.unwrap();
        assert!(a.failovers() > 0);
        let (refused, _) = gateway(None).await;
        assert!(
            matches!(adapter_on(&[DOWN, &refused]).build(&plain_pay(), 0).await, Err(SimError::Transport(m)) if !m.contains("lane nonce"))
        );
        assert!(
            matches!(adapter_on(&[&refused]).build(&plain_pay(), 0).await, Err(SimError::Revert(m)) if m.contains("lane nonce")),
            "control"
        );
        let (huge, _) = gateway(Some("999999999999")).await;
        match adapter_on(&[DOWN, &huge]).build(&plain_pay(), 0).await {
            Err(SimError::Transport(m)) => assert!(
                m.starts_with("FAILOVER_ANSWER") && m.contains("max_gas_per_tx"),
                "{m}"
            ),
            r => panic!("{r:?}"),
        }
        assert!(
            matches!(adapter_on(&[&huge]).build(&plain_pay(), 0).await, Err(SimError::Revert(m)) if m.contains("max_gas_per_tx")),
            "control"
        );
        // the executor: endpoint 0's only
        let (url, n) = gateway(Some("100000")).await;
        let a = adapter_on(&[DOWN, &url]);
        let rf = relay_ref("c-1", &[0x44; 32], b"{}");
        let mut fee = job(
            "relay_fee",
            &router(),
            &pay_payload(&rf, &pay_lane(&rf), 0, &router(), &router(), 5),
        );
        fee["extra"] = json!({"target": bech32("wasm", &[0x44; 32]), "msg": "7b7d"});
        let fee = Job {
            id: 2,
            op: Some(fee),
            ..serde_json::from_value(json!({"id": 2})).unwrap()
        };
        assert!(
            matches!(a.build(&fee, 0).await, Err(SimError::Transport(m)) if m.contains("executor"))
        );
        assert_eq!(
            (
                n.load(std::sync::atomic::Ordering::SeqCst),
                a.executor.get()
            ),
            (0, None)
        );
    }

    /// scaas-rpc T24.3: the first gateway's answer other than code 2 or 3 (503 code 14, unavailable) is its failure, never its
    /// verdict: the read fails over and endpoint 1 builds the job (endpoint 0 passes its identity read).
    #[tokio::test]
    async fn cosmos_gateway_0_unavailable_fails_over() {
        let first = crate::adapters::testkit::refusing(
            &gateway(Some("100000")).await.0,
            |p, _| p.ends_with("/node_info"),
            503,
            json!({"code": 14, "message": "unavailable"}),
        )
        .await;
        let (url, _) = gateway(Some("100000")).await;
        let a = adapter_on(&[&first, &url]);
        a.build(&plain_pay(), 0).await.unwrap();
        assert!(a.failovers() > 0);
    }

    /// scaas-rpc T24.2 (CLI-RPC-0004): a block endpoint 0 showed is the failover reads' floor: once it reported a transaction mined
    /// at height 9 (or its head there), endpoint 1, at height 5, is skipped by `build`. Control: before that, endpoint 1 builds.
    #[tokio::test]
    async fn cosmos_a_mined_status_and_the_head_raise_the_floor() {
        let first = || {
            crate::adapters::testkit::scripted(false, |p, _| match p {
                "/cosmos/base/tendermint/v1beta1/node_info" => {
                    Some(json!({"default_node_info": {"network": "c-1"}}))
                }
                p if p.starts_with("/cosmos/tx/v1beta1/txs/") => {
                    Some(json!({"tx_response": {"code": 0, "height": "9"}}))
                }
                _ => None,
            })
        };
        let comet = || {
            crate::adapters::testkit::scripted(false, |p, _| {
                (p == "/status").then(|| {
                    json!({"result": {"node_info": {"network": "c-1"},
            "sync_info": {"latest_block_height": "9", "latest_block_hash": "AA".repeat(32)}}})
                })
            })
        };
        let on = |rpc: String, rest: [String; 2]| {
            let k = vec![LocalSigner::new(crate::signer::Curve::Secp256k1, &[1; 32]).unwrap()];
            let mut cfg = chain(&format!("network = \"c-1\"\nparams = {{ rest = [\"{}\", \"{}\"], prefix = \"wasm\", gas_price = \"0.025\" }}",
                                         rest[0], rest[1]));
            cfg.rpc_urls = vec![rpc];
            cfg.tokens.push(crate::config::TokenCfg {
                address: token(),
                decimals: 6,
            });
            CosmosAdapter::new(&cfg, k).unwrap()
        };
        let a = on(
            comet().await,
            [first().await, gateway(Some("100000")).await.0],
        );
        a.build(&plain_pay(), 0).await.unwrap();
        assert!(matches!(
            a.tx_status(&format!("0x{}", "11".repeat(32)))
                .await
                .unwrap(),
            TxStatus::Mined { height: 9, .. }
        ));
        assert!(
            matches!(a.build(&plain_pay(), 0).await, Err(SimError::Transport(_))),
            "endpoint 1 below height 9: skipped"
        );
        let a = on(
            comet().await,
            [first().await, gateway(Some("100000")).await.0],
        );
        let _ = a.final_head().await;
        assert!(
            matches!(a.build(&plain_pay(), 0).await, Err(SimError::Transport(_))),
            "the head: the same floor"
        );
    }

    /// scaas-rpc T24.7: `submit` sends to the first gateway only, inside `build`'s scope too: with it down the send fails and
    /// gateway 1 is asked nothing. Control: the first gateway up is asked.
    #[tokio::test]
    async fn cosmos_submit_inside_build_asks_gateway_0_only() {
        let s = Signed {
            job_id: 1,
            tx_id: format!("0x{}", "11".repeat(32)),
            raw: vec![1, 2, 3],
            valid_until: u64::MAX / 2,
            sequence: 0,
        };
        let comet = crate::adapters::testkit::scripted(false, |p, _| {
            (p == "/status").then(|| {
                json!({"result": {"node_info": {"network": "c-1"},
            "sync_info": {"latest_block_height": "5", "latest_block_hash": "AA".repeat(32)}}})
            })
        })
        .await;
        // the CometBFT head (the floor `submit`'s head read raises) is gateway 1's own: only the explicit send keeps it unasked
        let (url, n) = gateway(Some("100000")).await;
        assert!(crate::adapters::evm::BUILDING
            .scope((), adapter_rpc(&comet, &[DOWN, &url]).submit(&s))
            .await
            .is_err());
        assert_eq!(
            n.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "gateway 1 is asked nothing"
        );
        let _ = crate::adapters::evm::BUILDING
            .scope((), adapter_rpc(&comet, &[&url]).submit(&s))
            .await;
        assert_eq!(n.load(std::sync::atomic::Ordering::SeqCst), 1, "control");
    }

    /// scaas-rpc T24.8 (CLI-RPC-0003): endpoint 0 passes its identity before its own reads: one of another network (a REST gateway and a CometBFT endpoint of chain c-2) answers
    /// no status read (refused unread). Control: the same endpoint of this network answers it.
    #[tokio::test]
    async fn cosmos_endpoint_0_of_another_network_answers_no_read() {
        fn rest(p: &str, net: &str) -> Option<Value> {
            match p {
                "/cosmos/base/tendermint/v1beta1/node_info" => {
                    Some(json!({"default_node_info": {"network": net}}))
                }
                p if p.starts_with("/cosmwasm/wasm/v1/contract/") => Some(json!({"data": 1})),
                _ => None,
            }
        }
        fn status(p: &str, net: &str) -> Option<Value> {
            (p == "/status").then(|| {
                json!({"result": {"node_info": {"network": net},
                "sync_info": {"latest_block_height": "9", "latest_block_hash": "AA".repeat(32)}}})
            })
        }
        let other = crate::adapters::testkit::scripted(false, |p, _| rest(p, "c-2")).await;
        assert!(
            adapter_on(&[&other])
                .op_consumed(&plain_pay())
                .await
                .is_err(),
            "the REST gateway"
        );
        let this = crate::adapters::testkit::scripted(false, |p, _| rest(p, "c-1")).await;
        assert_eq!(
            adapter_on(&[&this])
                .op_consumed(&plain_pay())
                .await
                .unwrap(),
            Some(true),
            "control"
        );
        let other = crate::adapters::testkit::scripted(false, |p, _| status(p, "c-2")).await;
        assert!(
            adapter_rpc(&other, &[&this]).final_head().await.is_err(),
            "the CometBFT endpoint: status's node_info.network"
        );
        let comet = crate::adapters::testkit::scripted(false, |p, _| status(p, "c-1")).await;
        assert_eq!(
            adapter_rpc(&comet, &[&this])
                .final_head()
                .await
                .unwrap()
                .map(|h| h.height),
            Some(9),
            "control"
        );
    }

    /// scaas-rpc T24.14: the account number `sign` uses is kept from the first gateway only: a `build` answered by gateway 1
    /// (gateway 0 down) keeps none. Control: a read outside `build`, the first gateway's, keeps it.
    #[tokio::test]
    async fn cosmos_the_account_number_is_kept_from_gateway_0_only() {
        let (url, _) = gateway(Some("100000")).await;
        let a = adapter_on(&[DOWN, &url]);
        a.build(&plain_pay(), 0).await.unwrap();
        assert_eq!(
            a.account_numbers.lock().unwrap().get(&0),
            None,
            "a failover gateway's answer is never kept"
        );
        let a = adapter_on(&[&url]);
        a.sequence(0).await.unwrap();
        assert_eq!(
            a.account_numbers.lock().unwrap().get(&0),
            Some(&1),
            "control"
        );
    }

    #[test]
    fn a_block_time_is_read_as_unix_seconds() {
        for (s, t) in [
            ("1970-01-01T00:00:00Z", Some(0)),
            ("2000-02-29T23:59:59.999999999Z", Some(951_868_799)),
            ("2033-05-18T03:33:20.000000001Z", Some(2_000_000_000)),
            ("2100-03-01T00:00:00Z", Some(4_107_542_400)),
            ("2033-05-18T03:33:20", None),
            ("2033-05-18T03:33:20+01:00", None),
            ("2033-13-18T03:33:20Z", None),
            ("", None),
        ] {
            assert_eq!(unix_seconds(s), t, "{s}");
        }
    }

    /// No `timeout_height` is signed: ten minutes of the head's own time; no time, unread.
    #[tokio::test]
    async fn the_unread_clock_is_the_heads_time() {
        for (time, want) in [
            ("2033-05-18T03:33:20.9Z", Some((2_000_000_000, 600))),
            ("", None),
        ] {
            let url = crate::adapters::stub(move |_, _| {
                let v = json!({"node_info": {"network": "c-1"},
                    "sync_info": {"latest_block_height": "77", "latest_block_time": time}});
                (200, json!({"jsonrpc": "2.0", "id": -1, "result": v}))
            })
            .await;
            let r = adapter_rpc(&url, &["http://r"]).unread_clock().await;
            assert_eq!(r.ok(), want, "{time}");
        }
    }

    /// NODE-LANE-0009, submit-lanes.md#expiry-family-read, 1: the head's height names both the time and the state the nonce (for an
    /// op without one, the lane key's sequence) is read in; an answer that names another height, or none, is unread. The deadline is
    /// the payload's, not the job's own field.
    #[tokio::test]
    async fn the_expiry_read_names_its_block_in_both_reads() {
        const D: u64 = 2_000_000_000;
        // the block's time, the height the answer names, the lane's next nonce
        async fn read(time: &'static str, named: Value, next: u64, job: &Job) -> Result<Expiry> {
            let url = crate::adapters::stub(move |p, _| {
                let v = match p.split_once('?') {
                    None => json!({"node_info": {"network": "c-1"}, "sync_info": {"latest_block_height": "77", "latest_block_time": time}}),
                    Some((_, q)) => {
                        assert!(q.ends_with("&height=77"), "{q}");
                        let mut value = vec![];
                        if q.contains("cosmwasm.wasm.v1.Query/SmartContractState") {
                            let data = q.split("data=0x").nth(1).unwrap().split('&').next().unwrap();
                            let data = alloy::hex::decode(data).unwrap();
                            assert_eq!(pb(&data, 1), Some(Pb::Bytes(token().as_bytes())));
                            let Some(Pb::Bytes(query)) = pb(&data, 2) else { panic!("no query") };
                            let query: Value = serde_json::from_slice(query).unwrap();
                            assert_eq!(query["nonce"]["owner"], bech32("wasm", &[0x33; 20]));
                            bytes_field(1, next.to_string().as_bytes(), &mut value);
                        } else {
                            assert!(q.contains("cosmos.auth.v1beta1.Query/Account"), "{q}");
                            let mut account = vec![];
                            bytes_field(1, b"wasm1lane", &mut account);
                            uint_field(3, 9, &mut account);
                            uint_field(4, next, &mut account);
                            bytes_field(1, &any_msg("/cosmos.auth.v1beta1.BaseAccount", &account), &mut value);
                        }
                        json!({"response": {"code": 0, "value": B64.encode(value), "height": named}})
                    }
                };
                (200, json!({"jsonrpc": "2.0", "id": -1, "result": v}))
            })
            .await;
            adapter_rpc(&url, &["http://r"]).expiry(job, 0).await
        }
        let (at, past) = ("2033-05-18T03:33:20.9Z", "2033-05-18T03:33:21Z");
        let mut pay = plain_pay();
        pay.op.as_mut().unwrap()["valid_until"] = json!(5);
        let until = Bound::Time(D);
        for (time, next, want) in [
            (past, 0, Expiry::Unspent(until, true)),
            (at, 0, Expiry::Unspent(until, false)),
            (past, 1, Expiry::Spent),
        ] {
            assert_eq!(read(time, json!("77"), next, &pay).await.unwrap(), want);
        }
        for named in [json!("78"), json!("0"), json!(null)] {
            let e = read(past, named.clone(), 0, &pay).await.unwrap_err();
            assert!(
                e.to_string().contains("not read at block 77"),
                "{named}: {e}"
            );
        }
        assert!(read("", json!("77"), 0, &pay).await.is_err(), "no time");
        // the signed op decides, not the job's own `op_kind`
        let mut other = plain_pay();
        let signed = of_another(json!({"op": other.op}), "op", json!("relay_fee"));
        other.op = Some(signed["op"].clone());
        for next in [0, 300] {
            let r = read(past, json!("77"), next, &other).await.unwrap();
            assert_eq!(r, Expiry::NoRead(until, true, Some(next), None));
        }
        assert!(read(past, json!("76"), 0, &other).await.is_err());
    }

    /// submit-lanes.md#expiry-hold: the smart query is refused under one code for every cause, so wasmd's own store at the same height
    /// tells: no contract at the address is an unused lane; one that is there and answers nothing of a lane is no reading, and so
    /// is an address that is none; a pruned height, or a store that does not answer, stays unread. `op_consumed` as well, whose
    /// gateway names no cause.
    #[tokio::test]
    async fn a_missing_contract_is_an_unused_lane() {
        const D: u64 = 2_000_000_000;
        let pruned = json!({"code": 18, "log": "failed to load state at height 77"});
        let nothing = json!({"code": 0, "value": null});
        let there = json!({"code": 0, "value": B64.encode([1, 2, 3])});
        for (store, want, consumed) in [
            (
                nothing,
                Some(Expiry::Unspent(Bound::Time(D), true)),
                Some(false),
            ),
            (there, None, None),
            (pruned, None, None),
        ] {
            let is_there = store["value"].is_string();
            let mut key = vec![0x02];
            key.extend(crate::addresses::bech32_decode(&token()).unwrap().1);
            let key = format!("data=0x{}&", alloy::hex::encode(key));
            let url = crate::adapters::stub(move |p, _| {
                let v = match p.split_once('?') {
                    None => json!({"node_info": {"network": "c-1"}, "sync_info": {"latest_block_height": "77",
                        "latest_block_time": "2033-05-18T03:33:21Z"}}),
                    Some((_, q)) => {
                        assert!(q.ends_with("&height=77"), "{q}");
                        let mut a = match q.contains("%22/store/wasm/key%22") {
                            true => {
                                assert!(q.contains(&key), "{q}");
                                store.clone()
                            }
                            false => json!({"code": 1, "log": "contract: not found"}),
                        };
                        a["height"] = json!("77");
                        json!({"response": a})
                    }
                };
                (200, json!({"jsonrpc": "2.0", "id": -1, "result": v}))
            })
            .await;
            let rest = crate::adapters::stub(|p, _| match p.ends_with("/node_info") {
                true => (200, json!({"default_node_info": {"network": "c-1"}})),
                false => (500, json!({"code": 2})),
            })
            .await;
            let a = adapter_rpc(&url, &[&rest]);
            let (read, op) = (
                a.expiry(&plain_pay(), 0).await,
                a.op_consumed(&plain_pay()).await,
            );
            match want {
                Some(want) => {
                    assert_eq!(read.unwrap(), want);
                    assert_eq!(op.unwrap(), consumed);
                }
                None => {
                    for e in [read.unwrap_err(), op.unwrap_err()] {
                        assert_eq!(e.is::<NoReading>(), is_there, "{e:#}");
                    }
                }
            }
        }
    }

    /// job-api.md#unreadable-in-flight: a payload that is no `MetaOp`, and one whose contract is no address, which no gateway is asked for.
    #[tokio::test]
    async fn a_cosmos_content_refusal_ends_by_what_was_sent() {
        let (url, asked) = gateway(None).await;
        let a = adapter_on(&[&url]);
        let [none, mut other] = crate::adapter::tests::without_op(&nonce_pay(0, 2_000_000_000));
        crate::adapter::tests::ends_by_content(&a, &none, "bad payload").await;
        other["op"]["payload"] = json!("0x00");
        crate::adapter::tests::ends_without_a_reading(&a, &other).await;
        let mut job = nonce_pay(0, 2_000_000_000);
        let mut p = payload_of(&job["op"]).unwrap().1;
        p["contract"] = json!("../../../cosmos/auth/v1beta1/accounts/x");
        job["op"]["payload"] = json!(alloy::hex::encode(p.to_string()));
        job["op"]["kind"] = json!("of a later release");
        crate::adapter::tests::ends_without_a_reading(&a, &job).await;
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// [`plain_pay`] of this nonce and deadline, as the pull path hands it.
    fn nonce_pay(nonce: u64, until: u64) -> Value {
        let mut op = plain_pay().op.unwrap();
        let mut p = payload_of(&op).unwrap().1;
        (p["nonce"], p["valid_until"]) = (json!(nonce), json!(until));
        op["payload"] = json!(alloy::hex::encode(p.to_string()));
        json!({"id": 5, "kind": "signed_op", "op": op})
    }

    /// This family's row of `every_family_ends_a_refused_job_by_what_was_read`.
    pub(crate) async fn refused_ends() -> Vec<crate::adapter::tests::Ends> {
        let (url, _) = gateway(None).await;
        let a = adapter_on(&[&url]);
        let mut job = nonce_pay(1, 2_000_000_000);
        job["op"]["kind"] = json!("of a later release");
        let [undecodable, mut later] = crate::adapter::tests::without_op(&job);
        later["op"]["payload"] = json!(alloy::hex::encode(r#"{"v":2}"#));
        let elsewhere = of_another(nonce_pay(0, 2_000_000_000), "network", json!("other-1"));
        crate::adapter::tests::ends_of(&a, [job, undecodable, elsewhere, later]).await
    }

    /// NODE-LANE-0009: a payload in a form this build does not read is no reading; `dead` is left to an op with nothing in it.
    #[test]
    fn a_cosmos_payload_in_another_form_is_no_reading() {
        for (op, none) in [
            (json!({"payload": ""}), true),
            (json!({}), true),
            (json!({"payload": {"nonce": 0}}), false),
            (json!({"payload": alloy::hex::encode("no JSON")}), false),
            (json!({"payload": "AAECAw=="}), false),
            (json!({"body": "7b7d"}), false),
        ] {
            let job = json!({"id": 7, "kind": "signed_op", "op": op});
            let e = lane_of(&serde_json::from_value(job).unwrap(), "c-1").unwrap_err();
            assert_eq!(e.is::<crate::adapter::NoOperation>(), none, "{op}: {e:#}");
            assert_eq!(e.is::<NoReading>(), !none, "{op}: {e:#}");
        }
    }

    /// NODE-LANE-0009: an error page of the gateway is not the contract's answer, over the bound or not: the state at the head tells the nonce, and
    /// an error page of that read is a failed read.
    #[tokio::test]
    async fn a_cosmos_error_page_is_not_the_contracts_answer() {
        let long = "7".repeat(crate::adapter::VIEW_MAX);
        for code in [429, 500, 503] {
            for state in [true, false] {
                let page = json!(long);
                let url = crate::adapters::stub(move |p, _| {
                    let v = match p {
                        p if p.contains("/node_info") => json!({"default_node_info": {"network": "c-1"}}),
                        p if p.contains("/smart/") => return (code, page.clone()),
                        p if p.contains("abci_query") && !state => return (code, page.clone()),
                        p if p.contains("abci_query") => {
                            let mut value = vec![];
                            bytes_field(1, b"0", &mut value);
                            json!({"result": {"response": {"code": 0, "value": B64.encode(value), "height": "77"}}})
                        }
                        _ => json!({"result": {"node_info": {"network": "c-1"}, "sync_info": {"latest_block_height": "77",
                            "latest_block_time": "2033-05-18T03:33:21Z"}}}),
                    };
                    (200, v)
                })
                .await;
                let a = adapter_rpc(&url, &[&url]);
                let job = serde_json::from_value(nonce_pay(0, 2_000_000_000)).unwrap();
                match a.op_consumed(&job).await {
                    Ok(read) => assert!(state && read == Some(false), "{code}: {read:?}"),
                    Err(e) => assert!(!state && !e.is::<NoReading>(), "{code}: {e:#}"),
                }
            }
        }
    }

    /// NODE-LANE-0009: the sender names the contract, and may have deployed it: an answer nested over the reader's depth or longer than the
    /// bound, by the gateway or in the state, is no reading, never a failed endpoint. So is a payer or a lane that makes the request
    /// longer than any gateway takes.
    #[tokio::test]
    async fn a_cosmos_contract_holds_no_job_by_its_answer() {
        let deep = (0..80).fold(json!(1), |v, _| json!([v]));
        let long = "7".repeat(crate::adapter::VIEW_MAX);
        let mut value = vec![];
        bytes_field(1, long.as_bytes(), &mut value);
        let mut job = nonce_pay(0, 2_000_000_000);
        job["op"]["kind"] = json!("of a later release");
        for (smart, state) in [
            (Some(deep), Value::Null),
            (Some(json!(long)), Value::Null),
            (None, json!(B64.encode(value))),
        ] {
            let url = crate::adapters::stub(move |p, _| {
                let v = match p {
                    p if p.contains("/node_info") => json!({"default_node_info": {"network": "c-1"}}),
                    p if p.contains("/smart/") => match &smart {
                        Some(v) => json!({"data": v}),
                        None => return (400, json!({"code": 2, "message": "refused"})),
                    },
                    p if p.contains("abci_query") => {
                        json!({"result": {"response": {"code": 0, "value": state, "height": "77"}}})
                    }
                    _ => json!({"result": {"node_info": {"network": "c-1"}, "sync_info": {"latest_block_height": "77",
                        "latest_block_time": "2033-05-18T03:33:21Z"}}}),
                };
                (200, v)
            })
            .await;
            let a = adapter_rpc(&url, &[&url]);
            crate::adapter::tests::ends_without_a_reading(&a, &job).await;
        }
        let (url, _) = gateway(None).await;
        for field in ["from", "lane"] {
            let long = of_another(job.clone(), field, json!("7".repeat(LANE_QUERY_MAX)));
            crate::adapter::tests::ends_without_a_reading(&adapter_on(&[&url]), &long).await;
        }
    }

    /// `job` with `field` of its signed payload as `v`.
    fn of_another(mut job: Value, field: &str, v: Value) -> Value {
        let mut p = payload_of(&job["op"]).unwrap().1;
        p[field] = v;
        job["op"]["payload"] = json!(alloy::hex::encode(p.to_string()));
        job
    }

    /// NODE-LANE-0009: a `MetaOp` that reads, refused for another release's kind or for signing no deadline: its nonce is read first.
    #[tokio::test]
    async fn a_refused_cosmos_job_ends_by_its_nonce() {
        let (url, _) = gateway(None).await;
        let (a, down) = (adapter_on(&[&url]), adapter_rpc(DOWN, &[DOWN]));
        let kind = |n| {
            let mut job = nonce_pay(n, 2_000_000_000);
            job["op"]["kind"] = json!("of a later release");
            job
        };
        let unsigned = |n| nonce_pay(n, 0);
        crate::adapter::tests::ends_by_its_nonce(&a, &down, &kind, "unknown op.kind").await;
        crate::adapter::tests::ends_by_its_nonce(&a, &down, &unsigned, "signs no valid_until")
            .await;
        // the signed op decides, never the job's `op_kind`; another network, another op and another contract's text have no reading here
        let renamed = |n| {
            let mut job = kind(n);
            job["op"]["op_kind"] = json!("revoke");
            job
        };
        crate::adapter::tests::ends_by_its_nonce(&a, &down, &renamed, "unknown op.kind").await;
        for (field, v) in [
            ("network", json!("other-1")),
            ("op", json!("revoke")),
            ("contract", json!("no/address")),
        ] {
            let job = of_another(kind(0), field, v);
            crate::adapter::tests::ends_without_a_reading(&a, &job).await;
        }
    }

    /// Row N8: a fee bound to another lane of this node is that lane's to send, not a payload this build cannot read. Control: bound to a
    /// payee that is no lane of it.
    #[tokio::test]
    async fn a_cosmos_fee_bound_to_another_lane_is_readable() {
        let mut a = adapter_rpc(DOWN, &[DOWN]);
        a.lanes.push(Lane {
            index: 1,
            address: lane_c(),
        });
        let (target, call) = ([0x44; 32], b"{\"revoke\":{}}");
        let rf = relay_ref("c-1", &target, call);
        let elsewhere = bech32("wasm", &[0x44; 20]);
        for (payee, readable) in [(lane_c(), true), (elsewhere, false)] {
            let mut p = pay_payload(&rf, &pay_lane(&rf), 0, &router(), &payee, 5);
            p["network"] = json!("c-1");
            let mut op = job("relay_fee", &router(), &p);
            op["extra"] =
                json!({"target": bech32("wasm", &target), "msg": alloy::hex::encode(call)});
            let job = serde_json::from_value(json!({"id": 5, "kind": "signed_op", "op": op}));
            let job: Job = job.unwrap();
            for lane in [0, 1] {
                let why = a.unreadable(&job, lane);
                assert_eq!(why.is_none(), readable, "{payee} {lane}: {why:?}");
            }
        }
    }

    /// submit-lanes.md#expiry-family-read, 5: a refused simulation names no height, and a wrapped call refuses with the same text: put back,
    /// uncounted, under its own name, whatever the payment's own deadline.
    #[tokio::test]
    async fn an_expiry_refusal_without_a_clock_ends_nothing() {
        use crate::guard::{Verdict, EXPIRY_NOT_PAST};
        let mut value = vec![];
        bytes_field(1, b"0", &mut value);
        for (time, dead) in [
            ("2033-05-18T03:33:20Z", false),
            ("2033-05-18T03:33:21Z", true),
        ] {
            let value = B64.encode(&value);
            let url = crate::adapters::stub(move |p, _| {
                let v = match p.contains("abci_query") {
                    false => json!({"node_info": {"network": "c-1"}, "sync_info": {"latest_block_height": "77", "latest_block_time": time}}),
                    true => json!({"response": {"code": 0, "value": value, "height": "77"}}),
                };
                (200, json!({"jsonrpc": "2.0", "id": -1, "result": v}))
            })
            .await;
            let a = adapter_rpc(&url, &["http://r"]);
            let why = "execute wasm contract failed: metaop: expired";
            match crate::adapter::tests::refused_after_a_send(&a, &plain_pay(), why.into()).await {
                Verdict::Hold(e, _) if !dead => {
                    assert!(e.starts_with(EXPIRY_NOT_PAST) && e.contains(why), "{e}")
                }
                Verdict::Dead(e) if dead => assert_eq!(e, why),
                v => panic!("{time}: {v:?}"),
            }
        }
    }
}
