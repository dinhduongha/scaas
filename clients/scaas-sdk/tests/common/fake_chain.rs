// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A fake EVM chain and scaas-node gateway on 127.0.0.1:0 (plan T10; local only), shared by the operation tests: chain 31337,
//! block 0 hash `0x60…`, block `n`'s hash `0x…7000+n`, one timestamp for every block. It answers the reads `scaas-rpc` makes,
//! keeps a lane nonce per contract, logs, receipts and code by address, records every raw transaction and every gateway body,
//! and **enforces EIP-8037 with EIP-7825** at the send: a transaction whose gas limit (regular + state) is above the block gas
//! limit is refused, and so is one whose regular gas is above `tx_cap` (2^24), the regular gas being the call's `regular_of`
//! figure (default: its estimate, all regular) since the fake executes nothing: an independent control of the SDK's own
//! bound (merged-tree review M8, 2026-11-20). Its estimate still answers what the call needs.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[allow(clippy::duplicate_mod)]
#[path = "fake_verifier.rs"]
pub mod fake_verifier;

use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const CHAIN_ID: u64 = 31337;

/// Whether the 32-byte `value` (hex) is in `asked`, requests or a text of them: whole, inside a longer word or call data, or as a
/// storage slot goes out, without its leading zeros. A slot hashed from the value is not seen by it.
pub fn left_in(asked: &str, value: &str) -> bool {
    let digits = value.trim_start_matches("0x").trim_start_matches('0');
    assert!(!digits.is_empty(), "nothing to look for");
    asked.to_lowercase().contains(&digits.to_lowercase())
}

/// A verifier's answer `(status, body)` from its request.
pub type VerdictFn = fn(&Value) -> (u16, Value);

/// How the gateway answers `POST /v1/op`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Gw {
    Queue,
    Refuse,
    /// a 503 on every write route (unreachable: the bytes may or may not have reached it); `GET /v1/gateway` still answers
    Down,
}

pub struct Chain {
    /// the chain id `eth_chainId` answers, [`CHAIN_ID`] by default (plan T40: a chain profile's own)
    pub chain_id: u64,
    pub head: u64,
    pub finalized: u64,
    pub timestamp: u64,
    pub gas: u64,
    pub block_gas_limit: u64,
    /// the priority fee and base fee of `eth_feeHistory`
    pub prio: u64,
    pub base_fee: u64,
    /// lane nonce by contract (lower-case `0x` hex): `mtxNonce` answers it for any `from` and lane
    pub nonces: HashMap<String, u64>,
    /// a router's keyed nonce by contract (G1, CTR-GOV-0033): `mtxNonceFor` answers it for any target, `from` and lane, a map of
    /// its own (review D-1: one number for both views hid a follow that read the wrong one)
    pub nonces_for: HashMap<String, u64>,
    /// the first block whose state holds `nonces` (below it `mtxNonce` answers 0; review T26 B-11)
    pub nonces_from: u64,
    pub code: HashMap<String, String>,
    pub logs: Vec<Value>,
    /// tx id -> status
    pub receipts: HashMap<String, bool>,
    pub sent: Vec<String>,
    pub gw: Gw,
    /// what [`Gw::Refuse`] answers `/v1/op` with
    pub gw_refusal: (u16, Value),
    pub bodies: Vec<String>,
    /// called with each gateway body before the answer (a test's chain logic)
    pub on_body: Option<fn(&mut Chain, &Value)>,
    /// `GET /v1/gateway`'s answer
    pub gw_info: Value,
    /// token metadata by address: `(name, symbol, decimals, chainUid)`
    pub tokens: HashMap<String, (String, String, u8, String)>,
    /// `balanceOfUA` by token and the native balance: the base, plus the number of the block read at (so a read at another
    /// block shows)
    pub balances: HashMap<String, u64>,
    pub native_balance: u64,
    /// the factory's token index (`contractsPage(1, …)`)
    pub index: Vec<String>,
    /// every JSON-RPC request body, as received
    pub requests: Vec<String>,
    /// `eth_call` and `eth_estimateGas` of a contract revert (an unsigned form the contract refuses)
    pub call_revert: bool,
    /// `eth_call` and `eth_estimateGas` fail as the node's own timeout (a transport failure, no revert; review T26 B-6)
    pub sim_down: bool,
    /// the blocks carry no `baseFeePerGas` (a chain without EIP-1559)
    pub no_base_fee: bool,
    /// ERC-5267 `eip712Domain()` by contract: `(name, salt)`, version "1", the fake's chain id, the contract
    pub domains: HashMap<String, (String, String)>,
    /// the gateway route of each body in `bodies`
    pub gw_paths: Vec<String>,
    /// block 0's hash, `hash_of(0)` by default; the chain's `chain_uid` is the word it derives ([`uid_of`], NET-ALL-0022)
    pub genesis: String,
    /// a vector-pinned fixture (chain-uid-derived T6): the fake serves no block 0, and the chain is known by the checkpoint its
    /// endpoint names ([`checkpoints`]); `chain_uid` is then a frozen vector word that no genesis derives
    pub no_block_0: bool,
    /// `eth_call` and `eth_estimateGas` that send a value revert (a non-payable target)
    pub value_reverts: bool,
    /// `kindHome(uint16)` by registry (lower-case `0x` hex): the home it answers for every kind; a registry not listed answers
    /// itself (a generation 1 registering every kind)
    pub kind_home: HashMap<String, String>,
    /// storage words by (contract, slot as `0x` + 64 hex), lower case; an absent word is 0 (plan T15)
    pub storage: HashMap<(String, String), String>,
    /// `eth_call` answers by `(to, calldata prefix)`, read first (plan T13: the registry's views)
    pub answers: Vec<(String, String, String)>,
    /// `eth_call` answers above the finalized block only, read before `answers` (T26 A-10: a read at the head, not the final block)
    pub head_answers: Vec<(String, String, String)>,
    /// `eth_call` answers at `pending` alone, read before the others: what a transaction not mined yet would change
    pub pending_answers: Vec<(String, String, String)>,
    /// `linea_estimateGas`'s answer (T26 B2-1); `None`: the chain's own `gas`, base fee and priority fee
    pub linea: Option<Value>,
    /// `eth_getLogs` answers every log, whatever the filter and the range asked (T26 B2-4)
    pub logs_unfiltered: bool,
    /// `eth_getLogs` filters by address and topics but answers every block (a range ignored; T26 B2-4)
    pub logs_unranged: bool,
    /// `eth_estimateGas` by the call's input (plan T13: a registration's size); `None`: `gas`
    pub gas_of: Option<fn(&str) -> u64>,
    /// the regular gas a transaction's input executes, held to `tx_cap` at the send; `None`: its estimate (`gas_of` / `gas`)
    pub regular_of: Option<fn(&str) -> u64>,
    /// EIP-7825's per-transaction cap of the regular gas (2^24)
    pub tx_cap: u64,
    /// `eth_estimateGas` reverts for the inputs this answers true (plan T13: a registry refusing a call)
    pub estimate_reverts: Option<fn(&str) -> bool>,
    /// a PQZ verifier's answer to `POST /v1/pqz-verdict` (status, body) (plan T16); `None`: 503, unreachable
    pub verdict: Option<(u16, Value)>,
    /// every verdict request body, as received
    pub verdict_bodies: Vec<String>,
    /// a verifier answering from the request (plan T16: a verdict over the statement it was sent); read before `verdict`
    pub verdict_fn: Option<VerdictFn>,
    /// a verifier's answer to `POST /v1/pqz-verify`, from the request; `None`: it serves no such route
    pub verify_fn: Option<VerdictFn>,
    /// a stalled endpoint (user-profiles review C-7, C-8): each JSON-RPC request recorded in `requests`, never answered
    pub stall: bool,
    /// a word that changes between two reads (core-l0 cx F-3): `((contract, slot), n, word)`, the first `n` reads of the word
    /// answer `storage`'s, every later one `word` (lower case, as `storage`)
    pub storage_after: Vec<((String, String), usize, String)>,
    /// how many times each `(contract, slot)` was read by `eth_getStorageAt`
    pub storage_reads: HashMap<(String, String), usize>,
    /// how many `GET /v1/gateway` were answered (core-l0 G-1: a gateway's requests in a trace)
    pub gateway_gets: usize,
    /// what `eth_getTransactionCount` answers for every account (0 by default)
    pub tx_count: u64,
    /// a test's own answer to a JSON-RPC request, asked first: `Some` answers it (`{"result": …}` or `{"error": …}`), `None`
    /// leaves it to the fake (public wraps plan A8: answers that depend on a call's gas, sender and block)
    pub on_rpc: Option<RpcHook>,
    /// `GET /v1/intents/{id}`'s answer (status, body) (zether-pool L4 T18); `None`: 404
    pub intent: Option<(u16, Value)>,
    /// every path of `GET /v1/intents/{id}`, as received
    pub intent_gets: Vec<String>,
}

/// [`Chain::on_rpc`]: the chain and the whole request.
pub type RpcHook = Arc<dyn Fn(&mut Chain, &Value) -> Option<Value> + Send + Sync>;

impl Default for Chain {
    fn default() -> Self {
        Chain {
            chain_id: CHAIN_ID,
            head: 0x20,
            finalized: 0x20,
            timestamp: 1_800_000_000,
            gas: 100_000,
            block_gas_limit: 30_000_000,
            prio: 1,
            base_fee: 7,
            nonces: HashMap::new(),
            nonces_from: 0,
            nonces_for: HashMap::new(),
            code: HashMap::new(),
            logs: vec![],
            receipts: HashMap::new(),
            sent: vec![],
            gw: Gw::Queue,
            gw_refusal: (409, json!({"code": "NONCE_USED", "detail": "dead"})),
            bodies: vec![],
            on_body: None,
            gw_info: json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": "evm:31337", "chain_uid": uid(),
                "family": "evm", "routes": ["ops"]}]}),
            tokens: HashMap::new(),
            balances: HashMap::new(),
            native_balance: 0,
            index: vec![],
            requests: vec![],
            call_revert: false,
            sim_down: false,
            no_base_fee: false,
            domains: HashMap::new(),
            gw_paths: vec![],
            genesis: hash_of(0),
            no_block_0: false,
            value_reverts: false,
            kind_home: HashMap::new(),
            storage: HashMap::new(),
            answers: vec![],
            head_answers: vec![],
            pending_answers: vec![],
            linea: None,
            logs_unfiltered: false,
            logs_unranged: false,
            gas_of: None,
            regular_of: None,
            tx_cap: 1 << 24,
            estimate_reverts: None,
            verdict: None,
            verdict_bodies: vec![],
            verdict_fn: None,
            verify_fn: None,
            stall: false,
            storage_after: vec![],
            storage_reads: HashMap::new(),
            gateway_gets: 0,
            tx_count: 0,
            on_rpc: None,
            intent: None,
            intent_gets: vec![],
        }
    }
}

pub type Fake = Arc<Mutex<Chain>>;

/// The stored `row` of an operation that may land holds what the gateway got in `body`: the job, and each of its proofs,
/// ciphertexts and envelopes in the calldata, those of the message too where it has any. A later copy of the row proves nothing
/// until this held: an earlier one from the store may be stripped already.
pub fn holds_what_was_sent(row: &Value, body: &str) {
    fn long<'a>(at: String, v: &'a Value, out: &mut Vec<(String, &'a str)>) {
        match v {
            // bytes: a number is decimal digits, up to 78 of them
            Value::String(s) if s.len() > 66 && s.starts_with("0x") => out.push((at, s)),
            Value::Array(a) => {
                let all = a.iter().enumerate();
                all.for_each(|(i, v)| long(format!("{at}.{i}"), v, out));
            }
            Value::Object(o) => o
                .iter()
                .for_each(|(k, v)| long(format!("{at}.{k}"), v, out)),
            _ => {}
        }
    }
    let sent: Value = serde_json::from_str(body).unwrap();
    assert!(sent["op"].is_object(), "a job");
    assert!(row["op_json"] == sent["op"], "it may land: the job is kept");
    let calldata = row["calldata"].as_str().unwrap();
    for (what, v) in [("job", &sent["op"]), ("message", &row["message"])] {
        let mut all = vec![];
        long(what.into(), v, &mut all);
        assert!(
            what == "message" || all.iter().any(|(_, s)| s.len() > 1_000),
            "it may land: the job has its proof"
        );
        for (at, s) in all {
            assert!(
                calldata.contains(s.trim_start_matches("0x")),
                "it may land: the calldata has {at}"
            );
        }
    }
}

/// The word block 0 hash `genesis` derives on chain [`CHAIN_ID`] (NET-ALL-0022): a free-word fixture's `chain_uid`.
pub fn uid_of(genesis: &str) -> String {
    let g: [u8; 32] = alloy::hex::decode(genesis.trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap();
    format!(
        "0x{}",
        alloy::hex::encode(scaas_ua::chain_uid(&g, CHAIN_ID))
    )
}

/// The default fake chain's `chain_uid`: the word of [`hash_of`]`(0)`.
pub fn uid() -> String {
    uid_of(&hash_of(0))
}

/// The block a vector-pinned fixture's endpoints name as their checkpoint (the fake's block 1, at its own number).
pub const CHECKPOINT: u64 = 1;

/// Each URL with the checkpoint [`CHECKPOINT`] and its hash, for `Sdk::open_with_checkpoints` (feature `test-fixtures`).
#[allow(dead_code)] // the vector-pinned suites only
pub fn checkpoints(urls: &[&str]) -> std::collections::HashMap<String, (u64, [u8; 32])> {
    let h: [u8; 32] = alloy::hex::decode(hash_of(CHECKPOINT).trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap();
    urls.iter()
        .map(|u| (u.to_string(), (CHECKPOINT, h)))
        .collect()
}

pub fn hash_of(n: u64) -> String {
    if n == 0 {
        format!("0x{}", "60".repeat(32))
    } else {
        format!("0x{:064x}", 0x7000 + n)
    }
}

fn genesis_or(c: &Chain, h: &str) -> Option<u64> {
    if h == c.genesis {
        Some(0)
    } else {
        number_of_hash(h)
    }
}

pub fn number_of_hash(h: &str) -> Option<u64> {
    if h == hash_of(0) {
        return Some(0);
    }
    u64::from_str_radix(h.trim_start_matches("0x"), 16)
        .ok()
        .and_then(|v| v.checked_sub(0x7000))
}

pub fn block(c: &Chain, n: u64) -> Value {
    let z = format!("0x{}", "00".repeat(32));
    let mut b = json!({"timestamp": format!("{:#x}", c.timestamp), "difficulty": "0x0", "extraData": "0x",
        "gasLimit": format!("{:#x}", c.block_gas_limit), "baseFeePerGas": format!("{:#x}", c.base_fee),
        "gasUsed": "0x0", "logsBloom": format!("0x{}", "00".repeat(256)), "miner": format!("0x{}", "00".repeat(20)),
        "mixHash": z, "nonce": "0x0000000000000000", "receiptsRoot": z, "sha3Uncles": z, "size": "0x200", "stateRoot": z,
        "totalDifficulty": "0x0", "transactions": [], "transactionsRoot": z, "uncles": [], "number": format!("{n:#x}"),
        "hash": if n == 0 { c.genesis.clone() } else { hash_of(n) },
        "parentHash": if n == 0 { z.clone() } else if n == 1 { c.genesis.clone() } else { hash_of(n - 1) }});
    if c.no_base_fee {
        b.as_object_mut().unwrap().remove("baseFeePerGas");
    }
    b
}

/// The `n`-th item of an RLP list's payload (`raw` after the type byte), as an unsigned integer.
pub fn rlp_uint_at(raw: &[u8], n: usize) -> u64 {
    let len = |b: &[u8], i: usize| -> (usize, usize) {
        let p = b[i];
        match p {
            0..=0x7f => (i, 1),
            0x80..=0xb7 => (i + 1, (p - 0x80) as usize),
            0xb8..=0xbf => {
                let l = (p - 0xb7) as usize;
                let n = b[i + 1..i + 1 + l]
                    .iter()
                    .fold(0usize, |a, x| a << 8 | *x as usize);
                (i + 1 + l, n)
            }
            0xc0..=0xf7 => (i + 1, (p - 0xc0) as usize),
            _ => {
                let l = (p - 0xf7) as usize;
                let n = b[i + 1..i + 1 + l]
                    .iter()
                    .fold(0usize, |a, x| a << 8 | *x as usize);
                (i + 1 + l, n)
            }
        }
    };
    let (mut i, _) = len(raw, 0);
    for _ in 0..n {
        let (s, l) = len(raw, i);
        i = s + l;
    }
    let (s, l) = len(raw, i);
    if raw[i] <= 0x7f {
        return raw[i] as u64;
    }
    raw[s..s + l].iter().fold(0u64, |a, x| a << 8 | *x as u64)
}

/// The bytes of field `n` of the RLP list `raw` (a string item; one byte below 0x80 is itself).
fn rlp_bytes_at(raw: &[u8], n: usize) -> Vec<u8> {
    let head = |b: &[u8], i: usize| -> (usize, usize) {
        let p = b[i];
        let long = |l: usize| {
            b[i + 1..i + 1 + l]
                .iter()
                .fold(0usize, |a, x| a << 8 | *x as usize)
        };
        match p {
            0..=0x7f => (i, 1),
            0x80..=0xb7 => (i + 1, (p - 0x80) as usize),
            0xb8..=0xbf => (i + 1 + (p - 0xb7) as usize, long((p - 0xb7) as usize)),
            0xc0..=0xf7 => (i + 1, (p - 0xc0) as usize),
            _ => (i + 1 + (p - 0xf7) as usize, long((p - 0xf7) as usize)),
        }
    };
    let (mut i, _) = head(raw, 0);
    for _ in 0..n {
        let (s, l) = head(raw, i);
        i = s + l;
    }
    let (s, l) = head(raw, i);
    raw[s..s + l].to_vec()
}

pub fn keccak_hex(b: &[u8]) -> String {
    format!("0x{}", alloy::hex::encode(scaas_ua::keccak256(b)))
}

/// The verdict request `body` the SDK made of a real operation is the one `tests/data/verdict_requests/<route>-<entry>.json` holds, but for
/// its values: the verifier service decodes those files in its own test (`wire.rs`, `the_sdks_requests_decode`), so a form that moves
/// on either side is red. A file has `body` with its long bytes cut, and `requestId` over what is left (`lean` alone).
/// `SDK_VERDICT_REQUESTS=write` writes it instead.
#[cfg(feature = "pqz")]
pub fn made(route: &str, body: &Value) {
    let mut body = body.clone();
    cut(&mut body);
    let mut row = json!({ "body": body });
    if route == "lean" {
        let id = scaas_ua::facade::pqz_pool::pqz_request_id(&row["body"]).unwrap();
        row["requestId"] = format!("0x{}", alloy::hex::encode(id)).into();
    }
    let entry = body["op"]["entry"].as_str().unwrap();
    held(&format!("verdict_requests/{route}-{entry}"), &row);
}

/// The job `op` the SDK posted at `POST /v1/op`, its verdict with it, is the one `tests/data/gateway_ops/<entry>.json` holds but for its
/// values, as [`made`]: `scaas-node` reads those files as its gateway does (`the_sdks_ops_are_read`) and builds the `calldata` beside
/// each. `sent`: the operation's own calldata, for an entry with no envelope; a file's is of its `op`, its long bytes cut, and an
/// enveloped entry's has no verdict, which the node puts in itself.
#[cfg(feature = "pqz")]
pub fn posted(op: &Value, sent: Option<&str>) {
    use scaas_ua::wallet::entries::{entry, unsigned_entry, unsigned_rows};
    let name = op["entry"].as_str().unwrap();
    let call = |op: &Value| {
        let token = alloy::hex::decode(op["token"].as_str().unwrap()).unwrap();
        let (token, args) = (token.try_into().unwrap(), &op["args"]);
        let Some(envelope) = op["envelope"].as_object() else {
            let mut rows = unsigned_rows().into_iter();
            let row = rows.find(|r| (r.kind, r.entry) == ("pqz", name)).unwrap();
            return unsigned_entry(row.name, &token, args).unwrap();
        };
        let mut message = args.clone();
        let of = message.as_object_mut().unwrap();
        let auth = of.remove("pqzAuth").unwrap();
        for k in ["pqz_verdict", "pqz_fee"] {
            of.remove(k).unwrap_or_else(|| panic!("{name}: no {k}"));
        }
        of.extend(envelope.clone());
        let z = format!("0x{:064x}", 0);
        let none = json!({"pqzVerdict": {"token": format!("0x{:040x}", 0), "chainId": "0", "proofSystemId": z, "statementHash": z,
            "proofHash": z, "pqzVerifierEpoch": "0", "validUntil": "0"},
            "sig": {"keyData": "0x", "signature": "0x", "members": []}});
        let extra = json!({"pqzAuth": auth, "pqzVerdict": none});
        let of = op["struct"].as_str().unwrap();
        entry(of, "pqz", &token, &message, &extra, &op["auth"]).unwrap()
    };
    let hex = |b: Vec<u8>| format!("0x{}", alloy::hex::encode(b));
    assert_eq!(sent.is_none(), op["envelope"].is_object(), "{name}");
    if let Some(sent) = sent {
        assert_eq!(
            hex(call(op).calldata),
            sent,
            "{name}: what is signed and sent"
        );
    }
    let mut op = op.clone();
    cut(&mut op);
    let row = json!({"calldata": hex(call(&op).calldata), "op": op});
    held(&format!("gateway_ops/{name}"), &row);
}

/// The long bytes of `v` cut to 5, no width of a fixed type.
#[cfg(feature = "pqz")]
fn cut(v: &mut Value) {
    match v {
        Value::Object(o) => o.values_mut().for_each(cut),
        Value::Array(a) => a.iter_mut().for_each(cut),
        Value::String(s) if s.starts_with("0x") && s.len() > 2 + 64 => s.truncate(12),
        _ => {}
    }
}

/// `row` has the form of the file `tests/data/<name>.json`, or is written there.
#[cfg(feature = "pqz")]
fn held(name: &str, row: &Value) {
    let name = format!("tests/data/{name}.json");
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(&name);
    if std::env::var("SDK_VERDICT_REQUESTS").is_ok_and(|v| v == "write") {
        let text = serde_json::to_string_pretty(row).unwrap() + "\n";
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        return;
    }
    let held = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{name}: {e}"));
    let held: Value = serde_json::from_str(&held).unwrap();
    assert!(
        fake_verifier::same_form(row, &held),
        "{name} is not what the SDK makes: {row}"
    );
}

/// An ABI-encoded `string` return value.
pub fn abi_string(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = format!("{:064x}{:064x}{}", 32, b.len(), alloy::hex::encode(b));
    while (out.len() / 2) % 32 != 0 {
        out.push_str("00");
    }
    format!("0x{out}")
}

/// ERC-5267's answer: `(bytes1 0x0f, name, "1", chainId, contract, salt, uint256[] [])`.
pub fn eip712_domain(name: &str, contract: &str, salt: &str) -> String {
    let s = |t: &str| {
        let mut h = format!("{:064x}{}", t.len(), alloy::hex::encode(t));
        while (h.len() / 2) % 32 != 0 {
            h.push_str("00");
        }
        h
    };
    let (n, v) = (s(name), s("1"));
    let off_v = 7 * 32 + n.len() / 2;
    let off_e = off_v + v.len() / 2;
    format!(
        "0x0f{}{:064x}{:064x}{:064x}{:0>64}{}{:064x}{n}{v}{:064x}",
        "00".repeat(31),
        7 * 32,
        off_v,
        CHAIN_ID,
        contract.trim_start_matches("0x"),
        salt.trim_start_matches("0x"),
        off_e,
        0
    )
}

fn rpc(c: &mut Chain, r: &Value) -> Value {
    if let Some(h) = c.on_rpc.clone() {
        if let Some(mut v) = h(c, r) {
            v["jsonrpc"] = json!("2.0");
            v["id"] = r["id"].clone();
            return v;
        }
    }
    let p = &r["params"];
    let ok = |v: Value| json!({"jsonrpc": "2.0", "id": r["id"], "result": v});
    let err =
        |m: &str| json!({"jsonrpc": "2.0", "id": r["id"], "error": {"code": -32000, "message": m}});
    let named = |c: &Chain, t: &Value| -> u64 {
        match t.as_str().unwrap_or("latest") {
            "latest" | "pending" => c.head,
            "finalized" | "safe" => c.finalized,
            "earliest" => 0,
            h => u64::from_str_radix(h.trim_start_matches("0x"), 16).unwrap(),
        }
    };
    let sends_value = p[0]["value"].as_str().is_some_and(|v| v != "0x0");
    match r["method"].as_str().unwrap_or_default() {
        "eth_call" | "eth_estimateGas" if c.sim_down => {
            err("eth_call request was canceled due to enabled timeout.")
        }
        "eth_call" | "eth_estimateGas" if c.value_reverts && sends_value => {
            err("execution reverted")
        }
        "linea_estimateGas" => ok(c.linea.clone().unwrap_or_else(|| {
            json!({"gasLimit": format!("{:#x}", c.gas), "baseFeePerGas": format!("{:#x}", c.base_fee),
                "priorityFeePerGas": format!("{:#x}", c.prio)})
        })),
        "eth_chainId" => ok(json!(format!("{:#x}", c.chain_id))),
        "eth_blockNumber" => ok(json!(format!("{:#x}", c.head))),
        "eth_getBlockByNumber" => {
            let n = named(c, &p[0]);
            ok(if n <= c.head && !(n == 0 && c.no_block_0) {
                block(c, n)
            } else {
                Value::Null
            })
        }
        "eth_getBlockByHash" => {
            ok(genesis_or(c, p[0].as_str().unwrap_or_default())
                .map_or(Value::Null, |n| block(c, n)))
        }
        "eth_call" => {
            let to = p[0]["to"].as_str().unwrap_or_default().to_ascii_lowercase();
            let data = p[0]["input"]
                .as_str()
                .or(p[0]["data"].as_str())
                .unwrap_or_default();
            let sel = |s: &str| keccak_hex(s.as_bytes())[..10].to_string();
            let at = match &p[1] {
                Value::Object(o) => o
                    .get("blockHash")
                    .and_then(Value::as_str)
                    .and_then(|h| genesis_or(c, h))
                    .unwrap_or(c.head),
                t => named(c, t),
            };
            let meta = c.tokens.get(&to).cloned();
            let head = if at > c.finalized {
                &c.head_answers[..]
            } else {
                &[]
            };
            let pending = c.pending_answers.iter().filter(|_| p[1] == "pending");
            if let Some((_, _, out)) = pending
                .chain(head)
                .chain(&c.answers)
                .find(|(t, d, _)| *t == to && data.starts_with(d.as_str()))
            {
                ok(json!(out))
            } else if data.starts_with(&sel("mtxNonce(bytes32,uint256)"))
                || data.starts_with(&sel("mtxNonce(address,uint256)"))
                || data.starts_with(&sel("mtxNonceFor(address,bytes32,uint256)"))
            {
                let map = if data.starts_with(&sel("mtxNonceFor(address,bytes32,uint256)")) {
                    &c.nonces_for
                } else {
                    &c.nonces
                };
                let n = if at >= c.nonces_from {
                    map.get(&to).copied().unwrap_or(0)
                } else {
                    0
                };
                ok(json!(format!("0x{n:064x}")))
            } else if let (Some((name, salt)), true) =
                (c.domains.get(&to), data == sel("eip712Domain()"))
            {
                ok(json!(eip712_domain(name, &to, salt)))
            } else if !c.call_revert && data == sel("generation()") {
                // the line (F2): a registry not answered otherwise is a generation 1
                ok(json!(format!("0x{:064x}", 1)))
            } else if !c.call_revert && data == sel("predecessor()") {
                ok(json!(format!("0x{:064x}", 0)))
            } else if !c.call_revert && data == sel("registry()") {
                // a contract not answered otherwise serves the registry the test names a UA's holder on, the chain's one
                let of = sel("holderOf(bytes32)");
                let named = c.answers.iter().find(|a| a.1.starts_with(&of));
                let r = named.map_or(REGISTRY, |a| a.0.as_str());
                ok(json!(format!("0x{:0>64}", &r[2..])))
            } else if !c.call_revert && data.starts_with(&sel("holderOf(bytes32)")) {
                // a generation 1 holds what it is asked about, a p256 UA (a kind that signs) with no PQZ home: read as its own records
                // say
                ok(json!(format!(
                    "0x{:0>64}{:064x}{:064x}",
                    to.trim_start_matches("0x"),
                    0x0101,
                    0
                )))
            } else if !c.call_revert && data.starts_with(&sel("keyOwner(bytes32)")) {
                // no key of the line proven yet
                ok(json!(format!("0x{:064x}", 0)))
            } else if data.starts_with(&sel("kindHome(uint16)")) {
                let home = c.kind_home.get(&to).unwrap_or(&to);
                ok(json!(format!("0x{:0>64}", home.trim_start_matches("0x"))))
            } else if data.starts_with(&sel("balanceOfUA(bytes32)")) {
                ok(json!(format!(
                    "0x{:064x}",
                    c.balances.get(&to).copied().unwrap_or(0) + at
                )))
            } else if let (Some((name, symbol, decimals, uid)), true) = (meta, data.len() == 10) {
                if data == sel("name()") {
                    ok(json!(abi_string(&name)))
                } else if data == sel("symbol()") {
                    ok(json!(abi_string(&symbol)))
                } else if data == sel("decimals()") {
                    ok(json!(format!("0x{decimals:064x}")))
                } else if data == sel("chainUid()") {
                    ok(json!(uid))
                } else {
                    err("execution reverted")
                }
            } else if data.starts_with(&sel("contractsPage(uint16,uint256,uint256)")) {
                let from = usize::from_str_radix(&data[74..138], 16).unwrap();
                let page: Vec<&String> = c.index.iter().skip(from).take(100).collect();
                let mut out = format!("{:064x}{:064x}{:064x}", 0x40, c.index.len(), page.len());
                for a in page {
                    out.push_str(&format!("{:0>64}", a.trim_start_matches("0x")));
                    out.push_str(&format!(
                        "{:064x}{:064x}{:064x}{:064x}{:064x}{:064x}",
                        0, 1, 1, 1, 1, 1
                    ));
                }
                ok(json!(format!("0x{out}")))
            } else if c.call_revert {
                err("execution reverted")
            } else {
                ok(json!("0x"))
            }
        }
        "eth_estimateGas" if c.call_revert => err("execution reverted"),
        "eth_estimateGas"
            if c.estimate_reverts.is_some_and(|f| {
                f(p[0]["input"]
                    .as_str()
                    .or(p[0]["data"].as_str())
                    .unwrap_or_default())
            }) =>
        {
            err("execution reverted")
        }
        "eth_estimateGas" => {
            let input = p[0]["input"]
                .as_str()
                .or(p[0]["data"].as_str())
                .unwrap_or_default();
            ok(json!(format!(
                "{:#x}",
                c.gas_of.map_or(c.gas, |f| f(input))
            )))
        }
        "eth_getCode" => ok(json!(c
            .code
            .get(&p[0].as_str().unwrap_or_default().to_ascii_lowercase())
            .cloned()
            .unwrap_or("0x".into()))),
        "eth_getStorageAt" => {
            let who = p[0].as_str().unwrap_or_default().to_ascii_lowercase();
            let slot = format!(
                "0x{:0>64}",
                p[1].as_str()
                    .unwrap_or_default()
                    .trim_start_matches("0x")
                    .to_ascii_lowercase()
            );
            let key = (who, slot);
            let n = c.storage_reads.entry(key.clone()).or_default();
            *n += 1;
            let n = *n;
            let after = c
                .storage_after
                .iter()
                .find(|(k, m, _)| *k == key && n > *m)
                .map(|(_, _, w)| w.clone());
            ok(json!(after.unwrap_or_else(|| c
                .storage
                .get(&key)
                .cloned()
                .unwrap_or_else(|| format!("0x{}", "00".repeat(32))))))
        }
        "eth_getTransactionCount" => ok(json!(format!("{:#x}", c.tx_count))),
        "eth_getBalance" => {
            let at = match &p[1] {
                Value::Object(o) => o
                    .get("blockHash")
                    .and_then(Value::as_str)
                    .and_then(|h| genesis_or(c, h))
                    .unwrap_or(c.head),
                t => named(c, t),
            };
            ok(json!(format!("{:#x}", c.native_balance + at)))
        }
        "eth_feeHistory" => ok(
            json!({"oldestBlock": "0x1", "baseFeePerGas": [format!("{:#x}", c.base_fee), format!("{:#x}", c.base_fee)],
            "gasUsedRatio": [0.5], "reward": [[format!("{:#x}", c.prio)]]}),
        ),
        "eth_maxPriorityFeePerGas" => ok(json!(format!("{:#x}", c.prio))),
        "eth_gasPrice" => ok(json!(format!("{:#x}", c.base_fee + c.prio))),
        "eth_sendRawTransaction" => {
            let hex_raw = p[0].as_str().unwrap_or_default().to_string();
            let raw = alloy::hex::decode(hex_raw.trim_start_matches("0x")).unwrap();
            // type 2: [chainId, nonce, maxPrio, maxFee, gasLimit, …]
            if raw.first() == Some(&2) && rlp_uint_at(&raw[1..], 4) > c.block_gas_limit {
                return err("transaction gas limit exceeds the block gas limit");
            }
            // type 2's data is field 7: its regular gas held to the cap (EIP-7825 under EIP-8037)
            if raw.first() == Some(&2) {
                let input = format!("0x{}", alloy::hex::encode(rlp_bytes_at(&raw[1..], 7)));
                let regular = c
                    .regular_of
                    .map_or_else(|| c.gas_of.map_or(c.gas, |f| f(&input)), |f| f(&input));
                if regular > c.tx_cap {
                    return err("transaction regular gas above the per-transaction cap");
                }
            }
            c.sent.push(hex_raw);
            ok(json!(keccak_hex(&raw)))
        }
        "eth_getLogs" => {
            let f = &p[0];
            let (lo, hi) = (named(c, &f["fromBlock"]), named(c, &f["toBlock"]));
            let addr: Option<Vec<Value>> = match &f["address"] {
                Value::String(a) => Some(vec![json!(a.to_ascii_lowercase())]),
                Value::Array(a) => Some(
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|a| json!(a.to_ascii_lowercase()))
                        .collect(),
                ),
                _ => None,
            };
            let ts: Vec<Option<String>> = (0..4)
                .map(|i| {
                    f["topics"][i]
                        .as_str()
                        .or(f["topics"][i][0].as_str())
                        .map(str::to_string)
                })
                .collect();
            let logs: Vec<Value> = c
                .logs
                .iter()
                .filter(|l| {
                    let n = named(c, &l["blockNumber"]);
                    c.logs_unfiltered
                        || (c.logs_unranged || n >= lo && n <= hi)
                            && addr.as_ref().is_none_or(|a| a.contains(&l["address"]))
                        && ts
                            .iter()
                            .enumerate()
                            .all(|(i, t)| t.as_ref().is_none_or(|t| l["topics"][i] == json!(t)))
                })
                .cloned()
                .collect();
            ok(json!(logs))
        }
        "eth_getTransactionReceipt" => {
            let id = p[0].as_str().unwrap_or_default().to_string();
            ok(c.receipts.get(&id).map_or(Value::Null, |s| {
                let n = c.finalized;
                json!({"transactionHash": id, "transactionIndex": "0x0", "blockHash": hash_of(n), "blockNumber": format!("{n:#x}"),
                    "from": format!("0x{}", "11".repeat(20)), "to": format!("0x{}", "22".repeat(20)), "cumulativeGasUsed": "0x5208",
                    "gasUsed": "0x5208", "contractAddress": null, "logs": [], "logsBloom": format!("0x{}", "00".repeat(256)),
                    "type": "0x2", "status": if *s { "0x1" } else { "0x0" }, "effectiveGasPrice": "0x8"})
            }))
        }
        "eth_getTransactionByHash" => ok(Value::Null),
        _ => err("no such method"),
    }
}

/// The executed event of `contract` for `digest` in block `n`: `UAMetaTransactionExecuted` (`account` false) or
/// `MetaTransactionExecuted`.
pub fn executed_log(contract: &str, digest: &str, n: u64, account: bool) -> Value {
    let sig = if account {
        "MetaTransactionExecuted(address,address,uint256,uint256,bytes32,address,uint256)"
    } else {
        "UAMetaTransactionExecuted(bytes32,address,uint256,uint256,bytes32,address,uint256)"
    };
    let z = "00".repeat(32);
    json!({"address": contract.to_ascii_lowercase(), "topics": [keccak_hex(sig.as_bytes()), format!("0x{z}"), format!("0x{z}"), format!("0x{z}")],
        "data": format!("0x{z}{}{z}{z}", digest.trim_start_matches("0x")), "blockNumber": format!("{n:#x}"), "blockHash": hash_of(n),
        "transactionHash": format!("0x{}", "ab".repeat(32)), "transactionIndex": "0x0", "logIndex": "0x0", "removed": false})
}

/// The entries both confidential families name (docs/node/ops.md "shared pool entries", and the taxed payment).
const SHARED: [&str; 7] = [
    "mtxConfidentialPayWithTax",
    "mtxPoolDepositHidden",
    "mtxPoolDepositPublic",
    "mtxPoolPayWithTax",
    "mtxPoolRagequit",
    "mtxPoolWithdraw",
    "mtxPoolWithdrawHidden",
];

/// Whether the node refuses the job `ENTRY_AMBIGUOUS` (docs/node/job-api.md): a shared entry without `contract`.
fn ambiguous(body: &str) -> bool {
    let v: Value = serde_json::from_str(body).unwrap_or_default();
    v["op"]["contract"].is_null()
        && v["op"]["entry"]
            .as_str()
            .is_some_and(|e| SHARED.contains(&e))
}

/// Serves `c` on 127.0.0.1:0: JSON-RPC on `/`, the gateway on `/v1/op`. Returns the base URL.
pub async fn serve(c: Fake) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            // an answer goes out in two writes: held back, each request would wait for the client's delayed ACK (40 ms)
            s.set_nodelay(true).unwrap();
            let c = c.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                        let mut chunk = [0u8; 8192];
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let len: usize = head
                        .to_ascii_lowercase()
                        .lines()
                        .find_map(|l| {
                            l.strip_prefix("content-length:")
                                .map(|v| v.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    while buf.len() < end + 4 + len {
                        let mut chunk = [0u8; 8192];
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let body = buf[end + 4..end + 4 + len].to_vec();
                    buf.drain(..end + 4 + len);
                    // no caller of a node: a program of the machine that looks at every port that opens (an editor does)
                    if body.is_empty() && !path.contains("/v1/") {
                        return;
                    }
                    if !path.contains("/v1/") && c.lock().unwrap().stall {
                        c.lock()
                            .unwrap()
                            .requests
                            .push(String::from_utf8_lossy(&body).to_string());
                        std::future::pending::<()>().await;
                    }
                    let (status, out) = {
                        let mut c = c.lock().unwrap();
                        if path.ends_with("/v1/gateway") {
                            c.gateway_gets += 1;
                            (200, c.gw_info.clone())
                        } else if path.contains("/v1/intents/") {
                            c.intent_gets.push(path.clone());
                            c.intent
                                .clone()
                                .unwrap_or((404, json!({"code": "NOT_FOUND"})))
                        } else if path.ends_with("/v1/pqz-verdict") {
                            c.verdict_bodies
                                .push(String::from_utf8_lossy(&body).to_string());
                            let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                            // VWF-0008: only a request row's form is answered
                            match (
                                fake_verifier::refusal(fake_verifier::VERDICT, &v),
                                c.verdict_fn,
                            ) {
                                (Some(no), _) => no,
                                (None, Some(f)) => f(&v),
                                (None, None) => c
                                    .verdict
                                    .clone()
                                    .unwrap_or_else(|| fake_verifier::error("BUSY")),
                            }
                        } else if path.ends_with("/v1/pqz-verify") {
                            let text = String::from_utf8_lossy(&body).to_string();
                            let r = serde_json::from_str(&text).unwrap();
                            c.requests.push(text);
                            // VWF-0008: only a request row's form is answered
                            match (fake_verifier::lean_refusal(&r), c.verify_fn) {
                                (Some(no), _) => no,
                                (None, Some(f)) => f(&r),
                                (None, None) => fake_verifier::lean_error("BUSY"),
                            }
                        } else if path.contains("/v1/dex/") {
                            // the DEX venue's routes (plan T17): every body and path recorded; a place answers its state, a
                            // read its route, a refusing gateway the venue's `DEX_NOT_LISTED`
                            c.bodies.push(String::from_utf8_lossy(&body).to_string());
                            c.gw_paths.push(path.clone());
                            match c.gw {
                                Gw::Refuse => {
                                    (422, json!({"code": "DEX_NOT_LISTED", "detail": "dex"}))
                                }
                                Gw::Down => (503, json!({"error": "BUSY"})),
                                Gw::Queue if body.is_empty() => (200, json!({"route": path})),
                                Gw::Queue => (201, json!({"status": "resting", "fills": []})),
                            }
                        } else if path.ends_with("/v1/op") || path.ends_with("/v1/ua-metatx") {
                            let text = String::from_utf8_lossy(&body).to_string();
                            c.bodies.push(text.clone());
                            c.gw_paths.push(path.clone());
                            if let (Some(f), Ok(v)) =
                                (c.on_body, serde_json::from_str::<Value>(&text))
                            {
                                f(&mut c, &v);
                            }
                            match c.gw {
                                _ if ambiguous(&text) => (
                                    422,
                                    json!({"code": "ENTRY_AMBIGUOUS", "detail": "op.contract"}),
                                ),
                                Gw::Queue => (202, json!({"status": "queued", "intent_id": "i1"})),
                                Gw::Down => (503, json!({"error": "BUSY"})),
                                Gw::Refuse => c.gw_refusal.clone(),
                            }
                        } else {
                            c.requests.push(String::from_utf8_lossy(&body).to_string());
                            let req: Value = serde_json::from_slice(&body).unwrap();
                            (
                                200,
                                match &req {
                                    Value::Array(a) => {
                                        Value::Array(a.iter().map(|r| rpc(&mut c, r)).collect())
                                    }
                                    r => rpc(&mut c, r),
                                },
                            )
                        }
                    };
                    let body = serde_json::to_vec(&out).unwrap();
                    let resp = format!("HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n", body.len());
                    if s.write_all(resp.as_bytes()).await.is_err()
                        || s.write_all(&body).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    url
}

/// The verifiers of the P-256 kinds that `registry` names, both on the precompile or both on Solidity.
#[allow(dead_code)] // the quotes' suites only
pub fn p256_by_precompile(c: &Fake, registry: &str, on: bool) {
    let sel = |s: &str| keccak_hex(s.as_bytes())[..10].to_string();
    let mut c = c.lock().unwrap();
    for kind in [0x0100u16, 0x0101] {
        let v = format!("0x{:040x}", 0xe000 + u32::from(kind));
        let of = format!("{}{kind:064x}", sel("verifierOf(uint16)"));
        let to = format!("0x{:0>64}", &v[2..]);
        c.answers.push((registry.into(), of, to));
        let on = format!("0x{:064x}", u8::from(on));
        c.answers.push((v, sel("PRECOMPILE()"), on));
    }
}

/// The registry a contract's env names where no test names one.
const REGISTRY: &str = "0x5ca00000000000000000000000000000000000f1";

/// `contract`'s env names the generation `serves` of `line` (oldest first), and the generation `held` holds `ua` (1 the first), a UA of `kind`:
/// each registry answers for its own generation and the ones before it.
#[allow(dead_code)] // the receiver checks' suites only
pub fn serves(
    c: &Fake,
    line: &[&str],
    (contract, serves): (&str, usize),
    (ua, held, kind): (&str, usize, u16),
) {
    let sel = |s: &str| keccak_hex(s.as_bytes())[..10].to_owned();
    let word = |a: &str| format!("0x{:0>64}", a.trim_start_matches("0x").to_ascii_lowercase());
    let asked = format!("{}{}", sel("holderOf(bytes32)"), &ua[2..]);
    let mut rows = vec![(contract, sel("registry()"), word(line[serves - 1]))];
    for (i, r) in line.iter().enumerate() {
        let before = i.checked_sub(1).map_or("0x0", |b| line[b]);
        rows.push((r, sel("generation()"), format!("0x{:064x}", i + 1)));
        rows.push((r, sel("predecessor()"), word(before)));
        let (holder, kind) = match i + 1 >= held {
            true => (line[held - 1], kind),
            false => ("0x0", 0),
        };
        rows.push((
            r,
            asked.clone(),
            format!("{}{kind:064x}{:064x}", word(holder), 0),
        ));
    }
    let mut c = c.lock().unwrap();
    for (at, data, row) in rows {
        let at = at.to_ascii_lowercase();
        c.answers.retain(|(a, d, _)| (a, d) != (&at, &data));
        c.answers.insert(0, (at, data, row));
    }
}

/// `registry`'s line holds `ua` (`0x` hex) as a UA of `kind`, or holds no such UA.
pub fn holds(c: &Fake, registry: &str, ua: &str, kind: Option<u16>) {
    let registry = registry.to_ascii_lowercase();
    let data = format!("{}{}", &keccak_hex(b"holderOf(bytes32)")[..10], &ua[2..]);
    let holder = kind.map_or("", |_| &registry[2..]);
    let row = format!("0x{holder:0>64}{:064x}{:064x}", kind.unwrap_or(0), 0);
    let mut c = c.lock().unwrap();
    c.answers.retain(|(_, d, _)| *d != data);
    c.answers.insert(0, (registry, data, row));
}

/// How often `ua`'s holder was asked for.
pub fn holder_reads(c: &Fake, ua: &str) -> usize {
    let data = format!("{}{}", &keccak_hex(b"holderOf(bytes32)")[..10], &ua[2..]);
    let c = c.lock().unwrap();
    c.requests.iter().map(|r| r.matches(&data).count()).sum()
}

/// `to` answers as `from` does now: its words, views, code, nonce and domain, and each word of `slots` (one of `from`'s, one of
/// `to`'s) at that contract: a second token.
#[allow(dead_code)] // the taxed payments' suites only
pub fn twin(c: &Fake, from: &str, to: &str, (at, slots): (&str, [String; 2])) {
    let mut c = c.lock().unwrap();
    let words: Vec<_> = c.storage.iter().filter(|(k, _)| k.0 == from).collect();
    let words = words
        .into_iter()
        .map(|(k, v)| ((to.into(), k.1.clone()), v.clone()));
    let words: Vec<_> = words.collect();
    c.storage.extend(words);
    let [one, two] = slots;
    if let Some(v) = c.storage.get(&(at.into(), one)).cloned() {
        c.storage.insert((at.into(), two), v);
    }
    let views: Vec<_> = c.answers.iter().filter(|a| a.0 == from).cloned().collect();
    c.answers
        .extend(views.into_iter().map(|(_, d, r)| (to.into(), d, r)));
    if let Some(v) = c.code.get(from).cloned() {
        c.code.insert(to.into(), v);
    }
    if let Some(v) = c.nonces.get(from).copied() {
        c.nonces.insert(to.into(), v);
    }
    if let Some(v) = c.domains.get(from).cloned() {
        c.domains.insert(to.into(), v);
    }
}

/// Makes `c` another chain, its contracts, domains and gateway that one's: its `chain_uid`.
#[allow(dead_code)] // the taxed payments' suites only
pub fn elsewhere(c: &Fake) -> String {
    let mut c = c.lock().unwrap();
    c.genesis = format!("0x{}", "77".repeat(32));
    let (was, now) = (uid(), uid_of(&c.genesis));
    for code in c.code.values_mut() {
        *code = code.replace(&was[2..], &now[2..]);
    }
    for d in c.domains.values_mut() {
        d.1 = now.clone();
    }
    let gw = c.gw_info.to_string().replace(&was, &now);
    c.gw_info = serde_json::from_str(&gw).unwrap();
    now
}

pub fn fake() -> Fake {
    Arc::new(Mutex::new(Chain::default()))
}
