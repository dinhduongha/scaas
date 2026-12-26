//! Aptos (S11; thiết kế `docs/history/specs/2026-10-04-net-aptos.md` §6). Job `signed_op` mang BCS của
//! `scaas::meta::MetaOp` (309 byte) + blob chữ ký `sig64 ‖ envelope` (phong bì signMessage của ví, hoặc assertion
//! WebAuthn) + khoá công khai. Lane = tài khoản ed25519 `m/44'/637'/{i}'/0'/0'` của relayer: gửi sequence-number tx,
//! một tx bay mỗi lane, tự trả phí (RS11-6). `RawTransaction` BCS dựng TẠI ĐÂY, không crate `aptos-sdk` (RS11-7);
//! hash tx tính trước khi gửi. Event đọc qua Aptos Indexer API (GraphQL) làm GỢI Ý tx của package, nội dung và tính
//! thành công đọc lại từ fullnode REST (owner OQ2; RS11-9).

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};

use crate::adapter::{
    signed_op, Built, Cause, ChainAdapter, Expiry, Family, Head, Lane, Rejected, Signed, TxStatus,
    Unused,
};
use crate::adapters::evm::{building, BUILDING};
use crate::chain::SimError;
use crate::config::ChainCfg;
use crate::external_pull::Job;
use crate::signer::{LocalSigner, Signer};
use scaas_rpc::family::FamilyError;

pub type Addr = [u8; 32];

const DOMAIN: &[u8] = b"scaas.metaop.v1";
const OP_PAY: u8 = 0;
/// A REST answer: its status, its JSON, and the ledger version and time (microseconds) it names.
type Answer = (u16, Value, Option<(u64, u64)>);
/// The ledger version and time (seconds) a view's answer names.
type At = Option<(u64, u64)>;
const DEFAULT_TTL: u64 = 600;
/// How long after its expiration a refused send's bytes are remembered.
const REFUSED_KEPT_S: u64 = 86_400;
/// How long past its deadline a lane is kept (`meta.move`); then anyone may prune it.
const PRUNE_DELAY_S: u64 = 2_592_000;
const DEFAULT_MAX_GAS: u64 = 200_000;
/// `params.max_gas_unit_price`'s default (octas per gas unit; mainnet's minimum is 100): the most a lane pays per gas unit,
/// whatever an endpoint quotes (CLI-RPC-0005, scaas-rpc T24.4).
const DEFAULT_MAX_GAS_PRICE: u64 = 10_000;
const PROCESSOR: &str = "user_transaction_processor";
const BCS_SIGNED_TX: &str = "application/x.aptos.signed_transaction+bcs";
/// Lỗi validation (trước khi chạy): gửi lại cùng bytes không bao giờ qua ⇒ `Rejected` (RS11-8, spec §6.4).
const REJECTED_CODES: &[&str] = &[
    "SEQUENCE_NUMBER_TOO_OLD",
    "SEQUENCE_NUMBER_TOO_NEW",
    "INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE",
    "TRANSACTION_EXPIRED",
    "INVALID_SIGNATURE",
    "INVALID_AUTH_KEY",
    "SENDING_ACCOUNT_DOES_NOT_EXIST",
    "GAS_UNIT_PRICE_BELOW_MIN_BOUND",
    "GAS_UNIT_PRICE_ABOVE_MAX_BOUND",
    "MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS",
    "MAX_GAS_UNITS_EXCEEDS_MAX_GAS_UNITS_BOUND",
    "EXCEEDED_MAX_TRANSACTION_SIZE",
    "BAD_CHAIN_ID",
];

pub fn sha3(b: &[u8]) -> [u8; 32] {
    Sha3_256::digest(b).into()
}

// ------------------------------------------------------------------ BCS

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .i
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or_else(|| anyhow!("truncated"))?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn vec(&mut self) -> Result<Vec<u8>> {
        let n = self.uleb()?;
        Ok(self.take(n)?.to_vec())
    }
    /// ULEB128 chuẩn (BCS): ≤ 4 byte cho độ dài, không byte thừa.
    fn uleb(&mut self) -> Result<usize> {
        let (mut n, mut shift) = (0usize, 0u32);
        loop {
            let b = self.u8()?;
            if shift > 21 {
                bail!("uleb128 too long");
            }
            n |= ((b & 0x7f) as usize) << shift;
            if b & 0x80 == 0 {
                if b == 0 && shift > 0 {
                    bail!("non-canonical uleb128");
                }
                break;
            }
            shift += 7;
        }
        Ok(n)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into()?))
    }
    fn u128(&mut self) -> Result<u128> {
        Ok(u128::from_le_bytes(self.take(16)?.try_into()?))
    }
    fn addr(&mut self) -> Result<Addr> {
        Ok(self.take(32)?.try_into()?)
    }
}

fn uleb(out: &mut Vec<u8>, mut n: usize) {
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn vec(out: &mut Vec<u8>, b: &[u8]) {
    uleb(out, b.len());
    out.extend_from_slice(b);
}

/// `0x…` ≤ 64 hex (AIP-40 dạng ngắn được đệm) ⇒ 32 byte.
pub fn parse_addr(s: &str) -> Result<Addr> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.is_empty() || h.len() > 64 {
        bail!("bad Aptos address {s}");
    }
    let mut a = [0u8; 32];
    alloy::hex::decode_to_slice(format!("{h:0>64}"), &mut a)
        .with_context(|| format!("bad Aptos address {s}"))?;
    Ok(a)
}

pub fn addr_hex(a: &[u8]) -> String {
    format!("0x{}", alloy::hex::encode(a))
}

// ------------------------------------------------------------------ payload (spec §4.1)

/// `scaas::meta::MetaOp` (BCS). `domain` cố định nên không lưu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaOp {
    pub chain_id: u8,
    pub contract: Addr,
    pub asset: Addr,
    pub op: u8,
    pub from: Addr,
    pub to: Addr,
    pub amount: u128,
    pub pay_ref: Vec<u8>,
    pub lane: Vec<u8>,
    pub nonce: u64,
    pub valid_until: u64,
    pub relayer: Addr,
    pub extra: Vec<u8>,
}

impl MetaOp {
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader { b, i: 0 };
        if r.vec()? != DOMAIN {
            bail!("not a scaas.metaop.v1 payload");
        }
        let op = Self {
            chain_id: r.u8()?,
            contract: r.addr()?,
            asset: r.addr()?,
            op: r.u8()?,
            from: r.addr()?,
            to: r.addr()?,
            amount: r.u128()?,
            pay_ref: r.vec()?,
            lane: r.vec()?,
            nonce: r.u64()?,
            valid_until: r.u64()?,
            relayer: r.addr()?,
            extra: r.vec()?,
        };
        if r.i != b.len() {
            bail!("trailing bytes");
        }
        if op.pay_ref.len() != 32 || op.lane.len() != 32 || op.extra.len() != 32 {
            bail!("pay_ref, lane and extra are 32 bytes");
        }
        Ok(op)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::with_capacity(309);
        vec(&mut o, DOMAIN);
        o.push(self.chain_id);
        o.extend_from_slice(&self.contract);
        o.extend_from_slice(&self.asset);
        o.push(self.op);
        o.extend_from_slice(&self.from);
        o.extend_from_slice(&self.to);
        o.extend_from_slice(&self.amount.to_le_bytes());
        vec(&mut o, &self.pay_ref);
        vec(&mut o, &self.lane);
        o.extend_from_slice(&self.nonce.to_le_bytes());
        o.extend_from_slice(&self.valid_until.to_le_bytes());
        o.extend_from_slice(&self.relayer);
        vec(&mut o, &self.extra);
        o
    }
}

/// `object::create_object_address(source, seed)` = sha3_256(source ‖ seed ‖ 0xFE).
pub fn object_address(source: &Addr, seed: &[u8]) -> Addr {
    let mut b = source.to_vec();
    b.extend_from_slice(seed);
    b.push(0xfe);
    sha3(&b)
}

/// Account của `owner` dưới package `package` (spec §3.1).
pub fn account_of(package: &Addr, owner: &Addr) -> Addr {
    let root = object_address(package, b"scaas.root");
    let mut seed = b"acct".to_vec();
    seed.extend_from_slice(owner);
    object_address(&root, &seed)
}

/// Địa chỉ ed25519 legacy (lane): auth key `sha3_256(pk ‖ 0x00)`.
pub fn lane_address(pk: &[u8]) -> Addr {
    let mut b = pk.to_vec();
    b.push(0);
    sha3(&b)
}

/// Blob chữ ký của job: `sig64 ‖ envelope` (hex) + khoá công khai (hex, 32 ed25519 / 65 WebAuthn P-256).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    pub public_key: Vec<u8>,
    pub sig: Vec<u8>,
    pub envelope: Vec<u8>,
}

pub fn parse_auth(signature: &str, public_key: &str) -> Result<Auth> {
    let blob = alloy::hex::decode(signature.trim().trim_start_matches("0x"))?;
    let public_key = alloy::hex::decode(public_key.trim().trim_start_matches("0x"))?;
    if !(public_key.len() == 32 || (public_key.len() == 65 && public_key[0] == 4)) {
        bail!("an Aptos key is ed25519 (32 bytes) or WebAuthn P-256 (65 bytes uncompressed)");
    }
    if blob.len() <= 64 || blob.len() > 8192 {
        bail!("bad signature blob length");
    }
    Ok(Auth {
        public_key,
        sig: blob[..64].to_vec(),
        envelope: blob[64..].to_vec(),
    })
}

// ------------------------------------------------------------------ transaction (spec §6.2)

/// `TransactionPayload::EntryFunction` (biến thể 2) của `<package>::<module>::<function>`, không type arg; mỗi đối số
/// là BCS của giá trị, đúng thứ tự Move (sau `&signer` của lane).
fn entry_payload(package: &Addr, module: &str, function: &str, args: &[Vec<u8>]) -> Vec<u8> {
    let mut o = vec![2u8];
    o.extend_from_slice(package);
    vec(&mut o, module.as_bytes());
    vec(&mut o, function.as_bytes());
    uleb(&mut o, 0); // type args
    uleb(&mut o, args.len());
    args.iter().for_each(|a| vec(&mut o, a));
    o
}

/// BCS của `vector<u8>`.
fn bytes(b: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    vec(&mut v, b);
    v
}

/// The pay entries' last three arguments: `public_key, sig, envelope`.
fn auth_args(auth: &Auth) -> [Vec<u8>; 3] {
    [
        bytes(&auth.public_key),
        bytes(&auth.sig),
        bytes(&auth.envelope),
    ]
}

/// `<package>::meta::relay_pay` — đối số đúng thứ tự Move.
pub fn relay_pay_payload(package: &Addr, op: &MetaOp, auth: &Auth) -> Vec<u8> {
    let args: Vec<Vec<u8>> = vec![
        op.from.to_vec(),
        op.asset.to_vec(),
        op.to.to_vec(),
        op.amount.to_le_bytes().to_vec(),
        bytes(&op.pay_ref),
        bytes(&op.lane),
        op.nonce.to_le_bytes().to_vec(),
        op.valid_until.to_le_bytes().to_vec(),
        op.relayer.to_vec(),
        bytes(&op.extra),
        bytes(&auth.public_key),
        bytes(&auth.sig),
        bytes(&auth.envelope),
    ];
    entry_payload(package, "meta", "relay_pay", &args)
}

/// CTR-MTX-0026: `meta::relay_pay_meta(lane, owner, asset, to, amount, salt, meta, valid_until, relayer, extra,
/// public_key, sig, envelope)`; `pay_ref`, `lane`, `nonce` are derived on chain.
pub fn relay_pay_meta_payload(
    package: &Addr,
    op: &MetaOp,
    auth: &Auth,
    salt: &[u8],
    meta: &[u8],
) -> Vec<u8> {
    let mut args = vec![
        op.from.to_vec(),
        op.asset.to_vec(),
        op.to.to_vec(),
        op.amount.to_le_bytes().to_vec(),
        bytes(salt),
        bytes(meta),
        op.valid_until.to_le_bytes().to_vec(),
        op.relayer.to_vec(),
        bytes(&op.extra),
    ];
    args.extend(auth_args(auth));
    entry_payload(package, "meta", "relay_pay_meta", &args)
}

/// CTR-MTX-0027: `relayfee::relay_<entry>(lane, <the call's arguments>, payer, asset, to, amount, valid_until, extra,
/// public_key, sig, envelope)`; `pay_ref`, `lane`, `nonce`, `relayer` are derived on chain from the call.
pub fn relay_fee_payload(package: &Addr, op: &MetaOp, auth: &Auth, call: &RelayCall) -> Vec<u8> {
    let mut args = call.args.clone();
    args.extend([
        op.from.to_vec(),
        op.asset.to_vec(),
        op.to.to_vec(),
        op.amount.to_le_bytes().to_vec(),
        op.valid_until.to_le_bytes().to_vec(),
        bytes(&op.extra),
    ]);
    args.extend(auth_args(auth));
    entry_payload(package, "relayfee", call.wrapper, &args)
}

// ------------------------------------------------------------------ CTR-MTX-0026 / -0027 (spec §6.2, §7.2)

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    alloy::primitives::keccak256(parts.concat()).0
}

/// CTR-MTX-0026: `keccak256("scaas.pay.meta" ‖ salt ‖ keccak256(meta))` (`meta::meta_pay_id`).
pub fn meta_pay_id(salt: &[u8], meta: &[u8]) -> [u8; 32] {
    keccak(&[b"scaas.pay.meta", salt, &keccak(&[meta])])
}

/// `keccak256("scaas.pay.lane" ‖ p)` (`meta::pay_lane`).
pub fn pay_lane(p: &[u8]) -> [u8; 32] {
    keccak(&[b"scaas.pay.lane", p])
}

/// `relayfee::marker()` = `object::create_object_address(&package, b"scaas.relayfee")`: no transaction can sign for it.
pub fn relay_marker(package: &Addr) -> Addr {
    object_address(package, b"scaas.relayfee")
}

/// `relayfee::relay_ref`: `keccak256("scaas.relayfee" ‖ chain_id (1) ‖ package (32) ‖ keccak256(call) ‖ salt)`, `salt`
/// the payment's `extra`.
pub fn relay_ref(chain_id: u8, package: &Addr, call: &[u8], salt: &[u8]) -> [u8; 32] {
    keccak(&[
        b"scaas.relayfee",
        &[chain_id],
        package,
        &keccak(&[call]),
        salt,
    ])
}

/// BCS kinds of a wrapped entry's arguments.
#[derive(Debug, Clone, Copy)]
enum Arg {
    Addr,
    U8,
    U64,
    U128,
    Bytes,
    Addrs,
}

/// The fee-less signed entries `scaas::relayfee` wraps: (entry, wrapper, arguments after the lane signer).
const WRAPPED: &[(&str, &str, &[Arg])] = {
    use Arg::*;
    &[
        (
            "meta::manage_signed",
            "relay_manage_signed",
            &[
                Addr, U8, U8, Bytes, Bytes, Bytes, Addr, U64, Bytes, Bytes, Bytes,
            ],
        ),
        (
            "mandate::open",
            "relay_mandate_open",
            &[
                Addr, Bytes, Bytes, U64, U64, U64, U64, Addrs, U64, Bytes, Bytes, Bytes,
            ],
        ),
        (
            "mandate::revoke_signed",
            "relay_revoke_signed",
            &[Addr, U64, Bytes, Bytes, Bytes],
        ),
        (
            "dex::cancel_signed",
            "relay_cancel_signed",
            &[Addr, Bytes, Bytes, Bytes, Bytes],
        ),
        (
            "dex::invalidate_nonces_signed",
            "relay_invalidate_nonces_signed",
            &[Addr, Addr, U128, Bytes, Bytes, Bytes],
        ),
    ]
};

/// The wrapped call (`op.extra.call`): `bcs(entry name) ‖ bcs(each argument)`, the entry's signature included, the
/// lane signer excluded — the bytes `relayfee` hashes into `ref`. Each argument's BCS is also its argument in the
/// entry-function payload, so the node forwards exactly the bytes the payer's `ref` commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayCall {
    pub wrapper: &'static str,
    pub args: Vec<Vec<u8>>,
}

impl RelayCall {
    /// Exactly one wrapped entry's call (canonical BCS: ULEB128 lengths are canonical), nothing after it.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader { b, i: 0 };
        let name = r.vec()?;
        let (_, wrapper, kinds) = WRAPPED.iter().find(|w| w.0.as_bytes() == name.as_slice()).ok_or_else(|| {
            anyhow!("not a call of a wrapped entry (meta::manage_signed, mandate::open, mandate::revoke_signed, \
                     dex::cancel_signed, dex::invalidate_nonces_signed)")
        })?;
        let mut args = Vec::with_capacity(kinds.len());
        for k in kinds.iter() {
            let start = r.i;
            match k {
                Arg::Addr => {
                    r.addr()?;
                }
                Arg::U8 => {
                    r.u8()?;
                }
                Arg::U64 => {
                    r.u64()?;
                }
                Arg::U128 => {
                    r.u128()?;
                }
                Arg::Bytes => {
                    r.vec()?;
                }
                Arg::Addrs => {
                    let n = r.uleb()?;
                    r.take(
                        n.checked_mul(32)
                            .ok_or_else(|| anyhow!("too many addresses"))?,
                    )?;
                }
            }
            args.push(b[start..r.i].to_vec());
        }
        if r.i != b.len() {
            bail!("trailing bytes after the call");
        }
        Ok(Self { wrapper, args })
    }
}

/// What the node accepts as a relay-fee job (controller call 2026-10-27, owner may override): the router marker of
/// this package as the payment's relayer, a registered token, and a fee of at least `min_amount`.
#[derive(Debug, Clone, Default)]
pub struct RelayFeePolicy {
    pub router: Option<Addr>,
    pub tokens: Vec<Addr>,
    pub params: crate::config::RelayParams,
}

impl RelayFeePolicy {
    /// `params.relay_fee = { router = "<relayfee::marker()>", min_amount = N }` (default 1) and the chain's `tokens`
    /// (FA metadata addresses). A `router` that is set but is not an Aptos address or not `relayfee::marker()` of
    /// `package`, a `min_amount` that is not a non-negative integer, or a malformed token is a startup error, never a
    /// silently disabled router.
    pub fn from_cfg(cfg: &ChainCfg, package: &Addr) -> Result<Self> {
        let t = cfg.params.get("relay_fee");
        let router = match t.and_then(|t| t.get("router")) {
            None => None,
            Some(v) => {
                let r = parse_addr(
                    v.as_str()
                        .ok_or_else(|| anyhow!("params.relay_fee.router must be a 0x… string"))?,
                )
                .context("params.relay_fee.router")?;
                if r != relay_marker(package) {
                    bail!(
                        "params.relay_fee.router {} is not relayfee::marker() {} of this package",
                        addr_hex(&r),
                        addr_hex(&relay_marker(package))
                    );
                }
                Some(r)
            }
        };
        let tokens = cfg
            .tokens
            .iter()
            .map(|t| {
                parse_addr(&t.address)
                    .with_context(|| format!("tokens: {} is not an Aptos address", t.address))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            router,
            tokens,
            params: cfg.relay_params()?,
        })
    }
}

/// The entry a job runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Pay,
    PayMeta { salt: Vec<u8>, meta: Vec<u8> },
    Fee { call: RelayCall },
}

fn hex_field(v: &Value, what: &str) -> Result<Vec<u8>> {
    let s = v.as_str().ok_or_else(|| anyhow!("op.{what} missing"))?;
    Ok(alloy::hex::decode(s.trim().trim_start_matches("0x"))?)
}

/// The entry of a job, checked before simulation (fail closed). `op.kind`: `"pay_meta"` (`op.salt`, `op.meta` hex:
/// `pay_ref == metaPayId(salt, meta)`, `lane == payLane(pay_ref)`, `nonce == 0`, `meta` within the cap) or
/// `"relay_fee"` (`op.extra.call` hex = the wrapped call's bytes, optional `op.ref`): the policy (router marker as
/// relayer, registered token, minimum fee) and the payment commits to exactly this call: `pay_ref == ref`,
/// `lane == payLane(ref)`, `nonce == 0`. No `op.kind` is `relay_pay`; any other kind is refused (a typo must not burn
/// the `(payer, payId)` lane as a plain pay). A plain pay or pay-meta to the router marker is refused whether or not a
/// router is configured (the marker is derived from the package): nobody can spend from it, so the funds would be
/// stranded (CTR-MTX-0027: never pay the marker; the router's open mode pays the submitting lane instead).
pub fn entry(package: &Addr, policy: &RelayFeePolicy, op: &MetaOp, o: &Value) -> Result<Entry> {
    let kind = crate::adapter::op_kind(o, &crate::adapter::PAY_KINDS)?;
    if kind != Some("relay_fee") && op.to == relay_marker(package) {
        bail!(
            "a plain pay to the relay-fee router marker {} would strand the funds",
            addr_hex(&op.to)
        );
    }
    match kind {
        Some("pay_meta") => {
            let (salt, meta) = (
                hex_field(&o["salt"], "salt")?,
                hex_field(&o["meta"], "meta")?,
            );
            if salt.len() != 32 {
                bail!("op.salt is 32 bytes");
            }
            if meta.len() > policy.params.max_pay_meta_bytes {
                bail!(
                    "meta is {} B, above max_pay_meta_bytes {}",
                    meta.len(),
                    policy.params.max_pay_meta_bytes
                );
            }
            let id = meta_pay_id(&salt, &meta);
            if op.pay_ref != id || op.lane != pay_lane(&id) || op.nonce != 0 {
                bail!(
                    "pay-meta: pay_ref / lane / nonce are not metaPayId(salt, meta) / payLane / 0"
                );
            }
            Ok(Entry::PayMeta { salt, meta })
        }
        Some("relay_fee") => {
            let Some(router) = policy.router else {
                bail!("relay-fee jobs need params.relay_fee.router")
            };
            if op.relayer != router {
                bail!(
                    "the payment's relayer {} is not the configured params.relay_fee.router",
                    addr_hex(&op.relayer)
                );
            }
            if !policy.tokens.contains(&op.asset) {
                bail!(
                    "token {} is not registered on this chain",
                    addr_hex(&op.asset)
                );
            }
            let bytes = hex_field(&o["extra"]["call"], "extra.call")?;
            let call = RelayCall::decode(&bytes)?;
            let r = relay_ref(op.chain_id, package, &bytes, &op.extra);
            if op.pay_ref != r || op.lane != pay_lane(&r) || op.nonce != 0 {
                bail!("the payment is not bound to this call (ref, payLane(ref), nonce 0)");
            }
            if !o["ref"].is_null() && hex_field(&o["ref"], "ref")? != r {
                bail!("op.ref != relay_ref(call, salt)");
            }
            Ok(Entry::Fee { call })
        }
        _ => Ok(Entry::Pay),
    }
}

/// T17 (one payee rule, `adapter::relay_fee_ours`): a relay fee reaches this lane in open mode (`to` = the router
/// marker, which pays the submitting lane) or bound to the lane, and then must be at least `min_amount`; a fee bound
/// to anyone else only with `relay_bound_payee` (sponsored). Checked per lane in `build`.
pub fn relay_payee(policy: &RelayFeePolicy, op: &MetaOp, lane: &Addr) -> Result<()> {
    crate::adapter::relay_fee_ours(policy.router == Some(op.to), op.to == *lane, &policy.params)
}

/// `RawTransaction` BCS.
pub fn raw_tx(
    sender: &Addr,
    sequence: u64,
    payload: &[u8],
    max_gas: u64,
    gas_price: u64,
    expiration: u64,
    chain_id: u8,
) -> Vec<u8> {
    let mut o = sender.to_vec();
    o.extend_from_slice(&sequence.to_le_bytes());
    o.extend_from_slice(payload);
    o.extend_from_slice(&max_gas.to_le_bytes());
    o.extend_from_slice(&gas_price.to_le_bytes());
    o.extend_from_slice(&expiration.to_le_bytes());
    o.push(chain_id);
    o
}

/// Thông điệp lane ký: `sha3_256("APTOS::RawTransaction") ‖ bcs(raw)`.
pub fn signing_message(raw: &[u8]) -> Vec<u8> {
    let mut m = sha3(b"APTOS::RawTransaction").to_vec();
    m.extend_from_slice(raw);
    m
}

/// `SignedTransaction` = raw ‖ `TransactionAuthenticator::Ed25519 { pk, sig }` (biến thể 0).
pub fn signed_tx(raw: &[u8], pk: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut o = raw.to_vec();
    o.push(0);
    vec(&mut o, pk);
    vec(&mut o, sig);
    o
}

/// The most the signed transaction costs its sender, and its expiration (seconds): [`raw_tx`]'s last fields, before the 99 bytes of
/// [`signed_tx`].
fn limits_of(signed: &[u8]) -> Option<(u128, u64)> {
    let tail = signed.get(signed.len().checked_sub(99 + 1 + 24)?..)?;
    let at = |i: usize| {
        Some(u64::from_le_bytes(
            tail.get(i * 8..i * 8 + 8)?.try_into().ok()?,
        ))
    };
    Some((u128::from(at(0)?) * u128::from(at(1)?), at(2)?))
}

/// Hash Aptos của tx người dùng: `sha3_256(sha3_256("APTOS::Transaction") ‖ 0x00 ‖ bcs(SignedTransaction))`.
pub fn tx_hash(signed: &[u8]) -> [u8; 32] {
    let mut m = sha3(b"APTOS::Transaction").to_vec();
    m.push(0);
    m.extend_from_slice(signed);
    sha3(&m)
}

// ------------------------------------------------------------------ phân loại (spec §6.4)

/// Body lỗi 400 của `POST /v1/transactions` ⇒ `Rejected` nếu là lỗi validation vĩnh viễn với cùng bytes.
pub fn classify_submit(status: u16, body: &str) -> Result<()> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let msg = v["message"].as_str().unwrap_or(body);
    if status == 400 && REJECTED_CODES.iter().any(|c| msg.contains(c)) {
        return Err(Rejected(msg.to_string()).into());
    }
    bail!("submit HTTP {status}: {msg}")
}

/// Một tx đã vào sổ: `success=false` vì abort/lỗi chạy op ⇒ `Reverted`; hết gas (gas do relayer chọn, thay đổi đã
/// rollback, nonce người trả còn nguyên) ⇒ `Rejected` để job về hàng đợi và dựng lại (L3/L4).
pub fn classify_committed(tx: &Value, height: u64) -> Result<TxStatus> {
    if tx["success"].as_bool() == Some(true) {
        return Ok(TxStatus::Mined {
            height,
            tx_hash: None,
        });
    }
    let vm = tx["vm_status"].as_str().unwrap_or("failure").to_string();
    // Mô tả abort lấy từ doc comment của module (hook FA dispatchable viết gì cũng được) ⇒ không bao giờ là OOG (I3).
    if !vm.starts_with("Move abort")
        && (vm.contains("OUT_OF_GAS") || vm.eq_ignore_ascii_case("out of gas"))
    {
        return Err(Rejected(vm).into());
    }
    Ok(TxStatus::Reverted {
        // the ledger version, which every later answer names
        height: num(&tx["version"]),
        reason: vm,
    })
}

fn num(v: &Value) -> Option<u64> {
    v.as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| v.as_u64())
}

fn bytes_of(v: &Value) -> Option<Vec<u8>> {
    v.as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .and_then(|h| alloy::hex::decode(h).ok())
}

fn canon(v: &Value) -> Option<String> {
    v.as_str()
        .and_then(|s| parse_addr(s).ok())
        .map(|a| addr_hex(&a))
}

/// Event REST của một tx ⇒ event chuẩn hoá cho ExternalPull; `None` nếu không phải của package này / token lạ / hỏng.
// TODO(T17): `meta::PaymentMeta` (`pay_id`, `meta`, joined by `pay_ref`) and `relayfee::RelayFeePaid` (module
// `relayfee`; `token` filtered against the registered assets).
pub fn normalize(
    package: &Addr,
    tokens: &[String],
    ev: &Value,
    block: u64,
    block_hash: &str,
    tx_hash: &str,
    log_index: usize,
) -> Option<Value> {
    let ty = ev.get("type")?.as_str()?;
    let mut it = ty.splitn(3, "::");
    let (pkg, module, name) = (it.next()?, it.next()?, it.next()?);
    if parse_addr(pkg).ok()? != *package || !matches!(module, "meta" | "relayfee") {
        return None;
    }
    let d = ev.get("data")?;
    // `RelayFeePaid` (the `relayfee` module) names its token; the `meta` events are the token's own
    let contract = canon(d.get(if module == "relayfee" {
        "token"
    } else {
        "contract"
    })?)?;
    if !tokens.contains(&contract) {
        return None;
    }
    let log_index = log_index as u64;
    let mut out = json!({
        "contract": contract, "block_number": block, "block_hash": block_hash, "tx_hash": tx_hash, "log_index": log_index,
    });
    let b32 = |k: &str| {
        bytes_of(d.get(k)?)
            .filter(|b| b.len() == 32)
            .map(|b| addr_hex(&b))
    };
    match (module, name) {
        ("meta", "PaymentSettled") => {
            out["event"] = json!("PaymentSettled");
            out["from"] = json!(canon(d.get("from")?)?);
            out["to"] = json!(canon(d.get("to")?)?);
            out["amount"] = json!(num(d.get("amount")?)?.to_string());
            out["entry_ref"] = json!(b32("pay_ref")?);
        }
        ("meta", "MetaTransactionExecuted") => {
            out["event"] = json!("MetaTransactionExecuted");
            out["from"] = json!(canon(d.get("from")?)?);
            out["digest"] = json!(b32("digest")?);
        }
        // CTR-MTX-0026 / -0027: joined to their `PaymentSettled` (`indexer::join_pay_events`), never sent alone
        ("meta", "PaymentMeta") => {
            out["event"] = json!("PaymentMeta");
            out["entry_ref"] = json!(b32("pay_id")?);
            out["meta"] = json!(format!(
                "0x{}",
                alloy::hex::encode(bytes_of(d.get("meta")?)?)
            ));
        }
        ("relayfee", "RelayFeePaid") => {
            out["event"] = json!("RelayFeePaid");
            out["contract"] = json!(addr_hex(package));
            out["token"] = json!(contract);
            out["entry_ref"] = json!(b32("ref")?);
            out["target"] = json!(canon(d.get("target")?)?);
            out["from"] = json!(canon(d.get("payer")?)?);
            out["to"] = json!(canon(d.get("payee")?)?);
            out["amount"] = json!(num(d.get("amount")?)?.to_string());
        }
        _ => return None,
    }
    Some(out)
}

// ------------------------------------------------------------------ adapter

pub struct AptosAdapter {
    key: String,
    chain_id: u8,
    /// the REST endpoints and the Indexer API (scaas-rpc T19: the family client, bounded, 20 s per request; the indexer's key
    /// to the indexer only, as before)
    net: scaas_rpc::aptos::Aptos,
    package: Addr,
    ttl: u64,
    max_gas: u64,
    /// the gas unit price cap (CLI-RPC-0005, T24.4)
    max_gas_price: u64,
    quorum: usize,
    lanes: Vec<Lane>,
    signers: Vec<LocalSigner>,
    relay_fee: RelayFeePolicy,
    /// The refused sends whose bytes another node may hold, and when those expire (seconds).
    refused: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

/// A view the first endpoint answered with a status other than 2xx: its status and body as it sent them (scaas-rpc T24.1).
#[derive(Debug)]
struct ViewRefused {
    function: String,
    status: u16,
    body: Value,
}

impl ViewRefused {
    /// The Move VM's abort: a 400 whose message names it.
    fn is_abort(&self) -> bool {
        self.status == 400
            && self.body["message"]
                .as_str()
                .is_some_and(|m| m.contains("Move abort"))
    }
}

impl std::fmt::Display for ViewRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "view {}: HTTP {}: {}",
            self.function,
            self.status,
            scaas_rpc::error::endpoint_text(&self.body.to_string())
        )
    }
}

impl std::error::Error for ViewRefused {}

struct Work {
    op: MetaOp,
    auth: Auth,
    entry: Entry,
}

fn transport(e: anyhow::Error) -> SimError {
    SimError::Transport(format!("{e:#}"))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl AptosAdapter {
    pub fn new(cfg: &ChainCfg, signers: &[LocalSigner]) -> Result<Self> {
        if cfg.rpc_urls.is_empty() || signers.is_empty() {
            bail!(
                "chain {}: needs rpc_urls and at least one lane",
                cfg.chain_key()
            );
        }
        let p = |k: &str| cfg.params.get(k).and_then(|v| v.as_str());
        let n = |k: &str, d: u64| {
            cfg.params
                .get(k)
                .and_then(|v| v.as_integer())
                .map_or(d, |v| v.max(0) as u64)
        };
        let chain_id: u8 = cfg
            .network
            .as_deref()
            .unwrap_or_default()
            .parse()
            .map_err(|_| {
                anyhow!("aptos: network must be the chain id (1 mainnet, 2 testnet, 4 localnet)")
            })?;
        let package =
            parse_addr(p("package").ok_or_else(|| anyhow!("aptos: params.package is required"))?)?;
        let indexer = p("indexer_url").ok_or_else(|| {
            anyhow!("aptos: params.indexer_url (Indexer API GraphQL) is required")
        })?;
        let indexer_key = match p("indexer_api_key_env") {
            Some(var) => Some(
                std::env::var(var)
                    .with_context(|| format!("environment variable {var} is not set"))?,
            ),
            None => None,
        };
        let mut lanes = Vec::new();
        let mut own = Vec::new();
        for (s, &i) in signers.iter().zip(&cfg.lanes) {
            let LocalSigner::Ed(k) = s else {
                bail!("aptos lanes are ed25519")
            };
            lanes.push(Lane {
                index: i,
                address: addr_hex(&lane_address(&k.verifying_key().to_bytes())),
            });
            own.push(LocalSigner::Ed(k.clone()));
        }
        Ok(Self {
            key: cfg.chain_key(),
            chain_id,
            net: scaas_rpc::aptos::Aptos::new(
                scaas_rpc::family::Client::of_urls(&cfg.rpc_urls, None)
                    .map_err(|e| anyhow!("chain {}: rpc_urls: {e}", cfg.chain_key()))?,
                scaas_rpc::family::Client::of_urls(
                    &[indexer.to_string()],
                    indexer_key
                        .map(|k| scaas_rpc::EndpointAuth::Bearer(scaas_rpc::Secret::new(&k))),
                )
                .map_err(|e| anyhow!("chain {}: params.indexer_url: {e}", cfg.chain_key()))?,
                chain_id,
            ),
            package,
            ttl: n("tx_ttl_s", DEFAULT_TTL).max(30),
            max_gas: n("max_gas_amount", DEFAULT_MAX_GAS),
            max_gas_price: n("max_gas_unit_price", DEFAULT_MAX_GAS_PRICE),
            quorum: cfg.finality.quorum.max(1),
            lanes,
            signers: own,
            relay_fee: RelayFeePolicy::from_cfg(cfg, &package)?,
            refused: Default::default(),
        })
    }

    /// GET on endpoint `i` (scaas-rpc T19: the family client): a 404 is `None`.
    async fn get_at(&self, i: usize, path: &str) -> Result<Option<Value>> {
        self.net
            .get_at(i, path)
            .await
            .map_err(|e| anyhow!("GET {path}: {e}"))
    }

    async fn get(&self, path: &str) -> Result<Value> {
        match self.request(path, None).await? {
            (200..=299, v) => Ok(v),
            (404, _) => bail!("GET {path}: not found"),
            (status, v) => bail!(
                "GET {path}: HTTP {status}: {}",
                v.as_str().unwrap_or_default()
            ),
        }
    }

    /// One request on endpoint `i`: its status and body (a 404's body `null`, another 4xx's its text).
    async fn request_at(
        &self,
        i: usize,
        path: &str,
        post: Option<(&[u8], &str)>,
    ) -> std::result::Result<Answer, FamilyError> {
        match post {
            Some((body, ctype)) => {
                self.net
                    .post_json_ledger(i, path, body.to_vec(), ctype)
                    .await
            }
            None => match self.net.get_at(i, path).await {
                Ok(Some(v)) => Ok((200, v, None)),
                Ok(None) => Ok((404, Value::Null, None)),
                Err(FamilyError::Status { status, message }) => {
                    Ok((status, Value::String(message), None))
                }
                Err(e) => Err(e),
            },
        }
    }

    /// A request (GET, or POST `post`'s body and type): `build`'s fail over, any other is endpoint 0's (F3: a status,
    /// `op_consumed`, the lane sequence, the landed fee, the lane balance). ARCH-POS-0015 (CLI-RPC-0004, scaas-rpc T19b):
    /// endpoint 0, then each next endpoint of this network (ledger info `chain_id`) not behind the block height endpoint 0 last
    /// showed. A 400 (a view's abort, a refused simulate) is endpoint 0's to classify as before, a later endpoint's no verdict
    /// (the next is asked); any other status fails over (T24.3); every endpoint failing is a transport error that carries no later
    /// endpoint's refusal (no classifier may read it as the job's); what a failover endpoint's answer refuses `build`
    /// requeues.
    async fn request(&self, path: &str, post: Option<(&[u8], &str)>) -> Result<(u16, Value)> {
        let (status, v, _) = self.request_ledger(path, post).await?;
        Ok((status, v))
    }

    /// [`Self::request`] with the ledger version and time (microseconds) a POST's answer names.
    async fn request_ledger(&self, path: &str, post: Option<(&[u8], &str)>) -> Result<Answer> {
        if !building() {
            return self
                .request_at(0, path, post)
                .await
                .map_err(|e| anyhow!("{path}: {e}"));
        }
        use scaas_rpc::pool::ReadError;
        let a = self
            .net
            .client
            .failover(&self.net, |i| async move {
                match self.request_at(i, path, post).await {
                    Ok((s, v, at)) if (200..300).contains(&s) => Ok((s, v, at)),
                    // T24.3: a 400 (the Move VM's answer: a view's abort, a refused simulate) is endpoint 0's to classify;
                    // any other status (a rate limit, a 404, a 5xx) is the endpoint's failure and fails over
                    Ok((400, v, _)) => Err(ReadError::Revert {
                        data: vec![],
                        reason: format!("400\n{v}"),
                    }),
                    Ok((s, ..)) => Err(ReadError::Failure(scaas_rpc::EndpointFailure::new(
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
            })
            .await;
        match a {
            Ok(a) => Ok(a.value),
            // endpoint 0's own answer: the caller's to classify, as before
            Err(scaas_rpc::RpcError::Revert { reason, .. }) => {
                let (s, v) = reason.split_once('\n').unwrap_or(("0", "null"));
                Ok((
                    s.parse().unwrap_or(0),
                    serde_json::from_str(v).unwrap_or(Value::Null),
                    None,
                ))
            }
            Err(e) => Err(crate::adapters::evm::all_failed(path, &e)),
        }
    }

    fn failovers(&self) -> u64 {
        self.net.client.pool().failover_answers()
    }

    async fn view(
        &self,
        function: &str,
        type_args: &[&str],
        args: &[impl serde::Serialize],
    ) -> Result<Value> {
        Ok(self.view_at(function, type_args, args).await?.0)
    }

    /// [`Self::view`] and the time, in seconds, of the ledger version its answer names.
    async fn view_at(
        &self,
        function: &str,
        type_args: &[&str],
        args: &[impl serde::Serialize],
    ) -> Result<(Value, At)> {
        let body = serde_json::to_vec(
            &json!({"function": function, "type_arguments": type_args, "arguments": args}),
        )?;
        let (status, v, at) = self
            .request_ledger("/view", Some((&body, "application/json")))
            .await
            .map_err(|e| anyhow!("view {function}: {e}"))?;
        if !(200..300).contains(&status) {
            return Err(ViewRefused {
                function: function.into(),
                status,
                body: v,
            }
            .into());
        }
        Ok((v[0].clone(), at.map(|(v, us)| (v, us / 1_000_000))))
    }

    async fn graphql(&self, query: &str, variables: Value) -> Result<Value> {
        self.net
            .graphql(query, variables)
            .await
            .map_err(|e| match e {
                scaas_rpc::family::FamilyError::Rpc { error, .. } => anyhow!("indexer: {error}"),
                e => anyhow!("indexer: {e}"),
            })
    }

    /// Phiên bản ledger cuối mà processor `user_transactions` đã xử lý (cursor không vượt nó — owner OQ2).
    async fn indexed_version(&self) -> Result<u64> {
        let d = self.graphql(
            "query($p: String!) { processor_status(where: {processor: {_eq: $p}}) { last_success_version } }",
            json!({"p": PROCESSOR}),
        ).await?;
        d["processor_status"][0]["last_success_version"]
            .as_u64()
            .ok_or_else(|| anyhow!("indexer: no status for {PROCESSOR}"))
    }

    fn work(&self, job: &Job) -> Result<Work> {
        let o = job
            .op
            .as_ref()
            .ok_or_else(|| anyhow!("not a signed_op job"))?;
        let payload = alloy::hex::decode(
            o["payload"]
                .as_str()
                .unwrap_or_default()
                .trim_start_matches("0x"),
        )?;
        let op = MetaOp::decode(&payload)?;
        if op.op != OP_PAY {
            bail!("only pay ops are relayed on Aptos");
        }
        if op.chain_id != self.chain_id {
            bail!(
                "payload is for chain {}, this chain is {}",
                op.chain_id,
                self.chain_id
            );
        }
        let contract = parse_addr(o["contract"].as_str().unwrap_or_default())?;
        if contract != op.contract || account_of(&self.package, &op.from) != op.contract {
            bail!("payload contract is not the payer's Account under this package");
        }
        let auth = parse_auth(
            o["signature"].as_str().unwrap_or_default(),
            o["public_key"].as_str().unwrap_or_default(),
        )?;
        let entry = entry(&self.package, &self.relay_fee, &op, o)?;
        Ok(Work { op, auth, entry })
    }

    async fn account_exists(&self, owner: &Addr) -> Result<bool> {
        Ok(self.account_exists_at(owner).await?.0)
    }

    async fn account_exists_at(&self, owner: &Addr) -> Result<(bool, At)> {
        let f = format!("{}::meta::exists_at", addr_hex(&self.package));
        let (v, t) = self.view_at(&f, &[], &[addr_hex(owner)]).await?;
        let open = v.as_bool();
        Ok((open.ok_or_else(|| anyhow!("bad exists_at {v}"))?, t))
    }

    /// The job's pay, whose lane is read in this package: it knows the payer's own Account only.
    fn pay_here(&self, job: &Job) -> Result<MetaOp> {
        signed_op(job, MetaOp::decode, |op, _| {
            let here =
                op.chain_id == self.chain_id && account_of(&self.package, &op.from) == op.contract;
            (op.op != OP_PAY || !here).then_some("its payload is no pay of this chain and package")
        })
    }

    /// The lane's sequence number, in a state of the first endpoint that names its version and time.
    async fn sequence_at(&self, lane: usize) -> Result<(u64, u64, u64)> {
        let f = "0x1::account::get_sequence_number";
        let (v, at) = self
            .view_at(f, &[], &[addr_hex(&self.lane_addr(lane)?)])
            .await?;
        let next = num(&v).ok_or_else(|| anyhow!("bad sequence number {v}"))?;
        let (version, time) = at.ok_or_else(|| anyhow!("{f}: no ledger version"))?;
        Ok((next, version, time))
    }

    /// NODE-LANE-0026, 4: the node refused these bytes and another may hold them, so they stay the job's until the lane's sequence is
    /// used or they expired. `Rejected` once it is used: they can never land.
    async fn not_taken(&self, signed: &Signed, refused: anyhow::Error) -> anyhow::Error {
        let reason = refused.to_string();
        let sender = signed.raw.get(..32).map(addr_hex);
        let lane = self
            .lanes
            .iter()
            .position(|l| Some(&l.address) == sender.as_ref());
        let (Some(lane), Some((cost, expiration))) = (lane, limits_of(&signed.raw)) else {
            return refused;
        };
        let (next, height) = match self.sequence_at(lane).await {
            Ok((next, ..)) if next > signed.sequence => return refused,
            Ok((next, version, _)) => (next, version),
            Err(e) => return anyhow!("{reason}; the lane's sequence unread: {e:#}"),
        };
        let cause = if reason.contains("SEQUENCE_NUMBER") || next < signed.sequence {
            Cause::Slot
        } else if reason.contains("INSUFFICIENT_BALANCE") {
            match self.lane_balance(lane).await {
                Ok(Some(b)) if b < cost => Cause::Balance(cost),
                Ok(_) => Cause::Job,
                Err(e) => return anyhow!("{reason}; the lane's balance unread: {e:#}"),
            }
        } else {
            Cause::Job
        };
        let Ok(mut all) = self.refused.lock() else {
            return anyhow!("poisoned");
        };
        all.retain(|_, t| t.saturating_add(REFUSED_KEPT_S) > now());
        all.insert(signed.tx_id.clone(), expiration);
        let u = Unused {
            height,
            reason,
            cause,
        };
        u.into()
    }

    /// The payer's lane: the next nonce, 0 without an Account or a lane; and the versions and times the two answers name.
    async fn lane_next(&self, op: &MetaOp) -> Result<(u64, [At; 2])> {
        let (open, t0) = self.account_exists_at(&op.from).await?;
        if !open {
            return Ok((0, [t0; 2]));
        }
        let lane = format!("0x{}", alloy::hex::encode(&op.lane));
        let f = format!("{}::meta::lane_nonce", addr_hex(&self.package));
        let (v, t) = self.view_at(&f, &[], &[addr_hex(&op.from), lane]).await?;
        let next = num(&v).ok_or_else(|| anyhow!("bad lane_nonce {v}"))?;
        Ok((next, [t0, t]))
    }

    /// `meta::pay_check` / `pay_meta_check` (view): abort ⇒ `Revert` (job chết), lỗi khác ⇒ `Transport`.
    async fn pay_check(&self, lane: &Addr, w: &Work) -> std::result::Result<(), SimError> {
        let (op, a) = (&w.op, &w.auth);
        let hx = |b: &[u8]| format!("0x{}", alloy::hex::encode(b));
        let (function, mid) = match &w.entry {
            Entry::PayMeta { salt, meta } => ("pay_meta_check", vec![hx(salt), hx(meta)]),
            Entry::Pay => (
                "pay_check",
                vec![hx(&op.pay_ref), hx(&op.lane), op.nonce.to_string()],
            ),
            Entry::Fee { .. } => {
                return Err(SimError::Revert(
                    "relay-fee jobs are simulated, never pay_check'ed".into(),
                ))
            }
        };
        let mut args = vec![
            addr_hex(lane),
            addr_hex(&op.from),
            addr_hex(&op.asset),
            addr_hex(&op.to),
            op.amount.to_string(),
        ];
        args.extend(mid);
        args.extend([
            op.valid_until.to_string(),
            addr_hex(&op.relayer),
            hx(&op.extra),
            hx(&a.public_key),
            hx(&a.sig),
            hx(&a.envelope),
        ]);
        match self
            .view(
                &format!("{}::meta::{function}", addr_hex(&self.package)),
                &[],
                &args,
            )
            .await
        {
            Ok(_) => Ok(()),
            // T24.1: the abort is read only from endpoint 0's own answer (a typed `ViewRefused`), never from an error's text
            Err(e)
                if e.downcast_ref::<ViewRefused>()
                    .is_some_and(ViewRefused::is_abort) =>
            {
                Err(SimError::Revert(format!("{e:#}")))
            }
            Err(e) => Err(transport(e)),
        }
    }

    /// CLI-RPC-0005 (scaas-rpc T24.4): a gas unit price above `params.max_gas_unit_price` is never paid: `Transport` (no verdict,
    /// the job is requeued), whichever endpoint quoted it.
    fn capped_price(&self, price: u64) -> std::result::Result<u64, SimError> {
        if price > self.max_gas_price {
            return Err(SimError::Transport(format!(
                "gas unit price {price} above params.max_gas_unit_price {}",
                self.max_gas_price
            )));
        }
        Ok(price)
    }

    fn lane_addr(&self, lane: usize) -> Result<Addr> {
        parse_addr(
            &self
                .lanes
                .get(lane)
                .ok_or_else(|| anyhow!("no lane {lane}"))?
                .address,
        )
    }

    async fn gas_price(&self) -> Result<u64> {
        num(&self.get("/estimate_gas_price").await?["gas_estimate"])
            .ok_or_else(|| anyhow!("bad gas estimate"))
    }

    async fn block(&self, i: usize, height: u64) -> Result<Value> {
        self.get_at(i, &format!("/blocks/by_height/{height}"))
            .await?
            .ok_or_else(|| anyhow!("block {height} not served"))
    }

    /// `path` từ `rest[0]`; `quorum > 1` ⇒ thêm endpoint phải trả cùng `pick` cho tới đủ quorum. Nội dung tx (event,
    /// thành công, hash) và block chịu cùng quy tắc với hash block ở `final_head` (review L3).
    async fn agreed(&self, path: &str, pick: fn(&Value) -> Value) -> Result<Value> {
        self.net
            .agreed(path, pick, self.quorum)
            .await
            .map_err(|e| match e {
                scaas_rpc::family::AgreedError::First(e) => anyhow!("GET {path}: {e}"),
                scaas_rpc::family::AgreedError::Quorum { agree, quorum } => {
                    anyhow!("GET {path}: {agree} endpoint(s) agree, quorum is {quorum}")
                }
            })
    }

    fn block_hash_of(b: &Value) -> Result<String> {
        bytes_of(&b["block_hash"])
            .filter(|h| h.len() == 32)
            .map(|h| addr_hex(&h))
            .ok_or_else(|| anyhow!("bad block hash"))
    }

    /// Mô phỏng với chữ ký toàn số 0 (API từ chối mô phỏng tx có chữ ký hợp lệ). Abort ⇒ `Revert` (job chết).
    async fn build_on(&self, job: &Job, lane: usize) -> std::result::Result<Built, SimError> {
        let w = self
            .work(job)
            .map_err(|e| SimError::Revert(format!("bad payload: {e:#}")))?;
        let sender = self.lane_addr(lane).map_err(transport)?;
        if matches!(w.entry, Entry::Fee { .. }) {
            relay_payee(&self.relay_fee, &w.op, &sender)
                .map_err(|e| SimError::Revert(format!("{e:#}")))?;
        }
        let seq = self.sequence(lane).await.map_err(transport)?;
        let price = self.capped_price(self.gas_price().await.map_err(transport)?)?;
        let payload = match &w.entry {
            Entry::Pay => relay_pay_payload(&self.package, &w.op, &w.auth),
            Entry::PayMeta { salt, meta } => {
                relay_pay_meta_payload(&self.package, &w.op, &w.auth, salt, meta)
            }
            Entry::Fee { call } => relay_fee_payload(&self.package, &w.op, &w.auth, call),
        };
        let exp = w.op.valid_until.min(now() + self.ttl);
        if !self.account_exists(&w.op.from).await.map_err(transport)? {
            if matches!(w.entry, Entry::Fee { .. }) {
                // No view runs the wrapped call, and `simulate` hangs on a payment that opens the Account (below):
                // fail closed. The payer opens its Account first (`meta::open` or any plain pay).
                return Err(SimError::Revert(
                    "relay-fee: the payer's Account is not open yet".into(),
                ));
            }
            // Account chưa mở: `simulate` của aptos-node 9.6.0 treo với tx vừa tạo object vừa chi từ store có sẵn của nó
            // (tx thật chạy bình thường — spec §16). View `pay_check` chạy đúng mọi kiểm tra của `relay_pay` thay mô
            // phỏng; gas = trần cấu hình (lần chi đầu gồm phí lưu trữ Account).
            self.pay_check(&sender, &w).await?;
            let meta = json!({"max_gas": self.max_gas, "gas_price": price, "expiration": exp});
            return Ok(Built {
                job_id: job.id,
                body: payload,
                valid_until: w.op.valid_until,
                meta,
            });
        }
        let raw = raw_tx(
            &sender,
            seq,
            &payload,
            self.max_gas,
            price,
            exp,
            self.chain_id,
        );
        let pk = &self.signers[lane].public_key();
        let body = signed_tx(&raw, pk, &[0u8; 64]);
        let path =
            "/transactions/simulate?estimate_max_gas_amount=true&estimate_gas_unit_price=true";
        let (status, v) = self
            .request(path, Some((&body, BCS_SIGNED_TX)))
            .await
            .map_err(transport)?;
        if !(200..300).contains(&status) {
            return Err(SimError::Transport(format!("simulate HTTP {status}: {v}")));
        }
        let sim = &v[0];
        if sim["success"].as_bool() != Some(true) {
            let why = sim["vm_status"].as_str().unwrap_or("simulation failed");
            // the lane transaction's own expiration, by this node's clock: no verdict on the op
            if why.contains("TRANSACTION_EXPIRED") {
                return Err(SimError::Transport(format!("simulate: {why}")));
            }
            return Err(SimError::Revert(why.into()));
        }
        let used = num(&sim["gas_used"]).unwrap_or(0);
        let max_gas = (used + used.div_ceil(10) * 3)
            .max(used + 10)
            .min(self.max_gas);
        let price = self.capped_price(num(&sim["gas_unit_price"]).unwrap_or(price).max(price))?;
        let meta = json!({"max_gas": max_gas, "gas_price": price, "expiration": exp});
        Ok(Built {
            job_id: job.id,
            body: payload,
            valid_until: w.op.valid_until,
            meta,
        })
    }
}

#[async_trait]
impl ChainAdapter for AptosAdapter {
    /// G2's in-flight key on the pull path: the job's own field; this family computes no digest, so `/v1/ops` refuses it
    /// (`ops_digest`'s default).
    async fn digest(
        &self,
        job: &Job,
    ) -> std::result::Result<Option<alloy::primitives::B256>, SimError> {
        Ok(crate::submit::job_digest(job))
    }
    fn family(&self) -> Family {
        Family::Aptos
    }

    fn chain_key(&self) -> &str {
        &self.key
    }

    fn lanes(&self) -> &[Lane] {
        &self.lanes
    }

    /// R80: `pay` ⇒ view `meta::lane_nonce(from, lane)` (Account chưa mở ⇒ chưa gì bị tiêu thụ).
    async fn op_consumed(&self, job: &Job) -> Result<Option<bool>> {
        let op = self.pay_here(job)?;
        Ok(Some(self.lane_next(&op).await?.0 > op.nonce))
    }

    /// NODE-LANE-0026, 1: the height of this family is the ledger version, which each answer names.
    async fn op_consumed_from(&self, job: &Job, height: u64) -> Result<Option<bool>> {
        let op = self.pay_here(job)?;
        let (next, at) = self.lane_next(&op).await?;
        for (version, _) in at.map(Option::unwrap_or_default) {
            if version < height {
                bail!("a lane answer of version {version}, asked {height} or later");
            }
        }
        Ok(Some(next > op.nonce))
    }

    /// NODE-LANE-0026, 2: the sequence number is used, or the bytes expired: without a mark only the second says enough.
    async fn over(
        &self,
        lane: usize,
        tx: &str,
        nonce: u64,
        height: u64,
        marked: bool,
    ) -> Result<bool> {
        let (next, version, time) = self.sequence_at(lane).await?;
        if version < height {
            bail!("the sequence number of version {version}, asked {height} or later");
        }
        let until = self
            .refused
            .lock()
            .map_err(|_| anyhow!("poisoned"))?
            .get(tx)
            .copied();
        Ok(marked && next > nonce || until.is_some_and(|t| time > t))
    }

    /// The ledger's time, which the chain compares, and the most seconds a transaction of this lane is signed for.
    async fn unread_clock(&self) -> Result<(u64, u64)> {
        let t = num(&self.get("").await?["ledger_timestamp"]);
        let t = t.ok_or_else(|| anyhow!("the ledger names no time"))?;
        Ok((t / 1_000_000, self.ttl))
    }

    /// NODE-LANE-0009: the Account and its lane at endpoint 0's newest ledger version, whose time each answer names in its headers; no
    /// version is asked (the headers name the newest one then as well). An answer without that time is unread.
    async fn expiry(&self, job: &Job, _lane: usize) -> Result<Expiry> {
        let op = self.work(job)?.op;
        let (next, times) = self.lane_next(&op).await?;
        let [Some((_, a)), Some((_, b))] = times else {
            bail!("a lane answer names no ledger time");
        };
        let at = |t| Expiry::at(next > op.nonce, op.valid_until, Some(PRUNE_DELAY_S), t);
        // each past the deadline, both inside the time a lane is kept
        Ok(match at(a.min(b)) {
            Expiry::Unspent(_, true) => at(a.max(b)),
            r => r,
        })
    }

    fn unreadable(&self, job: &Job, _lane: usize) -> Option<String> {
        self.work(job).err().map(|e| format!("bad payload: {e:#}"))
    }

    /// RC-1: the deadline the bytes sign, never `op.valid_until`; 0 for a payload this build cannot read.
    fn job_valid_until(&self, job: &Job) -> u64 {
        self.work(job).map_or(0, |w| w.op.valid_until)
    }

    /// `meta::EEXPIRED`, by its name or, from a node without the module's error map, by its number alone. A wrapped call's own op
    /// expires under the same code, and no answer names the time of the state that refused: the refusal alone ends nothing.
    fn says_expired(&self, reason: &str) -> bool {
        reason.split_once("::meta: ").is_some_and(|(_, e)| {
            e.starts_with("EEXPIRED(0x2)") || e == "0x2" || e.starts_with("0x2\"")
        })
    }

    /// [`AptosAdapter::build_on`], its reads failed over (scaas-rpc T19b, R4: a refusal read while a failover endpoint answered
    /// is no verdict).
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
        let s = self
            .signers
            .get(lane)
            .ok_or_else(|| anyhow!("no lane {lane}"))?;
        let m = |k: &str| {
            built.meta[k]
                .as_u64()
                .ok_or_else(|| anyhow!("built without {k}"))
        };
        let raw = raw_tx(
            &self.lane_addr(lane)?,
            sequence,
            &built.body,
            m("max_gas")?,
            m("gas_price")?,
            m("expiration")?,
            self.chain_id,
        );
        let sig = s.sign(&signing_message(&raw))?;
        let signed = signed_tx(&raw, &s.public_key(), &sig);
        Ok(Signed {
            job_id: built.job_id,
            tx_id: addr_hex(&tx_hash(&signed)),
            raw: signed,
            valid_until: built.valid_until,
            sequence,
        })
    }

    async fn submit(&self, signed: &Signed) -> Result<()> {
        let (status, body) = self
            .net
            .post_text(0, "/transactions", signed.raw.clone(), BCS_SIGNED_TX)
            .await?;
        match classify_submit(status, &body) {
            Err(e) if e.is::<Rejected>() => Err(self.not_taken(signed, e).await),
            r => r,
        }
    }

    async fn tx_status(&self, tx_id: &str) -> Result<TxStatus> {
        let st: Result<TxStatus> = async {
            let Some(tx) = self
                .get_at(0, &format!("/transactions/by_hash/{tx_id}"))
                .await?
            else {
                return Ok(TxStatus::Unknown);
            };
            if tx["type"].as_str() == Some("pending_transaction") {
                return Ok(TxStatus::Pending);
            }
            let version =
                num(&tx["version"]).ok_or_else(|| anyhow!("committed tx without version"))?;
            let b = self.get(&format!("/blocks/by_version/{version}")).await?;
            classify_committed(
                &tx,
                num(&b["block_height"]).ok_or_else(|| anyhow!("bad block height"))?,
            )
        }
        .await;
        // scaas-rpc T24.2 (CLI-RPC-0004): a block endpoint 0 showed raises the failover reads' floor
        if let Ok(TxStatus::Mined { height, .. }) = &st {
            self.net.client.pool().saw_block(*height);
        }
        st
    }

    /// Sequence ĐÃ COMMIT (0 cho tài khoản stateless — AIP-115).
    async fn sequence(&self, lane: usize) -> Result<u64> {
        let v = self
            .view(
                "0x1::account::get_sequence_number",
                &[],
                &[addr_hex(&self.lane_addr(lane)?)],
            )
            .await?;
        num(&v).ok_or_else(|| anyhow!("bad sequence number {v}"))
    }

    async fn lane_balance(&self, lane: usize) -> Result<Option<u128>> {
        let v = self
            .view(
                "0x1::coin::balance",
                &["0x1::aptos_coin::AptosCoin"],
                &[addr_hex(&self.lane_addr(lane)?)],
            )
            .await?;
        Ok(v.as_str().and_then(|s| s.parse().ok()))
    }

    async fn tx_fee(&self, tx_id: &str) -> Result<Option<u128>> {
        let tx = self
            .get_at(0, &format!("/transactions/by_hash/{tx_id}"))
            .await?
            .ok_or_else(|| anyhow!("{tx_id} not found"))?;
        let fee = num(&tx["gas_used"])
            .zip(num(&tx["gas_unit_price"]))
            .map(|(g, p)| g as u128 * p as u128);
        Ok(Some(fee.ok_or_else(|| {
            anyhow!("{tx_id}: no gas_used or gas_unit_price")
        })?))
    }

    /// AptosBFT: block đã commit là final. Đỉnh báo ExternalPull = min(đỉnh REST, block mà indexer đã xử lý TRỌN) — con trỏ
    /// không bao giờ vượt indexer (owner OQ2); nhiều `rpc_urls` ⇒ cùng hash ở đỉnh đó (quorum).
    async fn final_head(&self) -> Result<Option<Head>> {
        let head =
            num(&self.get("").await?["block_height"]).ok_or_else(|| anyhow!("bad ledger info"))?;
        self.net.client.pool().saw_block(head); // the failover reads' floor: endpoint 0's block height
        let done = self.indexed_version().await?;
        let b = self.get(&format!("/blocks/by_version/{done}")).await?;
        let (h, last) = (num(&b["block_height"]), num(&b["last_version"]));
        let (Some(h), Some(last)) = (h, last) else {
            bail!("bad block for version {done}")
        };
        let indexed = if last == done {
            Some(h)
        } else {
            h.checked_sub(1)
        };
        let Some(height) = indexed.map(|i| i.min(head)) else {
            return Ok(None);
        };
        let hash = Self::block_hash_of(&self.block(0, height).await?)?;
        let mut agree = 1;
        for i in 1..self.net.client.len() {
            if self
                .block(i, height)
                .await
                .ok()
                .and_then(|b| Self::block_hash_of(&b).ok())
                .as_deref()
                == Some(hash.as_str())
            {
                agree += 1;
            }
        }
        Ok((agree >= self.quorum).then_some(Head { height, hash }))
    }

    async fn block_hash(&self, height: u64) -> Result<String> {
        Self::block_hash_of(&self.block(0, height).await?)
    }

    /// GỢI Ý từ Indexer API: tx người dùng gọi một entry function của package trong vùng block; nội dung (thành công,
    /// hash, event, block) đọc lại từ fullnode. Indexer chưa xử lý hết vùng ⇒ `Err` (vùng không được chốt).
    /// Entry được relay là `package entry` (review M3): script/module khác không gói được, nên tx của ta luôn có entry
    /// function của package. Indexer API không có bảng `events` để gợi ý theo type. `ponytail:` multisig thực thi
    /// chỉ-hash vẫn gọi được entry mà không lộ payload (spec §6.6) — cần thì thêm gợi ý `fungible_asset_activities`
    /// theo `asset_type` (đắt với tài sản đông giao dịch).
    async fn events(&self, from: u64, to: u64, contracts: &[String]) -> Result<Vec<Value>> {
        let tokens: Vec<String> = contracts
            .iter()
            .filter_map(|c| parse_addr(c).ok())
            .map(|a| addr_hex(&a))
            .collect();
        if tokens.is_empty() || from > to {
            return Ok(vec![]);
        }
        let last = num(&self.block(0, to).await?["last_version"])
            .ok_or_else(|| anyhow!("bad block {to}"))?;
        let done = self.indexed_version().await?;
        if done < last {
            bail!("indexer has processed version {done}, block {to} ends at {last}");
        }
        let q = "query($p: String!, $from: bigint!, $to: bigint!, $after: bigint!) { user_transactions(where: { \
                 entry_function_contract_address: {_eq: $p}, block_height: {_gte: $from, _lte: $to}, version: {_gt: $after}}, \
                 order_by: {version: asc}, limit: 100) { version block_height } }";
        let mut hints: Vec<(u64, u64)> = Vec::new();
        let mut after: i64 = -1;
        loop {
            let d = self
                .graphql(
                    q,
                    json!({"p": addr_hex(&self.package), "from": from, "to": to, "after": after}),
                )
                .await?;
            // TODO 8b-4: an answer without its list is malformed, never an empty list (fail closed)
            let Some(rows) = d["user_transactions"].as_array().cloned() else {
                bail!("indexer: AnswerMalformed: no user_transactions list")
            };
            for r in &rows {
                let (v, h) = (r["version"].as_u64(), r["block_height"].as_u64());
                let (Some(v), Some(h)) = (v, h) else {
                    bail!("indexer: bad row {r}")
                };
                hints.push((v, h));
                after = v as i64;
            }
            if rows.len() < 100 {
                break;
            }
        }
        let mut out = Vec::new();
        let mut blocks: std::collections::HashMap<u64, (u64, u64, String)> = Default::default();
        for (version, height) in hints {
            let (fv, lv, bh) = match blocks.entry(height) {
                std::collections::hash_map::Entry::Occupied(e) => e.get().clone(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let b = self
                        .agreed(&format!("/blocks/by_height/{height}"), |b| {
                            json!([b["first_version"], b["last_version"], b["block_hash"]])
                        })
                        .await?;
                    let (Some(fv), Some(lv)) = (num(&b["first_version"]), num(&b["last_version"]))
                    else {
                        bail!("bad block {height}")
                    };
                    e.insert((fv, lv, Self::block_hash_of(&b)?)).clone()
                }
            };
            if version < fv || version > lv {
                bail!("indexer placed version {version} in block {height} ({fv}..={lv})");
            }
            let tx = self
                .agreed(&format!("/transactions/by_version/{version}"), |t| {
                    json!([t["type"], t["hash"], t["success"], t["events"]])
                })
                .await?;
            if tx["type"].as_str() != Some("user_transaction") {
                bail!("version {version} is not a user transaction");
            }
            if tx["success"].as_bool() != Some(true) {
                continue;
            }
            let hash = bytes_of(&tx["hash"])
                .filter(|h| h.len() == 32)
                .map(|h| addr_hex(&h))
                .ok_or_else(|| anyhow!("bad tx hash"))?;
            let evs = tx["events"].as_array().cloned().unwrap_or_default();
            out.extend(crate::indexer::join_pay_events(
                evs.iter()
                    .enumerate()
                    .filter_map(|(i, ev)| {
                        normalize(&self.package, &tokens, ev, height, &bh, &hash, i)
                    })
                    .collect(),
            ));
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::typed::Bound;
    use proptest::prelude::*;

    // Vector chéo — cùng bytes ở smartcontracts/move/aptos/tests/vectors.move và dms_blockchain/tests/test_fam_aptos.py.
    const PAYLOAD: &str = "0f73636161732e6d6574616f702e7631041ca0afea08a65090449eac9c077fca180ea47d12664cc7adb773c23ba5e982020f52836b9e4baedcc626ae27b9dbad9b9e1ed624576d899f41168bb985c3a39200376a224a674671b33d8dfb3ba382aca22eeffb39bbcb285ec45e8407cad34faa000000000000000000000000000000000000000000000000000000000000beef6400000000000000000000000000000020010101010101010101010101010101010101010101010101010101010101010120a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a10000000000000000e8030000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000";
    const DIGEST: &str = "5b83ca76bf1595dc0edc9aa61d4f0ebf1dd8d606ac19e59d1e02b30945e51353";
    const BLOB: &str = "910771997fd6987009daa1361b2546cdfc549cb663142b01e71466129e20a238f37032a98dd451c321ee48b118e22a96e9bdc7e86cc25023d8eef4af0627110b4150544f530a6d6573736167653a2073636161732e6d6574616f702e76313a3078356238336361373662663135393564633065646339616136316434663065626631646438643630366163313965353964316530326233303934356535313335330a6e6f6e63653a2061316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131";
    const ALICE_PK: &str = "d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac4";
    const ALICE_ACCOUNT: &str =
        "0x1ca0afea08a65090449eac9c077fca180ea47d12664cc7adb773c23ba5e98202";
    // @aptos-labs/ts-sdk 7.5.0 (`smartcontracts/move/aptos/scripts/tx_vector.mjs`): lane 0 of ART24, sequence 7, max gas 200000,
    // price 100, expiry 1700000000, chain 4, package 0xb0b.
    const TX_SIGNED: &str = "226b5b5c15d19946b1fd26c3e4ad36833fd8c9c11c612b1327e608f824a5f2d40700000000000000020000000000000000000000000000000000000000000000000000000000000b0b046d6574610972656c61795f706179000d20376a224a674671b33d8dfb3ba382aca22eeffb39bbcb285ec45e8407cad34faa200f52836b9e4baedcc626ae27b9dbad9b9e1ed624576d899f41168bb985c3a39220000000000000000000000000000000000000000000000000000000000000beef1064000000000000000000000000000000212001010101010101010101010101010101010101010101010101010101010101012120a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a108000000000000000008e803000000000000200000000000000000000000000000000000000000000000000000000000000000212000000000000000000000000000000000000000000000000000000000000000002120d5bf4a3fcce717b0388bcc2749ebc148ad9969b23f45ee1b605fd58778576ac44140910771997fd6987009daa1361b2546cdfc549cb663142b01e71466129e20a238f37032a98dd451c321ee48b118e22a96e9bdc7e86cc25023d8eef4af0627110bab01a9014150544f530a6d6573736167653a2073636161732e6d6574616f702e76313a3078356238336361373662663135393564633065646339616136316434663065626631646438643630366163313965353964316530326233303934356535313335330a6e6f6e63653a2061316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131613161316131400d030000000000640000000000000000f1536500000000040020ba489e5562452afe9b4d4b4fdb0a1abcd4ddce7401276675a71715de5d6d16c240d50a04877df6362de4eb49178e68579213607709992b5231885e007c5ff2dfca389bd919f2661e0f2b562dae9f8770aa65ffde420af027571dd68a0141a62000";
    const TX_HASH: &str = "0x804567dba010d7ae0374636c383407e4e4a0d6490987181eabc3a70d7e1babd7";

    fn vector_op() -> MetaOp {
        MetaOp::decode(&alloy::hex::decode(PAYLOAD).unwrap()).unwrap()
    }

    #[test]
    fn payload_and_digest_match_move_and_python() {
        let b = alloy::hex::decode(PAYLOAD).unwrap();
        let op = vector_op();
        assert_eq!(op.encode(), b);
        assert_eq!(b.len(), 309);
        assert_eq!(alloy::hex::encode(sha3(&b)), DIGEST);
        assert_eq!(
            (op.chain_id, op.amount, op.nonce, op.valid_until),
            (4, 100, 0, 1000)
        );
        assert_eq!(addr_hex(&op.contract), ALICE_ACCOUNT);
        assert_eq!(
            account_of(&parse_addr("0xb0b").unwrap(), &op.from),
            op.contract
        );
    }

    #[test]
    fn tx_matches_the_ts_sdk() {
        let words = format!("{}art", "abandon ".repeat(23));
        let seed = crate::keys::Seed::from_words(&words, None).unwrap();
        let (curve, k) = crate::keys::lane_secret(&seed, "aptos", 0).unwrap();
        let s = LocalSigner::new(curve, &k).unwrap();
        assert_eq!(
            addr_hex(&lane_address(&s.public_key())),
            "0x226b5b5c15d19946b1fd26c3e4ad36833fd8c9c11c612b1327e608f824a5f2d4"
        );
        let auth = parse_auth(BLOB, ALICE_PK).unwrap();
        let payload = relay_pay_payload(&parse_addr("0xb0b").unwrap(), &vector_op(), &auth);
        let raw = raw_tx(
            &lane_address(&s.public_key()),
            7,
            &payload,
            200_000,
            100,
            1_700_000_000,
            4,
        );
        let signed = signed_tx(
            &raw,
            &s.public_key(),
            &s.sign(&signing_message(&raw)).unwrap(),
        );
        assert_eq!(alloy::hex::encode(&signed), TX_SIGNED.trim());
        assert_eq!(addr_hex(&tx_hash(&signed)), TX_HASH);
    }

    #[test]
    fn submit_errors_are_classified() {
        let old = r#"{"message":"Invalid transaction: Type: Validation Code: SEQUENCE_NUMBER_TOO_OLD","error_code":"vm_error","vm_error_code":3}"#;
        assert!(classify_submit(400, old)
            .unwrap_err()
            .downcast_ref::<Rejected>()
            .is_some());
        let fee = r#"{"message":"Invalid transaction: Type: Validation Code: INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE","error_code":"vm_error","vm_error_code":5}"#;
        assert!(classify_submit(400, fee)
            .unwrap_err()
            .downcast_ref::<Rejected>()
            .is_some());
        let full = r#"{"message":"Mempool is full","error_code":"mempool_is_full"}"#;
        assert!(
            classify_submit(507, full)
                .unwrap_err()
                .downcast_ref::<Rejected>()
                .is_none(),
            "retry same bytes"
        );
        assert!(classify_submit(500, "oops")
            .unwrap_err()
            .downcast_ref::<Rejected>()
            .is_none());
        assert!(classify_submit(202, "{}").is_ok());
    }

    #[test]
    fn committed_failures_are_classified() {
        let ok = json!({"type": "user_transaction", "success": true, "vm_status": "Executed successfully"});
        assert_eq!(
            classify_committed(&ok, 9).unwrap(),
            TxStatus::Mined {
                height: 9,
                tx_hash: None
            }
        );
        let abort = json!({"success": false, "vm_status": "Move abort in 0xd752::meta: 0x4"});
        assert!(matches!(
            classify_committed(&abort, 9).unwrap(),
            TxStatus::Reverted { .. }
        ));
        let oog = json!({"success": false, "vm_status": "Out of gas"});
        assert!(classify_committed(&oog, 9)
            .unwrap_err()
            .downcast_ref::<Rejected>()
            .is_some());
        // I3: abort descriptions come from module doc comments (a dispatchable-FA hook can write anything)
        let spoof = json!({"success": false, "vm_status": "Move abort in 0xbad::hook: EOOG(0x1): Out of gas, OUT_OF_GAS"});
        assert!(matches!(
            classify_committed(&spoof, 9).unwrap(),
            TxStatus::Reverted { .. }
        ));
    }

    /// REST + Indexer API giả cho `events`: tx version 101 ở block 5 phát một `PaymentSettled` với `amount` cho trước
    /// (một endpoint nói dối thì đổi số tiền).
    async fn fake_aptos(amount: &'static str) -> String {
        fake_aptos_with(
            amount,
            json!({"data": {"ledger_infos": [{"chain_id": 4}]}}),
            json!({"data": {"user_transactions": [{"version": 101, "block_height": 5}]}}),
        )
        .await
    }

    /// [`fake_aptos`] whose indexer answers `ident` to the identity query (scaas-rpc B-9: `{ ledger_infos(limit: 1)
    /// { chain_id } }`, a real indexer's `{"data": {"ledger_infos": [{"chain_id": n}]}}`) and `rows` to `user_transactions`.
    async fn fake_aptos_with(amount: &'static str, ident: Value, rows: Value) -> String {
        use axum::extract::State;
        use axum::http::Uri;
        async fn h(
            State((amount, ident, rows)): State<(&'static str, Value, Value)>,
            uri: Uri,
            body: String,
        ) -> axum::Json<Value> {
            let p = uri.path();
            axum::Json(if p == "/" {
                // scaas-rpc T24.8 (fixture correction): endpoint 0's identity read comes before its reads
                json!({"chain_id": 4, "block_height": "5"})
            } else if p == "/graphql" && body.contains("ledger_infos") {
                ident
            } else if p == "/graphql" && body.contains("processor_status") {
                json!({"data": {"processor_status": [{"last_success_version": 1000}]}})
            } else if p == "/graphql" {
                rows
            } else if p.starts_with("/blocks/by_height/") {
                json!({"block_height": "5", "block_hash": format!("0x{}", "bb".repeat(32)), "first_version": "100",
                       "last_version": "102"})
            } else if p == "/transactions/by_version/101" {
                json!({"type": "user_transaction", "success": true, "hash": format!("0x{}", "cc".repeat(32)), "events": [{
                    "type": format!("{}::meta::PaymentSettled", addr_hex(&parse_addr("0xb0b").unwrap())),
                    "data": {"contract": "0xa", "from": "0x1", "to": "0xbeef", "amount": amount,
                             "pay_ref": format!("0x{}", "01".repeat(32))}}]})
            } else {
                panic!("unexpected {p}")
            })
        }
        let app = axum::Router::new()
            .fallback(h)
            .with_state((amount, ident, rows));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        url
    }

    fn events_adapter(rest: &[&str], quorum: usize) -> AptosAdapter {
        let urls: Vec<String> = rest.iter().map(|u| format!("\"{u}\"")).collect();
        let cfg: ChainCfg = toml::from_str(&format!(
            "family = \"aptos\"\nnetwork = \"4\"\nrpc_urls = [{}]\nlanes = [0]\nfinality = {{ mode = \"instant\", quorum = {quorum} }}\n\
             params = {{ package = \"0xb0b\", indexer_url = \"{}/graphql\" }}",
            urls.join(", "), rest[0]
        ))
        .unwrap();
        AptosAdapter::new(
            &cfg,
            &[LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()],
        )
        .unwrap()
    }

    /// A landed tx's fee; a tx not found, or an answer without its fee, is an `Err`, counted by the runner, never a silent zero.
    #[tokio::test]
    async fn tx_fee_reads_the_fee_or_fails() {
        let app = axum::Router::new()
            // scaas-rpc T24.8 (fixture correction): endpoint 0's identity read comes before its reads
            .route(
                "/",
                axum::routing::get(|| async {
                    axum::Json(json!({"chain_id": 4, "block_height": "5"}))
                }),
            )
            .route(
                "/transactions/by_hash/0xaa",
                axum::routing::get(|| async {
                    axum::Json(json!({"gas_used": "7", "gas_unit_price": "100"}))
                }),
            )
            .route(
                "/transactions/by_hash/0xbb",
                axum::routing::get(|| async { axum::Json(json!({"gas_used": "7"})) }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let a = events_adapter(&[&url], 1);
        assert_eq!(a.tx_fee("0xaa").await.unwrap(), Some(700));
        assert!(a.tx_fee("0xbb").await.is_err(), "no price");
        assert!(a.tx_fee("0xcc").await.is_err(), "not found");
    }

    /// scaas-rpc B-9 in the node: an indexer naming another network is `WrongChain`, one naming none `IdentityUnread`,
    /// before any of its answers is used; the control names network 4 and reads.
    #[tokio::test]
    async fn the_indexer_names_its_network() {
        let rows = json!({"data": {"user_transactions": [{"version": 101, "block_height": 5}]}});
        let tokens = [addr_hex(&parse_addr("0xa").unwrap())];
        for (ident, want) in [
            (
                json!({"data": {"ledger_infos": [{"chain_id": 5}]}}),
                "WrongChain",
            ),
            (json!({"data": {"ledger_infos": []}}), "IdentityUnread"),
        ] {
            let u = fake_aptos_with("100", ident, rows.clone()).await;
            let e = events_adapter(&[&u], 1)
                .events(5, 5, &tokens)
                .await
                .unwrap_err();
            assert!(format!("{e:#}").contains(want), "{want}: {e:#}");
        }
        let u = fake_aptos_with(
            "100",
            json!({"data": {"ledger_infos": [{"chain_id": 4}]}}),
            rows,
        )
        .await;
        assert_eq!(
            events_adapter(&[&u], 1)
                .events(5, 5, &tokens)
                .await
                .unwrap()
                .len(),
            1,
            "control"
        );
    }

    /// TODO 8b-4: an indexer answer without its `user_transactions` list is malformed, never an empty list (fail closed);
    /// the control with an empty list reads no event.
    #[tokio::test]
    async fn an_indexer_answer_without_its_list_is_malformed() {
        let ident = json!({"data": {"ledger_infos": [{"chain_id": 4}]}});
        let tokens = [addr_hex(&parse_addr("0xa").unwrap())];
        let u = fake_aptos_with("100", ident.clone(), json!({"data": {}})).await;
        let e = events_adapter(&[&u], 1)
            .events(5, 5, &tokens)
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("AnswerMalformed"), "{e:#}");
        let u = fake_aptos_with("100", ident, json!({"data": {"user_transactions": []}})).await;
        assert!(
            events_adapter(&[&u], 1)
                .events(5, 5, &tokens)
                .await
                .unwrap()
                .is_empty(),
            "control"
        );
    }

    // L3: with quorum > 1, event bodies need the same agreement as block hashes — one endpoint cannot invent a payment.
    #[tokio::test]
    async fn event_bodies_follow_the_quorum() {
        let (honest, honest2, liar) = (
            fake_aptos("100").await,
            fake_aptos("100").await,
            fake_aptos("999").await,
        );
        let tokens = [addr_hex(&parse_addr("0xa").unwrap())];
        let evs = events_adapter(&[&honest, &honest2], 2)
            .events(5, 5, &tokens)
            .await
            .unwrap();
        assert_eq!((evs.len(), evs[0]["amount"].as_str()), (1, Some("100")));
        assert!(
            events_adapter(&[&liar, &honest], 2)
                .events(5, 5, &tokens)
                .await
                .is_err(),
            "first endpoint lies"
        );
        assert!(
            events_adapter(&[&honest, &liar], 2)
                .events(5, 5, &tokens)
                .await
                .is_err(),
            "no quorum"
        );
        let one = events_adapter(&[&liar, &honest], 1)
            .events(5, 5, &tokens)
            .await
            .unwrap();
        assert_eq!(
            one[0]["amount"].as_str(),
            Some("999"),
            "quorum 1 trusts the first endpoint (documented)"
        );
    }

    /// T17 (G): `meta::PaymentMeta` and `relayfee::RelayFeePaid` decode and join the expected token's
    /// `PaymentSettled` of the same transaction; a fee in an unregistered token is dropped; neither is a row.
    #[test]
    fn aptos_indexer_joins_pay_meta_and_relay_fee() {
        let pkg = parse_addr("0xb0b").unwrap();
        let tok = addr_hex(&parse_addr("0xa").unwrap());
        let ev = |module: &str, name: &str, data: Value| json!({"type": format!("{}::{module}::{name}", addr_hex(&pkg)), "data": data});
        let (pid, rf) = (
            format!("0x{}", "04".repeat(32)),
            format!("0x{}", "05".repeat(32)),
        );
        let evs = [
            ev(
                "meta",
                "PaymentMeta",
                json!({"contract": "0xa", "pay_id": pid, "meta": "0xabcd"}),
            ),
            ev(
                "meta",
                "PaymentSettled",
                json!({"contract": "0xa", "from": "0x1", "to": "0xbeef", "amount": "100", "pay_ref": pid}),
            ),
            ev(
                "meta",
                "PaymentSettled",
                json!({"contract": "0xa", "from": "0x1", "to": "0x1e", "amount": "5", "pay_ref": rf}),
            ),
            ev(
                "relayfee",
                "RelayFeePaid",
                json!({"ref": rf, "target": "0xb0b", "token": "0xa", "payer": "0x1", "payee": "0x1e", "amount": "5"}),
            ),
            ev(
                "relayfee",
                "RelayFeePaid",
                json!({"ref": rf, "target": "0xb0b", "token": "0xb", "payer": "0x1", "payee": "0x1e", "amount": "5"}),
            ),
            // a meta whose payment never settled in this transaction
            ev(
                "meta",
                "PaymentMeta",
                json!({"contract": "0xa", "pay_id": rf, "meta": "0x01"}),
            ),
        ];
        let out = crate::indexer::join_pay_events(
            evs.iter()
                .enumerate()
                .filter_map(|(i, e)| {
                    normalize(&pkg, std::slice::from_ref(&tok), e, 5, "0xbb", "0xcc", i)
                })
                .collect(),
        );
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|e| e["event"] == "PaymentSettled"));
        assert_eq!(
            (out[0]["meta"].as_str(), out[1]["meta"].as_str()),
            (Some("0xabcd"), None),
            "the later meta joins nothing"
        );
        assert_eq!(
            out[1]["relay_payee"],
            addr_hex(&parse_addr("0x1e").unwrap())
        );
    }

    #[test]
    fn events_of_other_packages_or_tokens_are_dropped() {
        let pkg = parse_addr("0xb0b").unwrap();
        let tok = addr_hex(&parse_addr("0xa").unwrap());
        let ev = |ty: &str, contract: &str| {
            json!({"type": ty, "data": {"contract": contract, "from": "0x1", "to": "0xbeef",
            "amount": "100", "pay_ref": format!("0x{}", "01".repeat(32)), "digest": format!("0x{}", "ab".repeat(32))}})
        };
        let ours = format!("{}::meta::PaymentSettled", addr_hex(&pkg));
        let n = normalize(
            &pkg,
            std::slice::from_ref(&tok),
            &ev(&ours, "0xa"),
            5,
            "0xbb",
            "0xcc",
            2,
        )
        .unwrap();
        assert_eq!(
            (
                n["event"].as_str(),
                n["amount"].as_str(),
                n["log_index"].as_u64()
            ),
            (Some("PaymentSettled"), Some("100"), Some(2))
        );
        assert_eq!(n["entry_ref"], json!(format!("0x{}", "01".repeat(32))));
        assert!(
            normalize(
                &pkg,
                std::slice::from_ref(&tok),
                &ev("0xc0bb::meta::PaymentSettled", "0xa"),
                5,
                "0xbb",
                "0xcc",
                0
            )
            .is_none(),
            "copy package"
        );
        assert!(
            normalize(
                &pkg,
                std::slice::from_ref(&tok),
                &ev(&ours, "0xb"),
                5,
                "0xbb",
                "0xcc",
                0
            )
            .is_none(),
            "unregistered token"
        );
        let exec = format!("{}::meta::MetaTransactionExecuted", addr_hex(&pkg));
        let m = normalize(&pkg, &[tok], &ev(&exec, "0xa"), 5, "0xbb", "0xcc", 1).unwrap();
        assert_eq!(m["digest"], json!(format!("0x{}", "ab".repeat(32))));
    }

    // ---------------------------------------------------------------- CTR-MTX-0026 / -0027 (spec §6.2, §7.2)

    const VECTORS: &str = include_str!("../../../smartcontracts/move/aptos/tests/vectors.move");

    /// The line of `public fun <name>(` in the Move suite's vectors (`smartcontracts/move/aptos/tests/vectors.move`,
    /// `scripts/gen_vectors.py`). Only ed25519 (deterministic) signatures are read.
    fn mv_line(name: &str) -> &'static str {
        VECTORS
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with(&format!("public fun {name}(")))
            .unwrap_or_else(|| panic!("{name}"))
    }

    /// Every `x"…"` literal of that function's body, in order.
    fn hexes(name: &str) -> Vec<Vec<u8>> {
        let line = mv_line(name);
        line[line.find('{').unwrap()..]
            .split("x\"")
            .skip(1)
            .map(|h| alloy::hex::decode(&h[..h.find('"').unwrap()]).unwrap())
            .collect()
    }

    fn mvb(name: &str) -> Vec<u8> {
        hexes(name).remove(0)
    }

    fn b32(name: &str) -> [u8; 32] {
        mvb(name).try_into().unwrap()
    }

    /// `public fun <name>(): address { @0x… }`.
    fn mva(name: &str) -> Addr {
        let line = mv_line(name);
        let a = &line[line.find('@').unwrap() + 1..];
        parse_addr(a.split_whitespace().next().unwrap()).unwrap()
    }

    fn pkg() -> Addr {
        parse_addr("0xb0b").unwrap()
    }

    /// The payment of a vector: its last four literals are `extra, public_key, sig, envelope`.
    fn pay_auth(name: &str) -> (Vec<u8>, Auth) {
        let mut h = hexes(name);
        let n = h.len();
        let mut t = h.split_off(n - 4).into_iter();
        let extra = t.next().unwrap();
        (
            extra,
            Auth {
                public_key: t.next().unwrap(),
                sig: t.next().unwrap(),
                envelope: t.next().unwrap(),
            },
        )
    }

    /// Alice's pay op as `gen_vectors.py` signed it: the envelope carries this op's digest.
    fn alice_op(
        to: Addr,
        amount: u128,
        pay_ref: [u8; 32],
        valid_until: u64,
        relayer: Addr,
        extra: Vec<u8>,
        auth: &Auth,
    ) -> MetaOp {
        let alice = mva("alice");
        let op = MetaOp {
            chain_id: 4,
            contract: account_of(&pkg(), &alice),
            asset: mva("eur"),
            op: OP_PAY,
            from: alice,
            to,
            amount,
            pay_ref: pay_ref.to_vec(),
            lane: pay_lane(&pay_ref).to_vec(),
            nonce: 0,
            valid_until,
            relayer,
            extra,
        };
        let env = String::from_utf8(auth.envelope.clone()).unwrap();
        assert!(
            env.contains(&alloy::hex::encode(sha3(&op.encode()))),
            "the vector signed another op"
        );
        op
    }

    /// `(module, function, args)` of an entry-function payload (variant 2, this package, no type args).
    fn decode_entry(p: &[u8]) -> (String, String, Vec<Vec<u8>>) {
        let mut r = Reader { b: p, i: 0 };
        assert_eq!(r.u8().unwrap(), 2);
        assert_eq!(r.addr().unwrap(), pkg());
        let (m, f) = (
            String::from_utf8(r.vec().unwrap()).unwrap(),
            String::from_utf8(r.vec().unwrap()).unwrap(),
        );
        assert_eq!(r.uleb().unwrap(), 0, "no type arguments");
        let args = (0..r.uleb().unwrap()).map(|_| r.vec().unwrap()).collect();
        assert_eq!(r.i, p.len());
        (m, f, args)
    }

    /// Rule 1 (every row of the shared vectors) and the pay-meta payload: `relay_pay_meta`'s arguments in Move order
    /// (owner, asset, to, amount, salt, meta, valid_until, relayer, extra, public_key, sig, envelope), the first four
    /// those of `relay_pay` (whose payload the TS SDK pins, `tx_matches_the_ts_sdk`).
    #[test]
    fn aptos_pay_meta_payload_bytes() {
        let rows: Vec<Value> = serde_json::from_str(include_str!(
            "../../../smartcontracts/vectors/metatx/legacy/ua-mtx-merge/paymeta.json"
        ))
        .unwrap();
        let h =
            |v: &Value| alloy::hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap();
        assert_eq!(rows.len(), 6);
        for r in &rows {
            let id = meta_pay_id(&h(&r["salt"]), &h(&r["meta"]));
            assert_eq!(
                (id.to_vec(), pay_lane(&id).to_vec()),
                (h(&r["payId"]), h(&r["payLane"])),
                "{}",
                r["name"]
            );
        }
        let (salt, meta, id) = (mvb("pm_note_salt"), mvb("pm_note_meta"), b32("pm_note_id"));
        let (extra, auth) = pay_auth("pm_a_note");
        let op = alice_op(
            parse_addr("0xbeef").unwrap(),
            100,
            id,
            1000,
            [0; 32],
            extra,
            &auth,
        );
        assert_eq!(sha3(&op.encode()).to_vec(), mvb("pm_a_note_digest"));
        let job = json!({"kind": "pay_meta", "salt": alloy::hex::encode(&salt), "meta": alloy::hex::encode(&meta)});
        let pol = RelayFeePolicy::default();
        assert_eq!(
            entry(&pkg(), &pol, &op, &job).unwrap(),
            Entry::PayMeta {
                salt: salt.clone(),
                meta: meta.clone()
            }
        );
        let p = relay_pay_meta_payload(&pkg(), &op, &auth, &salt, &meta);
        let (m, f, args) = decode_entry(&p);
        assert_eq!(
            (m.as_str(), f.as_str(), args.len()),
            ("meta", "relay_pay_meta", 12)
        );
        assert_eq!(
            args[..4],
            decode_entry(&relay_pay_payload(&pkg(), &op, &auth)).2[..4]
        );
        assert_eq!((&args[4], &args[5]), (&bytes(&salt), &bytes(&meta)));
        assert_eq!(
            args[6..9],
            [1000u64.to_le_bytes().to_vec(), vec![0; 32], bytes(&[0; 32])]
        );
        assert_eq!(args[9..], auth_args(&auth));
        assert_eq!(
            addr_hex(&sha3(&p)),
            "0x4509e9eade5f0bfe819e962172106cf07ede479ea7a57969286639c52cc0c9fa",
            "{}",
            alloy::hex::encode(&p)
        );
        // fail closed before the simulation
        let bad = |o: &MetaOp, j: &Value| entry(&pkg(), &pol, o, j).is_err();
        let mut j = job.clone();
        j["meta"] = json!(format!("{}00", job["meta"].as_str().unwrap()));
        assert!(bad(&op, &j), "meta does not hash to pay_ref");
        j["meta"] = job["meta"].clone();
        j["salt"] = json!(alloy::hex::encode([0u8; 32]));
        assert!(bad(&op, &j), "salt does not hash to pay_ref");
        j["salt"] = json!(alloy::hex::encode(&salt[..31]));
        assert!(bad(&op, &j), "salt is 32 bytes");
        assert!(
            bad(&op, &json!({"kind": "pay_meta", "meta": job["meta"]})),
            "no salt"
        );
        assert!(
            bad(
                &MetaOp {
                    nonce: 1,
                    ..op.clone()
                },
                &job
            ),
            "nonce 1"
        );
        assert!(
            bad(
                &MetaOp {
                    lane: vec![1; 32],
                    ..op.clone()
                },
                &job
            ),
            "another lane"
        );
        let big = vec![0u8; 2049];
        let id = meta_pay_id(&[1; 32], &big);
        let o = MetaOp {
            pay_ref: id.to_vec(),
            lane: pay_lane(&id).to_vec(),
            ..op.clone()
        };
        let bj = json!({"kind": "pay_meta", "salt": alloy::hex::encode([1; 32]), "meta": alloy::hex::encode(&big)});
        assert!(bad(&o, &bj), "over the cap");
        let wide = RelayFeePolicy {
            params: crate::config::RelayParams {
                max_pay_meta_bytes: 4096,
                ..Default::default()
            },
            ..pol.clone()
        };
        assert!(
            entry(&pkg(), &wide, &o, &bj).is_ok(),
            "params.max_pay_meta_bytes raises it"
        );
    }

    fn fee_policy() -> RelayFeePolicy {
        RelayFeePolicy {
            router: Some(mva("relay_fee_marker")),
            tokens: vec![mva("eur")],
            params: Default::default(),
        }
    }

    /// Alice's open-mode payment for `relay_manage_signed` (`rf_manage`: 10 EUR, valid until 2000 s, salt 0x51…).
    fn manage_job() -> (MetaOp, Auth, Value) {
        let marker = mva("relay_fee_marker");
        let (extra, auth) = pay_auth("rf_manage");
        assert_eq!(extra, vec![0x51; 32]);
        let op = alice_op(marker, 10, b32("rf_manage_ref"), 2000, marker, extra, &auth);
        let job = json!({"kind": "relay_fee", "ref": alloy::hex::encode(mvb("rf_manage_ref")),
                         "extra": {"call": alloy::hex::encode(mvb("rf_manage_call"))}});
        (op, auth, job)
    }

    /// The wrapped calls' `ref` (rule 5: the bytes the Move wrappers rebuild on chain; `relay_ref_vectors` there), the
    /// policy (rule 8), the binding, and the wrapper payload: the call's arguments as the payload's arguments.
    #[test]
    fn aptos_relay_fee_job_checks_ref() {
        let pkg = pkg();
        assert_eq!(relay_marker(&pkg), mva("relay_fee_marker"));
        for (name, salt, wrapper, n) in [
            ("manage", 0x51u8, "relay_manage_signed", 11),
            ("open", 0x52, "relay_mandate_open", 12),
            ("revoke", 0x53, "relay_revoke_signed", 5),
            ("cancel", 0x54, "relay_cancel_signed", 5),
            ("nonces", 0x55, "relay_invalidate_nonces_signed", 6),
            ("nonces_by_bob", 0x56, "relay_invalidate_nonces_signed", 6),
        ] {
            let call = mvb(&format!("rf_{name}_call"));
            assert_eq!(
                relay_ref(4, &pkg, &call, &[salt; 32]).to_vec(),
                mvb(&format!("rf_{name}_ref")),
                "{name}"
            );
            let c = RelayCall::decode(&call).unwrap();
            assert_eq!((c.wrapper, c.args.len()), (wrapper, n), "{name}");
            assert!(
                mv_line(&format!("rf_{name}")).contains(&format!("relayfee::{wrapper}(lane, ")),
                "{name}"
            );
            let mut r = Reader { b: &call, i: 0 };
            r.vec().unwrap();
            assert_eq!(
                c.args.concat(),
                call[r.i..],
                "{name}: the arguments are the call bytes"
            );
        }
        let (op, auth, job) = manage_job();
        let pol = fee_policy();
        let Entry::Fee { call } = entry(&pkg, &pol, &op, &job).unwrap() else {
            panic!("not a fee entry")
        };
        let p = relay_fee_payload(&pkg, &op, &auth, &call);
        let (m, f, args) = decode_entry(&p);
        assert_eq!(
            (m.as_str(), f.as_str(), args.len()),
            ("relayfee", "relay_manage_signed", 20)
        );
        assert_eq!(args[..11], call.args[..]);
        assert_eq!(
            args[11..15],
            decode_entry(&relay_pay_payload(&pkg, &op, &auth)).2[..4],
            "payer, asset, to, amount"
        );
        assert_eq!(
            args[15..17],
            [2000u64.to_le_bytes().to_vec(), bytes(&[0x51; 32])]
        );
        assert_eq!(args[17..], auth_args(&auth));
        assert_eq!(
            addr_hex(&sha3(&p)),
            "0xed7a46258277d794a0d2aeacf6eba6f7a151097f982d9ba10c73bd3300a51c3b",
            "{}",
            alloy::hex::encode(&p)
        );

        let err = |o: &MetaOp, j: &Value, p: &RelayFeePolicy| {
            format!("{:#}", entry(&pkg, p, o, j).unwrap_err())
        };
        // policy (rule 8): router configured and named as relayer, registered token, minimum fee
        assert!(err(
            &op,
            &job,
            &RelayFeePolicy {
                router: None,
                ..pol.clone()
            }
        )
        .contains("params.relay_fee.router"));
        assert!(err(
            &op,
            &job,
            &RelayFeePolicy {
                router: Some([9; 32]),
                ..pol.clone()
            }
        )
        .contains("router"));
        assert!(err(
            &op,
            &job,
            &RelayFeePolicy {
                tokens: vec![],
                ..pol.clone()
            }
        )
        .contains("registered"));
        // the payee rule (T17), per lane: open mode, a fee bound to the lane, elsewhere only sponsored
        let lane = [0x1e; 32];
        relay_payee(&pol, &op, &lane).unwrap();
        relay_payee(
            &pol,
            &MetaOp {
                to: lane,
                ..op.clone()
            },
            &lane,
        )
        .unwrap();
        let elsewhere = MetaOp {
            to: [0x44; 32],
            ..op.clone()
        };
        assert!(
            format!("{:#}", relay_payee(&pol, &elsewhere, &lane).unwrap_err())
                .contains("relay_bound_payee")
        );
        let sponsored = RelayFeePolicy {
            params: crate::config::RelayParams {
                relay_bound_payee: true,
                ..Default::default()
            },
            ..pol.clone()
        };
        relay_payee(&sponsored, &elsewhere, &lane).unwrap();
        // binding: other call bytes, another salt, a lane / nonce off the ref, a wrong `ref`, a plain-relayer payment
        let mut c = mvb("rf_manage_call");
        let n = c.len();
        c[n - 70] ^= 1; // a byte of the KeyOp's envelope
        let mut j = job.clone();
        j["extra"]["call"] = json!(alloy::hex::encode(&c));
        assert!(err(&op, &j, &pol).contains("not bound"), "another call");
        assert!(err(
            &MetaOp {
                extra: vec![0x52; 32],
                ..op.clone()
            },
            &job,
            &pol
        )
        .contains("not bound"));
        assert!(err(
            &MetaOp {
                nonce: 1,
                ..op.clone()
            },
            &job,
            &pol
        )
        .contains("not bound"));
        assert!(err(
            &MetaOp {
                lane: vec![1; 32],
                ..op.clone()
            },
            &job,
            &pol
        )
        .contains("not bound"));
        assert!(
            err(
                &MetaOp {
                    chain_id: 1,
                    ..op.clone()
                },
                &job,
                &pol
            )
            .contains("not bound"),
            "another chain"
        );
        assert!(err(
            &MetaOp {
                relayer: [0; 32],
                ..op.clone()
            },
            &job,
            &pol
        )
        .contains("router"));
        j = job.clone();
        j["ref"] = json!(alloy::hex::encode([1u8; 32]));
        assert!(err(&op, &j, &pol).contains("op.ref"));
        assert!(err(&op, &json!({"kind": "relay_fee"}), &pol).contains("extra.call"));
        // canonical bytes of a wrapped entry only: trailing data, a truncated call, an unknown entry
        let mut c = mvb("rf_manage_call");
        c.push(0);
        assert!(RelayCall::decode(&c).is_err(), "trailing");
        assert!(RelayCall::decode(&c[..c.len() - 2]).is_err(), "truncated");
        let mut c = vec![];
        vec(&mut c, b"meta::relay_pay");
        assert!(RelayCall::decode(&c).is_err(), "not wrapped");
    }

    /// No plain pay / pay-meta to the router marker (rule 4): nobody can spend from it. The router's open-mode
    /// payment (`to == marker`) still passes.
    #[test]
    fn plain_pay_to_the_marker_is_refused() {
        let (op, _, job) = manage_job();
        let pol = fee_policy();
        assert!(
            matches!(entry(&pkg(), &pol, &op, &job), Ok(Entry::Fee { .. })),
            "router open mode"
        );
        for j in [
            json!({}),
            json!({"kind": "pay_meta", "salt": alloy::hex::encode([0u8; 32]), "meta": ""}),
        ] {
            let e = format!("{:#}", entry(&pkg(), &pol, &op, &j).unwrap_err());
            assert!(e.contains("strand"), "{j}: {e}");
        }
        // no router configured: the marker is still derived from the package, so a plain pay to it is refused
        let plain = MetaOp {
            relayer: [0; 32],
            ..op.clone()
        };
        let e = format!(
            "{:#}",
            entry(&pkg(), &RelayFeePolicy::default(), &plain, &json!({})).unwrap_err()
        );
        assert!(e.contains("strand"), "no router configured: {e}");
        let to_beef = MetaOp {
            to: parse_addr("0xbeef").unwrap(),
            ..op
        };
        assert_eq!(
            entry(&pkg(), &pol, &to_beef, &json!({})).unwrap(),
            Entry::Pay
        );
    }

    /// Fix 1: an unknown `op.kind` (a typo of `pay_meta`) is refused, never run as a plain pay.
    #[test]
    fn unknown_job_kind_is_refused() {
        let op = vector_op();
        assert_eq!(
            entry(&pkg(), &RelayFeePolicy::default(), &op, &json!({})).unwrap(),
            Entry::Pay
        );
        for k in [
            json!("pay-meta"),
            json!("pay"),
            json!(""),
            json!(7),
            json!(true),
            json!({}),
        ] {
            let e = format!(
                "{:#}",
                entry(&pkg(), &RelayFeePolicy::default(), &op, &json!({"kind": k})).unwrap_err()
            );
            assert!(e.contains("unknown op.kind"), "{k}: {e}");
        }
        assert!(
            entry(
                &pkg(),
                &RelayFeePolicy::default(),
                &op,
                &json!({"meta": "00"})
            )
            .is_err(),
            "a kind-less job with meta"
        );
    }

    fn relay_cfg(params: &str, tokens: &str) -> ChainCfg {
        toml::from_str(&format!(
            "family = \"aptos\"\nnetwork = \"4\"\nrpc_urls = [\"http://r\"]\nlanes = [0]\ntokens = [{tokens}]\n\
             finality = {{ mode = \"instant\" }}\nparams = {{ package = \"0xb0b\", indexer_url = \"http://i\"{params} }}"
        ))
        .unwrap()
    }

    /// A configured but unparsable or foreign `params.relay_fee.router`, an old fee key, a conversion (no quote on Aptos)
    /// or a malformed token fails at startup.
    #[test]
    fn relay_fee_config_must_parse() {
        let k = [LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()];
        let marker = addr_hex(&relay_marker(&pkg()));
        let eur_id = addr_hex(&mva("eur"));
        let eur = format!("{{ address = \"{eur_id}\", decimals = 6 }}");
        for (t, tokens, what) in [
            (
                ", relay_fee = { router = \"0xzz\" }".to_string(),
                eur.clone(),
                "router",
            ),
            (
                ", relay_fee = { router = 7 }".to_string(),
                eur.clone(),
                "router",
            ),
            (
                ", relay_fee = { router = \"0x5\" }".to_string(),
                eur.clone(),
                "marker",
            ),
            (
                format!(", relay_fee = {{ router = \"{marker}\", min_amount = 9 }}"),
                eur.clone(),
                "RELAY_FEE_OLD_KEY",
            ),
            (
                format!(", relay_fee = {{ router = \"{marker}\", \"{eur_id}\" = {{ charge = true, convert = true, rate = 1 }} }}"),
                eur.clone(),
                "RELAY_FEE_CONVERT_UNSUPPORTED",
            ),
            (
                String::new(),
                "{ address = \"0xnot-hex\", decimals = 6 }".to_string(),
                "tokens",
            ),
        ] {
            let e = AptosAdapter::new(&relay_cfg(&t, &tokens), &k)
                .err()
                .unwrap();
            assert!(format!("{e:#}").contains(what), "{t} {tokens}: {e:#}");
        }
        let a = AptosAdapter::new(
            &relay_cfg(
                &format!(", relay_fee = {{ router = \"{marker}\", \"{eur_id}\" = {{ min_amount = 9 }} }}"),
                &eur,
            ),
            &k,
        )
        .unwrap();
        assert_eq!(
            (
                a.relay_fee.router,
                a.relay_fee.params.tokens[&eur_id].rule.min_amount,
                a.relay_fee.tokens.clone()
            ),
            (Some(relay_marker(&pkg())), 9, vec![mva("eur")])
        );
        assert_eq!(
            AptosAdapter::new(&relay_cfg("", &eur), &k)
                .unwrap()
                .relay_fee
                .router,
            None,
            "no relay_fee: relay-fee jobs refused"
        );
    }

    proptest! {
        #[test]
        fn decoders_never_panic(b in proptest::collection::vec(any::<u8>(), 0..400), s in ".{0,300}", k in ".{0,140}") {
            let _ = MetaOp::decode(&b);
            let _ = parse_auth(&s, &k);
            let _ = parse_auth(&alloy::hex::encode(&b), &k);
            let _ = classify_submit(400, &s);
        }

        /// The new jobs on untrusted input (rule 8): no panic, whatever the bytes / JSON.
        #[test]
        fn relay_fee_and_pay_meta_jobs_never_panic(b in proptest::collection::vec(any::<u8>(), 0..400), kind in 0usize..3,
                                                   s in "\\PC{0,80}", w in 0usize..5, relayer in any::<[u8; 32]>()) {
            let _ = RelayCall::decode(&b);
            let mut c = vec![];
            vec(&mut c, WRAPPED[w].0.as_bytes());
            c.extend_from_slice(&b);
            let _ = RelayCall::decode(&c);
            let hexb = alloy::hex::encode(&b);
            let kind_s = ["pay_meta", "relay_fee", "other"][kind];
            let job = json!({"kind": kind_s, "salt": hexb, "meta": s, "ref": hexb,
                             "extra": {"call": if kind == 1 { alloy::hex::encode(&c) } else { s.clone() }}});
            let op = MetaOp { relayer, ..vector_op() };
            let pol = RelayFeePolicy { router: Some(relayer), tokens: vec![op.asset], params: Default::default() };
            let _ = entry(&pkg(), &pol, &op, &job);
        }

        #[test]
        fn payload_round_trips(amount in any::<u128>(), nonce in any::<u64>(), vu in any::<u64>(), chain in any::<u8>()) {
            let mut op = vector_op();
            op.amount = amount;
            op.nonce = nonce;
            op.valid_until = vu;
            op.chain_id = chain;
            prop_assert_eq!(MetaOp::decode(&op.encode()).unwrap(), op);
        }
    }

    /// scaas-rpc T19a: the Indexer API's key (`indexer_api_key_env`) goes to the indexer only, as before, never to a
    /// fullnode. Control: unset, the indexer gets none.
    #[tokio::test]
    async fn the_indexer_key_goes_to_the_indexer_only() {
        type Seen = std::sync::Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;
        let seen: Seen = Default::default();
        let s2 = seen.clone();
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri, h: axum::http::HeaderMap| {
            let s2 = s2.clone();
            async move {
                s2.lock().unwrap().push((uri.path().to_string(), h.get("authorization").and_then(|v| v.to_str().ok()).map(str::to_string)));
                axum::Json(json!({"data": {"processor_status": [{"last_success_version": 7}], "ledger_infos": [{"chain_id": 4}]}, "chain_id": 4, "block_height": "3"}))
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let cfg = |key: &str| -> ChainCfg {
            toml::from_str(&format!(
                "family = \"aptos\"\nnetwork = \"4\"\nrpc_urls = [\"{url}/v1\"]\nlanes = [0]\n\
                params = {{ package = \"0xb0b\", indexer_url = \"{url}/graphql\"{key} }}"
            ))
            .unwrap()
        };
        std::env::set_var("SCAAS_T19_INDEXER_KEY", "ikey");
        let a = AptosAdapter::new(
            &cfg(", indexer_api_key_env = \"SCAAS_T19_INDEXER_KEY\""),
            &[LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()],
        )
        .unwrap();
        assert_eq!(a.indexed_version().await.unwrap(), 7);
        a.get("").await.unwrap();
        let got = std::mem::take(&mut *seen.lock().unwrap());
        // T24.8 (an expectation corrected, not weakened): endpoint 0's identity read (ledger info, `/v1`) precedes its read
        assert_eq!(
            got,
            [
                // scaas-rpc B-9: the indexer's identity read (its `ledger_infos` chain id) before its first query, keyed too
                ("/graphql".to_string(), Some("Bearer ikey".to_string())),
                ("/graphql".to_string(), Some("Bearer ikey".to_string())),
                ("/v1".to_string(), None),
                ("/v1".to_string(), None)
            ]
        );
        let a = AptosAdapter::new(
            &cfg(""),
            &[LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()],
        )
        .unwrap();
        a.indexed_version().await.unwrap();
        assert_eq!(
            seen.lock().unwrap()[0].1,
            None,
            "control: no key configured"
        );
    }

    // ---- scaas-rpc T19b: ARCH-POS-0015 failover, the first-endpoint carve-out first (F3) ----

    const DOWN: &str = "http://127.0.0.1:9";

    /// What the fake fullnode answers: the payer's Account open, its pay check and the simulate passing; `check_down`: the
    /// pay check unanswered (503).
    #[derive(Clone, Copy)]
    struct Node {
        open: bool,
        check_ok: bool,
        sim_ok: bool,
        check_down: bool,
        /// T24.1: `GET /` (ledger info, the failover's identity read) answers 400 "Move abort…"
        ledger_abort: bool,
    }

    /// A fullnode for `build` and the lane reads: ledger info, views (sequence 0, `exists_at`, `pay_check`, `lane_nonce` 1,
    /// coin balance 100), the gas estimate, the simulate, a landed transaction `0xaa` at version 5 in block 3.
    async fn fullnode(n: Node) -> String {
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri, body: axum::body::Bytes| async move {
            let p = uri.path().trim_start_matches("/v1").to_string();
            let ok = |v: Value| (axum::http::StatusCode::OK, axum::Json(v));
            let f = serde_json::from_slice::<Value>(&body).ok().and_then(|b| b["function"].as_str().map(str::to_string)).unwrap_or_default();
            match p.as_str() {
                "" if n.ledger_abort => (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({"message": "Move abort in 0xb0b::meta: E_FORGED(0x1)"}))),
                "" => ok(json!({"chain_id": 4, "block_height": "3", "ledger_version": "9"})),
                "/estimate_gas_price" => ok(json!({"gas_estimate": 100})),
                "/view" if f.ends_with("::get_sequence_number") => ok(json!(["0"])),
                "/view" if f.ends_with("::exists_at") => ok(json!([n.open])),
                "/view" if f.ends_with("::lane_nonce") => ok(json!(["1"])),
                "/view" if f.ends_with("::balance") => ok(json!(["100"])),
                "/view" if f.ends_with("::pay_check") && n.check_down => (axum::http::StatusCode::SERVICE_UNAVAILABLE, axum::Json(json!({}))),
                "/view" if f.ends_with("::pay_check") && n.check_ok => ok(json!([])),
                "/view" => (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({"message": "Move abort in 0xb0b::meta: E_BAD_SIG(0x6)"}))),
                "/transactions/simulate" if n.sim_ok => ok(json!([{"success": true, "vm_status": "Executed successfully", "gas_used": "10", "gas_unit_price": "100"}])),
                "/transactions/simulate" => ok(json!([{"success": false, "vm_status": "Move abort in 0xb0b::meta: E_NONCE(0x3)"}])),
                "/transactions/by_hash/0xaa" => ok(json!({"type": "user_transaction", "version": "5", "success": true, "vm_status": "Executed successfully",
                                                          "gas_used": "7", "gas_unit_price": "100"})),
                "/blocks/by_version/5" => ok(json!({"block_height": "3"})),
                _ => (axum::http::StatusCode::NOT_FOUND, axum::Json(json!({"message": "not found"}))),
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        url
    }

    /// The fullnode behind `first` endpoints in `rpc_urls`.
    async fn adapter_after(n: Node, first: &[&str]) -> AptosAdapter {
        let url = fullnode(n).await;
        adapter_on(
            &first
                .iter()
                .map(|u| u.to_string())
                .chain([url])
                .collect::<Vec<_>>(),
        )
    }

    fn adapter_on(urls: &[String]) -> AptosAdapter {
        let urls: Vec<String> = urls.iter().map(|u| format!("\"{u}\"")).collect();
        let cfg: ChainCfg = toml::from_str(&format!(
            "family = \"aptos\"\nnetwork = \"4\"\nrpc_urls = [{}]\nlanes = [0]\nparams = {{ package = \"0xb0b\", indexer_url = \"{DOWN}/graphql\" }}",
            urls.join(", ")
        ))
        .unwrap();
        AptosAdapter::new(
            &cfg,
            &[LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()],
        )
        .unwrap()
    }

    /// The vectors' plain pay, valid long enough (the adapter never checks its signature: the contract does).
    fn pay_job() -> Job {
        let op = MetaOp {
            valid_until: u64::MAX / 2,
            ..vector_op()
        };
        serde_json::from_value(
            json!({"id": 7, "kind": "signed_op", "op": {"payload": alloy::hex::encode(op.encode()),
            "contract": addr_hex(&op.contract), "signature": BLOB, "public_key": ALICE_PK}}),
        )
        .unwrap()
    }

    const OPEN: Node = Node {
        open: true,
        check_ok: true,
        sim_ok: true,
        check_down: false,
        ledger_abort: false,
    };

    /// [`pay_job`] with this op, as the pull path hands it.
    fn pay_of(op: MetaOp) -> Value {
        let mut job = json!({"id": 5, "kind": "signed_op", "op": pay_job().op});
        job["op"]["payload"] = json!(alloy::hex::encode(op.encode()));
        job
    }

    fn base() -> MetaOp {
        MetaOp::decode(&alloy::hex::decode(PAYLOAD).unwrap()).unwrap()
    }

    /// This family's row of `every_family_ends_a_refused_job_by_what_was_read`.
    pub(crate) async fn refused_ends() -> Vec<crate::adapter::tests::Ends> {
        let a = adapter_after(OPEN, &[]).await;
        let mut job = pay_of(MetaOp { nonce: 1, ..base() });
        job["op"]["kind"] = json!("of a later release");
        let [undecodable, later] = crate::adapter::tests::without_op(&job);
        let elsewhere = MetaOp {
            nonce: 0,
            chain_id: 9,
            ..base()
        };
        crate::adapter::tests::ends_of(&a, [job, undecodable, pay_of(elsewhere), later]).await
    }

    /// NODE-LANE-0009: a pay that reads, refused for another release's kind: its lane is read first. One of another chain, or on another package's Account, has no reading here.
    #[tokio::test]
    async fn a_refused_aptos_job_ends_by_its_nonce() {
        let a = adapter_after(OPEN, &[]).await;
        let down = adapter_after(OPEN, &[DOWN]).await;
        let job = |nonce| {
            let mut job = pay_of(MetaOp { nonce, ..base() });
            job["op"]["kind"] = json!("of a later release");
            job
        };
        crate::adapter::tests::ends_by_its_nonce(&a, &down, &job, "unknown op.kind").await;
        for other in [
            MetaOp {
                nonce: 0,
                chain_id: 9,
                ..base()
            },
            MetaOp {
                nonce: 0,
                contract: [9; 32],
                ..base()
            },
        ] {
            crate::adapter::tests::ends_without_a_reading(&a, &pay_of(other)).await;
        }
    }

    /// F3: a status, `op_consumed`, the lane sequence, the landed fee and the lane balance are endpoint 0's only: with it down
    /// each is unread (asked again; a lagging endpoint 1's "unknown" is never read, so never `dead`), though endpoint 1 holds
    /// a landed transaction and a consumed lane. Control: endpoint 0 up, each read.
    #[tokio::test]
    async fn aptos_tx_status_op_consumed_and_the_lane_sequence_never_fail_over() {
        let a = adapter_after(OPEN, &[DOWN]).await;
        assert!(
            a.tx_status("0xaa").await.is_err(),
            "unread, never Mined from endpoint 1"
        );
        assert!(a.op_consumed(&pay_job()).await.is_err());
        assert!(a.sequence(0).await.is_err());
        assert!(a.tx_fee("0xaa").await.is_err());
        assert!(a.lane_balance(0).await.is_err());
        assert_eq!(a.failovers(), 0);
        let a = adapter_after(OPEN, &[]).await;
        assert!(
            matches!(
                a.tx_status("0xaa").await.unwrap(),
                TxStatus::Mined { height: 3, .. }
            ),
            "control"
        );
        assert_eq!(a.op_consumed(&pay_job()).await.unwrap(), Some(true));
        assert_eq!(a.sequence(0).await.unwrap(), 0);
        assert_eq!(a.tx_fee("0xaa").await.unwrap(), Some(700));
        assert_eq!(a.lane_balance(0).await.unwrap(), Some(100));
    }

    /// ARCH-POS-0015: `build`'s reads (the sequence and gas price for the simulate, the Account, the pay check, the simulate)
    /// fail over: endpoint 0 down, endpoint 1 builds. A refusal read while a failover endpoint answered is no verdict
    /// (FAILOVER_ANSWER, requeued); a failover endpoint's abort decides nothing (transport); the same on endpoint 0 is the job's.
    #[tokio::test]
    async fn aptos_build_reads_fail_over_and_a_failover_refusal_is_no_verdict() {
        let a = adapter_after(OPEN, &[DOWN]).await;
        let b = a.build(&pay_job(), 0).await.unwrap();
        assert_eq!(b.meta["gas_price"], 100, "built on endpoint 1");
        assert!(a.failovers() > 0);
        let sim_fails = Node {
            sim_ok: false,
            ..OPEN
        };
        match adapter_after(sim_fails, &[DOWN])
            .await
            .build(&pay_job(), 0)
            .await
        {
            Err(SimError::Transport(m)) => assert!(
                m.starts_with("FAILOVER_ANSWER") && m.contains("E_NONCE"),
                "{m}"
            ),
            r => panic!("{r:?}"),
        }
        assert!(
            matches!(adapter_after(sim_fails, &[]).await.build(&pay_job(), 0).await, Err(SimError::Revert(m)) if m.contains("E_NONCE")),
            "control"
        );
        // an unopened Account: the pay check's abort on a failover endpoint is no verdict
        let check_aborts = Node {
            open: false,
            check_ok: false,
            ..OPEN
        };
        assert!(matches!(
            adapter_after(check_aborts, &[DOWN])
                .await
                .build(&pay_job(), 0)
                .await,
            Err(SimError::Transport(_))
        ));
        assert!(
            matches!(adapter_after(check_aborts, &[]).await.build(&pay_job(), 0).await, Err(SimError::Revert(m)) if m.contains("Move abort")),
            "control"
        );
        // endpoint 0 answers every read but the pay check (the counter never moves): endpoint 1's abort still decides nothing
        let first = fullnode(Node {
            open: false,
            check_down: true,
            ..OPEN
        })
        .await;
        let a = adapter_on(&[first, fullnode(check_aborts).await]);
        match a.build(&pay_job(), 0).await {
            Err(SimError::Transport(m)) => assert!(!m.contains("Move abort"), "{m}"),
            r => panic!("a failover endpoint's abort became a verdict: {r:?}"),
        }
        assert_eq!(a.failovers(), 0);
    }

    /// scaas-rpc T24.1 (P1): a later endpoint's "Move abort" never kills a job. Endpoint 0 answers every read but the pay check
    /// (503); endpoint 1's identity read (`GET /`) answers 400 "Move abort…": the failover finds no endpoint, and the error the
    /// pay check reads carries no endpoint's text, so the unsent job is requeued (Transport), never `dead`.
    #[tokio::test]
    async fn aptos_a_later_endpoints_forged_abort_never_kills_the_job() {
        let first = fullnode(Node {
            open: false,
            check_down: true,
            ..OPEN
        })
        .await;
        let forger = fullnode(Node {
            open: false,
            check_ok: false,
            ledger_abort: true,
            ..OPEN
        })
        .await;
        match adapter_on(&[first, forger]).build(&pay_job(), 0).await {
            Err(SimError::Transport(m)) => assert!(!m.contains("Move abort"), "{m}"),
            r => panic!("a later endpoint's text became a verdict: {r:?}"),
        }
    }

    /// scaas-rpc T24.1: the abort is endpoint 0's typed answer (a 400 whose `message` is a Move abort), never a text search:
    /// a 400 whose message is something else is no verdict even when its body quotes "Move abort". Control: the abort.
    #[tokio::test]
    async fn aptos_the_abort_is_read_from_endpoint_0s_typed_answer() {
        let app = axum::Router::new().fallback(|uri: axum::http::Uri, body: axum::body::Bytes| async move {
            let f = serde_json::from_slice::<Value>(&body).ok().and_then(|b| b["function"].as_str().map(str::to_string)).unwrap_or_default();
            let ok = |v: Value| (axum::http::StatusCode::OK, axum::Json(v));
            match uri.path().trim_start_matches("/v1") {
                "" => ok(json!({"chain_id": 4, "block_height": "3", "ledger_version": "9"})),
                "/estimate_gas_price" => ok(json!({"gas_estimate": 100})),
                "/view" if f.ends_with("::get_sequence_number") => ok(json!(["0"])),
                "/view" if f.ends_with("::exists_at") => ok(json!([false])),
                _ => (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({"message": "Invalid input: no such view", "hint": "not a Move abort"}))),
            }
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        assert!(
            matches!(
                adapter_on(&[url]).build(&pay_job(), 0).await,
                Err(SimError::Transport(_))
            ),
            "not an abort: no verdict"
        );
        let aborts = Node {
            open: false,
            check_ok: false,
            ..OPEN
        };
        assert!(
            matches!(adapter_after(aborts, &[]).await.build(&pay_job(), 0).await, Err(SimError::Revert(m)) if m.contains("Move abort")),
            "control"
        );
    }

    /// scaas-rpc T24.3: endpoint 0's answer other than a 400 (a rate limit) is its failure, never its verdict: the read fails
    /// over and endpoint 1 builds the job (endpoint 0 passes its identity read).
    #[tokio::test]
    async fn aptos_endpoint_0_rate_limited_fails_over() {
        let first = crate::adapters::testkit::refusing(
            &fullnode(OPEN).await,
            |p, _| p.trim_end_matches('/') == "/v1",
            429,
            json!({"message": "rate limited"}),
        )
        .await;
        let a = adapter_on(&[first, fullnode(OPEN).await]);
        a.build(&pay_job(), 0).await.unwrap();
        assert!(a.failovers() > 0);
    }

    /// scaas-rpc T24.2 (CLI-RPC-0004): a block endpoint 0 showed is the failover reads' floor: once it reported a transaction mined
    /// at block 9 (or its head there), endpoint 1, at block 3, is skipped by `build`. Control: before that, endpoint 1 builds.
    #[tokio::test]
    async fn aptos_a_mined_status_and_the_head_raise_the_floor() {
        let first = || {
            crate::adapters::testkit::scripted(false, |p, _| match p {
                "/v1" | "/v1/" => {
                    Some(json!({"chain_id": 4, "block_height": "9", "ledger_version": "9"}))
                }
                "/v1/transactions/by_hash/0xaa" => Some(
                    json!({"type": "user_transaction", "version": "5", "success": true, "vm_status": "Executed successfully"}),
                ),
                "/v1/blocks/by_version/5" => Some(json!({"block_height": "9"})),
                _ => None,
            })
        };
        let a = adapter_on(&[format!("{}/v1", first().await), fullnode(OPEN).await]);
        a.build(&pay_job(), 0).await.unwrap();
        assert!(matches!(
            a.tx_status("0xaa").await.unwrap(),
            TxStatus::Mined { height: 9, .. }
        ));
        assert!(
            matches!(a.build(&pay_job(), 0).await, Err(SimError::Transport(_))),
            "endpoint 1 below block 9: skipped"
        );
        let a = adapter_on(&[format!("{}/v1", first().await), fullnode(OPEN).await]);
        let _ = a.final_head().await;
        assert!(
            matches!(a.build(&pay_job(), 0).await, Err(SimError::Transport(_))),
            "the head: the same floor"
        );
    }

    /// scaas-rpc T24.8 (CLI-RPC-0003): endpoint 0 passes its identity before its own reads: one of another network (chain id 5) answers
    /// no status read (refused unread). Control: the same endpoint of this network answers it.
    #[tokio::test]
    async fn aptos_endpoint_0_of_another_network_answers_no_read() {
        fn tx(p: &str, id: u64) -> Option<Value> {
            match p {
                "/v1" | "/v1/" => Some(json!({"chain_id": id, "block_height": "3"})),
                "/v1/transactions/by_hash/0xaa" => Some(
                    json!({"type": "user_transaction", "version": "5", "success": true, "vm_status": "Executed successfully"}),
                ),
                "/v1/blocks/by_version/5" => Some(json!({"block_height": "3"})),
                _ => None,
            }
        }
        let other = crate::adapters::testkit::scripted(false, |p, _| tx(p, 5)).await;
        assert!(adapter_on(&[format!("{other}/v1")])
            .tx_status("0xaa")
            .await
            .is_err());
        let this = crate::adapters::testkit::scripted(false, |p, _| tx(p, 4)).await;
        assert!(
            matches!(
                adapter_on(&[format!("{this}/v1")])
                    .tx_status("0xaa")
                    .await
                    .unwrap(),
                TxStatus::Mined { .. }
            ),
            "control"
        );
    }

    /// scaas-rpc T24.4 (CLI-RPC-0005, owner 2026-11-18): a gas unit price above `params.max_gas_unit_price` is no verdict
    /// (`Transport`); at the cap the job is built.
    #[tokio::test]
    async fn aptos_a_gas_price_above_the_cap_is_refused() {
        let on = |cap: u64| {
            let url = fullnode(OPEN);
            async move {
                let cfg: ChainCfg = toml::from_str(&format!(
                    "family = \"aptos\"\nnetwork = \"4\"\nrpc_urls = [\"{}\"]\nlanes = [0]\nparams = {{ package = \"0xb0b\", indexer_url = \"{DOWN}/graphql\", max_gas_unit_price = {cap} }}",
                    url.await
                ))
                .unwrap();
                AptosAdapter::new(
                    &cfg,
                    &[LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()],
                )
                .unwrap()
            }
        };
        match on(99).await.build(&pay_job(), 0).await {
            Err(SimError::Transport(m)) => assert!(m.contains("max_gas_unit_price"), "{m}"),
            r => panic!("{r:?}"),
        }
        assert_eq!(
            on(100).await.build(&pay_job(), 0).await.unwrap().meta["gas_price"],
            100,
            "at the cap"
        );
    }

    /// A fullnode whose answers name the ledger time `at` (`None`: no such header): the Account open or not, its lane's next nonce,
    /// the simulation's `vm_status`.
    async fn ledger_node(
        at: Option<u64>,
        open: bool,
        next: u64,
        sim: &'static str,
    ) -> AptosAdapter {
        ledger_node_at([at; 2], open, next, sim).await
    }
    /// The same, the answer of `exists_at` and every other one each at its own time.
    async fn ledger_node_at(
        at: [Option<u64>; 2],
        open: bool,
        next: u64,
        sim: &'static str,
    ) -> AptosAdapter {
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri, b: axum::body::Bytes| async move {
            let f = serde_json::from_slice::<Value>(&b).unwrap_or_default()["function"].clone();
            let f = f.as_str().unwrap_or_default().rsplit("::").next().unwrap_or_default().to_string();
            let (code, v) = match (uri.path().trim_start_matches("/v1").trim_end_matches('/'), f.as_str()) {
                ("", _) => (200, json!({"chain_id": 4, "block_height": "3", "ledger_version": "9", "ledger_timestamp": "7999999"})),
                ("/estimate_gas_price", _) => (200, json!({"gas_estimate": 100})),
                ("/view", "get_sequence_number") => (200, json!(["0"])),
                ("/view", "exists_at") => (200, json!([open])),
                ("/view", "lane_nonce") if open => (200, json!([next.to_string()])),
                ("/view", "pay_check") => (400, json!({"message": "Move abort in 0xb0b::meta: EEXPIRED(0x2)"})),
                ("/transactions/simulate", _) => (200, json!([{"success": false, "vm_status": sim}])),
                (p, f) => (500, json!({"message": format!("{p} {f}")})),
            };
            let mut h = axum::http::HeaderMap::new();
            if let Some(t) = at[usize::from(f != "exists_at")] {
                h.insert("X-Aptos-Ledger-Version", "9".parse().unwrap());
                h.insert("X-Aptos-Ledger-TimestampUsec", (t * 1_000_000 + 999_999).to_string().parse().unwrap());
            }
            (axum::http::StatusCode::from_u16(code).unwrap(), h, axum::Json(v))
        });
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        adapter_on(&[url])
    }
    fn job_until(valid_until: u64) -> Job {
        let op = MetaOp {
            valid_until,
            nonce: 0,
            ..vector_op()
        };
        let mut job = pay_job();
        let o = job.op.as_mut().unwrap();
        o["payload"] = json!(alloy::hex::encode(op.encode()));
        o["valid_until"] = json!(5);
        job
    }

    /// A fullnode at `at` (version, seconds) that refuses every send with `refusal`: the lane's sequence and balance, the payer's lane.
    async fn refusing(
        at: Option<(u64, u64)>,
        refusal: &'static str,
        [next, balance, mark]: [u64; 3],
    ) -> AptosAdapter {
        let app = axum::Router::new().fallback(
            move |uri: axum::http::Uri, b: axum::body::Bytes| async move {
                let f = serde_json::from_slice::<Value>(&b).unwrap_or_default()["function"].clone();
                let f = f
                    .as_str()
                    .unwrap_or_default()
                    .rsplit("::")
                    .next()
                    .unwrap_or_default()
                    .to_string();
                let (code, v) = match (
                    uri.path().trim_start_matches("/v1").trim_end_matches('/'),
                    f.as_str(),
                ) {
                    ("", _) => (
                        200,
                        json!({"chain_id": 4, "block_height": "3", "ledger_version": "9"}),
                    ),
                    ("/view", "get_sequence_number") => (200, json!([next.to_string()])),
                    ("/view", "balance") => (200, json!([balance.to_string()])),
                    ("/view", "exists_at") => (200, json!([true])),
                    ("/view", "lane_nonce") => (200, json!([mark.to_string()])),
                    ("/transactions", _) => {
                        (400, json!({"message": refusal, "error_code": "vm_error"}))
                    }
                    (p, f) => (500, json!({"message": format!("{p} {f}")})),
                };
                let mut h = axum::http::HeaderMap::new();
                if let Some((v, t)) = at {
                    h.insert("X-Aptos-Ledger-Version", v.to_string().parse().unwrap());
                    h.insert(
                        "X-Aptos-Ledger-TimestampUsec",
                        (t * 1_000_000).to_string().parse().unwrap(),
                    );
                }
                (
                    axum::http::StatusCode::from_u16(code).unwrap(),
                    h,
                    axum::Json(v),
                )
            },
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        adapter_on(&[url])
    }

    /// NODE-LANE-0026, 4: a refused send is no outcome until the lane's sequence is used or the bytes expired, and whose failure it is
    /// follows its name and the lane's balance; once the sequence is used the bytes can never land.
    #[tokio::test]
    async fn a_refused_aptos_send_keeps_its_hash_until_it_expires() {
        const FEE: &str =
            "Invalid transaction: Type: Validation Code: INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE";
        const OLD: &str = "Invalid transaction: Type: Validation Code: SEQUENCE_NUMBER_TOO_OLD";
        const NEW: &str = "Invalid transaction: Type: Validation Code: SEQUENCE_NUMBER_TOO_NEW";
        const SIZE: &str =
            "Invalid transaction: Type: Validation Code: EXCEEDED_MAX_TRANSACTION_SIZE";
        let until = now() + 60;
        for (refusal, next, balance, cause) in [
            (FEE, 4, 199, Some(Cause::Balance(200))),
            (FEE, 4, 200, Some(Cause::Job)),
            (NEW, 4, 0, Some(Cause::Slot)),
            (SIZE, 4, 0, Some(Cause::Job)),
            (OLD, 5, 0, None),
        ] {
            let a = refusing(Some((9, until)), refusal, [next, balance, 0]).await;
            let sender = a.lane_addr(0).unwrap();
            let raw = raw_tx(&sender, 4, &[0; 40], 2, 100, until, 4);
            let s = Signed {
                job_id: 5,
                tx_id: "0x11".into(),
                raw: signed_tx(&raw, &[1; 32], &[2; 64]),
                valid_until: 0,
                sequence: 4,
            };
            let e = a.submit(&s).await.unwrap_err();
            let Some(cause) = cause else {
                assert!(e.is::<Rejected>(), "{e:#}");
                continue;
            };
            let u = e
                .downcast_ref::<Unused>()
                .unwrap_or_else(|| panic!("{e:#}"));
            assert_eq!((u.height, u.cause), (9, cause), "{refusal}");
            assert_eq!(a.refused.lock().unwrap()["0x11"], until);
        }
        let a = refusing(None, SIZE, [4, 0, 0]).await;
        let raw = raw_tx(&a.lane_addr(0).unwrap(), 4, &[0; 40], 2, 100, until, 4);
        let s = Signed {
            job_id: 5,
            tx_id: "0x11".into(),
            raw: signed_tx(&raw, &[1; 32], &[2; 64]),
            valid_until: 0,
            sequence: 4,
        };
        let e = a.submit(&s).await.unwrap_err();
        assert!(
            !e.is::<Unused>() && !e.is::<Rejected>(),
            "no version: {e:#}"
        );
    }

    /// NODE-LANE-0026, 1 and 2: the sequence and the payer's lane are read at the failure's version or later. Without a mark a used
    /// sequence says nothing; the time past the bytes' expiration does.
    #[tokio::test]
    async fn an_aptos_end_reads_from_the_failures_version() {
        let failed = json!({"version": "9", "success": false, "vm_status": "Move abort in 0xb0b::meta: 0x4"});
        let st = classify_committed(&failed, 3).unwrap();
        assert!(
            matches!(
                st,
                TxStatus::Reverted {
                    height: Some(9),
                    ..
                }
            ),
            "{st:?}"
        );
        let a = refusing(Some((9, 1_000)), "", [5, 0, 1]).await;
        a.refused.lock().unwrap().insert("0x11".into(), 999);
        a.refused.lock().unwrap().insert("0x12".into(), 1_000);
        for (tx, nonce, height, marked, over) in [
            ("0x12", 4, 9, true, Some(true)),
            ("0x12", 5, 9, true, Some(false)),
            ("0x12", 4, 10, true, None),
            ("0x12", 4, 9, false, Some(false)),
            ("0x13", 4, 9, false, Some(false)),
            ("0x11", 5, 9, false, Some(true)),
        ] {
            let r = a.over(0, tx, nonce, height, marked).await.ok();
            assert_eq!(r, over, "{tx} {nonce} {height} {marked}");
        }
        let job: Job = serde_json::from_value(pay_of(MetaOp { nonce: 0, ..base() })).unwrap();
        assert_eq!(a.op_consumed_from(&job, 9).await.unwrap(), Some(true));
        assert!(a.op_consumed_from(&job, 10).await.is_err());
        let unnamed = refusing(None, "", [5, 0, 1]).await;
        assert!(unnamed.op_consumed_from(&job, 9).await.is_err());
        assert!(unnamed.over(0, "0x12", 4, 9, true).await.is_err());
    }

    /// NODE-LANE-0009, submit-lanes.md#expiry-family-read, 2 and #expiry-retention: the lane's answer names its own time (the ledger
    /// info, `GET /`, says another here); without it unread; past the prune delay an absent lane is out of reach.
    #[tokio::test]
    async fn the_expiry_read_takes_its_time_from_the_answer() {
        const D: u64 = 1_900_000_000;
        let (until, last, job) = (Bound::Time(D), D + PRUNE_DELAY_S, job_until(D));
        for (t, open, next, want) in [
            (D + 1, true, 0, Expiry::Unspent(until, true)),
            (D + 1, false, 0, Expiry::Unspent(until, true)),
            (D, true, 0, Expiry::Unspent(until, false)),
            (D + 1, true, 1, Expiry::Spent),
            (last, true, 0, Expiry::Unspent(until, true)),
            (last + 1, true, 0, Expiry::OutOfReach),
            (last + 1, false, 0, Expiry::OutOfReach),
            (last + 1, true, 1, Expiry::Spent),
        ] {
            let a = ledger_node(Some(t), open, next, "").await;
            assert_eq!(a.job_valid_until(&job), D);
            let r = a.expiry(&job, 0).await.unwrap();
            assert_eq!(r, want, "{t} {open} {next}");
        }
        let a = ledger_node(None, true, 0, "").await;
        assert!(a.expiry(&job, 0).await.is_err(), "no time");
        // an unreadable job: the ledger's own time, and the longest expiration this lane signs
        assert_eq!(a.unread_clock().await.unwrap(), (7, a.ttl));
        let source = include_str!("../../../smartcontracts/move/aptos/sources/meta.move");
        assert!(
            source.contains("const PRUNE_DELAY_S: u64 = 2_592_000;") && PRUNE_DELAY_S == 2_592_000
        );
    }

    /// submit-lanes.md#expiry-family-read, 2: the account and the lane are two answers: each is past the deadline, or the read is not,
    /// and both are inside the time a lane is kept.
    #[tokio::test]
    async fn both_answers_are_past_the_deadline() {
        const D: u64 = 1_900_000_000;
        let (until, last, job) = (Bound::Time(D), D + PRUNE_DELAY_S, job_until(D));
        for (at, want) in [
            ([D, D + 1], Expiry::Unspent(until, false)),
            ([D + 1, D], Expiry::Unspent(until, false)),
            ([D + 1, D + 2], Expiry::Unspent(until, true)),
            ([D + 1, last + 1], Expiry::OutOfReach),
            ([last + 1, D + 1], Expiry::OutOfReach),
        ] {
            let a = ledger_node_at(at.map(Some), true, 0, "").await;
            assert_eq!(a.expiry(&job, 0).await.unwrap(), want, "{at:?}");
        }
        let a = ledger_node_at([Some(D + 1), None], true, 0, "").await;
        assert!(a.expiry(&job, 0).await.is_err(), "one answer names no time");
    }

    /// submit-lanes.md#expiry-family-read, 5: `EEXPIRED` is the op's or a wrapped call's own, and no answer names the time of the state
    /// that refused, whatever its headers say: the refusal is put back, uncounted, under its own name, and the final read past the op's
    /// deadline ends the job. The lane transaction's own expiration, set by this node's clock, is no verdict.
    #[tokio::test]
    async fn an_expiry_refusal_without_a_clock_ends_nothing() {
        use crate::guard::{Verdict, EXPIRY_NOT_PAST};
        const EXPIRED: &str = "Move abort in 0xb0b::meta: EEXPIRED(0x2): ";
        const NUMBER: &str = "Move abort in 0xb0b::meta: 0x2";
        let d = now() + 600;
        // the ledger's time, the Account open (else `pay_check` refuses), the simulation's status, how the job ends
        for (t, open, sim, end) in [
            (d, true, EXPIRED, EXPIRY_NOT_PAST),
            (d, true, NUMBER, EXPIRY_NOT_PAST),
            (d, false, "", EXPIRY_NOT_PAST),
            (d + 1, true, EXPIRED, "Move abort"),
            (
                d,
                true,
                "Move abort in 0xb0b::meta: ENONCE(0x3): ",
                "simulation",
            ),
            (d, true, "Move abort in 0xb0b::meta: 0x20", "simulation"),
        ] {
            let (a, job) = (ledger_node(Some(t), open, 0, sim).await, job_until(d));
            let SimError::Revert(r) = a.build(&job, 0).await.unwrap_err() else {
                panic!("{sim}: not a refusal");
            };
            match crate::adapter::tests::refused_after_a_send(&a, &job, r).await {
                Verdict::Hold(e, _) if end == EXPIRY_NOT_PAST => {
                    assert!(e.starts_with(end) && e.contains("Move abort"), "{e}")
                }
                Verdict::Dead(e) => assert!(e.starts_with(end), "{end}: {e}"),
                v => panic!("{t} {sim}: {v:?}"),
            }
        }
        let a = ledger_node(Some(d), true, 0, "TRANSACTION_EXPIRED").await;
        let r = a.build(&job_until(d), 0).await;
        assert!(matches!(r, Err(SimError::Transport(_))), "{r:?}");
    }
}
