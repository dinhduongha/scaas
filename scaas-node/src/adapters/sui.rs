//! Sui (R64; thiết kế `docs/history/specs/2026-10-03-net-sui.md` §6). Job `signed_op` mang BCS của
//! `scaas::meta::MetaOp` + chữ ký serialized của ví (base64). Lane = địa chỉ ed25519 của relayer, vừa là
//! sender vừa là chủ gas (không sponsored). PTB BCS dựng TẠI ĐÂY — không ký bytes do RPC dựng (RS7-5).
//! Sui không có sequence tài khoản: một tx bay mỗi lane là đủ (gas coin của lane không bao giờ nằm
//! trong hai tx đã ký khác nhau ⇒ không equivocation); gửi lại = cùng bytes.
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};

use crate::adapter::{
    signed_op, Built, ChainAdapter, Expiry, Family, Head, Lane, NoReading, NotLanded, Rejected,
    Signed, TxStatus,
};
use crate::adapters::evm::{building, BUILDING};
use crate::chain::SimError;
use crate::config::ChainCfg;
use crate::external_pull::Job;
use crate::guard::LANE_JOURNAL_FULL;
use crate::signer::{blake2b256, LocalSigner, Signer};
use crate::typed::Bound;
use scaas_rpc::family::FamilyError;

pub type Addr = [u8; 32];

const DOMAIN: &[u8] = b"scaas.metaop.v1";
const OP_PAY: u8 = 0;
const FLAG_ED25519: u8 = 0;
const FLAG_SECP256R1: u8 = 2;
const FLAG_PASSKEY: u8 = 6;
const DEFAULT_BUDGET: u64 = 50_000_000;
const CLOCK_VERSION: u64 = 1;
/// A dry run that failed, before the node's text for it.
const DRY_RUN: &str = "DRY_RUN_REFUSED";
/// How many of a lane's transactions may be unresolved at once; at this many it signs no more, under [`LANE_JOURNAL_FULL`], and drops none.
const JOURNAL_MAX: usize = 16;
/// Độ dài phần chữ ký lane (`0x00 ‖ sig64 ‖ pk32`) nối sau tx bytes trong `Signed::raw`.
const LANE_SIG_LEN: usize = 97;

// ------------------------------------------------------------------ BCS

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, i: 0 }
    }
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
    fn uleb(&mut self) -> Result<usize> {
        let (mut n, mut shift) = (0usize, 0u32);
        loop {
            let b = self.u8()?;
            if shift > 28 {
                bail!("uleb128 too long");
            }
            n |= ((b & 0x7f) as usize) << shift;
            if b & 0x80 == 0 {
                return Ok(n);
            }
            shift += 7;
        }
    }
    fn vec(&mut self) -> Result<Vec<u8>> {
        let n = self.uleb()?;
        Ok(self.take(n)?.to_vec())
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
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
    fn done(&self) -> Result<()> {
        if self.i != self.b.len() {
            bail!("trailing bytes");
        }
        Ok(())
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

pub fn parse_addr(s: &str) -> Result<Addr> {
    let h = s.strip_prefix("0x").unwrap_or(s);
    if h.is_empty() || h.len() > 64 {
        bail!("bad Sui address {s}");
    }
    let mut a = [0u8; 32];
    alloy::hex::decode_to_slice(format!("{h:0>64}"), &mut a)
        .with_context(|| format!("bad Sui address {s}"))?;
    Ok(a)
}

pub fn addr_hex(a: &[u8]) -> String {
    format!("0x{}", alloy::hex::encode(a))
}

// ------------------------------------------------------------------ payload

/// `scaas::meta::MetaOp` (BCS). `domain` cố định nên không lưu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaOp {
    pub network: Vec<u8>,
    pub contract: Addr,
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
        let mut r = Reader::new(b);
        if r.vec()? != DOMAIN {
            bail!("not a scaas.metaop.v1 payload");
        }
        let op = Self {
            network: r.vec()?,
            contract: r.addr()?,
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
        r.done()?;
        if op.pay_ref.len() != 32 || op.lane.len() != 32 || op.extra.len() != 32 {
            bail!("pay_ref, lane and extra are 32 bytes");
        }
        Ok(op)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        vec(&mut o, DOMAIN);
        vec(&mut o, &self.network);
        o.extend_from_slice(&self.contract);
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

/// Digest ví Sui ký trong `signPersonalMessage`: intent (3,0,0) ‖ BCS(vector<u8>).
pub fn personal_digest(msg: &[u8]) -> [u8; 32] {
    let mut b = vec![3u8, 0, 0];
    vec(&mut b, msg);
    blake2b256(&b)
}

/// `scaas::auth::Auth` tách từ chữ ký serialized của Sui.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    pub flag: u8,
    pub sig: Vec<u8>,
    pub public_key: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
}

/// `flag ‖ sig64 ‖ pk` (ed25519 32 / secp256k1, secp256r1 33) hoặc passkey `0x06 ‖ bcs(PasskeyAuthenticator)`.
pub fn parse_signature(b64: &str) -> Result<Auth> {
    let raw = B64.decode(b64.trim())?;
    let (&flag, rest) = raw
        .split_first()
        .ok_or_else(|| anyhow!("empty signature"))?;
    match flag {
        0..=2 => {
            let pk_len = if flag == FLAG_ED25519 { 32 } else { 33 };
            if rest.len() != 64 + pk_len {
                bail!("bad signature length");
            }
            Ok(Auth {
                flag,
                sig: rest[..64].to_vec(),
                public_key: rest[64..].to_vec(),
                authenticator_data: vec![],
                client_data_json: vec![],
            })
        }
        FLAG_PASSKEY => {
            let mut r = Reader::new(rest);
            let (ad, cd, user) = (r.vec()?, r.vec()?, r.vec()?);
            r.done()?;
            if user.len() != 98 || user[0] != FLAG_SECP256R1 {
                bail!("bad passkey user signature");
            }
            Ok(Auth {
                flag,
                sig: user[1..65].to_vec(),
                public_key: user[65..].to_vec(),
                authenticator_data: ad,
                client_data_json: cd,
            })
        }
        f => bail!("unsupported signature scheme {f}"),
    }
}

/// `0xADDR::module::Name` (không generic) ⇒ BCS TypeTag::Struct.
pub fn type_tag(s: &str) -> Result<Vec<u8>> {
    let mut it = s.split("::");
    let (Some(a), Some(m), Some(n), None) = (it.next(), it.next(), it.next(), it.next()) else {
        bail!("bad coin type {s}");
    };
    let ident = |x: &str| !x.is_empty() && x.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !ident(m) || !ident(n) {
        bail!("bad coin type {s}");
    }
    let mut o = vec![7u8];
    o.extend_from_slice(&parse_addr(a)?);
    vec(&mut o, m.as_bytes());
    vec(&mut o, n.as_bytes());
    uleb(&mut o, 0);
    Ok(o)
}

// ------------------------------------------------------------------ transaction

pub struct ObjRef {
    pub id: Addr,
    pub version: u64,
    pub digest: [u8; 32],
}

fn pure(bcs: &[u8]) -> Vec<u8> {
    let mut o = vec![0u8];
    vec(&mut o, bcs);
    o
}

fn pure_vec(b: &[u8]) -> Vec<u8> {
    let mut inner = Vec::new();
    vec(&mut inner, b);
    pure(&inner)
}

fn shared(id: &Addr, isv: u64, mutable: bool) -> Vec<u8> {
    let mut o = vec![1u8, 1u8];
    o.extend_from_slice(id);
    o.extend_from_slice(&isv.to_le_bytes());
    o.push(mutable as u8);
    o
}

fn clock_input() -> Vec<u8> {
    let mut clock = [0u8; 32];
    clock[31] = 6;
    shared(&clock, CLOCK_VERSION, false)
}

/// `Argument::Input(i)`.
fn input(i: u16) -> [u8; 3] {
    [1u8, i as u8, (i >> 8) as u8]
}

/// `Argument::Result(i)`.
fn result(i: u16) -> [u8; 3] {
    [2u8, i as u8, (i >> 8) as u8]
}

fn move_call(
    package: &Addr,
    module: &str,
    function: &str,
    tags: &[&[u8]],
    args: &[[u8; 3]],
) -> Vec<u8> {
    let mut o = vec![0u8];
    o.extend_from_slice(package);
    vec(&mut o, module.as_bytes());
    vec(&mut o, function.as_bytes());
    uleb(&mut o, tags.len());
    tags.iter().for_each(|t| o.extend_from_slice(t));
    uleb(&mut o, args.len());
    args.iter().for_each(|a| o.extend_from_slice(a));
    o
}

/// `TransactionData::V1(ProgrammableTransaction{inputs, commands})`, sender = gas owner, valid to the end of
/// epoch `expires` (NET-SUI-0010).
fn tx_data(
    inputs: &[Vec<u8>],
    commands: &[Vec<u8>],
    sender: &Addr,
    gas: &ObjRef,
    price: u64,
    budget: u64,
    expires: u64,
) -> Vec<u8> {
    let mut o = vec![0u8, 0u8]; // TransactionData::V1, TransactionKind::ProgrammableTransaction
    uleb(&mut o, inputs.len());
    inputs.iter().for_each(|i| o.extend_from_slice(i));
    uleb(&mut o, commands.len());
    commands.iter().for_each(|c| o.extend_from_slice(c));
    o.extend_from_slice(sender);
    uleb(&mut o, 1); // gas payment
    o.extend_from_slice(&gas.id);
    o.extend_from_slice(&gas.version.to_le_bytes());
    vec(&mut o, &gas.digest);
    o.extend_from_slice(sender); // gas owner
    o.extend_from_slice(&price.to_le_bytes());
    o.extend_from_slice(&budget.to_le_bytes());
    o.push(1); // TransactionExpiration::Epoch
    o.extend_from_slice(&expires.to_le_bytes());
    o
}

fn auth_inputs(sig: &[u8], ad: &[u8], cd: &[u8]) -> [Vec<u8>; 3] {
    [pure_vec(sig), pure_vec(ad), pure_vec(cd)]
}

/// `TransactionData::V1(ProgrammableTransaction[auth::new, meta::relay_pay<T>])`.
#[allow(clippy::too_many_arguments)]
pub fn pay_tx(
    package: &Addr,
    op: &MetaOp,
    auth: &Auth,
    account_isv: u64,
    coin_tag: &[u8],
    sender: &Addr,
    gas: &ObjRef,
    price: u64,
    budget: u64,
    expires: u64,
) -> Vec<u8> {
    let mut inputs =
        auth_inputs(&auth.sig, &auth.authenticator_data, &auth.client_data_json).to_vec(); // 0..2
    inputs.extend([
        shared(&op.contract, account_isv, true), // 3 account
        pure(&op.to),                            // 4
        pure(&op.amount.to_le_bytes()),          // 5
        pure_vec(&op.pay_ref),                   // 6
        pure_vec(&op.lane),                      // 7
        pure(&op.nonce.to_le_bytes()),           // 8
        pure(&op.valid_until.to_le_bytes()),     // 9
        pure(&op.relayer),                       // 10
        pure_vec(&op.extra),                     // 11
        clock_input(),                           // 12
    ]);
    let auth_new = move_call(package, "auth", "new", &[], &[input(0), input(1), input(2)]);
    let relay = move_call(
        package,
        "meta",
        "relay_pay",
        &[coin_tag],
        &[
            input(3),
            input(4),
            input(5),
            input(6),
            input(7),
            input(8),
            input(9),
            input(10),
            input(11),
            result(0),
            input(12),
        ],
    );
    tx_data(
        &inputs,
        &[auth_new, relay],
        sender,
        gas,
        price,
        budget,
        expires,
    )
}

/// CTR-MTX-0026: `[auth::new, meta::relay_pay_meta<T>(account, to, amount, salt, meta, valid_until, relayer, extra, auth,
/// clock)]`; `pay_ref`, `lane`, `nonce` are derived on chain.
#[allow(clippy::too_many_arguments)]
pub fn pay_meta_tx(
    package: &Addr,
    op: &MetaOp,
    auth: &Auth,
    salt: &[u8],
    meta: &[u8],
    account_isv: u64,
    coin_tag: &[u8],
    sender: &Addr,
    gas: &ObjRef,
    price: u64,
    budget: u64,
    expires: u64,
) -> Vec<u8> {
    let mut inputs =
        auth_inputs(&auth.sig, &auth.authenticator_data, &auth.client_data_json).to_vec(); // 0..2
    inputs.extend([
        shared(&op.contract, account_isv, true), // 3 account
        pure(&op.to),                            // 4
        pure(&op.amount.to_le_bytes()),          // 5
        pure_vec(salt),                          // 6
        pure_vec(meta),                          // 7
        pure(&op.valid_until.to_le_bytes()),     // 8
        pure(&op.relayer),                       // 9
        pure_vec(&op.extra),                     // 10
        clock_input(),                           // 11
    ]);
    let auth_new = move_call(package, "auth", "new", &[], &[input(0), input(1), input(2)]);
    let relay = move_call(
        package,
        "meta",
        "relay_pay_meta",
        &[coin_tag],
        &[
            input(3),
            input(4),
            input(5),
            input(6),
            input(7),
            input(8),
            input(9),
            input(10),
            result(0),
            input(11),
        ],
    );
    tx_data(
        &inputs,
        &[auth_new, relay],
        sender,
        gas,
        price,
        budget,
        expires,
    )
}

// ------------------------------------------------------------------ CTR-MTX-0026 / -0027 (spec §6.2, §7.2)

const ORDER_DOMAIN: &[u8] = b"scaas.order.v1";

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

/// `derived_object::derive_address(registry, owner)`: the id of `Account<T>` of `owner` under `Registry<T>`.
pub fn derive_account(registry: &Addr, owner: &Addr) -> Addr {
    let mut b = vec![0xf0u8];
    b.extend_from_slice(registry);
    b.extend_from_slice(&32u64.to_le_bytes());
    b.extend_from_slice(owner);
    // TypeTag of `0x2::derived_object::DerivedObjectKey<address>`
    b.push(7);
    b.extend_from_slice(&parse_addr("0x2").expect("0x2"));
    vec(&mut b, b"derived_object");
    vec(&mut b, b"DerivedObjectKey");
    b.extend_from_slice(&[1, 4]);
    blake2b256(&b)
}

/// `scaas::dex::Order` (BCS, the bytes the maker signed; `domain` = `scaas.order.v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub network: Vec<u8>,
    pub market: Addr,
    pub maker: Addr,
    pub taker: Addr,
    pub sell_type: Vec<u8>,
    pub buy_type: Vec<u8>,
    pub sell_amount: u64,
    pub buy_amount: u64,
    pub nonce: u128,
    pub expiry: u64,
    pub max_fee_ppm: u32,
    pub flags: u8,
    pub relayer: Addr,
}

impl Order {
    fn read(r: &mut Reader) -> Result<Self> {
        if r.vec()? != ORDER_DOMAIN {
            bail!("not a scaas.order.v1 order");
        }
        Ok(Self {
            network: r.vec()?,
            market: r.addr()?,
            maker: r.addr()?,
            taker: r.addr()?,
            sell_type: r.vec()?,
            buy_type: r.vec()?,
            sell_amount: r.u64()?,
            buy_amount: r.u64()?,
            nonce: r.u128()?,
            expiry: r.u64()?,
            max_fee_ppm: r.u32()?,
            flags: r.u8()?,
            relayer: r.addr()?,
        })
    }

    /// `dex::new_order`'s 13 pure arguments (the domain is set on chain).
    fn inputs(&self) -> Vec<Vec<u8>> {
        vec![
            pure_vec(&self.network),
            pure(&self.market),
            pure(&self.maker),
            pure(&self.taker),
            pure_vec(&self.sell_type),
            pure_vec(&self.buy_type),
            pure(&self.sell_amount.to_le_bytes()),
            pure(&self.buy_amount.to_le_bytes()),
            pure(&self.nonce.to_le_bytes()),
            pure(&self.expiry.to_le_bytes()),
            pure(&self.max_fee_ppm.to_le_bytes()),
            pure(&[self.flags]),
            pure(&self.relayer),
        ]
    }

    fn write(&self, o: &mut Vec<u8>) {
        vec(o, ORDER_DOMAIN);
        vec(o, &self.network);
        o.extend_from_slice(&self.market);
        o.extend_from_slice(&self.maker);
        o.extend_from_slice(&self.taker);
        vec(o, &self.sell_type);
        vec(o, &self.buy_type);
        o.extend_from_slice(&self.sell_amount.to_le_bytes());
        o.extend_from_slice(&self.buy_amount.to_le_bytes());
        o.extend_from_slice(&self.nonce.to_le_bytes());
        o.extend_from_slice(&self.expiry.to_le_bytes());
        o.extend_from_slice(&self.max_fee_ppm.to_le_bytes());
        o.push(self.flags);
        o.extend_from_slice(&self.relayer);
    }
}

/// A fee-less signed entry of `scaas` that `scaas::relayfee` wraps (`relay_<entry>`), with its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wrapped {
    Manage {
        account: Addr,
        action: u8,
        scheme: u8,
        public_key: Vec<u8>,
        rp_id_hash: Vec<u8>,
        origin: Vec<u8>,
        guardian: Addr,
        valid_until: u64,
    },
    RevokeWithSig {
        mandate: Addr,
        valid_until: u64,
    },
    Cancel {
        market: Addr,
        account: Addr,
        order: Order,
    },
    InvalidateNonces {
        market: Addr,
        account: Addr,
        min_nonce: u128,
    },
}

/// The wrapped call: `call = bcs(name) ‖ bcs(each argument)`, the entry's `Auth` last (sig, authenticator_data,
/// client_data_json) — the bytes `relayfee` hashes into `ref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayCall {
    pub entry: Wrapped,
    pub auth: [Vec<u8>; 3],
}

impl RelayCall {
    /// Exactly one wrapped entry's call, canonical BCS (re-encoding gives the same bytes), nothing after it.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let entry = match r.vec()?.as_slice() {
            b"meta::manage" => Wrapped::Manage {
                account: r.addr()?,
                action: r.u8()?,
                scheme: r.u8()?,
                public_key: r.vec()?,
                rp_id_hash: r.vec()?,
                origin: r.vec()?,
                guardian: r.addr()?,
                valid_until: r.u64()?,
            },
            b"mandate::revoke_with_sig" => Wrapped::RevokeWithSig { mandate: r.addr()?, valid_until: r.u64()? },
            b"dex::cancel" => Wrapped::Cancel { market: r.addr()?, account: r.addr()?, order: Order::read(&mut r)? },
            b"dex::invalidate_nonces" => Wrapped::InvalidateNonces { market: r.addr()?, account: r.addr()?, min_nonce: r.u128()? },
            _ => bail!("not a call of a wrapped entry (meta::manage, mandate::revoke_with_sig, dex::cancel, dex::invalidate_nonces)"),
        };
        let auth = [r.vec()?, r.vec()?, r.vec()?];
        r.done()?;
        let c = Self { entry, auth };
        if c.encode() != b {
            bail!("call bytes are not canonical BCS");
        }
        Ok(c)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        match &self.entry {
            Wrapped::Manage {
                account,
                action,
                scheme,
                public_key,
                rp_id_hash,
                origin,
                guardian,
                valid_until,
            } => {
                vec(&mut o, b"meta::manage");
                o.extend_from_slice(account);
                o.extend_from_slice(&[*action, *scheme]);
                vec(&mut o, public_key);
                vec(&mut o, rp_id_hash);
                vec(&mut o, origin);
                o.extend_from_slice(guardian);
                o.extend_from_slice(&valid_until.to_le_bytes());
            }
            Wrapped::RevokeWithSig {
                mandate,
                valid_until,
            } => {
                vec(&mut o, b"mandate::revoke_with_sig");
                o.extend_from_slice(mandate);
                o.extend_from_slice(&valid_until.to_le_bytes());
            }
            Wrapped::Cancel {
                market,
                account,
                order,
            } => {
                vec(&mut o, b"dex::cancel");
                o.extend_from_slice(market);
                o.extend_from_slice(account);
                order.write(&mut o);
            }
            Wrapped::InvalidateNonces {
                market,
                account,
                min_nonce,
            } => {
                vec(&mut o, b"dex::invalidate_nonces");
                o.extend_from_slice(market);
                o.extend_from_slice(account);
                o.extend_from_slice(&min_nonce.to_le_bytes());
            }
        }
        self.auth.iter().for_each(|a| vec(&mut o, a));
        o
    }

    /// The shared object the entry acts on besides the paying account (the mandate or the market).
    pub fn object(&self) -> Option<Addr> {
        match &self.entry {
            Wrapped::Manage { .. } => None,
            Wrapped::RevokeWithSig { mandate, .. } => Some(*mandate),
            Wrapped::Cancel { market, .. } | Wrapped::InvalidateNonces { market, .. } => {
                Some(*market)
            }
        }
    }

    /// The account the entry names, which is also the paying account (`None`: revoke, paid from any account).
    pub fn account(&self) -> Option<Addr> {
        match &self.entry {
            Wrapped::Manage { account, .. }
            | Wrapped::Cancel { account, .. }
            | Wrapped::InvalidateNonces { account, .. } => Some(*account),
            Wrapped::RevokeWithSig { .. } => None,
        }
    }
}

/// `relayfee::relay_ref`: `keccak256("scaas.relayfee" ‖ network ‖ package ‖ keccak256(call) ‖ salt)`, `package` the
/// original package id, `salt` the payment's `extra`.
pub fn relay_ref(network: &[u8], package: &Addr, call: &[u8], salt: &[u8]) -> [u8; 32] {
    keccak(&[b"scaas.relayfee", network, package, &keccak(&[call]), salt])
}

/// The wrapper's shared objects: the `RelayFee` router (read only) and the mandate / market the call acts on.
pub struct FeeObjects {
    pub router: (Addr, u64),
    pub object: Option<(Addr, u64)>,
    /// `T` of `Mandate<T>` (revoke only).
    pub mandate_tag: Option<Vec<u8>>,
}

/// CTR-MTX-0027: `[auth::new (payment), auth::new (call), (dex::new_order), relayfee::relay_<entry>]`. Inputs 0..2 the
/// payer's `Auth`, 3..5 the call's, 6 the router, 7 the paying account, 8 `to`, 9 `amount`, 10 `valid_until`, 11 `extra`,
/// 12 the clock, then the entry's own.
#[allow(clippy::too_many_arguments)]
pub fn fee_tx(
    package: &Addr,
    op: &MetaOp,
    auth: &Auth,
    call: &RelayCall,
    account_isv: u64,
    coin_tag: &[u8],
    objs: &FeeObjects,
    sender: &Addr,
    gas: &ObjRef,
    price: u64,
    budget: u64,
    expires: u64,
) -> Result<Vec<u8>> {
    let mut inputs =
        auth_inputs(&auth.sig, &auth.authenticator_data, &auth.client_data_json).to_vec();
    inputs.extend(auth_inputs(&call.auth[0], &call.auth[1], &call.auth[2]));
    inputs.extend([
        shared(&objs.router.0, objs.router.1, false),
        shared(&op.contract, account_isv, true),
        pure(&op.to),
        pure(&op.amount.to_le_bytes()),
        pure(&op.valid_until.to_le_bytes()),
        pure_vec(&op.extra),
        clock_input(),
    ]);
    let mut commands = vec![
        move_call(package, "auth", "new", &[], &[input(0), input(1), input(2)]),
        move_call(package, "auth", "new", &[], &[input(3), input(4), input(5)]),
    ];
    let pay = [
        input(8),
        input(9),
        input(10),
        input(11),
        result(0),
        input(12),
    ];
    let object = || {
        objs.object
            .ok_or_else(|| anyhow!("the call's shared object is missing"))
    };
    let (function, tags, mut args): (&str, Vec<&[u8]>, Vec<[u8; 3]>) = match &call.entry {
        Wrapped::Manage {
            action,
            scheme,
            public_key,
            rp_id_hash,
            origin,
            guardian,
            valid_until,
            ..
        } => {
            inputs.extend([
                pure(&[*action]),
                pure(&[*scheme]),
                pure_vec(public_key),
                pure_vec(rp_id_hash),
                pure_vec(origin),
                pure(guardian),
                pure(&valid_until.to_le_bytes()),
            ]);
            (
                "relay_manage",
                vec![coin_tag],
                [6, 7, 13, 14, 15, 16, 17, 18, 19].map(input).to_vec(),
            )
        }
        Wrapped::RevokeWithSig { valid_until, .. } => {
            let (id, isv) = object()?;
            inputs.extend([shared(&id, isv, true), pure(&valid_until.to_le_bytes())]);
            let tag = objs
                .mandate_tag
                .as_deref()
                .ok_or_else(|| anyhow!("the mandate's coin type is missing"))?;
            (
                "relay_revoke_with_sig",
                vec![tag, coin_tag],
                vec![input(6), input(13), input(14), result(1), input(7)],
            )
        }
        Wrapped::Cancel { order, .. } => {
            let (id, isv) = object()?;
            inputs.push(shared(&id, isv, true));
            inputs.extend(order.inputs()); // 14..26
            commands.push(move_call(
                package,
                "dex",
                "new_order",
                &[],
                &(14..27).map(input).collect::<Vec<_>>(),
            ));
            (
                "relay_cancel",
                vec![coin_tag],
                vec![input(6), input(13), input(7), result(2)],
            )
        }
        Wrapped::InvalidateNonces { min_nonce, .. } => {
            let (id, isv) = object()?;
            inputs.extend([shared(&id, isv, true), pure(&min_nonce.to_le_bytes())]);
            (
                "relay_invalidate_nonces",
                vec![coin_tag],
                vec![input(6), input(13), input(7), input(14)],
            )
        }
    };
    if !matches!(call.entry, Wrapped::RevokeWithSig { .. }) {
        args.push(result(1)); // the call's Auth (revoke: already placed before the paying account)
    }
    args.extend(pay);
    commands.push(move_call(package, "relayfee", function, &tags, &args));
    Ok(tx_data(
        &inputs, &commands, sender, gas, price, budget, expires,
    ))
}

/// What the node accepts as a relay-fee job (controller call 2026-10-27, owner may override): the configured router
/// (the `RelayFee` object, the payment's relayer), a registered token, and a fee of at least `min_amount`.
#[derive(Debug, Clone, Default)]
pub struct RelayFeePolicy {
    pub router: Option<Addr>,
    pub tokens: Vec<Addr>,
    pub params: crate::config::RelayParams,
}

impl RelayFeePolicy {
    /// `params.relay_fee = { router = "<RelayFee object id>", min_amount = N }` (default 1) and the chain's `tokens`
    /// (`Registry<T>` ids). A `router` that is set but is not a Sui address, or a `min_amount` that is not a
    /// non-negative integer, is a startup error, never a silently disabled router.
    pub fn from_cfg(cfg: &ChainCfg) -> Result<Self> {
        let t = cfg.params.get("relay_fee");
        let router = match t.and_then(|t| t.get("router")) {
            None => None,
            Some(v) => Some(
                parse_addr(
                    v.as_str()
                        .ok_or_else(|| anyhow!("params.relay_fee.router must be a 0x… string"))?,
                )
                .context("params.relay_fee.router")?,
            ),
        };
        let tokens = cfg
            .tokens
            .iter()
            .map(|t| {
                parse_addr(&t.address)
                    .with_context(|| format!("tokens: {} is not a Sui Registry id", t.address))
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
    Fee { call: Box<RelayCall>, router: Addr },
}

fn hex_field(v: &Value, what: &str) -> Result<Vec<u8>> {
    let s = v.as_str().ok_or_else(|| anyhow!("op.{what} missing"))?;
    Ok(alloy::hex::decode(s.trim().trim_start_matches("0x"))?)
}

/// The entry of a job, checked before simulation (fail closed). `op.kind`: `"pay_meta"` (`op.salt`, `op.meta` hex:
/// `pay_ref == metaPayId(salt, meta)`, `lane == payLane(pay_ref)`, `nonce == 0`, `meta` within the cap) or
/// `"relay_fee"` (`op.extra.call` hex = the wrapped call's bytes, `op.extra.registry` = the payment's `Registry<T>`,
/// optional `op.ref`): the policy (router, registered token whose account is the payer's, minimum fee), the call
/// names the paying account where the wrapper uses one account for both, and the payment commits to exactly this
/// call: `pay_ref == ref`, `lane == payLane(ref)`, `nonce == 0`, `relayer == router`. No `op.kind` is `relay_pay`; any other kind is refused.
/// A plain pay or pay-meta to the router marker is refused: the `RelayFee` object has no `receive`, so the coins would
/// be stranded (CTR-MTX-0027: never pay the marker; the router's open mode pays the submitter instead).
pub fn entry(package: &Addr, policy: &RelayFeePolicy, op: &MetaOp, o: &Value) -> Result<Entry> {
    let kind = crate::adapter::op_kind(o, &crate::adapter::PAY_KINDS)?;
    if kind != Some("relay_fee") && policy.router == Some(op.to) {
        bail!(
            "a plain pay to the relay-fee router {} would strand the coins",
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
            let x = &o["extra"];
            let registry = parse_addr(
                x["registry"]
                    .as_str()
                    .ok_or_else(|| anyhow!("op.extra.registry missing"))?,
            )?;
            if !policy.tokens.contains(&registry) {
                bail!(
                    "token {} is not registered on this chain",
                    addr_hex(&registry)
                );
            }
            if derive_account(&registry, &op.from) != op.contract {
                bail!(
                    "the paying account is not the payer's account of token {}",
                    addr_hex(&registry)
                );
            }
            let bytes = hex_field(&x["call"], "extra.call")?;
            let call = RelayCall::decode(&bytes)?;
            if call.account().is_some_and(|a| a != op.contract) {
                bail!("the wrapped call's account is not the paying account");
            }
            let r = relay_ref(&op.network, package, &bytes, &op.extra);
            if op.pay_ref != r || op.lane != pay_lane(&r) || op.nonce != 0 {
                bail!("the payment is not bound to this call (ref, payLane(ref), nonce 0)");
            }
            if !o["ref"].is_null() && hex_field(&o["ref"], "ref")? != r {
                bail!("op.ref != relay_ref(call, salt)");
            }
            Ok(Entry::Fee {
                call: Box::new(call),
                router,
            })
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

/// Digest giao dịch Sui (id hiển thị dạng base58).
pub fn tx_digest(tx: &[u8]) -> [u8; 32] {
    let mut b = b"TransactionData::".to_vec();
    b.extend_from_slice(tx);
    blake2b256(&b)
}

/// Thông điệp lane ký: intent (TransactionData, V0, Sui) ‖ tx bytes.
pub fn tx_signing_digest(tx: &[u8]) -> [u8; 32] {
    let mut b = vec![0u8, 0, 0];
    b.extend_from_slice(tx);
    blake2b256(&b)
}

pub fn lane_address(pk: &[u8]) -> Addr {
    let mut b = vec![FLAG_ED25519];
    b.extend_from_slice(pk);
    blake2b256(&b)
}

// ------------------------------------------------------------------ events

fn bytes_of(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_u64().filter(|n| *n < 256).map(|n| n as u8))
            .collect(),
        Value::String(s) if s.starts_with("0x") => alloy::hex::decode(&s[2..]).ok(),
        Value::String(s) => B64.decode(s).ok(),
        _ => None,
    }
}

fn str_or_num(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) => {
            Some(s.clone())
        }
        Value::Number(n) => n.as_u64().map(|n| n.to_string()),
        _ => None,
    }
}

fn canon(v: &Value) -> Option<String> {
    v.as_str()
        .and_then(|s| parse_addr(s).ok())
        .map(|a| addr_hex(&a))
}

/// Một event JSON-RPC của Sui ⇒ event chuẩn hoá cho ExternalPull; `None` nếu không phải của ta/registry lạ/hỏng.
pub fn normalize(
    package: &Addr,
    registries: &[String],
    ev: &Value,
    block: u64,
    block_hash: &str,
    tx_hash: &str,
) -> Option<Value> {
    let ty = ev.get("type")?.as_str()?;
    let mut it = ty.splitn(3, "::");
    let (pkg, module, name) = (it.next()?, it.next()?, it.next()?);
    if parse_addr(pkg).ok()? != *package || !matches!(module, "meta" | "relayfee") {
        return None;
    }
    let p = ev.get("parsedJson")?;
    // `RelayFeePaid` (the `relayfee` module) names its token; the `meta` events are the token's own
    let contract = canon(p.get(if module == "relayfee" {
        "token"
    } else {
        "contract"
    })?)?;
    if !registries.contains(&contract) {
        return None;
    }
    let log_index = str_or_num(ev.get("id")?.get("eventSeq")?)?
        .parse::<u64>()
        .ok()?;
    let mut out = json!({
        "contract": contract, "block_number": block, "block_hash": block_hash, "tx_hash": tx_hash, "log_index": log_index,
    });
    let b32 = |k: &str| {
        bytes_of(p.get(k)?)
            .filter(|b| b.len() == 32)
            .map(|b| addr_hex(&b))
    };
    match (module, name) {
        ("meta", "PaymentSettled") => {
            out["event"] = json!("PaymentSettled");
            out["from"] = json!(canon(p.get("from")?)?);
            out["to"] = json!(canon(p.get("to")?)?);
            out["amount"] = json!(str_or_num(p.get("amount")?)?);
            out["entry_ref"] = json!(b32("pay_ref")?);
        }
        ("meta", "MetaTransactionExecuted") => {
            out["event"] = json!("MetaTransactionExecuted");
            out["from"] = json!(canon(p.get("from")?)?);
            out["digest"] = json!(b32("digest")?);
        }
        // CTR-MTX-0026 / -0027: joined to their `PaymentSettled` (`indexer::join_pay_events`), never sent alone
        ("meta", "PaymentMeta") => {
            out["event"] = json!("PaymentMeta");
            out["entry_ref"] = json!(b32("pay_id")?);
            out["meta"] = json!(format!(
                "0x{}",
                alloy::hex::encode(bytes_of(p.get("meta")?)?)
            ));
        }
        ("relayfee", "RelayFeePaid") => {
            out["event"] = json!("RelayFeePaid");
            out["contract"] = json!(addr_hex(package));
            out["token"] = json!(contract);
            out["entry_ref"] = json!(b32("ref")?);
            out["target"] = json!(canon(p.get("target")?)?);
            out["from"] = json!(canon(p.get("payer")?)?);
            out["to"] = json!(canon(p.get("payee")?)?);
            out["amount"] = json!(str_or_num(p.get("amount")?)?);
        }
        _ => return None,
    }
    Some(out)
}

/// Event của một lô tx `chunk` (digest base58, checkpoint, hash checkpoint) từ `sui_multiGetTransactionBlocks`.
/// Mọi tx phải có mặt, đúng thứ tự, có `events`: tx thiếu/bị prune/lỗi ⇒ `Err`, vùng không được chốt (review L5).
pub fn tx_events(
    package: &Addr,
    registries: &[String],
    chunk: &[(String, u64, String)],
    r: &Value,
) -> Result<Vec<Value>> {
    let blocks = r
        .as_array()
        .ok_or_else(|| anyhow!("multiGetTransactionBlocks: not a list"))?;
    if blocks.len() != chunk.len() {
        bail!(
            "multiGetTransactionBlocks: {} of {} transactions",
            blocks.len(),
            chunk.len()
        );
    }
    let mut out = Vec::new();
    for (blk, (d58, seq, ch)) in blocks.iter().zip(chunk) {
        let events = match (blk["digest"].as_str(), blk["events"].as_array()) {
            (Some(d), Some(e)) if d == d58 && blk.get("error").is_none() => e,
            _ => bail!("transaction {d58} not served with its events: {blk}"),
        };
        let tx_hash = addr_hex(&bs58::decode(d58).into_vec()?);
        out.extend(crate::indexer::join_pay_events(
            events
                .iter()
                .filter_map(|ev| normalize(package, registries, ev, *seq, ch, &tx_hash))
                .collect(),
        ));
    }
    Ok(out)
}

// ------------------------------------------------------------------ adapter

pub struct SuiAdapter {
    key: String,
    /// the RPC endpoints (scaas-rpc T20: the family client, bounded, 20 s per request)
    net: scaas_rpc::sui::Sui,
    /// Đích lệnh gọi (package mới nhất sau nâng cấp).
    package: Addr,
    /// Id package GỐC: type của event giữ id này qua mọi lần nâng cấp (review L1).
    type_package: Addr,
    budget_cap: u64,
    quorum: usize,
    lanes: Vec<Lane>,
    signers: Vec<LocalSigner>,
    relay_fee: RelayFeePolicy,
    /// Thư mục journal lane (review M3): tx đã ký cuối của mỗi lane, sống qua khởi động lại.
    journal: std::path::PathBuf,
}

/// Tx đã ký cuối cùng của một lane, ghi TRƯỚC khi gửi. Khởi động lại: xử lý xong nó rồi mới dựng tx mới trên coin
/// của nó — không bao giờ ký tx thứ hai trên cùng version gas coin (equivocation khoá coin tới hết epoch).
#[derive(serde::Serialize, serde::Deserialize)]
struct Pending {
    tx: String,
    sig: String,
    digest: String,
    gas: String,
    gas_version: u64,
    /// The last epoch the network takes it in; absent: an earlier build's, which signed none.
    #[serde(default)]
    expires: Option<u64>,
}

struct Work {
    op: MetaOp,
    auth: Auth,
    coin_tag: Vec<u8>,
    entry: Entry,
    /// `T` of `Mandate<T>` (`relay_revoke_with_sig` only).
    mandate_tag: Option<Vec<u8>>,
}

fn param_str<'a>(cfg: &'a ChainCfg, k: &str) -> Option<&'a str> {
    cfg.params.get(k).and_then(|v| v.as_str())
}

impl SuiAdapter {
    pub fn new(cfg: &ChainCfg, signers: &[LocalSigner]) -> Result<Self> {
        if cfg.rpc_urls.is_empty() || signers.is_empty() {
            bail!(
                "chain {}: needs rpc_urls and at least one lane",
                cfg.chain_key()
            );
        }
        let package = parse_addr(
            param_str(cfg, "package").ok_or_else(|| anyhow!("sui: params.package is required"))?,
        )?;
        let type_package = param_str(cfg, "type_package")
            .map(parse_addr)
            .transpose()?
            .unwrap_or(package);
        let journal = param_str(cfg, "lane_journal").ok_or_else(|| {
            anyhow!("sui: params.lane_journal (a directory that survives restarts) is required")
        })?;
        std::fs::create_dir_all(journal).with_context(|| format!("sui: lane_journal {journal}"))?;
        let budget_cap = cfg
            .params
            .get("max_gas_budget")
            .and_then(|v| v.as_integer())
            .map(|v| v as u64)
            .unwrap_or(DEFAULT_BUDGET);
        let mut own = Vec::new();
        let mut lanes = Vec::new();
        for (s, &i) in signers.iter().zip(&cfg.lanes) {
            let LocalSigner::Ed(k) = s else {
                bail!("sui lanes are ed25519")
            };
            lanes.push(Lane {
                index: i,
                address: addr_hex(&lane_address(&k.verifying_key().to_bytes())),
            });
            own.push(LocalSigner::Ed(k.clone()));
        }
        Ok(Self {
            key: cfg.chain_key(),
            // T24.11 (owner 2026-11-18): `params.chain_identifier`, when set, checks every endpoint, endpoint 0 included
            net: scaas_rpc::sui::Sui::pinned(
                scaas_rpc::family::Client::of_urls(&cfg.rpc_urls, None)
                    .map_err(|e| anyhow!("chain {}: rpc_urls: {e}", cfg.chain_key()))?,
                param_str(cfg, "chain_identifier"),
            ),
            package,
            type_package,
            budget_cap,
            quorum: cfg.finality.quorum.max(1),
            lanes,
            signers: own,
            relay_fee: RelayFeePolicy::from_cfg(cfg)?,
            journal: journal.into(),
        })
    }

    fn journal_path(&self, lane: usize) -> std::path::PathBuf {
        let index = self.lanes.get(lane).map_or(lane as u32, |l| l.index);
        self.journal.join(format!(
            "{}-lane{index}.json",
            self.key.replace(|c: char| !c.is_ascii_alphanumeric(), "_")
        ))
    }

    /// The lane's signed transactions not known final (NET-SUI-0010); a file of one entry is an earlier build's.
    fn pending(&self, lane: usize) -> Result<Vec<Pending>> {
        let path = self.journal_path(lane);
        match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b)
                .or_else(|_| serde_json::from_slice(&b).map(|p| vec![p]))
                .with_context(|| format!("lane journal {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e.into()),
        }
    }

    fn write_pending(&self, lane: usize, p: &[Pending]) -> Result<()> {
        use std::io::Write;
        let path = self.journal_path(lane);
        if p.is_empty() {
            return match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            };
        }
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec(p)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// The coins no new transaction may take: each belongs to a signed transaction of this lane that may still run, also one whose job
    /// has ended (submit-lanes.md#expiry-family-read, 4); its same bytes are sent again. Only a transaction in the ledger, or one whose
    /// coin is at a later version or deleted (it can never run), or whose epoch ended ([`Self::tx_status`]), leaves the journal: never
    /// by the node's clock, and an endpoint that shows an earlier version or no coin is behind. At a restart one whose epoch ended
    /// stays on record, not sent again, so that its job is told; the next `build` drops it.
    async fn previous_gas(&self, lane: usize) -> Result<Vec<Addr>> {
        let (mut live, mut coins) = (vec![], vec![]);
        let all = self.pending(lane)?;
        let before = all.len();
        for p in all {
            let keep = match self.tx_status(&p.digest).await {
                Err(e) if e.downcast_ref::<Rejected>().is_some() => {
                    if !building() {
                        live.push(p);
                    }
                    continue;
                }
                Err(e) => return Err(e),
                Ok(TxStatus::Mined { .. } | TxStatus::Reverted { .. }) => false,
                Ok(TxStatus::Pending) => true,
                Ok(TxStatus::Unknown) => {
                    let (v, deleted) = self.coin_version(&p.gas).await?;
                    let live = v.map_or(!deleted, |v| v <= p.gas_version);
                    if live {
                        if let Err(e) = self.execute(&p.tx, &p.sig).await {
                            tracing::warn!(chain = %self.key, lane, digest = %p.digest, "re-send of journaled tx: {e:#}");
                        }
                    }
                    live
                }
            };
            if keep {
                coins.push(parse_addr(&p.gas)?);
                live.push(p);
            }
        }
        if live.len() != before {
            self.write_pending(lane, &live)?;
        }
        Ok(coins)
    }

    async fn execute(&self, tx_b64: &str, sig_b64: &str) -> Result<()> {
        self.rpc_first(
            "sui_executeTransactionBlock",
            json!([tx_b64, [sig_b64], {"showEffects": true}]),
        )
        .await
        .map(|_| ())
    }

    /// One call on endpoint `i` (scaas-rpc T20: the family client); an error answer is `"{method}: {error}"`, as before.
    async fn rpc_at(&self, i: usize, method: &str, params: Value) -> Result<Value> {
        self.net
            .call(i, method, params)
            .await
            .map_err(anyhow::Error::from)
    }

    /// A call: `build`'s fail over, any other is endpoint 0's (F3). ARCH-POS-0015 (CLI-RPC-0004, scaas-rpc T20b): endpoint 0,
    /// then each next endpoint of this network (`sui_getChainIdentifier` equal to the first endpoint's) not behind the
    /// checkpoint endpoint 0 last showed. An error answer is endpoint 0's to classify as before, a later endpoint's no verdict
    /// (the next is asked); every endpoint failing is a transport error without a later endpoint's error text; what a
    /// failover endpoint's answer refuses `build` requeues. The lane journal's status read and its re-send, inside `build`,
    /// are endpoint 0's ([`Self::rpc_first`]).
    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        if !building() {
            return self.rpc_first(method, params).await;
        }
        use scaas_rpc::pool::ReadError;
        let a = self
            .net
            .client
            .failover(&self.net, |i| {
                let params = params.clone();
                async move {
                    self.net.call(i, method, params).await.map_err(|e| match e {
                        // T24.3: invalid params (-32602: the node's answer to this request) is endpoint 0's; any other error
                        // object (a rate limit, a server error) is the endpoint's failure and fails over
                        FamilyError::Rpc { error, .. } if error["code"] == -32602 => {
                            ReadError::Revert {
                                data: vec![],
                                reason: error.to_string(),
                            }
                        }
                        FamilyError::Failure(f) => ReadError::Failure(f),
                        e => ReadError::Failure(scaas_rpc::EndpointFailure::new(
                            i,
                            scaas_rpc::FailureKind::Transport,
                            &e.to_string(),
                        )),
                    })
                }
            })
            .await;
        match a {
            Ok(a) => Ok(a.value),
            // endpoint 0's error answer: as before
            Err(scaas_rpc::RpcError::Revert { reason, .. }) => {
                bail!("{method}: {}", scaas_rpc::error::endpoint_text(&reason))
            }
            Err(e) => Err(crate::adapters::evm::all_failed(method, &e)),
        }
    }

    /// The latest checkpoint: the first endpoint's, or `build`'s, failed over.
    async fn latest_checkpoint(&self, first: bool) -> Result<Value> {
        let ask = |method, params| async move {
            match first {
                true => self.rpc_first(method, params).await,
                false => self.rpc(method, params).await,
            }
        };
        let n = ask("sui_getLatestCheckpointSequenceNumber", json!([])).await?;
        ask("sui_getCheckpoint", json!([n])).await
    }

    /// The time (seconds) of the first endpoint's latest checkpoint.
    async fn checkpoint_time(&self) -> Result<u64> {
        let c = self.latest_checkpoint(true).await?;
        let ms = str_or_num(&c["timestampMs"]).and_then(|t| t.parse::<u64>().ok());
        Ok(ms.ok_or_else(|| anyhow!("a checkpoint without its time"))? / 1000)
    }

    /// The epoch of the latest checkpoint.
    async fn epoch(&self, first: bool) -> Result<u64> {
        let c = self.latest_checkpoint(first).await?;
        let e = str_or_num(&c["epoch"]).and_then(|e| e.parse().ok());
        e.ok_or_else(|| anyhow!("a checkpoint without its epoch"))
    }

    /// The first endpoint's transaction with its effects, `None` where it has none of that digest.
    async fn effects(&self, tx_id: &str) -> Result<Option<Value>> {
        let d = bs58::encode(parse_addr(tx_id)?).into_string();
        match self
            .rpc_first("sui_getTransactionBlock", json!([d, {"showEffects": true}]))
            .await
        {
            Ok(r) => Ok(Some(r)),
            // T24.12: "not found" is the error object's invalid-params code (-32602), never a text search
            Err(e)
                if e.downcast_ref::<FamilyError>()
                    .and_then(FamilyError::rpc_error)
                    .is_some_and(|x| x["code"] == -32602) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// The first endpoint's answer for a transaction, whatever its epoch.
    async fn status_once(&self, tx_id: &str) -> Result<TxStatus> {
        let Some(r) = self.effects(tx_id).await? else {
            return Ok(TxStatus::Unknown);
        };
        let height = r["checkpoint"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .or_else(|| r["checkpoint"].as_u64());
        Ok(match (r["effects"]["status"]["status"].as_str(), height) {
            (Some("success"), Some(h)) => TxStatus::Mined {
                height: h,
                tx_hash: None,
            },
            (Some("failure"), _) => TxStatus::Reverted {
                reason: r["effects"]["status"]["error"]
                    .as_str()
                    .unwrap_or("failure")
                    .into(),
            },
            _ => TxStatus::Pending,
        })
    }

    /// The version the first endpoint shows of a gas coin, and whether it says the coin is deleted.
    async fn coin_version(&self, id: &str) -> Result<(Option<u64>, bool)> {
        let o = self.rpc_first("sui_getObject", json!([id, {}])).await?;
        let v = str_or_num(&o["data"]["version"]).and_then(|v| v.parse().ok());
        Ok((v, o["error"]["code"] == "deleted"))
    }

    /// The journaled transaction `tx_id`, when the epoch it was signed for has ended on the first endpoint: no validator takes it.
    async fn epoch_ended(&self, tx_id: &str) -> Result<Option<Pending>> {
        for lane in 0..self.lanes.len() {
            let mut all = self.pending(lane)?.into_iter();
            if let Some(p) = all.find(|p| p.digest == tx_id) {
                return Ok(match p.expires {
                    Some(e) if self.epoch(true).await? > e => Some(p),
                    _ => None,
                });
            }
        }
        Ok(None)
    }

    async fn build_on(&self, job: &Job, lane: usize) -> std::result::Result<Built, SimError> {
        let w = self
            .work(job)
            .map_err(|e| SimError::Revert(format!("bad payload: {e:#}")))?;
        let sender = self.lane_addr(lane).map_err(transport)?;
        if matches!(w.entry, Entry::Fee { .. }) {
            relay_payee(&self.relay_fee, &w.op, &sender)
                .map_err(|e| SimError::Revert(format!("{e:#}")))?;
        }
        let skip = self.previous_gas(lane).await.map_err(transport)?;
        if skip.len() >= JOURNAL_MAX {
            return Err(SimError::Transport(format!(
                "{LANE_JOURNAL_FULL}: {JOURNAL_MAX} transactions of lane {lane} are unresolved"
            )));
        }
        let isv = self
            .shared_version(&w.op.contract)
            .await
            .map_err(transport)?
            .ok_or_else(|| {
                SimError::Revert(format!(
                    "account {} does not exist",
                    addr_hex(&w.op.contract)
                ))
            })?;
        let price = self.gas_price().await.map_err(transport)?;
        // NET-SUI-0010: a transaction held back surfaces no later than the end of the next epoch
        let expires = self.epoch(false).await.map_err(transport)?;
        let expires = expires.saturating_add(1);
        let (gas, balance) = match self.gas_coin(&sender, &skip).await {
            Ok(g) => g,
            Err(e) => {
                // ponytail: runner trả job về hàng đợi rồi thử ngay — chậm lại khi chỉ chờ tx cũ của lane.
                if !skip.is_empty() {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
                return Err(transport(e));
            }
        };
        let objs = match &w.entry {
            Entry::Fee { call, router } => {
                let version = |id: Addr| async move {
                    self.shared_version(&id)
                        .await
                        .map_err(transport)?
                        .ok_or_else(|| {
                            SimError::Revert(format!(
                                "shared object {} does not exist",
                                addr_hex(&id)
                            ))
                        })
                        .map(|v| (id, v))
                };
                let object = match call.object() {
                    Some(id) => Some(version(id).await?),
                    None => None,
                };
                Some(FeeObjects {
                    router: version(*router).await?,
                    object,
                    mandate_tag: w.mandate_tag.clone(),
                })
            }
            _ => None,
        };
        let make = |budget: u64| -> std::result::Result<Vec<u8>, SimError> {
            Ok(match (&w.entry, &objs) {
                (Entry::PayMeta { salt, meta }, _) => pay_meta_tx(
                    &self.package,
                    &w.op,
                    &w.auth,
                    salt,
                    meta,
                    isv,
                    &w.coin_tag,
                    &sender,
                    &gas,
                    price,
                    budget,
                    expires,
                ),
                (Entry::Fee { call, .. }, Some(objs)) => fee_tx(
                    &self.package,
                    &w.op,
                    &w.auth,
                    call,
                    isv,
                    &w.coin_tag,
                    objs,
                    &sender,
                    &gas,
                    price,
                    budget,
                    expires,
                )
                .map_err(|e| SimError::Revert(format!("{e:#}")))?,
                (Entry::Pay, _) => pay_tx(
                    &self.package,
                    &w.op,
                    &w.auth,
                    isv,
                    &w.coin_tag,
                    &sender,
                    &gas,
                    price,
                    budget,
                    expires,
                ),
                // unreachable (`objs` is `Some` for every `Fee`); never fall back to a plain `relay_pay`
                (Entry::Fee { .. }, None) => {
                    return Err(SimError::Revert(
                        "relay-fee job without its shared objects".into(),
                    ))
                }
            })
        };
        let cap = self.budget_cap.min(balance);
        let tx = make(cap)?;
        let dry = self
            .rpc("sui_dryRunTransactionBlock", json!([B64.encode(&tx)]))
            .await
            .map_err(transport)?;
        let st = &dry["effects"]["status"];
        if st["status"].as_str() != Some("success") {
            let text = st["error"].as_str().unwrap_or("dry run failed");
            return Err(SimError::Revert(format!("{DRY_RUN}: {text}")));
        }
        let cost = |k: &str| {
            dry["effects"]["gasUsed"][k]
                .as_str()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let used = cost("computationCost") + cost("storageCost");
        let budget = (used + used / 5).max(price * 1000).min(cap);
        let tx = make(budget)?;
        let meta = json!({"budget": budget, "gas": addr_hex(&gas.id), "gas_version": gas.version, "expires": expires});
        Ok(Built {
            job_id: job.id,
            body: tx,
            valid_until: w.op.valid_until,
            meta,
        })
    }

    /// A call on endpoint 0 only (F3: the status, the send, the lane journal's checks).
    async fn rpc_first(&self, method: &str, params: Value) -> Result<Value> {
        self.rpc_at(0, method, params).await
    }

    fn failovers(&self) -> u64 {
        self.net.client.pool().failover_answers()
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
            bail!("only pay ops are relayed on Sui");
        }
        if parse_addr(o["contract"].as_str().unwrap_or_default())? != op.contract {
            bail!("payload contract differs from the job contract");
        }
        let auth = parse_signature(o["signature"].as_str().unwrap_or_default())?;
        let coin_tag = type_tag(
            o["extra"]["coin_type"]
                .as_str()
                .ok_or_else(|| anyhow!("extra.coin_type missing"))?,
        )?;
        // the router's id is in `ref` as the original package (type_package), its module is called on `package`
        let entry = entry(&self.type_package, &self.relay_fee, &op, o)?;
        let mandate_tag = match &entry {
            Entry::Fee { call, .. } if matches!(call.entry, Wrapped::RevokeWithSig { .. }) => {
                Some(type_tag(
                    o["extra"]["mandate_coin_type"]
                        .as_str()
                        .ok_or_else(|| anyhow!("extra.mandate_coin_type missing"))?,
                )?)
            }
            _ => None,
        };
        Ok(Work {
            op,
            auth,
            coin_tag,
            entry,
            mandate_tag,
        })
    }

    /// `initial_shared_version` của account; `Ok(None)` = không tồn tại / không phải shared.
    async fn shared_version(&self, id: &Addr) -> Result<Option<u64>> {
        let r = self
            .rpc("sui_getObject", json!([addr_hex(id), {"showOwner": true}]))
            .await?;
        Ok(r["data"]["owner"]["Shared"]["initial_shared_version"]
            .as_u64()
            .or_else(|| {
                r["data"]["owner"]["Shared"]["initial_shared_version"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
            }))
    }

    /// Coin SUI lớn nhất của lane (đọc lại mỗi job — lane chỉ có một tx bay nên version luôn mới).
    /// `skip` = coin của các tx cũ còn treo (review M3).
    async fn gas_coin(&self, owner: &Addr, skip: &[Addr]) -> Result<(ObjRef, u64)> {
        let r = self
            .rpc(
                "suix_getCoins",
                json!([addr_hex(owner), "0x2::sui::SUI", null, 50]),
            )
            .await?;
        let mut best: Option<(ObjRef, u64)> = None;
        for c in r["data"].as_array().cloned().unwrap_or_default() {
            let bal: u64 = c["balance"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if best.as_ref().is_some_and(|(_, b)| *b >= bal) {
                continue;
            }
            let id = c["coinObjectId"].as_str().and_then(|i| parse_addr(i).ok());
            if id.is_some_and(|i| skip.contains(&i)) {
                continue;
            }
            let digest: [u8; 32] = bs58::decode(c["digest"].as_str().unwrap_or_default())
                .into_vec()?
                .try_into()
                .map_err(|_| anyhow!("bad coin digest"))?;
            let version = c["version"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| anyhow!("bad coin version"))?;
            best = Some((
                ObjRef {
                    id: parse_addr(c["coinObjectId"].as_str().unwrap_or_default())?,
                    version,
                    digest,
                },
                bal,
            ));
        }
        best.ok_or_else(|| {
            // the lane's state, not the job's: no attempt is counted while its coins are kept
            let kept = match skip.is_empty() {
                true => String::new(),
                false => format!("{LANE_JOURNAL_FULL}: "),
            };
            anyhow!(
                "{kept}lane {} has no usable SUI for gas (coins of its transactions still pending: {:?})",
                addr_hex(owner),
                skip.iter().map(|c| addr_hex(c)).collect::<Vec<_>>()
            )
        })
    }

    async fn gas_price(&self) -> Result<u64> {
        let v = self.rpc("suix_getReferenceGasPrice", json!([])).await?;
        v.as_str()
            .and_then(|s| s.parse().ok())
            .or_else(|| v.as_u64())
            .ok_or_else(|| anyhow!("bad gas price"))
    }

    async fn checkpoint_digest(&self, i: usize, seq: u64) -> Result<String> {
        let c = self
            .net
            .checkpoint_digest(i, seq)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let d = bs58::decode(c).into_vec()?;
        if d.len() != 32 {
            bail!("bad checkpoint digest");
        }
        Ok(addr_hex(&d))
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
}

fn transport(e: anyhow::Error) -> SimError {
    SimError::Transport(format!("{e:#}"))
}

#[async_trait]
impl ChainAdapter for SuiAdapter {
    /// G2's in-flight key on the pull path: the job's own field; this family computes no digest, so `/v1/ops` refuses it
    /// (`ops_digest`'s default).
    async fn digest(
        &self,
        job: &Job,
    ) -> std::result::Result<Option<alloy::primitives::B256>, SimError> {
        Ok(crate::submit::job_digest(job))
    }
    fn family(&self) -> Family {
        Family::Sui
    }

    fn chain_key(&self) -> &str {
        &self.key
    }

    fn lanes(&self) -> &[Lane] {
        &self.lanes
    }

    /// R80: `pay` ⇒ `Account.lanes[lane]` (Table, dynamic field; vắng = 0) so với nonce đã ký.
    async fn op_consumed(&self, job: &Job) -> Result<Option<bool>> {
        let op = signed_op(job, MetaOp::decode, |op, _| {
            (op.op != OP_PAY).then_some("its payload is no pay")
        })?;
        // the job names the object, whose nesting is its publisher's: over the reader's bound it is no lane
        let bounded = |e: anyhow::Error| {
            let over = e.downcast_ref().and_then(crate::adapter::over_bound);
            over.map_or(e, Into::into)
        };
        let a = self
            .rpc_first(
                "sui_getObject",
                json!([addr_hex(&op.contract), {"showContent": true}]),
            )
            .await
            .map_err(bounded)?;
        // the node does not know `Root.network`, so an Account that is not here may be another network's
        if matches!(a["error"]["code"].as_str(), Some("notExists" | "deleted")) {
            let what = format!("no account {} on this network", addr_hex(&op.contract));
            return Err(NoReading::new(what).into());
        }
        let table = &a["data"]["content"]["fields"]["lanes"]["fields"]["id"]["id"];
        let Some(table) = table.as_str() else {
            let what = format!("account {} has no lanes table", addr_hex(&op.contract));
            return Err(match a["data"]["content"].is_object() {
                true => NoReading::new(what).into(),
                false => anyhow!(what),
            });
        };
        let f = self
            .rpc_first(
                "suix_getDynamicFieldObject",
                json!([table, {"type": "vector<u8>", "value": op.lane}]),
            )
            .await
            .map_err(bounded)?;
        if f["error"]["code"] == "dynamicFieldNotFound" {
            return Ok(Some(false));
        }
        let next = str_or_num(&f["data"]["content"]["fields"]["value"])
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| match f["data"]["content"].is_object() {
                true => NoReading::new(format!("bad lane nonce {f}")).into(),
                false => anyhow!("bad lane nonce {f}"),
            })?;
        Ok(Some(next > op.nonce))
    }

    /// In epochs: a transaction signed before this one ended is valid in the next at most, so in the second after it none can land.
    /// An earlier build's signed no epoch: its job ends, its bytes and their gas coin do not ([`Self::previous_gas`]).
    async fn unread_clock(&self) -> Result<(u64, u64)> {
        Ok((self.epoch(true).await?, 2))
    }

    fn reserved_coins(&self, lane: usize) -> Vec<String> {
        let all = self.pending(lane).unwrap_or_else(|e| {
            tracing::warn!(chain = %self.key, lane, "lane journal: {e:#}");
            vec![]
        });
        all.into_iter().map(|p| p.gas).collect()
    }

    /// [`SuiAdapter::build_on`], its reads failed over (scaas-rpc T20b, R4: a refusal read while a failover endpoint answered
    /// is no verdict).
    /// submit-lanes.md#expiry-family-read, 2: an object read names no checkpoint, so past the deadline "not spent" proves nothing and
    /// no lane read ends a job `dead` by time. The checkpoint is read first: the lane's state may be later, never held to be so.
    async fn expiry(&self, job: &Job, _lane: usize) -> Result<Expiry> {
        let until = self.job_valid_until(job);
        let t = self.checkpoint_time().await?;
        Ok(match self.op_consumed(job).await? {
            Some(true) => Expiry::Spent,
            _ if t > until => Expiry::OutOfReach,
            _ => Expiry::Unspent(Bound::Time(until), false),
        })
    }

    /// No parser of the node's abort text yet (its form is to be read on a local network), so none of its refusals names the module and
    /// code that would tell an expiry or a used lane nonce from another abort.
    fn unread_refusal(&self, reason: &str) -> bool {
        reason.starts_with(DRY_RUN)
    }

    fn unreadable(&self, job: &Job, _lane: usize) -> Option<String> {
        self.work(job).err().map(|e| format!("bad payload: {e:#}"))
    }

    fn job_valid_until(&self, job: &Job) -> u64 {
        self.work(job).map_or(0, |w| w.op.valid_until)
    }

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
        let sig = s.sign(&tx_signing_digest(&built.body))?;
        let mut raw = built.body.clone();
        raw.push(FLAG_ED25519);
        raw.extend_from_slice(&sig);
        raw.extend_from_slice(&s.public_key());
        let tx_id = addr_hex(&tx_digest(&built.body));
        // Journal TRƯỚC khi trả (trước `signed` ở ExternalPull và trước khi gửi) — review M3.
        let pending = Pending {
            tx: B64.encode(&built.body),
            sig: B64.encode(&raw[built.body.len()..]),
            digest: tx_id.clone(),
            gas: built.meta["gas"]
                .as_str()
                .ok_or_else(|| anyhow!("built without gas coin"))?
                .to_string(),
            gas_version: built.meta["gas_version"]
                .as_u64()
                .ok_or_else(|| anyhow!("built without gas version"))?,
            expires: built.meta["expires"].as_u64(),
        };
        let mut all = self.pending(lane)?;
        all.retain(|p| p.digest != pending.digest);
        all.push(pending);
        self.write_pending(lane, &all).context("lane journal")?;
        Ok(Signed {
            job_id: built.job_id,
            tx_id,
            raw,
            valid_until: built.valid_until,
            sequence,
        })
    }

    async fn submit(&self, signed: &Signed) -> Result<()> {
        if signed.raw.len() <= LANE_SIG_LEN {
            bail!("signed tx too short");
        }
        let (tx, sig) = signed.raw.split_at(signed.raw.len() - LANE_SIG_LEN);
        self.execute(&B64.encode(tx), &B64.encode(sig)).await
    }

    /// `Rejected`: the network never runs it (NET-SUI-0010). The first endpoint alone says so, in this order: the epoch it was signed
    /// for has ended; it is not found; its gas coin is at the version it was signed on. Not found alone may be a pruned one that ran:
    /// that one moved its coin, and stays `Unknown`.
    async fn tx_status(&self, tx_id: &str) -> Result<TxStatus> {
        let mut st: Result<TxStatus> = self.status_once(tx_id).await;
        if matches!(st, Ok(TxStatus::Unknown)) {
            if let Some(p) = self.epoch_ended(tx_id).await? {
                st = self.status_once(tx_id).await;
                if matches!(st, Ok(TxStatus::Unknown))
                    && self.coin_version(&p.gas).await?.0 == Some(p.gas_version)
                {
                    bail!(Rejected("the epoch it was signed for has ended".into()));
                }
            }
        }
        // scaas-rpc T24.2 (CLI-RPC-0004): a block endpoint 0 showed raises the failover reads' floor
        if let Ok(TxStatus::Mined { height, .. }) = &st {
            self.net.client.pool().saw_block(*height);
        }
        st
    }

    /// MIST, over all of the lane's coins.
    async fn lane_balance(&self, lane: usize) -> Result<Option<u128>> {
        let owner = &self
            .lanes
            .get(lane)
            .ok_or_else(|| anyhow!("no lane {lane}"))?
            .address;
        let ask = self.rpc("suix_getBalance", json!([owner, "0x2::sui::SUI"]));
        // a read failed over, as `build`'s
        let v = BUILDING.scope((), ask).await?;
        let b = str_or_num(&v["totalBalance"]).and_then(|b| b.parse().ok());
        Ok(Some(b.ok_or_else(|| {
            anyhow!("suix_getBalance: no totalBalance")
        })?))
    }

    /// Computation and storage less the storage rebate, whether or not it succeeded; a rebate above both is no spend.
    async fn tx_fee(&self, tx_id: &str) -> Result<Option<u128>> {
        let r = self.effects(tx_id).await?.ok_or(NotLanded)?;
        let cost = |k: &str| {
            let v = str_or_num(&r["effects"]["gasUsed"][k]).and_then(|v| v.parse::<u128>().ok());
            v.ok_or_else(|| anyhow!("effects of {tx_id}: no {k}"))
        };
        let paid = cost("computationCost")?.saturating_add(cost("storageCost")?);
        Ok(Some(paid.saturating_sub(cost("storageRebate")?)))
    }

    async fn sequence(&self, _lane: usize) -> Result<u64> {
        Ok(0) // Sui: không nonce tài khoản (R62).
    }

    /// Journal lane (review M3): tx đã ký trước crash được gửi lại đúng bytes để `recover_lane` thấy nó vào sổ.
    async fn resend_journaled(&self, lane: usize) -> Result<()> {
        self.previous_gas(lane).await.map(|_| ())
    }

    async fn final_head(&self) -> Result<Option<Head>> {
        let v = self
            .rpc("sui_getLatestCheckpointSequenceNumber", json!([]))
            .await?;
        let seq: u64 = v
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow!("bad checkpoint number"))?;
        self.net.client.pool().saw_block(seq); // the failover reads' floor: endpoint 0's checkpoint
        let hash = self.checkpoint_digest(0, seq).await?;
        let mut agree = 1;
        for i in 1..self.net.client.len() {
            if self.checkpoint_digest(i, seq).await.ok().as_deref() == Some(hash.as_str()) {
                agree += 1;
            }
        }
        Ok((agree >= self.quorum).then_some(Head { height: seq, hash }))
    }

    async fn block_hash(&self, height: u64) -> Result<String> {
        self.checkpoint_digest(0, height).await
    }

    /// `contracts` = id `Registry<T>` các token ExternalPull đã đăng ký (review H2: không danh sách tĩnh trong cấu hình node).
    /// `ponytail:` quét mọi tx của checkpoint trong vùng — đổi sang gRPC/GraphQL lọc theo package khi tải lớn.
    async fn events(&self, from: u64, to: u64, contracts: &[String]) -> Result<Vec<Value>> {
        let registries: Vec<String> = contracts
            .iter()
            .filter_map(|c| parse_addr(c).ok())
            .map(|a| addr_hex(&a))
            .collect();
        if registries.is_empty() || from > to {
            return Ok(vec![]);
        }
        let mut txs: Vec<(String, u64, String)> = Vec::new(); // (tx digest b58, checkpoint, checkpoint hash)
        let mut cursor = from.checked_sub(1).map(|c| c.to_string());
        'pages: loop {
            let page = self
                .rpc("sui_getCheckpoints", json!([cursor, 100, false]))
                .await?;
            let data = page["data"].as_array().cloned().unwrap_or_default();
            if data.is_empty() {
                break;
            }
            for c in &data {
                let seq: u64 = c["sequenceNumber"]
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| anyhow!("bad checkpoint"))?;
                if seq > to {
                    break 'pages;
                }
                let d = bs58::decode(c["digest"].as_str().unwrap_or_default()).into_vec()?;
                let h = addr_hex(&d);
                for t in c["transactions"].as_array().cloned().unwrap_or_default() {
                    txs.push((t.as_str().unwrap_or_default().to_string(), seq, h.clone()));
                }
                cursor = Some(seq.to_string());
                if seq == to {
                    break 'pages;
                }
            }
            if page["hasNextPage"].as_bool() != Some(true) {
                break;
            }
        }
        let mut out = Vec::new();
        for chunk in txs.chunks(50) {
            let ids: Vec<&str> = chunk.iter().map(|t| t.0.as_str()).collect();
            let r = self
                .rpc(
                    "sui_multiGetTransactionBlocks",
                    json!([ids, {"showEvents": true}]),
                )
                .await?;
            out.extend(tx_events(&self.type_package, &registries, chunk, &r)?);
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    // Vector chéo — cùng bytes ở smartcontracts/move/sui/tests/vectors.move và dms_blockchain/tests/test_fam_sui.py.
    const PAYLOAD: &str = "0f73636161732e6d6574616f702e7631086c6f63616c6e6574d4793a1919a40ebfe5587a3a49fe89bb64c54bd49c75ab2a08ac0d5636706382006a749c33bda66662e3709eea404a27dbb2b27d7a58bc0a1248d12436fb2fae71000000000000000000000000000000000000000000000000000000000000beef6400000000000000000000000000000020010101010101010101010101010101010101010101010101010101010101010120a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a10000000000000000e8030000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000";
    const DIGEST: &str = "7bb5df508253396be2eabf2aeff2b94e0cd73161bcf449bde9db34aa0fe99a87";
    const SIGNATURE: &str = "ACKsylwg5X9BqMziO7KEFWzwzBTlNS283xNGHRqQA17HenFdLpHQB2DCcBiR0X5gjk9Km70aCmMzJV16nChXUAXVv0o/zOcXsDiLzCdJ68FIrZlpsj9F7htgX9WHeFdqxA==";
    const TX_B64: &str = "AAANAEFAIqzKXCDlf0GozOI7soQVbPDMFOU1LbzfE0YdGpADXsd6cV0ukdAHYMJwGJHRfmCOT0qbvRoKYzMlXXqcKFdQBQABAAABAAEB1Hk6GRmkDr/lWHo6Sf6Ju2TFS9ScdasqCKwNVjZwY4IDAAAAAAAAAAEAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAL7vABBkAAAAAAAAAAAAAAAAAAAAACEgAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEAISChoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoQAIAAAAAAAAAAAACOgDAAAAAAAAACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAhIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABgEAAAAAAAAAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAsEYXV0aANuZXcAAwEAAAEBAAECAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACwRtZXRhCXJlbGF5X3BheQEHAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIDc3VpA1NVSQALAQMAAQQAAQUAAQYAAQcAAQgAAQkAAQoAAQsAAgAAAQwAHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4BqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqoHAAAAAAAAACAHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBx4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4e6AMAAAAAAACAhB4AAAAAAAA=";
    const TX_DIGEST: &str = "0x86b9b831eead3823b54266bc21af4d280881be2e1573ae54413d2709c8a36cb9";
    const ALICE: &str = "0x6a749c33bda66662e3709eea404a27dbb2b27d7a58bc0a1248d12436fb2fae71";

    #[test]
    fn payload_and_digest_match_move_and_python() {
        let b = alloy::hex::decode(PAYLOAD).unwrap();
        let op = MetaOp::decode(&b).unwrap();
        assert_eq!(
            (op.amount, op.nonce, op.valid_until, op.network.as_slice()),
            (100, 0, 1000, &b"localnet"[..])
        );
        assert_eq!(addr_hex(&op.from), ALICE);
        assert_eq!(addr_hex(&op.to), addr_hex(&parse_addr("0xbeef").unwrap()));
        assert_eq!(op.encode(), b);
        assert_eq!(alloy::hex::encode(personal_digest(&b)), DIGEST);
        let a = parse_signature(SIGNATURE).unwrap();
        assert_eq!(
            (a.flag, addr_hex(&lane_address(&a.public_key))),
            (0, ALICE.to_string())
        );
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&a.public_key.clone().try_into().unwrap())
            .unwrap();
        let sig = ed25519_dalek::Signature::from_slice(&a.sig).unwrap();
        vk.verify_strict(&alloy::hex::decode(DIGEST).unwrap(), &sig)
            .unwrap();
    }

    #[test]
    fn type_tags_and_addresses() {
        assert_eq!(
            addr_hex(&parse_addr("0x6").unwrap()),
            format!("0x{:0>64}", "6")
        );
        assert!(parse_addr(&format!("0x{}", "1".repeat(65))).is_err());
        let t = type_tag("0x2::sui::SUI").unwrap();
        assert_eq!(t[0], 7);
        assert_eq!(&t[33..], b"\x03sui\x03SUI\x00");
        for bad in [
            "0x2::sui",
            "0x2::sui::SUI::x",
            "0x2::s-ui::SUI",
            "0x2::sui::Coin<T>",
        ] {
            assert!(type_tag(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn passkey_signature_parses() {
        let mut raw = vec![FLAG_PASSKEY];
        vec(&mut raw, &[9u8; 37]);
        vec(&mut raw, br#"{"type":"webauthn.get"}"#);
        let mut user = vec![FLAG_SECP256R1];
        user.extend_from_slice(&[1u8; 64]);
        user.extend_from_slice(&[2u8; 33]);
        vec(&mut raw, &user);
        let a = parse_signature(&B64.encode(&raw)).unwrap();
        assert_eq!(
            (
                a.flag,
                a.sig,
                a.public_key.len(),
                a.authenticator_data.len()
            ),
            (6, vec![1u8; 64], 33, 37)
        );
        raw.push(0);
        assert!(
            parse_signature(&B64.encode(&raw)).is_err(),
            "trailing bytes"
        );
    }

    #[test]
    fn events_are_normalized_and_filtered() {
        let pkg = parse_addr("0xabc").unwrap();
        let reg = addr_hex(&parse_addr("0x7c95").unwrap());
        let regs = std::slice::from_ref(&reg);
        let ev = |name: &str, contract: &str| {
            json!({"id": {"txDigest": "x", "eventSeq": "1"}, "type": format!("{}::meta::{name}", addr_hex(&pkg)),
                   "parsedJson": {"contract": contract, "from": "0x1", "to": "0xbeef", "amount": "100",
                                  "pay_ref": vec![1u8; 32], "digest": vec![0xb1u8; 32]}})
        };
        let n = normalize(&pkg, regs, &ev("PaymentSettled", "0x7c95"), 5, "0xh", "0xt").unwrap();
        assert_eq!(n["event"], "PaymentSettled");
        assert_eq!(n["contract"], reg);
        assert_eq!(
            (
                n["amount"].as_str(),
                n["log_index"].as_u64(),
                n["block_number"].as_u64()
            ),
            (Some("100"), Some(1), Some(5))
        );
        assert_eq!(n["entry_ref"], addr_hex(&[1u8; 32]));
        let m = normalize(
            &pkg,
            regs,
            &ev("MetaTransactionExecuted", "0x7c95"),
            5,
            "0xh",
            "0xt",
        )
        .unwrap();
        assert_eq!(m["digest"], addr_hex(&[0xb1u8; 32]));
        assert!(
            normalize(&pkg, regs, &ev("PaymentSettled", "0x9999"), 5, "0xh", "0xt").is_none(),
            "unregistered registry"
        );
        assert!(
            normalize(
                &parse_addr("0xdef").unwrap(),
                regs,
                &ev("PaymentSettled", "0x7c95"),
                5,
                "0xh",
                "0xt"
            )
            .is_none(),
            "other package"
        );
    }

    /// Review L5: tx thiếu/bị prune/lỗi trong `sui_multiGetTransactionBlocks` ⇒ lỗi (vùng KHÔNG được chốt).
    #[test]
    fn missing_or_pruned_tx_fails_the_range() {
        let pkg = parse_addr("0xabc").unwrap();
        let regs = [addr_hex(&parse_addr("0x7c95").unwrap())];
        let (d1, d2) = (
            bs58::encode([1u8; 32]).into_string(),
            bs58::encode([2u8; 32]).into_string(),
        );
        let chunk = vec![
            (d1.clone(), 5, "0xh".to_string()),
            (d2.clone(), 5, "0xh".to_string()),
        ];
        let ev = json!({"id": {"eventSeq": "0"}, "type": format!("{}::meta::PaymentSettled", addr_hex(&pkg)),
                        "parsedJson": {"contract": "0x7c95", "from": "0x1", "to": "0x2", "amount": "1", "pay_ref": vec![1u8; 32]}});
        let ok = json!([{"digest": d1, "events": [ev]}, {"digest": d2, "events": []}]);
        assert_eq!(tx_events(&pkg, &regs, &chunk, &ok).unwrap().len(), 1);
        let short = json!([{"digest": d1, "events": []}]);
        assert!(
            tx_events(&pkg, &regs, &chunk, &short).is_err(),
            "short answer"
        );
        let pruned = json!([{"digest": d1, "events": []}, {"error": {"code": "notExists", "object_id": d2}}]);
        assert!(
            tx_events(&pkg, &regs, &chunk, &pruned).is_err(),
            "error entry"
        );
        let no_events = json!([{"digest": d1, "events": []}, {"digest": d2}]);
        assert!(
            tx_events(&pkg, &regs, &chunk, &no_events).is_err(),
            "events not served"
        );
        let swapped = json!([{"digest": d2, "events": []}, {"digest": d1, "events": []}]);
        assert!(
            tx_events(&pkg, &regs, &chunk, &swapped).is_err(),
            "order differs"
        );
    }

    /// Review L1: sau nâng cấp, lệnh gọi trỏ package MỚI còn type event giữ id package GỐC.
    #[test]
    fn upgraded_package_calls_the_new_id_and_reads_original_types() {
        let cfg = |extra: &str| -> ChainCfg {
            toml::from_str(&format!("family = \"sui\"\nnetwork = \"localnet\"\nrpc_urls = [\"http://r\"]\nlanes = [0]\n\
                                     finality = {{ mode = \"instant\" }}\nparams = {{ package = \"0xb\", lane_journal = \"/tmp\"{extra} }}"))
            .unwrap()
        };
        let k = [LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()];
        let a = SuiAdapter::new(&cfg(""), &k).unwrap();
        assert_eq!(
            (a.package, a.type_package),
            (parse_addr("0xb").unwrap(), parse_addr("0xb").unwrap())
        );
        let a = SuiAdapter::new(&cfg(", type_package = \"0xa\""), &k).unwrap();
        assert_eq!(
            (a.package, a.type_package),
            (parse_addr("0xb").unwrap(), parse_addr("0xa").unwrap())
        );
    }

    /// `tx` with its expiration, epoch `e`, taken back to `None`: the form the older pinned digests are of.
    fn unbound(tx: &[u8], e: u64) -> Vec<u8> {
        let (body, tail) = tx.split_at(tx.len() - 9);
        assert_eq!(tail, [&[1][..], &e.to_le_bytes()].concat());
        [body, &[0]].concat()
    }

    /// Review L4: bytes `TransactionData` của `pay_tx` (vector cố định). Giải độc lập bằng
    /// `sui keytool decode-or-verify-tx --tx-bytes <TX_B64>` (Sui 1.81): ProgrammableTransaction 13 input
    /// (3 pure Auth, account shared mutable isv 3, 8 pure, Clock 0x6 shared immutable isv 1), MoveCall
    /// `0xb::auth::new(Input 0..2)`, MoveCall `0xb::meta::relay_pay<0x2::sui::SUI>(Input 3..11, Result 0, Input 12)`,
    /// sender = gas owner = lane, gas 0xaa@7, giá 1000, budget 2000000, expiration None. The epoch rows: the same transaction under
    /// `TransactionExpiration::Epoch`; Sui 1.81's decoder reads the epoch of each back, the digests are Python's `hashlib.blake2b`.
    #[test]
    fn pay_tx_bytes_vector() {
        let op = MetaOp::decode(&alloy::hex::decode(PAYLOAD).unwrap()).unwrap();
        let auth = parse_signature(SIGNATURE).unwrap();
        let gas = ObjRef {
            id: [0xaa; 32],
            version: 7,
            digest: [7u8; 32],
        };
        let tx = |expires| {
            pay_tx(
                &parse_addr("0xb").unwrap(),
                &op,
                &auth,
                3,
                &type_tag("0x2::sui::SUI").unwrap(),
                &[0x1e; 32],
                &gas,
                1000,
                2_000_000,
                expires,
            )
        };
        for (epoch, tail, digest) in [
            (
                0,
                "010000000000000000",
                "0xedc425e5c5fc6d37f0d029404a45795c22ada3c6514537e825a9baf3bbf97185",
            ),
            (
                413,
                "019d01000000000000",
                "0x9037e47654883461518b5795937cd982003a0736ca9dde2c290c09147295a357",
            ),
            (
                u64::MAX,
                "01ffffffffffffffff",
                "0xfd76ae705f95a8ecb6c4924808e04e2062ba28e44c49c49875961675c0504492",
            ),
        ] {
            let tx = tx(epoch);
            assert_eq!(alloy::hex::encode(&tx[tx.len() - 9..]), tail);
            assert_eq!(addr_hex(&tx_digest(&tx)), digest, "{epoch}");
            assert_eq!(B64.encode(unbound(&tx, epoch)), TX_B64);
            assert_eq!(addr_hex(&tx_digest(&unbound(&tx, epoch))), TX_DIGEST);
        }
    }

    // ---------------------------------------------------------------- lane journal (review M3)

    /// RPC Sui giả: trạng thái tx đã ghi sổ, version hiện tại của gas coin, danh sách coin; ghi lại tx đã gửi.
    #[derive(Default)]
    struct FakeSui {
        status: Option<&'static str>,
        gas_version: u64,
        coins: Vec<(Addr, u64, u64)>,
        executed: Vec<String>,
        dry_runs: u32,
        /// scaas-rpc T20: the checkpoint digests' byte (`[d; 32]`), the status reads counted, a dry run refused
        digest: u8,
        status_reads: u32,
        dry_fail: bool,
        /// `gasUsed` of a landed transaction, and `suix_getBalance`'s answer
        gas_used: Value,
        balance: Value,
        /// a status is this JSON-RPC error
        status_error: Option<i64>,
        /// every request unanswered (503): the endpoint down
        down: bool,
        /// the latest checkpoint's time, the lane's next nonce (`None`: no entry), the coins at an unmoved version beside 0xaa
        time_ms: u64,
        epoch: u64,
        /// the transaction's status from this read on (`status_reads`): success
        lands_at: u32,
        /// the coin 0xaa is a version on from this status read on
        moves_at: u32,
        /// no checkpoint is answered (503)
        no_checkpoint: bool,
        lane_next: Option<u64>,
        /// What the payer's Account answers in place of its lanes table.
        account: Option<Value>,
        unmoved: Vec<(Addr, u64)>,
        /// the answer for 0xaa has no object, by this code
        gas_error: Option<&'static str>,
        /// The answer for the lane's field, in place of `lane_next`'s.
        field: Option<Value>,
    }
    type FakeShared = std::sync::Arc<std::sync::Mutex<FakeSui>>;

    async fn fake_sui(f: FakeSui) -> (String, FakeShared) {
        use axum::extract::State;
        use axum::Json;
        async fn h(State(s): State<FakeShared>, Json(b): Json<Value>) -> axum::response::Response {
            use axum::response::IntoResponse;
            let mut f = s.lock().unwrap();
            if f.down {
                return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            let p = &b["params"];
            let method = b["method"].as_str().unwrap_or_default();
            if f.no_checkpoint && method.contains("Checkpoint") {
                return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            let r = match method {
                "sui_getChainIdentifier" => json!("4c78adac"),
                "sui_getLatestCheckpointSequenceNumber" => json!("9"),
                "sui_getCheckpoint" => {
                    json!({"digest": bs58::encode([f.digest; 32]).into_string(), "timestampMs": f.time_ms.to_string(), "epoch": f.epoch.to_string()})
                }
                "sui_dryRunTransactionBlock" if f.dry_fail => {
                    f.dry_runs += 1;
                    json!({"effects": {"status": {"status": "failure", "error": "MoveAbort(0xb::meta, 3)"}}})
                }
                "sui_getTransactionBlock" => {
                    f.status_reads += 1;
                    if let Some(code) = f.status_error {
                        return Json(json!({"error": {"code": code, "message": "?"}}))
                            .into_response();
                    }
                    let landed = f.lands_at > 0 && f.status_reads >= f.lands_at;
                    match f.status.or(landed.then_some("success")) {
                        None => return Json(json!({"error": {"code": -32602, "message": "Could not find the referenced transaction"}})).into_response(),
                        Some(st) => json!({"checkpoint": "9", "effects": {"status": {"status": st}, "gasUsed": f.gas_used}}),
                    }
                }
                "sui_getObject" if p[0] == addr_hex(&[0xaa; 32]) && f.gas_error.is_some() => {
                    json!({"error": {"code": f.gas_error}})
                }
                "sui_getObject" if p[0] == addr_hex(&[0xaa; 32]) => {
                    let moved = f.moves_at > 0 && f.status_reads >= f.moves_at;
                    json!({"data": {"version": (f.gas_version + u64::from(moved)).to_string()}})
                }
                "sui_getObject" if p[1]["showContent"] == true && f.account.is_some() => {
                    f.account.clone().unwrap()
                }
                "sui_getObject" if p[1]["showContent"] == true => {
                    json!({"data": {"content": {"fields": {"lanes": {"fields": {"id": {"id": "0x1a"}}}}}}})
                }
                "suix_getDynamicFieldObject" if f.field.is_some() => f.field.clone().unwrap(),
                "suix_getDynamicFieldObject" => match f.lane_next {
                    Some(n) => json!({"data": {"content": {"fields": {"value": n.to_string()}}}}),
                    None => json!({"error": {"code": "dynamicFieldNotFound"}}),
                },
                "sui_getObject" if f.unmoved.iter().any(|c| p[0] == addr_hex(&c.0)) => {
                    let c = f.unmoved.iter().find(|c| p[0] == addr_hex(&c.0)).unwrap();
                    json!({"data": {"version": c.1.to_string()}})
                }
                "sui_getObject" => {
                    json!({"data": {"owner": {"Shared": {"initial_shared_version": 3}}}})
                }
                "sui_executeTransactionBlock" => {
                    f.executed.push(p[0].as_str().unwrap().to_string());
                    json!({"digest": "x"})
                }
                "suix_getBalance" => {
                    assert_eq!(p[1], "0x2::sui::SUI");
                    f.balance.clone()
                }
                "suix_getReferenceGasPrice" => json!("1000"),
                "suix_getCoins" => {
                    json!({"data": f.coins.iter().map(|(id, v, bal)| json!({"coinObjectId": addr_hex(id),
                    "version": v.to_string(), "digest": bs58::encode([7u8; 32]).into_string(), "balance": bal.to_string()})).collect::<Vec<_>>()})
                }
                "sui_dryRunTransactionBlock" => {
                    f.dry_runs += 1;
                    json!({"effects": {"status": {"status": "success"}, "gasUsed": {"computationCost": "1000000", "storageCost": "0"}}})
                }
                m => panic!("unexpected {m}"),
            };
            Json(json!({"jsonrpc": "2.0", "id": 1, "result": r})).into_response()
        }
        let s: FakeShared = std::sync::Arc::new(std::sync::Mutex::new(f));
        let app = axum::Router::new()
            .route("/", axum::routing::post(h))
            .with_state(s.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, s)
    }

    fn journal_adapter(url: &str, dir: &std::path::Path) -> SuiAdapter {
        let cfg: ChainCfg = toml::from_str(&format!(
            "family = \"sui\"\nnetwork = \"localnet\"\nrpc_urls = [\"{url}\"]\nlanes = [0]\nfinality = {{ mode = \"instant\" }}\n\
             params = {{ package = \"0xb\", lane_journal = \"{}\" }}",
            dir.display()
        ))
        .unwrap();
        SuiAdapter::new(
            &cfg,
            &[LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()],
        )
        .unwrap()
    }

    fn pay_job() -> Job {
        let op = MetaOp::decode(&alloy::hex::decode(PAYLOAD).unwrap()).unwrap();
        serde_json::from_value(
            json!({"id": 1, "kind": "signed_op", "op": {"payload": PAYLOAD, "signature": SIGNATURE,
            "contract": addr_hex(&op.contract), "extra": {"coin_type": "0x2::sui::SUI"}}}),
        )
        .unwrap()
    }

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("sui-journal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Gas coin của tx trong `body` (`TransactionData` của `pay_tx`): đuôi = id ‖ version ‖ digest ‖ owner ‖ giá ‖ budget ‖ hạn.
    fn gas_of(body: &[u8]) -> Addr {
        body[body.len() - 130..body.len() - 98].try_into().unwrap()
    }

    /// Ký một tx trên coin 0xaa@7 rồi "chết" trước khi gửi: tx đó nằm trong journal của lane.
    async fn crash_after_sign(dir: &std::path::Path) -> Vec<u8> {
        let (url, _f) = fake_sui(FakeSui {
            coins: vec![([0xaa; 32], 7, 5_000_000_000)],
            ..Default::default()
        })
        .await;
        let a = journal_adapter(&url, dir);
        let built = a.build(&pay_job(), 0).await.unwrap();
        assert_eq!(gas_of(&built.body), [0xaa; 32]);
        a.sign(built.clone(), 0, 0).await.unwrap();
        built.body
    }

    /// Review M3: khởi động lại sau khi ký mà tx cũ chưa thấy trên mạng và coin của nó còn nguyên version ⇒ gửi lại
    /// ĐÚNG bytes cũ, và tx mới không bao giờ dựng trên coin đó (không equivocation).
    #[tokio::test]
    async fn restart_resends_the_journaled_tx_and_never_reuses_its_coin() {
        let dir = tmp_dir("resend");
        let old = crash_after_sign(&dir).await;
        let (url, f) = fake_sui(FakeSui {
            gas_version: 7,
            coins: vec![
                ([0xaa; 32], 7, 5_000_000_000),
                ([0xbb; 32], 2, 1_000_000_000),
            ],
            ..Default::default()
        })
        .await;
        let a = journal_adapter(&url, &dir); // tiến trình mới
        let built = a.build(&pay_job(), 0).await.unwrap();
        assert_eq!(
            f.lock().unwrap().executed,
            [B64.encode(&old)],
            "old bytes re-sent first"
        );
        assert_eq!(gas_of(&built.body), [0xbb; 32], "new tx on another coin");
        // Coin duy nhất là coin của tx cũ ⇒ chưa dựng gì (thử lại sau), không dry-run.
        let (url, f) = fake_sui(FakeSui {
            gas_version: 7,
            coins: vec![([0xaa; 32], 7, 5_000_000_000)],
            ..Default::default()
        })
        .await;
        let a = journal_adapter(&url, &dir);
        // the lane's state, so the job is put back without a counted attempt
        assert!(matches!(
            a.build(&pay_job(), 0).await,
            Err(SimError::Transport(e)) if e.starts_with(LANE_JOURNAL_FULL)
        ));
        assert_eq!(f.lock().unwrap().dry_runs, 0);
    }

    /// Tx cũ đã vào sổ (hay coin đã sang version khác ⇒ tx cũ không bao giờ chạy được) ⇒ xoá journal, coin dùng lại được.
    #[tokio::test]
    async fn settled_or_superseded_journal_is_cleared() {
        for (status, version) in [(Some("success"), 7), (Some("failure"), 7), (None, 8)] {
            let dir = tmp_dir("clear");
            crash_after_sign(&dir).await;
            let (url, f) = fake_sui(FakeSui {
                status,
                gas_version: version,
                coins: vec![([0xaa; 32], 9, 5_000_000_000)],
                ..Default::default()
            })
            .await;
            let a = journal_adapter(&url, &dir);
            let built = a.build(&pay_job(), 0).await.unwrap();
            assert_eq!(gas_of(&built.body), [0xaa; 32], "{status:?}/{version}");
            assert!(f.lock().unwrap().executed.is_empty());
            assert_eq!(
                std::fs::read_dir(&dir).unwrap().count(),
                0,
                "journal cleared"
            );
        }
    }

    /// submit-lanes.md#expiry-family-read, 4: a job that ended with its transaction unseen leaves its coin to that transaction, over
    /// every later job of the lane: B takes another coin, and C, with B's transaction unseen too, has none and waits.
    #[tokio::test]
    async fn an_ended_jobs_coin_is_not_signed_again() {
        let dir = tmp_dir("ended");
        let ended = crash_after_sign(&dir).await;
        let (url, f) = fake_sui(FakeSui {
            gas_version: 7,
            unmoved: vec![([0xbb; 32], 2)],
            coins: vec![
                ([0xaa; 32], 7, 5_000_000_000),
                ([0xbb; 32], 2, 1_000_000_000),
            ],
            ..Default::default()
        })
        .await;
        let a = journal_adapter(&url, &dir);
        let b = a.build(&pay_job(), 0).await.unwrap();
        assert_eq!(gas_of(&b.body), [0xbb; 32]);
        a.sign(b.clone(), 0, 0).await.unwrap();
        f.lock().unwrap().executed.clear();
        let c = a.build(&pay_job(), 0).await;
        assert!(
            matches!(c, Err(SimError::Transport(_))),
            "a coin signed twice: {c:?}"
        );
        assert_eq!(
            f.lock().unwrap().executed,
            [B64.encode(&ended), B64.encode(&b.body)],
            "both transactions' same bytes, again"
        );
        // control: the ended job's transaction can never run once its coin moved, and the coin is free
        f.lock().unwrap().gas_version = 8;
        f.lock().unwrap().coins[0].1 = 8;
        let c = a.build(&pay_job(), 0).await.unwrap();
        assert_eq!(gas_of(&c.body), [0xaa; 32]);
    }

    /// The journal in `dir` as a build before the epoch expiration wrote it.
    fn earlier_build(dir: &std::path::Path) {
        let path = std::fs::read_dir(dir).unwrap().next().unwrap();
        let path = path.unwrap().path();
        let mut all: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(all[0].as_object_mut().unwrap().remove("expires").is_some());
        std::fs::write(&path, serde_json::to_vec(&all).unwrap()).unwrap();
    }

    /// NET-SUI-0010: a transaction is signed for the epoch after the current one. Unseen while that epoch lasts it is sent again and
    /// keeps its coin; once it ended the network never runs it: its job goes back to the queue, it is not sent again, and the next
    /// build takes its coin. Controls: an earlier build's, which never expires; one that landed after the first look.
    #[tokio::test]
    async fn a_transaction_whose_epoch_ended_frees_its_coin_and_its_job() {
        for (epoch, earlier, lands_at, back) in [
            (1, false, 0, false),
            (2, false, 0, true),
            (2, true, 0, false),
            (2, false, 2, false),
        ] {
            let case = format!("{epoch} {earlier} {lands_at}");
            let dir = tmp_dir("epoch");
            let old = crash_after_sign(&dir).await;
            assert_eq!(old[old.len() - 9..], [1, 1, 0, 0, 0, 0, 0, 0, 0], "epoch 0");
            if earlier {
                earlier_build(&dir);
            }
            let (url, f) = fake_sui(FakeSui {
                gas_version: 7,
                epoch,
                coins: vec![([0xaa; 32], 7, 5_000_000_000)],
                ..Default::default()
            })
            .await;
            let a = journal_adapter(&url, &dir);
            a.resend_journaled(0).await.unwrap();
            assert_eq!(
                f.lock().unwrap().executed.is_empty(),
                back || lands_at > 0,
                "{case}: sent again"
            );
            assert_eq!(
                a.pending(0).unwrap().len(),
                1,
                "{case}: on record for its job"
            );
            let tx = addr_hex(&tx_digest(&old));
            {
                let mut f = f.lock().unwrap();
                f.lands_at = f.status_reads * u32::from(lands_at > 0) + lands_at;
            }
            match a.tx_status(&tx).await {
                Err(e) if back => assert!(e.downcast_ref::<Rejected>().is_some(), "{case}: {e:#}"),
                Ok(TxStatus::Mined { .. }) if lands_at > 0 => continue,
                Ok(TxStatus::Unknown) if !back && lands_at == 0 => {}
                r => panic!("{case}: {r:?}"),
            }
            match a.build(&pay_job(), 0).await {
                Ok(b) if back => {
                    assert_eq!(gas_of(&b.body), [0xaa; 32], "{case}");
                    assert_eq!(b.body[b.body.len() - 9..], [1, 3, 0, 0, 0, 0, 0, 0, 0]);
                    assert!(a.reserved_coins(0).is_empty(), "{case}");
                }
                Err(SimError::Transport(e)) if !back => {
                    assert!(e.starts_with(LANE_JOURNAL_FULL), "{case}: {e}")
                }
                r => panic!("{case}: {r:?}"),
            }
        }
    }

    /// Not found after its epoch ended is no proof by itself: a pruned transaction that ran moved its coin, and an endpoint that shows
    /// an earlier version, or no coin, is behind.
    #[tokio::test]
    async fn an_ended_transaction_never_ran_only_while_its_coin_stands() {
        for (version, moves_at, gas_error, never) in [
            (7, 0, None, true),
            (8, 0, None, false),
            (7, 2, None, false), // moved by the time of the second "not found"
            (6, 0, None, false),
            (7, 0, Some("notExists"), false),
            (7, 0, Some("deleted"), false),
        ] {
            let dir = tmp_dir("epoch-coin");
            let old = crash_after_sign(&dir).await;
            let (url, _f) = fake_sui(FakeSui {
                gas_version: version,
                moves_at,
                gas_error,
                epoch: 2,
                ..Default::default()
            })
            .await;
            let tx = addr_hex(&tx_digest(&old));
            match journal_adapter(&url, &dir).tx_status(&tx).await {
                Err(e) if never => assert!(e.downcast_ref::<Rejected>().is_some(), "{e:#}"),
                Ok(TxStatus::Unknown) if !never => {}
                r => panic!("{version} {moves_at} {gas_error:?}: {r:?}"),
            }
        }
    }

    /// The epoch is the first endpoint's too: inside `build`, whose reads fail over, another endpoint's later epoch frees no coin.
    #[tokio::test]
    async fn another_endpoints_epoch_ends_no_transaction() {
        for (no_checkpoint, freed) in [(true, false), (false, true)] {
            let dir = tmp_dir("epoch-other");
            crash_after_sign(&dir).await;
            let at = |no_checkpoint| FakeSui {
                gas_version: 7,
                epoch: 2,
                no_checkpoint,
                coins: vec![([0xaa; 32], 7, 5_000_000_000)],
                ..Default::default()
            };
            let ((one, _f), (two, _g)) =
                (fake_sui(at(no_checkpoint)).await, fake_sui(at(false)).await);
            let a = adapter_on(&[one, two], &dir);
            assert_eq!(a.build(&pay_job(), 0).await.is_ok(), freed);
            assert_eq!(a.pending(0).unwrap().is_empty(), freed);
        }
    }

    /// NODE-LANE-0013: such a transaction never landed, so the budget misses nothing and nothing is counted; any other error of the fee
    /// read is a fee unread. A landed one costs computation and storage less the rebate, failed or not; without a figure it is unread.
    #[tokio::test]
    async fn sui_tx_fee_is_net_of_the_rebate_or_unread() {
        let used = |c: &str, s: &str, r: &str| json!({"computationCost": c, "storageCost": s, "storageRebate": r});
        let a = |f| async { journal_adapter(&fake_sui(f).await.0, &tmp_dir("tx-fee")) };
        let id = addr_hex(&[1; 32]);
        for (status, gas_used, fee) in [
            ("success", used("1000", "500", "300"), Some(1_200)),
            ("failure", used("1000", "500", "300"), Some(1_200)),
            ("success", used("10", "5", "300"), Some(0)),
            ("success", json!({"computationCost": "1000"}), None),
        ] {
            let a = a(FakeSui {
                status: Some(status),
                gas_used,
                ..Default::default()
            })
            .await;
            assert_eq!(a.tx_fee(&id).await.ok(), fee.map(Some));
        }
        let not_found = a(FakeSui::default()).await.tx_fee(&id).await.unwrap_err();
        assert!(not_found.is::<NotLanded>(), "{not_found:#}");
        let other = a(FakeSui {
            status_error: Some(-32000),
            ..Default::default()
        });
        let other = other.await.tx_fee(&id).await.unwrap_err();
        assert!(!other.is::<NotLanded>(), "{other:#}");
    }

    /// ARCH-POS-0015: the lane's balance fails over; an answer without one is an error, so the last balance stands.
    #[tokio::test]
    async fn sui_lane_balance_is_read_through_the_list() {
        let with = |balance| FakeSui { balance, ..coin() };
        let (a, _f, _g) = primed(
            with(json!({"totalBalance": "5000"})),
            &tmp_dir("lane-balance"),
        )
        .await;
        assert_eq!(a.lane_balance(0).await.unwrap(), Some(5_000));
        let (a, _f, _g) = primed(with(json!({})), &tmp_dir("lane-balance-none")).await;
        assert!(a.lane_balance(0).await.is_err());
    }

    /// The same over a restart, by the runner: the job of a transaction whose epoch ended is `queued`, never left `broadcast`.
    #[tokio::test]
    async fn a_job_whose_transactions_epoch_ended_is_queued_at_the_restart() {
        let dir = tmp_dir("epoch-restart");
        crash_after_sign(&dir).await;
        let (url, _f) = fake_sui(FakeSui {
            gas_version: 7,
            epoch: 2,
            ..Default::default()
        })
        .await;
        let a = journal_adapter(&url, &dir);
        let tx = a.pending(0).unwrap()[0].digest.clone();
        let job = pay_job();
        let fake = crate::adapter::tests::Fake {
            inflight: json!([{"job_id": 5, "state": "broadcast", "tx_hash": tx, "nonce": 0,
                "payload": {"id": 5, "kind": "signed_op", "op": job.op}}]),
            tokens: json!([]),
            ..Default::default()
        };
        let (pull, o) = crate::adapter::tests::fake_external_pull(fake).await;
        let k = std::sync::Mutex::new(crate::breaker::Breaker::new(Default::default()));
        let recover = crate::adapter::recover_lane_metered(&a, &pull, 0, "n#0", Some(&k));
        let done = tokio::time::timeout(std::time::Duration::from_secs(10), recover).await;
        assert!(done.expect("still open").unwrap().is_empty());
        assert_eq!(o.lock().unwrap().reports[0]["chain_state"], "queued");
        let k = k.lock().unwrap();
        assert_eq!((k.spent(), k.fees_unread()), (0, 0), "it never landed");
    }

    /// NODE-LANE-0014: an unreadable job of an earlier process ends when the epoch after the one it was first unseen in ends. Signed by
    /// a build that set no epoch, its bytes never expire: its coin stays with them, by name in the lane's health, over a restart too,
    /// until the coin's version moved.
    #[tokio::test]
    async fn an_ended_unreadable_jobs_coin_stays_reserved() {
        let dir = tmp_dir("unread");
        crash_after_sign(&dir).await;
        earlier_build(&dir);
        let (url, f) = fake_sui(FakeSui {
            gas_version: 7,
            epoch: 412,
            unmoved: vec![([0xbb; 32], 2)],
            coins: vec![
                ([0xaa; 32], 7, 5_000_000_000),
                ([0xbb; 32], 2, 1_000_000_000),
            ],
            ..Default::default()
        })
        .await;
        let a = journal_adapter(&url, &dir);
        let tx = a.pending(0).unwrap()[0].digest.clone();
        let fake = crate::adapter::tests::Fake {
            inflight: json!([{"job_id": 5, "state": "broadcast", "tx_hash": tx, "nonce": 0,
                "payload": {"id": 5, "kind": "signed_op", "op": {"payload": "0x00"}}}]),
            tokens: json!([]),
            ..Default::default()
        };
        let (pull, o) = crate::adapter::tests::fake_external_pull(fake).await;
        let beside = crate::adapter::recover_lane(&a, &pull, 0, "n#0");
        let beside = beside.await.unwrap();
        let later = async {
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            f.lock().unwrap().epoch = 413;
            tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
            assert!(o.lock().unwrap().reports.is_empty(), "the next epoch");
            f.lock().unwrap().epoch = 414;
        };
        let ends = async {
            tokio::join!(
                crate::adapter::rejoin(&a, &pull, 0, &beside[0], None),
                later
            )
        };
        let ends = tokio::time::timeout(std::time::Duration::from_secs(10), ends).await;
        assert!(ends.is_ok(), "still open");
        assert_eq!(o.lock().unwrap().reports[0]["chain_state"], "consumed");
        for a in [a, journal_adapter(&url, &dir)] {
            assert_eq!(a.reserved_coins(0), [addr_hex(&[0xaa; 32])]);
            let b = a.build(&pay_job(), 0).await.unwrap();
            assert_eq!(gas_of(&b.body), [0xbb; 32], "its coin is signed again");
        }
        // control: the coin's version moved, so its transaction can run no more
        f.lock().unwrap().gas_version = 8;
        f.lock().unwrap().coins[0].1 = 8;
        let a = journal_adapter(&url, &dir);
        let b = a.build(&pay_job(), 0).await.unwrap();
        assert_eq!(gas_of(&b.body), [0xaa; 32]);
        assert!(a.reserved_coins(0).is_empty());
    }

    /// NET-SUI-0010: an endpoint behind (an earlier version of the coin, or no coin yet) frees no coin; a deleted one can pay no more.
    /// A lane with too many unresolved transactions signs no more, by name, and drops none.
    #[tokio::test]
    async fn a_journal_entry_leaves_only_when_it_can_run_no_more() {
        for (version, gas_error, kept) in [
            (7, None, 1),
            (6, None, 1),
            (8, None, 0),
            (0, Some("notExists"), 1),
            (0, Some("deleted"), 0),
        ] {
            let dir = tmp_dir("leaves");
            crash_after_sign(&dir).await;
            let (url, _f) = fake_sui(FakeSui {
                gas_version: version,
                gas_error,
                ..Default::default()
            })
            .await;
            let a = journal_adapter(&url, &dir);
            a.resend_journaled(0).await.unwrap();
            let left = a.pending(0).unwrap().len();
            assert_eq!(left, kept, "{version} {gas_error:?}");
        }
        let dir = tmp_dir("full");
        crash_after_sign(&dir).await;
        let (url, f) = fake_sui(FakeSui {
            gas_version: 7,
            coins: vec![([0xbb; 32], 2, 1_000_000_000)],
            ..Default::default()
        })
        .await;
        let a = journal_adapter(&url, &dir);
        let one = std::fs::read(a.journal_path(0)).unwrap();
        let one: Vec<Value> = serde_json::from_slice(&one).unwrap();
        for (n, full) in [(JOURNAL_MAX - 1, false), (JOURNAL_MAX, true)] {
            let mut all = vec![];
            for i in 0..n {
                let mut p = one[0].clone();
                p["digest"] = json!(addr_hex(&[i as u8; 32]));
                all.push(p);
            }
            std::fs::write(a.journal_path(0), serde_json::to_vec(&all).unwrap()).unwrap();
            f.lock().unwrap().dry_runs = 0;
            match a.build(&pay_job(), 0).await {
                Err(SimError::Transport(e)) if full => {
                    assert!(e.starts_with(LANE_JOURNAL_FULL), "{e}")
                }
                Ok(_) if !full => {}
                r => panic!("{n}: {r:?}"),
            }
            assert_eq!(a.pending(0).unwrap().len(), n, "none dropped");
            assert_eq!(f.lock().unwrap().dry_runs == 0, full);
        }
    }

    /// NODE-LANE-0014: a job in front of a full journal signs nothing, so it counts no attempt however often it is tried (the cap is 5):
    /// still `queued`, by name, and sent once the entries leave.
    #[tokio::test]
    async fn a_full_journal_ends_no_job_and_counts_no_attempt() {
        use crate::adapter::tests::{fake_external_pull, Fake};
        use crate::external_pull::tests::{own_job, own_store};
        use crate::store::State;
        let dir = tmp_dir("rounds");
        crash_after_sign(&dir).await;
        let (url, f) = fake_sui(FakeSui {
            gas_version: 7,
            coins: vec![([0xbb; 32], 2, 1_000_000_000)],
            ..Default::default()
        })
        .await;
        let a = journal_adapter(&url, &dir);
        let one: Vec<Value> =
            serde_json::from_slice(&std::fs::read(a.journal_path(0)).unwrap()).unwrap();
        let all: Vec<Value> = (0..JOURNAL_MAX)
            .map(|i| {
                let mut p = one[0].clone();
                p["digest"] = json!(addr_hex(&[i as u8; 32]));
                p
            })
            .collect();
        std::fs::write(a.journal_path(0), serde_json::to_vec(&all).unwrap()).unwrap();

        let mut op = pay_job().op.unwrap();
        let mut signed = MetaOp::decode(&alloy::hex::decode(PAYLOAD).unwrap()).unwrap();
        signed.valid_until = 4_000_000_000;
        op["payload"] = json!(alloy::hex::encode(signed.encode()));
        let st = own_store("sui:localnet", "sui", "lane").await;
        let uid = own_job(&st, "sui:localnet", 7, op).await;
        let (pull, _o) = fake_external_pull(Fake {
            tokens: json!([]),
            ..Default::default()
        })
        .await;
        let pull = pull.with_queue(crate::external_pull::OwnQueue {
            store: st.clone(),
            chain_key: "sui:localnet".into(),
            labels: [("n#0".to_string(), "lane".to_string())].into(),
            mem: Default::default(),
        });
        for round in 0..8 {
            let worked = crate::adapter::lane_step(&a, &pull, 0, "n#0").await;
            worked.unwrap();
            let row = st.job(uid).await.unwrap().unwrap();
            assert_eq!(
                (row.state, row.attempt_count),
                (State::Queued, 0),
                "{round}"
            );
            let why = row.last_error.unwrap();
            assert!(why.starts_with(LANE_JOURNAL_FULL), "{why}");
        }
        assert_eq!(f.lock().unwrap().dry_runs, 0);
        // the old transactions are seen in the ledger: their entries leave
        f.lock().unwrap().status = Some("success");
        crate::adapter::lane_step(&a, &pull, 0, "n#0")
            .await
            .unwrap();
        let row = st.job(uid).await.unwrap().unwrap();
        assert_eq!((row.state, row.attempt_count), (State::Mined, 1));
    }

    /// submit-lanes.md#expiry-family-read, 5: a dry run's abort whose module and code are not read may be the used lane nonce or the passed
    /// deadline of an op that landed: `consumed`, `unknown`. Control: the node's own refusal of a job is `dead` by name.
    #[tokio::test]
    async fn an_abort_that_is_not_recognised_is_never_dead() {
        use crate::guard::Verdict;
        let (url, _f) = fake_sui(FakeSui {
            coins: vec![([0xaa; 32], 7, 5_000_000_000)],
            dry_fail: true,
            ..Default::default()
        })
        .await;
        let a = journal_adapter(&url, &tmp_dir("abort"));
        let job = pay_job();
        let Err(SimError::Revert(r)) = a.build(&job, 0).await else {
            panic!("not refused")
        };
        match a.revert_verdict(&job, r).await {
            Verdict::Consumed(Some(e)) => {
                assert!(e.starts_with("unknown: ") && e.contains("MoveAbort"), "{e}")
            }
            v => panic!("{v:?}"),
        }
        let mut bad = pay_job();
        bad.op.as_mut().unwrap()["contract"] = json!(addr_hex(&[1; 32]));
        let Err(SimError::Revert(r)) = a.build(&bad, 0).await else {
            panic!("not refused")
        };
        match a.revert_verdict(&job, r).await {
            Verdict::Dead(e) => assert!(e.contains("bad payload"), "{e}"),
            v => panic!("{v:?}"),
        }
    }

    /// submit-lanes.md#expiry-family-read, 2: a Sui object read names no checkpoint. Past the deadline an unspent lane is out of reach
    /// (`consumed`, `unknown`), never `dead`; a spent lane is spent at any time.
    #[tokio::test]
    async fn a_lane_read_never_ends_a_job_dead() {
        let job = pay_job();
        let d = MetaOp::decode(&alloy::hex::decode(PAYLOAD).unwrap()).unwrap();
        let (d, n) = (d.valid_until, d.nonce);
        for (time_ms, next, want) in [
            (d * 1000 + 999, None, Expiry::Unspent(Bound::Time(d), false)),
            ((d + 1) * 1000, None, Expiry::OutOfReach),
            ((d + 1) * 1000, Some(n), Expiry::OutOfReach),
            ((d + 1) * 1000, Some(n + 1), Expiry::Spent),
            (0, Some(n + 1), Expiry::Spent),
        ] {
            let (url, _f) = fake_sui(FakeSui {
                time_ms,
                lane_next: next,
                ..Default::default()
            })
            .await;
            let a = journal_adapter(&url, &tmp_dir("expiry"));
            assert_eq!(a.job_valid_until(&job), d);
            assert_eq!(a.expiry(&job, 0).await.unwrap(), want, "{time_ms} {next:?}");
        }
    }

    /// submit-lanes.md#expiry-hold: no Account at the address, or a deleted one, is no reading of a lane: the node does not know the network
    /// that the bytes sign, so the Account may be another network's. The same of an object that is no Account; an answer with
    /// neither is unread.
    #[tokio::test]
    async fn a_missing_account_is_no_reading() {
        let error = |code: &str| json!({"error": {"code": code}});
        let time_ms =
            (1 + journal_adapter("http://r", &tmp_dir("none")).job_valid_until(&pay_job())) * 1000;
        for (account, no_reading) in [
            (error("notExists"), true),
            (error("deleted"), true),
            (json!({"data": {"content": {"dataType": "package"}}}), true),
            (error("displayError"), false),
            (json!({}), false),
        ] {
            let (url, _f) = fake_sui(FakeSui {
                time_ms,
                account: Some(account.clone()),
                ..Default::default()
            })
            .await;
            let a = journal_adapter(&url, &tmp_dir("missing"));
            let (op, read) = (
                a.op_consumed(&pay_job()).await,
                a.expiry(&pay_job(), 0).await,
            );
            for e in [op.unwrap_err(), read.unwrap_err()] {
                assert_eq!(e.is::<NoReading>(), no_reading, "{account}: {e:#}");
            }
        }
    }

    /// [`pay_job`] with this op, as the pull path hands it.
    fn pay_of(op: MetaOp) -> Value {
        let mut job = json!({"id": 5, "kind": "signed_op", "op": pay_job().op});
        job["op"]["payload"] = json!(alloy::hex::encode(op.encode()));
        job
    }

    fn base() -> MetaOp {
        MetaOp::decode(&alloy::hex::decode(PAYLOAD).unwrap()).unwrap()
    }

    /// NODE-LANE-0009: the sender names the object, and may have published its type: one nested over the reader's depth is no lane, never a
    /// failed endpoint.
    #[tokio::test]
    async fn a_sui_object_holds_no_job_by_its_nesting() {
        let deep = (0..80).fold(json!(1), |v, _| json!([v]));
        let deep = json!({"data": {"content": {"fields": deep}}});
        for (i, (account, field)) in [(Some(deep.clone()), None), (None, Some(deep))]
            .into_iter()
            .enumerate()
        {
            let (url, _f) = fake_sui(FakeSui {
                account,
                field,
                ..Default::default()
            })
            .await;
            let a = journal_adapter(&url, &tmp_dir(&format!("nested-{i}")));
            let mut job = pay_of(MetaOp { nonce: 0, ..base() });
            job["op"]["kind"] = json!("of a later release");
            crate::adapter::tests::ends_without_a_reading(&a, &job).await;
        }
    }

    /// This family's row of `every_family_ends_a_refused_job_by_what_was_read`.
    pub(crate) async fn refused_ends() -> Vec<crate::adapter::tests::Ends> {
        let (url, _f) = fake_sui(FakeSui {
            lane_next: Some(0),
            ..Default::default()
        })
        .await;
        let a = journal_adapter(&url, &tmp_dir("refused-ends"));
        let mut job = pay_of(MetaOp { nonce: 0, ..base() });
        job["op"]["kind"] = json!("of a later release");
        let [undecodable, later] = crate::adapter::tests::without_op(&job);
        let (url, _g) = fake_sui(FakeSui {
            account: Some(json!({"error": {"code": "notExists"}})),
            ..Default::default()
        })
        .await;
        let b = journal_adapter(&url, &tmp_dir("refused-ends-absent"));
        let jobs = [job.clone(), undecodable, job.clone(), later];
        let mut ends = crate::adapter::tests::ends_of(&a, jobs).await;
        // this chain does not name its network in what the node reads: the Account is not there
        ends[2] = crate::adapter::tests::claimed(&b, job, false).await;
        ends
    }

    /// NODE-LANE-0009: a pay that reads, refused for another release's kind: its lane is read first. One of another entry than `pay` has no reading here.
    #[tokio::test]
    async fn a_refused_sui_job_ends_by_its_nonce() {
        let lane = |down| FakeSui {
            lane_next: Some(1),
            down,
            ..Default::default()
        };
        let ((url, _f), (dead, _g)) = (fake_sui(lane(false)).await, fake_sui(lane(true)).await);
        let a = journal_adapter(&url, &tmp_dir("refused"));
        let down = journal_adapter(&dead, &tmp_dir("refused-down"));
        let job = |nonce| {
            let mut job = pay_of(MetaOp { nonce, ..base() });
            job["op"]["kind"] = json!("of a later release");
            job
        };
        crate::adapter::tests::ends_by_its_nonce(&a, &down, &job, "unknown op.kind").await;
        let other = MetaOp {
            nonce: 0,
            op: OP_PAY + 1,
            ..base()
        };
        crate::adapter::tests::ends_without_a_reading(&a, &pay_of(other)).await;
    }

    /// Row N4: a lane's field that was answered and holds no number reads no nonce, so it holds nothing. Control: an answer without it.
    #[tokio::test]
    async fn a_lane_value_that_is_no_number_is_no_reading() {
        for (field, no_reading) in [
            (
                json!({"data": {"content": {"fields": {"value": "none"}}}}),
                true,
            ),
            (json!({"data": {"content": {"fields": {}}}}), true),
            (json!({"data": null}), false),
            (json!({"error": {"code": "displayError"}}), false),
        ] {
            let (url, _f) = fake_sui(FakeSui {
                field: Some(field.clone()),
                ..Default::default()
            })
            .await;
            let a = journal_adapter(&url, &tmp_dir("field"));
            let e = a.op_consumed(&pay_job()).await.unwrap_err();
            assert_eq!(e.is::<NoReading>(), no_reading, "{field}: {e:#}");
        }
    }

    #[test]
    fn lane_journal_is_required() {
        let cfg: ChainCfg = toml::from_str("family = \"sui\"\nnetwork = \"localnet\"\nrpc_urls = [\"http://r\"]\nlanes = [0]\n\
                                            finality = { mode = \"instant\" }\nparams = { package = \"0xb\" }")
        .unwrap();
        let k = [LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()];
        assert!(SuiAdapter::new(&cfg, &k)
            .err()
            .unwrap()
            .to_string()
            .contains("lane_journal"));
    }

    // ---------------------------------------------------------------- CTR-MTX-0026 / -0027 (spec §6.2, §7.2)

    /// The Move suite's vectors (`smartcontracts/move/sui/tests/vectors.move`, `gen_vectors.py`): the first `x"…"` or
    /// `@0x…` of `public fun <name>()`. Only ed25519 (deterministic) signatures are read.
    fn mv(name: &str) -> Vec<u8> {
        let src = include_str!("../../../smartcontracts/move/sui/tests/vectors.move");
        let line = src
            .lines()
            .find(|l| l.starts_with(&format!("public fun {name}()")))
            .unwrap_or_else(|| panic!("{name}"));
        let body = &line[line.find('{').unwrap()..];
        if let Some(i) = body.find("x\"") {
            let h = &body[i + 2..];
            return alloy::hex::decode(&h[..h.find('"').unwrap()]).unwrap();
        }
        let a = &body[body.find('@').unwrap() + 1..];
        parse_addr(a.split_whitespace().next().unwrap())
            .unwrap()
            .to_vec()
    }

    fn a32(name: &str) -> Addr {
        mv(name).try_into().unwrap()
    }

    const REG_SUI: &str = "0x7c9575082976f063e7bfa16aa86ca20e1675b50efa7d5a64d1fa66ce127f5fdf";

    fn alice_auth(sig: &str) -> Auth {
        Auth {
            flag: 0,
            sig: mv(sig),
            public_key: mv("alice_pk"),
            authenticator_data: vec![],
            client_data_json: vec![],
        }
    }

    /// Alice's op as `gen_vectors.py` signed it; the signature must verify over this exact payload.
    fn alice_op(
        sig: &str,
        to: Addr,
        amount: u128,
        pay_ref: [u8; 32],
        valid_until: u64,
        relayer: Addr,
        extra: [u8; 32],
    ) -> (MetaOp, Auth) {
        let op = MetaOp {
            network: b"localnet".to_vec(),
            contract: a32("a_sui_account"),
            op: OP_PAY,
            from: a32("alice"),
            to,
            amount,
            pay_ref: pay_ref.to_vec(),
            lane: pay_lane(&pay_ref).to_vec(),
            nonce: 0,
            valid_until,
            relayer,
            extra: extra.to_vec(),
        };
        let auth = alice_auth(sig);
        let vk =
            ed25519_dalek::VerifyingKey::from_bytes(&auth.public_key.clone().try_into().unwrap())
                .unwrap();
        vk.verify_strict(
            &personal_digest(&op.encode()),
            &ed25519_dalek::Signature::from_slice(&auth.sig).unwrap(),
        )
        .unwrap();
        (op, auth)
    }

    fn gas() -> ObjRef {
        ObjRef {
            id: [0xaa; 32],
            version: 7,
            digest: [7u8; 32],
        }
    }

    /// Rule 1 (every row of the shared vectors), the derived account id, and the pay-meta PTB. The PTB decodes with
    /// `sui keytool decode-or-verify-tx --tx-bytes` (Sui 1.81): 12 inputs (3 pure Auth, account shared mutable isv 3,
    /// to, amount, salt, meta, valid_until, relayer, extra, Clock), `0x0::auth::new(Input 0..2)`,
    /// `0x0::meta::relay_pay_meta<0x2::sui::SUI>(Input 3..10, Result 0, Input 11)`.
    #[test]
    fn sui_pay_meta_job_builds_ptb() {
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
        assert_eq!(
            derive_account(&parse_addr(REG_SUI).unwrap(), &a32("alice")),
            a32("a_sui_account")
        );
        let (salt, meta) = (mv("pm_note_salt"), mv("pm_note_meta"));
        let id: [u8; 32] = mv("pm_note_id").try_into().unwrap();
        let (op, auth) = alice_op(
            "pm_a_note",
            parse_addr("0xbeef").unwrap(),
            100,
            id,
            1000,
            [0; 32],
            [0; 32],
        );
        let job = json!({"kind": "pay_meta", "salt": alloy::hex::encode(&salt), "meta": alloy::hex::encode(&meta)});
        let pkg = parse_addr("0x0").unwrap();
        let pol = RelayFeePolicy::default();
        assert_eq!(
            entry(&pkg, &pol, &op, &job).unwrap(),
            Entry::PayMeta {
                salt: salt.clone(),
                meta: meta.clone()
            }
        );
        let tx = pay_meta_tx(
            &pkg,
            &op,
            &auth,
            &salt,
            &meta,
            3,
            &type_tag("0x2::sui::SUI").unwrap(),
            &[0x1e; 32],
            &gas(),
            1000,
            2_000_000,
            413,
        );
        assert_eq!(
            addr_hex(&tx_digest(&unbound(&tx, 413))),
            "0x5b8b16ae6d289904d4621dccd0a95068989981cc752a27e0197e6881826bc4fa",
            "{}",
            B64.encode(&tx)
        );
        // fail closed before the dry-run
        let bad = |o: &MetaOp, j: &Value| entry(&pkg, &pol, o, j).is_err();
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
            entry(&pkg, &wide, &o, &bj).is_ok(),
            "params.max_pay_meta_bytes raises it"
        );
    }

    fn fee_policy() -> RelayFeePolicy {
        RelayFeePolicy {
            router: Some(a32("relay_fee_marker")),
            tokens: vec![parse_addr(REG_SUI).unwrap()],
            params: Default::default(),
        }
    }

    /// Alice's open-mode payment for `relay_manage` (`rf_manage_pay`: 10 SUI, valid until 2000 s, salt 0x51…).
    fn manage_job() -> (MetaOp, Auth, Value) {
        let marker = a32("relay_fee_marker");
        let (op, auth) = alice_op(
            "rf_manage_pay",
            marker,
            10,
            a32("rf_manage_ref"),
            2000,
            marker,
            [0x51; 32],
        );
        let job = json!({"kind": "relay_fee", "ref": alloy::hex::encode(mv("rf_manage_ref")),
                         "extra": {"coin_type": "0x2::sui::SUI", "registry": REG_SUI, "call": alloy::hex::encode(mv("rf_manage_call"))}});
        (op, auth, job)
    }

    /// The wrapped calls' `ref` (the bytes the Move wrappers rebuild on chain; `relay_ref_vectors` there), the policy
    /// (rule 8), the binding, and the PTB of each wrapper. The manage PTB decodes with `sui keytool
    /// decode-or-verify-tx`: 20 inputs, `auth::new` ×2, `0x0::relayfee::relay_manage<0x2::sui::SUI>(Input 6, 7, 13..19,
    /// Result 1, Input 8..11, Result 0, Input 12)`.
    #[test]
    fn sui_relay_fee_job_checks_ref() {
        let pkg = parse_addr("0x0").unwrap();
        for (name, salt) in [
            ("manage", 0x51u8),
            ("revoke", 0x52),
            ("cancel", 0x53),
            ("nonces", 0x54),
        ] {
            let call = mv(&format!("rf_{name}_call"));
            assert_eq!(
                relay_ref(b"localnet", &pkg, &call, &[salt; 32]).to_vec(),
                mv(&format!("rf_{name}_ref")),
                "{name}"
            );
            assert_eq!(RelayCall::decode(&call).unwrap().encode(), call, "{name}");
        }
        let (op, auth, job) = manage_job();
        let pol = fee_policy();
        let Entry::Fee { call, router } = entry(&pkg, &pol, &op, &job).unwrap() else {
            panic!("not a fee entry")
        };
        assert_eq!(router, a32("relay_fee_marker"));
        assert!(matches!(
            call.entry,
            Wrapped::Manage {
                action: 4,
                valid_until: 1000,
                ..
            }
        ));
        let objs = FeeObjects {
            router: (router, 2),
            object: None,
            mandate_tag: None,
        };
        let tx = fee_tx(
            &pkg,
            &op,
            &auth,
            &call,
            3,
            &type_tag("0x2::sui::SUI").unwrap(),
            &objs,
            &[0x1e; 32],
            &gas(),
            1000,
            2_000_000,
            413,
        )
        .unwrap();
        assert_eq!(
            addr_hex(&tx_digest(&unbound(&tx, 413))),
            "0x706178c47a4f92e4d319d4d7e4f5b9f7e5b736270fb36bc862a4ce979f4385ff",
            "{}",
            B64.encode(&tx)
        );

        let err = |o: &MetaOp, j: &Value, p: &RelayFeePolicy| {
            format!("{:#}", entry(&pkg, p, o, j).unwrap_err())
        };
        // policy (rule 8): router configured and named as relayer, registered token of the payer, minimum fee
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
        let mut j = job.clone();
        j["extra"]["registry"] =
            json!("0x168544589e67ec4f3a15a388d1a4ed44eca52abd8ff1c04a1057d2d4f53e3960");
        assert!(err(
            &op,
            &j,
            &RelayFeePolicy {
                tokens: vec![parse_addr(j["extra"]["registry"].as_str().unwrap()).unwrap()],
                ..pol.clone()
            }
        )
        .contains("not the payer's account"));
        // binding: other call bytes, another salt, a lane / nonce off the ref, a wrong `ref`, a plain-relayer payment
        let mut c = mv("rf_manage_call");
        let n = c.len();
        c[n - 70] ^= 1; // a byte of valid_until / the Auth
        j = job.clone();
        j["extra"]["call"] = json!(alloy::hex::encode(&c));
        assert!(entry(&pkg, &pol, &op, &j).is_err(), "another call");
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
        assert!(err(
            &op,
            &json!({"kind": "relay_fee", "extra": {"registry": REG_SUI}}),
            &pol
        )
        .contains("extra.call"));
        // the call must name the paying account where the wrapper uses one account for both
        let mut other = RelayCall::decode(&mv("rf_nonces_call")).unwrap();
        if let Wrapped::InvalidateNonces { account, .. } = &mut other.entry {
            *account = [3; 32];
        }
        let r = relay_ref(b"localnet", &pkg, &other.encode(), &op.extra);
        let o = MetaOp {
            pay_ref: r.to_vec(),
            lane: pay_lane(&r).to_vec(),
            ..op.clone()
        };
        j = job.clone();
        j["extra"]["call"] = json!(alloy::hex::encode(other.encode()));
        j["ref"] = Value::Null;
        assert!(err(&o, &j, &pol).contains("paying account"));
        // canonical bytes only: trailing data, an unknown entry
        let mut c = mv("rf_manage_call");
        c.push(0);
        assert!(RelayCall::decode(&c).is_err(), "trailing");
        let mut c = vec![];
        vec(&mut c, b"meta::relay_pay");
        assert!(RelayCall::decode(&c).is_err(), "not wrapped");

        // every wrapper builds (revoke needs the mandate's coin type, cancel / nonces the market)
        for (name, object) in [
            ("revoke", Some(([5; 32], 4))),
            ("cancel", Some(([6; 32], 4))),
            ("nonces", Some(([6; 32], 4))),
        ] {
            let call = RelayCall::decode(&mv(&format!("rf_{name}_call"))).unwrap();
            let tag = type_tag("0x2::sui::SUI").unwrap();
            let objs = FeeObjects {
                router: (router, 2),
                object,
                mandate_tag: Some(tag.clone()),
            };
            assert!(
                fee_tx(
                    &pkg,
                    &op,
                    &auth,
                    &call,
                    3,
                    &tag,
                    &objs,
                    &[0x1e; 32],
                    &gas(),
                    1000,
                    2_000_000,
                    413
                )
                .is_ok(),
                "{name}"
            );
            let objs = FeeObjects {
                router: (router, 2),
                object: None,
                mandate_tag: None,
            };
            assert!(
                fee_tx(
                    &pkg,
                    &op,
                    &auth,
                    &call,
                    3,
                    &tag,
                    &objs,
                    &[0x1e; 32],
                    &gas(),
                    1000,
                    2_000_000,
                    413
                )
                .is_err(),
                "{name}"
            );
        }
    }

    /// Fix 1: a plain pay / pay-meta whose payee is the router marker is refused before the dry-run (the coins would be
    /// stranded at the `RelayFee` object); the router's own open-mode payment still passes.
    #[test]
    fn plain_pay_to_the_marker_is_refused() {
        let (op, _, job) = manage_job(); // op.to == the marker (open mode)
        let pkg = parse_addr("0x0").unwrap();
        let pol = fee_policy();
        assert!(
            matches!(entry(&pkg, &pol, &op, &job), Ok(Entry::Fee { .. })),
            "router open mode"
        );
        for j in [
            json!({}),
            json!({"kind": "pay_meta", "salt": alloy::hex::encode([0u8; 32]), "meta": ""}),
        ] {
            let e = format!("{:#}", entry(&pkg, &pol, &op, &j).unwrap_err());
            assert!(e.contains("strand"), "{j}: {e}");
        }
        assert_eq!(
            entry(&pkg, &RelayFeePolicy::default(), &op, &json!({})).unwrap(),
            Entry::Pay,
            "no router configured"
        );
        let to_beef = MetaOp {
            to: parse_addr("0xbeef").unwrap(),
            ..op
        };
        assert_eq!(entry(&pkg, &pol, &to_beef, &json!({})).unwrap(), Entry::Pay);
    }

    /// T14 fix 1: an unknown `op.kind` (a typo of `pay_meta`) is refused, never run as a plain pay that burns the
    /// `(payer, payId)` lane without publishing `meta`.
    #[test]
    fn unknown_job_kind_is_refused() {
        let (op, _, _) = manage_job();
        let to_beef = MetaOp {
            to: parse_addr("0xbeef").unwrap(),
            relayer: [0; 32],
            ..op
        };
        let pkg = parse_addr("0x0").unwrap();
        assert_eq!(
            entry(&pkg, &RelayFeePolicy::default(), &to_beef, &json!({})).unwrap(),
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
                entry(
                    &pkg,
                    &RelayFeePolicy::default(),
                    &to_beef,
                    &json!({"kind": k})
                )
                .unwrap_err()
            );
            assert!(e.contains("unknown op.kind"), "{k}: {e}");
        }
        assert!(
            entry(
                &pkg,
                &RelayFeePolicy::default(),
                &to_beef,
                &json!({"salt": "00"})
            )
            .is_err(),
            "a kind-less job with salt"
        );
    }

    /// Fix 2: a malformed `tokens[].address` is a startup error, not a silently dropped token.
    #[test]
    fn malformed_token_is_a_startup_error() {
        let cfg = |addr: &str| -> ChainCfg {
            toml::from_str(&format!("family = \"sui\"\nnetwork = \"localnet\"\nrpc_urls = [\"http://r\"]\nlanes = [0]\n\
                                     tokens = [{{ address = \"{addr}\", decimals = 9 }}]\nfinality = {{ mode = \"instant\" }}\n\
                                     params = {{ package = \"0xb\", lane_journal = \"/tmp\" }}"))
            .unwrap()
        };
        let k = [LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()];
        let e = SuiAdapter::new(&cfg("0xnot-hex"), &k).err().unwrap();
        assert!(format!("{e:#}").contains("tokens"), "{e:#}");
        assert_eq!(
            SuiAdapter::new(&cfg(REG_SUI), &k).unwrap().relay_fee.tokens,
            vec![parse_addr(REG_SUI).unwrap()]
        );
    }

    /// T17 (G): `meta::PaymentMeta` and `relayfee::RelayFeePaid` decode and join the expected registry's
    /// `PaymentSettled` of the same transaction (`indexer::join_pay_events`); a fee in an unregistered token is
    /// dropped; neither is sent as a row.
    #[test]
    fn sui_indexer_joins_pay_meta_and_relay_fee() {
        let pkg = parse_addr("0xabc").unwrap();
        let reg = addr_hex(&parse_addr("0x7c95").unwrap());
        let regs = std::slice::from_ref(&reg);
        let ev = |module: &str, name: &str, seq: u32, data: Value| {
            json!({"id": {"txDigest": "x", "eventSeq": seq.to_string()},
            "type": format!("{}::{module}::{name}", addr_hex(&pkg)), "parsedJson": data})
        };
        let pid = vec![4u8; 32];
        let evs = [
            ev(
                "meta",
                "PaymentMeta",
                0,
                json!({"contract": "0x7c95", "pay_id": pid, "meta": [0xab, 0xcd]}),
            ),
            ev(
                "meta",
                "PaymentSettled",
                1,
                json!({"contract": "0x7c95", "from": "0x1", "to": "0xbeef", "amount": "100", "pay_ref": pid}),
            ),
            ev(
                "meta",
                "PaymentSettled",
                2,
                json!({"contract": "0x7c95", "from": "0x1", "to": "0x1e", "amount": "5", "pay_ref": vec![5u8; 32]}),
            ),
            ev(
                "relayfee",
                "RelayFeePaid",
                3,
                json!({"ref": vec![5u8; 32], "target": "0xabc", "token": "0x7c95", "payer": "0x1",
                                                     "payee": "0x1e", "amount": "5"}),
            ),
            ev(
                "relayfee",
                "RelayFeePaid",
                4,
                json!({"ref": vec![5u8; 32], "target": "0xabc", "token": "0x9999", "payer": "0x1",
                                                     "payee": "0x1e", "amount": "5"}),
            ),
        ];
        let out = crate::indexer::join_pay_events(
            evs.iter()
                .filter_map(|e| normalize(&pkg, regs, e, 5, "0xh", "0xt"))
                .collect(),
        );
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|e| e["event"] == "PaymentSettled"));
        assert_eq!(
            (out[0]["meta"].as_str(), out[1]["meta"].as_str()),
            (Some("0xabcd"), None)
        );
        assert_eq!(
            out[1]["relay_payee"],
            addr_hex(&parse_addr("0x1e").unwrap())
        );
        assert!(out[0]["relay_payee"].is_null());
    }

    /// A configured but unparsable `params.relay_fee.router`, an old fee key or a conversion (no quote on Sui) fails at
    /// startup.
    #[test]
    fn relay_fee_config_must_parse() {
        let cfg = |t: &str| -> ChainCfg {
            toml::from_str(&format!("family = \"sui\"\nnetwork = \"localnet\"\nrpc_urls = [\"http://r\"]\nlanes = [0]\n\
                                     finality = {{ mode = \"instant\" }}\nparams = {{ package = \"0xb\", lane_journal = \"/tmp\"{t} }}"))
            .unwrap()
        };
        let k = [LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()];
        let convert = format!(", relay_fee = {{ router = \"0x5\", \"{REG_SUI}\" = {{ charge = true, convert = true, rate = 1 }} }}");
        for (t, what) in [
            (", relay_fee = { router = \"0xzz\" }", "router"),
            (", relay_fee = { router = 7 }", "router"),
            (
                ", relay_fee = { router = \"0x5\", min_amount = 9 }",
                "RELAY_FEE_OLD_KEY",
            ),
            (convert.as_str(), "RELAY_FEE_CONVERT_UNSUPPORTED"),
        ] {
            let e = SuiAdapter::new(&cfg(t), &k).err().unwrap();
            assert!(format!("{e:#}").contains(what), "{t}: {e:#}");
        }
        let a = SuiAdapter::new(
            &cfg(&format!(
                ", relay_fee = {{ router = \"0x5\", \"{REG_SUI}\" = {{ min_amount = 9 }} }}"
            )),
            &k,
        )
        .unwrap();
        assert_eq!(
            (
                a.relay_fee.router,
                a.relay_fee.params.tokens[REG_SUI].rule.min_amount
            ),
            (Some(parse_addr("0x5").unwrap()), 9)
        );
        assert_eq!(
            SuiAdapter::new(&cfg(""), &k).unwrap().relay_fee.router,
            None,
            "no relay_fee: relay-fee jobs refused"
        );
    }

    fn arb_op() -> impl Strategy<Value = MetaOp> {
        (
            proptest::collection::vec(any::<u8>(), 0..300),
            any::<[u8; 32]>(),
            any::<u8>(),
            any::<[u8; 32]>(),
            any::<u128>(),
            any::<[u8; 32]>(),
            any::<(u64, u64)>(),
        )
            .prop_map(
                |(network, contract, op, from, amount, r, (nonce, valid_until))| MetaOp {
                    network,
                    contract,
                    op,
                    from,
                    to: r,
                    amount,
                    pay_ref: r.to_vec(),
                    lane: contract.to_vec(),
                    nonce,
                    valid_until,
                    relayer: from,
                    extra: r.to_vec(),
                },
            )
    }

    proptest! {
        #[test]
        fn metaop_round_trips(op in arb_op()) {
            prop_assert_eq!(MetaOp::decode(&op.encode()).unwrap(), op);
        }

        #[test]
        fn decoders_never_panic(b in proptest::collection::vec(any::<u8>(), 0..400)) {
            let _ = MetaOp::decode(&b);
            let _ = parse_signature(&B64.encode(&b));
        }

        /// The new jobs on untrusted input (rule 8): no panic, whatever the bytes / JSON.
        #[test]
        fn relay_fee_and_pay_meta_jobs_never_panic(b in proptest::collection::vec(any::<u8>(), 0..400), op in arb_op(),
                                                   kind in 0usize..3, s in "\\PC{0,80}") {
            let _ = RelayCall::decode(&b);
            let hexb = alloy::hex::encode(&b);
            let kinds = ["pay_meta", "relay_fee", "other"];
            let job = json!({"kind": kinds[kind], "salt": hexb, "meta": s, "ref": hexb,
                             "extra": {"registry": s, "call": hexb, "coin_type": s}});
            let pol = RelayFeePolicy { router: Some(op.relayer), tokens: vec![op.contract], params: Default::default() };
            let _ = entry(&op.contract, &pol, &op, &job);
            let mut c = vec![];
            vec(&mut c, b"dex::cancel");
            c.extend_from_slice(&b);
            let _ = RelayCall::decode(&c);
        }

        #[test]
        fn normalize_never_panics(s in "\\PC{0,200}", n in any::<u64>()) {
            let ev = json!({"type": s, "id": {"eventSeq": n}, "parsedJson": {"contract": s, "from": n}});
            let _ = normalize(&[0u8; 32], &[], &ev, n, "", "");
        }
    }

    /// scaas-rpc T20a: `final_head`'s quorum reads every endpoint by index, as before: two endpoints agreeing on the
    /// checkpoint's digest meet quorum 2, a third differing does not count. Control: quorum 3 unmet.
    #[tokio::test]
    async fn sui_final_head_quorum_reads_every_endpoint() {
        let dir = tmp_dir("t20a-head");
        let (a, _) = fake_sui(FakeSui {
            digest: 1,
            ..Default::default()
        })
        .await;
        let (b, _) = fake_sui(FakeSui {
            digest: 1,
            ..Default::default()
        })
        .await;
        let (c, _) = fake_sui(FakeSui {
            digest: 2,
            ..Default::default()
        })
        .await;
        let cfg = |q: usize| -> ChainCfg {
            toml::from_str(&format!(
                "family = \"sui\"\nnetwork = \"localnet\"\nrpc_urls = [\"{a}\", \"{c}\", \"{b}\"]\nlanes = [0]\n\
                 finality = {{ mode = \"instant\", quorum = {q} }}\nparams = {{ package = \"0xb\", lane_journal = \"{}\" }}",
                dir.display()
            ))
            .unwrap()
        };
        let k = [LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()];
        let h = SuiAdapter::new(&cfg(2), &k)
            .unwrap()
            .final_head()
            .await
            .unwrap()
            .expect("endpoints 0 and 2 agree");
        assert_eq!((h.height, h.hash), (9, addr_hex(&[1; 32])));
        assert!(
            SuiAdapter::new(&cfg(3), &k)
                .unwrap()
                .final_head()
                .await
                .unwrap()
                .is_none(),
            "control"
        );
    }

    // ---- scaas-rpc T20b: ARCH-POS-0015 failover, the first-endpoint carve-out first (F3) ----

    const DOWN: &str = "http://127.0.0.1:9";

    fn adapter_on(urls: &[String], dir: &std::path::Path) -> SuiAdapter {
        let urls: Vec<String> = urls.iter().map(|u| format!("\"{u}\"")).collect();
        let cfg: ChainCfg = toml::from_str(&format!(
            "family = \"sui\"\nnetwork = \"localnet\"\nrpc_urls = [{}]\nlanes = [0]\nfinality = {{ mode = \"instant\" }}\n\
             params = {{ package = \"0xb\", lane_journal = \"{}\" }}",
            urls.join(", "),
            dir.display()
        ))
        .unwrap();
        SuiAdapter::new(
            &cfg,
            &[LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()],
        )
        .unwrap()
    }

    fn coin() -> FakeSui {
        FakeSui {
            coins: vec![([0xaa; 32], 7, 5_000_000_000)],
            ..Default::default()
        }
    }

    /// Endpoint 0 and endpoint 1 (`second`), endpoint 0's chain identifier read once by a build (so a later endpoint could
    /// answer a failover read), then endpoint 0 down.
    async fn primed(
        second: FakeSui,
        dir: &std::path::Path,
    ) -> (SuiAdapter, FakeShared, FakeShared) {
        primed_from(coin(), second, dir).await
    }

    /// [`primed`] with endpoint 0's own answers.
    async fn primed_from(
        first: FakeSui,
        second: FakeSui,
        dir: &std::path::Path,
    ) -> (SuiAdapter, FakeShared, FakeShared) {
        let (u0, f0) = fake_sui(first).await;
        let (u1, f1) = fake_sui(second).await;
        let a = adapter_on(&[u0, u1], dir);
        let _ = a.build(&pay_job(), 0).await;
        f0.lock().unwrap().down = true;
        (a, f0, f1)
    }

    /// F3: a status and `op_consumed` are endpoint 0's only: with it down each is unread (asked again; a lagging endpoint
    /// 1's "unknown" is never read, so never `dead`) though endpoint 1, of this network, holds a landed transaction;
    /// endpoint 1 counts no status read. The lane sequence is 0 (no account nonce). Control: endpoint 0 up again.
    #[tokio::test]
    async fn sui_tx_status_and_op_consumed_never_fail_over() {
        let dir = tmp_dir("t20b-f3");
        let (a, f0, f1) = primed(
            FakeSui {
                status: Some("success"),
                ..coin()
            },
            &dir,
        )
        .await;
        let tx = addr_hex(&[0x11; 32]);
        assert!(
            a.tx_status(&tx).await.is_err(),
            "unread, never Mined from endpoint 1"
        );
        assert!(a.op_consumed(&pay_job()).await.is_err());
        assert_eq!(a.sequence(0).await.unwrap(), 0);
        assert_eq!((f1.lock().unwrap().status_reads, a.failovers()), (0, 0));
        {
            let mut g = f0.lock().unwrap();
            g.down = false;
            g.status = Some("success");
        }
        assert!(
            matches!(
                a.tx_status(&tx).await.unwrap(),
                TxStatus::Mined { height: 9, .. }
            ),
            "control"
        );
    }

    /// ARCH-POS-0015: `build`'s reads (the account's version, the gas price and coin, the dry run) fail over: endpoint 0 down,
    /// endpoint 1 builds. A dry run refused there is no verdict (FAILOVER_ANSWER, requeued); the same on endpoint 0 is the
    /// job's. The lane journal's status read and its re-send inside `build` stay endpoint 0's.
    #[tokio::test]
    async fn sui_build_reads_fail_over_and_a_failover_refusal_is_no_verdict() {
        let dir = tmp_dir("t20b-build");
        // the first endpoint's chain identifier is the reference: read once while it is up, then it goes down
        let (a, _, _) = primed(coin(), &dir).await;
        let b = a.build(&pay_job(), 0).await.unwrap();
        assert_eq!(gas_of(&b.body), [0xaa; 32], "built on endpoint 1");
        assert!(a.failovers() > 0);
        assert!(
            adapter_on(&[DOWN.to_string(), fake_sui(coin()).await.0], &dir)
                .build(&pay_job(), 0)
                .await
                .is_err(),
            "the first endpoint never read: no later endpoint is this network yet"
        );
        let (a, _, _) = primed(
            FakeSui {
                dry_fail: true,
                ..coin()
            },
            &dir,
        )
        .await;
        match a.build(&pay_job(), 0).await {
            Err(SimError::Transport(m)) => assert!(
                m.starts_with("FAILOVER_ANSWER") && m.contains("MoveAbort"),
                "{m}"
            ),
            r => panic!("{r:?}"),
        }
        let (url, _) = fake_sui(FakeSui {
            dry_fail: true,
            ..coin()
        })
        .await;
        assert!(
            matches!(adapter_on(&[url], &dir).build(&pay_job(), 0).await, Err(SimError::Revert(m)) if m.contains("MoveAbort")),
            "control"
        );
        // a journaled transaction: its status read and re-send are endpoint 0's, never endpoint 1's
        let jdir = tmp_dir("t20b-journal");
        crash_after_sign(&jdir).await;
        // endpoint 0 sees the journaled coin unspent: the journal stays (its re-send went to endpoint 0)
        let (a, _, f) = primed_from(
            FakeSui {
                gas_version: 7,
                ..coin()
            },
            FakeSui {
                gas_version: 7,
                ..coin()
            },
            &jdir,
        )
        .await;
        assert!(a.build(&pay_job(), 0).await.is_err());
        let g = f.lock().unwrap();
        assert_eq!((g.status_reads, g.executed.len()), (0, 0));
    }

    /// scaas-rpc T24.3: endpoint 0's error other than invalid params (a rate limit) is its failure, never its verdict: the read
    /// fails over and endpoint 1 builds the job (endpoint 0 passes its identity read).
    #[tokio::test]
    async fn sui_endpoint_0_rate_limited_fails_over() {
        let dir = tmp_dir("t24-3");
        let first = crate::adapters::testkit::refusing(&fake_sui(coin()).await.0, |_, b| b["method"] == "sui_getChainIdentifier", 429,
            json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "rate limited"}})).await;
        let a = adapter_on(&[first, fake_sui(coin()).await.0], &dir);
        a.build(&pay_job(), 0).await.unwrap();
        assert!(a.failovers() > 0);
    }

    /// scaas-rpc T24.2 (CLI-RPC-0004): a block endpoint 0 showed is the failover reads' floor: once it reported a transaction mined
    /// at checkpoint 20 (or its head there), endpoint 1, at checkpoint 9, is skipped by `build`. Control: before that, endpoint 1 builds.
    #[tokio::test]
    async fn sui_a_mined_status_and_the_head_raise_the_floor() {
        let dir = tmp_dir("t24-2");
        let first = || {
            crate::adapters::testkit::scripted(true, |m, _| match m {
                "sui_getChainIdentifier" => Some(json!("4c78adac")),
                "sui_getTransactionBlock" => {
                    Some(json!({"checkpoint": "20", "effects": {"status": {"status": "success"}}}))
                }
                "sui_getLatestCheckpointSequenceNumber" => Some(json!("20")),
                _ => None,
            })
        };
        let a = adapter_on(&[first().await, fake_sui(coin()).await.0], &dir);
        a.build(&pay_job(), 0).await.unwrap();
        assert!(matches!(
            a.tx_status(&addr_hex(&[0x11; 32])).await.unwrap(),
            TxStatus::Mined { height: 20, .. }
        ));
        assert!(
            matches!(a.build(&pay_job(), 0).await, Err(SimError::Transport(_))),
            "endpoint 1 below checkpoint 20: skipped"
        );
        let a = adapter_on(&[first().await, fake_sui(coin()).await.0], &dir);
        let _ = a.final_head().await;
        assert!(
            matches!(a.build(&pay_job(), 0).await, Err(SimError::Transport(_))),
            "the head: the same floor"
        );
    }

    /// scaas-rpc T24.8 (CLI-RPC-0003): endpoint 0 passes its identity before its own reads: one of another network (here its chain identifier unreadable) answers
    /// no status read (refused unread). Control: the same endpoint of this network answers it.
    #[tokio::test]
    async fn sui_endpoint_0_of_another_network_answers_no_read() {
        let dir = tmp_dir("t24-8");
        fn tx(m: &str) -> Option<Value> {
            (m == "sui_getTransactionBlock")
                .then(|| json!({"checkpoint": "9", "effects": {"status": {"status": "success"}}}))
        }
        let unread = crate::adapters::testkit::scripted(true, |m, _| tx(m)).await;
        assert!(adapter_on(&[unread], &dir)
            .tx_status(&addr_hex(&[0x11; 32]))
            .await
            .is_err());
        let this = crate::adapters::testkit::scripted(true, |m, _| {
            if m == "sui_getChainIdentifier" {
                Some(json!("4c78adac"))
            } else {
                tx(m)
            }
        })
        .await;
        assert!(
            matches!(
                adapter_on(&[this], &dir)
                    .tx_status(&addr_hex(&[0x11; 32]))
                    .await
                    .unwrap(),
                TxStatus::Mined { .. }
            ),
            "control"
        );
    }

    /// scaas-rpc T24.12: an unknown transaction is endpoint 0's error code -32602 only, never a text that holds "Could not
    /// find" (here a server error's): that one is an unread status, never `Unknown`. Control: -32602 is `Unknown`.
    #[tokio::test]
    async fn sui_not_found_is_read_from_the_code_never_the_text() {
        let dir = tmp_dir("t24-12");
        let tx = addr_hex(&[0x11; 32]);
        let (url, _) = fake_sui(coin()).await;
        let pass = |_: &str, b: &Value| b["method"] == "sui_getChainIdentifier";
        let err = |code: i64| json!({"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": "Could not find the referenced transaction"}});
        let busy = crate::adapters::testkit::refusing(&url, pass, 200, err(-32000)).await;
        assert!(adapter_on(&[busy], &dir).tx_status(&tx).await.is_err());
        let gone = crate::adapters::testkit::refusing(&url, pass, 200, err(-32602)).await;
        assert_eq!(
            adapter_on(&[gone], &dir).tx_status(&tx).await.unwrap(),
            TxStatus::Unknown,
            "control"
        );
    }

    /// scaas-rpc T24.11 (owner 2026-11-18): with `params.chain_identifier` set, every endpoint, endpoint 0 included, is checked
    /// against it before its first read: endpoint 0 of another identifier answers nothing. Controls: its own identifier, and
    /// unset (endpoint 0's identifier is the reference, as before).
    #[tokio::test]
    async fn sui_a_configured_chain_identifier_checks_endpoint_0_too() {
        let dir = tmp_dir("t24-11");
        let tx = addr_hex(&[0x11; 32]);
        let (url, _) = fake_sui(FakeSui {
            status: Some("success"),
            ..coin()
        })
        .await;
        let on = |id: &str| {
            let cfg: ChainCfg = toml::from_str(&format!(
                "family = \"sui\"\nnetwork = \"localnet\"\nrpc_urls = [\"{url}\"]\nlanes = [0]\nfinality = {{ mode = \"instant\" }}\n\
                 params = {{ package = \"0xb\", lane_journal = \"{}\"{id} }}",
                dir.display()
            ))
            .unwrap();
            SuiAdapter::new(
                &cfg,
                &[LocalSigner::new(crate::signer::Curve::Ed25519, &[1; 32]).unwrap()],
            )
            .unwrap()
        };
        assert!(
            on(", chain_identifier = \"deadbeef\"")
                .tx_status(&tx)
                .await
                .is_err(),
            "endpoint 0 of another identifier"
        );
        assert!(
            matches!(
                on(", chain_identifier = \"4c78adac\"")
                    .tx_status(&tx)
                    .await
                    .unwrap(),
                TxStatus::Mined { .. }
            ),
            "control"
        );
        assert!(
            matches!(on("").tx_status(&tx).await.unwrap(), TxStatus::Mined { .. }),
            "unset: as before"
        );
    }
}
