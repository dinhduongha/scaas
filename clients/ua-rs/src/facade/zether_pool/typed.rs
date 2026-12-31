// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The builders and both digests of every pool struct (ZAP-0074, ZAP-0076; anonymity contract spec §5, ZAP-0019,
//! ZAP-0061, ZAP-0085, ZAP-0053's custody attestation): each from named fields, with the type strings of §5 (the one
//! table of `wallet::eip712`). A statement struct gives its digest and `ctx = digest mod r`; a signed struct its typed
//! data, which the UA signs under [`PoolTyped::purpose`]. Every hash a struct nests (`deliveryHash`, `sigmaHash`,
//! `creditHash`, `auditorLinkHash`, the proofs') is built here from the bytes, never taken from the caller: a builder
//! refuses a field it does not name. `chainUid` is the domain's salt, never a field of the caller. The calldata of the
//! four signed entries is `wallet::entries::entry`'s. UNAUDITED.
use super::tree::Word;
use crate::wallet::entries::{abi_encode, check_named};
use crate::wallet::{
    pool_custody, pool_custody_deposit, pool_statement_typed_data, pool_type_string, scaas_purpose,
    scaas_typed_data, to_hex, Error, PoolFamily, Result, TypedData,
};
use serde_json::{Map, Value};
use zether_prover::tax_build::{env_hash, Envelope, Role, ENVELOPE_LEN};

const Z: &str = "SCaaS ZetherToken";
const ROUTER: &str = "SCaaS GovernanceRouter";
/// The BLS12-381 group order `r`, big-endian.
const R: Word = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// A Zether token's salted domain `("SCaaS ZetherToken", "1", chainId, contract, chainUid)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolDomain {
    pub contract: [u8; 20],
    pub chain_id: u64,
    pub chain_uid: [u8; 32],
}

/// What a builder gives: the statement struct and its `ctx` (a statement struct only), the signed struct and the purpose
/// it is signed under (a signed struct only).
#[derive(Clone)]
pub struct PoolTyped {
    pub statement: Option<TypedData>,
    pub ctx: Option<Word>,
    pub signed: Option<TypedData>,
    pub purpose: Option<[u8; 32]>,
}

name_alone!(PoolTyped);

/// `digest mod r`, big-endian (the proofs' `ctx`, ZAP-0085): `r > 2^254`, so at most three subtractions.
pub fn ctx_of(digest: &[u8; 32]) -> Word {
    let mut x = *digest;
    while x >= R {
        let mut borrow = 0u16;
        for i in (0..32).rev() {
            let d = u16::from(x[i]) + 256 - u16::from(R[i]) - borrow;
            x[i] = d as u8;
            borrow = u16::from(d < 256);
        }
    }
    x
}

/// The EIP-712 `encodeType` of a pool struct of §5 (a nested one too), `ZetherPoolCustody`'s or
/// `ZetherPoolCustodyDeposit`'s.
pub fn type_string(name: &str) -> Result<String> {
    if name == "ZetherPoolCustody" {
        return Ok(
            pool_custody(PoolFamily::Zether, &[0; 32], &[0; 32], 1, &[0; 32])?.encode_type(),
        );
    }
    if name == "ZetherPoolCustodyDeposit" {
        return Ok(pool_custody_deposit(
            PoolFamily::Zether,
            &[0; 32],
            &[0; 32],
            0,
            &[0; 32],
            0,
            &[0; 32],
        )?
        .encode_type());
    }
    pool_type_string(name)
}

fn obj(f: &Value) -> Result<&Map<String, Value>> {
    f.as_object().ok_or(Error::Argument)
}

fn get<'a>(f: &'a Value, k: &str) -> Result<&'a Value> {
    f.get(k).ok_or(Error::Argument)
}

fn keccak_hex(b: &[u8]) -> Value {
    to_hex(&crate::keccak256(b)).into()
}

/// The hash of a `bytes` field: `keccak256` of its bytes.
fn bytes_hash(v: &Value) -> Result<Value> {
    let h = v.as_str().ok_or(Error::Argument)?;
    Ok(keccak_hex(
        &crate::wallet::from_hex(h).ok_or(Error::Argument)?,
    ))
}

/// A `bytes` field of one of the lengths `n`, its text measured before it is decoded.
fn sized(v: &Value, n: &[usize]) -> Result<Vec<u8>> {
    let h = v.as_str().ok_or(Error::Argument)?;
    let digits = h
        .strip_prefix("0x")
        .or_else(|| h.strip_prefix("0X"))
        .map_or(h.len(), str::len);
    if !n.iter().any(|n| digits == 2 * n) {
        return Err(Error::Argument);
    }
    crate::wallet::from_hex(h).ok_or(Error::Argument)
}

/// ZAP-0055: `bytes32(0)` for the one empty form, else `keccak256(abi.encode(delivery))`.
pub(crate) fn delivery_hash(d: &Value) -> Result<Value> {
    let enc = abi_encode(&["ZetherPoolDelivery"], &[d])?;
    let empty = abi_encode(
        &["ZetherPoolDelivery"],
        &[
            &serde_json::json!({"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"}),
        ],
    )?;
    Ok(if enc == empty {
        to_hex(&[0; 32]).into()
    } else {
        keccak_hex(&enc)
    })
}

/// ZAP-0019: `keccak256(abi.encode(link.cA, link.dA, link.cCp))`, zero when the token's link is off.
fn link_hash(link: &Value, on: bool) -> Result<Value> {
    abi_encode(&["ZetherPoolAuditorLink"], &[link])?;
    if !on {
        return Ok(to_hex(&[0; 32]).into());
    }
    let (a, d, c) = (get(link, "cA")?, get(link, "dA")?, get(link, "cCp")?);
    Ok(keccak_hex(&abi_encode(&["G1", "G1", "G1"], &[a, d, c])?))
}

/// `fields` with `chainUid` first, from the domain.
fn with_chain_uid(d: &PoolDomain, f: &Value, names: &[&str]) -> Result<Value> {
    let o = obj(f)?;
    let mut m = Map::new();
    m.insert("chainUid".into(), to_hex(&d.chain_uid).into());
    for n in names {
        m.insert((*n).into(), o.get(*n).ok_or(Error::Argument)?.clone());
    }
    Ok(Value::Object(m))
}

fn statement(primary: &str, d: &PoolDomain, message: &Value) -> Result<(TypedData, Word)> {
    let td = pool_statement_typed_data(primary, &d.contract, d.chain_id, &d.chain_uid, message)?;
    let ctx = ctx_of(&td.digest()?);
    Ok((td, ctx))
}

fn signed(primary: &str, d: &PoolDomain, message: &Value) -> Result<(TypedData, [u8; 32])> {
    let td = scaas_typed_data(
        primary,
        Some(Z),
        &d.contract,
        d.chain_id,
        &d.chain_uid,
        message,
    )?;
    let purpose = scaas_purpose(&td)?;
    Ok((td, purpose))
}

/// §5.1, ZAP-0015: the hidden deposit, `{depositor, transfer, leaf, label, delivery, validUntilBlock, transferProof,
/// sigma, depositProof}`: its statement `ZetherPoolDepositHiddenStatement` (and `ctx`) and the signed
/// `ZetherPoolDepositHidden` over it and the hashes of the two proofs and the Σ link.
pub fn deposit_hidden(d: &PoolDomain, f: &Value) -> Result<PoolTyped> {
    check_named(
        "bytes32 depositor,ZetherMulti transfer,bytes32 leaf,bytes32 label,ZetherPoolDelivery delivery,uint64 validUntilBlock,bytes transferProof,ZetherPoolSigma sigma,bytes depositProof",
        f,
    )?;
    let mut st = with_chain_uid(d, f, &["depositor", "transfer", "leaf", "label"])?;
    st["deliveryHash"] = delivery_hash(get(f, "delivery")?)?;
    st["validUntilBlock"] = get(f, "validUntilBlock")?.clone();
    let (std, ctx) = statement("ZetherPoolDepositHiddenStatement", d, &st)?;
    let sig = get(f, "sigma")?;
    let m = serde_json::json!({
        "statement": st,
        "transferProofHash": bytes_hash(get(f, "transferProof")?)?,
        "sigmaHash": keccak_hex(&abi_encode(&["ZetherPoolSigma"], &[sig])?),
        "depositProofHash": bytes_hash(get(f, "depositProof")?)?,
    });
    let (td, purpose) = signed("ZetherPoolDepositHidden", d, &m)?;
    Ok(PoolTyped {
        statement: Some(std),
        ctx: Some(ctx),
        signed: Some(td),
        purpose: Some(purpose),
    })
}

/// §5.2, ZAP-0017: the public deposit, `{depositor, denomination, rightPair, salt, nonce, delivery, validUntilBlock}`.
pub fn deposit_public(d: &PoolDomain, f: &Value) -> Result<PoolTyped> {
    check_named(
        "bytes32 depositor,uint64 denomination,bytes32 rightPair,bytes16 salt,uint64 nonce,ZetherPoolDelivery delivery,uint64 validUntilBlock",
        f,
    )?;
    let mut m = with_chain_uid(
        d,
        f,
        &["depositor", "denomination", "rightPair", "salt", "nonce"],
    )?;
    m["deliveryHash"] = delivery_hash(get(f, "delivery")?)?;
    m["validUntilBlock"] = get(f, "validUntilBlock")?.clone();
    let (td, purpose) = signed("ZetherPoolDepositPublic", d, &m)?;
    Ok(PoolTyped {
        statement: None,
        ctx: None,
        signed: Some(td),
        purpose: Some(purpose),
    })
}

const W: [&str; 10] = [
    "root",
    "aspRoot",
    "nullifier",
    "changeLeaf",
    "leg",
    "recipient",
    "amount",
    "relayer",
    "fee",
    "validUntilBlock",
];
const WH: [&str; 9] = [
    "root",
    "aspRoot",
    "nullifier",
    "changeLeaf",
    "recipient",
    "wMemo",
    "relayer",
    "fee",
    "validUntilBlock",
];

const PT: [&str; 22] = [
    "root",
    "aspRoot",
    "nullifier",
    "changeLeaf",
    "wMemo",
    "relayer",
    "fee",
    "validUntilBlock",
    "payee",
    "taxAccount",
    "feePayee",
    "taxRateLo",
    "taxFloor",
    "taxRateHi",
    "taxCap",
    "minAmt",
    "feeRateLo",
    "feeFloor",
    "payId",
    "kemVersionPayee",
    "kemVersionTax",
    "taxClass",
];

/// The withdraw's own fields, `chainUid` from the domain.
fn w_of(d: &PoolDomain, w: &Value, names: &[&str], ty: &str) -> Result<Value> {
    if obj(w)?.len() != names.len() {
        return Err(Error::Argument);
    }
    let x = with_chain_uid(d, w, names)?;
    abi_encode(&[ty], &[&x])?;
    Ok(x)
}

/// §5.3, ZAP-0019: the withdraw's statement `ZetherPoolWithdrawCtx` and its `ctx` (unsigned: the proof is the authority),
/// `{w, delivery, link, linkOn}`, `w` the `ZetherPoolWithdraw` fields but `chainUid`.
pub fn withdraw(d: &PoolDomain, f: &Value) -> Result<PoolTyped> {
    if obj(f)?.len() != 4 {
        return Err(Error::Argument);
    }
    let w = w_of(d, get(f, "w")?, &W, "ZetherPoolWithdraw")?;
    let on = get(f, "linkOn")?.as_bool().ok_or(Error::Argument)?;
    let m = serde_json::json!({
        "w": w,
        "deliveryHash": delivery_hash(get(f, "delivery")?)?,
        "auditorLinkHash": link_hash(get(f, "link")?, on)?,
    });
    let (std, ctx) = statement("ZetherPoolWithdrawCtx", d, &m)?;
    Ok(PoolTyped {
        statement: Some(std),
        ctx: Some(ctx),
        signed: None,
        purpose: None,
    })
}

/// §5.7, ZAP-0061: the hidden-amount withdraw's statement `ZetherPoolWithdrawHiddenCtx` and its `ctx`,
/// `{w, credit, delivery, link, linkOn}`, `w` the `ZetherPoolWithdrawHidden` fields but `chainUid`.
pub fn withdraw_hidden(d: &PoolDomain, f: &Value) -> Result<PoolTyped> {
    if obj(f)?.len() != 5 {
        return Err(Error::Argument);
    }
    let w = w_of(d, get(f, "w")?, &WH, "ZetherPoolWithdrawHidden")?;
    let on = get(f, "linkOn")?.as_bool().ok_or(Error::Argument)?;
    let m = serde_json::json!({
        "w": w,
        "creditHash": keccak_hex(&abi_encode(&["ZetherPoolCredit"], &[get(f, "credit")?])?),
        "deliveryHash": delivery_hash(get(f, "delivery")?)?,
        "auditorLinkHash": link_hash(get(f, "link")?, on)?,
    });
    let (std, ctx) = statement("ZetherPoolWithdrawHiddenCtx", d, &m)?;
    Ok(PoolTyped {
        statement: Some(std),
        ctx: Some(ctx),
        signed: None,
        purpose: None,
    })
}

/// `x` with the members `keys` of `a` after its own.
fn joined(x: &Value, a: &Value, keys: &[&str]) -> Result<Value> {
    let mut m = obj(x)?.clone();
    for k in keys {
        if m.insert((*k).into(), get(a, k)?.clone()).is_some() {
            return Err(Error::Argument);
        }
    }
    Ok(Value::Object(m))
}

/// SAU-0033: the hidden-amount withdraw's statement with a second auditor, `ZetherPoolWithdrawHiddenSecondAuditorCtx`, and its
/// `ctx`, `{w, credit, a, delivery, link, linkOn}`: [`withdraw_hidden`]'s fields and `a` the entry's own argument, whose UA and
/// `payId` are members of the struct and whose `cWa2` is the credit's last; `a6` is in no digest.
pub fn withdraw_hidden_second_auditor(d: &PoolDomain, f: &Value) -> Result<PoolTyped> {
    if obj(f)?.len() != 6 {
        return Err(Error::Argument);
    }
    let a = get(f, "a")?;
    abi_encode(&["ZetherPoolWithdrawHiddenSecondAuditorArgs"], &[a])?;
    let w = w_of(d, get(f, "w")?, &WH, "ZetherPoolWithdrawHidden")?;
    let credit = joined(get(f, "credit")?, a, &["cWa2"])?;
    let on = get(f, "linkOn")?.as_bool().ok_or(Error::Argument)?;
    let m = serde_json::json!({
        "w": joined(&w, a, &["secondAuditorUA", "payId"])?,
        "creditHash": keccak_hex(&abi_encode(&["ZetherPoolCreditSecondAuditor"], &[&credit])?),
        "deliveryHash": delivery_hash(get(f, "delivery")?)?,
        "auditorLinkHash": link_hash(get(f, "link")?, on)?,
    });
    let (std, ctx) = statement("ZetherPoolWithdrawHiddenSecondAuditorCtx", d, &m)?;
    Ok(PoolTyped {
        statement: Some(std),
        ctx: Some(ctx),
        signed: None,
        purpose: None,
    })
}

/// SAU-0033: the taxed payment's statement with a second auditor, `ZetherPoolPayWithTaxSecondAuditorCtx`, and its `ctx`, `{p,
/// credit, a, delivery, link, linkOn}`: [`pay_with_tax`]'s fields, the envelopes and the split memo in the entry's own argument
/// `a`, whose UA is the struct's last member and whose `cA2` follows the payee's `dA`; `a7` is in no digest.
pub fn pay_with_tax_second_auditor(d: &PoolDomain, f: &Value) -> Result<PoolTyped> {
    if obj(f)?.len() != 6 {
        return Err(Error::Argument);
    }
    let a = get(f, "a")?;
    abi_encode(&["ZetherPoolPayWithTaxSecondAuditorArgs"], &[a])?;
    let p = w_of(d, get(f, "p")?, &PT, "ZetherPoolPayWithTax")?;
    let mut credit = get(f, "credit")?.clone();
    let net = joined(get(&credit, "net")?, a, &["cA2"])?;
    *credit.get_mut("net").ok_or(Error::Argument)? = net;
    let on = get(f, "linkOn")?.as_bool().ok_or(Error::Argument)?;
    let m = serde_json::json!({
        "p": joined(&p, a, &["secondAuditorUA"])?,
        "envHash": envelopes_hash(&p, a)?,
        "creditHash": keccak_hex(&abi_encode(&["ZetherPoolTaxCreditSecondAuditor"], &[&credit])?),
        "memoHash": keccak_hex(&sized(get(a, "splitMemo")?, &[24])?),
        "deliveryHash": delivery_hash(get(f, "delivery")?)?,
        "auditorLinkHash": link_hash(get(f, "link")?, on)?,
    });
    let (std, ctx) = statement("ZetherPoolPayWithTaxSecondAuditorCtx", d, &m)?;
    Ok(PoolTyped {
        statement: Some(std),
        ctx: Some(ctx),
        signed: None,
        purpose: None,
    })
}

/// The hash of the envelopes of `x` at the versions `p` names: an envelope is there where its bytes are, and `kemVersion…` is 0
/// where it is not.
fn envelopes_hash(p: &Value, x: &Value) -> Result<String> {
    let mut envelopes = vec![];
    for (role, name, version) in [
        (Role::Payee, "envelopePayee", "kemVersionPayee"),
        (Role::TaxAccount, "envelopeTax", "kemVersionTax"),
    ] {
        let bytes = sized(get(x, name)?, &[0, ENVELOPE_LEN])?;
        let v = get(p, version)?.as_str().and_then(|v| v.parse().ok());
        let kem_version: u64 = v.ok_or(Error::Argument)?;
        match (bytes.is_empty(), kem_version) {
            (true, 0) => {}
            (false, _) => envelopes.push(Envelope {
                role,
                kem_version,
                bytes,
            }),
            _ => return Err(Error::Argument),
        }
    }
    Ok(to_hex(&env_hash(&envelopes)))
}

/// ZPX-0003: the taxed payment's statement `ZetherPoolPayWithTaxCtx` and its `ctx`, `{p, credit, envelopePayee, envelopeTax,
/// splitMemo, delivery, link, linkOn}`, `p` the `ZetherPoolPayWithTax` fields but `chainUid`; an envelope is there where its
/// bytes are, at any published version, 0 too; `kemVersion…` is 0 where it is not.
pub fn pay_with_tax(d: &PoolDomain, f: &Value) -> Result<PoolTyped> {
    if obj(f)?.len() != 8 {
        return Err(Error::Argument);
    }
    let p = w_of(d, get(f, "p")?, &PT, "ZetherPoolPayWithTax")?;
    let on = get(f, "linkOn")?.as_bool().ok_or(Error::Argument)?;
    let m = serde_json::json!({
        "p": p,
        "envHash": envelopes_hash(&p, f)?,
        "creditHash": keccak_hex(&abi_encode(&["ZetherPoolTaxCredit"], &[get(f, "credit")?])?),
        "memoHash": keccak_hex(&sized(get(f, "splitMemo")?, &[24])?),
        "deliveryHash": delivery_hash(get(f, "delivery")?)?,
        "auditorLinkHash": link_hash(get(f, "link")?, on)?,
    });
    let (std, ctx) = statement("ZetherPoolPayWithTaxCtx", d, &m)?;
    Ok(PoolTyped {
        statement: Some(std),
        ctx: Some(ctx),
        signed: None,
        purpose: None,
    })
}

/// §5.4, ZAP-0022: the ragequit, `{label, leafIndex, amount, nullifier, validUntilBlock, proof}`: its statement
/// `ZetherPoolRagequitStatement` (and `ctx`) and the signed `ZetherPoolRagequit` over it and the proof's hash.
pub fn ragequit(d: &PoolDomain, f: &Value) -> Result<PoolTyped> {
    check_named(
        "bytes32 label,uint32 leafIndex,uint64 amount,bytes32 nullifier,uint64 validUntilBlock,bytes proof",
        f,
    )?;
    let st = with_chain_uid(
        d,
        f,
        &[
            "label",
            "leafIndex",
            "amount",
            "nullifier",
            "validUntilBlock",
        ],
    )?;
    let (std, ctx) = statement("ZetherPoolRagequitStatement", d, &st)?;
    let m = serde_json::json!({"statement": st, "proofHash": bytes_hash(get(f, "proof")?)?});
    let (td, purpose) = signed("ZetherPoolRagequit", d, &m)?;
    Ok(PoolTyped {
        statement: Some(std),
        ctx: Some(ctx),
        signed: Some(td),
        purpose: Some(purpose),
    })
}

/// §5.6, ZAP-0026: an ASP root, `{root, seq, validUntilBlock}`, signed by the pool's `aspUA`.
pub fn asp_root(d: &PoolDomain, f: &Value) -> Result<PoolTyped> {
    check_named("bytes32 root,uint64 seq,uint64 validUntilBlock", f)?;
    let m = with_chain_uid(d, f, &["root", "seq", "validUntilBlock"])?;
    let (td, purpose) = signed("ZetherPoolAspRoot", d, &m)?;
    Ok(PoolTyped {
        statement: None,
        ctx: None,
        signed: Some(td),
        purpose: Some(purpose),
    })
}

/// CTR-GOV-0034, ZAP-0025: the router's `UAZetherPoolExclude` in the router's salted domain, its message every field by
/// name (`siblings` the label's path from the association tree call); an unbound `relayer` / `feeRecipient` is 0 in the
/// signed message, as the router hashes it. Purpose: the router's (`metatx`).
pub fn exclude(
    router: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    message: &Value,
) -> Result<PoolTyped> {
    let td = scaas_typed_data(
        "UAZetherPoolExclude",
        Some(ROUTER),
        router,
        chain_id,
        chain_uid,
        message,
    )?;
    let purpose = scaas_purpose(&td)?;
    Ok(PoolTyped {
        statement: None,
        ctx: None,
        signed: Some(td),
        purpose: Some(purpose),
    })
}

/// The five payee terms of the request a deposit was built on (ZAP-0075), bound by role 1's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayeeTerms {
    pub recipient: Word,
    pub kem_version: u64,
    pub kem_pk_hash: Word,
    pub k: u32,
    pub a_k: Word,
}

/// ZAP-0053's custody attestation of role 1 (a deposit): `ZetherPoolCustody{msig, member, 1, recordDigest}` in the
/// portable domain, `recordDigest` the struct hash of `ZetherPoolCustodyDeposit` over the digest of `deposit` (the
/// signed deposit struct a builder above gave; no digest taken from the caller) and `payee`'s five terms, all zero for
/// a self-deposit (`None`; "Role 1 binds the payee", controller call 298). A native member signs its typed digest, a
/// UA member `uaMessage(kind, purpose, digest)`. `Argument`: another struct than `ZetherPoolDepositPublic` /
/// `ZetherPoolDepositHidden`.
pub fn custody_deposit(
    msig: &[u8; 32],
    member: &[u8; 32],
    deposit: &TypedData,
    payee: Option<&PayeeTerms>,
) -> Result<PoolTyped> {
    if !matches!(
        deposit.primary_type(),
        "ZetherPoolDepositPublic" | "ZetherPoolDepositHidden"
    ) {
        return Err(Error::Argument);
    }
    let p = payee.copied().unwrap_or(PayeeTerms {
        recipient: [0; 32],
        kem_version: 0,
        kem_pk_hash: [0; 32],
        k: 0,
        a_k: [0; 32],
    });
    let record = pool_custody_deposit(
        PoolFamily::Zether,
        &deposit.digest()?,
        &p.recipient,
        p.kem_version,
        &p.kem_pk_hash,
        p.k,
        &p.a_k,
    )?
    .struct_hash()?;
    let td = pool_custody(PoolFamily::Zether, msig, member, 1, &record)?;
    Ok(PoolTyped {
        statement: None,
        ctx: None,
        signed: Some(td),
        purpose: Some(crate::purpose_tag("zether-pool").map_err(|_| Error::Argument)?),
    })
}
