// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ verdicts (spec §9.3, CTR-PQZ-0029; plan T16): a verifier-mode token's debit carries the `PqzSignedVerdict` of the
//! verifier the token names. The SDK asks the chain profile's verifiers (`ChainProfile.verifiers` with its own policy, owner
//! 2026-11-19, T16-a) through `scaas-rpc`'s `VerifierClient` and checks the answer before it is attached: every field of the
//! `PqzVerdict` against the token's state read at the chain profile's final block (`pqzVerifierUA`, `pqzVerifierEpoch`, `psid`, by
//! `STATE_LAYOUT`, storage only), the statement and proof hashes, `validUntil` against the chain head's time plus
//! `Limits::verdict_margin_secs` ([`holds`]; OPL-0003, never the device's clock), and its signer: the
//! verifier UA's registry record read at the same block by the same rules as the words it serves (R1 to R4, owner 2026-11-19,
//! T16-c), its key the signature's (a stored kind's, `mldsa65` among them, the record's with empty `keyData`, Q15), `UA(key)`
//! the token's verifier, the signature over `uaMessage(kind, pqz-verdict, digest)` verified by `scaas-ua`. Refused, unreachable or not checking: `VerdictRefused`, and nothing is attached or sent.
//!
//! A native-id verifier (an EOA, `UAKinds.inNativeSpace`) signs the registry's `uaAuthDigest(verifier, pqz-verdict, digest)`
//! (`UARegistry._native`): its code read at the same block must be empty (an account with code answers ERC-1271 by a call, not
//! checked here) and the low-s ECDSA signature must recover the verifier's address under the token's registry's domain
//! (P-T16-3). The registry's generation is an immutable of its code, not a storage word: it is read by `generation()` at the
//! same block (a public view), and the signature is accepted under that generation's domain only, the one the token binds
//! (core-l0 cx E-8, CTR-UA-0070; a registry that does not answer it: `VerdictRefused`). An `msig` verifier stays
//! `VerdictRefused` (fail closed). UNAUDITED.
use super::words::{
    add, be, class_kind, code_within, held_at, map_slot, rec_slot, word, CLASS_TOKEN, CODE_MAX, W,
};
use crate::op::{addr20, evm, final_block, hex, unhex};
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::{ReadAt, ReadError};
use scaas_rpc::Purpose;
use scaas_ua::facade::pqz::STATE_LAYOUT;
use serde_json::{json, Map, Value};

/// The PQZ kinds of the factory record (R5).
const PQZ_KINDS: [u16; 4] = [4, 5, 12, 13];
/// `UAStore.Layout.records` (registry slot 0): `kind(16) ‖ registeredAt(40) ‖ keyPtr(160) ‖ index(40)` from the low end.
const REG_RECORDS_SLOT: u64 = 0;

/// What one endpoint returned for a verdict's check, unchecked.
#[derive(Debug, Clone, PartialEq)]
struct Raw {
    rec: W,
    code: Vec<u8>,
    psid: W,
    verifier: W,
    epoch: W,
    /// the verifier UA's registry record and the code at its key pointer
    record: W,
    key_code: Vec<u8>,
    /// the token's registry; a native-id verifier's own code
    registry: [u8; 20],
    native_code: Vec<u8>,
    /// the token's registry's `generation()` for a native-id verifier (cx E-8); `None`: not answered as one word
    generation: Option<u32>,
}

/// `STATE_LAYOUT`'s namespace slot and `(byte, width)` of `label` under the `scaas.pqz` root.
pub(crate) fn slot_of(label: &str) -> (W, usize, usize) {
    let row = STATE_LAYOUT.iter().find(|r| r.0 == label);
    // a label the table renamed would read slot 0
    debug_assert!(row.is_some(), "no field {label}");
    let r = row.map_or((0, 0, 0), |r| (r.1, r.3, r.4));
    (add(&super::pqz::root(), r.0), r.1, r.2)
}

async fn fetch(
    pool: &EvmPool,
    at: ReadAt<B256>,
    factory: Address,
    token: Address,
) -> Result<Raw, ReadError> {
    let at = &at;
    let rec = word(pool, at, factory, &rec_slot(&token.into_array())).await?;
    let code = code_within(pool, at, token, CODE_MAX).await?;
    let psid = word(pool, at, token, &slot_of("psid").0).await?;
    let verifier = word(pool, at, token, &slot_of("pqzVerifierUA").0).await?;
    let epoch = word(pool, at, token, &slot_of("pqzVerifierEpoch").0).await?;
    let (mut record, mut key_code, mut registry, mut native_code, mut generation) =
        ([0; 32], vec![], [0; 20], vec![], None);
    if native(&verifier) {
        let who = Address::from_slice(&verifier[12..]);
        native_code = code_within(pool, at, who, CODE_MAX).await?;
    }
    if let Some((_, env)) = scaas_ua::factory::clone_env(&code) {
        registry = env.registry;
        if native(&verifier) {
            generation = generation_of(pool, at, Address::from(env.registry)).await?;
        }
        // CTR-UA-0070 (review F2): the verifier's record where it is held on the bound registry's line
        let (held, _) = held_at(pool, at, Address::from(env.registry), &verifier).await?;
        record = word(pool, at, held, &map_slot(&verifier, &be(REG_RECORDS_SLOT))).await?;
        let ptr = Address::from_slice(&record[5..25]);
        if !ptr.is_zero() {
            key_code = code_within(pool, at, ptr, CODE_MAX).await?;
        }
    }
    Ok(Raw {
        rec,
        code,
        psid,
        verifier,
        epoch,
        record,
        key_code,
        registry,
        native_code,
        generation,
    })
}

/// `registry.generation()` at the read's block (cx E-8): `None` for a revert or an answer that is not one word below 2^32.
async fn generation_of(
    pool: &EvmPool,
    at: &ReadAt<B256>,
    registry: Address,
) -> Result<Option<u32>, ReadError> {
    let sel = scaas_ua::keccak256(b"generation()");
    let data: Vec<u8> = sel.iter().take(4).copied().collect();
    match pool.call_at(at, registry, data.into()).await {
        Ok(r) => Ok(<[u8; 32]>::try_from(r.as_ref())
            .ok()
            .filter(|w| w.iter().take(28).all(|b| *b == 0))
            .map(|w| {
                w.iter()
                    .skip(28)
                    .fold(0u32, |a, b| (a << 8) | u32::from(*b))
            })),
        Err(ReadError::Revert { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// A native id: the top 96 bits zero (`UAKinds.inNativeSpace`).
fn native(ua: &W) -> bool {
    ua.iter().take(12).all(|b| *b == 0)
}

/// A verdict request (spec §9.3): the verifier's named fields of the operation (`op`: `{entry, args, binding?, amount?,
/// recipient?, unwrap?}`, the proof-carrying entry and its argument struct, as `POST /v1/pqz-verdict` takes them), the
/// statement the token rebuilds and the proof, `0x` hex.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(frb_expand, doc = frb_hint!(opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct PqzVerdictRequest {
    pub chain: String,
    pub token: String,
    pub op: Value,
    pub statement: String,
    pub proof: String,
}

/// The verdict of `r`, checked (module doc): the `PqzSignedVerdict` an entry takes last, `{pqzVerdict, sig}`.
/// `VerdictRefused` on every failure past the token's own checks; `TokenUncatalogued`, `ChainProfileMismatch`, `ChainUnknown`, the
/// pool's codes before any verifier is asked.
pub(crate) async fn request(sdk: &Sdk, r: &PqzVerdictRequest) -> Result<Value, SdkError> {
    let (chain_profile, chain_id, pool) = evm(sdk, &r.chain)?;
    let factory = Address::from(addr20(
        &chain_profile
            .factory
            .clone()
            .ok_or(SdkError::Argument)?
            .to_ascii_lowercase(),
    )?);
    let t = addr20(&r.token.to_ascii_lowercase())?;
    let uid: W = unhex(&chain_profile.chain_uid)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    let (stmt, proof) = (unhex(&r.statement)?, unhex(&r.proof)?);
    let pool = &pool;
    // core-l0 cx D-7: public state (the token's verifier words, the verifier's record), not a read that feeds a decryption
    // (CLI-SDK-0010): plain, discovered nodes too
    let a = pool
        .read_at_block(final_block(&chain_profile), Purpose::Plain, |at| {
            fetch(pool, at, factory, Address::from(t))
        })
        .await?;
    let x = a.value;
    // R5, R2: the token's own checks, as the words it serves
    let (class, kind) = class_kind(&x.rec);
    if class != CLASS_TOKEN || !PQZ_KINDS.contains(&kind) {
        return Err(SdkError::TokenUncatalogued);
    }
    let (_, env) = scaas_ua::factory::clone_env(&x.code).ok_or(SdkError::TokenUncatalogued)?;
    if env.chain_uid != uid {
        return Err(SdkError::ChainProfileMismatch);
    }
    let (_, eb, ew) = slot_of("pqzVerifierEpoch");
    let epoch = x
        .epoch
        .get(32 - eb - ew..32 - eb)
        .unwrap_or_default()
        .iter()
        .fold(0u64, |a, b| (a << 8) | u64::from(*b));
    // no verifier named (a PRECOMPILE token, or one revoked): no verdict to ask for
    if x.verifier == [0; 32] {
        return Err(SdkError::VerdictRefused);
    }
    // the head's time, read before the verifier is asked
    let (_, head) = crate::op::head(pool).await?;
    let client = sdk.verifiers(&r.chain)?;
    let req = body(&t, chain_id, r, epoch);
    let answer = client
        .verdict(&req)
        .await
        .map_err(|_| SdkError::VerdictRefused)?;
    checked(
        &answer,
        &x,
        &t,
        chain_id,
        &uid,
        epoch,
        &stmt,
        &proof,
        (head, sdk.limits.verdict_margin_secs),
    )
    .ok_or(SdkError::VerdictRefused)
}

/// OPL-0003: whether a verdict valid until `until` holds at the chain head's time `head`: `until ≥ head + margin`, the contract
/// comparing it with the time of a later block.
pub(crate) fn holds(until: u64, head: u64, margin: u64) -> bool {
    until >= head.saturating_add(margin)
}

/// The token's `pqzVerifierEpoch` at the chain profile's final block (core-l0 E-1 / G-4: an attached verdict of another epoch
/// is asked again before a send).
pub(crate) async fn epoch(sdk: &Sdk, chain: &str, token: &str) -> Result<u64, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, chain)?;
    let t = Address::from(addr20(&token.to_ascii_lowercase())?);
    let (slot, eb, ew) = slot_of("pqzVerifierEpoch");
    let (pool, slot) = (&pool, &slot);
    let a = pool
        .read_at_block(
            final_block(&chain_profile),
            Purpose::Plain,
            |at| async move { word(pool, &at, t, slot).await },
        )
        .await?;
    Ok(a.value
        .get(32 - eb - ew..32 - eb)
        .unwrap_or_default()
        .iter()
        .fold(0u64, |a, b| (a << 8) | u64::from(*b)))
}

/// The body of `POST /v1/pqz-verdict` (VS-0020, VWF-0006).
fn body(token: &[u8; 20], chain_id: u64, r: &PqzVerdictRequest, epoch: u64) -> Value {
    json!({"token": hex(token), "chainId": chain_id, "op": r.op, "statement": r.statement, "proof": r.proof,
        "pqzVerifierEpoch": epoch})
}

/// The verifier's `op` of a debit: `args` the node job's named fields with `p` and `keyVersion` as numbers, which the verifier
/// decodes its `uint64`s from (core-l0 cx G-3), `rest` the entry's `amount` and `recipient`, its `unwrap`, or a payment's
/// `auditorUA`, `auditorKeyVersion` (a number too) and `auditorCheck`.
pub(super) fn verifier_op(
    entry: &str,
    binding: &str,
    mut args: Map<String, Value>,
    rest: Map<String, Value>,
) -> Result<Value, SdkError> {
    let number = |o: &mut Map<String, Value>, k: &str| {
        let n = o.get(k).and_then(Value::as_str);
        let n: u64 = n.and_then(|n| n.parse().ok()).ok_or(SdkError::Internal)?;
        o.insert(k.into(), json!(n));
        Ok::<_, SdkError>(())
    };
    number(&mut args, "p")?;
    number(&mut args, "keyVersion")?;
    let mut op = rest;
    if op.contains_key("auditorKeyVersion") {
        number(&mut op, "auditorKeyVersion")?;
    }
    op.insert("entry".into(), json!(entry));
    op.insert("binding".into(), json!(binding));
    op.insert("args".into(), Value::Object(args));
    Ok(Value::Object(op))
}

/// A verifier's answer as read (VWF-0007): a single signer's `{pqzVerdict, pqzVerdictSig}`.
#[derive(Debug, PartialEq)]
struct Answer {
    token: String,
    chain_id: u64,
    psid: String,
    statement_hash: String,
    proof_hash: String,
    epoch: u64,
    valid_until: u64,
    key_data: Vec<u8>,
    signature: Vec<u8>,
}

impl Answer {
    /// `None`: a field missing or of another form, or a signature with `members` (none is accepted here).
    fn of(answer: &Value) -> Option<Self> {
        let (v, s) = (answer.get("pqzVerdict")?, answer.get("pqzVerdictSig")?);
        let text = |o: &Value, k: &str| Some(o.get(k)?.as_str()?.to_ascii_lowercase());
        // a number, a decimal string or a `0x` quantity (core-l0 cx G-3: the reference verifier's `uint256 chainId` is `"0x7a69"`)
        let num = |k: &str| match v.get(k)? {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => match s.strip_prefix("0x") {
                Some(h) => u64::from_str_radix(h, 16).ok(),
                None => s.parse().ok(),
            },
            _ => None,
        };
        if !s.get("members")?.as_array()?.is_empty() {
            return None;
        }
        Some(Answer {
            token: text(v, "token")?,
            chain_id: num("chainId")?,
            psid: text(v, "proofSystemId")?,
            statement_hash: text(v, "statementHash")?,
            proof_hash: text(v, "proofHash")?,
            epoch: num("pqzVerifierEpoch")?,
            valid_until: num("validUntil")?,
            key_data: unhex(&text(s, "keyData")?).ok()?,
            signature: unhex(&text(s, "signature")?).ok()?,
        })
    }
}

/// The answer's `PqzVerdict` and its signer checked against the token's state `x` (module doc); `None` on any mismatch.
#[allow(clippy::too_many_arguments)]
fn checked(
    answer: &Value,
    x: &Raw,
    token: &[u8; 20],
    chain_id: u64,
    uid: &W,
    epoch: u64,
    stmt: &[u8],
    proof: &[u8],
    (head, margin): (u64, u64),
) -> Option<Value> {
    let a = Answer::of(answer)?;
    if a.token != hex(token)
        || a.psid != hex(&x.psid)
        || a.statement_hash != hex(&scaas_ua::keccak256(stmt))
        || a.proof_hash != hex(&scaas_ua::keccak256(proof))
        || a.chain_id != chain_id
        || a.epoch != epoch
        || !holds(a.valid_until, head, margin)
    {
        return None;
    }
    // the verdict as the SDK attaches it: `chainId` the checked number, whatever form the verifier gave it (cx G-3)
    let mut v = answer.get("pqzVerdict")?.clone();
    v.as_object_mut()?.insert("chainId".into(), json!(chain_id));
    let v = &v;
    // the signer: a single derived key, the token's verifier, by its registry record at the same block
    let (key_data, sig) = (a.key_data, a.signature);
    let digest = scaas_ua::wallet::pqz_verdict_typed_data(token, chain_id, uid, v)
        .ok()?
        .digest()
        .ok()?;
    let purpose = scaas_ua::purpose_tag("pqz-verdict").ok()?;
    if native(&x.verifier) {
        // P-T16-3: an EOA signs the registry's `uaAuthDigest`; no key data, no code
        let addr: [u8; 20] = x.verifier.get(12..)?.try_into().ok()?;
        let refused = !key_data.is_empty()
            || !x.native_code.is_empty()
            // core-l0 cx E-8: the bound registry's own generation, read at the same block, and no other
            || !x.generation.is_some_and(|g| {
                let d = scaas_ua::Domain {
                    generation: g,
                    chain_id,
                    registry: x.registry,
                    chain_uid: *uid,
                };
                scaas_ua::verify::native_ecdsa(
                    &addr,
                    &scaas_ua::ua_auth_digest(&d, &x.verifier, &purpose, &digest),
                    &sig,
                )
            });
        return (!refused).then(|| json!({"pqzVerdict": v, "sig": {"keyData": "0x", "signature": hex(&sig), "members": []}}));
    }
    let kind = u16::from_be_bytes([x.record[30], x.record[31]]);
    if kind == 0 {
        return None;
    }
    // Q15 (`UARegistry._derived`, CTR-UA-0017): a stored kind's key is its record's and its `keyData` empty, attached so;
    // any other kind's key data is the record's key
    let key = if scaas_ua::wallet::stored_kind(kind) {
        if !key_data.is_empty() {
            return None;
        }
        x.key_code.strip_prefix(&[0])?.to_vec()
    } else if x.key_code.split_first() == Some((&0, key_data.as_slice())) {
        key_data.clone()
    } else {
        return None;
    };
    if scaas_ua::derive_ua(kind, &key, false).ok()? != x.verifier {
        return None;
    }
    let msg = scaas_ua::ua_message(kind, &purpose, &digest).ok()?;
    if !scaas_ua::verify::verify(kind, &key, &msg, &sig, false, false) {
        return None;
    }
    Some(
        json!({"pqzVerdict": v, "sig": {"keyData": hex(&key_data), "signature": hex(&sig), "members": []}}),
    )
}

impl super::Confidential {
    /// The checked verdict of a verifier-mode PQZ operation (spec §9.3): the `PqzSignedVerdict` to attach, `{pqzVerdict,
    /// sig}`. `VerdictRefused` when the token names no verifier, the chain profile lists none, every verifier refused or was
    /// unreachable, or the answer does not check (another signer, another statement, proof, epoch or token, past its
    /// `validUntil`); nothing is attached then.
    pub async fn request_verdict(&self, r: PqzVerdictRequest) -> Result<Value, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { request(&sdk, &r).await }).await
    }
}

#[cfg(test)]
#[path = "verdict_wire_tests.rs"]
mod wire_tests;
