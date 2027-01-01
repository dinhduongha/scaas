// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's two relayed structs (pqz-pool L3 Task 20; PQP-0112, PQP-0114): step 1's envelope `UAPqzPoolDepositHidden` and the
//! router's `UAPqzPoolExclude`, each signed under `PURPOSE_METATX` by its call here alone (the generic routes refuse both).
//!
//! [`sign_envelope`] signs once the envelope's own fields rebuild the step-1 `PqzAuth` digest its signer was shown: for a single
//! key the digest it signed ([`PqzPoolHiddenDeposit::digest`](super::PqzPoolHiddenDeposit::digest)); on an `msig` the
//! `depositDigest` the verified custody attestation binds, never that attestation's `recordDigest` (P-R1). What is rebuilt:
//! every header word the struct carries (`from`, `p`, `validUntilBlock`, `shieldIn`, the beneficiary, the salt), `memoHash` from
//! `ownTag`, the sealed memo, the commitment and the delivery, the header's envelope word from `batch`, `nonce`, `validUntil`,
//! `mode`, the relayer, the fee and its recipient, and `proofHash` from the proof; the statement's ciphertexts are the args'. What
//! it cannot see: `keyVersion` (the token holds it to the statement's key) and `accHint` (a hint, bound by nothing).
//!
//! The terms shown are an [`Expect::Op`] of the struct: every named field, the five of the envelope among them, a relayer or fee
//! recipient the mode does not bind refused. [`sign_exclude`] shows the deposit number, `ref` and the chain word the same way;
//! that an exclusion voids every association proof in flight when the deposit's leaf is in the tree, and only bars its later
//! insertion when it is still pending under `poolAssocStep() = 2`, is the caller's text. PQZ ≠ Zether. UNAUDITED.
use super::custody::{fold_memo_hash, PqzPoolCustodyVerified};
use super::deposit::{attested, shown_is, some_proof};
use super::typed::{digest_elem, word, PqzPoolDomain, PqzPoolSignature, PqzPoolSigner};
use crate::facade::pqz::{
    bind_mode, envelope_binding, pqz_auth_message, step1_system, Mode, NamedAuditor, PqzEnvelope,
    Verification, PQZL_SPLIT_ID,
};
use crate::pqz3k::{opening_memo_hash, OPENING};
use crate::ua_portable::UASig;
use crate::wallet::{
    confirmed, encode_atom, from_hex, pqz_auth_typed_data, scaas_typed_data, to_hex,
    CheckedExclusion, Error, Expect, Result, Signer, TypedData,
};
use pqz_ffi::stmt as st;
use serde_json::{json, Value};

type Word = [u8; 32];
const ENVELOPE: &str = "UAPqzPoolDepositHidden";
const EXCLUDE: &str = "UAPqzPoolExclude";

/// The step 1 an envelope carries, by the digest its signer was shown.
pub enum PqzPoolStep1Ref<'a> {
    /// A single key's: the digest of the `PqzAuth` it was shown and signed.
    Shown(&'a [u8; 32]),
    /// An `msig` slot's: the custody attestation this cosigner verified for the deposit (role 1).
    Attested(&'a PqzPoolCustodyVerified),
}

/// A `bytes` field.
fn hex_of(m: &Value, name: &str) -> Result<Vec<u8>> {
    m.get(name)
        .and_then(Value::as_str)
        .and_then(from_hex)
        .ok_or(Error::Argument)
}

/// The bytes of the `PqzOpening` `name`, `mlkemCt ‖ x25519Eph ‖ sealedSeed`; empty for the empty form.
fn hex_opening(a: &Value, name: &str) -> Result<Vec<u8>> {
    let o = a.get(name).ok_or(Error::Argument)?;
    let [ct, eph, sealed] = ["mlkemCt", "x25519Eph", "sealedSeed"].map(|k| hex_of(o, k));
    let (ct, eph, sealed) = (ct?, eph?, sealed?);
    if ct.is_empty() && sealed.is_empty() && eph == [0; 32] {
        return Ok(vec![]);
    }
    Ok([ct, eph, sealed].concat())
}

/// `td`'s digest once `shown` is an [`Expect::Op`] of the struct `op` that names every field of it, the envelope's five shown
/// terms included, and rebuilds it.
fn op_confirmed(td: &TypedData, op: &str, shown: &Expect) -> Result<Word> {
    let Expect::Op { op: o, message, .. } = shown else {
        return Err(Error::PolicyRefused);
    };
    let five = ["relayer", "fee", "feeRecipient", "validUntil", "mode"];
    shown_is(o == op && five.iter().all(|k| message.get(*k).is_some()))?;
    confirmed(td, shown)
}

/// The digest of the step-1 `PqzAuth` the envelope `m` rebuilds around the statement `stmt` (module doc).
fn step1_digest(d: &PqzPoolDomain, stmt: &[u8], m: &Value) -> Result<Word> {
    let a = m.get("args").ok_or(Error::Argument)?;
    let Ok(st::Stmt::Debit(s)) = st::parse(1, stmt) else {
        return Err(Error::Argument);
    };
    let proof = hex_of(m, "proof")?;
    some_proof(&proof)?;
    let mut auth = pqz_auth_message(1, stmt, &proof, &NamedAuditor::default())?;
    let split = step1_system(&word(&auth, "psid")?)? == PQZL_SPLIT_ID;
    for (k, v) in [
        ("u", Some(s.u)),
        ("vTo", s.v_t),
        ("vFrom", Some(s.v_f)),
        ("vAuditor", s.v_a),
        ("uFrom", s.u_f),
    ] {
        shown_is(hex_of(a, k)? == v.unwrap_or_default())?;
    }
    let salt = hex_of(a, "salt")?;
    let sealed = hex_of(a, "sealedMemo")?;
    // the sealed memo is `HASH`'s alone, never empty there (`PqzCore`: 2 + 40·M bytes)
    let (mode, memo) = if sealed.is_empty() {
        (Mode::Bundle, vec![])
    } else {
        (Mode::Hash, [&salt[..], &sealed].concat())
    };
    let own_tag = word(a, "ownTag")?;
    let (to, auditor) = (
        hex_opening(a, "openingTo")?,
        hex_opening(a, "openingAuditor")?,
    );
    let m1 = if split {
        // the sink's opening is empty in the call and its zero bytes in the entry; the auditor's is there with the copy alone
        shown_is(to.is_empty() && auditor.len() == if s.v_a.is_some() { OPENING } else { 0 })?;
        let sink = [0; OPENING];
        let openings = [&sink[..], &auditor[..]];
        let n = 1 + usize::from(s.v_a.is_some());
        opening_memo_hash(&memo, &own_tag, openings.get(..n).ok_or(Error::Argument)?)
    } else {
        shown_is(to.is_empty() && auditor.is_empty())?;
        crate::keccak256(&[&memo[..], &own_tag].concat())
    };
    let commitment = digest_elem(m.get("commitment").ok_or(Error::Argument)?)?;
    let delivery = m.get("delivery").ok_or(Error::Argument)?;
    let e = |t: &str, k: &str| encode_atom(t, m.get(k));
    let envelope = PqzEnvelope {
        from: e("bytes32", "from")?,
        batch: e("uint256", "batch")?,
        nonce: e("uint256", "nonce")?,
        valid_until: e("uint256", "validUntil")?,
        mode: e("uint32", "mode")?,
        relayer: e("address", "relayer")?,
        fee: e("uint256", "fee")?,
        fee_recipient: e("address", "feeRecipient")?,
    };
    let bound = envelope_binding(d.chain_id, &d.chain_uid, &d.contract, &envelope);
    let salt: [u8; 16] = salt.try_into().map_err(|_| Error::Argument)?;
    let of = |k: &str| a.get(k).cloned().ok_or(Error::Argument);
    for (k, v) in [
        ("chainId", json!(d.chain_id)),
        ("token", json!(to_hex(&d.contract))),
        ("chainUid", json!(to_hex(&d.chain_uid))),
        ("from", of("fromUA")?),
        ("to", of("toUA")?),
        ("beneficiary", of("beneficiaryUA")?),
        ("p", of("p")?),
        ("validUntilBlock", of("validUntilBlock")?),
        ("shieldIn", of("shieldIn")?),
        ("salt", json!(u128::from_be_bytes(salt).to_string())),
        (
            "memoHash",
            json!(to_hex(&fold_memo_hash(&m1, &commitment, delivery)?)),
        ),
        // the verification is in no word of a bound header (`bind_mode`)
        (
            "binding",
            json!(to_hex(&bind_mode(&bound, mode, Verification::Precompile))),
        ),
    ] {
        auth[k] = v;
    }
    pqz_auth_typed_data(&d.contract, d.chain_id, &d.chain_uid, &auth)?.digest()
}

/// The `auth` of a relayed step 1: `by`'s signature of the envelope `message` (`UAPqzPoolDepositHidden`, every field by name) in
/// the token's domain, once `shown` names every field of it and its fields rebuild, around the statement `stmt`, the `PqzAuth`
/// digest of `step1` (module doc). The step-1 `pqzAuth` itself is the deposit call's.
///
/// Nothing signed on a refusal: `UAPqzHolder`; `Argument` for an envelope of another UA, a receiver that is not the sink, an
/// attestation of another role or `msig`, a digest beside an `msig` or an attestation beside a single key, a statement that is not
/// op 1's, no proof, a value its type refuses; `PqzSetMismatch` for another build's statement; `PolicyRefused` for a term shown that differs or is not shown, an unbound relayer or fee recipient, and
/// fields that rebuild another `PqzAuth`.
pub fn sign_envelope(
    domain: &PqzPoolDomain,
    stmt: &[u8],
    message: &Value,
    step1: &PqzPoolStep1Ref<'_>,
    shown: &Expect,
    by: &PqzPoolSigner<'_>,
) -> Result<PqzPoolSignature> {
    let holder = by.holder(&domain.chain_uid)?;
    let digest = match (step1, by) {
        (PqzPoolStep1Ref::Shown(d), PqzPoolSigner::Ua(_)) => **d,
        (PqzPoolStep1Ref::Attested(v), _) => attested(v, &domain.chain_uid, by)?.0,
        _ => return Err(Error::Argument),
    };
    let td = scaas_typed_data(
        ENVELOPE,
        None,
        &domain.contract,
        domain.chain_id,
        &domain.chain_uid,
        message,
    )?;
    let m = td.message();
    let args = m.get("args").ok_or(Error::Argument)?;
    if (word(m, "from")?, word(args, "fromUA")?) != (holder, holder)
        || word(args, "toUA")? != crate::pqz_pool_sink()
    {
        return Err(Error::Argument);
    }
    let signed = op_confirmed(&td, ENVELOPE, shown)?;
    shown_is(step1_digest(domain, stmt, m)? == digest)?;
    by.sign_under("metatx", &signed)
}

/// The `UASig` of the exclusion [`check_exclude`] takes by `key`, a holder of bit 5 `FREEZE` (PQP-0037, CTR-GOV-0034): a UA key
/// under `PURPOSE_METATX`, a native EVM key over the digest itself. `Argument`: an exclusion `from` another id than the key's.
/// Nothing signed on a refusal.
pub fn sign_exclude(
    key: &dyn Signer,
    router: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    message: &Value,
    shown: &Expect,
) -> Result<UASig> {
    check_exclude(router, chain_id, chain_uid, message, shown)?.sign(key)
}

/// The router's `UAPqzPoolExclude` `message` (every field by name) in the router's domain `(router, chain_id, chain_uid)`, once
/// `shown` names every field of it: what its holder's key signs ([`sign_exclude`]), or each member of an `msig` holder
/// ([`CheckedExclusion::sign_slot`]). `Argument`: a zero `ref`, a fee (fee mode `NONE`), a chain word that is not the domain's, a
/// value its type refuses; `PolicyRefused`: a term that differs or is not shown, an unbound relayer or fee recipient.
pub fn check_exclude(
    router: &[u8; 20],
    chain_id: u64,
    chain_uid: &[u8; 32],
    message: &Value,
    shown: &Expect,
) -> Result<CheckedExclusion> {
    let td = scaas_typed_data(EXCLUDE, None, router, chain_id, chain_uid, message)?;
    let m = td.message();
    if word(m, "ref")? == [0; 32] || encode_atom("uint256", m.get("fee"))? != [0; 32] {
        return Err(Error::Argument);
    }
    let digest = op_confirmed(&td, EXCLUDE, shown)?;
    CheckedExclusion::new(td, digest)
}
