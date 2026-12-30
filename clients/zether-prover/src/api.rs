//! JSON-in / JSON-out surface shared by the CLI and the WASM bindings. Hex is `0x…`, points
//! and scalars use the wire encodings of zether-design §2, integers are JSON numbers or
//! decimal strings on input; amounts on output are decimal strings (balances reach 2^54 and
//! values 2^64, past JavaScript's 2^53).
//!
//! A `key` is `{"x": hex}` or `{"mnemonic": words, "passphrase"?: s, "coin": n, "account": n}`
//! or `{"seed": hex, "coin": n, "account": n}` (R33, `<use> = 7`). A custodian that holds the key itself (ua-rs's Zether
//! facade, ua-rs-sign T14) calls [`call_with_key`] instead: the key is handed over, never a `key` object.
//!
//! ARCH-POS-0013 ("never a decryption oracle", owner 2026-11-06; ua-rs-sign T15c): the [`HAZMAT`] commands decrypt or open a
//! ciphertext the caller hands over (`acc`, `ct`, `pending`, an entry, a memo); [`call`] and [`call_with_key`] refuse them
//! unless the crate is built with feature `hazmat` (off by default and in every wasm build; tests, the vector tools and
//! ua-rs's `vectors` turn it on) until they take proven state (ua-rs-sign T14b).

use ark_ff::{PrimeField, Zero};
use rand_core::{CryptoRng, OsRng, RngCore};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::abi::{self, Tok};
use crate::bulletproofs::Gens;
#[cfg(feature = "bn254")]
use crate::curve::Bn254;
use crate::curve::{
    decode_point, decode_scalar, encode_point, encode_scalar, generator, keccak256, point_len,
    ua_of, zether_kind, Bls12381, Fr, ZCurve, G,
};
use crate::elgamal::{
    cached_table, cached_table_bits, check_balance, check_ram, encrypt, mem_available, BsgsParams,
    Ciphertext,
};

/// Largest wasm table without `allowLargeTable` (2^24 entries, 256 MiB).
const WASM_TABLE_BITS_DEFAULT_MAX: u32 = 24;
use crate::envelope::{self, MetaTx, NamedAuditor, UAMetaTx};
use crate::keys::{seed_from_mnemonic, ZetherKey};
use crate::schnorr;
use crate::tax::{Block, W64};
use crate::tax_build::{EnvelopeTo, PayRef, Role};
use crate::tax_proof::{self, TaxPayment};
use crate::tax_state::{self, Receiver, TaxedEntry, TokenAt};
use crate::typed;
use crate::zether::{
    self, Binding, BurnStatement, Header, MultiTransferProof, MultiTransferStatement, TransferMode,
    TransferProof, TransferStatement,
};

type R<T> = Result<T, String>;

/// The commands that decrypt or open a caller's ciphertext: feature `hazmat` only (ARCH-POS-0013).
#[cfg_attr(
    not(feature = "hazmat"),
    doc = "Without `hazmat` neither are the helpers that would bypass the dispatcher (T15c2, Codex C3; `hazmat_pub!`):",
    doc = "```compile_fail,E0603",
    doc = "let _ = zether_prover::api::open_memo_json::<zether_prover::curve::Bls12381>;",
    doc = "```",
    doc = "```compile_fail,E0603",
    doc = "let _ = zether_prover::elgamal::check_balance::<zether_prover::curve::Bls12381>;",
    doc = "```",
    doc = "```compile_fail,E0624",
    doc = "fn f(t: &zether_prover::elgamal::BsgsTable<zether_prover::curve::Bls12381>, c: &zether_prover::elgamal::Ciphertext<zether_prover::curve::Bls12381>) {",
    doc = "    let _ = t.decrypt(c, &Default::default(), 24);",
    doc = "}",
    doc = "```",
    doc = "```compile_fail,E0603",
    doc = "let _ = zether_prover::schnorr::open_sender::<zether_prover::curve::Bls12381>;",
    doc = "```",
    doc = "```compile_fail,E0603",
    doc = "let _ = zether_prover::schnorr::open_second_auditor::<zether_prover::curve::Bls12381, rand_core::OsRng>;",
    doc = "```",
    doc = "```compile_fail,E0603",
    doc = "let _ = zether_prover::zether::open_memo::<zether_prover::curve::Bls12381>;",
    doc = "```",
    doc = "```compile_fail,E0603",
    doc = "let _ = zether_prover::schnorr::sign_with_k::<zether_prover::curve::Bls12381>;",
    doc = "```",
    doc = "```compile_fail,E0603",
    doc = "let _ = zether_prover::schnorr::auditor_pop_with_k::<zether_prover::curve::Bls12381>;",
    doc = "```"
)]
#[cfg_attr(
    feature = "hazmat",
    doc = "With `hazmat` the helpers are `pub` (the positive control of the `compile_fail` tests without it):",
    doc = "```no_run",
    doc = "let _ = zether_prover::api::open_memo_json::<zether_prover::curve::Bls12381>;",
    doc = "```",
    doc = "```no_run",
    doc = "let _ = zether_prover::elgamal::check_balance::<zether_prover::curve::Bls12381>;",
    doc = "```",
    doc = "```no_run",
    doc = "fn f(t: &zether_prover::elgamal::BsgsTable<zether_prover::curve::Bls12381>, c: &zether_prover::elgamal::Ciphertext<zether_prover::curve::Bls12381>) {",
    doc = "    let _ = t.decrypt(c, &Default::default(), 24);",
    doc = "}",
    doc = "```",
    doc = "```no_run",
    doc = "let _ = zether_prover::schnorr::open_sender::<zether_prover::curve::Bls12381>;",
    doc = "```",
    doc = "```no_run",
    doc = "let _ = zether_prover::schnorr::open_second_auditor::<zether_prover::curve::Bls12381, rand_core::OsRng>;",
    doc = "```",
    doc = "```no_run",
    doc = "let _ = zether_prover::zether::open_memo::<zether_prover::curve::Bls12381>;",
    doc = "```",
    doc = "```no_run",
    doc = "let _ = zether_prover::schnorr::sign_with_k::<zether_prover::curve::Bls12381>;",
    doc = "```",
    doc = "```no_run",
    doc = "let _ = zether_prover::schnorr::auditor_pop_with_k::<zether_prover::curve::Bls12381>;",
    doc = "```"
)]
pub const HAZMAT: [&str; 13] = [
    "decrypt",
    "decryptPending",
    "checkBalance",
    "proveTransfer",
    "proveTransferMulti",
    "proveBurn",
    "openMemo",
    "recoverTransfer",
    "openDisclosure",
    "proveTax",
    "readTaxedCredit",
    "openPayEnvelope",
    "reopenPayEnvelope",
];

fn e<E: std::fmt::Display>(x: E) -> String {
    x.to_string()
}

pub fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn get<'a>(v: &'a Value, k: &str) -> R<&'a Value> {
    v.get(k)
        .filter(|x| !x.is_null())
        .ok_or_else(|| format!("missing field `{k}`"))
}

fn bytes(v: &Value, k: &str) -> R<Vec<u8>> {
    let s = get(v, k)?
        .as_str()
        .ok_or_else(|| format!("`{k}` must be a hex string"))?;
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| format!("`{k}` is not hex"))
}

/// Decoded straight into its array: no heap copy of a secret field (a KEM seed) is freed unwiped.
fn fixed<const N: usize>(v: &Value, k: &str) -> R<[u8; N]> {
    let s = get(v, k)?
        .as_str()
        .ok_or_else(|| format!("`{k}` must be a hex string"))?;
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() != 2 * N {
        return Err(format!("`{k}` must be {N} bytes"));
    }
    let mut o = [0u8; N];
    hex::decode_to_slice(s, &mut o).map_err(|_| format!("`{k}` is not hex"))?;
    Ok(o)
}

pub(crate) fn opt_fixed<const N: usize>(v: &Value, k: &str) -> R<[u8; N]> {
    if v.get(k).is_none_or(|x| x.is_null()) {
        Ok([0u8; N])
    } else {
        fixed(v, k)
    }
}

/// JS loses precision above 2^53 − 1 before the request is even built, so a larger JSON Number is
/// refused rather than trusted (review L1): amounts and balances that big come as decimal strings.
const MAX_SAFE_JSON_INT: u64 = (1 << 53) - 1;

fn num(v: &Value, k: &str) -> R<u64> {
    match get(v, k)? {
        Value::Number(n) => match n.as_u64() {
            Some(x) if x <= MAX_SAFE_JSON_INT => Ok(x),
            Some(_) => Err(format!("`{k}` above 2^53 - 1 must be a decimal string")),
            None => Err(format!("`{k}` must be a u64")),
        },
        Value::String(s) => s
            .parse::<u64>()
            .map_err(|_| format!("`{k}` must be a decimal u64")),
        _ => Err(format!("`{k}` must be a number")),
    }
}

fn num32(v: &Value, k: &str) -> R<u32> {
    u32::try_from(num(v, k)?).map_err(|_| format!("`{k}` must fit in u32"))
}

fn opt_bits(v: &Value, k: &str, default: u32) -> R<u32> {
    if v.get(k).is_none_or(|x| x.is_null()) {
        Ok(default)
    } else {
        num32(v, k)
    }
}

fn opt_num(v: &Value, k: &str) -> R<u64> {
    if v.get(k).is_none_or(|x| x.is_null()) {
        Ok(0)
    } else {
        num(v, k)
    }
}

fn point<C: ZCurve>(v: &Value, k: &str) -> R<G<C>> {
    decode_point::<C>(&bytes(v, k)?).map_err(|x| format!("`{k}`: {x}"))
}

/// A public key `Y` to encrypt or shield to (core-l0 CZT-6): the identity `O` is refused (no one holds its secret, and an
/// encryption to it is `C = [b]G` in the clear); [`decode_point`] keeps `O`, which account state needs.
fn key_point<C: ZCurve>(v: &Value) -> R<G<C>> {
    let y = point::<C>(v, "Y")?;
    if y.is_zero() {
        return Err("`Y` is the identity point: no key to encrypt to".into());
    }
    Ok(y)
}

/// The `key` field of a request (see the module doc).
pub fn key<C: ZCurve>(v: &Value) -> R<ZetherKey<C>> {
    let k = get(v, "key")?;
    if k.get("x").is_some() {
        let x = Zeroizing::new(bytes(k, "x")?);
        return ZetherKey::from_secret(decode_scalar::<C>(&x).map_err(e)?).map_err(e);
    }
    let seed: Zeroizing<Vec<u8>> = Zeroizing::new(if k.get("mnemonic").is_some() {
        let pass = match k.get("passphrase") {
            None | Some(Value::Null) => "",
            Some(p) => p.as_str().ok_or("passphrase must be a string")?,
        };
        seed_from_mnemonic(
            get(k, "mnemonic")?
                .as_str()
                .ok_or("mnemonic must be a string")?,
            pass,
        )
        .map_err(e)?
        .to_vec()
    } else {
        bytes(k, "seed")?
    });
    ZetherKey::conf(&seed, num32(k, "coin")?, num32(k, "account")?).map_err(e)
}

/// The given key (a custodian's, [`call_with_key`]), else the request's `key` field.
fn key_or<C: ZCurve>(given: Option<&ZetherKey<C>>, v: &Value) -> R<ZetherKey<C>> {
    match given {
        Some(k) => Ok(k.clone()),
        None => key::<C>(v),
    }
}

fn ct<C: ZCurve>(v: &Value, k: &str) -> R<Ciphertext<C>> {
    let c = get(v, k)?;
    Ok(Ciphertext {
        c: point::<C>(c, "C")?,
        d: point::<C>(c, "D")?,
    })
}

pub(crate) fn ct_json<C: ZCurve>(c: &Ciphertext<C>) -> Value {
    json!({"C": hx(&encode_point::<C>(&c.c)), "D": hx(&encode_point::<C>(&c.d))})
}

/// `envelopeBinding` (relayed), or `unwrapBinding` (a direct `mtxUnshieldUnwrap`, burns only), or direct.
/// Both at once, or `unwrapBinding` on a transfer, is refused: the token never builds such a statement. The memo word
/// is the prove functions' (0 on a burn). `validUntilBlock` (required): the last block the token accepts the proof in
/// (review C0-9, `TransferExpired`). A payment's named auditor is [`payment_header`]'s; a burn names none.
fn header(v: &Value, amount: u64, recipient: [u8; 32], burn: bool) -> R<Header> {
    let has = |k: &str| v.get(k).is_some_and(|x| !x.is_null());
    let binding = match (has("envelopeBinding"), has("unwrapBinding")) {
        (true, true) => return Err("`envelopeBinding` and `unwrapBinding` are exclusive".into()),
        (true, false) => Binding::Relayed(fixed(v, "envelopeBinding")?),
        (false, true) if burn => Binding::Unwrap(fixed(v, "unwrapBinding")?),
        (false, true) => return Err("`unwrapBinding` is for `proveBurn` only".into()),
        (false, false) => Binding::Direct,
    };
    if burn && (has("auditorUA") || has("auditorCheck")) {
        return Err("`auditorUA` and `auditorCheck` are for a payment only".into());
    }
    Ok(Header {
        chain_id: num(v, "chainId")?,
        chain_uid: fixed(v, "chainUid")?,
        token: fixed(v, "token")?,
        binding,
        send_counter: num(v, "sendCounter")?,
        acc_seq: num(v, "accSeq")?,
        fee: opt_num(v, "fee")?,
        beneficiary: opt_fixed(v, "beneficiary")?,
        amount,
        recipient,
        salt: [0; 16],
        memo_hash: [0; 32],
        valid_until_block: num(v, "validUntilBlock")?,
    })
}

/// A payment's header and the auditor it names (ABS-0001, ABS-0011), `y_aud` the key of its copies (`O`: left out):
/// `auditorUA`, the UA of that key, and `auditorCheck` (0 to 2, absent = 0). A direct payment binds the two in header word 6;
/// with `envelopeBinding` the word stays the envelope's, which signs them. What the token refuses is refused here, by the
/// token's name: a copy that names nobody or another key's UA (AuditorNotListed), a field without the copy (AuditorForbidden).
fn payment_header<C: ZCurve>(v: &Value, y_aud: &G<C>) -> R<(Header, NamedAuditor)> {
    let mut h = header(v, 0, [0; 32], false)?;
    let a = NamedAuditor {
        ua: opt_fixed(v, "auditorUA")?,
        check: u8::try_from(opt_num(v, "auditorCheck")?)
            .ok()
            .filter(|c| *c <= 2)
            .ok_or("`auditorCheck` must be 0, 1 or 2 (BadAuditorCheck)")?,
    };
    if y_aud.is_zero() {
        if a != NamedAuditor::default() {
            return Err(
                "no auditor copy: `auditorUA` and `auditorCheck` must be 0 (AuditorForbidden)"
                    .into(),
            );
        }
        return Ok((h, a));
    }
    if a.ua != ua_of::<C>(y_aud) {
        return Err("`auditorUA` is not the UA of the auditor's key (AuditorNotListed)".into());
    }
    if h.binding == Binding::Direct {
        h.binding = Binding::Unwrap(a.binding());
    }
    Ok((h, a))
}

/// BSGS parameters (`tableBits` / `boundBits`, defaults `d`), the table checked to fit (review L4): native checks free RAM
/// (a same-size table already in memory needs nothing more, review N4); a browser tab stays at <= 2^24 (256 MiB) unless the
/// caller opts in with `allowLargeTable`.
pub(crate) fn bsgs_params<C: ZCurve>(v: &Value, d: BsgsParams) -> R<BsgsParams> {
    let p = bsgs_bits(v, d)?;
    if !cfg!(target_arch = "wasm32") && cached_table_bits::<C>() != Some(p.table_bits) {
        check_ram(p.table_bits, mem_available()).map_err(e)?;
    }
    Ok(p)
}

/// [`bsgs_params`] without the device's memory: what the caller asks for alone.
pub(crate) fn bsgs_bits(v: &Value, d: BsgsParams) -> R<BsgsParams> {
    let p = BsgsParams::new(
        opt_bits(v, "tableBits", d.table_bits)?,
        opt_bits(v, "boundBits", d.bound_bits)?,
    )
    .map_err(e)?;
    if cfg!(target_arch = "wasm32")
        && p.table_bits > WASM_TABLE_BITS_DEFAULT_MAX
        && v.get("allowLargeTable") != Some(&Value::Bool(true))
    {
        return Err("tableBits above 24 in wasm needs \"allowLargeTable\": true".into());
    }
    Ok(p)
}

/// Secrets (x, s, blinding factors) leave the call only when the request asks for them
/// (`"includeWitness": true`, used for test vectors).
fn include_witness(v: &Value) -> bool {
    v.get("includeWitness").and_then(Value::as_bool) == Some(true)
}

fn sc<C: ZCurve>(s: &Fr<C>) -> String {
    hx(&encode_scalar::<C>(s))
}

/// `mtxConfidentialTransferSingle` — a direct call has no outer fee; relayed, the same bytes are the envelope's `data`.
fn opt_str<'a>(v: &'a Value, k: &str) -> R<Option<&'a str>> {
    match v.get(k).filter(|x| !x.is_null()) {
        None => Ok(None),
        Some(x) => x
            .as_str()
            .map(Some)
            .ok_or_else(|| format!("`{k}` must be a string")),
    }
}

/// The token's `disclosureMode()` (CTR-ZTH-0048): `"bundle"` (the default) or `"compact"` (commit-reveal only).
fn compact_token(v: &Value) -> R<bool> {
    match opt_str(v, "disclosureMode")? {
        None | Some("bundle") => Ok(false),
        Some("compact") => Ok(true),
        _ => Err("`disclosureMode` must be \"bundle\" or \"compact\"".into()),
    }
}

/// `yAud` (absent or null: the auditor left out, every `C_aud = O`), checked against the token's `auditorMode()`
/// when the request names it (CTR-ZTH-0042): `"full"` needs it, `"none"` refuses it, `"optional"` takes either; the
/// token would revert `AuditorRequired` / `AuditorForbidden` after the proving work.
fn y_aud<C: ZCurve>(v: &Value) -> R<G<C>> {
    let y = if v.get("yAud").is_some_and(|x| !x.is_null()) {
        point::<C>(v, "yAud")?
    } else {
        G::<C>::zero()
    };
    match (opt_str(v, "auditorMode")?, y.is_zero()) {
        (None | Some("optional"), _) | (Some("full"), false) | (Some("none"), true) => Ok(y),
        (Some("full"), true) => Err("a FULL auditor token needs `yAud` (AuditorRequired)".into()),
        (Some("none"), false) => {
            Err("a token without auditor takes no `yAud` (AuditorForbidden)".into())
        }
        _ => Err("`auditorMode` must be \"none\", \"full\" or \"optional\"".into()),
    }
}

/// The entry of a stored form (CTR-ZTH-0038): `mtxConfidentialTransfer` is the token's default (BUNDLE, or commit-reveal
/// on a COMPACT token), `mtxConfidentialTransferCompact` commit-reveal on every token, (NONE and `…NoBundle` retired, review C0-3).
fn transfer_multi_name(mode: TransferMode, compact: bool) -> &'static str {
    match mode {
        TransferMode::Bundle => "mtxConfidentialTransfer",
        TransferMode::Hash if compact => "mtxConfidentialTransfer",
        TransferMode::Hash => "mtxConfidentialTransferCompact",
    }
}

hazmat_pub! {
fn prove_transfer_json<C: ZCurve, Rn: RngCore + CryptoRng>(gens: &Gens<C>, v: &Value, rng: &mut Rn) -> R<Value> {
    prove_transfer_with::<C, Rn>(gens, None, v, rng)
}
}

pub(crate) fn prove_transfer_with<C: ZCurve, Rn: RngCore + CryptoRng>(
    gens: &Gens<C>,
    given: Option<&ZetherKey<C>>,
    v: &Value,
    rng: &mut Rn,
) -> R<Value> {
    if compact_token(v)? {
        return Err("a COMPACT token refuses the single format (TransferEntryDisabled)".into());
    }
    let k = key_or::<C>(given, v)?;
    let y_aud = y_aud::<C>(v)?;
    let (h, auditor) = payment_header::<C>(v, &y_aud)?;
    let (st, p, w) = zether::prove_transfer(
        gens,
        &k,
        h.clone(),
        point::<C>(v, "yTo")?,
        y_aud,
        ct::<C>(v, "acc")?,
        num(v, "balance")?,
        num(v, "amount")?,
        rng,
    )
    .map_err(e)?;
    let (stmt, proof, payload) = (st.encode(), p.encode(), st.payload());
    let mut out = json!({
        "curve": C::NAME,
        "statement": hx(&stmt),
        "proof": hx(&proof),
        "payload": hx(&payload),
        "entryRef": hx(&schnorr::entry_ref(h.chain_id, &h.chain_uid, &h.token, &k.ua(), h.send_counter)),
        "salt": hx(&st.header.salt),
        "record": hx(&st.record()),
        "directCalldata": hx(&envelope::transfer_single_call(&payload, &auditor, &proof, &h.beneficiary)),
    });
    if include_witness(v) {
        out["witness"] = json!({"x": sc::<C>(&w.x), "v": sc::<C>(&w.v), "s": sc::<C>(&w.s), "b": sc::<C>(&w.b),
            "bPrime": sc::<C>(&w.b_prime), "gammaV": sc::<C>(&w.gamma_v), "gammaB": sc::<C>(&w.gamma_b)});
    }
    Ok(out)
}

hazmat_pub! {
/// `recipients`: `[{"yTo", "amount"}, …]` (decoys with amount 0); `fee` the txFee (`confidentialFee` with a
/// `beneficiary`), `decoyFee` the per-leg fee the token pays to every leg (default 0; `minDecoyFee`, the token's, checked
/// when given): the statement's fee is `fee + M · decoyFee` (owner 2026-10-20); `mode`, the stored form: `bundle` | `compact`, by default the token's (`disclosureMode` `"bundle"`, the default: `bundle`; `"compact"`: `compact`, the only
/// form it takes), so the calldata calls `mtxConfidentialTransfer` unless a gas-saving form is asked for. `yAud` absent or null leaves the auditor out (statement `Y_a = O`, every `C_aud = O`): required on a token
/// without auditor, refused on a `FULL` one, the sender's choice on an `OPTIONAL` one (`auditorMode`, checked when
/// given); the same holds for `proveTransfer`. Relayed like the single format (`envelopeBinding`, CTR-ZTH-0034); a relayed build requires `uaSigner` (`"ecdsa"` | `"fndsa512"` | `"mldsa65"` | `"mldsa44"` | `"slhdsa128s"` | `"mldsa87"` | `"fndsa1024"` | `"ed25519"` | `"p256"` | `"webauthn-p256"`, caps from accounts.md; or a numeric `uaSignerGas` for any other kind such as an msig; review2 C3-2) so the gas check counts `_uaAuthorize`.
/// `txGasCap` the chain's cap on a transaction's regular gas, null on a chain without one, absent 2^24: over it less 1 % the build is
/// refused, naming the most recipients that fit.
fn prove_transfer_multi_json<C: ZCurve, Rn: RngCore + CryptoRng>(gens: &Gens<C>, v: &Value, rng: &mut Rn) -> R<Value> {
    prove_transfer_multi_with::<C, Rn>(gens, None, v, rng)
}
}

pub(crate) fn prove_transfer_multi_with<C: ZCurve, Rn: RngCore + CryptoRng>(
    gens: &Gens<C>,
    given: Option<&ZetherKey<C>>,
    v: &Value,
    rng: &mut Rn,
) -> R<Value> {
    let k = key_or::<C>(given, v)?;
    let y_aud = y_aud::<C>(v)?;
    let (h, auditor) = payment_header::<C>(v, &y_aud)?;
    let compact = compact_token(v)?;
    let mode = match v.get("mode").filter(|x| !x.is_null()) {
        None if compact => TransferMode::Hash,
        None => TransferMode::Bundle,
        Some(m) => m
            .as_str()
            .and_then(TransferMode::from_name)
            .ok_or("`mode` must be \"bundle\" or \"compact\"")?,
    };
    if compact && mode != TransferMode::Hash {
        return Err("a COMPACT token takes commit-reveal only (TransferEntryDisabled)".into());
    }
    let recipients = get(v, "recipients")?
        .as_array()
        .ok_or("`recipients` must be an array")?
        .iter()
        .map(|r| Ok((point::<C>(r, "yTo")?, num(r, "amount")?)))
        .collect::<R<Vec<_>>>()?;
    let d = opt_num(v, "decoyFee")?;
    if d < opt_num(v, "minDecoyFee")? {
        return Err("`decoyFee` below the token's `minDecoyFee` (DecoyFeeOutOfRange)".into());
    }
    // C3-2: a relayed build names the signer kind of the envelope it is relayed through (`ecdsa`: `mtxExecute`, adds 0;
    // `fndsa512` / `mldsa65`: `uaExecute`, `_uaAuthorize` adds the kind's verify cap), so the gas check never uses the
    // `mtxExecute` figures for a UA relay. Direct builds take none.
    let kind = v.get("uaSigner").filter(|x| !x.is_null());
    let custom = v.get("uaSignerGas").filter(|x| !x.is_null());
    let signer_gas = match (kind.or(custom), matches!(h.binding, Binding::Relayed(_))) {
        (None, false) => 0,
        (None, true) => return Err("a relayed build needs `uaSigner` (\"ecdsa\" = mtxExecute; uaExecute: \"fndsa512\", \"mldsa65\", \"mldsa44\", \"slhdsa128s\", \"mldsa87\", \"fndsa1024\", \"ed25519\", \"p256\", \"webauthn-p256\") or a numeric `uaSignerGas` (e.g. an msig)".into()),
        (Some(_), false) => return Err("`uaSigner` needs an `envelopeBinding`".into()),
        (Some(_), true) => match (kind, custom) {
            (Some(_), Some(_)) => return Err("give `uaSigner` or `uaSignerGas`, not both".into()),
            (Some(k), None) => k.as_str().and_then(zether::ua_signer_gas).ok_or("`uaSigner` must be a known kind (use `uaSignerGas` for any other)")?,
            (None, _) => opt_num(v, "uaSignerGas")?,
        },
    };
    let tx_gas_cap = match v.get("txGasCap") {
        None => Some(zether::TX_GAS_CAP),
        Some(Value::Null) => None,
        Some(_) => Some(num(v, "txGasCap")?),
    };
    let (st, p, w) = zether::prove_transfer_multi_ua(
        gens,
        &k,
        h.clone(),
        d,
        mode,
        &recipients,
        y_aud,
        ct::<C>(v, "acc")?,
        num(v, "balance")?,
        signer_gas,
        tx_gas_cap,
        rng,
    )
    .map_err(e)?;
    let (stmt, proof, payload) = (st.encode(), p.encode(), st.payload(w.decoy_fee, &w.memo));
    let mut out = json!({
        "curve": C::NAME,
        "mode": mode.name(),
        "statement": hx(&stmt),
        "proof": hx(&proof),
        "payload": hx(&payload),
        "bundles": hx(&st.bundles()),
        "entryRef": hx(&schnorr::entry_ref(h.chain_id, &h.chain_uid, &h.token, &k.ua(), h.send_counter)),
        "salt": hx(&st.header.salt),
        "memo": hx(&w.memo),
        "directCalldata": hx(&envelope::transfer_multi_call(transfer_multi_name(mode, compact), &payload, &auditor, &proof, &h.beneficiary)),
    });
    if include_witness(v) {
        out["witness"] = witness_json(&w);
    }
    Ok(out)
}

fn witness_json<C: ZCurve>(w: &zether::MultiTransferWitness<C>) -> Value {
    let all = |s: &[Fr<C>]| s.iter().map(sc::<C>).collect::<Vec<_>>();
    json!({"x": sc::<C>(&w.x), "s": sc::<C>(&w.s), "b": sc::<C>(&w.b), "bPrime": sc::<C>(&w.b_prime), "v": all(&w.v),
        "t": all(&w.t), "gammaV": all(&w.gamma_v), "gammaB": sc::<C>(&w.gamma_b)})
}

/// A decimal amount that may be too wide for its rule, which then names it (`AMOUNT_RANGE`): `2^64` is an answer, never a
/// parse error.
fn amount(v: &Value, k: &str) -> R<u128> {
    match get(v, k)? {
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            Ok(s.parse().unwrap_or(u128::MAX))
        }
        _ => num(v, k).map(u128::from),
    }
}

fn envelope_role(v: &Value) -> R<Role> {
    match num(v, "role")? {
        0 => Ok(Role::Payee),
        1 => Ok(Role::TaxAccount),
        _ => Err("`role` must be 0 (the payee) or 1 (the tax account)".into()),
    }
}

/// A reference with a schema other than 0 or a body that is not empty: not the simple `PayMeta{salt, payNo}`.
fn meta_beyond_simple(r: &Value) -> bool {
    let schema = r.get("schema").filter(|x| !x.is_null());
    let body = r.get("body").filter(|x| !x.is_null());
    let zero =
        |x: &Value| x.as_u64() == Some(0) || x.as_str().is_some_and(|s| s == "0" || s == "0x0");
    let empty = |x: &Value| x.as_str().is_some_and(|s| s.is_empty() || s == "0x");
    schema.is_some_and(|x| !zero(x)) || body.is_some_and(|x| !empty(x))
}

fn reference_json(r: &PayRef) -> Value {
    json!({"salt": hx(&r.salt), "payNo": hx(&r.pay_no)})
}

/// The taxed payment from the confidential balance (spec 2026-12-22-zether-taxed-payment). Named fields: the header's as
/// `proveTransferMulti` takes them; `terms` (`taxRateLo` … `feeFloor`), `taxClass`; `net`, `tax` and, for a hidden fee,
/// `relayFee`, each `{ua, yTo, amount}` (the UA the payment is for and the key it is encrypted to, refused when they differ);
/// `tokenAuditor` (the token's key, or that of the listed auditor `auditorUA` names; absent without one) and `auditor`
/// (whether this payment carries the copies), with `auditorUA` and `auditorCheck` as a transfer's; `payId`,
/// with `reference` `{salt, payNo}` and `envelopes` `[{role, kemVersion, kemPk}]` when one is sealed. A builder's refusal is
/// its name alone (PTX-0012). `memo` is the stored `salt ‖ sealedMemo`. Every `amount`, `balance` and `fee` is in shielded
/// units (an invoice's base units divided by the token's `shieldScale`).
pub(crate) fn prove_tax_with<C: ZCurve, Rn: RngCore + CryptoRng>(
    gens: &Gens<C>,
    given: Option<&ZetherKey<C>>,
    v: &Value,
    rng: &mut Rn,
) -> R<Value> {
    let k = key_or::<C>(given, v)?;
    let has = |f: &str| v.get(f).is_some_and(|x| !x.is_null());
    if has("fee") && amount(v, "fee")? >= W64 {
        return Err("AMOUNT_RANGE".into());
    }
    let token_auditor = if has("tokenAuditor") {
        point::<C>(v, "tokenAuditor")?
    } else {
        G::<C>::zero()
    };
    let auditor = get(v, "auditor")?
        .as_bool()
        .ok_or("`auditor` must be a bool")?;
    let copies = if auditor {
        token_auditor
    } else {
        G::<C>::zero()
    };
    let (h, _) = payment_header::<C>(v, &copies)?;
    let leg = |f: &str| -> R<([u8; 32], (G<C>, u128))> {
        let l = get(v, f)?;
        Ok((
            fixed(l, "ua")?,
            (point::<C>(l, "yTo")?, amount(l, "amount")?),
        ))
    };
    let (payee, net) = leg("net")?;
    let (tax_account, tax) = leg("tax")?;
    let fee = has("relayFee").then(|| leg("relayFee")).transpose()?;
    let t = get(v, "terms")?;
    let reference = match v.get("reference").filter(|x| !x.is_null()) {
        None => None,
        // PTX-0011, PTX-0012: an envelope carries the simple reference alone; a schema or a body is a full `PayMeta`
        Some(r) if meta_beyond_simple(r) => return Err("PAY_ENVELOPE_META".into()),
        Some(r) => Some(PayRef {
            salt: fixed(r, "salt")?,
            pay_no: fixed(r, "payNo")?,
        }),
    };
    let envelopes = match v.get("envelopes").filter(|x| !x.is_null()) {
        None => Vec::new(),
        Some(l) => l
            .as_array()
            .ok_or("`envelopes` must be an array")?
            .iter()
            .map(|e| {
                Ok(EnvelopeTo {
                    role: envelope_role(e)?,
                    kem_version: num(e, "kemVersion")?,
                    kem_pk: bytes(e, "kemPk")?,
                })
            })
            .collect::<R<Vec<_>>>()?,
    };
    let p = TaxPayment {
        block: Block {
            payee,
            tax_account,
            fee_payee: fee.map_or([0; 32], |f| f.0),
            tax_rate_lo: amount(t, "taxRateLo")?,
            tax_floor: amount(t, "taxFloor")?,
            tax_rate_hi: amount(t, "taxRateHi")?,
            tax_cap: amount(t, "taxCap")?,
            min_amt: amount(t, "minAmt")?,
            fee_rate_lo: amount(t, "feeRateLo")?,
            fee_floor: amount(t, "feeFloor")?,
            pay_id: opt_fixed(v, "payId")?,
            env_hash: [0; 32],
        },
        header: h.clone(),
        tax_class: u8::try_from(num(v, "taxClass")?).map_err(|_| "`taxClass` must be 1 to 16")?,
        payee: net,
        tax,
        relay_fee: fee.map(|f| f.1),
        token_auditor,
        auditor,
        acc: ct::<C>(v, "acc")?,
        balance: num(v, "balance")?,
        reference,
        envelopes,
    };
    let b = tax_proof::prove_tax(gens, &k, &p, rng).map_err(e)?;
    let (st, w) = (&b.statement, &b.witness);
    let pt = |p: &G<C>| hx(&encode_point::<C>(p));
    let mut out = json!({
        "curve": C::NAME,
        "statement": hx(&st.encode()),
        "proof": hx(&b.proof.encode()),
        "entryRef": hx(&schnorr::entry_ref(h.chain_id, &h.chain_uid, &h.token, &k.ua(), h.send_counter)),
        "salt": hx(&st.header.salt),
        "memo": hx(&w.memo),
        "record": hx(&st.record()),
        "yFrom": pt(&st.y_f), "dOut": pt(&st.d_out), "cDeb": pt(&st.c_deb),
        "legs": st.legs.iter().map(|l| json!({"yTo": pt(&l.y_t), "cOut": pt(&l.c_out), "cAud": pt(&l.c_aud),
            "dAud": pt(&l.d_aud)})).collect::<Vec<_>>(),
        "envHash": hx(&st.block.env_hash),
        "envelopes": b.envelopes.iter().map(|e| json!({"role": e.role as u8, "kemVersion": e.kem_version.to_string(),
            "envelope": hx(&e.bytes)})).collect::<Vec<_>>(),
    });
    if include_witness(v) {
        out["witness"] = witness_json(w);
    }
    Ok(out)
}

/// `taxedEntry(entryRef)` as the view names its fields (ZTX-0023).
fn taxed_entry(v: &Value) -> R<TaxedEntry> {
    let t = get(v, "taxedEntry")?;
    let flag = |k: &str| -> R<bool> {
        get(t, k)?
            .as_bool()
            .ok_or_else(|| format!("`{k}` must be a bool"))
    };
    Ok(TaxedEntry {
        from_ua: fixed(t, "fromUA")?,
        send_counter: num(t, "sendCounter")?,
        tax_class: u8::try_from(num(t, "taxClass")?).map_err(|_| "`taxClass` must fit in u8")?,
        fee_leg: flag("feeLeg")?,
        auditor_on: flag("auditorOn")?,
        envelope_payee: flag("envelopePayee")?,
        envelope_tax: flag("envelopeTax")?,
        pay_id: fixed(t, "payId")?,
    })
}

fn token_at(v: &Value) -> R<TokenAt> {
    Ok(TokenAt {
        chain_id: num(v, "chainId")?,
        chain_uid: fixed(v, "chainUid")?,
        token: fixed(v, "token")?,
    })
}

/// A receiver's own leg of the payment `entryRef` (`taxedCreditAt`), from `taxedEntry` and `record` (`transferEntry`) read
/// from state: `net`, `tax` or `relayFee` by the leg this key holds, and no other amount or rate.
fn read_taxed_credit_json<C: ZCurve>(k: &ZetherKey<C>, v: &Value) -> R<Value> {
    let c = tax_state::read_taxed_credit(
        k,
        &token_at(v)?,
        &fixed(v, "entryRef")?,
        &taxed_entry(v)?,
        &bytes(v, "record")?,
        bsgs_params::<C>(v, BsgsParams::for_target())?,
    )
    .map_err(e)?;
    let (receiver, field) = match c.receiver {
        Receiver::Payee => ("payee", "net"),
        Receiver::TaxAccount => ("taxAccount", "tax"),
        Receiver::FeePayee => ("feePayee", "relayFee"),
    };
    let mut out = json!({
        "receiver": receiver, "entryRef": hx(&c.entry_ref), "fromUA": hx(&c.from_ua),
        "sendCounter": c.send_counter.to_string(), "taxClass": c.tax_class, "payId": hx(&c.pay_id),
        "payee": hx(&c.payee), "taxAccount": hx(&c.tax_account), "feePayee": c.fee_payee.map(|u| hx(&u)),
    });
    out[field] = json!(c.amount.to_string());
    Ok(out)
}

/// `recipient`: a 20-byte address (its padded id) or a 32-byte id, a derived SIGNING UA (CTR-ZTH-0051; the statement's
/// word 12 either way).
fn recipient_id(v: &Value) -> R<[u8; 32]> {
    let b = bytes(v, "recipient")?;
    let mut o = [0u8; 32];
    match b.len() {
        20 => o[12..].copy_from_slice(&b),
        32 => o.copy_from_slice(&b),
        _ => return Err("`recipient` must be a 20-byte address or a 32-byte UA id".into()),
    }
    Ok(o)
}

hazmat_pub! {
fn prove_burn_json<C: ZCurve, Rn: RngCore + CryptoRng>(gens: &Gens<C>, v: &Value, rng: &mut Rn) -> R<Value> {
    prove_burn_with::<C, Rn>(gens, None, v, rng)
}
}

pub(crate) fn prove_burn_with<C: ZCurve, Rn: RngCore + CryptoRng>(
    gens: &Gens<C>,
    given: Option<&ZetherKey<C>>,
    v: &Value,
    rng: &mut Rn,
) -> R<Value> {
    let k = key_or::<C>(given, v)?;
    let amount = num(v, "amount")?;
    let recipient = recipient_id(v)?;
    let h = header(v, amount, recipient, true)?;
    let (st, p, w) = zether::prove_burn(
        gens,
        &k,
        h.clone(),
        ct::<C>(v, "acc")?,
        num(v, "balance")?,
        rng,
    )
    .map_err(e)?;
    let (stmt, proof, payload) = (st.encode(), p.encode(), st.payload());
    let mut out = json!({
        "curve": C::NAME,
        "statement": hx(&stmt),
        "proof": hx(&proof),
        "payload": hx(&payload),
    });
    // An unwrap-bound proof fits only `mtxUnshieldUnwrap` (no builder yet, K15): `mtxUnshield` would refuse it.
    if !matches!(h.binding, Binding::Unwrap(_)) {
        out["directCalldata"] = hx(&envelope::unshield_call(
            &payload,
            &proof,
            &h.beneficiary,
            &recipient,
            amount,
        ))
        .into();
    }
    if include_witness(v) {
        out["witness"] = json!({"x": sc::<C>(&w.x), "b": sc::<C>(&w.b), "amount": amount.to_string(),
            "bPrime": sc::<C>(&w.b_prime), "gammaB": sc::<C>(&w.gamma_b)});
    }
    Ok(out)
}

/// A recovery source: the counter, `R` when the source carries it, the memo when it has one, and
/// whether it is the single format (`B = Y_t ‖ C_out ‖ D_out ‖ C_aud`, 4 points) or the multi-recipient one (`B_j = Y_tj ‖
/// C_out_j ‖ D_out ‖ C_aud_j ‖ D_aud_j`, 5 points, review C0-1).
struct Source {
    send_counter: u64,
    rec: Vec<u8>,
    memo: Option<Vec<u8>>,
    single: bool,
}

/// The source of a recovery: `payload` (the transfer's calldata argument, any entry) or `entry` =
/// `transferEntry(entryRef)` with `sendCounter`: the record `R` (single: `16 + 4P` bytes exactly, multi `16 + 5P·M`; every
/// form keeps `R` in state, review C0-3) and, for a commit-reveal entry, `memo` = `transferMemo(entryRef)` (`17 + 40·M`).
fn recovery_source<C: ZCurve>(v: &Value) -> R<Source> {
    let p = point_len::<C>();
    if v.get("payload").is_some_and(|x| !x.is_null()) {
        let b = bytes(v, "payload")?;
        let (rec, memo) = payload_record::<C>(&b)?;
        let single = b.len() == 112 + 6 * p;
        let send_counter = abi::word_u64(&b, 32).ok_or("payload: sendCounter")?;
        return Ok(Source {
            send_counter,
            rec,
            memo,
            single,
        });
    }
    let e = bytes(v, "entry")?;
    let send_counter = num(v, "sendCounter")?;
    let single = e.len() == 16 + 4 * p;
    if !single && !(e.len() > 16 && (e.len() - 16) % (5 * p) == 0) {
        return Err("`entry`: not a record R (an unknown entry)".into());
    }
    let memo = if v.get("memo").is_some_and(|x| !x.is_null()) {
        Some(bytes(v, "memo")?)
    } else {
        None
    };
    Ok(Source {
        send_counter,
        rec: e,
        memo,
        single,
    })
}

/// What `s`, the memo key and the openings need: `chainId`, `chainUid`, `token` and the counter.
fn recovery_header(v: &Value, send_counter: u64) -> R<Header> {
    Ok(Header {
        chain_id: num(v, "chainId")?,
        chain_uid: fixed(v, "chainUid")?,
        token: fixed(v, "token")?,
        binding: Binding::Direct,
        send_counter,
        acc_seq: 0,
        fee: 0,
        beneficiary: [0; 32],
        amount: 0,
        recipient: [0; 32],
        salt: [0; 16],
        memo_hash: [0; 32],
        valid_until_block: 0,
    })
}

hazmat_pub! {
/// Step 1 of a storage-only recovery (CTR-ZTH-0050): open the memo of a commit-reveal entry (`entry` =
/// `transferEntry(entryRef)`, `memo` = `transferMemo(entryRef)`, `sendCounter`, `chainId`, `chainUid`, `token`). Returns the `salt`, `auditorIncluded`
/// (the flag) and the legs (`toUA`, `amount`). `recoverTransfer` takes no keys (the entry blob holds `R`). Unverified: a wrong key or a tampered memo gives
/// garbage here, which `recoverTransfer` then refuses against the stored record.
fn open_memo_json<C: ZCurve>(v: &Value) -> R<Value> {
    open_memo_with::<C>(None, v)
}
}

pub(crate) fn open_memo_with<C: ZCurve>(given: Option<&ZetherKey<C>>, v: &Value) -> R<Value> {
    let k = key_or::<C>(given, v)?;
    let Source {
        send_counter, memo, ..
    } = recovery_source::<C>(v)?;
    let memo = memo.ok_or(
        "`entry`/`payload` carries no memo (not commit-reveal): `recoverTransfer` needs no keys",
    )?;
    let h = recovery_header(v, send_counter)?;
    let (salt, aud, legs) = zether::open_memo::<C>(&k.x, &h, &k.ua(), &memo).map_err(e)?;
    Ok(json!({
        "salt": hx(&salt), "auditorIncluded": aud,
        "legs": legs.iter().map(|l| json!({"toUA": hx(&l.to_ua), "amount": l.amount.to_string()})).collect::<Vec<_>>(),
    }))
}

hazmat_pub! {
/// Recovery of one of the sender's transfers from its key and chain data only (CTR-ZTH-0030, CTR-ZTH-0050; disclosure
/// review G1/R7): no amount, recipient or log remembered. The source is either
/// - `entry` = `transferEntry(entryRef)` with `sendCounter` (the sender walks `0 … sendCounter(fromUA) − 1`): the record
///   `R`, in state for every form (review C0-3), and, on a commit-reveal entry, `memo` = `transferMemo(entryRef)`: the
///   memo gives the amounts and the recipient UAs, which must be `R`'s `Y_tj` (`yAud` = `auditorKey()` when its flag
///   says so); the sender's rebuilt `R` must equal the stored one;
/// - `payload`, the transfer's calldata argument (any entry): it carries every `Y_tj`; its memo, if any, gives the amounts.
///
/// Without a memo the amounts come by BSGS on `C_out_j − [s]Y_tj` (`tableBits`, `boundBits` as `decrypt`). Returns `s`,
/// `salt`, `entryRef`, the legs (`toUA`, `yTo`, `amount`), `bundles` (= `R`), `commitment` (`keccak256(R)`, the hash the
/// events give an indexer), `auditorIncluded`, and the sender's openings `senderS` (every leg) and `senderCp[j]` (leg
/// `j`). Needs `chainId`, `chainUid`, `token`.
fn recover_transfer_json<C: ZCurve, Rn: RngCore + CryptoRng>(v: &Value, rng: &mut Rn) -> R<Value> {
    recover_transfer_with::<C, Rn>(None, v, rng)
}
}

pub(crate) fn recover_transfer_with<C: ZCurve, Rn: RngCore + CryptoRng>(
    given: Option<&ZetherKey<C>>,
    v: &Value,
    rng: &mut Rn,
) -> R<Value> {
    let k = key_or::<C>(given, v)?;
    let p = point_len::<C>();
    let Source {
        send_counter,
        rec,
        memo,
        single,
    } = recovery_source::<C>(v)?;
    let h = recovery_header(v, send_counter)?;
    let salt: [u8; 16] = rec[..16].try_into().unwrap();
    // early audit CZT-3: the transfer's `s` is wiped on every exit
    let s = Zeroizing::new(zether::derive_s::<C>(&k.x, &h, &k.ua(), &salt));
    let s = &*s;
    let g = generator::<C>();
    let d_out = g * s;
    let stride = if single { 4 * p } else { 5 * p };
    let ys = |r: &[u8]| {
        (16..r.len())
            .step_by(stride)
            .map(|o| decode_point::<C>(&r[o..o + p]).map_err(e))
            .collect::<R<Vec<_>>>()
    };
    let (legs, aud): (Vec<(G<C>, u64)>, bool) = match (&rec, &memo) {
        (r, Some(m)) => {
            // calldata, commit-reveal: the keys from the payload, the amounts from the memo
            let (_, aud, ml) = zether::open_memo::<C>(&k.x, &h, &k.ua(), m).map_err(e)?;
            let ys = ys(r)?;
            // zether-pool L3 Task 22 (ZAP-0053 (1)): a transfer to the pool has one receiver key, the token's
            // `H_pool`, and the memo's `toUA_1 = 0` in place of a UA; the rebuilt record below still decides.
            let pool = ys.len() == 1
                && ml.len() == 1
                && encode_point::<C>(&ys[0]) == crate::pool::h_pool_bytes(&h.chain_uid, &h.token);
            if pool {
                if ml[0].to_ua != [0u8; 32] {
                    return Err(
                        "a transfer to the pool's sink whose memo names a toUA (not 0)".into(),
                    );
                }
            } else if ys.len() != ml.len()
                || ys.iter().zip(&ml).any(|(y, l)| ua_of::<C>(y) != l.to_ua)
            {
                return Err("the memo's recipients are not the payload's (another key, chainUid, token or a tampered memo)".into());
            }
            (
                ys.into_iter().zip(ml.iter().map(|l| l.amount)).collect(),
                aud,
            )
        }
        (r, None) => {
            let bp = bsgs_params::<C>(v, BsgsParams::for_target())?;
            let pt = |o: usize| decode_point::<C>(&r[o..o + p]).map_err(e);
            let mut legs = Vec::new();
            let mut aud = false;
            for o in (16..r.len()).step_by(stride) {
                let (y, c_out, d, c_aud) = (pt(o)?, pt(o + p)?, pt(o + 2 * p)?, pt(o + 3 * p)?);
                if d != d_out {
                    return Err(
                        "D_out != [s]G: not this key's transfer (or another chainUid / token)"
                            .into(),
                    );
                }
                let a = cached_table::<C>(bp.table_bits).map_err(e)?.decrypt(
                    &Ciphertext { c: c_out, d: y },
                    s,
                    bp.bound_bits,
                );
                legs.push((y, a.map_err(e)?));
                aud |= !c_aud.is_zero();
            }
            (legs, aud)
        }
    };
    let y_a = if aud {
        point::<C>(v, "yAud")?
    } else {
        G::<C>::zero()
    };
    // The auditor copy `(C_aud, D_aud)` of leg `j`: under `s` on the single format (`D_aud = D_out`, not in its record),
    // under its own `t_j` on a multi-recipient leg (review C0-1); `O` when the auditor is off.
    let aud_ct = |j: usize, a: u64| {
        let t = if single {
            *s
        } else {
            zether::derive_t::<C>(&k.x, &h, &k.ua(), &salt, j)
        };
        if y_a.is_zero() {
            (G::<C>::zero(), if single { d_out } else { G::<C>::zero() })
        } else {
            (g * Fr::<C>::from(a) + y_a * t, g * t)
        }
    };
    let mut bundles = salt.to_vec();
    for (j, (y, a)) in legs.iter().enumerate() {
        let (c_aud, d_aud) = aud_ct(j, *a);
        let b = [*y, g * Fr::<C>::from(*a) + *y * s, d_out, c_aud, d_aud];
        for pt in &b[..if single { 4 } else { 5 }] {
            bundles.extend(encode_point::<C>(pt));
        }
    }
    if rec != bundles {
        return Err("the rebuilt record misses the chain's (another key, chainUid, token or counter, a tampered memo, or a wrong `yAud`/`keys`)".into());
    }
    let entry_ref = schnorr::entry_ref(h.chain_id, &h.chain_uid, &h.token, &k.ua(), send_counter);
    let mut cps = Vec::new();
    for (j, (y, a)) in legs.iter().enumerate() {
        let (c_aud, d_aud) = aud_ct(j, *a);
        let entry = schnorr::Entry {
            chain_id: h.chain_id,
            chain_uid: h.chain_uid,
            token: h.token,
            entry_ref,
            index: j as u64,
            y_t: *y,
            c_out: g * Fr::<C>::from(*a) + *y * s,
            d_out,
            y_a,
            c_aud,
            d_aud,
        };
        cps.push(hx(&schnorr::open_sender_cp(&entry, *a, s, rng).map_err(e)?));
    }
    let legs: Vec<Value> = legs
        .iter()
        .map(|(y, a)| json!({"toUA": hx(&ua_of::<C>(y)), "yTo": hx(&encode_point::<C>(y)), "amount": a.to_string()}))
        .collect();
    Ok(json!({
        "s": sc::<C>(s), "salt": hx(&salt), "sendCounter": send_counter, "entryRef": hx(&entry_ref), "legs": legs,
        "auditorIncluded": !y_a.is_zero(), "bundles": hx(&bundles), "commitment": hx(&keccak256(&bundles)),
        "senderS": hx(&schnorr::open_sender::<C>(s)), "senderCp": cps,
    }))
}

/// `R = salt ‖ B_1 ‖ … ‖ B_M` as a transfer payload carries it, and its memo (commit-reveal) if any. Every payload starts
/// `be32(accSeq) ‖ be32(sendCounter) ‖ be32(validUntilBlock) ‖ salt(16)`.
fn payload_record<C: ZCurve>(b: &[u8]) -> R<(Vec<u8>, Option<Vec<u8>>)> {
    let p = point_len::<C>();
    let salt = b.get(96..112).ok_or("payload: too short")?;
    let cut = |o: usize| &b[o..o + p];
    let mut r = salt.to_vec();
    if b.len() == 112 + 6 * p {
        for o in [112 + p, 112 + 2 * p, 112 + 3 * p, 112 + 5 * p] {
            r.extend_from_slice(cut(o));
        }
        return Ok((r, None));
    }
    // bounded as a u64 before the cast and any use (L0 M23: wasm32 read 2^32 + M as M; 4·P·M overflowed)
    let m = abi::word_u64(b, 112).ok_or("payload: M")?;
    if m == 0 || m > zether::MAX_RECIPIENTS as u64 {
        return Err("payload: neither format".into());
    }
    let m = m as usize;
    // … ‖ be32(M) ‖ be32(decoyFee) ‖ Y_f ‖ D_out ‖ C_deb ‖ (Y_tj ‖ C_out_j ‖ C_aud_j ‖ D_aud_j)_j
    let end = 176 + 3 * p + 4 * p * m;
    if b.len() != end && b.len() != end + zether::memo_len(m) {
        return Err("payload: neither format".into());
    }
    for j in 0..m {
        let o = 176 + 3 * p + 4 * p * j;
        for at in [o, o + p, 176 + p, o + 2 * p, o + 3 * p] {
            r.extend_from_slice(cut(at));
        }
    }
    Ok((r, (b.len() > end).then(|| b[end..].to_vec())))
}

fn verify_multi_json<C: ZCurve>(gens: &Gens<C>, v: &Value) -> R<Value> {
    let (stmt, proof) = (bytes(v, "statement")?, bytes(v, "proof")?);
    let r = MultiTransferStatement::<C>::decode(&stmt).and_then(|st| {
        zether::verify_transfer_multi(
            gens,
            &st,
            &MultiTransferProof::<C>::decode(&proof, st.legs.len())?,
        )
    });
    Ok(match r {
        Ok(_) => json!({"ok": true}),
        Err(x) => json!({"ok": false, "error": x.to_string()}),
    })
}

fn verify_json<C: ZCurve>(gens: &Gens<C>, v: &Value, burn: bool) -> R<Value> {
    let (stmt, proof) = (bytes(v, "statement")?, bytes(v, "proof")?);
    let r = if burn {
        BurnStatement::<C>::decode(&stmt)
            .and_then(|st| zether::verify_burn(gens, &st, &zether::BurnProof::<C>::decode(&proof)?))
    } else {
        TransferStatement::<C>::decode(&stmt)
            .and_then(|st| zether::verify_transfer(gens, &st, &TransferProof::<C>::decode(&proof)?))
    };
    Ok(match r {
        Ok(_) => json!({"ok": true}),
        Err(x) => json!({"ok": false, "error": x.to_string()}),
    })
}

fn meta(v: &Value) -> R<MetaTx> {
    let u = ua_meta(v, false)?;
    Ok(MetaTx {
        from: u.from[12..].try_into().unwrap(),
        data: u.data,
        batch: u.batch,
        nonce: u.nonce,
        valid_until: u.valid_until,
        mode: u.mode,
        relayer: u.relayer,
        fee: u.fee,
        fee_recipient: u.fee_recipient,
    })
}

/// `meta`: a `UAMetaTransaction` (`ua`: `from` the 32-byte id) or, for [`meta`], a `MetaTransaction` (`from` a 20-byte
/// address, held here in the low bytes).
fn ua_meta(v: &Value, ua: bool) -> R<UAMetaTx> {
    let m = get(v, "meta")?;
    let from = if ua {
        fixed::<32>(m, "from")?
    } else {
        abi::addr(&fixed::<20>(m, "from")?)
    };
    Ok(UAMetaTx {
        from,
        data: if m.get("data").is_some() {
            bytes(m, "data")?
        } else {
            vec![]
        },
        batch: fixed(m, "batch")?,
        nonce: num(m, "nonce")?,
        valid_until: num(m, "validUntil")?,
        mode: num32(m, "mode")?,
        relayer: opt_fixed(m, "relayer")?,
        fee: opt_num(m, "fee")? as u128,
        fee_recipient: opt_fixed(m, "feeRecipient")?,
    })
}

/// `RECEIVER_X` / `AUDITOR` (CTR-ZTH-0043): the recipient's or the auditor's Chaum-Pedersen opening of leg `index` of a stored
/// entry with its own key (`kind` `"receiver"` | `"auditor"`; the sender's `SENDER_S` / `SENDER_CP` come from
/// `recoverTransfer`). The fields are those of `ITransferDisclosure` (`entryRef`, `index`, `amount`, the leg's `Yt`, `Cout`,
/// `Dout`, `Ya`, `Caud`, `Daud`) with `chainId`, `chainUid`, `token`.
fn open_disclosure_json<C: ZCurve, Rn: RngCore + CryptoRng>(
    k: &ZetherKey<C>,
    v: &Value,
    rng: &mut Rn,
) -> R<Value> {
    let kind = match get(v, "kind")?.as_str() {
        Some("receiver") => schnorr::OpeningKind::ReceiverX,
        Some("auditor") => schnorr::OpeningKind::Auditor,
        _ => return Err("`kind` must be \"receiver\" or \"auditor\" (the sender's openings come from `recoverTransfer`)".into()),
    };
    let entry = schnorr::Entry {
        chain_id: num(v, "chainId")?,
        chain_uid: fixed(v, "chainUid")?,
        token: fixed(v, "token")?,
        entry_ref: fixed(v, "entryRef")?,
        index: num(v, "index")?,
        y_t: point::<C>(v, "Yt")?,
        c_out: point::<C>(v, "Cout")?,
        d_out: point::<C>(v, "Dout")?,
        y_a: point::<C>(v, "Ya")?,
        c_aud: point::<C>(v, "Caud")?,
        d_aud: point::<C>(v, "Daud")?,
    };
    let opening =
        schnorr::open_chaum_pedersen(&entry, num(v, "amount")?, kind, k, rng).map_err(e)?;
    Ok(json!({"kind": kind as u8, "opening": hx(&opening)}))
}

fn by_curve<C: ZCurve, Rn: RngCore + CryptoRng>(
    cmd: &str,
    v: &Value,
    given: Option<&ZetherKey<C>>,
    rng: &mut Rn,
) -> R<Value> {
    if !cfg!(feature = "hazmat") && HAZMAT.contains(&cmd) {
        return Err(format!("`{cmd}` decrypts a ciphertext its caller chose: refused (ARCH-POS-13; feature `hazmat` only)"));
    }
    let gens = || Gens::<C>::new();
    let key = |v: &Value| key_or::<C>(given, v);
    match cmd {
        "keygen" => {
            let k = key(v)?;
            let mut out = json!({"curve": C::NAME, "Y": hx(&k.encoded_y()), "UA": hx(&k.ua())});
            if v.get("revealSecret").and_then(Value::as_bool) == Some(true) {
                out["x"] = json!(sc::<C>(&k.x));
            }
            Ok(out)
        }
        "encrypt" => {
            // early audit CZT-5: a failed RNG is `ZError::Rng`, never `Fr::rand`'s panic
            let mut b = Zeroizing::new([0u8; 64]);
            rng.try_fill_bytes(&mut b[..])
                .map_err(|_| e(crate::ZError::Rng))?;
            let r = Fr::<C>::from_be_bytes_mod_order(&b[..]);
            Ok(ct_json::<C>(
                &encrypt(&key_point::<C>(v)?, num(v, "amount")?, &r).map_err(e)?,
            ))
        }
        // BSGS on `ct` (zether-limits §4): `tableBits`/`boundBits` default to the target's
        // (wasm 22/44, native 24–26/54 by RAM). `decryptPending` defaults to 22/44 everywhere.
        "decrypt" | "decryptPending" => {
            let k = key(v)?;
            let p = bsgs_params::<C>(
                v,
                if cmd == "decrypt" {
                    BsgsParams::for_target()
                } else {
                    BsgsParams::MOBILE
                },
            )?;
            let field = if cmd == "decrypt" { "ct" } else { "pending" };
            let amount = cached_table::<C>(p.table_bits).map_err(e)?.decrypt(
                &ct::<C>(v, field)?,
                &k.x,
                p.bound_bits,
            );
            Ok(json!({"amount": amount.map_err(e)?.to_string()}))
        }
        // Cache validation (limits §5): `[balance]G == C − [x]D`, no BSGS.
        "checkBalance" => {
            let k = key(v)?;
            Ok(
                json!({"ok": check_balance(&ct::<C>(v, "acc")?, &k.x, num(v, "balance")?).map_err(e)?}),
            )
        }
        "proveTransfer" => prove_transfer_with::<C, _>(&gens(), given, v, rng),
        "proveTransferMulti" => prove_transfer_multi_with::<C, _>(&gens(), given, v, rng),
        "proveBurn" => prove_burn_with::<C, _>(&gens(), given, v, rng),
        "openMemo" => open_memo_with::<C>(given, v),
        "recoverTransfer" => recover_transfer_with::<C, _>(given, v, rng),
        "openDisclosure" => open_disclosure_json::<C, _>(&key(v)?, v, rng),
        "verifyTransfer" => verify_json::<C>(&gens(), v, false),
        "verifyTransferMulti" => verify_multi_json::<C>(&gens(), v),
        "verifyBurn" => verify_json::<C>(&gens(), v, true),
        "proveTax" => prove_tax_with::<C, _>(&Gens::wide(), given, v, rng),
        "verifyTax" => {
            let (stmt, proof) = (bytes(v, "statement")?, bytes(v, "proof")?);
            Ok(
                match tax_proof::verify_tax::<C>(&Gens::wide(), &stmt, &proof) {
                    Ok(_) => json!({"ok": true}),
                    Err(x) => json!({"ok": false, "error": x.to_string()}),
                },
            )
        }
        "readTaxedCredit" => read_taxed_credit_json::<C>(&key(v)?, v),
        "openPayEnvelope" => {
            let (at, entry) = (token_at(v)?, taxed_entry(v)?);
            let seed = Zeroizing::new(fixed::<96>(v, "kemSeed")?);
            let (role, to) = (envelope_role(v)?, fixed::<32>(v, "recipientUA")?);
            let (version, env) = (num(v, "kemVersion")?, bytes(v, "envelope")?);
            let r = tax_state::open(&at, &entry, role, &to, version, &seed, &env);
            Ok(json!({"reference": r.map(|r| reference_json(&r))}))
        }
        "reopenPayEnvelope" => {
            let (at, entry) = (token_at(v)?, taxed_entry(v)?);
            let (record, pk) = (bytes(v, "record")?, bytes(v, "kemPk")?);
            let (version, env) = (num(v, "kemVersion")?, bytes(v, "envelope")?);
            let (k, role) = (key(v)?, envelope_role(v)?);
            let r = tax_state::reopen(&k, &at, &entry, &record, role, version, &pk, &env);
            Ok(json!({"reference": r.map(|r| reference_json(&r))}))
        }
        // The `register` PoP (UA-8 P1, portable: no chain, chainUid or registry; a Zether UA holds no PQZ key or KEM record),
        // over the typed `UARegistration` (typed-signing TS-D3); `popDigest` is the typed `UAPortableRecord` digest.
        "pop" => {
            let k = key(v)?;
            let rd = schnorr::zether_registration_digest::<C>(&k.ua());
            Ok(json!({
                "kind": zether_kind::<C>(), "Y": hx(&k.encoded_y()), "UA": hx(&k.ua()),
                "popDigest": hx(&schnorr::zether_record_digest::<C>(&k.ua())), "registrationDigest": hx(&rd),
                "uaMsg": hx(&schnorr::ua_message::<C>(&schnorr::pop_tag(), &rd)),
                "pop": hx(&schnorr::zether_pop(&k, rng).map_err(e)?),
            }))
        }
        // Set-auditor (CTR-ZTH-0095, spec §5.2): the new auditor's proof of possession for `setAuditorKey`, over the token's typed
        // `AuditorConsent` of this key's own UA, the epoch it takes and the token's chain word: named fields only, the digest
        // built here (never a caller's digest); `pop = R ‖ be32(z)`.
        // `auditorListPop` (ABS-0006): the same proof for `enrolAuditorKey`, over the token's `AuditorListConsent`, no epoch;
        // its `keyVersion` is 0, since on Zether the auditor's UA is the key.
        "auditorPop" | "auditorListPop" => {
            let k = key(v)?;
            let (chain_id, chain_uid) = (num(v, "chainId")?, fixed::<32>(v, "chainUid")?);
            let token = fixed::<20>(v, "token")?;
            let mut m =
                json!({"token": hx(&token), "auditor": hx(&k.ua()), "chainUid": hx(&chain_uid)});
            let op = if cmd == "auditorPop" {
                m["epoch"] = json!(num32(v, "epoch")?);
                "AuditorConsent"
            } else {
                m["keyVersion"] = json!(0);
                "AuditorListConsent"
            };
            let t = crate::typed::typed_digest(op, chain_id, &chain_uid, &token, &m)?;
            let d = fixed::<32>(&t, "digest")?;
            Ok(
                json!({"digest": hx(&d), "auditor": hx(&k.ua()), "pop": hx(&schnorr::auditor_pop(&k, &d, rng).map_err(e)?)}),
            )
        }
        // A self account's owner op (roll-over, mode): `sig` is the raw R‖z of `UASig{signature: sig}` for `mtxRollOverSigned` / `mtxSetRollOverMode`.
        "ownerAuth" => {
            let k = key(v)?;
            let d = fixed::<32>(v, "digest")?;
            Ok(json!({
                "uaMsg": hx(&schnorr::ua_message::<C>(&schnorr::purpose_tag("zether-owner"), &d)),
                "sig": hx(&schnorr::owner_auth(&k, &d, rng).map_err(e)?),
            }))
        }
        // The Zether UA signs every UA-ledger write (UA-6): `sig` = Schnorr by x over `ua_message(purpose, digest)`.
        "uaSig" => {
            let k = key(v)?;
            let (purpose, d) = (
                get(v, "purpose")?
                    .as_str()
                    .ok_or("`purpose` must be a string")?,
                fixed::<32>(v, "digest")?,
            );
            // the purposes a Zether UA signs (no `member`: the kind is SIGNING, not MEMBER; no `zether-auth`: no PQZ key); `pop` has its own command. `sig` is the raw R‖z: a token's `bytes auth` wants abi.encode(bytes(""), sig), `requireAuthorized` takes UASig{signature: sig}
            // no `zether-pool` (zether-pool L3 Task 16, R3-4): a pool struct is signed only by ua-rs's checked calls, which
            // take ZAP-0075's shown terms (`schnorr::sign` over the message they build), never by a purpose and a digest
            const PURPOSES: [&str; 8] = [
                "metatx",
                "metatx-cancel",
                "zether-owner",
                "keyop",
                "payee-fee",
                "vp",
                "vc-anchor",
                "trade",
            ];
            if !PURPOSES.contains(&purpose) {
                return Err(format!(
                    "`purpose` must be one of {PURPOSES:?} (the PoP has its own command `pop`)"
                ));
            }
            let m = schnorr::ua_message::<C>(&schnorr::purpose_tag(purpose), &d);
            Ok(json!({"uaMsg": hx(&m), "sig": hx(&schnorr::sign(&k, &m, rng).map_err(e)?)}))
        }
        "shieldCalldata" => {
            // `mtxShield(bytes32 toUA, uint256 amount)`: the Zether key is the UA (CTR-UA-0030)
            let mut d = envelope::selector("mtxShield(bytes32,uint256)").to_vec();
            d.extend(abi::encode(&[
                Tok::Word(ua_of::<C>(&key_point::<C>(v)?)),
                Tok::Word(abi::u256(num(v, "amount")?)),
            ]));
            Ok(json!({"calldata": hx(&d)}))
        }
        _ => Err(format!("unknown command `{cmd}`")),
    }
}

/// Dispatch one command. `input` is a JSON object; curve-specific commands need `"curve"`. Early audit CZT-3: every string
/// of the parsed request (a `key`'s `x`, `seed`, `mnemonic`, `passphrase`) and of the answer is wiped before return;
/// `input` itself is the caller's to wipe.
pub fn call(cmd: &str, input: &str) -> R<String> {
    let mut v: Value = serde_json::from_str(input).map_err(e)?;
    let out = match cmd {
        "envelope" | "uaEnvelope" | "typedDigest" | "namedCall" => keyless(cmd, &v),
        _ => match get(&v, "curve").map(Value::as_str) {
            #[cfg(feature = "bn254")]
            Ok(Some("bn254")) => by_curve::<Bn254, _>(cmd, &v, None, &mut OsRng),
            Ok(Some("bls12381")) => by_curve::<Bls12381, _>(cmd, &v, None, &mut OsRng),
            Ok(_) => Err("curve must be \"bls12381\" (bn254 is a legacy build feature)".into()),
            Err(x) => Err(x),
        },
    };
    wipe(&mut v);
    out.map(|mut o| {
        let s = o.to_string();
        wipe(&mut o);
        s
    })
}

/// Zeroize every string of a JSON value (numbers and keys stay: no secret is a number or a field name here).
fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(o) => o.values_mut().for_each(wipe),
        _ => {}
    }
}

/// One command of [`call`] on a parsed request with the key handed over by a custodian that holds it (ua-rs's Zether
/// facade, ua-rs-sign T14, spec §10.1), BLS12-381, at the caller's randomness. The request then takes no `key` object (the
/// custodian never forwards one) and neither of the flags that return secrets (`revealSecret`, `includeWitness`).
pub fn call_with_key<Rn: RngCore + CryptoRng>(
    cmd: &str,
    v: &Value,
    key: &ZetherKey<Bls12381>,
    rng: &mut Rn,
) -> R<Value> {
    if let Some(f) = ["key", "revealSecret", "includeWitness"]
        .into_iter()
        .find(|f| v.get(*f).is_some())
    {
        return Err(format!("a request with a given key takes no `{f}`"));
    }
    match cmd {
        "envelope" | "uaEnvelope" | "typedDigest" | "namedCall" => keyless(cmd, v),
        _ => by_curve::<Bls12381, _>(cmd, v, Some(key), rng),
    }
}

/// The commands that take no key and no curve.
fn keyless(cmd: &str, v: &Value) -> R<Value> {
    Ok(match cmd {
        // `executeMetaTransaction`'s `MetaTransaction` (`from` an address): the address binding (CTR-ZTH-0006) and its digest
        "envelope" => {
            let (chain, uid, token) = (
                num(v, "chainId")?,
                fixed::<32>(v, "chainUid")?,
                fixed::<20>(v, "token")?,
            );
            let m = meta(v)?;
            json!({"binding": hx(&envelope::envelope_binding(chain, &uid, &token, &m)),
                   "digest": hx(&envelope::digest(chain, &uid, &token, &m))})
        }
        // ua-mtx-merge (R35, CTR-ZTH-0051): a `UAMetaTransaction` (`from` the 32-byte id, native padded or derived): the binding
        // of every merged entry and `mtxExecute` (the token's `envelopeBinding` view) and `mtxDigest(UAMetaTransaction)`
        "uaEnvelope" => {
            let (chain, uid, token) = (
                num(v, "chainId")?,
                fixed::<32>(v, "chainUid")?,
                fixed::<20>(v, "token")?,
            );
            let m = ua_meta(v, true)?;
            json!({"binding": hx(&envelope::ua_envelope_binding(chain, &uid, &token, &m)),
                   "digest": hx(&envelope::ua_digest(chain, &uid, &token, &m))})
        }
        // typed-signing C7: the typed digest of any Zether op (`typed::OPS`: transfers, unshield, roll-overs, owner ops, ...);
        // `ownerAuth` signs the owner ones, the subject's ECDSA / UA signature the rest. `message` is the struct, named fields.
        "typedDigest" => {
            let op = get(v, "op")?.as_str().ok_or("`op` must be a string")?;
            typed::typed_digest(
                op,
                num(v, "chainId")?,
                &fixed::<32>(v, "chainUid")?,
                &fixed::<20>(v, "token")?,
                get(v, "message")?,
            )?
        }
        // typed-signing C7, ua-mtx-merge T12: a prover build as a merged relayed entry (`mtxConfidentialTransferSingle(UAEnvelope,
        // ZetherSingle, proof, UASig)`, ...): the typed `message`, the `digest` the subject signs and, with `sig`, the `calldata`.
        // The generic `uaEnvelope` (`mtxExecute`) and `envelope` (`executeMetaTransaction`) paths stay.
        "namedCall" => typed::named_call(v)?,
        _ => return Err(format!("unknown command `{cmd}`")),
    })
}

#[cfg(test)]
mod tests {
    /// L0 M23: the payload's `M` is bounded as a `u64` before any use (wasm32 read `2^32 + 1` as 1; a 64-bit build
    /// overflowed `4·P·M`).
    #[test]
    fn payload_m_bounded_before_use() {
        for m in [1u64 << 62, (1 << 32) + 1, 17, 0] {
            let mut b = vec![0u8; 176];
            b[112 + 24..112 + 32].copy_from_slice(&m.to_be_bytes());
            assert!(
                super::payload_record::<crate::curve::Bls12381>(&b).is_err(),
                "M = {m}"
            );
        }
    }
}
