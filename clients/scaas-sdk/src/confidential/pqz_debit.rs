// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The PQZ debits (spec §9.2, §9.3, §21; plan T16): `UAPqzTransferSingle`, `…SingleCompact`, `UAPqzTransfer`, `…Compact`,
//! `UAPqzUnshield`, `UAPqzUnshieldUnwrap`, each a prepared operation of [`crate::op`] signed by the holder's UA key.
//!
//! 1. The reading layer ([`super::pqz`]) reads the holder's words and, as a second fixed set, the current keys of the
//!    recipients and of the token's auditor, at one final block (R1 to R7).
//! 2. The envelope's binding (`scaas-ua` `envelope_binding`, the lane's nonce read here) folded into the header's envelope word
//!    as the token folds it: a transfer's by `bind_mode` (the token's default form, or `HASH` for a `…Compact` entry), a burn's
//!    as given, an unwrap's with `unwrap_envelope`.
//! 3. The facade's `proveTransfer` / `proveTransferMulti` / `proveBurn` off the async workers (`Sdk::heavy`); the arguments
//!    are the statement's parts (`u`, `v_t`, `v_f`, `v_a`, per leg), its salt, the answer's `p`, `ownTag` and sealed memo.
//! 4. The holder's `PqzAuth` over the statement and the proof (`scaas-ua` `pqz_auth_message`: `proofHash` = keccak256 of
//!    the proof, ARCH-POS-0033, so it is signed after proving; purpose `zether-auth`, P-T16-1), signed by
//!    `submit` before the entry and attached as `extra.pqzAuth`. `extra.pqzVerdict` is the empty `PqzSignedVerdict`: a
//!    `PRECOMPILE` token never reads it; on an `OFFCHAIN` token `submit` replaces it, after the holder signed and the
//!    operation is written ahead, by the checked verdict of the token's verifier ([`super::verdict`]; refused:
//!    `VerdictRefused`, nothing sent; CTR-PQZ-0081, CLI-SDK-0010), and the review names the commitment `at-send`.
//!
//! The order (CLI-SDK-0010, core-l0 T5a): every request of `prepare` (the words, the lane's nonce, the chain's time:
//! [`Op::reads`]) precedes the facade's prove call; after it the operation is built offline ([`Op::build`]) and nothing is
//! sent, on success or refusal.
//!
//! `accHint` is sent empty: the token reads `acc`'s slots (a stale or missing hint never reverts). ponytail: no hint, which
//! costs a materialised PQZL op 1 0.5–0.9 M gas more (pq-zero-knowledge.md §7.2); send the packed stream when that matters.
//! Decoys of an op 7 (CTR-UA-0029, T26 B2-2, as Zether's): the caller names the real legs and a count of decoys; the SDK draws
//! the decoys uniformly from the registry line's `0x0142` lists (never the holder or a real recipient, amount 0), then
//! shuffles every leg's position, both draws by the facade's CSPRNG (`pickDecoys`) on public data only; the facade refuses a
//! leg count outside the set's built ones.
//! UNAUDITED.
use super::pqz::{field as sfield, hash_carry, read, PqzRead};
use super::pqz_key::{AcceptPqzTokenKeyExposure, HolderKey, Opens};
use super::pqz_pool::ask;
use super::pqz_second::PqzSecondAuditor;
use super::verdict::PqzVerdictRequest;
use crate::op::rebuild::{self, attempt, payment_words, reopened, Owed};
use crate::op::{
    addr20, dec, evm, field, hex, state, unhex, Draft, KeyRef, Op, Prepared, ReviewField, Source,
};
use crate::wallet::{put_envelope, Envelope};
use crate::{Sdk, SdkError};
use alloy::primitives::U256;
use scaas_ua::facade::pqz::{
    bind_mode, envelope_binding, pqz_auth_message, pqz_set, unwrap_envelope, Mode, NamedAuditor,
    PqzEnvelope, Verification, V_BYTES,
};
use scaas_ua::facade::pqz_pool::pqz_verdict_op;
use serde_json::{json, Map, Value};
use std::sync::Arc;

type W = [u8; 32];
/// The longest proof a token takes by its proof system (CTR-PQZ-0009), and more than a debit's calldata holds beside it.
const PROOF_PQZL: usize = 98_304;
const PROOF_PQZH: usize = 327_680;
const BESIDE: usize = 64 * 1024;
const HEADER: usize = 640;
/// the salt in the header
const SALT: usize = 18 * 32 + 16;
const ZERO20: &str = "0x0000000000000000000000000000000000000000";

// CLI-SDK-0002: a log line never holds the amount, nor which legs are decoys and how many
crate::text::name_only!(PqzTransfer, PqzLeg, PqzTransferMulti);

/// `UAPqzTransferSingle` / `UAPqzTransferSingleCompact`: `amount` from the holder's account (the UA key `signer`, PQZ key
/// version `key_version`) to `to_ua`, a registered PQZ holder; the proof valid until block `valid_until_block`.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTransfer {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub key_version: u64,
    pub to_ua: String,
    pub amount: String,
    pub valid_until_block: u64,
    pub envelope: Envelope,
    /// the refused payment this one builds again, by its operation id: built on its nonce. Once that is spent: `PaymentLanded` where
    /// one of its attempts landed, `PaymentNonceSpent` where another operation took it
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub rebuilds: Option<String>,
    /// the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
    /// is decrypted under that key. Shown to the holder before; none: not given
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub accept_token_key_exposure: Option<AcceptPqzTokenKeyExposure>,
}

/// One leg of an op 7: a registered PQZ holder and its amount (`"0"`: a decoy).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzLeg {
    pub to_ua: String,
    pub amount: String,
}

/// `UAPqzTransfer` / `UAPqzTransferCompact`: the real `legs` and `decoys` legs of amount 0 the SDK draws from the registry
/// line's `0x0142` lists, every leg's position shuffled (CTR-UA-0029; their count one the set builds, 1, 2, 4 or 8),
/// `decoy_fee` the per-leg fee (decimal; at least the token's `minDecoyFee`, the contract's check).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzTransferMulti {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub key_version: u64,
    pub legs: Vec<PqzLeg>,
    pub decoys: u32,
    pub decoy_fee: String,
    pub valid_until_block: u64,
    pub envelope: Envelope,
    /// the refused payment this one builds again, by its operation id: built on its nonce. Once that is spent: `PaymentLanded` where
    /// one of its attempts landed, `PaymentNonceSpent` where another operation took it
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub rebuilds: Option<String>,
    /// the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
    /// is decrypted under that key. Shown to the holder before; none: not given
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub accept_token_key_exposure: Option<AcceptPqzTokenKeyExposure>,
    /// a second auditor for this payment, named by the payer alone ([`super::Confidential::pqz_transfer_second_auditor_review`] first):
    /// 1, 2, 4 or 8 payees, the decoys among them; `decoy_fee` is 0 for one
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<PqzSecondAuditor>,
}

/// `UAPqzUnshield`: `amount` out of the holder's account to `recipient` (a 32-byte id: a padded address or a registered UA).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzUnshield {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub key_version: u64,
    pub recipient: String,
    pub amount: String,
    pub valid_until_block: u64,
    pub envelope: Envelope,
    /// the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
    /// is decrypted under that key. Shown to the holder before; none: not given
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub accept_token_key_exposure: Option<AcceptPqzTokenKeyExposure>,
}

/// `UAPqzUnshieldUnwrap` (`WRAPPED_PQZ`): `amount` out, unwrapped by leg `underlying` to `recipient`, at least `min_out`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct PqzUnshieldUnwrap {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub key_version: u64,
    pub underlying: String,
    pub recipient: String,
    pub amount: String,
    pub min_out: String,
    pub valid_until_block: u64,
    pub envelope: Envelope,
    /// the holder's word on the exposure of its key of `token`, on a token of its own key without the opening alone: what it holds there
    /// is decrypted under that key. Shown to the holder before; none: not given
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub accept_token_key_exposure: Option<AcceptPqzTokenKeyExposure>,
}

/// What the proof proves beside the holder's account.
enum Form {
    Single {
        to: W,
        amount: u64,
    },
    Multi {
        legs: Vec<(W, u64)>,
        decoy_fee: u64,
        decoys: u32,
    },
    Burn {
        amount: u64,
        recipient: W,
    },
    Unwrap {
        underlying: [u8; 20],
        recipient: W,
        amount: u64,
        min_out: u64,
    },
}

struct Debit {
    name: &'static str,
    signer: KeyRef,
    chain: String,
    token: String,
    batch: String,
    key_version: u64,
    valid_until_block: u64,
    envelope: Envelope,
    form: Form,
    review: Vec<ReviewField>,
    /// of a payment: the refused one it builds again
    rebuilds: Option<String>,
    accept: Option<AcceptPqzTokenKeyExposure>,
}

/// The structs of a payment that may be built again (OPL-0005): in either form, as one leg or several.
const PAYMENTS: [&str; 4] = [
    "UAPqzTransferSingle",
    "UAPqzTransferSingleCompact",
    "UAPqzTransfer",
    "UAPqzTransferCompact",
];

fn w32(s: &str) -> Result<W, SdkError> {
    unhex(&s.to_ascii_lowercase())?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

fn num(s: &str) -> Result<u64, SdkError> {
    s.parse().map_err(|_| SdkError::Argument)
}

/// An address as an ABI word (`None`: 0).
pub(crate) fn addr_word(a: &Option<String>) -> Result<W, SdkError> {
    let mut w = [0u8; 32];
    if let Some(a) = a {
        w[12..].copy_from_slice(&addr20(&a.to_ascii_lowercase())?);
    }
    Ok(w)
}

/// `n` bytes of the statement at `off` (`Internal`: the facade's statement is shorter).
fn part(stmt: &[u8], off: usize, n: usize) -> Result<String, SdkError> {
    stmt.get(off..off + n).map(hex).ok_or(SdkError::Internal)
}

/// The envelope word of `ua`'s operation on the token `t` at `(batch, nonce)` (`PqzLayer._uaEnvelopeBinding`).
pub(crate) fn binding_of(
    (chain_id, uid, t): (u64, &W, &[u8; 20]),
    ua: W,
    (batch, nonce): (U256, U256),
    e: &Envelope,
) -> Result<W, SdkError> {
    let word = |x: U256| x.to_be_bytes::<32>();
    let e = PqzEnvelope {
        from: ua,
        batch: word(batch),
        nonce: word(nonce),
        valid_until: word(U256::from(e.valid_until)),
        mode: word(U256::from(e.mode)),
        relayer: addr_word(&e.relayer)?,
        fee: word(dec(&json!(e.fee))?),
        fee_recipient: addr_word(&e.fee_recipient)?,
    };
    Ok(envelope_binding(chain_id, uid, t, &e))
}

/// A debit's words under a key with the opening (`PqzKeyHandle::call`), of the read `r`, beside its operation's own; `None`: a token
/// without the opening. `binding`: the envelope's own word: the token's mode, its verifier fee and an unwrap's leg are folded there.
pub(crate) fn opening_debit(
    r: &PqzRead,
    chain_id: u64,
    until: u64,
    binding: &W,
) -> Option<Map<String, Value>> {
    r.readers.as_ref()?;
    let words = [
        ("account", r.words.clone()),
        ("chainId", json!(chain_id)),
        ("registry", json!(hex(&r.registry))),
        ("validUntilBlock", json!(until)),
        ("shieldIn", json!(0)),
        ("verifierFee", json!(r.verifier_fee)),
        ("envelopeBinding", json!(hex(binding))),
    ];
    Some(words.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// The salt of a debit's statement `stmt`.
pub(crate) fn salt_of(stmt: &[u8]) -> Result<String, SdkError> {
    part(stmt, SALT, 16)
}

/// The payer's PQZ key in a debit's statement `stmt`.
pub(crate) fn payer_key(stmt: &[u8]) -> Result<Vec<u8>, SdkError> {
    let pk = stmt.get(HEADER..HEADER + pqz_set().pk_len);
    Ok(pk.ok_or(SdkError::Argument)?.to_vec())
}

/// Of an op 1's `PqzTransferArgs`: the words of its statement `stmt` at the token's offsets (`PqzCore._*Buffer`), the sealed memo
/// `sealed` and the empty openings; `opened`: of a payment to the pool's sink on a token with the opening, the auditor's opening, the
/// sink's being empty (PQP-0020).
pub(crate) fn single_words(
    args: &mut Map<String, Value>,
    stmt: &[u8],
    audited: bool,
    sealed: &str,
    opened: Option<Value>,
) -> Result<(), SdkError> {
    let (pkl, v) = (pqz_set().pk_len, V_BYTES);
    let off = HEADER + pkl * (2 + usize::from(audited)) + pkl + v;
    let va = match audited {
        true => part(stmt, off + pkl + 2 * v, v)?,
        false => "0x".into(),
    };
    let empty = json!({"mlkemCt": "0x", "x25519Eph": hex(&[0u8; 32]), "sealedSeed": "0x"});
    let own = match opened {
        // `… ‖ v_f ‖ [v_a] ‖ u_f` (CTR-PQZ-0038)
        Some(_) => part(stmt, off + pkl + (2 + usize::from(audited)) * v, pkl)?,
        None => "0x".into(),
    };
    for (k, x) in [
        ("salt", json!(part(stmt, SALT, 16)?)),
        ("u", json!(part(stmt, off, pkl)?)),
        ("vTo", json!(part(stmt, off + pkl, v)?)),
        ("vFrom", json!(part(stmt, off + pkl + v, v)?)),
        ("vAuditor", json!(va)),
        ("uFrom", json!(own)),
        ("sealedMemo", json!(sealed)),
        ("openingTo", empty.clone()),
        ("openingAuditor", opened.unwrap_or(empty)),
    ] {
        args.insert(k.into(), x);
    }
    Ok(())
}

/// The verdict's request of an `OFFCHAIN` debit as its row keeps it, and what the review says of when it leaves (OPL-0005): the entry
/// with the envelope's binding, its `args` and the words `rest` beside them; `proved`: the statement and the proof.
pub(crate) fn requested(
    commitment: ask::Commitment,
    (chain, token): (&str, &str),
    (entry, binding, args, mut rest): (&str, &W, Map<String, Value>, Map<String, Value>),
    (stmt, proof): (&[u8], &str),
    ua: &W,
    review: &mut Vec<ReviewField>,
) -> Result<Value, SdkError> {
    let mut say = |k: &str, v: &str| review.push(field(k, v, v, Source::Derived));
    rest.insert("entry".into(), json!(entry));
    rest.insert("binding".into(), json!(hex(binding)));
    rest.insert("args".into(), Value::Object(args));
    let op = Value::Object(rest);
    if commitment == ask::Commitment::Request {
        // OPL-0005 (b): the request carries `pqzAuth`, so what lands the debit leaves with it
        say("commitment", "at-request");
        return ask::stored((chain, token), op, (stmt, proof), ua);
    }
    // the verifier's direct endpoint, nothing that lands leaving before the send
    say("commitment", "at-send");
    if commitment == ask::Commitment::SendUnpathed {
        say("commitment.reason", "signer-path-unconfigured");
    }
    let q = PqzVerdictRequest {
        chain: chain.into(),
        token: token.into(),
        op: pqz_verdict_op(&op)?,
        statement: hex(stmt),
        proof: proof.into(),
    };
    serde_json::to_value(q).map_err(|_| SdkError::Internal)
}

/// The empty `PqzSignedVerdict`: a `PRECOMPILE` token never reads it; an `OFFCHAIN` debit carries it until `submit` attaches
/// the checked one.
pub(crate) fn no_verdict() -> Value {
    let z = hex(&[0u8; 32]);
    json!({"pqzVerdict": {"token": ZERO20, "chainId": "0", "proofSystemId": z, "statementHash": z, "proofHash": z,
        "pqzVerifierEpoch": "0", "validUntil": "0"}, "sig": {"keyData": "0x", "signature": "0x", "members": []}})
}

impl super::Confidential {
    /// Prepares `UAPqzTransferSingle` (spec §9.2): the holder's words and the recipient's (and the auditor's) current key read at
    /// the final block, the proof by the facade, `PqzAuth` signed by `submit` first. `WalletLocked`, `ChainUnknown`,
    /// `ChainProfileMismatch`, `TokenUncatalogued`, `PqzSetMismatch`, `LegKeyMismatch`,
    /// `ReceiverUnregistered`, `Argument` (a word set the facade refuses, a balance below the amount and fee), the pool's codes.
    /// An `OFFCHAIN` token's verdict is `submit`'s (`VerdictRefused` there).
    pub async fn prepare_pqz_transfer(&self, r: PqzTransfer) -> Result<Arc<Prepared>, SdkError> {
        self.pqz_single("UAPqzTransferSingle", r).await
    }

    /// Prepares `UAPqzTransferSingleCompact`: as [`Self::prepare_pqz_transfer`], commit-reveal (`HASH`) on every token.
    pub async fn prepare_pqz_transfer_compact(
        &self,
        r: PqzTransfer,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.pqz_single("UAPqzTransferSingleCompact", r).await
    }

    /// Prepares `UAPqzTransfer` (op 7) in the token's default form. `PqzOpeningUnsupported`: a token with the opening, which takes no
    /// payment to several (CTR-PQZ-0037), before the holder's words are read.
    pub async fn prepare_pqz_transfer_multi(
        &self,
        r: PqzTransferMulti,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.pqz_multi("UAPqzTransfer", r).await
    }

    /// Prepares `UAPqzTransferCompact` (op 7), commit-reveal on every token.
    pub async fn prepare_pqz_transfer_multi_compact(
        &self,
        r: PqzTransferMulti,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.pqz_multi("UAPqzTransferCompact", r).await
    }

    /// Prepares `UAPqzUnshield` (op 2); `amount` 0 to the recipient 0 is a refresh. A derived recipient without a record is `ReceiverUnregistered`, one of a kind that does not
    /// sign `ReceiverKindNotAccepted`, both before the balance is read or anything is proved.
    pub async fn prepare_pqz_unshield(&self, r: PqzUnshield) -> Result<Arc<Prepared>, SdkError> {
        let form = Form::Burn {
            amount: num(&r.amount)?,
            recipient: w32(&r.recipient)?,
        };
        self.pqz_debit(Debit {
            name: "UAPqzUnshield",
            signer: r.signer,
            chain: r.chain,
            token: r.token,
            batch: r.batch,
            key_version: r.key_version,
            valid_until_block: r.valid_until_block,
            envelope: r.envelope,
            accept: r.accept_token_key_exposure,
            form,
            review: vec![],
            rebuilds: None,
        })
        .await
    }

    /// Prepares `UAPqzUnshieldUnwrap` (op 2 with the `Unwrap` leg signed in the struct). The recipient is checked as
    /// [`Self::prepare_pqz_unshield`]'s.
    pub async fn prepare_pqz_unshield_unwrap(
        &self,
        r: PqzUnshieldUnwrap,
    ) -> Result<Arc<Prepared>, SdkError> {
        let form = Form::Unwrap {
            underlying: addr20(&r.underlying.to_ascii_lowercase())?,
            recipient: w32(&r.recipient)?,
            amount: num(&r.amount)?,
            min_out: num(&r.min_out)?,
        };
        self.pqz_debit(Debit {
            name: "UAPqzUnshieldUnwrap",
            signer: r.signer,
            chain: r.chain,
            token: r.token,
            batch: r.batch,
            key_version: r.key_version,
            valid_until_block: r.valid_until_block,
            envelope: r.envelope,
            accept: r.accept_token_key_exposure,
            form,
            review: vec![],
            rebuilds: None,
        })
        .await
    }

    async fn pqz_single(
        &self,
        name: &'static str,
        r: PqzTransfer,
    ) -> Result<Arc<Prepared>, SdkError> {
        let form = Form::Single {
            to: w32(&r.to_ua)?,
            amount: num(&r.amount)?,
        };
        let review = vec![
            field("request.to", &r.to_ua, &r.to_ua, Source::Request),
            field("request.amount", &r.amount, &r.amount, Source::Request),
        ];
        self.pqz_debit(Debit {
            name,
            signer: r.signer,
            chain: r.chain,
            token: r.token,
            batch: r.batch,
            key_version: r.key_version,
            valid_until_block: r.valid_until_block,
            envelope: r.envelope,
            accept: r.accept_token_key_exposure,
            form,
            review,
            rebuilds: r.rebuilds,
        })
        .await
    }

    async fn pqz_multi(
        &self,
        name: &'static str,
        r: PqzTransferMulti,
    ) -> Result<Arc<Prepared>, SdkError> {
        if r.second_auditor.is_some() {
            let (sdk, compact) = (self.sdk.clone(), name == "UAPqzTransferCompact");
            let done = async move { super::pqz_second::transfer(&sdk, r, compact, false).await };
            return match self.sdk.spawn(done).await? {
                super::pqz_second::Done::Built(p) => Ok(p),
                super::pqz_second::Done::Shown(_) => Err(SdkError::Internal),
            };
        }
        let mut legs = Vec::with_capacity(r.legs.len());
        let mut review = Vec::new();
        for (i, l) in r.legs.iter().enumerate() {
            legs.push((w32(&l.to_ua)?, num(&l.amount)?));
            review.push(field(
                &format!("request.to[{i}]"),
                &l.to_ua,
                &l.to_ua,
                Source::Request,
            ));
            review.push(field(
                &format!("request.amount[{i}]"),
                &l.amount,
                &l.amount,
                Source::Request,
            ));
        }
        if legs.is_empty() {
            return Err(SdkError::Argument);
        }
        review.push(field(
            "request.decoys",
            &r.decoys.to_string(),
            &r.decoys.to_string(),
            Source::Request,
        ));
        let form = Form::Multi {
            legs,
            decoy_fee: num(&r.decoy_fee)?,
            decoys: r.decoys,
        };
        self.pqz_debit(Debit {
            name,
            signer: r.signer,
            chain: r.chain,
            token: r.token,
            batch: r.batch,
            key_version: r.key_version,
            valid_until_block: r.valid_until_block,
            envelope: r.envelope,
            accept: r.accept_token_key_exposure,
            form,
            review,
            rebuilds: r.rebuilds,
        })
        .await
    }

    async fn pqz_debit(&self, mut d: Debit) -> Result<Arc<Prepared>, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                // a chain profile disabling `pqz` refuses before any read, proof or verdict request (T26 B2-11)
                crate::op::kind_enabled(&evm(&sdk, &d.chain)?.0, "pqz")?;
                let on = (d.chain.as_str(), d.token.as_str());
                let opens = Opens::of(&sdk, &d.signer, on, d.accept.as_ref()).await?;
                let op7 = matches!(d.form, Form::Multi { .. });
                if op7 && opens.opening() {
                    return Err(SdkError::PqzOpeningUnsupported);
                }
                let (ua, key) = opens.key(&sdk, (&d.signer, d.key_version))?;
                d.review.extend(opens.shown());
                let batch = dec(&json!(d.batch))?;
                // an unshield's or an unwrap leg's recipient, before the balance is read: the token's one receiver rule, the leg's
                // own `transferToUA` alike (CTR-UA-0028), on the registry of the token that pays it
                let paid = match &d.form {
                    Form::Burn { recipient, .. } => {
                        Some((addr20(&d.token.to_ascii_lowercase())?, recipient))
                    }
                    Form::Unwrap {
                        recipient,
                        underlying,
                        ..
                    } => Some((*underlying, recipient)),
                    _ => None,
                };
                if let Some((by, recipient)) = paid {
                    let of = crate::line::Receiver::Payee;
                    crate::line::receiver_accepted(&sdk, &d.chain, by, recipient, of).await?;
                }
                // ABS-0007: a payment built again is built on its own nonce; its row says which
                let earlier = match &d.rebuilds {
                    Some(op) => {
                        let t = addr20(&d.token.to_ascii_lowercase())?;
                        Some(rebuild::earlier(&sdk, op, &d.chain, &t, &ua, batch, &PAYMENTS).await?)
                    }
                    None => None,
                };
                // whom this payment owes what, no decoy among them (a burn is never built again)
                let owed: Option<Vec<Owed>> = match &d.form {
                    Form::Single { to, amount } => Some(vec![(*to, amount.to_string())]),
                    Form::Multi { legs, .. } => Some(legs.iter().map(|l| (l.0, l.1.to_string())).collect()),
                    _ => None,
                };
                let kept = match (&earlier, &d.form) {
                    (Some(e), Form::Single { to, .. }) => Some(e.kept(&[*to], 0)?),
                    (Some(e), Form::Multi { legs, decoys, .. }) => {
                        let real: Vec<W> = legs.iter().map(|l| l.0).collect();
                        Some(e.kept(&real, *decoys)?)
                    }
                    _ => None,
                };
                if let Form::Multi { legs, decoys, .. } = &mut d.form {
                    let of = (d.chain.as_str(), d.token.as_str(), &ua);
                    *legs = match &kept {
                        // ABS-0007 with CTR-UA-0029: who saw two draws would read the payees as the legs both have
                        Some(k) => owing(k, legs),
                        None => drawn(&sdk, &key, of, legs, *decoys, &[]).await?,
                    };
                }
                let pk = key.own_pk();
                let (chain_profile, chain_id, _) = evm(&sdk, &d.chain)?;
                let t = addr20(&d.token.to_ascii_lowercase())?;
                let uid: W = unhex(&chain_profile.chain_uid)?.try_into().map_err(|_| SdkError::Argument)?;
                let others: Vec<W> = match &d.form {
                    Form::Single { to, .. } => vec![*to],
                    Form::Multi { legs, .. } => legs.iter().map(|l| l.0).collect(),
                    _ => vec![],
                };
                // OPL-0005: what keeps it back, before the words, so that what ended by now is in them
                let held = super::hold::debit(&sdk, &d.chain, (&t, "pqz"), &ua, Some(batch)).await?;
                // then the words (§9.4): every check of them runs before anything else is read or proven
                let r = read(&sdk, &d.chain, &d.token, ua, d.key_version, &pk, op7, (!others.is_empty()).then_some(&others)).await?;
                // a kept leg is the auditor now, which no leg may be: one answer for a payee and a decoy, or a node that says so of
                // one leg after another would learn which are real
                let party = |a: &(W, u64, Vec<u8>)| others.contains(&a.0);
                if op7 && kept.is_some() && r.auditor.as_ref().is_some_and(party) {
                    return Err(SdkError::PreparedStale);
                }
                let offchain = sfield(&r.slot0, "pqzVerifyMode") == 1;
                let entry = scaas_ua::wallet::entries::entry_rows()
                    .into_iter()
                    .find(|row| row.name == d.name && row.kinds.contains(&"pqz"))
                    .map(|row| row.entry)
                    .ok_or(SdkError::Internal)?;
                // the review field `commitment`, by the configuration alone, before anything is proven
                let commitment = match offchain {
                    true => Some(ask::commitment(&sdk, &d.chain, &d.token, entry).await?),
                    false => None,
                };
                // the envelope's binding over the lane's next nonce (`PqzLayer._uaEnvelopeBinding`)
                let e = &d.envelope;
                // the read half last (the chain's time with the nonce), before the facade proves: nothing is read after it
                let reads = Op::reads(&sdk, &d.chain, "pqz", &d.signer, Some((t, &ua, batch, None))).await?
                    .held_by(held.over(r.block));
                let nonce = reads.nonce().ok_or(SdkError::Internal)?;
                let what = match owed {
                    Some(owed) => {
                        let lane = (chain_profile.chain_uid.as_str(), &t, &ua, batch, nonce);
                        Some(payment_words(lane, owed, Value::Null)?)
                    }
                    None => None,
                };
                let tag = what.as_ref().map(|w| key.payment_tag(w)).transpose()?;
                let (reads, beside) = match (&earlier, &what) {
                    (Some(e), Some(w)) => {
                        let same = |t: &[u8]| key.is_payment_tag(t, w);
                        reopened(&sdk, e, reads, same, |_| false).await?
                    }
                    _ => (reads, vec![]),
                };
                let mut reads = reads.with_quote(&sdk, &d.chain, &d.signer, t).await?;
                if offchain {
                    reads = reads.with_check(&sdk, &d.chain, &t).await?;
                }
                // before its figure: the rows of a token with the opening are its own
                let mut reads = reads.sealed(sfield(&r.slot0, "pqzOpening") == 1);
                // CLI-SDK-0042: an operation no block takes is refused before the decryption and the proof
                let mut shape = json!({"mode": e.mode, "fee": e.fee});
                match &d.form {
                    Form::Multi { legs, decoy_fee, .. } => super::set(&mut shape, "args", json!({"legs": vec![(); legs.len()], "decoyFee": decoy_fee.to_string()}))?,
                    Form::Burn { amount, .. } => super::set(&mut shape, "amount", json!(amount))?,
                    _ => {}
                }
                let parts = r.gas_parts(r.auditor.is_some());
                let compact = sfield(&r.slot0, "disclosureMode") == 1;
                let of = (d.name, "pqz", compact);
                let variants = reads.debits(&sdk, &d.chain, of, None, &shape, &parts)?;
                reads.fits(&sdk, &d.chain, (d.name, "pqz"), &d.signer, &shape, &variants)?;
                // nor is one whose row could not be written
                let pqzh = pqz_set().pqzh_id.map(|i| json!(hex(&i)));
                let proof = if r.words.get("psid") == pqzh.as_ref() { PROOF_PQZH } else { PROOF_PQZL };
                state::room(&sdk, state::row_room(proof + BESIDE)).await?;
                let binding = binding_of((chain_id, &uid, &t), ua, (batch, nonce), e)?;
                let verification = if offchain {
                    Verification::Offchain {
                        verifier_fee: r.verifier_fee,
                    }
                } else {
                    Verification::Precompile
                };
                let hash = d.name.ends_with("Compact") || compact;
                let mode = if hash { Mode::Hash } else { Mode::Bundle };
                let mode_name = if hash { "HASH" } else { "BUNDLE" };
                // the header's public fee (`PqzCore._common`, no beneficiary): the verifier fee on `OFFCHAIN`, an op 7's legs'
                // decoy fee beside it
                let mut fee = if offchain { r.verifier_fee } else { 0 };
                let mut req = r.words.clone();
                let o = req.as_object_mut().ok_or(SdkError::Internal)?;
                // a debit's form is its command (`forOp7` is the balance's)
                o.remove("forOp7");
                o.insert("chainId".into(), json!(chain_id));
                o.insert("registry".into(), json!(hex(&r.registry)));
                o.insert("validUntilBlock".into(), json!(d.valid_until_block));
                o.insert("shieldIn".into(), json!(0));
                // the copy is the shared auditor's: its UA, the version of the key read and flag 0 are what the payment names
                // (ABS-0001); a burn reads no auditor and names none
                let pk_a = r.auditor.as_ref().map(|a| hex(&a.2));
                let named = r.auditor.as_ref().map_or_else(NamedAuditor::default, |a| NamedAuditor { ua: a.0, key_version: a.1, check: 0 });
                let (cmd, op, env_word) = match &d.form {
                    Form::Single { to, amount } => {
                        o.insert("toUA".into(), json!(hex(to)));
                        o.insert("pkT".into(), json!(hex(r.keys.first().ok_or(SdkError::Internal)?)));
                        o.insert("amount".into(), json!(amount));
                        o.insert("mode".into(), json!(mode_name));
                        ("proveTransfer", 1u8, bind_mode(&binding, mode, verification))
                    }
                    Form::Multi { legs, decoy_fee, .. } => {
                        let l: Vec<Value> = legs
                            .iter()
                            .zip(&r.keys)
                            .map(|(l, k)| json!({"pk": hex(k), "ua": hex(&l.0), "amount": l.1}))
                            .collect();
                        o.insert("legs".into(), json!(l));
                        o.insert("mode".into(), json!(mode_name));
                        let m = u64::try_from(legs.len()).map_err(|_| SdkError::Argument)?;
                        fee = decoy_fee.checked_mul(m).and_then(|x| x.checked_add(fee)).ok_or(SdkError::Argument)?;
                        ("proveTransferMulti", 7, bind_mode(&binding, mode, verification))
                    }
                    Form::Burn { amount, recipient } => {
                        o.insert("amount".into(), json!(amount));
                        o.insert("recipient".into(), json!(hex(recipient)));
                        ("proveBurn", 2, binding)
                    }
                    Form::Unwrap {
                        underlying,
                        recipient,
                        amount,
                        min_out,
                    } => {
                        o.insert("amount".into(), json!(amount));
                        o.insert("recipient".into(), json!(hex(recipient)));
                        ("proveBurn", 2, unwrap_envelope(&binding, underlying, *min_out))
                    }
                };
                if let (Some(a), 1 | 7) = (&pk_a, op) {
                    o.insert("pkA".into(), json!(a));
                }
                o.insert("fee".into(), json!(fee));
                o.insert("envelopeBinding".into(), json!(hex(&env_word)));
                let opened = opening_debit(&r, chain_id, d.valid_until_block, &binding);
                let (cmd, req) = match (opened, &r.readers) {
                    (Some(mut o), Some((to, auditor))) => {
                        let mut cmd = cmd;
                        match &d.form {
                            Form::Single { amount, .. } => {
                                o.insert("to".into(), to.first().cloned().ok_or(SdkError::Internal)?);
                                o.extend(auditor.clone().map(|a| ("auditor".into(), a)));
                                o.insert("amount".into(), json!(amount));
                                o.insert("mode".into(), json!(mode_name));
                            }
                            Form::Burn { amount: 0, recipient } if *recipient == [0; 32] => cmd = "proveRefresh",
                            Form::Burn { amount, recipient } | Form::Unwrap { amount, recipient, .. } => {
                                o.insert("amount".into(), json!(amount));
                                o.insert("recipient".into(), json!(hex(recipient)));
                                if let Form::Unwrap { underlying, min_out, .. } = &d.form {
                                    o.insert("unwrap".into(), json!({"underlying": hex(underlying), "minOut": min_out}));
                                }
                            }
                            Form::Multi { .. } => return Err(SdkError::PqzOpeningUnsupported),
                        }
                        (cmd, Value::Object(o))
                    }
                    _ => (cmd, req),
                };
                // the proof, off the async workers
                let proved = key.call(&sdk, (r.slot0, r.psid), cmd, &req).await?;
                let s = |k: &str| proved.get(k).and_then(Value::as_str).ok_or(SdkError::Internal);
                let stmt = unhex(s("stmt")?)?;
                let proof = s("proof")?.to_string();
                let p = proved.get("p").and_then(Value::as_u64).ok_or(SdkError::Internal)?;
                let sealed = match proved.get("memo").and_then(Value::as_str) {
                    Some(m) => hex(unhex(m)?.get(16..).ok_or(SdkError::Internal)?),
                    None => "0x".into(),
                };
                // the arguments: the statement's parts at the token's offsets (`PqzCore._*Buffer`)
                let (pkl, v) = (pqz_set().pk_len, V_BYTES);
                let ct = pkl + v;
                let salt = part(&stmt, SALT, 16)?;
                // a key with the opening gives the statement's parts by name, its openings among them
                let named_parts = proved.get("args").and_then(Value::as_object).cloned();
                let burnt = |args: &mut Map<String, Value>| -> Result<(), SdkError> {
                    if named_parts.is_none() {
                        let off = HEADER + pkl + ct;
                        args.insert("u".into(), json!(part(&stmt, off, pkl)?));
                        args.insert("vFrom".into(), json!(part(&stmt, off + pkl, v)?));
                    }
                    Ok(())
                };
                let mut args = Map::new();
                args.insert("p".into(), json!(p.to_string()));
                args.insert("validUntilBlock".into(), json!(d.valid_until_block.to_string()));
                args.insert("shieldIn".into(), json!("0"));
                args.insert("fromUA".into(), json!(hex(&ua)));
                args.insert("keyVersion".into(), json!(d.key_version.to_string()));
                args.insert("beneficiaryUA".into(), json!(hex(&[0u8; 32])));
                args.insert("ownTag".into(), json!(s("ownTag")?));
                let aud = usize::from(pk_a.is_some());
                let mut message = Map::new();
                let mut vop = Map::new();
                match &d.form {
                    Form::Single { to, .. } => {
                        args.insert("toUA".into(), json!(hex(to)));
                        if named_parts.is_none() {
                            single_words(&mut args, &stmt, aud == 1, &sealed, None)?;
                        }
                    }
                    Form::Multi { legs, decoy_fee, .. } => {
                        // `header ‖ pk_f ‖ pk_0…pk_{M−1} ‖ [pk_a] ‖ T ‖ u_0…u_{G−1} ‖ v_0…v_{M−1} ‖ v_f ‖ [v_{a,0}…v_{a,M−1}]`
                        let m = legs.len();
                        let fixed = HEADER + pkl * (1 + m + aud) + ct + v * (m * (1 + aud) + 1);
                        let rest = stmt.len().checked_sub(fixed).ok_or(SdkError::Internal)?;
                        if rest % pkl != 0 {
                            return Err(SdkError::Internal);
                        }
                        let g = rest / pkl;
                        let us = HEADER + pkl * (1 + m + aud) + ct;
                        let vs = us + g * pkl;
                        let vas = vs + (m + 1) * v;
                        args.insert("decoyFee".into(), json!(decoy_fee.to_string()));
                        args.insert("salt".into(), json!(salt));
                        args.insert("u".into(), json!((0..g).map(|i| part(&stmt, us + i * pkl, pkl)).collect::<Result<Vec<_>, _>>()?));
                        let mut ls = Vec::with_capacity(m);
                        for (j, l) in legs.iter().enumerate() {
                            let va = if aud == 1 { part(&stmt, vas + j * v, v)? } else { "0x".into() };
                            ls.push(json!({"ua": hex(&l.0), "v": part(&stmt, vs + j * v, v)?, "vAuditor": va}));
                        }
                        args.insert("legs".into(), json!(ls));
                        args.insert("vFrom".into(), json!(part(&stmt, vs + m * v, v)?));
                        args.insert("sealedMemo".into(), json!(sealed));
                    }
                    Form::Burn { amount, recipient } => {
                        burnt(&mut args)?;
                        message.insert("amount".into(), json!(amount.to_string()));
                        message.insert("recipient".into(), json!(hex(recipient)));
                        vop.insert("amount".into(), json!(amount.to_string()));
                        vop.insert("recipient".into(), json!(hex(recipient)));
                    }
                    Form::Unwrap {
                        underlying,
                        recipient,
                        amount,
                        min_out,
                    } => {
                        burnt(&mut args)?;
                        let u = json!({"underlying": hex(underlying), "recipient": hex(recipient),
                            "amount": amount.to_string(), "minOut": min_out.to_string()});
                        message.insert("unwrap".into(), u.clone());
                        vop.insert("unwrap".into(), u);
                    }
                }
                args.extend(named_parts.into_iter().flatten());
                message.insert("from".into(), json!(hex(&ua)));
                message.insert("args".into(), Value::Object(args.clone()));
                if !others.is_empty() {
                    message.insert("auditorUA".into(), json!(hex(&named.ua)));
                    message.insert("auditorKeyVersion".into(), json!(named.key_version.to_string()));
                    message.insert("auditorCheck".into(), json!(named.check));
                    // the auditor changed since the payment refused before (ABS-0007): shown before it is signed again
                    let was = earlier.as_ref().and_then(|e| e.auditor_ua.clone());
                    if let Some(was) = was.filter(|w| *w != hex(&named.ua)) {
                        d.review.push(field("auditor.was", &was, &was, Source::Derived));
                    }
                    for k in ["auditorUA", "auditorKeyVersion", "auditorCheck"] {
                        vop.insert(k.into(), message.get(k).cloned().unwrap_or_default());
                    }
                }
                message.insert("proof".into(), json!(proof));
                message.insert("accHint".into(), json!("0x"));
                put_envelope(&mut message, &d.batch, e);
                message.insert("nonce".into(), json!(nonce.to_string()));
                // the verdict on an `OFFCHAIN` token: `submit`'s, after the holder signed (CTR-PQZ-0081); the request kept, no
                // request made here
                let verdict = match commitment {
                    Some(c) => {
                        let of = (d.chain.as_str(), d.token.as_str());
                        let op = (entry, &binding, args, vop);
                        Some(requested(c, of, op, (&stmt, &proof), &ua, &mut d.review)?)
                    }
                    None => None,
                };
                let auth = pqz_auth_message(op, &stmt, &unhex(&proof)?, &named)?;
                // round 3t (CTR-PQZ-0036): an `OFFCHAIN` debit names its proved fee word for the node
                let mut extra = Map::new();
                extra.insert("pqzVerdict".into(), no_verdict());
                if offchain {
                    extra.insert("pqz_fee".into(), json!(fee.to_string()));
                }
                let touched = match &d.form {
                    Form::Unwrap { underlying, .. } => vec![*underlying],
                    _ => vec![],
                };
                let prepared = Op::build(
                    &sdk,
                    Draft {
                        chain: d.chain,
                        name: d.name,
                        kind: "pqz",
                        contract: t,
                        message: Value::Object(message),
                        extra: Value::Object(extra),
                        signer: d.signer,
                        expect: None,
                        review: d.review,
                        touched,
                        opaque: false,
                        ids: false,
                        relay_call: None,
                        owner: Some(("PqzAuth", "pqzAuth", auth)),
                        key_index: U256::ZERO,
                        target: None,
                    },
                    None,
                    reads.hash_carry(hash_carry(&r.slot0)),
                    verdict,
                )?;
                if !variants.is_empty() {
                    let set = prepared.t.gas_variants.set(variants);
                    set.map_err(|_| SdkError::Internal)?;
                }
                if let Some(tag) = tag {
                    let attempt = attempt(earlier.as_ref(), &prepared, hex(&tag), beside);
                    let set = prepared.t.attempt.set(attempt);
                    set.map_err(|_| SdkError::Internal)?;
                }
                opens.mark(&prepared);
                Ok(prepared)
            })
            .await
    }
}

/// The legs of an op 7 (CTR-UA-0029, T26 B2-2, as `zether::proved`): `decoys` drawn uniformly from the registry line's `0x0142`
/// lists ([`crate::line::decoy_lists`], each key once), never the holder `ua`, a real recipient or (core-l0 F-2) the token's auditor
/// when the transfer carries its copies, of amount 0, then every leg's position shuffled; both draws by the facade's
/// `pickDecoys` (its CSPRNG), on public data only. The whole list is the candidates, so the exclusion needs no larger sample.
/// `never` are the payment's other parties, no decoy of it. A payment built again draws nothing: its legs are its earlier attempt's ([`drawn`]'s caller).
pub(super) async fn drawn(
    sdk: &Sdk,
    key: &HolderKey,
    (chain, token, ua): (&str, &str, &W),
    legs: &[(W, u64)],
    decoys: u32,
    never: &[W],
) -> Result<Vec<(W, u64)>, SdkError> {
    let real: Vec<W> = legs.iter().map(|l| l.0).collect();
    let mut all = real.clone();
    if decoys > 0 {
        let (registry, pool) = crate::line::bound(sdk, chain)?;
        let cands = crate::line::distinct_by_key(&crate::line::decoy_lists(&pool, registry).await?);
        let mut exclude = vec![*ua];
        exclude.extend(&real);
        exclude.extend(never);
        exclude.extend(super::pqz::auditor_party(sdk, chain, token).await?);
        let count = usize::try_from(decoys).map_err(|_| SdkError::Argument)?;
        all.extend(picked(sdk, key, &cands, &exclude, count).await?);
    }
    let order = picked(sdk, key, &all, &[], all.len()).await?;
    Ok(owing(&order, legs))
}

/// The legs `order`, each with what `legs` owe it: a decoy, 0.
pub(super) fn owing(order: &[W], legs: &[(W, u64)]) -> Vec<(W, u64)> {
    let owes = |u: &W| legs.iter().find(|l| l.0 == *u).map_or((*u, 0), |l| *l);
    order.iter().map(owes).collect()
}

/// `count` of `from` but `exclude`, in a drawn order; none asked of the facade for 0.
async fn picked(
    sdk: &Sdk,
    key: &HolderKey,
    from: &[W],
    exclude: &[W],
    count: usize,
) -> Result<Vec<W>, SdkError> {
    if count == 0 {
        return Ok(vec![]);
    }
    let hx = |v: &[W]| v.iter().map(|u| hex(u)).collect::<Vec<_>>();
    let req = json!({"candidates": hx(from), "exclude": hx(exclude), "count": count});
    // a draw is of no token and uses no key
    let none = ([0; 32], [0; 32]);
    let d = key.call(sdk, none, "pickDecoys", &req).await?;
    let l = d.get("decoys").and_then(Value::as_array);
    let l = l.filter(|l| l.len() == count).ok_or(SdkError::Internal)?;
    l.iter()
        .map(|x| w32(x.as_str().ok_or(SdkError::Internal)?))
        .collect()
}
