// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether operations (spec §9.1, §21; plan T15): one `prepare_<op>` per `(struct, zether)` pair built so far, each a prepared
//! operation of [`crate::op`]. The proofs run in `ua-rs`'s Zether facade (`call`: `uaEnvelope`, `proveTransfer`, `proveBurn`,
//! `namedCall`) over the reading layer's words of one final block ([`super::read`]); the typed message is the facade's
//! `namedCall` and must give the digest `scaas-ua`'s typed data gives (two builders, one digest, else `Internal`); a transfer with a
//! second auditor has the one builder, `scaas-ua`'s typed data, and the token alone checks its digest. The Zether UA
//! (`KeyRef::Ua { kind: 0x0141, index: 0 }`) signs through `scaas-ua`'s `sign_scaas` (its check first) by [`ZetherSigner`],
//! which signs only the digest `submit` approved. The plaintext amount and recipient are reviewed as `Request` fields: the
//! signed struct holds them encrypted. The order (CLI-SDK-0010, core-l0 T5a): every request of a proof's `prepare` (the words,
//! the lane's nonce, the chain's time: [`Op::reads`]) precedes the facade's prove call; after it the operation is built
//! offline ([`Op::build`]) and nothing is sent. UNAUDITED.
use super::second_shared::unsupported;
use super::zether_second::{payees, reviewed, SecondAsk, SecondProof, TransferForm, TRANSFER};
use super::zether_tax::num;
use super::{at, call, handle, read, set, ZetherSecondAuditor, ZetherSecondReview, ZETHER_KIND};
use crate::op::rebuild::{self, attempt, payment_words, reopened, Owed};
use crate::op::{addr20, dec, evm, field, hex, state, unhex, Draft, KeyRef, Op, Prepared, Source};
use crate::wallet::Envelope;
use crate::{Sdk, SdkError};
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::wallet::{SignRequest, Signer};
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex, PoisonError};

const ZERO20: &str = "0x0000000000000000000000000000000000000000";
/// The purposes a Zether UA signs a SCaaS struct under (`sign_scaas`'s choices).
const PURPOSES: [&str; 4] = ["metatx", "payee-fee", "trade", "zether-owner"];

/// The Zether UA as a `scaas-ua` signer: the facade's `uaSig` over the one digest [`ZetherSigner::approve`] set, under the
/// purpose whose `uaMessage` is the one asked for; anything else is `Argument`.
pub struct ZetherSigner {
    key: ZetherKey,
    digest: Mutex<Option<[u8; 32]>>,
}

impl ZetherSigner {
    pub(crate) fn new(key: ZetherKey) -> Self {
        ZetherSigner {
            key,
            digest: Mutex::new(None),
        }
    }
    pub(crate) fn ua(&self) -> [u8; 32] {
        self.key.ua()
    }
    /// `Y`, the registration's key data.
    pub(crate) fn y(&self) -> Vec<u8> {
        self.key.y()
    }
    /// The signature of this UA's own payment KEM record once `shown` equals it (`ZetherKey::sign_payment_kem_record`).
    pub(crate) fn sign_payment_kem_record(
        &self,
        key: &scaas_ua::wallet::PaymentKemKey,
        shown: &scaas_ua::wallet::KemVersionShown,
    ) -> Result<Vec<u8>, SdkError> {
        Ok(self.key.sign_payment_kem_record(key, shown)?)
    }
    /// The registration's key data (`Y`) and its portable PoP (`pop` v2 over the registration of no attributes), by the
    /// facade's `pop` (plan T13).
    pub(crate) fn pop(&self) -> Result<(Vec<u8>, Vec<u8>), SdkError> {
        let out = self.key.call("pop", br#"{"curve":"bls12381"}"#)?;
        let v: Value = serde_json::from_str(&out).map_err(|_| SdkError::Internal)?;
        let get = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .ok_or(SdkError::Internal)
                .and_then(unhex)
        };
        Ok((get("Y")?, get("pop")?))
    }
    /// The digest `submit` checked: the only one this signer signs.
    pub(crate) fn approve(&self, d: [u8; 32]) {
        *self.digest.lock().unwrap_or_else(PoisonError::into_inner) = Some(d);
    }
}

impl Signer for ZetherSigner {
    /// A Zether key signs its account's own structs, never beside a pool handle: no store to compare. It serves `UaMsg` only
    /// (`sign_request` refuses every other request), so no pool struct reaches it (review F6).
    fn wallet_store(&self) -> Option<scaas_ua::wallet::StoreId> {
        None
    }
    fn key_ref(&self) -> scaas_ua::wallet::KeyRef {
        scaas_ua::wallet::KeyRef::Ua {
            kind: ZETHER_KIND,
            key_data: self.key.y(),
        }
    }

    fn sign_request(&self, req: &SignRequest) -> scaas_ua::wallet::Result<Vec<u8>> {
        use scaas_ua::wallet::Error;
        let SignRequest::UaMsg { kind, ua_msg, .. } = req else {
            return Err(Error::Argument);
        };
        let d =
            (*self.digest.lock().unwrap_or_else(PoisonError::into_inner)).ok_or(Error::Argument)?;
        if *kind != ZETHER_KIND {
            return Err(Error::Argument);
        }
        for p in PURPOSES {
            if scaas_ua::ua_message(ZETHER_KIND, &scaas_ua::purpose_tag(p)?, &d)? == *ua_msg {
                let out = self.key.call(
                    "uaSig",
                    json!({"curve": "bls12381", "purpose": p, "digest": hex(&d)})
                        .to_string()
                        .as_bytes(),
                )?;
                let v: Value = serde_json::from_str(&out).map_err(|_| Error::Argument)?;
                let sig = v
                    .get("sig")
                    .and_then(Value::as_str)
                    .ok_or(Error::Argument)?;
                return unhex(sig).map_err(|_| Error::Argument);
            }
        }
        Err(Error::Argument)
    }
}

// --- the rows without a proof: `wallet`'s plain path, the contract's domain must be a Zether token's ---

/// `zether_shield` (`UAShield` on a Zether token): `amount` of the signer's public balance into `to_ua`'s pending balance.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherShield {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub to_ua: String,
    pub amount: String,
    pub envelope: Envelope,
}

/// `zether_wrap_shield` (`WrapShield` on a Zether token): wrap `amount_in` of `underlying` and shield it to `to_ua`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherWrapShield {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub underlying: String,
    pub amount_in: String,
    pub to_ua: String,
    /// the client's record that the underlying charges the sender a fee on top of the amount (PWR-0015): set, the request is
    /// refused `UnderlyingFeeOnTop` before anything is read, built or signed
    pub underlying_fee_on_top: bool,
    pub envelope: Envelope,
}

/// `UARollOver`: roll `ua`'s pending balance over (`n`: the entries to take).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherRollOver {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub ua: String,
    pub n: String,
    pub envelope: Envelope,
}

/// `UARollOverBatch`: roll each of `uas` over.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherRollOverBatch {
    pub signer: KeyRef,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub uas: Vec<String>,
    pub envelope: Envelope,
}

// --- the rows with a proof ---

/// The sender's auditor choice on a Zether transfer (CTR-ZTH-0042's SDK surface; core-l0 CZT-7, ZP-CZT-2): in JSON `"include"`
/// or `"omit"`. Absent, the token's mode decides: FULL and OPTIONAL include, NONE omits (the bytes of every token before the
/// field). Given, OPTIONAL follows it (`Omit`: the statement's `Y_a = O`, every `C_aud = O`); `Omit` on FULL and `Include` on
/// NONE are `Argument` before any proof. The resolved choice is the review field `auditor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(rename_all = "lowercase")]
pub enum ZetherAuditorChoice {
    Include,
    Omit,
}

/// Whose auditor a payment names on a token with an auditor list (ABS-0002, ABS-0012): what the assignments resolve for the
/// sender or for the recipient at the build read, or one auditor of the list by its UA. On a token without a list each is the
/// shared auditor. The multi-recipient form takes `Recipient` when its recipients share one auditor, else
/// `AuditorNotAssigned`: [`super::Confidential::zether_payment_auditors`] says which recipients go together.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[serde(rename_all = "lowercase")]
pub enum ZetherAuditorOf {
    #[default]
    Sender,
    Recipient,
    Listed {
        ua: String,
    },
}

/// What [`super::Confidential::zether_payment_auditors`] resolves: a payment from `from_ua` to `to_uas`, its two options as on
/// [`ZetherTransfer`]. Public data, no key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherPaymentAuditors {
    pub chain: String,
    pub token: String,
    pub from_ua: String,
    pub to_uas: Vec<String>,
    pub auditor_of: Option<ZetherAuditorOf>,
    pub auditor_check: u8,
}

/// One transfer to build: the auditor it names, how it was chosen (`sender:own`, `recipient:shared`, `listed`, …) and its
/// recipients.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ZetherPaymentAuditor {
    pub auditor_ua: String,
    pub chosen: String,
    pub to_uas: Vec<String>,
}

// CLI-SDK-0002: a log line never holds the amount, nor which legs are decoys and how many
crate::text::name_only!(ZetherTransfer, ZetherLeg, ZetherTransferMulti);

/// `UAZetherTransferSingle`: `amount` from the holder's Zether account (`seed`, `account`) to `to_ua` (a registered Zether
/// UA), the proof valid until block `valid_until_block`.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTransfer {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub to_ua: String,
    pub amount: String,
    pub valid_until_block: u64,
    pub envelope: Envelope,
    /// the BSGS bits of the balance the proof needs (`None`: the facade's defaults)
    pub table_bits: Option<u32>,
    pub bound_bits: Option<u32>,
    /// the auditor choice ([`ZetherAuditorChoice`]; `None`: the token's mode decides)
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub auditor: Option<ZetherAuditorChoice>,
    /// whose auditor the payment names ([`ZetherAuditorOf`]; `None`: the sender's)
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub auditor_of: Option<ZetherAuditorOf>,
    /// the check flag the sender signs (ABS-0015): 0 none, 1 the auditor is the sender's, 2 every recipient's
    #[cfg_attr(feature = "uniffi", uniffi(default = 0))]
    #[serde(default)]
    pub auditor_check: u8,
    /// the refused payment this one builds again, by its operation id: built on its nonce. Once that is spent: `PaymentLanded` where
    /// one of its attempts landed, `PaymentNonceSpent` where another operation took it
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub rebuilds: Option<String>,
}

/// `UAZetherUnshield`: `amount` out of the holder's Zether account to `recipient` (a 32-byte id).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherUnshield {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub recipient: String,
    pub amount: String,
    pub valid_until_block: u64,
    pub envelope: Envelope,
    pub table_bits: Option<u32>,
    pub bound_bits: Option<u32>,
    /// always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
    /// anything is read (SAU-0070)
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<String>,
}

/// `UAZetherUnshieldUnwrap` (`WRAPPED_ZETHER`): `amount` out of the holder's Zether account, unwrapped by leg `underlying` to
/// `recipient` (a 32-byte id: a native address zero-padded, or a derived UA in the leg's own ledger), at least `min_out` of
/// the leg. The burn proof binds `recipient` and `amount` (the contract's `unshieldWith(b, proof, x.amount, x.recipient, …)`);
/// the relayed form binds the envelope, never `unwrapBinding` (the direct call's).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherUnshieldUnwrap {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub underlying: String,
    pub recipient: String,
    pub amount: String,
    pub min_out: String,
    pub valid_until_block: u64,
    pub envelope: Envelope,
    pub table_bits: Option<u32>,
    pub bound_bits: Option<u32>,
    /// always absent: no form of this call has a second auditor, and one that is asked for is `SecondAuditorFormUnsupported`, before
    /// anything is read (SAU-0070)
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<String>,
}

/// One real recipient of a multi-recipient transfer: a registered Zether UA and its amount.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherLeg {
    pub to_ua: String,
    pub amount: String,
}

/// `UAZetherTransfer` / `UAZetherTransferCompact`: the real `recipients` and `decoys` legs of amount 0 drawn uniformly from
/// the registry's `0x0141` list (CTR-UA-0029, the default), every leg's position shuffled. `decoy_fee`: the per-leg fee the
/// token pays (decimal, `"0"` none; the token's `minDecoyFee` is the contract's check). `ua_signer_gas`: the Zether UA's
/// verify gas the prover's gas-cap check adds for the relayed build (zether-prover `uaSignerGas`), the app's figure: a verify
/// row for `0x0141` in the gas tables (chain → module → reference) wins over it (owner 2026-11-19, P1).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherTransferMulti {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    pub batch: String,
    pub recipients: Vec<ZetherLeg>,
    pub decoys: u32,
    pub decoy_fee: String,
    pub ua_signer_gas: u64,
    pub valid_until_block: u64,
    pub envelope: Envelope,
    pub table_bits: Option<u32>,
    pub bound_bits: Option<u32>,
    /// the auditor choice ([`ZetherAuditorChoice`]; `None`: the token's mode decides)
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub auditor: Option<ZetherAuditorChoice>,
    /// whose auditor the payment names ([`ZetherAuditorOf`]; `None`: the sender's)
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub auditor_of: Option<ZetherAuditorOf>,
    /// the check flag the sender signs (ABS-0015): 0 none, 1 the auditor is the sender's, 2 every recipient's
    #[cfg_attr(feature = "uniffi", uniffi(default = 0))]
    #[serde(default)]
    pub auditor_check: u8,
    /// the refused payment this one builds again, by its operation id: built on its nonce. Once that is spent: `PaymentLanded` where
    /// one of its attempts landed, `PaymentNonceSpent` where another operation took it
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub rebuilds: Option<String>,
    /// a second auditor for this payment alone ([`ZetherSecondAuditor`]; `None`: none, and the SDK never proposes one): the payment is
    /// then `UAZetherTransferSecondAuditor`, reviewed first by [`super::Confidential::zether_transfer_second_auditor_review`]
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub second_auditor: Option<ZetherSecondAuditor>,
}

/// The owner's roll-over (`ZetherRollOver`, its direct call `mtxRollOverSigned`; or with `relayed`, `UARollOverSigned`): every
/// pending entry up to the account's `pendingSeq` at the final block, signed by the Zether UA under `zether-owner` (owner
/// 2026-11-19, C3).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherOwnerRollOver {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    pub valid_until_block: u64,
}

/// The owner's roll-over mode (`ZetherSetRollOverMode`; or `UASetRollOverMode`): `mode` 0 PUBLIC, 1 OWNER_ONLY.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherOwnerSetMode {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    pub token: String,
    pub mode: u8,
    pub valid_until_block: u64,
}

/// The envelope of an owner statement's relayed form (`UARollOverSigned`, `UASetRollOverMode`): the Zether UA's own lane.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct OwnerRelay {
    pub batch: String,
    pub envelope: Envelope,
}

fn w32(s: &str) -> Result<[u8; 32], SdkError> {
    unhex(&s.to_ascii_lowercase())?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

/// The owner statement: a roll-over, or a mode change to the mode given.
#[derive(Clone, Copy)]
enum Owner {
    Roll,
    Mode(u8),
}

/// What a proof needs beside the words.
struct Proof {
    name: &'static str,
    cmd: &'static str,
    seed: String,
    account: u32,
    chain: String,
    token: String,
    batch: String,
    envelope: Envelope,
    /// the UAs whose registered `Y` the proof takes (the recipient of a transfer)
    others: Vec<[u8; 32]>,
    /// a multi-recipient transfer: each real recipient's UA and amount, and the decoy count (the legs are read and shuffled)
    multi: Option<(Vec<Owed>, u32)>,
    /// tokens the operation touches besides the Zether token (an unwrap's leg)
    touched: Vec<[u8; 20]>,
    /// the command's own fields (`amount`, `recipient`, …) and those `namedCall` takes
    fields: Map<String, Value>,
    named: Map<String, Value>,
    review: Vec<crate::op::ReviewField>,
    valid_until_block: u64,
    bsgs: (Option<u32>, Option<u32>),
    /// a transfer's auditor choice (a burn: `None`, and the auditor key is never taken)
    auditor: Option<ZetherAuditorChoice>,
    /// a transfer's auditor by name, its check flag, and the payment it builds again (a burn: the defaults)
    of: ZetherAuditorOf,
    check: u8,
    rebuilds: Option<String>,
    second: Option<SecondAsk>,
}

/// What a payment gives: the operation, or of a review what it would do.
enum Done {
    Built(Arc<Prepared>),
    Shown(ZetherSecondReview),
}

impl Done {
    fn built(self) -> Result<Arc<Prepared>, SdkError> {
        match self {
            Done::Built(p) => Ok(p),
            Done::Shown(_) => Err(SdkError::Internal),
        }
    }
}

/// The facade's draw `req` (`pickDecoys`, its CSPRNG).
async fn picked(
    sdk: &Sdk,
    (seed, account): (&str, u32),
    req: Value,
) -> Result<Vec<[u8; 32]>, SdkError> {
    let d = call(sdk, handle(sdk, seed, account)?, "pickDecoys", req).await?;
    let l = at(&d, &["decoys"])?.as_array().ok_or(SdkError::Internal)?;
    l.iter()
        .map(|x| w32(x.as_str().ok_or(SdkError::Internal)?))
        .collect()
}

/// The payments of this module that name an auditor.
const PAYMENTS: [&str; 4] = [
    "UAZetherTransferSingle",
    "UAZetherTransfer",
    "UAZetherTransferCompact",
    TRANSFER,
];

/// The parties whose auditor `named` compares, and the UA it looks up: what the build read asks of the list.
fn asked(
    of: &ZetherAuditorOf,
    check: u8,
    from: &[u8; 32],
    to: &[[u8; 32]],
) -> Result<read::Asked, SdkError> {
    let mut parties = vec![];
    if check == 1 || *of == ZetherAuditorOf::Sender {
        parties.push(*from);
    }
    if check == 2 || *of == ZetherAuditorOf::Recipient {
        parties.extend_from_slice(to);
    }
    let listed = match of {
        ZetherAuditorOf::Listed { ua } => Some(w32(ua)?),
        _ => None,
    };
    Ok(read::Asked {
        parties,
        listed,
        second: None,
    })
}

/// The auditor a payment from `from` to `to` names, how it was chosen, checked as the contract checks `check` (ABS-0015):
/// under 2 for each of `legs`, the decoys too. `AuditorNotListed`: the UA named itself is not on the list; `AuditorNotAssigned`:
/// the recipients' auditors differ, or the flag would not pass; `Argument`: a flag above 2.
pub(super) fn named<'a>(
    a: &'a read::Auditors,
    of: &ZetherAuditorOf,
    check: u8,
    from: &[u8; 32],
    to: &[[u8; 32]],
    legs: &[[u8; 32]],
) -> Result<(&'a read::Auditor, &'static str), SdkError> {
    use read::Level::{Group, Own, Shared};
    let all = |n: &read::Auditor, of: &[[u8; 32]]| {
        of.iter()
            .try_fold(true, |ok, p| Ok::<_, SdkError>(ok && a.of(p)?.0.ua == n.ua))
    };
    let (n, chosen) = match of {
        ZetherAuditorOf::Sender => {
            let (n, l) = a.of(from)?;
            let chosen = match l {
                Shared => "sender:shared",
                Group => "sender:group",
                Own => "sender:own",
            };
            (n, chosen)
        }
        ZetherAuditorOf::Recipient => {
            let (n, l) = a.of(to.first().ok_or(SdkError::Argument)?)?;
            if !all(n, to)? {
                return Err(SdkError::AuditorNotAssigned);
            }
            let chosen = match l {
                Shared => "recipient:shared",
                Group => "recipient:group",
                Own => "recipient:own",
            };
            (n, chosen)
        }
        ZetherAuditorOf::Listed { ua } => {
            let n = a.listed(&w32(ua)?).ok_or(SdkError::AuditorNotListed)?;
            (n, "listed")
        }
    };
    let holds = match check {
        0 => true,
        1 => all(n, &[*from])?,
        2 => all(n, legs)?,
        _ => return Err(SdkError::Argument),
    };
    if !holds {
        return Err(SdkError::AuditorNotAssigned);
    }
    Ok((n, chosen))
}

/// The envelope `e` of a payment from `ua` on the lane and nonce given, as the facade names its fields, and the word that
/// binds a proof to it. `at`: the chain id, the chain UID and the token.
pub(super) async fn binding(
    sdk: &Sdk,
    (seed, account): (&str, u32),
    at_token: &(u64, String, String),
    ua: &[u8; 32],
    (batch, nonce): (alloy::primitives::U256, alloy::primitives::U256),
    e: &Envelope,
) -> Result<(Value, [u8; 32]), SdkError> {
    // canonical (an unbound relayer / fee recipient is 0, `MetaTxLib.canon`): what the binding is taken over
    let bound = |bit: u32, a: &Option<String>| {
        if e.mode & bit != 0 {
            a.clone().unwrap_or_else(|| ZERO20.into())
        } else {
            ZERO20.into()
        }
    };
    let (relayer, fee_recipient) = (bound(1, &e.relayer), bound(2, &e.fee_recipient));
    let env = json!({"from": hex(ua), "batch": batch.to_string(), "nonce": nonce.to_string(),
        "validUntil": e.valid_until.to_string(), "mode": e.mode, "relayer": relayer, "fee": e.fee,
        "feeRecipient": fee_recipient});
    let mut meta = env.clone();
    set(&mut meta, "batch", json!(hex(&batch.to_be_bytes::<32>())))?;
    let (chain_id, chain_uid, token) = at_token;
    let req = json!({"chainId": chain_id, "chainUid": chain_uid, "token": token, "meta": meta});
    let b = call(sdk, handle(sdk, seed, account)?, "uaEnvelope", req).await?;
    let word = at(&b, &["binding"])?.as_str().ok_or(SdkError::Internal)?;
    Ok((env, w32(word)?))
}

/// Whether a transfer on a token of `auditorMode` `mode` (0 NONE, 1 FULL, 2 OPTIONAL) with auditor key `y_aud` carries the
/// auditor's copies (CTR-ZTH-0042, CTR-ZTH-0049; core-l0 CZT-7): the choice `given`, else the mode's. `Argument`: `Omit` on FULL,
/// `Include` on NONE, an auditor-carrying mode without a key, an unknown mode.
pub(super) fn auditor_on(
    mode: u8,
    y_aud: Option<&[u8]>,
    given: Option<ZetherAuditorChoice>,
) -> Result<bool, SdkError> {
    use ZetherAuditorChoice::{Include, Omit};
    match (mode, given) {
        (0, None | Some(Omit)) | (2, Some(Omit)) => Ok(false),
        (1 | 2, None | Some(Include)) => y_aud.map(|_| true).ok_or(SdkError::Argument),
        _ => Err(SdkError::Argument),
    }
}

impl super::Confidential {
    #[allow(clippy::too_many_arguments)]
    async fn plain(
        &self,
        name: &'static str,
        signer: KeyRef,
        chain: String,
        token: String,
        batch: String,
        fields: Map<String, Value>,
        env: Envelope,
    ) -> Result<Arc<Prepared>, SdkError> {
        let wallet = self.sdk.wallet();
        let of = (name, Some("zether"));
        wallet
            .plain(of, signer, chain, token, batch, fields, env)
            .await
    }

    /// Prepares `zether_shield` (`UAShield` on a Zether token; spec §9.1): `ChainProfileMismatch`, `Argument` (not a Zether token).
    pub async fn prepare_zether_shield(&self, r: ZetherShield) -> Result<Arc<Prepared>, SdkError> {
        let mut f = Map::new();
        f.insert("toUA".into(), json!(r.to_ua));
        f.insert("amount".into(), json!(r.amount));
        self.plain(
            "UAShield", r.signer, r.chain, r.token, r.batch, f, r.envelope,
        )
        .await
    }

    /// Prepares `zether_wrap_shield` (`WrapShield` on a Zether token).
    pub async fn prepare_zether_wrap_shield(
        &self,
        r: ZetherWrapShield,
    ) -> Result<Arc<Prepared>, SdkError> {
        if r.underlying_fee_on_top {
            return Err(SdkError::UnderlyingFeeOnTop);
        }
        let mut f = Map::new();
        f.insert("underlying".into(), json!(r.underlying));
        f.insert("amountIn".into(), json!(r.amount_in));
        f.insert("toUA".into(), json!(r.to_ua));
        self.plain(
            "WrapShield",
            r.signer,
            r.chain,
            r.token,
            r.batch,
            f,
            r.envelope,
        )
        .await
    }

    /// Prepares `UARollOver`.
    pub async fn prepare_zether_roll_over(
        &self,
        r: ZetherRollOver,
    ) -> Result<Arc<Prepared>, SdkError> {
        let mut f = Map::new();
        f.insert("ua".into(), json!(r.ua));
        f.insert("n".into(), json!(r.n));
        self.plain(
            "UARollOver",
            r.signer,
            r.chain,
            r.token,
            r.batch,
            f,
            r.envelope,
        )
        .await
    }

    /// Prepares `UARollOverBatch`.
    pub async fn prepare_zether_roll_over_batch(
        &self,
        r: ZetherRollOverBatch,
    ) -> Result<Arc<Prepared>, SdkError> {
        let mut f = Map::new();
        f.insert("uas".into(), json!(r.uas));
        self.plain(
            "UARollOverBatch",
            r.signer,
            r.chain,
            r.token,
            r.batch,
            f,
            r.envelope,
        )
        .await
    }

    /// Prepares `UAZetherTransferSingle` (spec §9.1): the words of the holder and the recipient's registered `Y` read at the
    /// final block (§9.4), the proof by the facade, the typed message by its `namedCall`. `WalletLocked`, `ChainUnknown`,
    /// `ChainProfileMismatch`, `Argument` (a word set that does not check, a balance below the amount), the pool's codes.
    pub async fn prepare_zether_transfer(
        &self,
        r: ZetherTransfer,
    ) -> Result<Arc<Prepared>, SdkError> {
        let to = w32(&r.to_ua)?;
        let mut fields = Map::new();
        fields.insert("amount".into(), json!(r.amount));
        self.proved(Proof {
            name: "UAZetherTransferSingle",
            cmd: "proveTransfer",
            seed: r.seed,
            account: r.account,
            chain: r.chain,
            token: r.token,
            batch: r.batch,
            envelope: r.envelope,
            others: vec![to],
            multi: None,
            touched: vec![],
            fields,
            named: Map::new(),
            review: vec![
                field("request.to", &r.to_ua, &r.to_ua, Source::Request),
                field("request.amount", &r.amount, &r.amount, Source::Request),
            ],
            valid_until_block: r.valid_until_block,
            bsgs: (r.table_bits, r.bound_bits),
            auditor: r.auditor,
            of: r.auditor_of.unwrap_or_default(),
            check: r.auditor_check,
            rebuilds: r.rebuilds,
            second: None,
        })
        .await?
        .built()
    }

    /// Prepares `UAZetherUnshield` (spec §9.1): as [`Self::prepare_zether_transfer`], the proof a burn of `amount` to `recipient`.
    /// A derived recipient without a record is `ReceiverUnregistered`, one of a kind that does not sign `ReceiverKindNotAccepted`,
    /// both before the balance is read or anything is proved.
    pub async fn prepare_zether_unshield(
        &self,
        r: ZetherUnshield,
    ) -> Result<Arc<Prepared>, SdkError> {
        unsupported(r.second_auditor.as_ref())?;
        w32(&r.recipient)?;
        let mut fields = Map::new();
        fields.insert("amount".into(), json!(r.amount));
        fields.insert("recipient".into(), json!(r.recipient));
        let named = fields.clone();
        self.proved(Proof {
            name: "UAZetherUnshield",
            cmd: "proveBurn",
            seed: r.seed,
            account: r.account,
            chain: r.chain,
            token: r.token,
            batch: r.batch,
            envelope: r.envelope,
            others: vec![],
            multi: None,
            touched: vec![],
            fields,
            named,
            review: vec![],
            valid_until_block: r.valid_until_block,
            bsgs: (r.table_bits, r.bound_bits),
            auditor: None,
            of: ZetherAuditorOf::Sender,
            check: 0,
            rebuilds: None,
            second: None,
        })
        .await?
        .built()
    }

    /// Prepares `UAZetherUnshieldUnwrap` (spec §9.1): the burn proof of `amount` to the unwrap's `recipient`, the `Unwrap` leg
    /// signed in the struct. The recipient is checked as [`Self::prepare_zether_unshield`]'s.
    pub async fn prepare_zether_unshield_unwrap(
        &self,
        r: ZetherUnshieldUnwrap,
    ) -> Result<Arc<Prepared>, SdkError> {
        unsupported(r.second_auditor.as_ref())?;
        w32(&r.recipient)?;
        let underlying = addr20(&r.underlying.to_ascii_lowercase())?;
        let mut fields = Map::new();
        fields.insert("amount".into(), json!(r.amount));
        fields.insert("recipient".into(), json!(r.recipient));
        let mut named = Map::new();
        named.insert(
            "unwrap".into(),
            json!({"underlying": hex(&underlying), "recipient": r.recipient.to_ascii_lowercase(), "amount": r.amount,
                "minOut": r.min_out}),
        );
        self.proved(Proof {
            name: "UAZetherUnshieldUnwrap",
            cmd: "proveBurn",
            seed: r.seed,
            account: r.account,
            chain: r.chain,
            token: r.token,
            batch: r.batch,
            envelope: r.envelope,
            others: vec![],
            multi: None,
            touched: vec![underlying],
            fields,
            named,
            review: vec![],
            valid_until_block: r.valid_until_block,
            bsgs: (r.table_bits, r.bound_bits),
            auditor: None,
            of: ZetherAuditorOf::Sender,
            check: 0,
            rebuilds: None,
            second: None,
        })
        .await?
        .built()
    }

    /// Prepares `UAZetherTransfer` (spec §9.1): [`ZetherTransferMulti`]'s legs, stored in the token's form (a COMPACT token's
    /// commit-reveal, else the bundle).
    pub async fn prepare_zether_transfer_multi(
        &self,
        r: ZetherTransferMulti,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.multi("UAZetherTransfer", r, false).await?.built()
    }

    /// Prepares `UAZetherTransferCompact` (spec §9.1): as [`Self::prepare_zether_transfer_multi`], commit-reveal always.
    pub async fn prepare_zether_transfer_compact(
        &self,
        r: ZetherTransferMulti,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.multi("UAZetherTransferCompact", r, false)
            .await?
            .built()
    }

    /// Everything the transfer `r` with a second auditor will do ([`ZetherTransferMulti::second_auditor`]), before anything of it is
    /// drawn, proven or signed: the payees, the token's auditor, who the second one is, where the token has its key, that it is
    /// public on the payment, what it reads, and its reference. The payment takes the word of it in [`ZetherSecondAuditor::confirm`].
    /// `compact`: of [`Self::prepare_zether_transfer_compact`]. `Argument`: no second auditor. That call's refusals:
    /// `SecondAuditorRequired`, `SecondAuditorKeyMissing` and `SecondAuditorAsParty` as the token names them; `GasUnquoted` on a chain
    /// without a measured row of this form; `TX_EXCEEDS_CHAIN_LIMIT`.
    pub async fn zether_transfer_second_auditor_review(
        &self,
        r: ZetherTransferMulti,
        compact: bool,
    ) -> Result<ZetherSecondReview, SdkError> {
        if r.second_auditor.is_none() {
            return Err(SdkError::Argument);
        }
        let name = match compact {
            true => "UAZetherTransferCompact",
            false => "UAZetherTransfer",
        };
        match self.multi(name, r, true).await? {
            Done::Shown(s) => Ok(s),
            Done::Built(_) => Err(SdkError::Internal),
        }
    }

    /// The auditor a payment would name and how it is chosen, to show before it is proven (ABS-0012): one row for each transfer
    /// to build, so with `Recipient` one per auditor its recipients resolve to. Reads public words at the final block under the
    /// rule for a read that feeds a decryption; no key. Empty on a token without an auditor. `AuditorNotListed`,
    /// `AuditorNotAssigned` as the payment itself; `Argument`: no recipient, a flag above 2; `TokenUncatalogued`.
    pub async fn zether_payment_auditors(
        &self,
        r: ZetherPaymentAuditors,
    ) -> Result<Vec<ZetherPaymentAuditor>, SdkError> {
        let from = w32(&r.from_ua)?;
        let to = r
            .to_uas
            .iter()
            .map(|u| w32(u))
            .collect::<Result<Vec<_>, _>>()?;
        let of = r.auditor_of.unwrap_or_default();
        if to.is_empty() || r.auditor_check > 2 {
            return Err(SdkError::Argument);
        }
        let ask = asked(&of, r.auditor_check, &from, &to)?;
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let s = read::candidates(&sdk, &r.chain, &r.token, 0, &ask, false).await?;
                let mut out: Vec<ZetherPaymentAuditor> = vec![];
                if s.auditor_mode == 0 {
                    return Ok(out);
                }
                let one = if of == ZetherAuditorOf::Recipient {
                    1
                } else {
                    to.len()
                };
                for part in to.chunks(one) {
                    let (a, how) = named(&s.auditors, &of, r.auditor_check, &from, part, part)?;
                    let (ua, uas) = (hex(&a.ua), part.iter().map(|u| hex(u)));
                    match out.iter_mut().find(|x| x.auditor_ua == ua) {
                        Some(x) => x.to_uas.extend(uas),
                        None => out.push(ZetherPaymentAuditor {
                            auditor_ua: ua,
                            chosen: how.into(),
                            to_uas: uas.collect(),
                        }),
                    }
                }
                Ok(out)
            })
            .await
    }

    async fn multi(
        &self,
        name: &'static str,
        r: ZetherTransferMulti,
        review_only: bool,
    ) -> Result<Done, SdkError> {
        // ZP-CZT-3 (core-l0 T5b): `1 ≤ recipients + decoys ≤ MAX_RECIPIENTS` (the sum checked), before any field or request
        let n = u64::try_from(r.recipients.len())
            .ok()
            .and_then(|n| n.checked_add(u64::from(r.decoys)));
        if !n.is_some_and(|n| (1..=zether_prover::zether::MAX_RECIPIENTS as u64).contains(&n)) {
            return Err(SdkError::Argument);
        }
        let second = match &r.second_auditor {
            Some(s) => Some((s.named(review_only)?, num(&r.decoy_fee)?)),
            None => None,
        };
        // SAU-0003: one payee pays no decoy fee
        if n == Some(1) && second.as_ref().is_some_and(|(_, fee)| *fee != 0) {
            return Err(SdkError::Argument);
        }
        let mut legs = Vec::with_capacity(r.recipients.len());
        let mut review = Vec::new();
        for (i, l) in r.recipients.iter().enumerate() {
            legs.push((w32(&l.to_ua)?, l.amount.clone()));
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
        let d = r.decoys.to_string();
        review.push(field("request.decoys", &d, &d, Source::Derived));
        let mut fields = Map::new();
        fields.insert("decoyFee".into(), json!(r.decoy_fee));
        // P1 (owner 2026-11-19): the gas table's verify row of the Zether UA in the lookup order (chain → module →
        // reference), else the request's figure
        let (chain_profile, _, _) = evm(&self.sdk, &r.chain)?;
        let (ua_gas, _) = crate::op::gas::verify_or(
            &chain_profile.gas,
            &chain_profile.gas_opt_in,
            &self.sdk.gas_tables,
            ZETHER_KIND,
            r.ua_signer_gas,
        );
        fields.insert("uaSignerGas".into(), json!(ua_gas));
        // the chain's own cap, null on a chain without one: the prover refuses by name what does not fit it. Never under 2^24:
        // the prover's table is a reference (forge's), so on a chain with a lower cap the chain's own gas rows refuse, by name
        // and before the proof
        let cap = (chain_profile.tx_gas_cap)
            .map(|c| c.max(zether_prover::zether::TX_GAS_CAP).to_string());
        fields.insert("txGasCap".into(), json!(cap));
        let second = second.map(|(named, decoy_fee)| SecondAsk {
            named,
            review_only,
            commit: name == "UAZetherTransferCompact",
            decoy_fee,
            signer_gas: ua_gas,
        });
        self.proved(Proof {
            name: if second.is_some() { TRANSFER } else { name },
            cmd: "proveTransferMulti",
            seed: r.seed,
            account: r.account,
            chain: r.chain,
            token: r.token,
            batch: r.batch,
            envelope: r.envelope,
            others: vec![],
            multi: Some((legs, r.decoys)),
            touched: vec![],
            fields,
            named: Map::new(),
            review,
            valid_until_block: r.valid_until_block,
            bsgs: (r.table_bits, r.bound_bits),
            auditor: r.auditor,
            of: r.auditor_of.unwrap_or_default(),
            check: r.auditor_check,
            rebuilds: r.rebuilds,
            second,
        })
        .await
    }

    /// Prepares `ZetherRollOver` (the direct `mtxRollOverSigned`; spec §9.1): `expectedPendingSeq` the account's `pendingSeq`
    /// and `accSeq` its own, both read at the final block (§9.4). `Argument`: nothing pending.
    pub async fn prepare_zether_owner_roll_over(
        &self,
        r: ZetherOwnerRollOver,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.owner(
            Owner::Roll,
            r.seed,
            r.account,
            r.chain,
            r.token,
            r.valid_until_block,
            None,
        )
        .await
    }

    /// Prepares `UARollOverSigned`: the Zether UA's envelope over [`Self::prepare_zether_owner_roll_over`]'s statement, whose
    /// owner signature (`ZetherRollOver` under `zether-owner`) `submit` makes first and passes as `ownerSig`.
    pub async fn prepare_zether_roll_over_signed(
        &self,
        r: ZetherOwnerRollOver,
        relay: OwnerRelay,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.owner(
            Owner::Roll,
            r.seed,
            r.account,
            r.chain,
            r.token,
            r.valid_until_block,
            Some(relay),
        )
        .await
    }

    /// Prepares `ZetherSetRollOverMode` (the direct `mtxSetRollOverMode`): `modeNonce` read at the final block. `Argument`: a
    /// mode other than 0 or 1.
    pub async fn prepare_zether_owner_set_mode(
        &self,
        r: ZetherOwnerSetMode,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.owner(
            Owner::Mode(r.mode),
            r.seed,
            r.account,
            r.chain,
            r.token,
            r.valid_until_block,
            None,
        )
        .await
    }

    /// Prepares `UASetRollOverMode`: as [`Self::prepare_zether_roll_over_signed`] over `ZetherSetRollOverMode`.
    pub async fn prepare_zether_set_roll_over_mode(
        &self,
        r: ZetherOwnerSetMode,
        relay: OwnerRelay,
    ) -> Result<Arc<Prepared>, SdkError> {
        self.owner(
            Owner::Mode(r.mode),
            r.seed,
            r.account,
            r.chain,
            r.token,
            r.valid_until_block,
            Some(relay),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn owner(
        &self,
        what: Owner,
        seed: String,
        account: u32,
        chain: String,
        token: String,
        valid_until_block: u64,
        relay: Option<OwnerRelay>,
    ) -> Result<Arc<Prepared>, SdkError> {
        if matches!(what, Owner::Mode(m) if m > 1) {
            return Err(SdkError::Argument);
        }
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let key = handle(&sdk, &seed, account)?;
                let (y, ua) = (key.1.y(), key.1.ua());
                drop(key);
                let t = addr20(&token.to_ascii_lowercase())?;
                // OPL-0005: what keeps the roll-over back, before the counters it signs
                let held = match (&what, &relay) {
                    (Owner::Mode(_), _) => Default::default(),
                    (Owner::Roll, relay) => {
                        let batch = relay.as_ref().map(|r| dec(&json!(r.batch))).transpose()?;
                        super::hold::own_roll(&sdk, &chain, (&t, "zether"), &ua, batch).await?
                    }
                };
                let r = read::zether(&sdk, &chain, &token, Some(&y), ua, &[]).await?;
                // the counters word and `modeNonce ‖ mode` (zether-prover `LAYOUT`; `modeNonce` the low 8 bytes of slot 5)
                let (c, m) = (r.account.get(4).ok_or(SdkError::Internal)?, r.account.get(5).ok_or(SdkError::Internal)?);
                let u64_at = |w: &[u8; 32], byte: usize| {
                    w.get(24 - byte..32 - byte)
                        .and_then(|b| b.try_into().ok())
                        .map(u64::from_be_bytes)
                        .ok_or(SdkError::Internal)
                };
                let (acc_seq, pending, rolled, mode_nonce) = (u64_at(c, 0)?, u64_at(c, 8)?, u64_at(c, 16)?, u64_at(m, 0)?);
                let uah = hex(&ua);
                let (inner, outer, fields) = match what {
                    Owner::Roll => {
                        if pending <= rolled {
                            return Err(SdkError::Argument);
                        }
                        (
                            ("ZetherRollOver", json!({"ua": uah, "accSeq": acc_seq.to_string(),
                                "expectedPendingSeq": pending.to_string(), "validUntilBlock": valid_until_block.to_string()})),
                            "UARollOverSigned",
                            json!({"ua": uah, "expectedPendingSeq": pending.to_string(),
                                "validUntilBlock": valid_until_block.to_string()}),
                        )
                    }
                    Owner::Mode(mode) => (
                        ("ZetherSetRollOverMode", json!({"ua": uah, "mode": mode, "modeNonce": mode_nonce.to_string(),
                            "validUntilBlock": valid_until_block.to_string()})),
                        "UASetRollOverMode",
                        json!({"ua": uah, "rollOverMode": mode, "validUntilBlock": valid_until_block.to_string()}),
                    ),
                };
                let signer = KeyRef::Ua {
                    seed,
                    kind: ZETHER_KIND,
                    account,
                    index: 0,
                };
                let mut d = Draft {
                    chain,
                    name: inner.0,
                    kind: "zether",
                    contract: t,
                    message: inner.1.clone(),
                    extra: json!({}),
                    signer,
                    expect: None,
                    review: vec![],
                    touched: vec![],
                    opaque: false,
                    ids: false,
                    relay_call: None,
                    owner: None,
                    key_index: alloy::primitives::U256::ZERO,
                    target: None,
                };
                if let Some(relay) = relay {
                    let mut m = fields.as_object().cloned().ok_or(SdkError::Internal)?;
                    m.insert("from".into(), json!(uah));
                    crate::wallet::put_envelope(&mut m, &relay.batch, &relay.envelope);
                    d.name = outer;
                    d.message = Value::Object(m);
                    d.owner = Some((inner.0, "ownerSig", inner.1));
                }
                Op::prepare_held(&sdk, d, None, held.over(r.block)).await
            })
            .await
    }

    async fn proved(&self, mut p: Proof) -> Result<Done, SdkError> {
        self.sdk.preview.start();
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let key = handle(&sdk, &p.seed, p.account)?;
                let (y, ua) = (key.1.y(), key.1.ua());
                let (chain_profile, chain_id, _) = evm(&sdk, &p.chain)?;
                let t = addr20(&p.token.to_ascii_lowercase())?;
                let batch = dec(&json!(p.batch))?;
                if p.check > 2 {
                    return Err(SdkError::Argument);
                }
                // an unshield's or an unwrap leg's recipient, before the balance is read: the token's one receiver rule, the leg's
                // own `transferToUA` alike (CTR-ZTH-0051, CTR-UA-0028), on the registry of the token that pays it
                if let Some(to) = p.fields.get("recipient").and_then(Value::as_str) {
                    let of = crate::line::Receiver::Payee;
                    let leg = p.named.get("unwrap").and_then(|u| u.get("underlying"));
                    let by = match leg.and_then(Value::as_str) {
                        Some(u) => addr20(u)?,
                        None => t,
                    };
                    crate::line::receiver_accepted(&sdk, &p.chain, by, &w32(to)?, of).await?;
                }
                // ABS-0007: a payment built again is built on its own nonce; its row says which
                let earlier = match &p.rebuilds {
                    Some(op) => {
                        Some(rebuild::earlier(&sdk, op, &p.chain, &t, &ua, batch, &PAYMENTS).await?)
                    }
                    None => None,
                };
                // OPL-0005: what keeps it back, before the words, so that what ended by now is in them
                let held =
                    super::hold::debit(&sdk, &p.chain, (&t, "zether"), &ua, Some(batch)).await?;
                let burn = p.cmd == "proveBurn";
                // the real recipients: whose auditor `Recipient` means
                let real: Vec<[u8; 32]> = match &p.multi {
                    Some((legs, _)) => legs.iter().map(|l| l.0).collect(),
                    None => p.others.clone(),
                };
                let decoys = p.multi.as_ref().map_or(0, |m| m.1);
                let kept = match &earlier {
                    Some(e) => Some(e.kept(&real, decoys)?),
                    None => None,
                };
                // core-l0 cx F-3: the decoys are drawn against the auditor `read::candidates` saw; when `read::zether`'s words
                // (a later final block) show another auditor, the draw is taken again against it, once; a second change is
                // `PreparedStale`
                let mut tries = 0;
                let (amounts, r, auditor) = loop {
                    let mut others = p.others.clone();
                    let mut amounts = vec![];
                    let mut drawn_aud = None;
                    if let Some((legs, _)) = &p.multi {
                        // CTR-UA-0029: the decoys drawn uniformly from the `0x0141` list (never the holder or a real recipient), then
                        // every leg's position shuffled; both draws by the facade's CSPRNG (`pickDecoys`), on public data only. A
                        // payment built again draws nothing and reads no list: it keeps its earlier legs in their order
                        let shown = p.second.as_ref().is_some_and(|s| s.review_only);
                        let order = match &kept {
                            // a review draws nothing: it is over the payees alone
                            _ if shown => real.clone(),
                            Some(k) => k.clone(),
                            None => {
                                let mut exclude = vec![hex(&ua)];
                                exclude.extend(real.iter().map(|u| hex(u)));
                                // one more for the auditor's UA (CZT-8), whatever the token's mode: the sample's size stays the request's
                                // nor is the second auditor a payee of any leg (SAU-0004)
                                exclude.extend(p.second.iter().map(|s| hex(&s.named.ua)));
                                let want = u64::from(decoys).saturating_add(exclude.len() as u64 + 1);
                                let ask = asked(&p.of, p.check, &ua, &real)?;
                                let mut s =
                                    read::candidates(&sdk, &p.chain, &p.token, want, &ask, p.check == 2)
                                        .await?;
                                // CZT-8: a transfer carrying the auditor's copies never takes the auditor it names as a decoy (the
                                // prover's `AuditorKeyAsParty`); under flag 2 a decoy is one of the same auditor (ABS-0015: the token
                                // checks every leg's recipient)
                                let mut drawn = None;
                                if auditor_on(s.auditor_mode, s.y_aud.as_deref(), p.auditor)? {
                                    let n = named(&s.auditors, &p.of, p.check, &ua, &real, &real)?.0.ua;
                                    if p.check == 2 {
                                        s.list
                                            .retain(|u| s.auditors.of(u).is_ok_and(|a| a.0.ua == n));
                                    }
                                    exclude.push(hex(&n));
                                    drawn = Some(n);
                                }
                                drawn_aud = Some((s.auditor_mode, drawn));
                                let hx = |v: &[[u8; 32]]| v.iter().map(|u| hex(u)).collect::<Vec<_>>();
                                let req = json!({"candidates": hx(&s.list), "exclude": exclude, "count": decoys});
                                let mut all = real.clone();
                                all.extend(picked(&sdk, (&p.seed, p.account), req).await?);
                                let req = json!({"candidates": hx(&all), "exclude": [], "count": all.len()});
                                picked(&sdk, (&p.seed, p.account), req).await?
                            }
                        };
                        for u in order {
                            amounts.push(
                                legs.iter()
                                    .find(|l| l.0 == u)
                                    .map_or("0".to_string(), |l| l.1.clone()),
                            );
                            others.push(u);
                        }
                    }
                    // the words first (§9.4); every check of them runs before anything else is read
                    let mut ask = if burn {
                        read::Asked::default()
                    } else {
                        asked(&p.of, p.check, &ua, &others)?
                    };
                    ask.second = p.second.as_ref().map(|s| s.named.ua);
                    let r =
                        read::zether_asked(&sdk, &p.chain, &p.token, Some(&y), ua, &others, ask)
                            .await?;
                    // CZT-7: the auditor key for a transfer only, by the resolved choice (a burn's `proveBurn` takes none)
                    let auditor =
                        match !burn && auditor_on(r.auditor_mode, r.y_aud.as_deref(), p.auditor)? {
                            true => Some(
                                named(&r.auditors, &p.of, p.check, &ua, &real, &others)
                                    .map(|(a, how)| (a.clone(), how)),
                            ),
                            false => None,
                        };
                    let now = auditor
                        .as_ref()
                        .and_then(|a| a.as_ref().ok())
                        .map(|a| a.0.ua);
                    if let Some(c) = &r.second {
                        let parties = [ua].into_iter().chain(real.iter().copied()).chain(now);
                        c.apart(&parties.collect::<Vec<_>>())?;
                        // an earlier attempt drew it as a decoy: another draw would show which legs are real
                        if others.contains(&c.ua) {
                            return Err(SdkError::PreparedStale);
                        }
                    }
                    // a kept leg the token would refuse now, the auditor or under flag 2 one of another auditor: one answer for a payee
                    // and a decoy, or a node that says so of one leg after another would learn which are real
                    if p.multi.is_some() && kept.is_some() {
                        let another = matches!(auditor, Some(Err(SdkError::AuditorNotAssigned)));
                        if (p.check == 2 && another) || now.is_some_and(|n| others.contains(&n)) {
                            return Err(SdkError::PreparedStale);
                        }
                    }
                    if drawn_aud.is_none_or(|a| a == (r.auditor_mode, now)) {
                        break (amounts, r, auditor.transpose()?);
                    }
                    tries += 1;
                    if tries > 1 {
                        return Err(SdkError::PreparedStale);
                    }
                };
                // ZP-CZT-6: a COMPACT token's single transfer reverts (`TransferEntryDisabled`, CTR-ZTH-0048); refused here
                if p.cmd == "proveTransfer" && r.disclosure_mode == 1 {
                    return Err(SdkError::Argument);
                }
                // ABS-0001: a payment names the auditor of its copy, 0 without one and then no option of it
                if auditor.is_none() && (p.check != 0 || p.of != ZetherAuditorOf::Sender) {
                    return Err(SdkError::Argument);
                }
                let auditor_ua = hex(&auditor.as_ref().map_or([0; 32], |a| a.0.ua));
                if !burn {
                    let mut show =
                        |name: &str, v: &str| p.review.push(field(name, v, v, Source::Derived));
                    show(
                        "auditor",
                        if auditor.is_some() { "include" } else { "omit" },
                    );
                    if let Some((_, how)) = &auditor {
                        show("auditor.ua", &auditor_ua);
                        show("auditor.chosen", how);
                        show("auditor.check", &p.check.to_string());
                    }
                    // the auditor changed since the payment refused before (ABS-0007): shown before it is signed again
                    if let Some(was) = earlier.as_ref().and_then(|e| e.auditor_ua.as_ref()) {
                        if *was != auditor_ua {
                            show("auditor.was", was);
                        }
                    }
                }
                let legs = real.len() + usize::try_from(decoys).map_err(|_| SdkError::Argument)?;
                let shown = match (&p.second, &r.second) {
                    (None, _) => None,
                    (Some(s), Some(c)) => {
                        let (token, until) = (hex(&t), p.valid_until_block);
                        let at = (&*p.chain, &*token, &ua);
                        p.review.extend(s.lines(c, legs, until, at, &p.envelope));
                        Some(reviewed(&s.named, &p.review)?)
                    }
                    (Some(_), None) => return Err(SdkError::Internal),
                };
                let form = p.second.as_ref().map(|s| TransferForm {
                    legs,
                    audited: auditor.is_some(),
                    inline: !(s.commit || r.disclosure_mode == 1),
                    paid: SecondAsk::paid(&p.envelope),
                    decoy_fee: s.decoy_fee != 0,
                });
                let e = &p.envelope;
                // the read half last (CLI-SDK-0010's order, core-l0 T5a): the nonce and the chain's time, before the facade
                // proves; after it the operation is built offline
                let signer = KeyRef::Ua {
                    seed: p.seed.clone(),
                    kind: ZETHER_KIND,
                    account: p.account,
                    index: 0,
                };
                let reads = Op::reads(
                    &sdk,
                    &p.chain,
                    "zether",
                    &signer,
                    Some((t, &ua, batch, None)),
                )
                .await?
                .held_by(held.over(r.block));
                let nonce = reads.nonce().ok_or(SdkError::Internal)?;
                // whom this payment owes what, on this nonce (a burn is never built again)
                let owed: Vec<Owed> = match (&p.multi, p.fields.get("amount")) {
                    (Some((legs, _)), _) => legs.clone(),
                    (None, Some(Value::String(a))) => {
                        p.others.iter().map(|u| (*u, a.clone())).collect()
                    }
                    _ => return Err(SdkError::Internal),
                };
                let lane = (chain_profile.chain_uid.as_str(), &t, &ua, batch, nonce);
                // the reference is a part of the payment: another one is another payment
                let id = p.second.as_ref().map(|s| s.named.pay_id);
                let id = id.filter(|i| *i != [0; 32]);
                let what = payment_words(lane, owed, json!(id.map(|i| hex(&i))))?;
                let tag = hex(&key.1.payment_tag(&what)?);
                let same = |t: &[u8]| Ok(key.1.is_payment_tag(t, &what)?);
                let (reads, beside) = match &earlier {
                    Some(e) => reopened(&sdk, e, reads, same, |_| false).await?,
                    None => (reads, vec![]),
                };
                let mut reads = reads.with_quote(&sdk, &p.chain, &signer, t).await?;
                // CLI-SDK-0042: an operation no block takes is refused before the decryption and the proof
                let mut shape = json!({"mode": e.mode, "fee": e.fee});
                if p.multi.is_some() {
                    let fee = p.fields.get("decoyFee");
                    let args = json!({"legs": vec![(); r.ys.len()], "decoyFee": fee});
                    set(&mut shape, "args", args)?;
                } else if let Some(a) = p.named.get("amount") {
                    set(&mut shape, "amount", a.clone())?;
                }
                if !burn {
                    set(&mut shape, "auditorUA", json!(auditor_ua))?;
                }
                let mut variants = vec![];
                if let Some(f) = &form {
                    f.fits(&sdk, &chain_profile, &reads.limits(&sdk, &chain_profile)?)?;
                    variants = vec![f.variant()];
                } else if p.name != "UAZetherTransfer" {
                    reads.fits(&sdk, &p.chain, (p.name, "zether"), &signer, &shape, &[])?;
                } else if r.disclosure_mode != 1 {
                    reads.fits_or_compact(&sdk, &p.chain, &signer, &shape)?;
                } else {
                    let of = (p.name, "zether", true);
                    variants = reads.debits(&sdk, &p.chain, of, None, &shape, &[])?;
                    reads.fits(&sdk, &p.chain, (p.name, "zether"), &signer, &shape, &variants)?;
                }
                if let Some(s) = shown.filter(|_| p.second.as_ref().is_some_and(|s| s.review_only)) {
                    return Ok(Done::Shown(s));
                }
                // nor is one whose row could not be written: above the calldata of so many legs
                let calldata = 32 * 1024 + 8 * 1024 * r.ys.len();
                state::room(&sdk, state::row_room(calldata)).await?;
                let at_token = (
                    chain_id,
                    chain_profile.chain_uid.to_ascii_lowercase(),
                    hex(&t),
                );
                let (env, bound) = binding(
                    &sdk,
                    (&p.seed, p.account),
                    &at_token,
                    &ua,
                    (batch, nonce),
                    e,
                )
                .await?;
                let mut words = r.words;
                for (k, v) in [("tableBits", p.bsgs.0), ("boundBits", p.bsgs.1)] {
                    if let Some(v) = v {
                        set(&mut words, k, json!(v))?;
                    }
                }
                let (message, extra, digest) = if let (Some(s), Some(c)) = (p.second, r.second) {
                    let payees = payees(&r.ys, &amounts)?;
                    let of = SecondProof {
                        at: (chain_id, w32(&at_token.1)?, t),
                        payees,
                        auditor: auditor.as_ref().map(|a| a.0.clone()),
                        check: p.check,
                        second: c,
                        inline: form.as_ref().is_some_and(|f| f.inline),
                        valid_until_block: p.valid_until_block,
                        bound,
                        cap: chain_profile.tx_gas_cap,
                    };
                    let (mut m, extra) = s.prove(&sdk, key, &words, of).await?;
                    crate::wallet::put_envelope(&mut m, &p.batch, e);
                    m.insert("nonce".into(), json!(nonce.to_string()));
                    (Value::Object(m), extra, None)
                } else {
                    let loc =
                        json!({"chainId": at_token.0, "chainUid": at_token.1, "token": at_token.2});
                    let mut prove = words;
                    let o = prove.as_object_mut().ok_or(SdkError::Internal)?;
                    o.extend(p.fields);
                    o.insert("envelopeBinding".into(), json!(hex(&bound)));
                    o.insert("validUntilBlock".into(), json!(p.valid_until_block));
                    if p.multi.is_some() {
                        let legs: Vec<Value> =
                            r.ys.iter()
                                .zip(&amounts)
                                .map(|(y, a)| json!({"yTo": hex(y), "amount": a}))
                                .collect();
                        o.insert("recipients".into(), json!(legs));
                        let compact = p.name == "UAZetherTransferCompact" || r.disclosure_mode == 1;
                        o.insert(
                            "mode".into(),
                            json!(if compact { "compact" } else { "bundle" }),
                        );
                    } else if let Some(y) = r.ys.first() {
                        o.insert("yTo".into(), json!(hex(y)));
                    }
                    if let Some((a, _)) = &auditor {
                        o.insert("yAud".into(), json!(hex(&a.y)));
                        o.insert("auditorUA".into(), json!(auditor_ua));
                        o.insert("auditorCheck".into(), json!(p.check));
                    }
                    let proof = call(&sdk, key, p.cmd, prove).await?;
                    let mut named = loc;
                    let n = named.as_object_mut().ok_or(SdkError::Internal)?;
                    n.extend(p.named);
                    n.insert("op".into(), json!(p.name));
                    n.insert("env".into(), env);
                    n.insert("payload".into(), at(&proof, &["payload"])?.clone());
                    n.insert("proof".into(), at(&proof, &["proof"])?.clone());
                    n.insert("beneficiary".into(), json!(hex(&[0u8; 32])));
                    if !burn {
                        n.insert("auditorUA".into(), json!(auditor_ua));
                        n.insert("auditorCheck".into(), json!(p.check));
                    }
                    let built =
                        call(&sdk, handle(&sdk, &p.seed, p.account)?, "namedCall", named).await?;
                        let digest = at(&built, &["digest"])?
                        .as_str()
                        .ok_or(SdkError::Internal)?
                        .to_ascii_lowercase();
                    (at(&built, &["message"])?.clone(), json!({}), Some(digest))
                };
                let d = Draft {
                    chain: p.chain,
                    name: p.name,
                    kind: "zether",
                    contract: t,
                    message,
                    extra,
                    signer,
                    expect: None,
                    review: p.review,
                    touched: p.touched,
                    opaque: false,
                    ids: false,
                    relay_call: None,
                    owner: None,
                    key_index: alloy::primitives::U256::ZERO,
                    target: None,
                };
                let prepared = Op::build(&sdk, d, None, reads, None)?;
                if !variants.is_empty() {
                    let set = prepared.t.gas_variants.set(variants);
                    set.map_err(|_| SdkError::Internal)?;
                }
                if !burn {
                    let attempt = attempt(earlier.as_ref(), &prepared, tag, beside);
                    let set = prepared.t.attempt.set(attempt);
                    set.map_err(|_| SdkError::Internal)?;
                }
                // the facade's typed digest and scaas-ua's are one
                if digest.is_some_and(|d| prepared.id() != d) {
                    return Err(SdkError::Internal);
                }
                Ok(Done::Built(prepared))
            })
            .await
    }
}
