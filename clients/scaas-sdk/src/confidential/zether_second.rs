// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The second auditor C of a Zether payment, on the payer's side (spec 2026-12-27-second-auditor: SAU-0004, SAU-0005, SAU-0040,
//! SAU-0070): the option a payment takes, C's key out of the payment's own build read, what the payer is told before anything is
//! proven, and whether the form fits the connected chain. The payments themselves are `zether.rs`, `zether_tax.rs`,
//! `pool_withdraw.rs` and `pool_tax.rs`; what C and the payee read is `zether_second_read.rs`.
//!
//! The SDK never names a second auditor by itself: not from the token's list, not from an assignment, not from a payment before.
//! UNAUDITED.
use super::read::{auditor_key, point_words, Auditor, ListSlots};
use super::tax_shared::bytes;
use super::words::{add, map_slot, W};
use super::zether_tax::{num, own, shown, w32};
use super::zether_tax_fit::figures;
use super::zether_tax_read::key_of;
use super::ZETHER_KIND;
use crate::line::At;
use crate::op::{hex, Limits, ReviewField};
use crate::tax::fit::{within, TaxFit};
use crate::vault::OpenSeed;
use crate::wallet::Envelope;
use crate::{ChainProfile, Sdk, SdkError};
use alloy::primitives::Address;
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::facade::zether_second::{SecondPayee, SecondTransfer};
use scaas_ua::facade::zether_tax::{AuditorKey, ZetherAuditorRead};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use zether_prover::aud2::SecondTransferProof;
use zether_prover::curve::Bls12381;
use zether_prover::zether::memo_len;

/// A second auditor the payer names on one payment (SAU-0070): it reads the amount of that payment beside the token's own auditor,
/// and its UA is public on the payment for good.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondAuditor {
    pub ua: String,
    /// the commitment to the payment's reference (`metaPayId`, `0x` + 64 hex), public on the chain; `None`: 0, no reference
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub pay_id: Option<String>,
    /// the word of the review ([`ZetherSecondReview`]) the person confirmed. A review takes none; a payment without it is
    /// `ConfirmationMissing`
    #[cfg_attr(feature = "uniffi", uniffi(default = None))]
    #[serde(default)]
    pub confirm: Option<String>,
}

// CLI-SDK-0002: a log line does not say whom a payment names, nor its reference; nor the word of a review, a hash without a salt over
// the hidden amounts, from which they can be guessed
crate::text::name_only!(ZetherSecondAuditor, ZetherSecondReview);

/// What a payment with a second auditor will do, for the person to see before anything is proven.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherSecondReview {
    /// the payment, the token's auditor, and every statement on the second one (`secondAuditor.…`)
    pub fields: Vec<ReviewField>,
    /// what [`ZetherSecondAuditor::confirm`] takes once the person has seen all of it
    pub confirm: String,
}

/// The option as a payment builds with it.
#[derive(Clone)]
pub(super) struct Named {
    pub ua: W,
    pub pay_id: W,
    pub confirm: Option<String>,
}

/// `s` as a UA somebody can be: `SecondAuditorRequired` for the zero one, as the token names it.
pub(super) fn ua(s: &str) -> Result<W, SdkError> {
    match w32(s)? {
        ua if ua == [0; 32] => Err(SdkError::SecondAuditorRequired),
        ua => Ok(ua),
    }
}

impl ZetherSecondAuditor {
    /// The option of a payment to build (`review`: of one to show). `ConfirmationMissing`: a payment that carries no word.
    pub(super) fn named(&self, review: bool) -> Result<Named, SdkError> {
        let n = Named {
            ua: ua(&self.ua)?,
            pay_id: self
                .pay_id
                .as_deref()
                .map(w32)
                .transpose()?
                .unwrap_or_default(),
            confirm: self.confirm.clone().filter(|_| !review),
        };
        match review || n.confirm.is_some() {
            true => Ok(n),
            false => Err(SdkError::ConfirmationMissing),
        }
    }
}

impl Named {
    /// The review of `fields`; of a payment to build, `ConfirmationMissing` unless it is the one confirmed.
    pub(super) fn review(&self, fields: &[ReviewField]) -> Result<ZetherSecondReview, SdkError> {
        let confirm = shown(fields, &[])?;
        if self.confirm.as_ref().is_some_and(|c| *c != confirm) {
            return Err(SdkError::ConfirmationMissing);
        }
        Ok(ZetherSecondReview {
            fields: fields.to_vec(),
            confirm,
        })
    }
}

/// `SecondAuditorFormUnsupported` for a call that has no form with a second auditor and was asked for one (SAU-0070).
pub(super) fn unsupported(second: Option<&String>) -> Result<(), SdkError> {
    match second {
        Some(_) => Err(SdkError::SecondAuditorFormUnsupported),
        None => Ok(()),
    }
}

/// Where the token finds C's key (SAU-0004, step 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Line {
    Registry,
    /// an entry of the token's auditor list, on the list now or not
    List,
    Shared,
}

impl Line {
    fn text(self) -> &'static str {
        match self {
            Line::Registry => "from the registry",
            Line::List => "from the token's auditor list",
            Line::Shared => "the token's shared auditor key",
        }
    }
}

/// C with its key as the payment's read gave it: public data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Second {
    pub ua: W,
    y: Vec<u8>,
    line: Line,
}

/// The words of C's key, unchecked: its registry record's key (`0x` hex, empty: none of this kind) and its entry on the token's list.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RawSecond {
    ua: W,
    key: String,
    list: Vec<W>,
}

impl RawSecond {
    /// Both, whatever the first one is, at the block of the payment's other keys. `reg`: `None` on a token whose code names none, which
    /// the read's own checks refuse.
    pub(super) async fn fetch(
        pool: &EvmPool,
        at: &At,
        (token, reg): (Address, Option<Address>),
        slots: &ListSlots,
        ua: W,
    ) -> Result<Self, ReadError> {
        let key = match reg {
            Some(reg) => key_of(pool, at, reg, &ua).await?,
            None => String::new(),
        };
        let entry = add(&map_slot(&ua, &slots.entries), 1);
        let list = point_words(pool, at, token, &entry).await?;
        Ok(RawSecond { ua, key, list })
    }

    /// C's key by the token's own order. `SecondAuditorKeyMissing`: none of the three has it; `LegKeyMismatch`: a key that is not its
    /// UA's.
    pub(super) fn resolve(self, shared: Option<&Auditor>) -> Result<Second, SdkError> {
        let ua = self.ua;
        let of = |y: Vec<u8>, line| match scaas_ua::derive_ua(ZETHER_KIND, &y, false) {
            Ok(u) if u == ua => Ok(Second { ua, y, line }),
            _ => Err(SdkError::LegKeyMismatch),
        };
        if !self.key.is_empty() {
            return of(bytes(&self.key)?, Line::Registry);
        }
        if let Some(y) = auditor_key(&self.list)? {
            return of(y, Line::List);
        }
        match shared.filter(|a| a.ua == ua) {
            Some(a) => of(a.y.clone(), Line::Shared),
            None => Err(SdkError::SecondAuditorKeyMissing(hex(&ua))),
        }
    }
}

/// What a payment's form tells its payer of C.
#[cfg_attr(not(feature = "zether-anon"), allow(dead_code))] // the pool's two
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    /// the payees of a transfer, the decoys among them
    Transfer(usize),
    Taxed,
    PoolHidden,
    PoolTaxed,
}

const PUBLIC: &str =
    "this payment names the second auditor in public, on the chain, and it stays there";
/// Zether has no key of a kind of its own for a group: the UA is the hash of one key, so state never says that a group stands behind it.
const GROUP: &str = "if this is a group (an msig or a threshold key), the group has no decryption of its own here: its copy is read \
only if one holder has the whole key";
const LEAVES_NO_REFERENCE: &str =
    "none: the second auditor cannot tell two equal payments to one payee apart";
const POOL_COST: &str = "the second auditor's UA stands beside the public payee: whoever knows who agreed on it with this payee counts you \
among those few, often one, and to everyone else the payments with a second auditor are a small class of their own; the node asked for \
the second auditor's key just before the payment can tie this device to it";
const POOL_PRIVATE: &str = "the private way: pay from the pool without a second auditor and hand it an opening of the payment";

impl Second {
    pub(super) fn key(&self) -> AuditorKey<'_> {
        AuditorKey {
            ua: self.ua,
            y: &self.y,
        }
    }

    /// C is none of `parties` (SAU-0004, step 3): the payer where the payment shows it, each payee, the tax account, the hidden fee's
    /// payee, and the token's auditor where it has its copies. `SecondAuditorAsParty`.
    pub(super) fn apart(&self, parties: &[W]) -> Result<(), SdkError> {
        match parties.contains(&self.ua) {
            true => Err(SdkError::SecondAuditorAsParty(hex(&self.ua))),
            false => Ok(()),
        }
    }

    /// C and where the token has its key, for what a new read changed.
    pub(super) fn shown(&self) -> String {
        format!("{} {}", hex(&self.ua), self.line.text())
    }

    /// Every statement SAU-0040 owes the payer before anything is proven. `pay_id` `None`: the payment shows its reference itself.
    pub(super) fn told(&self, form: Form, pay_id: Option<W>) -> Vec<ReviewField> {
        let line = self.line.text();
        let reads = match form {
            Form::Transfer(1) => {
                "it reads the payee, the amount, the time and that this account paid"
            }
            Form::Transfer(_) => {
                "it reads EVERY payee of this transfer with its amount, the decoys' 0 among them, the time and that this account paid"
            }
            Form::Taxed => {
                "it reads the payee and the net amount, the time and that this account paid; of the tax and of a hidden fee it has no copy"
            }
            Form::PoolHidden => {
                "it reads the payee, the amount, the time and the reference; not who paid, and it gets no auditor link"
            }
            Form::PoolTaxed => {
                "it reads the payee, the net amount, the time and the reference; not who paid, no copy of the tax or of a hidden fee, and it \
gets no auditor link"
            }
        };
        let mut out = vec![
            own("secondAuditor.ua", hex(&self.ua)),
            own(
                "secondAuditor.key",
                format!("{line}; the UA is the hash of this key, so it has no version: another key is another UA"),
            ),
            own("secondAuditor.public", PUBLIC.into()),
            own("secondAuditor.reads", reads.into()),
            own("secondAuditor.group", GROUP.into()),
        ];
        if let Some(id) = pay_id {
            let v = match id == [0; 32] {
                true => LEAVES_NO_REFERENCE.into(),
                false => hex(&id),
            };
            out.push(own("secondAuditor.payId", v));
        }
        if matches!(form, Form::PoolHidden | Form::PoolTaxed) {
            out.push(own("secondAuditor.cost", POOL_COST.into()));
            out.push(own("secondAuditor.private", POOL_PRIVATE.into()));
        }
        out
    }
}

/// That a fee is public, for the person who had chosen a hidden one: `fee` base units to `payee`, or to whoever relays it.
pub(super) fn visible_fee(fee: &str, payee: Option<&str>) -> ReviewField {
    let to = payee.unwrap_or("whoever relays the payment");
    own(
        "warning.fee",
        format!("this fee is PUBLIC on the chain, its amount and its payee too: {fee} to {to}"),
    )
}

/// The gas a payment asks against the chain's two limits, as [`TaxFit`] reports it.
pub(super) fn over(cost: (u64, u64), l: &Limits) -> Option<TaxFit> {
    (!within(cost, l.regular, l.block)).then_some(TaxFit {
        regular_gas: cost.0,
        total_gas: cost.1,
        regular_cap: l.regular,
        block_gas_limit: l.block,
        fits: vec![],
    })
}

/// A hidden fee that does not fit the connected chain where a public one does (SAU-0070): refused, never replaced. The payment with
/// the public fee is built only when the caller asks for that one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct HiddenFeeFit {
    /// the payment as asked, with the chain's limits; what fits is `WithoutHiddenFee`
    pub hidden: TaxFit,
    /// the same payment with a public fee in its place
    pub public_regular_gas: u64,
    pub public_total_gas: u64,
}

/// What moves the gas of a relayed transfer with a second auditor and is known before its proof.
#[derive(Clone, Copy, Debug)]
pub(super) struct TransferForm {
    pub legs: usize,
    pub audited: bool,
    pub inline: bool,
    /// the envelope pays its relayer
    pub paid: bool,
    /// every leg is paid a `decoyFee`
    pub decoy_fee: bool,
}

pub(super) const TRANSFER: &str = "UAZetherTransferSecondAuditor";
pub(super) const TRANSFER_ENTRY: &str = "mtxConfidentialTransferSecondAuditor";

impl TransferForm {
    /// The row's key among the entry's.
    pub(super) fn variant(&self) -> String {
        format!(
            "legs-{}.{}.{}",
            self.legs,
            if self.audited { "audited" } else { "no-copy" },
            if self.inline { "inline" } else { "commit" }
        )
    }

    /// The bytes of the entry's calldata before it is signed.
    pub(super) fn calldata(&self) -> usize {
        let m = self.legs;
        let words = |n: usize| n.div_ceil(32);
        // the envelope's eight words and four offsets; the payment's twelve words of numbers and points and its offsets, 16 a leg; C's
        // six and 4 a leg; the empty signature's
        let fixed = 12 + (6 + 12 + 2) + (1 + 16 * m) + 6 + (1 + 4 * m) + 6;
        // the memo after its salt, which is a word of its own; an inline record has none
        let memo = 1 + if self.inline {
            0
        } else {
            words(memo_len(m) - 16)
        };
        let proof = 1 + words(SecondTransferProof::<Bls12381>::wire_len(m));
        4 + 32 * (fixed + memo + proof)
    }

    /// `GasUnquoted`: the chain has no measured row of this form, and no figure is guessed. `TxExceedsChainLimit`: it does not fit
    /// (SAU-0061); a larger payment is several payments.
    pub(super) fn fits(&self, sdk: &Sdk, chain: &ChainProfile, l: &Limits) -> Result<(), SdkError> {
        let key = (TRANSFER_ENTRY, Some(ZETHER_KIND));
        let paid_legs = if self.decoy_fee {
            self.legs as u64 + 1
        } else {
            0
        };
        let cost = figures(
            (sdk, chain, &l.precompiled),
            key,
            self.paid,
            paid_legs,
            &self.variant(),
            self.calldata(),
            (0, 0),
        )?;
        match over(cost.ok_or(SdkError::GasUnquoted)?, l) {
            Some(f) => Err(SdkError::TxExceedsChainLimit(Box::new(f))),
            None => Ok(()),
        }
    }
}

/// A transfer's second auditor as its prepare takes it.
#[derive(Clone)]
pub(super) struct SecondAsk {
    pub named: Named,
    pub review_only: bool,
    /// the entry kept in a contract of its own whatever the token's own form is
    pub commit: bool,
    pub decoy_fee: u64,
    pub signer_gas: u64,
}

/// What a transfer's proof takes beside the account's words.
pub(super) struct SecondProof {
    /// the chain id, the chain UID and the token
    pub at: (u64, W, [u8; 20]),
    /// each leg's key and amount, a decoy's 0
    pub payees: Vec<(Vec<u8>, u64)>,
    pub auditor: Option<Auditor>,
    pub check: u8,
    pub second: Second,
    pub inline: bool,
    pub valid_until_block: u64,
    /// the word of the envelope that relays it
    pub bound: W,
    pub cap: Option<u64>,
}

/// Each key of `ys` with its amount of `amounts`, decimal.
pub(super) fn payees(ys: &[Vec<u8>], amounts: &[String]) -> Result<Vec<(Vec<u8>, u64)>, SdkError> {
    if ys.len() != amounts.len() {
        return Err(SdkError::Internal);
    }
    let of = ys.iter().zip(amounts);
    of.map(|(y, a)| Ok((y.clone(), num(a)?))).collect()
}

impl SecondAsk {
    pub(super) fn paid(e: &Envelope) -> bool {
        e.fee.bytes().any(|b| b != b'0')
    }

    /// The review's lines beside the payees, the number of decoys and the token's auditor: whose payment it is, its last block, what a
    /// decoy costs, its public fee, and what is said of C.
    pub(super) fn lines(
        &self,
        c: &Second,
        legs: usize,
        until: u64,
        (chain, token, from): (&str, &str, &W),
        e: &Envelope,
    ) -> Vec<ReviewField> {
        let mut out = vec![
            own("payment.chain", chain.into()),
            own("payment.token", token.into()),
            own("payment.from", hex(from)),
            own("payment.validUntilBlock", until.to_string()),
            own("payment.decoyFee", self.decoy_fee.to_string()),
        ];
        if Self::paid(e) {
            out.push(visible_fee(&e.fee, e.fee_recipient.as_deref()));
        }
        out.extend(c.told(Form::Transfer(legs), Some(self.named.pay_id)));
        out
    }

    /// The transfer's proof, off the async workers, as the fields its key signs, the envelope's apart, and the entry's unsigned rest.
    pub(super) async fn prove(
        &self,
        sdk: &Sdk,
        key: (Arc<OpenSeed>, ZetherKey),
        words: &Value,
        of: SecondProof,
    ) -> Result<(Map<String, Value>, Value), SdkError> {
        let account = super::json_bytes(words)?;
        let from = hex(&key.1.ua());
        let mut payees = vec![];
        for (y, amount) in of.payees {
            let ua = scaas_ua::derive_ua(ZETHER_KIND, &y, false);
            payees.push((ua.map_err(|_| SdkError::LegKeyMismatch)?, y, amount));
        }
        let (decoy_fee, signer_gas, pay_id) = (self.decoy_fee, self.signer_gas, self.named.pay_id);
        #[cfg(test)]
        sdk.proofs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // the seed stays open meanwhile
        let proven = sdk.heavy(move || {
            let (_seed, k) = key;
            let payees: Vec<_> = payees
                .iter()
                .map(|(ua, y, amount)| SecondPayee {
                    ua: *ua,
                    y,
                    amount: *amount,
                })
                .collect();
            let auditor = of
                .auditor
                .as_ref()
                .map(|a| AuditorKey { ua: a.ua, y: &a.y });
            let p = k.prove_transfer_second_auditor(&SecondTransfer {
                chain_id: of.at.0,
                chain_uid: of.at.1,
                token: of.at.2,
                account: &account,
                payees: &payees,
                audited: auditor.is_some(),
                auditor: auditor.map_or(ZetherAuditorRead::Off, ZetherAuditorRead::Required),
                auditor_check: of.check,
                second: of.second.key(),
                pay_id,
                inline: of.inline,
                decoy_fee,
                fee: 0,
                beneficiary: [0; 32],
                valid_until_block: of.valid_until_block,
                envelope_binding: Some(of.bound),
                signer_gas,
                tx_gas_cap: of.cap,
            })?;
            Ok(p)
        });
        let proven = proven.await?;
        let mut m = Map::new();
        m.insert("from".into(), json!(from));
        m.insert("args".into(), proven.args().clone());
        m.insert("proof".into(), json!(hex(proven.proof())));
        let copies = signed_apart(&mut m, proven.second_args())?;
        Ok((m, copies))
    }
}

/// Puts the members of the entry's arguments `second` that are signed into the message `m`; the rest, C's copies, is the entry's unsigned
/// extra, which the proof binds.
pub(super) fn signed_apart(m: &mut Map<String, Value>, second: &Value) -> Result<Value, SdkError> {
    let mut all = second.as_object().cloned().ok_or(SdkError::Internal)?;
    let copies = all.remove("cAud2").ok_or(SdkError::Internal)?;
    m.extend(all);
    Ok(json!({ "cAud2": copies }))
}
