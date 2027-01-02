// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `confidential` (spec §9, CLI-SDK-0010; plans T15, T16): Zether (feature `zether`) and PQZ (feature `pqz`) keys, balances and
//! operations over the SDK's reading layers ([`read`] for Zether, [`pqz`]'s for PQZ, spec §9.4), and the PQZ verdicts
//! ([`verdict`], spec §9.3). Zether and PQZ are separate: separate keys, words, facades and features. The key stays in `ua-rs`'s Zether facade: every decryption and proof runs in its JSON `call`, whose
//! requests carry no key (CLI-UAL-0006), over words the reading layer read at one final block. A decryption runs only after the
//! read returned and its result goes to the caller (the holder) only: nothing the SDK sends, reads next or retries depends on
//! it (spec §9.5). In a `prepare`, no pool request and no verifier request follows the facade's prove call, on success or
//! refusal, so its requests are the same for every outcome of the decryption (CLI-SDK-0010, core-l0 T5a); a `PqzKeyHandle`
//! call counts as a facade call. An `OFFCHAIN` PQZ debit's verdict is `submit`'s (CTR-PQZ-0081). UNAUDITED.
/// OPL-0005: what keeps an operation of a confidential account back
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) mod hold;
/// Zether anonymity L4: the pool's calls into `scaas-ua`
#[cfg(feature = "zether-anon")]
pub(crate) mod pool;
/// `NAMED_ASP` lists: Zether anonymity L4 Task 8, and a label's state over the window for both pools
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
mod pool_asp;
/// Zether anonymity L4 Task 27: the auditor's scan
#[cfg(feature = "zether-anon")]
pub mod pool_audit;
/// Zether anonymity L4 Task 15: group custody
#[cfg(feature = "zether-anon")]
pub mod pool_custody;
/// Zether anonymity L4 Task 12: the payment KEM versions dedicated to a token
#[cfg(feature = "zether-anon")]
pub mod pool_dedications;
/// Zether anonymity L4 Tasks 20, 21: the deposits
#[cfg(feature = "zether-anon")]
pub mod pool_deposit;
/// Zether anonymity L4 Task 17: the gas rows of the pool's entries
#[cfg(feature = "zether-anon")]
pub(crate) mod pool_gas;
/// Zether anonymity L4 Task 7: `zether_anon_scan`, `zether_anon_notes`, the note states
#[cfg(feature = "zether-anon")]
pub mod pool_notes;
/// Zether anonymity L4 Task 24: the ragequit and the cooperative exit
#[cfg(feature = "zether-anon")]
pub mod pool_ragequit;
/// Zether anonymity L4 Task 4: the pool's reads
#[cfg(feature = "zether-anon")]
pub(crate) mod pool_read;
/// Zether anonymity L4 Tasks 11, 13, 14: payment KEM versions, payment requests, the published request
#[cfg(feature = "zether-anon")]
pub mod pool_receive;
/// Zether anonymity L4 Task 6: one scan of a final read's pages (Task 7's scan builds on it)
#[cfg(feature = "zether-anon")]
pub(crate) mod pool_scan;
/// Zether anonymity L4 Task 19: the reference string
#[cfg(feature = "zether-anon")]
pub mod pool_srs;
/// zether-pool-tax P12, P13: the taxed payment from a note
#[cfg(feature = "zether-anon")]
pub mod pool_tax;
/// Zether anonymity L4 Task 16: view keys
#[cfg(feature = "zether-anon")]
pub mod pool_view;
/// Zether anonymity L4 Tasks 22, 23, 28: the withdraws
#[cfg(feature = "zether-anon")]
pub mod pool_withdraw;
#[cfg(feature = "zether-anon")]
pub use pool_notes::{
    ZetherAnonAmount, ZetherAnonAspLists, ZetherAnonCredit, ZetherAnonExit, ZetherAnonNote,
    ZetherAnonNoteState, ZetherAnonNotes, ZetherAnonScanRequest, ZetherAnonTaxCredit,
    ZetherAnonTaxDetail, ZetherAnonTaxPayment, ZetherAnonTaxReference,
};
/// Zether anonymity L4 Task 5: the pool's sealed records
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
pub(crate) mod pool_shelf;
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
pub mod receive;
#[cfg(any(feature = "zether-anon", feature = "pqz"))]
pub use receive::{
    AnonDedication, AnonOwed, AnonPayee, AnonPayeeTerms, AnonPaymentNotice, AnonReceive,
    AnonReceiveCall, AnonReceiveRequest, AnonReceiveStep, AnonReceiveTerm, AnonReceived,
};
#[cfg(feature = "zether-anon")]
pub(crate) mod pool_store;
#[cfg(feature = "pqz")]
pub(crate) mod pqz;
#[cfg(feature = "pqz")]
mod pqz_debit;
#[cfg(feature = "pqz")]
pub(crate) mod pqz_key;
#[cfg(feature = "pqz")]
mod pqz_opening;
#[cfg(feature = "pqz")]
pub(crate) mod pqz_pool;
#[cfg(feature = "pqz")]
mod pqz_received;
#[cfg(feature = "pqz")]
pub use pqz_key::AcceptPqzTokenKeyExposure;
#[cfg(feature = "pqz")]
pub use pqz_pool::audit::{
    PqzAnonAudit, PqzAnonAuditAmount, PqzAnonAuditDeposit, PqzAnonAuditLink, PqzAnonAuditRequest,
    PqzAnonAuditSpend,
};
#[cfg(feature = "pqz")]
pub use pqz_pool::auth::PqzAnonPayoutHandoff;
#[cfg(feature = "pqz")]
pub use pqz_pool::availability::PqzAnonAvailability;
#[cfg(feature = "pqz")]
pub use pqz_pool::complete::PqzAnonStepTwo;
#[cfg(feature = "pqz")]
pub use pqz_pool::custody::{
    PqzAnonCustodian, PqzAnonCustody, PqzAnonCustodyAttest, PqzAnonCustodyAttestation,
    PqzAnonCustodyAttested, PqzAnonCustodyCheck, PqzAnonCustodyRecord,
};
#[cfg(feature = "pqz")]
pub use pqz_pool::handoff::{
    PqzAnonAskedSigner, PqzAnonHandoff, PqzAnonRequestAuth, PqzAnonRequestReview,
};
#[cfg(feature = "pqz")]
pub use pqz_pool::hidden::{PqzAnonDepositHidden, PqzAnonGroupDepositHidden, PqzAnonOwnSteps};
#[cfg(feature = "pqz")]
pub use pqz_pool::link_again::{PqzAnonLinkAgain, PqzAnonLinkReview};
#[cfg(feature = "pqz")]
pub use pqz_pool::owed::{PqzAnonOwed, PqzAnonOwedBy, PqzAnonOwedExit};
#[cfg(feature = "pqz")]
pub use pqz_pool::public::{
    PqzAnonDelivery, PqzAnonDepositPublic, PqzAnonGroupDepositPublic, PqzAnonPostAspRoot,
};
#[cfg(feature = "pqz")]
pub use pqz_pool::ragequit::{
    PqzAnonRagequit, PqzAnonRagequitHandoff, PqzAnonRagequitProve, PqzAnonRagequitSign,
    PqzAnonRagequitTerms,
};
#[cfg(feature = "pqz")]
pub use pqz_pool::receive::PqzAnonVersions;
#[cfg(feature = "pqz")]
pub use pqz_pool::scan::{
    PqzAnonAmount, PqzAnonApart, PqzAnonAspLists, PqzAnonExit, PqzAnonNote, PqzAnonNoteId,
    PqzAnonNoteState, PqzAnonNotes, PqzAnonOwes, PqzAnonScanRequest, PqzAnonSpend, PqzAnonTaxPaid,
};
#[cfg(feature = "pqz")]
pub use pqz_pool::spend::{
    PqzAnonAttempt, PqzAnonCarrier, PqzAnonPayout, PqzAnonRelayer, PqzAnonWithdraw,
    PqzAnonWithdrawState,
};
#[cfg(feature = "pqz")]
pub use pqz_pool::tax_pay::{
    PqzAnonTaxContinue, PqzAnonTaxNext, PqzAnonTaxPay, PqzAnonTaxReview, PqzAnonTaxTerms,
};
#[cfg(feature = "pqz")]
pub use pqz_pool::viewkey::{
    PqzAnonTier, PqzAnonVersion, PqzAnonVersionUse, PqzAnonViewExport, PqzAnonViewImport,
    PqzAnonViewKey, PqzAnonViewScope,
};
/// an invoice's carrier, read and built (CLI-SDK-0043 to CLI-SDK-0045)
#[cfg(any(feature = "pqz", feature = "zether"))]
mod invoice_carrier;
#[cfg(feature = "pqz")]
pub(crate) mod pqz_audit;
#[cfg(feature = "pqz")]
mod pqz_tax;
#[cfg(feature = "pqz")]
mod pqz_tax_sent;
#[cfg(feature = "zether")]
pub(crate) mod read;
#[cfg(feature = "pqz")]
mod tax_read;
#[cfg(feature = "pqz")]
mod tax_seller;
#[cfg(any(feature = "pqz", feature = "zether"))]
pub use invoice_carrier::{CarriedInvoice, InvoiceCarried, InvoiceCarrier, InvoiceSignature};
#[cfg(any(feature = "pqz", feature = "zether"))]
mod tax_offer;
#[cfg(any(feature = "pqz", feature = "zether"))]
pub use tax_offer::InvoiceSigner;
#[cfg(feature = "pqz")]
mod pqz_second;
#[cfg(feature = "pqz")]
mod pqz_second_read;
#[cfg(any(feature = "pqz", feature = "zether"))]
mod second_shared;
#[cfg(any(feature = "pqz", feature = "zether"))]
mod tax_shared;
#[cfg(feature = "pqz")]
pub(crate) mod verdict;
pub(crate) mod words;
#[cfg(feature = "zether")]
mod zether;
#[cfg(feature = "zether")]
mod zether_audit;
#[cfg(feature = "zether")]
mod zether_received;
#[cfg(feature = "zether")]
mod zether_second;
#[cfg(feature = "zether")]
mod zether_second_read;
#[cfg(feature = "zether")]
mod zether_tax;
#[cfg(feature = "zether")]
mod zether_tax_fit;
#[cfg(feature = "zether")]
mod zether_tax_read;
#[cfg(feature = "zether")]
mod zether_tax_seller;
#[cfg(feature = "zether")]
mod zether_tax_sent;

#[cfg(any(feature = "zether", feature = "pqz"))]
pub use crate::tax::fit::{HiddenFeeFit, PayeesOverCap};
#[cfg(feature = "pqz")]
pub use pqz::*;
#[cfg(feature = "pqz")]
pub use pqz_audit::*;
#[cfg(feature = "pqz")]
pub use pqz_debit::*;
#[cfg(feature = "pqz")]
pub(crate) use pqz_key::Statement;
#[cfg(feature = "pqz")]
pub use pqz_received::{
    PqzReceived, PqzReceivedFrom, PqzReceivedPage, PqzReceivedRequest, PqzReceivedTax,
    PqzShieldPayer, PqzTaxRole, PqzUnread,
};
#[cfg(feature = "pqz")]
pub use pqz_second::{PqzSecondAuditor, PqzSecondReview};
#[cfg(feature = "pqz")]
pub use pqz_second_read::*;
#[cfg(feature = "pqz")]
pub use pqz_tax::*;
#[cfg(feature = "pqz")]
pub use pqz_tax_sent::*;
#[cfg(feature = "pqz")]
pub(crate) use second_shared::fits as second_fits;
#[cfg(feature = "pqz")]
pub use tax_read::{PqzTaxChange, PqzTaxReread};
#[cfg(feature = "pqz")]
pub use tax_seller::*;
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) use tax_shared::json_bytes;
#[cfg(feature = "pqz")]
pub(crate) use verdict::epoch as verdict_epoch;
#[cfg(feature = "pqz")]
pub(crate) use verdict::holds as verdict_holds;
#[cfg(feature = "pqz")]
pub(crate) use verdict::request as verdict_of;
#[cfg(feature = "pqz")]
pub use verdict::PqzVerdictRequest;
#[cfg(feature = "zether")]
pub use zether::*;
#[cfg(feature = "zether")]
pub use zether_audit::*;
#[cfg(feature = "zether")]
pub use zether_received::{ZetherReceived, ZetherReceivedFrom, ZetherReceivedPage};
#[cfg(feature = "zether")]
pub use zether_second::{ZetherSecondAuditor, ZetherSecondReview};
#[cfg(feature = "zether")]
pub use zether_second_read::*;
#[cfg(feature = "zether")]
pub use zether_tax::*;
#[cfg(feature = "zether")]
pub use zether_tax_read::ZetherTaxChange;
#[cfg(feature = "zether")]
pub use zether_tax_seller::*;
#[cfg(feature = "zether")]
pub use zether_tax_sent::*;

#[cfg(feature = "zether")]
use crate::vault::OpenSeed;
use crate::Sdk;
#[cfg(any(feature = "zether", feature = "pqz"))]
use crate::SdkError;
#[cfg(feature = "zether")]
use scaas_ua::facade::zether::{ZetherKey, USE_CONF};
#[cfg(feature = "zether")]
use serde_json::json;
#[cfg(any(feature = "zether", feature = "pqz"))]
use serde_json::Value;
use std::sync::Arc;

/// The UA kind `zether-bls12381`.
#[cfg(any(feature = "zether", feature = "admin"))]
pub(crate) const ZETHER_KIND: u16 = 0x0141;

/// The Zether key's `<coin>` on an EVM chain: the network's SLIP-44, EVM 60 (CLI-SGN-0010).
#[cfg(feature = "zether")]
pub(crate) const COIN_EVM: u32 = 60;

/// The confidential module.
#[derive(Clone)]
pub struct Confidential {
    pub(crate) sdk: Arc<Sdk>,
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl Sdk {
    /// The confidential module (spec §9).
    pub fn confidential(self: &Arc<Self>) -> Arc<Confidential> {
        Arc::new(Confidential { sdk: self.clone() })
    }
}

#[cfg(feature = "zether")]
/// A Zether key's public parts.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherKeyInfo {
    /// the UA of kind `zether-bls12381` (0x0141), `0x` + 64 hex
    pub ua: String,
    /// `Y = [x]G`, 128 bytes, `0x` hex
    pub y: String,
}

#[cfg(feature = "zether")]
/// A balance read (spec §9.4).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherBalanceRequest {
    pub seed: String,
    pub account: u32,
    pub chain: String,
    /// the token, `0x` + 40 hex
    pub token: String,
    /// the pending balance (received, not rolled over) instead of the spendable one
    pub pending: bool,
    /// the BSGS table and bound bits (`None`: the facade's defaults for this target)
    pub table_bits: Option<u32>,
    pub bound_bits: Option<u32>,
}

// CLI-SDK-0002: a log line never holds a balance
#[cfg(feature = "zether")]
crate::text::name_only!(ZetherBalance);

#[cfg(feature = "zether")]
/// A decrypted balance, for the holder only.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherBalance {
    /// the smallest unit, decimal
    pub amount: String,
    /// the final block the words were read at
    pub block: u64,
    /// the account's `accSeq` at that block (what a balance cache stores)
    pub acc_seq: u64,
}

#[cfg(feature = "zether")]
/// The conf key (`m/12381/60/<account>/7`) of an open seed, kept beside its seed.
pub(crate) fn handle(
    sdk: &Sdk,
    seed: &str,
    account: u32,
) -> Result<(Arc<OpenSeed>, ZetherKey), SdkError> {
    let s = sdk.open_seed(seed)?;
    let k = s.wallet.zether_key(COIN_EVM, account, USE_CONF)?;
    Ok((s, k))
}

#[cfg(feature = "zether")]
/// The value at `path` in a facade answer (`Internal`: absent).
pub(crate) fn at<'a>(v: &'a Value, path: &[&str]) -> Result<&'a Value, SdkError> {
    path.iter()
        .try_fold(v, |v, k| v.get(*k).ok_or(SdkError::Internal))
}

#[cfg(any(feature = "zether", feature = "pqz"))]
/// `v`'s field `k` set to `x` (`Internal`: not an object).
pub(crate) fn set(v: &mut Value, k: &str, x: Value) -> Result<(), SdkError> {
    v.as_object_mut()
        .ok_or(SdkError::Internal)?
        .insert(k.into(), x);
    Ok(())
}

#[cfg(feature = "zether")]
/// `cmd` of the facade on `req` off the async workers, the seed kept open meanwhile; its JSON answer.
pub(crate) async fn call(
    sdk: &Sdk,
    key: (Arc<OpenSeed>, ZetherKey),
    cmd: &'static str,
    req: Value,
) -> Result<Value, SdkError> {
    let body = json_bytes(&req)?;
    let out = sdk
        .heavy(move || {
            let (_seed, k) = key;
            Ok(zeroize::Zeroizing::new(k.call(cmd, &body)?))
        })
        .await?;
    serde_json::from_str(&out).map_err(|_| SdkError::Internal)
}

#[cfg(feature = "zether")]
impl Confidential {
    /// The Zether key of `seed` / `account` (spec §9.1): its UA and `Y`. `WalletLocked`.
    pub async fn zether_key(&self, seed: String, account: u32) -> Result<ZetherKeyInfo, SdkError> {
        let (_s, k) = handle(&self.sdk, &seed, account)?;
        Ok(ZetherKeyInfo {
            ua: crate::op::hex(&k.ua()),
            y: crate::op::hex(&k.y()),
        })
    }

    /// The holder's Zether balance on `token` (spec §9.4): the words read at the chain profile's final block under requirements 1 to
    /// 7, then decrypted by the facade. A word set that does not check or decrypt is refused here (`Argument`) and nothing is
    /// read again. `WalletLocked`, `ChainUnknown`, `ChainProfileMismatch`, the pool's codes.
    pub async fn zether_balance(
        &self,
        req: ZetherBalanceRequest,
    ) -> Result<ZetherBalance, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let key = handle(&sdk, &req.seed, req.account)?;
                let r = read::zether(
                    &sdk,
                    &req.chain,
                    &req.token,
                    Some(&key.1.y()),
                    key.1.ua(),
                    &[],
                )
                .await?;
                let mut words = r.words;
                for (k, v) in [("tableBits", req.table_bits), ("boundBits", req.bound_bits)] {
                    if let Some(v) = v {
                        set(&mut words, k, json!(v))?;
                    }
                }
                let cmd = if req.pending {
                    "pendingBalance"
                } else {
                    "balance"
                };
                let out = call(&sdk, key, cmd, words).await?;
                Ok(ZetherBalance {
                    amount: at(&out, &["amount"])?
                        .as_str()
                        .ok_or(SdkError::Internal)?
                        .to_string(),
                    block: r.block,
                    acc_seq: at(&out, &["state", "accSeq"])?
                        .as_u64()
                        .ok_or(SdkError::Internal)?,
                })
            })
            .await
    }
}

/// T5a property 5 (CLI-SDK-0010, core-l0 X-PQZ-1): in this module no request follows a decrypting facade call in the same
/// function. A decrypting call takes the opened key (`call(&sdk, key`, `call(sdk, key`, `decrypt(`), is a `PqzKeyHandle` gate
/// (`.check(`, `open_debit(`, `.prove_`; XPQZ2-3), opens a payment's envelope (`open_pay_envelope(`) lists the
/// key's own payments (`opened(&words`), its credits (`.read_credits(`, `.amount(sdk`) or a second auditor's entry (`open(&key`); a request is a pool read, a walk of an
/// account's credits, a lane or head read, a `prepare` that reads, or a verdict request.
#[cfg(test)]
mod order {
    const SOURCES: [(&str, &str); 22] = [
        ("mod.rs", include_str!("mod.rs")),
        ("pqz.rs", include_str!("pqz.rs")),
        ("pqz_debit.rs", include_str!("pqz_debit.rs")),
        ("pqz_received.rs", include_str!("pqz_received.rs")),
        ("pqz_second.rs", include_str!("pqz_second.rs")),
        ("pqz_second_read.rs", include_str!("pqz_second_read.rs")),
        ("pqz_tax.rs", include_str!("pqz_tax.rs")),
        ("read.rs", include_str!("read.rs")),
        ("tax_read.rs", include_str!("tax_read.rs")),
        ("tax_seller.rs", include_str!("tax_seller.rs")),
        ("tax_shared.rs", include_str!("tax_shared.rs")),
        ("verdict.rs", include_str!("verdict.rs")),
        ("words.rs", include_str!("words.rs")),
        ("zether.rs", include_str!("zether.rs")),
        ("zether_received.rs", include_str!("zether_received.rs")),
        (
            "zether_second_read.rs",
            include_str!("zether_second_read.rs"),
        ),
        ("zether_tax.rs", include_str!("zether_tax.rs")),
        ("zether_tax_read.rs", include_str!("zether_tax_read.rs")),
        ("zether_tax_seller.rs", include_str!("zether_tax_seller.rs")),
        ("pqz_audit.rs", include_str!("pqz_audit.rs")),
        ("pqz_tax_sent.rs", include_str!("pqz_tax_sent.rs")),
        ("zether_tax_sent.rs", include_str!("zether_tax_sent.rs")),
    ];
    const FACADE: [&str; 12] = [
        "open(&key",
        ".amount(sdk",
        "call(&sdk, key",
        "call(sdk, key",
        "decrypt(",
        ".check(",
        "open_debit(",
        ".prove_",
        "open_pay_envelope(",
        "opened(&words",
        "reader.open(",
        ".read_credits(",
    ];
    const REQUESTS: [&str; 17] = [
        "walk(",
        "read(",
        "read::",
        "read_all(",
        "read_at_block",
        "lane_nonce(",
        "head(",
        "final_number(",
        "Op::prepare",
        "Op::reads",
        "drawn(",
        "line::",
        "pool",
        "fetch(",
        "verdict(&",
        "verdict_of(",
        "request(&",
    ];

    /// Each `fn`'s text, its body to the matching brace.
    fn fns(src: &str) -> Vec<&str> {
        let mut out = vec![];
        let mut i = 0;
        while let Some(k) = src.get(i..).and_then(|s| s.find("fn ")) {
            let start = i + k;
            let Some(open) = src.get(start..).and_then(|s| s.find('{')) else {
                break;
            };
            let mut depth = 0usize;
            let mut end = None;
            for (j, ch) in src.get(start + open..).unwrap_or_default().char_indices() {
                match ch {
                    '{' => depth += 1,
                    '}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end = Some(start + open + j + 1);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end) = end else { break };
            out.extend(src.get(start..end));
            i = end;
        }
        out
    }

    /// The Zether pool's prepares and its scan (Zether anonymity L4 Task 29; ZAP-0078 "What a scan may read"): the facade's proof,
    /// signature or trial over the wallet's entries, or the function that makes it.
    const POOL_SOURCES: [(&str, &str); 4] = [
        ("pool_notes.rs", include_str!("pool_notes.rs")),
        ("pool_withdraw.rs", include_str!("pool_withdraw.rs")),
        ("pool_deposit.rs", include_str!("pool_deposit.rs")),
        ("pool_ragequit.rs", include_str!("pool_ragequit.rs")),
    ];
    const POOL_FACADE: [&str; 9] = [
        "= on_handle(",
        "= roots_on(",
        " advance(",
        "in credits_of(",
        ".door(\"",
        "by.sign(",
        "= prove(",
        "    prove(",
        "verify(&at,",
    ];
    const POOL_REQUESTS: [&str; 17] = [
        "reader.next(",
        "head_read(",
        "asp_window_at_head(",
        "scanned_with_head(",
        "terms(sdk",
        " read::",
        "::read::",
        "Op::reads",
        "with_quote(",
        "confirmed_door(",
        "fee0_gateways(",
        "relayers(",
        "scanned(",
        "front(&at",
        "evm(",
        "paying(",
        "Depositor::of(",
    ];

    /// The PQZ pool's (PQZ anonymity L4 Task 34; PQP-0117): what opens a note, a memo or a credit of the wallet's, or proves over it.
    const PQZ_POOL_SOURCES: [(&str, &str); 10] = [
        ("audit.rs", include_str!("pqz_pool/audit.rs")),
        ("complete.rs", include_str!("pqz_pool/complete.rs")),
        ("handoff.rs", include_str!("pqz_pool/handoff.rs")),
        ("hidden.rs", include_str!("pqz_pool/hidden.rs")),
        ("owed.rs", include_str!("pqz_pool/owed.rs")),
        ("ragequit.rs", include_str!("pqz_pool/ragequit.rs")),
        ("resend.rs", include_str!("pqz_pool/resend.rs")),
        ("scan.rs", include_str!("pqz_pool/scan.rs")),
        ("spend.rs", include_str!("pqz_pool/spend.rs")),
        ("tax_pay.rs", include_str!("pqz_pool/tax_pay.rs")),
    ];
    const PQZ_POOL_FACADE: [&str; 9] = [
        "held(&w",
        "p.deposit(",
        "p.link(",
        "live(&w",
        "spent(&w",
        ".step_one(",
        "body(&on",
        "= prove(sdk",
        ".heavy(",
    ];
    const PQZ_POOL_REQUESTS: [&str; 20] = [
        "Tries::read(",
        "history(",
        "read_one(",
        "read(&reader",
        "reader.head(",
        ".terms(",
        "paid(&at",
        "said(sdk",
        "Fit::read(",
        "scan(&on",
        ".tip(",
        "routed(sdk",
        "front(sdk",
        "reads_of(",
        "Op::reads(",
        ".reads(",
        ".with_quote(",
        "landed(sdk",
        "= read(",
        ".read_at_block(",
    ];

    /// Every `(file, request)` that follows a decrypting call in its function.
    fn after_a_facade_call(sources: &[(&str, &str)]) -> Vec<(String, String)> {
        after(sources, &FACADE, &REQUESTS)
    }

    fn after(sources: &[(&str, &str)], facade: &[&str], req: &[&str]) -> Vec<(String, String)> {
        let mut bad = vec![];
        for (name, src) in sources {
            let src = src
                .split("#[cfg(test)]\nmod order")
                .next()
                .unwrap_or_default();
            for body in fns(src) {
                let Some(at) = facade.iter().filter_map(|f| body.find(f)).min() else {
                    continue;
                };
                let rest = body.get(at..).unwrap_or_default();
                for r in req.iter().filter(|r| rest.contains(*r)) {
                    bad.push(((*name).to_string(), (*r).to_string()));
                }
            }
        }
        bad
    }

    #[test]
    fn no_request_after_a_facade_call() {
        let bad = after_a_facade_call(&SOURCES);
        assert!(bad.is_empty(), "a request after a facade call: {bad:?}");
    }

    #[test]
    fn no_request_after_a_decrypting_facade_call_in_p() {
        let of = |s: &[(&str, &str)]| after(s, &PQZ_POOL_FACADE, &PQZ_POOL_REQUESTS);
        let bad = of(&PQZ_POOL_SOURCES);
        assert!(bad.is_empty(), "a request after a facade call: {bad:?}");
        for (name, src) in PQZ_POOL_SOURCES {
            let sees = |f: &&str| PQZ_POOL_FACADE.iter().any(|c| f.contains(c));
            assert!(fns(src).iter().any(sees), "{name}: none seen");
        }
        let src =
            "async fn f() {\n    let l = live(&w, n).await?;\n    let t = at.terms(b).await?;\n}\n";
        assert_eq!(of(&[("t.rs", src)]).len(), 1);
    }

    /// The same of the pool's prepares; the guard finds a read put after the proof.
    #[test]
    fn no_request_after_a_pool_proof() {
        let bad = after(&POOL_SOURCES, &POOL_FACADE, &POOL_REQUESTS);
        assert!(bad.is_empty(), "a request after a facade call: {bad:?}");
        for (name, src) in POOL_SOURCES {
            let calls = fns(src)
                .iter()
                .filter(|f| POOL_FACADE.iter().any(|c| f.contains(c)))
                .count();
            assert!(calls >= 1, "{name}: {calls} functions seen");
        }
        let src = "async fn f() {\n    let f = prove(&at).await?;\n    let t = terms(sdk, chain).await?;\n}\n";
        assert_eq!(
            after(&[("t.rs", src)], &POOL_FACADE, &POOL_REQUESTS).len(),
            1
        );
        let src = "async fn f() {\n    let got = roots_on(&h)?;\n    let now = head_read(sdk).await?;\n}\n";
        assert_eq!(
            after(&[("t.rs", src)], &POOL_FACADE, &POOL_REQUESTS).len(),
            1
        );
    }

    /// The guard can fail: a head read after the prove call, as the tree before T5a had it, is found.
    #[test]
    fn the_guard_finds_a_request_after_the_call() {
        let src = "async fn f() {\n    let x = call(&sdk, key, cmd, &req).await?;\n    let (_, now) = head(&pool).await?;\n}\n";
        assert_eq!(after_a_facade_call(&[("t.rs", src)]).len(), 2);
        let ok = "async fn f() {\n    let (_, now) = head(&pool).await?;\n    let x = call(&sdk, key, cmd, &req).await?;\n}\n";
        assert!(after_a_facade_call(&[("t.rs", ok)]).is_empty());
    }
}
