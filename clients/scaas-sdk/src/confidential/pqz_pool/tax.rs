// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The rules of the taxed payment from the pool that need neither the pool's pending record nor its scan (PPX-0060, PPX-0030,
//! PPX-0044, PPX-0050, PPX-0062): the fit of every transaction before the first is sent, what the one confirmation says of the
//! ways out, whether the read taken before step A still serves after its landing, the reads a page's landed payout asks for.
//! The payment's own checks, its values to show and its count of feasible deposits are `scaas-ua`'s (`PqzPoolTaxPay`). The operation,
//! its pending record and the scan call these. UNAUDITED.
use crate::confidential::tax_read::Kept;
use crate::tax::fit::{self, pad, Tables, TaxFit, TaxForm};
use crate::SdkError;
use scaas_ua::facade::pqz::lengths::{MAX_PROOF_PQZL, MLKEM_CT, SEALED};
use scaas_ua::facade::pqz::{BlobRefusal, FeeBlob, MainBlob, TaxedBlob};
use scaas_ua::facade::pqz_pack::{PKP, VP};
use serde_json::Value;
use std::collections::BTreeSet;

type W = [u8; 32];

/// `(regular, regular + state)` gas.
type Cost = (u64, u64);

/// The entry of the taxed step B.
pub(crate) const ENTRY: &str = "mtxPoolPayWithTax";

/// The same of a payout that names a second auditor.
pub(crate) const ENTRY_SECOND: &str = "mtxPoolPayWithTaxSecondAuditor";

/// What a second auditor adds to [`WORDS`]: its copy's and the tax leg's own group's place and length, its opening's six. The version of its
/// key stands in the place of the reference, which step A fixed.
const WORDS_SECOND: usize = 10;

/// The words of the entry's calldata with every `bytes` empty.
const WORDS: usize = 95;

/// The bytes of the entry's calldata at a proof of `proof` bytes, its ciphertexts packed (PQP-0027) and its fee leg in a randomness
/// group of its own, the longer of its two forms. No verdict's signature is among them.
fn calldata_at(f: &TaxForm, proof: usize) -> usize {
    let [fee, a] = [f.hidden_fee, f.audited].map(usize::from);
    let ciphertexts = (1 + fee) * pad(PKP) + (2 + fee) * (1 + a) * pad(VP);
    4 + 32 * WORDS + ciphertexts + second(f) + f.sealed() + pad(proof)
}

/// What a second auditor adds: its words, its copy of the net leg, its opening, and a group of the tax leg's own where the set's groups
/// part it from the payee's and no fee's group holds it (SAU-0024, SAU-0028).
fn second(f: &TaxForm) -> usize {
    if !f.second {
        return 0;
    }
    let apart = f.apart() && !f.hidden_fee;
    let opening = usize::from(f.opening) * (MLKEM_CT + pad(SEALED));
    32 * WORDS_SECOND + pad(VP) + usize::from(apart) * pad(PKP) + opening
}

/// [`calldata_at`] the longest proof the verifier takes: none is made yet (PQP-0098's rule).
pub(super) fn calldata(f: &TaxForm) -> usize {
    calldata_at(f, MAX_PROOF_PQZL)
}

/// The node's job of the taxed step B. It names its `contract`: the Zether pool has an entry of the same name, and the node
/// refuses a job that names neither (`ENTRY_AMBIGUOUS`, docs/node/job-api.md).
// no caller yet: the operation's own job is built by `finish` with every other's
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn job(token: &str, args: Value) -> Value {
    super::deposit::job(ENTRY, token, args)
}

/// The operation's other transactions, each by its own measured row.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Others {
    pub step_a: Cost,
    /// on a token with the auditor link
    pub link: Option<Cost>,
    /// the record's other way out: never sent by the SDK on its own
    pub untaxed_step_b: Cost,
}

/// Before step A is sent: whether every transaction of the payment fits the chain's limits, and whether the untaxed step B does
/// too. `TX_EXCEEDS_CHAIN_LIMIT` names the first that does not and, for the taxed step B, what would fit. `GasUnquoted`: the
/// taxed step B's form has no measured row, and after step A nothing takes the amount back.
pub(crate) fn operation_fits(
    t: &Tables,
    f: &TaxForm,
    o: &Others,
    cap: Option<u64>,
    block: u64,
) -> Result<bool, SdkError> {
    let within = |c: Cost| fit::within(c, cap, block);
    if t.cost(f)?.is_none() {
        return Err(SdkError::GasUnquoted);
    }
    for c in [Some(o.step_a), o.link].into_iter().flatten() {
        if !within(c) {
            return Err(SdkError::TxExceedsChainLimit(Box::new(TaxFit {
                regular_gas: c.0,
                total_gas: c.1,
                regular_cap: cap,
                block_gas_limit: block,
                fits: vec![],
            })));
        }
    }
    form_fits(t, f, cap, block)?;
    Ok(within(o.untaxed_step_b))
}

/// The taxed step B `f` against the chain's two limits; with a second auditor a hidden fee that does not fit is told beside the public one
/// of step A that does ([`crate::confidential::second_fits`]).
pub(super) fn form_fits(
    t: &Tables,
    f: &TaxForm,
    cap: Option<u64>,
    block: u64,
) -> Result<(), SdkError> {
    if !f.second {
        return fit::fits(t, f, cap, block);
    }
    let l = crate::op::Limits {
        regular: cap,
        block,
        precompiled: vec![],
    };
    let public = TaxForm {
        hidden_fee: false,
        ..*f
    };
    let public = || match f.hidden_fee {
        true => t.cost(&public),
        false => Ok(None),
    };
    crate::confidential::second_fits(t.cost(f)?, public, &l)
}

/// A line of the confirmation: its name and what a wallet shows.
pub(crate) type Line = (&'static str, &'static str);

pub(crate) const ONLY_TAXED_FITS: Line = (
    "POOL_TAX_ONLY_TAXED_FITS",
    "on this chain only the taxed form finishes this payment; if it is refused after step A the payment waits, and where the \
token's authority can no longer lift the refusal, until the chain's block limit is raised",
);
pub(crate) const VERIFIER_REVOCABLE: Line = (
    "POOL_TAX_VERIFIER_REVOCABLE",
    "this token's administrator can revoke its verifier; while it is revoked no form of the payout lands, and if no \
administrator is left then, never",
);

/// Who decides that a payout lands, from the token's own views (`pqzVerifyConfig()`, `admin()`), which name no payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Verifier {
    pub offchain: bool,
    pub fixed: bool,
    pub admin: W,
}

/// The same of a step A that named a second auditor (SAU-0070).
pub(crate) const ONLY_TAXED_FITS_SECOND: Line =
    (ONLY_TAXED_FITS.0, super::paid_second::ONLY_TAXED_FITS);

/// What the one confirmation says of the ways out, before step A; `second`: one that names a second auditor.
pub(crate) fn lines(untaxed_fits: bool, v: &Verifier, second: bool) -> Vec<Line> {
    let only = if second {
        ONLY_TAXED_FITS_SECOND
    } else {
        ONLY_TAXED_FITS
    };
    let revocable = v.offchain && !v.fixed && v.admin != [0; 32];
    [(!untaxed_fits, only), (revocable, VERIFIER_REVOCABLE)]
        .into_iter()
        .filter_map(|(on, l)| on.then_some(l))
        .collect()
}

/// Whether the read kept from before step A serves step B, by the auditor epoch the landed record holds: the auditor in force at
/// the landing reads the payment. `TaxReadUnconfirmed`: another one; read again, show it and wait, nothing encrypted meanwhile.
pub(crate) fn serves(kept: &Kept, landed_epoch: u64) -> Result<(), SdkError> {
    (kept.auditor_epoch == landed_epoch)
        .then_some(())
        .ok_or(SdkError::TaxReadUnconfirmed)
}

/// Whether a read taken anew between the steps is no older than the scan that showed the pending record, at `scanned`.
pub(crate) fn as_late(new: &Kept, scanned: u64) -> Result<(), SdkError> {
    (new.block >= scanned)
        .then_some(())
        .ok_or(scaas_ua::tax::TaxRefusal::ReadUnverified.into())
}

/// An entry's event in the pool's spend log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpendEvent {
    Withdraw,
    Ragequit,
    StepA,
    Link,
    StepB,
    TaxedStepB,
    /// with a second auditor (SAU-0033)
    SecondStepA,
    SecondStepB,
    SecondMerged,
    SecondTaxedStepB,
}

/// The event `e` of a spend log entry. `PoolSpendEventUnknown`: the page stops there; it is never read as one this build knows.
pub(crate) fn spend_event(e: u8) -> Result<SpendEvent, SdkError> {
    Ok(match e {
        1 => SpendEvent::Withdraw,
        2 => SpendEvent::Ragequit,
        3 => SpendEvent::StepA,
        4 => SpendEvent::Link,
        5 => SpendEvent::StepB,
        6 => SpendEvent::TaxedStepB,
        7 => SpendEvent::SecondStepA,
        8 => SpendEvent::SecondStepB,
        9 => SpendEvent::SecondMerged,
        10 => SpendEvent::SecondTaxedStepB,
        _ => return Err(SdkError::PoolSpendEventUnknown),
    })
}

/// The keys a scan reads for one landed taxed payout. It takes no word of whose payment it is: a payer and anyone else read the same.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PageReads {
    /// `(ua, version)` of the PQZ keys: every party's and the auditor's of the landing
    pub keys: BTreeSet<(W, u64)>,
    /// `(ua, version)` of the payment KEM keys the envelopes were sealed to
    pub kems: BTreeSet<(W, u64)>,
}

/// The reads of the taxed payout whose main blob is `main`, its fee blob `fee` where the record names one. `Malformed`: a fee blob
/// the record names and the caller lacks, or one it does not name.
pub(crate) fn page_reads(
    main: (&[u8], &TaxedBlob),
    fee: Option<(&[u8], &TaxedBlob)>,
) -> Result<PageReads, BlobRefusal> {
    let (code, r) = main;
    let b = MainBlob::parse(code, r)?;
    if (r.other != [0; 20]) != fee.is_some() {
        return Err(BlobRefusal::Malformed);
    }
    let mut out = PageReads::default();
    let shared = b.fee.map(|f| f.fee_payee);
    // the tail's order: the payee, the tax account, a shared fee leg, the auditor
    let uas = [
        Some(b.payee),
        Some(b.tax_account),
        shared,
        r.auditor_on.then_some(r.auditor_ua),
    ];
    out.keys
        .extend(uas.into_iter().flatten().zip(b.tail.kv.iter().copied()));
    if let Some((code, r)) = fee {
        let f = FeeBlob::parse(code, r)?;
        let uas = [Some(f.fee_payee), r.auditor_on.then_some(r.auditor_ua)];
        out.keys
            .extend(uas.into_iter().flatten().zip(f.kv.iter().copied()));
    }
    for (ua, e) in [b.payee, b.tax_account].into_iter().zip(b.envelopes) {
        out.kems.extend(e.map(|e| (ua, e.kem_version)));
    }
    Ok(out)
}

#[cfg(test)]
#[path = "tax_tests.rs"]
mod tests;
