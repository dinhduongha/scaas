// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pqz_anon_resend_opening` (the L6 plan's Task 21; PQP-0039, PQP-0116's replacement-opening row): what a payer hands, by any
//! channel off chain, a payee whose wallet cannot open the delivery of a payment. It is sealed to the request that was paid as this
//! wallet kept it, never to a key read again, from the pages of the last scan: no node is asked anything, so none learns of the
//! report, and the SDK sends the bytes nowhere. `scaas-ua` rebuilds the payment from the seed and holds it to the chain's words
//! before it seals. PQZ ≠ Zether. UNAUDITED.
use super::door::{Restricted, Tier};
use super::kept::Kept;
use super::lines::{End, Words};
use super::pages::{el, token_json, Reader};
use super::public::Outgoing;
use super::records::{kept, Kind};
use super::scan::{held, spend_handle, On, PqzAnonNoteId, PqzAnonScanRequest};
use crate::confidential::pool_shelf::digits;
use crate::op::evm;
use crate::{Sdk, SdkError};
use alloy::primitives::Address;
use scaas_ua::facade::pqz_pool::{PqzPoolHandles, PqzPoolIdentity as Id, PqzPoolRecordScope};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// The resend of the own payment at `at`, over the last scan of `on`'s pool. `Argument`: none of this wallet's there.
pub(crate) async fn resend(on: &On<'_>, at: &PqzAnonNoteId) -> Result<String, SdkError> {
    on.who.tier.may(Restricted::ResendOpening)?;
    let (_, _, pool) = evm(on.who.sdk, on.chain)?;
    let (pages, st) = Kept::load(&on.at, &pool, false).await?;
    let seen = pages.seen.clone().ok_or(SdkError::Argument)?;
    let reader = Reader {
        pool: &pool,
        factory: Address::ZERO,
        chain_uid: on.chain_uid,
        token: Address::from(on.token),
        ua: on.who.ua,
    };
    let f = &seen.facts;
    let w = Words::new(&on.who, (&pages, &st.held, f), token_json(&reader, f));
    let deposit = match *at {
        PqzAnonNoteId::Deposit { deposit_no } => Some(deposit_no),
        PqzAnonNoteId::Leaf { index } => (0..f.deposits).find(|n| w.landed(*n) == Some(index)),
    };
    let (kind, key, ids, entry) = match (deposit, at) {
        (Some(no), _) => {
            let own = w.deposit(no).filter(|d| d.depositor.0 == on.who.ua);
            let d = own.ok_or(SdkError::Argument)?;
            let key = digits(el(&d.commitment).as_slice());
            (Kind::Outgoing, key, vec![Id::Deposit(no)], None)
        }
        (None, PqzAnonNoteId::Leaf { index }) => {
            let lines = w.lines(&held(&w).await?).await?;
            // the line it ends: once its payee has spent it, it was opened
            let l = lines.into_iter().find(|l| {
                let last = l.notes.last();
                l.end == End::Live && last.is_some_and(|n| n.passed && n.position == Some(*index))
            });
            let l = l.ok_or(SdkError::Argument)?;
            let leaf = st.held.leaves.get(*index as usize);
            let key = digits(leaf.ok_or(SdkError::Argument)?.as_slice());
            let entry = l.entry.ok_or(SdkError::Argument)?;
            let ids = vec![Id::Leaf(*index), Id::Deposit(l.deposit_no)];
            (Kind::Passed, key, ids, Some(entry))
        }
        _ => return Err(SdkError::Argument),
    };
    let scope = PqzPoolRecordScope::Pool {
        chain_uid: on.chain_uid,
        token: on.token,
    };
    let of: Option<Outgoing> = kept(&on.at, on.who.h, &scope, (kind, &key)).await?;
    let of = of.ok_or(SdkError::Argument)?;
    let paid = match (deposit, entry) {
        (Some(no), _) => {
            json!({"deposit": {"depositNo": no.to_string(), "salt": of.salt, "value": of.value.to_string()}})
        }
        (None, entry) => json!({"change": {"entry": entry}}),
    };
    let body = json!({"request": of.request, "paid": paid, "pages": w.body(&ids, &BTreeSet::new()).await?});
    let none = PqzPoolHandles::default();
    let r = on.who.h.call("poolResend", &body, &none)?;
    let r = r.get("resend").filter(|r| r.is_object());
    r.map(Value::to_string).ok_or(SdkError::Internal)
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl crate::confidential::Confidential {
    /// The opening of an own payment sealed once more to the request it paid (PQP-0039), PQP-0115's resend form as JSON text, for
    /// any channel off chain: the payee takes it by [`Self::pqz_anon_import_opening`]. `at` is the payment by its delivery's
    /// position, `Leaf`, a deposit's or a passed change's; a deposit by its number, `Deposit`, the only name of one still in the
    /// sink. Scan first: the words are the last scan's. Nothing is asked of a node and nothing sent.
    ///
    /// `Argument`: no payment of this wallet there as of that scan, a payee that has spent it since among them; one whose request
    /// this wallet does not hold (paid from another device, or before a restore), or whose terms do not rebuild the words there.
    /// `WalletLocked`, `ChainUnknown`, `PoolIndexRefused`: scan again.
    pub async fn pqz_anon_resend_opening(
        &self,
        req: PqzAnonScanRequest,
        at: PqzAnonNoteId,
    ) -> Result<String, SdkError> {
        let sdk: std::sync::Arc<Sdk> = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let h = spend_handle(&sdk, &req)?;
                resend(&On::of(&sdk, &req, &h, Tier::Spend)?, &at).await
            })
            .await
    }
}

#[cfg(all(test, feature = "vectors"))]
#[path = "resend_tests.rs"]
mod tests;
