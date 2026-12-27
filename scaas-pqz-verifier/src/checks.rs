// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The checks of VS-0018 on a request of the lean routes, in their order; the first failure answers its code. Lean (owner
//! 2026-12-01): what the token's own entry refuses is not checked here. UNAUDITED.

use alloy::primitives::U256;
use pqz_ffi::stmt::{self, Form};

use crate::lean::{not_served, Request};
use crate::{on_nodes, refuse, Plan, Refusal, Service};

/// `expiresAt` is a multiple of this (VS-0004).
const EXPIRY_STEP: u64 = 60;

impl Plan {
    /// The lengths of the entry's statement at this build's set, a payment's on every kind of token.
    fn lengths(&self) -> Vec<usize> {
        match self {
            Plan::Single(..) => [
                Form::Transfer,
                Form::Transfer0,
                Form::TransferSplit,
                Form::TransferSplit0,
            ]
            .map(|f| f.stmt_len())
            .into(),
            Plan::Multi(..) => stmt::built_legs(&stmt::PQZL_ID)
                .iter()
                .flat_map(|&m| [false, true].map(|aud| stmt::multi_len(m, aud)))
                .collect(),
            Plan::Burn(..) | Plan::Unwrap(..) => vec![Form::Burn.stmt_len()],
            Plan::Disclose(_) => vec![Form::DiscloseSender.stmt_len()],
            Plan::Tax(..) => stmt::tax::TAX_FORMS.iter().map(|f| f.4).collect(),
            Plan::Pool(p) => pqz_ffi::pool::rows()
                .into_iter()
                .filter(|r| r.op == p.op())
                .map(|r| r.stmt_len)
                .collect(),
        }
    }
}

impl Service {
    /// Step 2: what the configuration serves, in the order VS-0018 lists it, and no chain read.
    pub fn admit(&self, r: &Request) -> Result<(), Refusal> {
        if r.v != 1 {
            return Err(refuse("BAD_REQUEST", "v: 1 only"));
        }
        if r.chain_id != U256::from(self.chain_id) {
            let what = format!("chain {}, not {}", r.chain_id, self.chain_id);
            return Err(refuse("CHAIN_MISMATCH", what));
        }
        if r.verifier != self.ua {
            let what = format!("verifier {}, not {}", r.verifier, self.ua);
            return Err(refuse("NOT_THIS_VERIFIER", what));
        }
        if !self.entries.contains(r.op.entry) {
            return Err(not_served(r.op.entry));
        }
        let (st, plan) = (&r.statement[..], &r.op.plan);
        if !plan.lengths().contains(&st.len()) {
            let what = format!("{} B: no {} of {}", st.len(), r.op.entry, stmt::SET);
            return Err(refuse("STATEMENT_LENGTH", what));
        }
        // the tax ids stand in word 1 of the taxed payment's statement and of no other's (VS-0003); the token's own id is step 3's
        let tax = [stmt::tax::PQZL_TAX_ID, stmt::tax::PQZL_TAX_SPLIT_ID];
        if tax.iter().any(|id| st[32..64] == *id) != plan.tax() {
            let what = "word 1 of the statement: another entry's proof system";
            return Err(refuse("STATEMENT_PROOF_SYSTEM", what));
        }
        let max = stmt::MAX_PROOF_PQZL.max(stmt::MAX_PROOF_PQZH);
        if r.proof.len() > max {
            let what = format!("{} B, over {max} B", r.proof.len());
            return Err(refuse("PROOF_TOO_LARGE", what));
        }
        let now = (self.clock)();
        let ahead = |t: u64, max: u64| now < t && t <= now.saturating_add(max);
        if !r.expires_at.is_multiple_of(EXPIRY_STEP) || !ahead(r.expires_at, self.request_max_secs)
        {
            let max = self.request_max_secs;
            let what = format!("expiresAt: a multiple of {EXPIRY_STEP}, at most {max} s ahead");
            return Err(refuse("REQUEST_EXPIRED", what));
        }
        if !ahead(r.verdict_valid_until, self.valid_max_secs) {
            let what = format!("verdictValidUntil: at most {} s ahead", self.valid_max_secs);
            return Err(refuse("VALID_UNTIL_RANGE", what));
        }
        Ok(())
    }

    /// The checks in their order, as far as they are built: step 2, then the token of step 3.
    pub async fn check(&self, r: &Request) -> Result<(), Refusal> {
        self.admit(r)?;
        on_nodes(&*self.chain, |at| async move {
            self.token(at, r.token).await.map(|_| ())
        })
        .await
    }
}
