// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The checks of VS-0018 on a request of the lean routes, in their order; the first failure answers its code. Lean (owner
//! 2026-12-01): what the token's own entry refuses is not checked here. UNAUDITED.

use std::future::Future;
use std::pin::Pin;

use alloy::primitives::{keccak256, Address, B256, U256};
use alloy::sol_types::{SolCall, SolError, SolValue};
use pqz_ffi::stmt::{self, Form};

use crate::abi::{known_revert, IPqzToken, IUARegistry, PqzVerifyConfig};
use crate::chain::ChainError;
use crate::lean::{not_served, Request};
use crate::{
    agree, chain_refusal, leg_owner, on_nodes, refuse, At, DisclosureArgs, Pass, Plan, Refusal,
    Service, Token,
};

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

    /// The checks in their order, as far as they are built: steps 2 to 4. One node at one block, named by its hash under both
    /// policies.
    pub async fn check(&self, r: &Request) -> Result<(), Refusal> {
        self.admit(r)?;
        match &self.strict {
            None => on_nodes(&*self.chain, true, |at| self.admitted(at, r)).await,
            Some(pool) => agree(&*self.chain, pool, self.registry, &OnLean(self, r)).await,
        }
    }

    async fn admitted(&self, at: At<'_>, r: &Request) -> Result<(), Refusal> {
        self.steps(at, r).await.map_err(node_fault)
    }

    async fn steps(&self, at: At<'_>, r: &Request) -> Result<(), Refusal> {
        let (token, cfg) = self.released(at, r).await?;
        self.party(at, r, &token, &cfg).await?;
        self.authorized(at, r).await
    }

    /// Step 3: the token, a proxy of a configured release over the pinned registry; its class; the entry's proof system.
    async fn released(&self, at: At<'_>, r: &Request) -> Result<(Token, PqzVerifyConfig), Refusal> {
        let (st, tax) = (&r.statement[..], r.op.plan.tax());
        let token = self.token(at, r.token).await?;
        let cfg = self
            .read(at, token.at, IPqzToken::pqzVerifyConfigCall {})
            .await?;
        let (opening, n) = (cfg.pqzOpening, st.len());
        let mut forms = stmt::tax::TAX_FORMS.iter();
        if tax && !forms.any(|f| f.0 == opening && f.4 == n) {
            let what = format!("{n} B is no taxed statement of this token's");
            return Err(refuse("STATEMENT_LENGTH", what));
        }
        let max = stmt::MAX_PROOF_PQZL;
        if r.proof.len() > max {
            let what = format!("{} B, over {max} B", r.proof.len());
            return Err(refuse("PROOF_TOO_LARGE", what));
        }
        // a token without the taxed payment has no tax id: its revert is the request's, which named the entry
        let id = self.proof_system(at, &token, &cfg, tax).await;
        let (_, want) = if tax {
            id.map_err(by_request("PROOF_SYSTEM"))?
        } else {
            id?
        };
        if tax && st[32..64] != want {
            let what = "word 1 of the statement is not the token's tax id";
            return Err(refuse("PROOF_SYSTEM", what));
        }
        Ok((token, cfg))
    }

    /// Step 4, first half: the subject is the entry's party (VS-0003), read from the statement or from the chain, never believed.
    async fn party(
        &self,
        at: At<'_>,
        r: &Request,
        t: &Token,
        cfg: &PqzVerifyConfig,
    ) -> Result<(), Refusal> {
        let party = match &r.op.plan {
            Plan::Disclose(d) => self.discloser(at, r, t, cfg.pqzOpening, d).await?,
            p if p.debit() => Some(B256::from_slice(&r.statement[160..192])),
            _ => return Err(not_served(r.op.entry)),
        };
        if party != Some(r.subject) {
            let what = format!("{} is not the entry's party", r.subject);
            return Err(refuse("SUBJECT_MISMATCH", what));
        }
        Ok(())
    }

    /// Who may ask for the disclosure `d` in the role the request names; none where the role does not fit the kind or the entry has
    /// no such party. A taxed entry's parties are its record's, never what `_legOf` reads (VS-0003's Change of 2026-12-22).
    async fn discloser(
        &self,
        at: At<'_>,
        r: &Request,
        t: &Token,
        opening: bool,
        d: &DisclosureArgs,
    ) -> Result<Option<B256>, Refusal> {
        let role = r.op.subject_role;
        // an opening token has one kind, `SENDER_S`, which every holder of the leg's seed proves
        let fits = if opening {
            d.kind == 0
        } else {
            role.checked_sub(1) == Some(d.kind)
        };
        if !fits || !(1..=3).contains(&role) {
            return Ok(None);
        }
        if role == 1 {
            let (chain, uid) = (self.chain_id, self.chain_uid);
            let entry = entry_ref_of(chain, uid, t.at, r.subject, r.op.sender_counter);
            return Ok((entry == d.entry_ref).then_some(r.subject));
        }
        let entry_ref = d.entry_ref;
        let named = by_request("SUBJECT_MISMATCH");
        if let Some(x) = self.taxed_entry(at, t, entry_ref).await.map_err(&named)? {
            return if role == 3 {
                Ok(x.auditorOn.then_some(x.auditorUA))
            } else {
                match self.taxed_owner(at, t, &x, d).await.map_err(&named) {
                    Err(e) if e.error == "UNKNOWN_ENTRY" => Ok(None),
                    owner => owner.map(Some),
                }
            };
        }
        let c = IPqzToken::pqzEntryBlobCall {
            entryRef: entry_ref,
        };
        let blob = self.read(at, t.at, c).await.map_err(&named)?;
        if role == 2 {
            return Ok(leg_owner(&blob, d.leg, opening).map(|l| l.0));
        }
        // `auditorUAOf` answers for an entry that opted out too: the copies in the blob tell
        if !leg_owner(&blob, U256::ZERO, opening).is_some_and(|l| l.1) {
            return Ok(None);
        }
        let c = IPqzToken::auditorUAOfCall {
            entryRef: entry_ref,
        };
        self.read(at, t.at, c).await.map(Some).map_err(&named)
    }

    /// Step 4, second half: the subject signed what VS-0003 names for the entry, by the registry's own word.
    async fn authorized(&self, at: At<'_>, r: &Request) -> Result<(), Refusal> {
        let (purpose, digest) = r.signed_digest(self.chain_uid)?;
        let c = IUARegistry::requireAuthorizedCall {
            ua: r.subject,
            purposeTag: purpose,
            digest,
            auth: r.auth.clone(),
        };
        let asked = at
            .chain
            .call(at.node, at.block, self.registry, c.abi_encode().into());
        match asked.await {
            Ok(_) => Ok(()),
            // the call's gas ran out, which says nothing of the signature
            Err(ChainError::Revert(d)) if d.starts_with(&IUARegistry::UAVerifyGas::SELECTOR) => {
                Err(refuse("RPC_UNAVAILABLE", "requireAuthorized: UAVerifyGas"))
            }
            Err(ChainError::Revert(_)) => {
                let what = "the registry does not accept the subject's signature";
                Err(refuse("SUBJECT_SIG_INVALID", what))
            }
            Err(e) => Err(chain_refusal("requireAuthorized", e)),
        }
    }
}

/// `e` of a read that takes a word of the request: a revert without data, or by an error the contracts declare, is the request's
/// own fault on every node, so it is `code` and starts no failover. Any other data is no contract's answer: the node's failure.
fn by_request(code: &'static str) -> impl Fn(Refusal) -> Refusal {
    move |e| match &e.revert {
        Some(d) if known_revert(d) => refuse(code, e.detail),
        _ => e,
    }
}

/// The end of a pass: a view that takes no word of the request and reverts, or an answer that does not decode, is the node's
/// failure, and the pass starts over on the next node.
fn node_fault(e: Refusal) -> Refusal {
    match e.error {
        "CHAIN_READ_REVERTED" | "CHAIN_READ_FAILED" => refuse("RPC_UNAVAILABLE", e.detail),
        _ => e,
    }
}

/// `PqzCore.entryRefOf`: the reference of `from`'s debit number `counter` on `token`.
fn entry_ref_of(chain_id: u64, chain_uid: B256, token: Address, from: B256, counter: u64) -> B256 {
    let tag = keccak256("SCAAS-PQZ-ENTRY-V1");
    let id = U256::from(chain_id);
    keccak256((tag, id, chain_uid, token, from, U256::from(counter)).abi_encode())
}

/// A lean request's pass.
struct OnLean<'s, 'r>(&'s Service, &'r Request);

impl Pass for OnLean<'_, '_> {
    type Out = ();
    fn run<'a>(
        &'a self,
        at: At<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<(), Refusal>> + Send + 'a>> {
        Box::pin(self.0.admitted(at, self.1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `pqz/state.json`: entries a token wrote (forge), each with its sender and counter.
    #[test]
    fn entry_ref_of_role_1_equals_a_landed_entrys() {
        let path = "/../smartcontracts/vectors/pqz/state.json";
        let f = std::fs::read(format!("{}{path}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let f: serde_json::Value = serde_json::from_slice(&f).unwrap();
        let word = |v: &serde_json::Value| v.as_str().unwrap().parse::<B256>().unwrap();
        let (chain, uid) = (f["chainId"].as_u64().unwrap(), word(&f["chainUid"]));
        let token = f["token"].as_str().unwrap().parse().unwrap();
        let entries = f["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 11);
        for e in entries {
            let n = &e["sendCounter"];
            let n = n
                .as_u64()
                .unwrap_or_else(|| n.as_str().unwrap().parse().unwrap());
            let of = |n| entry_ref_of(chain, uid, token, word(&e["fromUA"]), n);
            assert_eq!(of(n), word(&e["entryRef"]), "{}", e["name"]);
            assert_ne!(of(n + 1), word(&e["entryRef"]));
        }
    }
}
