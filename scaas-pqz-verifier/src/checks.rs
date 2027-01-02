// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The checks of VS-0018 on a request of the lean routes, in their order; the first failure answers its code. Lean (owner
//! 2026-12-01): what the token's own entry refuses is not checked here. UNAUDITED.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;

use alloy::primitives::{b256, keccak256, Address, Bytes, B256, U256};
use alloy::sol_types::{SolCall, SolError, SolInterface, SolValue};
use pqz_ffi::stmt::{self, Form};
use tokio::sync::watch;

use crate::abi::ISecondAuditorRefusal::{self as E, ISecondAuditorRefusalErrors as SecondRefusal};
use crate::abi::{
    known_revert, IPqzPool, IPqzSecondAuditor, IPqzToken, IUARegistry, PqzPoolDigest, PqzVerdict,
    PqzVerifyConfig,
};
use crate::auth::HEADER;
use crate::chain::{Block, ChainError};
use crate::lean::{not_served, result_abi, result_json, Encoding, Outcome, Request};
use crate::msig::Member;
use crate::records::{Claim, Record};
use crate::{
    agree, auditor_refusal, chain_refusal, leg_owner, on_nodes, pqz_key_hash, refuse,
    second_auditor_refusal, At, DisclosureArgs, KeyOf, Pass, Plan, Pool, Refusal, Scope, Service,
    Token, Word, READS_DONE, SECOND_KIND, VALID,
};

/// `expiresAt` is a multiple of this (VS-0004).
const EXPIRY_STEP: u64 = 60;
/// `PqzCore.PqzStorage.auditorUAs` (`mapping(uint32 epoch => bytes32 ua)`): the slot of the shared auditors of the token's past
/// epochs, which no view answers. Pinned by the layout (`test/v2/layout/namespaces.json`, `auditorUAs[E]`).
const AUDITOR_UAS: B256 = b256!("da865ec17214f25b93cdb133d719c79392c290a4b9089fd0bba156256c521519");
/// A key a statement names: its owner, its version, and where it stands in the statement; nowhere for a key which only the
/// statement of a later entry names.
type NamedKey = (B256, u64, Option<usize>);

impl Plan {
    /// The lengths of the entry's statement at this build's set, a payment's on every kind of token.
    fn lengths(&self) -> Vec<usize> {
        match self {
            // a hidden deposit's first step is a transfer of the token
            Plan::Single(..) | Plan::Pool(Pool::Hidden(_)) => [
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
            Plan::Disclose(_) | Plan::DiscloseSecond(_) => vec![Form::DiscloseSender.stmt_len()],
            Plan::Tax(..) => stmt::tax::TAX_FORMS.iter().map(|f| f.4).collect(),
            Plan::TransferSecond(..) | Plan::TaxSecond(_) => stmt::aud2::AUD2_FORMS
                .iter()
                .filter(|f| f.op == self.op())
                .map(|f| f.stmt)
                .collect(),
            Plan::Pool(p) => pool_lengths()
                .filter(|(op, _)| *op == p.op())
                .map(|(_, n)| n)
                .collect(),
        }
    }

    /// Whether a statement of `n` bytes is one of the entry's on a token with the opening flag `opening`, for the entries whose forms
    /// the flag parts (VS-0003, SAU-0021).
    fn fits(&self, opening: bool, n: usize) -> bool {
        match self {
            Plan::Tax(..) => stmt::tax::TAX_FORMS
                .iter()
                .any(|f| f.0 == opening && f.4 == n),
            Plan::TransferSecond(..) | Plan::TaxSecond(_) => stmt::aud2::AUD2_FORMS
                .iter()
                .filter(|f| f.split == opening && (opening || !f.opening_only))
                .any(|f| (f.op, f.stmt) == (self.op(), n)),
            _ => true,
        }
    }
}

/// The op and the length of every pool statement of this set, those which only an opening token takes among them (SAU-0021; the
/// precompile's table, `pqz_ffi::pool::rows`, leaves these out).
pub(crate) fn pool_lengths() -> impl Iterator<Item = (u8, usize)> {
    use stmt::pool as p;
    let all = p::variants().filter(|_| p::HAS_POOL);
    all.map(|(n, f)| (n.op(), p::stmt_len(n, f)))
}

/// The longest proof of any relation (VS-0005).
pub(crate) fn max_proof() -> usize {
    stmt::MAX_PROOF_PQZL
        .max(stmt::aud2::MAX_PROOF_AUD2)
        .max(stmt::MAX_PROOF_PQZH)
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
        if r.verifier != self.ua && self.member_of(r).is_none() {
            let what = format!("verifier {}, not {}", r.verifier, self.ua);
            return Err(refuse("NOT_THIS_VERIFIER", what));
        }
        self.shaped(r)?;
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

    /// The part of step 2 on the operation and its bytes alone: an entry served, a statement and a proof of its lengths.
    pub(crate) fn shaped(&self, r: &Request) -> Result<(), Refusal> {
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
        // so do the second auditor's ids in the entries' under `secondAuditorPsid()` (SAU-0021)
        if stmt::aud2::is_aud2_id(&st[32..64]) != plan.second() {
            let what = "word 1 of the statement: another entry's proof system";
            return Err(refuse("STATEMENT_PROOF_SYSTEM", what));
        }
        let max = max_proof();
        if r.proof.len() > max {
            let what = format!("{} B, over {max} B", r.proof.len());
            return Err(refuse("PROOF_TOO_LARGE", what));
        }
        // PQP-0008: a lane of `q` or more is in no nullifier, and the token's records refuse it (`PoolNotCanonical`)
        let lanes = |n: &PqzPoolDigest| [n.w0, n.w1].map(U256::into_limbs).concat();
        if plan
            .nullifier()
            .is_some_and(|n| lanes(n).iter().any(|l| *l >= stmt::Q))
        {
            return Err(refuse("BAD_REQUEST", "nullifier: a lane not below q"));
        }
        Ok(())
    }

    /// This signer as the member the request asks: the request names its `msig` and not itself.
    fn member_of(&self, r: &Request) -> Option<&Member> {
        self.member.as_ref().filter(|m| m.ua == r.verifier)
    }

    /// The nine checks of VS-0018 after the decode, and the record they end in. `Err`: refused at steps 2 to 4, or unable to reach
    /// step 5, and kept nowhere. `Ok`: the request's record, final; still pending only when another run of the signer works on it.
    pub async fn run(&self, r: &Request, encoding: Encoding) -> Result<Record, Refusal> {
        self.run_telling(r, encoding, &watch::Sender::new(false))
            .await
    }

    /// [`Service::run`]; `created` turns true when this run has created the request's record, which it then always finishes.
    pub async fn run_telling(
        &self,
        r: &Request,
        encoding: Encoding,
        created: &watch::Sender<bool>,
    ) -> Result<Record, Refusal> {
        self.run_from(r, encoding, None, created).await
    }

    /// The same for a copy read from the store `from`, a destination of the record from its admission on (VS-0031).
    pub(crate) async fn run_from(
        &self,
        r: &Request,
        encoding: Encoding,
        from: Option<&str>,
        created: &watch::Sender<bool>,
    ) -> Result<Record, Refusal> {
        self.admit(r)?;
        let run = Run {
            service: self,
            request: r,
            encoding,
            from,
            created,
        };
        let end = match &self.strict {
            None => on_nodes(&*self.chain, true, |at| run.pass(at)).await,
            Some(pool) => agree(&*self.chain, pool, self.registry, &run).await,
        };
        let (outcome, served) = match end {
            Ok(End::Known(record)) => return Ok(record),
            Ok(End::Final(outcome, served)) => (*outcome, served),
            Err(e) if !run.is_created() => return Err(e),
            Err(e) => (Outcome::refusal(e.error, &e.detail), None),
        };
        let ok = self.finalise(r.id, encoding, &outcome).await?;
        if ok {
            if outcome.held().is_none() {
                self.kept.proof(r);
            }
            if let Some(Served { block, uas }) = served {
                let nodes = (self.chain.clone(), self.strict.clone());
                let now = (self.clock)();
                self.kept.keys_of(nodes, self.registry, block, uas, now);
            }
        }
        let record = self.records.get(&r.id).await.map_err(store_fault)?;
        record.ok_or_else(|| refuse("VERIFIER_FAULT", "the record store: the record is gone"))
    }

    /// Makes the record `id` final, unless it is: a final record never changes. `true`: it is final by this call, with no refusal.
    async fn finalise(&self, id: B256, encoding: Encoding, o: &Outcome) -> Result<bool, Refusal> {
        let mut result = written(encoding, id, self.ua, o);
        let ok = result.len() <= RESULT_MAX && !matches!(o, Outcome::Refusal { .. });
        if result.len() > RESULT_MAX {
            let too_large = Outcome::refusal("RESULT_TOO_LARGE", "over 64 KiB in its encoding");
            result = written(encoding, id, self.ua, &too_large);
        }
        let done = self.records.finalise(&id, &result).await;
        done.map(|first| first && ok).map_err(store_fault)
    }

    /// The records' own work (VS-0023): a record still pending at the later of its request's expiries is `VERIFIER_FAULT`, whoever
    /// created it; a final one past its retention is deleted.
    pub async fn upkeep(&self) -> anyhow::Result<()> {
        let now = (self.clock)();
        for (id, encoding) in self.records.overdue(now).await? {
            let lost = Outcome::refusal("VERIFIER_FAULT", "its work did not end in time");
            let result = written(encoding, id, self.ua, &lost);
            self.records.finalise(&id, &result).await?;
        }
        self.records.expire(now, self.result_keep_secs).await?;
        self.kept.forget(now).await
    }

    /// Ends when what the signer began to keep before (VS-0027) is kept or given up; no answer waits for it.
    pub async fn settled(&self) {
        self.kept.settled().await;
    }

    /// The kept proof of a pool link under this key (VS-0027); none with the switch off, and for a store that fails.
    pub async fn link_proof(&self, token: &Address, link: &B256, proof: &B256) -> Option<Vec<u8>> {
        let item = self.kept.link_proof(token, link, proof).await;
        item.unwrap_or_else(|e| {
            tracing::warn!("a kept proof is not read: {e:#}");
            None
        })
    }

    /// The kept proof named by the record of state `record` and the hash it holds (VS-0081); none as [`Self::link_proof`]'s.
    pub async fn kept_proof(
        &self,
        token: &Address,
        record: &B256,
        proof: &B256,
    ) -> Option<Vec<u8>> {
        let item = self.kept.any_proof(token, record, proof).await;
        item.unwrap_or_else(|e| {
            tracing::warn!("a kept proof is not read: {e:#}");
            None
        })
    }

    /// The record of `id`, whoever asks (VS-0021), to the end of its retention.
    pub async fn record(&self, id: &B256) -> Result<Option<Record>, Refusal> {
        let kept = self.records.get(id).await.map_err(store_fault)?;
        let (now, keep) = ((self.clock)(), self.result_keep_secs);
        Ok(kept.filter(|r| r.result.is_none() || r.until.saturating_add(keep) > now))
    }

    /// Step 3: the token, a proxy of a configured release over the pinned registry; its class; the entry's proof system.
    pub(crate) async fn released(&self, at: At<'_>, r: &Request) -> Result<Released, Refusal> {
        let (st, plan) = (&r.statement[..], &r.op.plan);
        let (tax, second) = (plan.tax(), plan.second());
        let token = self.token(at, r.token).await?;
        let cfg = self
            .read(at, token.at, IPqzToken::pqzVerifyConfigCall {})
            .await?;
        let (opening, n) = (cfg.pqzOpening, st.len());
        if !plan.fits(opening, n) {
            let what = format!("{n} B is no {} statement of this token's", r.op.entry);
            return Err(refuse("STATEMENT_LENGTH", what));
        }
        // a token without a pool has no pool id: its revert is the request's, which named the entry
        let pool = match r.op.plan.pool_op() {
            Some(op) => {
                let id = self.pool_system(at, &token, op).await;
                Some((op, id.map_err(by_request("PROOF_SYSTEM"))?))
            }
            None => None,
        };
        let tag = B256::from_slice(&st[..32]);
        // SAU-0021: the flag is the token's, never the request's
        if pool.is_some() && !opening && stmt::pool::opening_only(&tag.0) {
            let what = "word 0 of the statement: a relation of the opening tokens alone";
            return Err(refuse("PROOF_SYSTEM", what));
        }
        proof_fits(r, pool.map_or(B256::ZERO, |(_, id)| id))?;
        if let Some((_, psid)) = pool {
            return Ok(Released { token, cfg, psid });
        }
        // a token without the taxed payment has no tax id: its revert is the request's, which named the entry
        let id = if second {
            self.second_system(at, &token, opening).await
        } else {
            self.proof_system(at, &token, &cfg, tax).await
        };
        let (psid, want) = if tax || second {
            id.map_err(by_request("PROOF_SYSTEM"))?
        } else {
            id?
        };
        if (tax || second) && st[32..64] != want {
            let what = "word 1 of the statement is not the token's id for the entry";
            return Err(refuse("PROOF_SYSTEM", what));
        }
        Ok(Released { token, cfg, psid })
    }

    /// Whether a transaction of the token may carry the hash of its proof alone (`pqzProofCarry`, CTR-PQZ-0082).
    pub(crate) async fn carries_hash(&self, at: At<'_>, t: &Token) -> Result<bool, Refusal> {
        let c = IPqzToken::pqzProofCarryCall {};
        match self.read(at, t.at, c).await? {
            0 => Ok(false),
            1 => Ok(true),
            n => Err(refuse("CHAIN_READ_FAILED", format!("pqzProofCarry: {n}"))),
        }
    }

    /// Step 4, first half: the subject is the entry's party (VS-0003), read from the statement or from the chain, never believed.
    async fn party(&self, at: At<'_>, r: &Request, t: &Released) -> Result<(), Refusal> {
        let party = match &r.op.plan {
            Plan::Disclose(d) | Plan::DiscloseSecond(d) => self.discloser(at, r, t, d).await?,
            p if p.debit() => Some(B256::from_slice(&r.statement[160..192])),
            Plan::Pool(p) => self.pool_party(at, p, &t.token, r.subject).await?,
            _ => return Err(not_served(r.op.entry)),
        };
        if party != Some(r.subject) {
            let what = format!("{} is not the entry's party", r.subject);
            return Err(refuse("SUBJECT_MISMATCH", what));
        }
        Ok(())
    }

    /// `subject`, if it is a party of the pool entry `p`: the depositor on record, the relayer the operation names (a native id), or
    /// the recipient, which a later step takes from the record of the earlier one. Never the owner of a note, whom the token does
    /// not know either. A record that does not stand names nobody.
    async fn pool_party(
        &self,
        at: At<'_>,
        p: &Pool,
        t: &Token,
        subject: B256,
    ) -> Result<Option<B256>, Refusal> {
        let named = by_request("SUBJECT_MISMATCH");
        let step_a = |nf: &PqzPoolDigest| self.read(at, t.at, step_a_of(nf));
        let step_a_second = |nf: &PqzPoolDigest| self.read(at, t.at, step_a_second_of(nf));
        let parties = match p {
            Pool::Hidden(_) => return Err(not_served("a debit")),
            Pool::NoteIn((n,)) => {
                let c = IPqzPool::poolDepositCall { n: n.depositNo };
                let record = self.read(at, t.at, c).await.map_err(named)?;
                [record.depositor, B256::ZERO]
            }
            Pool::Ragequit((r, _)) => [r.depositor, B256::ZERO],
            Pool::Withdraw((w,)) => [w.relayer.into_word(), w.recipient],
            Pool::StepA((w,)) => [w.relayer.into_word(), w.recipient],
            Pool::WithdrawHidden((w, _)) => [w.relayer.into_word(), w.recipient],
            Pool::StepASecond((w, _)) => [w.relayer.into_word(), w.recipient],
            Pool::WithdrawHiddenSecond((w, ..)) => [w.relayer.into_word(), w.recipient],
            Pool::StepBSecond((b, ..)) => {
                let record = step_a_second(&b.nullifier).await.map_err(named)?;
                [b.relayer.into_word(), record.stepA.recipient]
            }
            Pool::PayWithTaxSecond((b, _)) => {
                let record = step_a_second(&b.nullifier).await.map_err(named)?;
                [b.relayer.into_word(), record.stepA.recipient]
            }
            Pool::StepB((b, _)) => {
                let record = step_a(&b.nullifier).await.map_err(named)?;
                [b.relayer.into_word(), record.recipient]
            }
            Pool::PayWithTax((b, _)) => {
                let record = step_a(&b.nullifier).await.map_err(named)?;
                [b.relayer.into_word(), record.recipient]
            }
            Pool::Link((l, _)) => {
                let c = IPqzPool::poolNullifierCall {
                    nf: l.nullifier.clone(),
                };
                let record = self.read(at, t.at, c).await.map_err(&named)?;
                // the recipient of a withdraw in two steps is on its step A's record (`checkLink`)
                let recipient = if record.kind == 3 {
                    step_a(&l.nullifier).await.map_err(named)?.recipient
                } else {
                    record.recipient
                };
                [l.relayer.into_word(), recipient]
            }
        };
        let mut parties = parties.into_iter().filter(|p| !p.is_zero());
        Ok(parties.find(|p| *p == subject))
    }

    /// Who may ask for the disclosure `d` in the role the request names; none where the role does not fit the kind or the entry has
    /// no such party. A taxed entry's parties are its record's, never what `_legOf` reads (VS-0003's Change of 2026-12-22). The entry's
    /// second auditor is read before its bytes (SAU-0038): each of the two disclosure entries takes its own entries alone, and only an
    /// entry with C has role 4, C itself, and kind 3, C's copy.
    async fn discloser(
        &self,
        at: At<'_>,
        r: &Request,
        t: &Released,
        d: &DisclosureArgs,
    ) -> Result<Option<B256>, Refusal> {
        let (role, opening, t) = (r.op.subject_role, t.cfg.pqzOpening, &t.token);
        let twin = matches!(r.op.plan, Plan::DiscloseSecond(_));
        // an opening token has one kind, `SENDER_S`, which every holder of the leg's seed proves
        let fits = if opening {
            d.kind == 0
        } else {
            role.checked_sub(1) == Some(d.kind)
        };
        let roles = if twin { SECOND_KIND + 1 } else { 3 };
        if !fits || !(1..=roles).contains(&role) {
            return Ok(None);
        }
        let c = IPqzSecondAuditor::secondAuditorOfCall { r#ref: d.entry_ref };
        let c = self.read(at, t.at, c).await;
        let second = c.map_err(by_request("SUBJECT_MISMATCH"))?;
        if second.secondAuditorUA.is_zero() == twin {
            return Ok(None);
        }
        if role == 1 {
            let (chain, uid) = (self.chain_id, self.chain_uid);
            let entry = entry_ref_of(chain, uid, t.at, r.subject, r.op.sender_counter);
            return Ok((entry == d.entry_ref).then_some(r.subject));
        }
        let entry_ref = d.entry_ref;
        let named = by_request("SUBJECT_MISMATCH");
        // it takes no word of the request, so its revert is the node's fault: read here before the lookup below names one
        self.read(at, t.at, IPqzToken::kindCall {}).await?;
        if twin {
            let c = IPqzToken::auditorUAOfCall {
                entryRef: entry_ref,
            };
            return match role {
                2 => {
                    let leg = self.second_leg(at, t, d).await.map_err(&named)?;
                    Ok(Some(leg.ua))
                }
                3 if second.stateCopy => self.read(at, t.at, c).await.map(Some).map_err(&named),
                4 => Ok(Some(second.secondAuditorUA)),
                _ => Ok(None),
            };
        }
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

    /// Step 6: the token's own view builds the statement from `op` at the pinned block, byte for byte the request's. For a payment the
    /// view first runs the landing's checks of the named auditors, and its refusal there is answered by the contract's name.
    /// A pool payout's view checks no state, so its second auditor is held here first ([`Self::payout_second_auditor`]).
    pub(crate) async fn rebuilt(
        &self,
        at: At<'_>,
        r: &Request,
        t: &Released,
    ) -> Result<(), Refusal> {
        if let Plan::Pool(p) = &r.op.plan {
            self.payout_second_auditor(at, p, t).await?;
        }
        let view = r.op.plan.view(r.op.binding);
        let asked = at.chain.call(at.node, at.block, t.token.at, view.into());
        let out = asked.await.map_err(|e| match e {
            ChainError::Revert(d) => {
                let named = r.op.plan.named().and_then(|_| auditor_refusal(&d));
                // the contract's names of a second auditor, on the entries that have one
                let second = r.op.entry.ends_with("SecondAuditor").then_some(&d);
                let second = second.and_then(|d| SecondRefusal::abi_decode(d).ok());
                let c = r.op.plan.second_auditor().unwrap_or_default().0;
                named
                    .or_else(|| second.map(|e| second_auditor_refusal(&e, c)))
                    .unwrap_or_else(|| refuse("STATEMENT_VIEW_REVERTED", d.to_string()))
            }
            e => chain_refusal("statement view", e),
        })?;
        let rebuilt = Bytes::abi_decode(&out)
            .map_err(|e| refuse("CHAIN_READ_FAILED", format!("statement view: {e}")))?;
        if rebuilt != r.statement {
            let what = "the token's view builds other bytes at the pinned block";
            return Err(refuse("STATEMENT_MISMATCH", what));
        }
        Ok(())
    }

    /// What the landing of a pool payout holds of its second auditor C at the pinned block (SAU-0004), in its order and by its names: C
    /// has a key of the set, current at the version the payout names (a step A names none), and is none of the other parties: the
    /// payee, the auditor of the copy's epoch where the token has one, a taxed payout's tax account and fee payee.
    async fn payout_second_auditor(
        &self,
        at: At<'_>,
        p: &Pool,
        t: &Released,
    ) -> Result<(), Refusal> {
        let record = |nf| self.read(at, t.token.at, step_a_second_of(nf));
        let (c, signed, mut parties, epoch) = match p {
            Pool::StepASecond((w, a)) => (a.secondAuditorUA, None, vec![w.recipient], None),
            Pool::WithdrawHiddenSecond((w, _, a)) => {
                let version = Some(a.secondAuditorKeyVersion);
                (a.secondAuditorUA, version, vec![w.recipient], None)
            }
            Pool::StepBSecond((b, _, a)) => {
                let r = record(&b.nullifier).await?;
                let (version, epoch) = (a.secondAuditorKeyVersion, r.stepA.auditorEpoch);
                let parties = vec![r.stepA.recipient];
                (r.secondAuditorUA, Some(version), parties, Some(epoch))
            }
            Pool::PayWithTaxSecond((b, _)) => {
                let r = record(&b.nullifier).await?;
                let (version, epoch) = (b.secondAuditorKeyVersion, r.stepA.auditorEpoch);
                // without the fee leg the fee payee is 0, which C is not
                let parties = vec![r.stepA.recipient, b.taxAccount, b.feePayee];
                (r.secondAuditorUA, Some(version), parties, Some(epoch))
            }
            _ => return Ok(()),
        };
        let no = |e: SecondRefusal| Err(second_auditor_refusal(&e, c));
        if c.is_zero() {
            return no(SecondRefusal::SecondAuditorRequired(
                E::SecondAuditorRequired {},
            ));
        }
        let held = async {
            let version = self.current(at, c, Some(t.scope())).await?;
            self.stored_key(at, c, t.scope(), version).await?;
            Ok(version)
        };
        let current = match held.await.map_err(by_request("KEY_NOT_STORED")) {
            Err(e) if e.error == "KEY_NOT_STORED" => {
                let e = E::SecondAuditorKeyMissing { secondAuditorUA: c };
                return no(SecondRefusal::SecondAuditorKeyMissing(e));
            }
            v => v?,
        };
        if let Some(signed) = signed.filter(|v| *v != current) {
            let e = E::SecondAuditorKeyMoved {
                secondAuditorUA: c,
                signedVersion: signed,
                currentVersion: current,
            };
            return no(SecondRefusal::SecondAuditorKeyMoved(e));
        }
        let mode = self.read(at, t.token.at, IPqzToken::auditorModeCall {});
        if mode.await? != 0 {
            parties.push(match epoch {
                Some(e) => self.auditor_at(at, &t.token, e).await?,
                None => {
                    self.read(at, t.token.at, IPqzToken::auditorUACall {})
                        .await?
                }
            });
        }
        if parties.contains(&c) {
            let e = E::SecondAuditorAsParty { secondAuditorUA: c };
            return no(SecondRefusal::SecondAuditorAsParty(e));
        }
        Ok(())
    }

    /// The keys of a pool entry. The pool's sink key belongs to nobody and has no record: it is held here against its own expansion
    /// from the chain's seed (PQP-0005). Two entries spend a note although only the entry after them names a key: step A, whose step
    /// B needs the recipient's key and the auditor's, and a withdraw with the auditor link, whose link needs the auditor's; so those
    /// are held at this block too, by their records' bytes, and no such spend gets a verdict whose next step could get none. A second
    /// auditor's key is held wherever the auditor's is: at the version the payout names, and after a step A at its current one.
    async fn pool_keys(
        &self,
        at: At<'_>,
        p: &Pool,
        st: &[u8],
        t: &Released,
    ) -> Result<Vec<NamedKey>, Refusal> {
        let (token, scope) = (&t.token, Some(t.scope()));
        // where the field `f` of a pool statement stands; the tag says which fields it has, the auditor's copy among them
        let form = st[..32].try_into().ok();
        let form = form.and_then(|tag| stmt::pool::from_op_tag(p.op(), tag));
        let layout = match form {
            Some((n, f)) => stmt::pool::layout(n, f),
            None if matches!(p, Pool::Hidden(_)) => &[],
            None => {
                return Err(refuse(
                    "STATEMENT_MISMATCH",
                    "word 0 names no pool statement",
                ))
            }
        };
        let field = |f: &str| {
            let i = layout.iter().position(|x| x.0 == f)?;
            Some(layout[..i].iter().map(|x| x.1).sum::<usize>())
        };
        let sink = |o: Option<usize>| {
            let key = pqz_ffi::pool::sink_key(&self.chain_uid.0).ok();
            let stands = o.and_then(|o| st.get(o..o + stmt::PK_BYTES));
            if key.is_none() || stands != key.as_deref() {
                let what = "the statement's sink key is not the expansion of the chain's seed";
                return Err(refuse("KEY_SINK_MISMATCH", what));
            }
            Ok(())
        };
        // a key at the version the operation names, or at its owner's current one
        let mut keys: Vec<(B256, Option<u64>, Option<usize>)> = Vec::new();
        let auditor = || self.read(at, token.at, IPqzToken::auditorUACall {});
        let copy = field("pk_a");
        match p {
            Pool::Hidden((a, ..)) => {
                let at_key = |i: usize| HEADER + i * stmt::PK_BYTES;
                sink(Some(at_key(1)))?;
                keys.push((a.fromUA, Some(a.keyVersion), Some(at_key(0))));
                if st[stmt::H_AUDITOR_ON * 32..][..32] == B256::with_last_byte(1)[..] {
                    keys.push((auditor().await?, None, Some(at_key(2))));
                }
            }
            Pool::NoteIn(_) => sink(field("pk_pool"))?,
            Pool::Withdraw((w,)) => {
                if !(w.linkCommit.w0.is_zero() && w.linkCommit.w1.is_zero()) {
                    keys.push((auditor().await?, None, None));
                }
            }
            Pool::StepA((w,)) => {
                keys.push((w.recipient, None, None));
                let mode = self.read(at, token.at, IPqzToken::auditorModeCall {});
                if mode.await? != 0 {
                    keys.push((auditor().await?, None, None));
                }
            }
            Pool::StepASecond((w, a)) => {
                keys.push((w.recipient, None, None));
                let mode = self.read(at, token.at, IPqzToken::auditorModeCall {});
                if mode.await? != 0 {
                    keys.push((auditor().await?, None, None));
                }
                keys.push((a.secondAuditorUA, None, None));
            }
            Pool::WithdrawHidden((w, _)) => {
                keys.push((w.recipient, Some(w.recipientKeyVersion), field("pk_R")));
                if copy.is_some() {
                    keys.push((auditor().await?, None, copy));
                }
            }
            Pool::WithdrawHiddenSecond((w, _, a)) => {
                keys.push((w.recipient, Some(w.recipientKeyVersion), field("pk_R")));
                if copy.is_some() {
                    keys.push((auditor().await?, None, copy));
                }
                let version = Some(a.secondAuditorKeyVersion);
                keys.push((a.secondAuditorUA, version, field("pk_c")));
            }
            Pool::Ragequit((r, _)) => {
                if let Some(o) = field("pk_D") {
                    keys.push((r.depositor, Some(r.keyVersion), Some(o)));
                }
                if copy.is_some() {
                    keys.push((auditor().await?, None, copy));
                }
            }
            Pool::StepB((b, _)) => {
                let record = self.read(at, token.at, step_a_of(&b.nullifier)).await?;
                let version = Some(b.recipientKeyVersion);
                keys.push((record.recipient, version, field("pk_R")));
                if copy.is_some() {
                    let ua = self.auditor_at(at, token, record.auditorEpoch).await?;
                    keys.push((ua, None, copy));
                }
            }
            Pool::PayWithTax((b, _)) => {
                let record = self.read(at, token.at, step_a_of(&b.nullifier)).await?;
                for (ua, version, f) in [
                    (record.recipient, b.payeeKeyVersion, "pk_payee"),
                    (b.taxAccount, b.taxKeyVersion, "pk_tax"),
                    (b.feePayee, b.feeKeyVersion, "pk_fee"),
                ] {
                    // a payout without the fee leg names no fee payee's key
                    if f != "pk_fee" || field(f).is_some() {
                        keys.push((ua, Some(version), field(f)));
                    }
                }
                if copy.is_some() {
                    let ua = self.auditor_at(at, token, record.auditorEpoch).await?;
                    keys.push((ua, None, copy));
                }
            }
            Pool::StepBSecond((b, _, a)) => {
                let c = step_a_second_of(&b.nullifier);
                let record = self.read(at, token.at, c).await?;
                let version = Some(b.recipientKeyVersion);
                keys.push((record.stepA.recipient, version, field("pk_R")));
                if copy.is_some() {
                    let epoch = record.stepA.auditorEpoch;
                    keys.push((self.auditor_at(at, token, epoch).await?, None, copy));
                }
                let version = Some(a.secondAuditorKeyVersion);
                keys.push((record.secondAuditorUA, version, field("pk_c")));
            }
            Pool::PayWithTaxSecond((b, _)) => {
                let c = step_a_second_of(&b.nullifier);
                let record = self.read(at, token.at, c).await?;
                for (ua, version, f) in [
                    (record.stepA.recipient, b.payeeKeyVersion, "pk_payee"),
                    (b.taxAccount, b.taxKeyVersion, "pk_tax"),
                    (b.feePayee, b.feeKeyVersion, "pk_fee"),
                    (record.secondAuditorUA, b.secondAuditorKeyVersion, "pk_c"),
                ] {
                    // as the built one's
                    if f != "pk_fee" || field(f).is_some() {
                        keys.push((ua, Some(version), field(f)));
                    }
                }
                if copy.is_some() {
                    let epoch = record.stepA.auditorEpoch;
                    keys.push((self.auditor_at(at, token, epoch).await?, None, copy));
                }
            }
            Pool::Link((l, _)) => {
                let c = IPqzPool::poolLinkCall {
                    nf: l.nullifier.clone(),
                };
                let record = self.read(at, token.at, c).await?;
                let ua = self.auditor_at(at, token, record.auditorEpoch).await?;
                keys.push((ua, None, copy));
            }
        }
        let mut out = Vec::with_capacity(keys.len());
        for (ua, version, o) in keys {
            let version = match version {
                Some(v) => v,
                None => self.current(at, ua, scope).await?,
            };
            out.push((ua, version, o));
        }
        Ok(out)
    }

    /// The token's shared auditor of `epoch`, which one of its records holds (`PqzCore.auditorAt`): a later step's copy is that
    /// auditor's, whoever audits now.
    async fn auditor_at(&self, at: At<'_>, t: &Token, epoch: u32) -> Result<B256, Refusal> {
        let now = self.read(at, t.at, IPqzToken::auditorStateCall {}).await?;
        if epoch == now.epoch {
            return self.read(at, t.at, IPqzToken::auditorUACall {}).await;
        }
        if epoch > now.epoch {
            let what = format!(
                "a record of auditor epoch {epoch}, the token at {}",
                now.epoch
            );
            return Err(refuse("CHAIN_READ_FAILED", what));
        }
        let slot = keccak256((U256::from(epoch), AUDITOR_UAS).abi_encode());
        let word = at.chain.storage(at.node, at.block, t.at, slot).await;
        word.map_err(|e| chain_refusal("auditorUAs", e))
    }

    /// The key bytes on record of `(ua, version)` at the token's scope.
    async fn stored_key(
        &self,
        at: At<'_>,
        ua: B256,
        scope: Scope,
        version: u64,
    ) -> Result<Bytes, Refusal> {
        let c = IUARegistry::pqzScopedKeyAtCall {
            ua,
            scope: scope.at,
            version,
        };
        let ptr = self.read(at, self.registry, c).await?.ptr;
        let code = if ptr == Address::ZERO {
            Bytes::new()
        } else {
            self.code(at, ptr).await?
        };
        if code.len() != 1 + stmt::PK_BYTES {
            let what = format!("{ua} version {version}: no key on record");
            return Err(refuse("KEY_NOT_STORED", what));
        }
        Ok(code.slice(1..))
    }

    /// Step 7: every key the statement names is its owner's, proven (CTR-PQZ-0030), and claimed for that owner and version in the
    /// signer's record store before anything is signed. `Ok`: whose they are.
    async fn keys_held(&self, at: At<'_>, r: &Request, t: &Released) -> Result<Vec<B256>, Refusal> {
        let (st, plan) = (&r.statement[..], &r.op.plan);
        let scope = Some(t.scope());
        let named = by_request("KEY_NOT_STORED");
        let keys = match plan {
            Plan::Pool(p) => self.pool_keys(at, p, st, t).await,
            _ => {
                let opening = t.cfg.pqzOpening;
                let keys = self.named_keys(at, plan, st, &t.token, scope, opening);
                let stand = |(ua, version, o)| (ua, version, Some(o));
                keys.await.map(|k| k.into_iter().map(stand).collect())
            }
        };
        let keys = keys.map_err(|e| match e.error {
            // the view answered for a leg or a copy that the entry's own bytes lack
            "UNKNOWN_ENTRY" => refuse("STATEMENT_VIEW_REVERTED", e.detail),
            _ => named(e),
        })?;
        let owners = keys.iter().map(|k| k.0).collect();
        for (ua, version, offset) in keys {
            let stored;
            let pk = match offset {
                Some(o) => &st[o..o + stmt::PK_BYTES],
                None => {
                    let key = self.stored_key(at, ua, t.scope(), version).await;
                    stored = key.map_err(&named)?;
                    &stored[..]
                }
            };
            let checked = self.check_key(at, ua, scope, version, pk, true);
            let (record, passed) = checked.await.map_err(&named)?;
            if at.reads_only {
                continue;
            }
            let (h, max) = (pqz_key_hash(pk), self.key_claims_max);
            let claim = self.records.claim(&h, &ua, version, max).await;
            match claim.map_err(store_fault)? {
                // passed and claimed: known from here on, and to the old route too; the bound is the claims' own
                Claim::Held => {
                    let of = KeyOf {
                        ua,
                        scope: Some(t.scope().at),
                        version,
                        h,
                    };
                    match self.remember(of, record) {
                        Err(e) if e.error != "KEY_RECORD_FULL" => return Err(e),
                        _ => {}
                    }
                    if !passed {
                        self.kept.pqz_key(&self.key_id(&of), &record, pk);
                    }
                }
                Claim::Elsewhere(u, v) => {
                    let what = format!("key {h} is {u}'s version {v} here");
                    return Err(refuse("KEY_OWNED_ELSEWHERE", what));
                }
                Claim::Full => {
                    let what = "the key claims are at key_claims_max";
                    return Err(refuse("KEY_RECORD_FULL", what));
                }
            }
        }
        Ok(owners)
    }

    /// Step 8: the proof, over the token's own framing under its proof system `psid`. `Ok`: the statement's hash and the proof's.
    pub(crate) async fn proven(&self, r: &Request, psid: B256) -> Result<(B256, B256), Refusal> {
        let (op, st) = (r.op.plan.op(), &r.statement[..]);
        let of = (psid, op, keccak256(st), keccak256(&r.proof));
        let kept = self.answers.lock().unwrap().get(&of);
        let answer = match kept {
            Some(answer) => answer,
            None => {
                let answer = self.precompile(stmt::input(op, st, &r.proof)).await?;
                self.answers.lock().unwrap().keep(of, answer);
                answer
            }
        };
        if answer != VALID {
            return Err(refuse("VERDICT_ZERO", "the proof is not accepted"));
        }
        Ok((of.2, of.3))
    }

    /// Steps 8 and 9: the proof; then the verdict, its words the request's and the token's. Of a token whose transactions may carry the
    /// hash alone (`hash`) the proof is held before the verdict is signed, and a store that fails is no verdict (VS-0081).
    async fn verdict_of(
        &self,
        at: At<'_>,
        r: &Request,
        t: &Released,
        hash: bool,
    ) -> Result<Outcome, Refusal> {
        if at.reads_only {
            return Err(refuse(READS_DONE, ""));
        }
        let (statement, proof) = self.proven(r, t.psid).await?;
        let held = match hash {
            true => Some(self.hold(&r.call(), r.verdict_valid_until).await?),
            false => None,
        };
        let verdict = PqzVerdict {
            token: t.token.at,
            chainId: r.chain_id,
            proofSystemId: t.psid,
            statementHash: statement,
            proofHash: proof,
            pqzVerifierEpoch: r.pqz_verifier_epoch,
            validUntil: r.verdict_valid_until,
        };
        if let Some(m) = self.member_of(r) {
            let sig = self.sign_part(m, &verdict)?;
            let index = m.index;
            return Ok(Outcome::Part {
                verdict,
                index,
                sig,
                held,
            });
        }
        let sig = self.sign_verdict(&verdict)?;
        Ok(Outcome::Verdict {
            verdict,
            key_data: sig.key_data,
            signature: sig.signature,
            held,
        })
    }
}

/// What step 3 leaves for the steps after it, at the same block.
pub(crate) struct Released {
    token: Token,
    cfg: PqzVerifyConfig,
    /// the token's proof system of the entry: the taxed payment's own for it (VS-0010)
    pub(crate) psid: B256,
}

impl Released {
    fn scope(&self) -> Scope {
        Scope::of(&self.cfg, self.token.at)
    }
}

fn step_a_of(nf: &PqzPoolDigest) -> IPqzPool::poolStepACall {
    IPqzPool::poolStepACall { nf: nf.clone() }
}

fn step_a_second_of(nf: &PqzPoolDigest) -> IPqzSecondAuditor::poolStepASecondAuditorCall {
    IPqzSecondAuditor::poolStepASecondAuditorCall {
        nullifier: nf.clone(),
    }
}

/// The proof of `r` within the bound of its relation, which the statement's tag names, a pool entry's under the pool's proof system
/// `pool`; an unknown tag is no view's, step 6.
pub(crate) fn proof_fits(r: &Request, pool: B256) -> Result<(), Refusal> {
    let max = match r.op.plan.pool_op() {
        None if r.op.plan.second() => stmt::aud2::MAX_PROOF_AUD2,
        None => stmt::MAX_PROOF_PQZL,
        Some(op) => {
            let tag = B256::from_slice(&r.statement[..32]);
            pqz_ffi::pool::max_proof_len(op, &tag.0, &pool.0).unwrap_or(stmt::MAX_PROOF_PQZH)
        }
    };
    if r.proof.len() > max {
        let what = format!("{} B, over {max} B", r.proof.len());
        return Err(refuse("PROOF_TOO_LARGE", what));
    }
    Ok(())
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
pub(crate) fn node_fault(e: Refusal) -> Refusal {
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

pub(crate) fn store_fault(e: anyhow::Error) -> Refusal {
    tracing::error!("the record store: {e:#}");
    refuse("VERIFIER_FAULT", "the record store")
}

/// The most a result is in its record's encoding (VS-0034).
const RESULT_MAX: usize = 64 * 1024;

fn written(encoding: Encoding, id: B256, writer: B256, o: &Outcome) -> Vec<u8> {
    match encoding {
        Encoding::Json => result_json(id, writer, o).into_bytes(),
        Encoding::Abi => result_abi(id, writer, o),
    }
}

/// What a proof check's answer is kept under: the proof system, the op byte, the statement's hash and the proof's.
type Proved = (B256, u8, B256, B256);

/// The proof checks' answers (VS-0018 step 8), in memory: full, they start over, and a miss costs one check.
pub(crate) struct Answers {
    kept: HashMap<Proved, Word>,
    max: usize,
}

impl Answers {
    pub fn new(max: usize) -> Self {
        let kept = HashMap::new();
        Self { kept, max }
    }
    fn get(&self, of: &Proved) -> Option<Word> {
        self.kept.get(of).copied()
    }
    fn keep(&mut self, of: Proved, answer: Word) {
        if self.kept.len() >= self.max {
            self.kept.clear();
        }
        self.kept.insert(of, answer);
    }
}

/// Where a pass ends that no refusal stopped.
enum End {
    /// a request with a record already: its answer, nothing checked again
    Known(Record),
    Final(Box<Outcome>, Option<Served>),
}

/// The UAs a request named openly (VS-0027), its subject and the owners of the keys its statement names, and the block it stood at.
struct Served {
    block: Block,
    uas: Vec<B256>,
}

/// One request's run over the nodes: its passes share the record they created.
struct Run<'r> {
    service: &'r Service,
    request: &'r Request,
    encoding: Encoding,
    from: Option<&'r str>,
    created: &'r watch::Sender<bool>,
}

impl Pass for Run<'_> {
    type Out = End;
    fn run<'a>(
        &'a self,
        at: At<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<End, Refusal>> + Send + 'a>> {
        Box::pin(self.pass(at))
    }
}

impl Run<'_> {
    fn is_created(&self) -> bool {
        *self.created.borrow()
    }

    async fn pass(&self, at: At<'_>) -> Result<End, Refusal> {
        self.steps(at).await.map_err(node_fault)
    }

    async fn steps(&self, at: At<'_>) -> Result<End, Refusal> {
        let (s, r) = (self.service, self.request);
        let t = s.released(at, r).await?;
        s.party(at, r, &t).await?;
        s.authorized(at, r).await?;
        // a pass that only reads goes on to the reads of the steps after; a pass on the next node is still its creator's
        if !at.reads_only && !self.is_created() {
            if let Some(end) = self.create().await? {
                return Ok(end);
            }
        }
        s.rebuilt(at, r, &t).await?;
        let mut uas = s.keys_held(at, r, &t).await?;
        uas.push(r.subject);
        let hash = s.carries_hash(at, &t.token).await?;
        let outcome = s.verdict_of(at, r, &t, hash).await?.into();
        let block = at.block;
        Ok(End::Final(outcome, Some(Served { block, uas })))
    }

    /// Step 5: the record, created here or found; its creator alone asks the quota, once.
    async fn create(&self) -> Result<Option<End>, Refusal> {
        let (s, r) = (self.service, self.request);
        let until = r.verdict_valid_until.max(r.expires_at);
        let there = s.records.create(&r.id, self.encoding, until).await;
        let there = there.map_err(store_fault)?;
        if there.is_none() {
            self.created.send_replace(true);
        }
        if let Some(store) = self.from {
            let added = s.records.add_destination(&r.id, store).await;
            added.map_err(store_fault)?;
        }
        if let Some(record) = there {
            return Ok(Some(End::Known(record)));
        }
        let Some(q) = &s.quota else { return Ok(None) };
        let Err(code) = q.quota(&r.subject, r, &r.id).await else {
            return Ok(None);
        };
        let name = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
        if !(1..=64).contains(&code.len()) || !code.bytes().all(name) {
            return Err(refuse("VERIFIER_FAULT", "the quota's answer"));
        }
        let refusal = Outcome::refusal(&code, "the quota").into();
        Ok(Some(End::Final(refusal, None)))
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

    /// VS-0018 step 8: at its bound the kept answers start over, and one that is gone is asked for again.
    #[test]
    fn proof_answer_cache_at_its_bound_checks_again() {
        let of = |n: u8| (B256::ZERO, 1, B256::ZERO, B256::repeat_byte(n));
        let mut a = Answers::new(2);
        a.keep(of(1), VALID);
        a.keep(of(2), crate::INVALID);
        assert_eq!(
            [a.get(&of(1)), a.get(&of(2))],
            [Some(VALID), Some(crate::INVALID)]
        );
        a.keep(of(3), VALID);
        assert_eq!([a.get(&of(1)), a.get(&of(3))], [None, Some(VALID)]);
        assert!(a.kept.len() <= 2);
    }
}
