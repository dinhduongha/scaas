// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The attempts of a withdraw and what is kept of each (PQZ anonymity L4 Task 31; PQP-0092 "A job read `dead`", PQP-0093, PQP-0116): one
//! row an attempt, in one group; which relayer is free is [`super::relay::next`]'s. What the person confirmed is sealed beside its
//! row, never in it, and the next build takes all of it from there. PQZ != Zether. UNAUDITED.
use super::door::{Handle, W};
use super::ops::{over, Class, End, OpEnd, PoolRow, Tx, Why};
use super::records::{open, record, record_scope, Kind, Name, Pqz};
use super::relay::{Job, Tried};
use super::spend::PqzAnonWithdraw;
use crate::confidential::pool_shelf::{get, open_set, Scope, Shelf};
use crate::op::pool_door::{status, Job as Said};
use crate::op::{addr20, evm, state, unhex, Op, OpState, Prepared};
use crate::{Sdk, SdkError};
use scaas_rpc::node::IntentStatus;
use std::sync::{Arc, PoisonError};

/// What the person confirmed of one attempt.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Choice {
    /// the attempt's row: a choice under another's name is not its own
    pub op: String,
    /// as confirmed, the payee's request in it the one read then
    pub ask: PqzAnonWithdraw,
    /// the leaf the first build spent
    pub position: Option<u32>,
    /// the change this build leaves
    pub rest: u64,
}

crate::text::name_only!(Choice);

pub(crate) fn choice_name(op: &str) -> Name {
    record(Kind::Owes, &format!("op-{op}"))
}

fn of(r: &state::Row) -> Option<&PoolRow> {
    r.pqz_pool.as_ref()
}

/// The choice kept with the row `row`, in the wallet of this session that made it; none: no open one did.
pub(crate) async fn kept(sdk: &Arc<Sdk>, row: &state::Row) -> Result<Option<Choice>, SdkError> {
    let (chain_profile, _, _) = evm(sdk, &row.chain)?;
    let uid = unhex(&chain_profile.chain_uid)?.try_into();
    let uid: W = uid.map_err(|_| SdkError::Argument)?;
    let contract = addr20(&row.contract.to_ascii_lowercase())?;
    let opened: Vec<_> = {
        let all = sdk.pool_opened.lock();
        let all = all.unwrap_or_else(PoisonError::into_inner);
        all.iter().cloned().collect()
    };
    for (seed, scope) in opened {
        let Scope::Pool {
            chain_uid,
            ua,
            token,
        } = scope
        else {
            continue;
        };
        let Ok(set) = open_set(sdk, &seed) else {
            continue;
        };
        if (chain_uid, token) != (uid, contract) {
            continue;
        }
        let h = Handle::Spend(set.wallet.pqz_pool_spend(ua)?);
        let shelf = Shelf::<Pqz>::of(sdk, &seed, &set, &scope)?;
        if let Some(s) = get(&shelf, &choice_name(&row.op)).await? {
            let c: Choice = open(&h, Kind::Owes, &record_scope(&scope), &s)?;
            return match c.op == row.op {
                true => Ok(Some(c)),
                false => Err(SdkError::VaultFormat),
            };
        }
    }
    Ok(None)
}

/// One attempt after a look at the chain, with what its gateway says of its job.
pub(crate) struct Attempt {
    pub row: state::Row,
    pub state: OpState,
    pub job: Option<IntentStatus>,
    pub tried: Tried,
}

/// An operation's attempts as they stand now.
pub(crate) struct Tries {
    pub id: String,
    pub all: Vec<Attempt>,
}

/// The rows of `group`, the first spends first, each transaction's in the order they were made.
pub(crate) async fn rows_of(sdk: &Sdk, group: &str) -> Result<Vec<state::Row>, SdkError> {
    let mut rows = state::rows(sdk).await?;
    rows.retain(|r| of(r).is_some_and(|p| p.group == group));
    rows.sort_by_key(|r| {
        of(r).map(|p| {
            let t = match p.tx() {
                Tx::First => 0,
                Tx::StepTwo | Tx::StepB => 1,
                Tx::Link => 2,
            };
            (t, p.n)
        })
    });
    Ok(rows)
}

fn end(s: &OpState) -> End {
    match s {
        OpState::Landed { .. } => End::Landed,
        OpState::Consumed { .. } => End::Consumed(Why::AnotherSpend),
        OpState::Expired { .. } => End::Expired,
        _ => End::Live,
    }
}

impl Tries {
    pub(crate) async fn read(sdk: &Arc<Sdk>, id: &str) -> Result<Tries, SdkError> {
        let op = Op { sdk: sdk.clone() };
        let rows = rows_of(sdk, id).await?;
        let mut states = vec![];
        for r in &rows {
            states.push(op.state(r.op.clone()).await?);
        }
        // one nullifier: an attempt looked at before the block that ended another one is looked at again
        let ended = |s: &OpState| matches!(s, OpState::Landed { .. } | OpState::Consumed { .. });
        if states.iter().any(ended) {
            for (r, s) in rows.iter().zip(&mut states) {
                if !s.is_terminal() {
                    *s = op.state(r.op.clone()).await?;
                }
            }
        }
        let mut all = vec![];
        for (r, state) in rows.into_iter().zip(states) {
            let mut row = state::row(sdk, &r.op).await?;
            // a job at the one gateway that has it; one that left the list is not asked
            let asked = !state.is_terminal() && row.state != "imported" && row.door.is_some();
            let said = match asked {
                true => status(sdk, &row).await.ok().and_then(|mut a| a.pop()),
                false => None,
            };
            let said = said.map_or(Said::Unasked, |s| s.1);
            let refused = said == Said::Unknown && row.detail == "GivenUpByEveryNode";
            let job = match said {
                Said::Is(s) => Some(s),
                _ => None,
            };
            let now = job.as_ref().is_some_and(|s| s.state == "dead");
            let p = row.pqz_pool.as_mut().ok_or(SdkError::Internal)?;
            let news = now && !p.dead;
            p.dead |= now;
            let tried = Tried {
                tx: p.tx(),
                door: row.door.clone(),
                job: match (p.dead, refused) {
                    (true, _) => Job::Dead,
                    (_, true) => Job::Refused,
                    _ => Job::Held,
                },
                end: end(&state),
            };
            if news {
                // kept: a gateway may forget the job, the operation stays closed to another first spend
                state::put(sdk, &row).await?;
            }
            all.push(Attempt {
                row,
                state,
                job,
                tried,
            });
        }
        Ok(Tries {
            id: id.to_owned(),
            all,
        })
    }

    pub(crate) fn tried(&self) -> Vec<Tried> {
        self.all.iter().map(|a| a.tried.clone()).collect()
    }

    pub(crate) fn ends(&self) -> Vec<(Tx, End)> {
        let all = self.all.iter();
        all.map(|a| (a.tried.tx, a.tried.end)).collect()
    }

    pub(crate) fn count(&self, tx: Tx) -> u32 {
        let n = self.all.iter().filter(|a| a.tried.tx == tx).count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// Whether another first spend may be built: `Argument` once a job of the operation read `dead`, once an attempt landed or lost
    /// its note, and once none is left that can still land.
    pub(crate) fn open(&self) -> Result<(), SdkError> {
        let dead = self.all.iter().any(|a| a.tried.job == Job::Dead);
        match !dead && over(&self.ends(), &[Tx::First]) == OpEnd::Open {
            true => Ok(()),
            false => Err(SdkError::Argument),
        }
    }
}

/// `submit`'s look at an entry of the pool: the head is not past its last block, and a first spend's or a continuation's operation is
/// as its prepare left it. `Argument`: a job of it read `dead` since, or it ended; `PreparedStale`: another attempt was added, or the
/// head is past the last block.
pub(crate) async fn fresh(sdk: &Arc<Sdk>, p: &Prepared) -> Result<(), SdkError> {
    let Some(row) = p.t.pqz_pool.get() else {
        return Ok(());
    };
    if let Some(until) = row.until {
        let (_, _, pool) = evm(sdk, &p.chain())?;
        if crate::op::head(&pool).await?.0 > until {
            return Err(SdkError::PreparedStale);
        }
    }
    if !matches!(row.class, Class::FirstSpend | Class::Continuation) {
        return Ok(());
    }
    if row.tx() == Tx::First && row.n > 0 {
        Tries::read(sdk, &row.group).await?.open()?;
    }
    let rows = rows_of(sdk, &row.group).await?;
    let same = rows
        .iter()
        .filter(|r| of(r).map(PoolRow::tx) == Some(row.tx()));
    match u32::try_from(same.count()) == Ok(row.n) {
        true => Ok(()),
        false => Err(SdkError::PreparedStale),
    }
}

#[cfg(all(test, feature = "vectors"))]
#[path = "tries_tests.rs"]
mod tests;
