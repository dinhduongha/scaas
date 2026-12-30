// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What keeps a confidential operation back (OPL-0005, Change of 2026-12-27): an own one of the same account that is past its
//! commitment point and that no chain fact ended, where one of the two would make the other's proof or signature stale. Found by the
//! account's state, not by the nonce: a proof is made over the final block, which does not hold what waits or was just mined.
//! Asked at the prepare ([`debit`], [`own_roll`], [`of`]) and again at `submit`, of the store alone, before the signature
//! ([`again`]). What was committed after that ask, or by another wallet of the same key, the contract refuses: it costs gas, never
//! funds. UNAUDITED.
use super::words::PURPOSE;
use crate::op::follow::attempts;
use crate::op::row::Ends;
use crate::op::state::{self, Row};
use crate::op::{
    dec, envelope, evm, final_block, final_number, hex, nonce_call, unhex, Kept, OpState, Prepared,
};
use crate::{ChainProfile, Sdk, SdkError};
use alloy::primitives::{Address, U256};
use scaas_rpc::evm::{EvmPool, TxState};
use scaas_rpc::pool::ReadError;
use serde_json::Value;
use std::sync::Arc;

/// What an entry does with the words of its account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// a proof over the account's state: a transfer of any form, a taxed payment, an unshield, a pool's hidden deposit
    Debit,
    /// a roll-over that signs no word of the account
    Roll,
    /// the owner's, which signs the account's counters
    OwnRoll,
}

/// `None`: holds nothing and is held by nothing. A shield and a `wrapShield` credit the pending side, `mtxPrepareAcc` marks slots:
/// no proof is made over either.
fn class(entry: &str) -> Option<Class> {
    match entry {
        "mtxRollOverSigned" => Some(Class::OwnRoll),
        "mtxRollOver" | "mtxRollOverBatch" => Some(Class::Roll),
        "mtxPoolDepositHidden" => Some(Class::Debit),
        e if e.starts_with("mtxConfidential") || e.starts_with("mtxUnshield") => Some(Class::Debit),
        _ => None,
    }
}

/// Whether one in flight of class `row` keeps back one of class `next`. `ordered`: they are on one lane, so `next` lands after.
fn holds(row: Class, next: Class, pqz: bool, ordered: bool) -> bool {
    use Class::{Debit, OwnRoll, Roll};
    match (row, next) {
        // each moves what the proof, or the owner's signature, is made over
        (_, Debit) | (Roll | OwnRoll, OwnRoll) => true,
        // a PQZ debit moves `rolled`, which is signed; of Zether's words the signature names `accSeq` alone
        (Debit, OwnRoll) => pqz || !ordered,
        // it signs nothing of the account, but landing first it would spoil the one in flight
        (Debit | OwnRoll, Roll) => !ordered,
        (Roll, Roll) => false,
    }
}

/// The accounts an operation is about: those it rolls, the one a pool's hidden deposit debits, else its `from`.
fn accounts(class: Class, message: &Value, ends: Option<&Ends>, from: &str) -> Vec<String> {
    let text = |v: &Value| v.as_str().map(str::to_ascii_lowercase);
    match (class, ends) {
        (Class::Debit, Some(Ends::Deposit { ua, .. })) => vec![ua.to_ascii_lowercase()],
        (Class::Debit, _) => vec![from.to_ascii_lowercase()],
        _ => match message.get("uas").and_then(Value::as_array) {
            Some(uas) => uas.iter().filter_map(text).collect(),
            None => message.get("ua").and_then(text).into_iter().collect(),
        },
    }
}

/// An operation as the kept ones are compared with it.
struct Next {
    chain: String,
    contract: String,
    pqz: bool,
    class: Class,
    accounts: Vec<String>,
    /// `from` and `batch`; `None`: no nonce orders it
    lane: Option<(String, String)>,
}

impl Next {
    /// `at`: the contract and its domain's kind. `None`: of no class, or not of a confidential token.
    fn new(
        chain: &str,
        (contract, kind): (&str, &str),
        entry: &str,
        message: &Value,
        ends: Option<&Ends>,
        lane: Option<(String, String)>,
    ) -> Option<Next> {
        let class = class(entry).filter(|_| matches!(kind, "zether" | "pqz"))?;
        let from = lane.as_ref().map_or("", |l| l.0.as_str());
        Some(Next {
            chain: chain.into(),
            contract: contract.into(),
            pqz: kind == "pqz",
            class,
            accounts: accounts(class, message, ends, from),
            lane,
        })
    }

    fn of(row: &Row) -> Option<Next> {
        let ends = row.pool.as_ref().map(|p| &p.ends);
        let lane = (!row.from.is_empty()).then(|| (row.from.clone(), row.batch.clone()));
        let at = (row.contract.as_str(), row.kind.as_str());
        Next::new(&row.chain, at, &row.entry, &row.message, ends, lane)
    }

    /// Whether `row`, while it may land, keeps this one back ([`holds`]).
    fn kept_by(&self, row: &Row) -> bool {
        let Some(it) = Next::of(row) else {
            return false;
        };
        let ordered = match (&it.lane, &self.lane) {
            (Some(a), Some(b)) => a.0.eq_ignore_ascii_case(&b.0) && a.1 == b.1,
            _ => false,
        };
        it.chain == self.chain
            && it.contract.eq_ignore_ascii_case(&self.contract)
            && it.accounts.iter().any(|a| self.accounts.contains(a))
            && holds(it.class, self.class, self.pqz, ordered)
    }
}

/// The kept operations compared with one being prepared.
#[derive(Default)]
pub(crate) struct Held {
    rows: Vec<Row>,
    /// those that ended, with the block their end was read at
    ended: Vec<(u64, Row)>,
    /// the ids of all of them
    seen: Vec<String>,
}

impl Held {
    /// What keeps back an operation made over the account's words at `block`: what may still land, and what ended above that
    /// block (an endpoint may be behind the one that showed the end), which is not in them.
    pub(crate) fn over(self, block: u64) -> Kept {
        let late = self.ended.into_iter().filter(|(n, _)| *n > block);
        (
            self.rows.into_iter().chain(late.map(|(_, r)| r)).collect(),
            self.seen,
        )
    }

    /// [`Self::over`] of an operation made over none of the account's words.
    pub(crate) fn live(self) -> Kept {
        (self.rows, self.seen)
    }
}

/// Of a debit of `ua` on `contract` (`kind`: its domain); `batch`: its lane's, none for the Zether pool's deposit. Asked before the
/// account's words are read, so that what ended by then is in them.
pub(crate) async fn debit(
    sdk: &Arc<Sdk>,
    chain: &str,
    (contract, kind): (&[u8; 20], &str),
    ua: &[u8; 32],
    batch: Option<U256>,
) -> Result<Held, SdkError> {
    let next = Next {
        chain: chain.into(),
        contract: hex(contract),
        pqz: kind == "pqz",
        class: Class::Debit,
        accounts: vec![hex(ua)],
        lane: batch.map(|b| (hex(ua), b.to_string())),
    };
    compared(sdk, &next).await
}

/// Of the owner's roll-over of `ua` on `contract` (`kind`: its domain), signed over the counters read after this; `batch`: its
/// envelope's, none when it is sent directly.
pub(crate) async fn own_roll(
    sdk: &Arc<Sdk>,
    chain: &str,
    (contract, kind): (&[u8; 20], &str),
    ua: &[u8; 32],
    batch: Option<U256>,
) -> Result<Held, SdkError> {
    let next = Next {
        chain: chain.into(),
        contract: hex(contract),
        pqz: kind == "pqz",
        class: Class::OwnRoll,
        accounts: vec![hex(ua)],
        lane: batch.map(|b| (hex(ua), b.to_string())),
    };
    compared(sdk, &next).await
}

/// Of `entry` with `message`, its lane its envelope's. An entry of no class is kept back by nothing.
pub(crate) async fn of(
    sdk: &Arc<Sdk>,
    chain: &str,
    (contract, kind): (&[u8; 20], &str),
    entry: &str,
    message: &Value,
) -> Result<Held, SdkError> {
    let lane = match envelope(message) {
        Some(e) => {
            let from = e
                .get("from")
                .and_then(Value::as_str)
                .ok_or(SdkError::Argument)?;
            let batch = dec(e.get("batch").ok_or(SdkError::Argument)?)?;
            Some((from.to_owned(), batch.to_string()))
        }
        None => None,
    };
    match Next::new(chain, (&hex(contract), kind), entry, message, None, lane) {
        Some(next) => compared(sdk, &next).await,
        None => Ok(Held::default()),
    }
}

/// `PreparedStale` where another operation passed its commitment point since `p` was compared with the kept ones, and keeps it
/// back or landed under it. The store alone is asked, before `p` is signed; an attempt of its own payment is
/// [`state::put_new`]'s to refuse.
pub(crate) async fn again(sdk: &Sdk, p: &Prepared) -> Result<(), SdkError> {
    let (contract, entry) = (hex(&p.t.entry_contract()), p.entry());
    let ends = p.t.pool.get().map(|x| &x.ends);
    let lane = p.t.lane.as_ref().map(|(f, b, _)| (hex(f), b.to_string()));
    let at = (contract.as_str(), p.t.kind);
    let Some(next) = Next::new(&p.chain(), at, &entry, &p.t.message, ends, lane) else {
        return Ok(());
    };
    let group = p.t.attempt.get().map(|a| a.attempt.group.as_str());
    let since = |r: &Row| {
        !p.t.seen.contains(&r.op)
            && stands(r)
            && (group.is_none() || r.group() != group)
            && next.kept_by(r)
    };
    match state::rows(sdk).await?.iter().any(since) {
        true => Err(SdkError::PreparedStale),
        false => Ok(()),
    }
}

/// Whether `row` may land, or did at a block that the account's words may be read below.
fn stands(row: &Row) -> bool {
    row.holds_nonce() || (row.state == "landed" && row.landed.is_some())
}

/// The kept operations that `next` is held against, each as the chain has it now; a prepare writes nothing (OPL-0010, 3).
async fn compared(sdk: &Arc<Sdk>, next: &Next) -> Result<Held, SdkError> {
    let mut held = Held::default();
    for row in state::rows(sdk).await? {
        if !stands(&row) || !next.kept_by(&row) {
            continue;
        }
        held.seen.push(row.op.clone());
        let now = attempts(sdk, [&row], false).await?.pop().map(|a| a.1);
        let end = match now {
            Some(OpState::Landed { block, .. }) => Some(block),
            Some(OpState::Expired { .. }) => continue,
            _ => passed(sdk, &row).await?,
        };
        match end {
            Some(block) => held.ended.push((block, row)),
            None => held.rows.push(row),
        }
    }
    Ok(held)
}

/// Whether `row` can land no more after the final block, read as the account's words are, and the block up to which it may have (0:
/// it did not). For a row that a follow does not decide: an imported one, one read at an endpoint that does not decide, an owner's
/// roll-over sent directly, which no event names; and for the block that another took its nonce in.
async fn passed(sdk: &Sdk, row: &Row) -> Result<Option<u64>, SdkError> {
    let (chain_profile, _, pool) = evm(sdk, &row.chain)?;
    if row.from.is_empty() {
        return laneless(&pool, &chain_profile, row).await;
    }
    let choice = final_block(&chain_profile);
    let contract: Address = row.contract.parse().map_err(|_| SdkError::Argument)?;
    let pool = &pool;
    let call = nonce_call(
        &row.kind,
        &unhex(&row.from)?,
        dec(&Value::String(row.batch.clone()))?,
        None,
    );
    let call = &call;
    let read = |at| async move {
        let w = pool.call_at(&at, contract, call.clone()).await?;
        Ok::<_, ReadError>((w, pool.timestamp_at(&at).await?))
    };
    let a = pool.read_at_block(choice, PURPOSE, read).await?;
    let (w, time) = a.value;
    let nonce = dec(&Value::String(row.nonce.clone()))?;
    if w.len() == 32 && U256::from_be_slice(&w) > nonce {
        return Ok(Some(a.number));
    }
    Ok(row.past(a.number, time)?.then_some(0))
}

/// [`passed`] of a row without a lane, of any entry: nothing lands after its last block, and one sent directly ends by its own
/// transaction. Zether's two such entries and the PQZ holder's roll-over have a counter to ask instead of a nonce ([`counter`]);
/// every other row, none of which the SDK prepares today, is held until one of the first two ends it, and one that names no last
/// block until its transaction does.
async fn laneless(
    pool: &EvmPool,
    chain_profile: &ChainProfile,
    row: &Row,
) -> Result<Option<u64>, SdkError> {
    let choice = final_block(chain_profile);
    let mut sent = false;
    // a pool's entry is followed by its own records, its transaction among them
    if let (None, Some(id), Some(payer), Some(nonce)) =
        (&row.pool, &row.tx_id, &row.payer, row.tx_nonce)
    {
        sent = true;
        let id = id.parse().map_err(|_| SdkError::Internal)?;
        let payer = payer.parse().map_err(|_| SdkError::Internal)?;
        match pool.tx_state(id, payer, nonce, choice).await? {
            TxState::Final { number, .. } => return Ok(Some(number)),
            TxState::Replaced { .. } => return Ok(Some(0)),
            _ => {}
        }
    }
    let until = match &row.pool {
        Some(p) => Some(p.until),
        None => match row.message.get("validUntilBlock") {
            Some(n) => Some(u64::try_from(dec(n)?).unwrap_or(u64::MAX)),
            None => None,
        },
    };
    let now = match counter(pool, choice, row).await? {
        Some((now, true)) if !sent => return Ok(Some(now)),
        Some((now, _)) => now,
        None => final_number(pool, chain_profile).await?,
    };
    Ok(until.is_some_and(|last| now > last).then_some(0))
}

/// The final block's number, and whether at it the account's counter is past the one that `row`, without a lane, is made at.
/// `None`: a row with no counter.
async fn counter(
    pool: &EvmPool,
    choice: scaas_rpc::pool::BlockChoice,
    row: &Row,
) -> Result<Option<(u64, bool)>, SdkError> {
    match row.kind.as_str() {
        #[cfg(feature = "zether")]
        "zether" => of_zether(pool, choice, row).await,
        #[cfg(feature = "pqz")]
        "pqz" => of_pqz(pool, choice, row).await,
        _ => Ok(None),
    }
}

/// [`counter`] of a PQZ row: the holder's roll-over signs the account's `rollSeq`, which nothing but such a roll-over moves.
#[cfg(feature = "pqz")]
async fn of_pqz(
    pool: &EvmPool,
    choice: scaas_rpc::pool::BlockChoice,
    row: &Row,
) -> Result<Option<(u64, bool)>, SdkError> {
    if row.entry != "mtxRollOverSigned" {
        return Ok(None);
    }
    let of = |k: &str| row.message.get(k).ok_or(SdkError::Internal);
    let num = |k: &str| u64::try_from(dec(of(k)?)?).map_err(|_| SdkError::Internal);
    let ua = unhex(of("ua")?.as_str().ok_or(SdkError::Internal)?)?;
    let ua: super::words::W = ua.try_into().map_err(|_| SdkError::Internal)?;
    let contract: Address = row.contract.parse().map_err(|_| SdkError::Argument)?;
    // `lastDebit ‖ rollSeq`, the third word of the account
    let slot = &super::words::add(&super::pqz::acct_base(&ua, num("keyVersion")?), 2);
    let read = |at| async move { super::words::word(pool, &at, contract, slot).await };
    let a = pool.read_at_block(choice, PURPOSE, read).await?;
    let moved = super::pqz::u64_at(&a.value, 8) > num("rollSeq")?;
    Ok(Some((a.number, moved)))
}

/// [`counter`] of a Zether row. A
/// pool's deposit goes out by a relayer: its proof's `sendCounter` stands for the nonce. The owner's direct roll-over signs
/// `accSeq`; another's roll-over moves it too, so [`laneless`] asks it only where the row keeps no transaction. `None`: not one of
/// these two.
#[cfg(feature = "zether")]
async fn of_zether(
    pool: &EvmPool,
    choice: scaas_rpc::pool::BlockChoice,
    row: &Row,
) -> Result<Option<(u64, bool)>, SdkError> {
    let (label, ua, was) = match row.pool.as_ref().map(|p| &p.ends) {
        Some(Ends::Deposit { ua, counter, .. }) => ("acct[U].sendCounter", ua.as_str(), *counter),
        Some(_) => return Ok(None),
        None => match (row.message.get("ua"), row.message.get("accSeq")) {
            (Some(ua), Some(seq)) => (
                "acct[U].accSeq",
                ua.as_str().ok_or(SdkError::Internal)?,
                u64::try_from(dec(seq)?).map_err(|_| SdkError::Internal)?,
            ),
            _ => return Ok(None),
        },
    };
    let ua: super::words::W = unhex(ua)?.try_into().map_err(|_| SdkError::Internal)?;
    let contract: Address = row.contract.parse().map_err(|_| SdkError::Argument)?;
    // the counters' word, the fifth of the account
    let account = super::words::map_slot(&ua, &super::read::ns("acct[U].accC")?);
    let slot = &super::words::add(&account, 4);
    let read = |at| async move { super::words::word(pool, &at, contract, slot).await };
    let a = pool.read_at_block(choice, PURPOSE, read).await?;
    Ok(Some((a.number, super::read::field(&a.value, label)? > was)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// OPL-0005 (6), the table row by row: which one in flight (down) keeps back which preparation (across), on one lane and on two.
    #[test]
    fn which_pair_holds() {
        let entries = [
            "mtxConfidentialTransfer",
            "mtxRollOver",
            "mtxRollOverSigned",
        ];
        let all = entries.map(|e| class(e).unwrap());
        // (family, one lane, the rows in flight: a debit, a public roll-over, a signed one)
        let table = [
            (false, true, ["x..", "x.x", "x.x"]),
            (true, true, ["x.x", "x.x", "x.x"]),
            (false, false, ["xxx", "x.x", "xxx"]),
            (true, false, ["xxx", "x.x", "xxx"]),
        ];
        for (pqz, ordered, want) in table {
            let row = |r: Class| all.map(|n| if holds(r, n, pqz, ordered) { 'x' } else { '.' });
            let got = all.map(|r| row(r).iter().collect::<String>());
            assert_eq!(got, want, "pqz {pqz}, one lane {ordered}");
        }
        for e in [
            "mtxShield",
            "mtxWrapShield",
            "mtxPrepareAcc",
            "mtxPoolDepositPublic",
            "mtxPoolWithdraw",
        ] {
            assert_eq!(class(e), None, "{e}");
        }
        for e in [
            "mtxUnshieldUnwrap",
            "mtxConfidentialPayWithTax",
            "mtxPoolDepositHidden",
        ] {
            assert_eq!(class(e), Some(Class::Debit), "{e}");
        }
    }
}
