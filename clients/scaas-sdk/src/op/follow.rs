// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Following (spec §13.5, CLI-SDK-0018): terminal only on a chain fact from a decisive read at the chain profile's final block `f` (an
//! agreed read, or under failover the first endpoint when it is not `discovered`): the executed event of the operation's digest
//! (`Landed`), its lane nonce spent without that event (`Consumed`), `validUntil` below `f`'s timestamp with the nonce unspent
//! (`Expired`). Everything else is `InFlight` with what is known: a gateway's refusal, every node giving up, a failed or
//! replaced self-relay transaction are none of them an end (the signed operation is public and may still land).
use super::state::{self, Row};
use super::{dec, evm, final_block, nonce_call, unhex, InFlight, Op, OpState};
use crate::{Sdk, SdkError};
use alloy::primitives::{Address, B256, U256};
use alloy::rpc::types::Filter;
use scaas_rpc::evm::{TxState, LOG_RANGE_MAX};
use scaas_rpc::pool::{BlockChoice, ReadError};
use scaas_rpc::{Class, Policy, Purpose};
use std::sync::Arc;

fn detail_of(s: &str) -> InFlight {
    match s {
        "Queued" => InFlight::Queued,
        "GivenUpByEveryNode" => InFlight::GivenUpByEveryNode,
        "Sent" => InFlight::Sent,
        "BroadcastRejected" => InFlight::BroadcastRejected,
        "TxIncluded" => InFlight::TxIncluded,
        "TxFinalFailed" => InFlight::TxFinalFailed,
        "TxReplaced" => InFlight::TxReplaced,
        "SimRefused" => InFlight::SimRefused,
        "VerdictPending" => InFlight::VerdictPending,
        "VerdictCommitted" => InFlight::VerdictCommitted,
        _ => InFlight::Signed,
    }
}

/// The stored state of a row.
fn stored(row: &Row) -> OpState {
    match (row.state.as_str(), &row.landed) {
        ("landed", Some((block, hash))) => OpState::Landed {
            block: *block,
            hash: hash.clone(),
        },
        ("reverted", Some((block, hash))) => OpState::Reverted {
            block: *block,
            hash: hash.clone(),
        },
        ("consumed", _) => OpState::Consumed {
            basis: crate::events::Basis::parse(row.basis.as_deref()),
        },
        ("expired", _) => OpState::Expired {
            basis: crate::events::Basis::parse(row.basis.as_deref()),
        },
        ("imported", _) => OpState::InFlight {
            detail: InFlight::Imported,
        },
        _ => OpState::InFlight {
            detail: detail_of(&row.detail),
        },
    }
}

/// The executed event of the contract kind: `MetaTransactionExecuted` on `SmartKeyAccount` (`MetaTxBase`),
/// `UAMetaTransactionExecuted` on tokens, `MandateWallet` and `GovernanceRouter`; `digest` is the second data word of both.
fn executed_topic(kind: &str) -> B256 {
    let sig: &[u8] = if kind == "account" {
        b"MetaTransactionExecuted(address,address,uint256,uint256,bytes32,address,uint256)"
    } else {
        b"UAMetaTransactionExecuted(bytes32,address,uint256,uint256,bytes32,address,uint256)"
    };
    B256::from(scaas_ua::keccak256(sig))
}

/// The facts at the final block: the block and hash of the digest's event, the lane nonce spent, the block's timestamp.
type Facts = (Option<(u64, String)>, bool, u64);

impl Op {
    /// The user's word to follow an operation imported with a profile (user-profiles spec §10.1, §14; CLI-UPR-0018; owner
    /// 2026-11-28): its row, marked `imported` at the import, becomes `sent`, so [`Op::state`] reads its chain facts and
    /// [`Op::resend`] may send it again at the user's request (a self-relay of it only by [`Op::resend_imported`]: the row
    /// keeps `imported`, review B-2); this call reads and sends nothing. `Argument`: no such
    /// operation, or one not `imported`.
    pub async fn follow_imported(&self, op: String) -> Result<(), SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let mut row = state::row(&sdk, &op).await?;
                if row.state != "imported" {
                    return Err(SdkError::Argument);
                }
                row.state = "sent".into();
                row.imported = true;
                state::put(&sdk, &row).await.map(drop)
            })
            .await
    }

    /// Why a self-relay's simulation refused the operation (`InFlight { SimRefused }`; the wave-2 fix round's EXTRA (i)): the
    /// endpoint's revert text, the contract's error as the node decodes it (`MissingRole(1, …)`) else its data, or the gas it
    /// needed above the signed limit; at most 512 characters, an endpoint's words (shown, never parsed), cut and stripped of
    /// control and format characters on read too, whatever the row holds (reviews R2-E-1, R2-F-1, R3-E-1). For an `OFFCHAIN`
    /// PQZ debit waiting for its verdict (`InFlight { VerdictPending }` or `{ VerdictCommitted }`, core-l0 G-1): the code of why none is attached
    /// (`VerdictRefused`, `PreparedStale`, ...); `StatementMoved`, then the revert's words where there is one: the token no longer builds
    /// the statement that was proved, so no verifier is asked again and a payment may be built again (PQP-0100); else, in words, what it waits for: its first spend to be final, or a verifier's services that do not know the entry yet (`UNKNOWN_ENTRY`). For one every gateway refused (`InFlight { GivenUpByEveryNode }`): the first
    /// refusal's code, detail and revert data. `None` for an operation never refused so (an import's reason is dropped at the
    /// import). `Argument`: no such operation.
    pub async fn refusal(&self, op: String) -> Result<Option<String>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                Ok(state::row(&sdk, &op).await?.refusal.map(|r| {
                    r.chars()
                        .filter(|c| scaas_rpc::error::shown_char(*c))
                        .take(state::REFUSAL_MAX)
                        .collect()
                }))
            })
            .await
    }

    /// The quote that waits for the person's confirmation, of an operation that would cost more than what was confirmed on a chain
    /// whose fees follow the signed call (`L1Fee::Linea`; docs/clients/scaas-sdk.md#linea-local-quote): its refusal is
    /// `QuoteRaised`, nothing was sent, and it goes out by [`Op::resend`] with this quote. An endpoint has seen the signed call, so
    /// whoever holds it may still land it: the operation holds its lane's nonce until a chain fact ends it. `None`: no quote
    /// waits. `Argument`: no such operation.
    pub async fn raised_quote(
        &self,
        op: String,
    ) -> Result<Option<crate::op::SubmitQuote>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let row = state::row(&sdk, &op).await?;
                super::submit::raised_of(&row).map(|q| q.filter(|_| !row.terminal()))
            })
            .await
    }

    /// When the operation expires by the chain's time (OPL-0008; its envelope's `validUntil`, unix seconds): until then, or until
    /// its lane's nonce is spent, an operation in flight may still land, whatever a verifier, a gateway or an endpoint answered
    /// (but for one `InFlight { VerdictPending }`: nothing that can land it has left the SDK). A PQZ debit names a last
    /// block too, `args.validUntilBlock` in its review: past it the token refuses it, before this time, and [`Op::resume`] no
    /// longer sends it. `None`: it names no deadline. `Argument`: no such operation.
    pub async fn deadline(&self, op: String) -> Result<Option<u64>, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let until = state::row(&sdk, &op).await?.valid_until;
                Ok((until != u64::MAX).then_some(until))
            })
            .await
    }

    /// The operation's state now (spec §13.5), its row updated and `Event::OpState` emitted when it changed. A terminal state
    /// is final: it is not read again, but for a taxed payment's `Reverted`, which the same bytes may still land after. An `imported`
    /// one is not read before [`Op::follow_imported`] (user-profiles spec §10.1): `InFlight { Imported }`. `Argument`: no such operation.
    pub async fn state(&self, op: String) -> Result<OpState, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { Ok(followed(&sdk, &op).await?.0) })
            .await
    }
}

/// [`Op::state`] of `op`, with the final block a pool entry's was decided at ([`seen`]).
pub(crate) async fn followed(sdk: &Arc<Sdk>, op: &str) -> Result<(OpState, Option<u64>), SdkError> {
    let held = state::row(sdk, op).await?;
    let (now, row, at) = seen(sdk, &held).await?;
    if now != stored(&held) {
        match state::put_held(sdk, &row, &held).await? {
            state::Held::Written => {}
            // attached or sent meanwhile: the next read follows the row as it is now
            state::Held::Moved => return Ok((now, at)),
            // removed meanwhile (OPL-0005 (a))
            state::Held::Gone => return Err(SdkError::Argument),
        }
        state::announce(sdk, &row, now.clone());
    }
    Ok((now, at))
}

/// Whether one read decides (CLI-RPC-0009): the agreed one, or under failover the first endpoint's where it is not `discovered`.
fn decisive(pool: &scaas_rpc::evm::EvmPool, members: &[usize]) -> bool {
    pool.pool().policy() == Policy::StrictMajority
        || (members == [0] && pool.pool().class(0) != Class::Discovered)
}

/// The nonces at a final block of every own account a transaction of one of `rows`, all of one chain, went out from (ZAP-0060).
/// `None`: there is none to ask, or no decisive answer, which settles nothing.
#[cfg(feature = "zether-anon")]
pub(crate) async fn nonces(sdk: &Sdk, rows: &[Row]) -> Option<state::Nonces> {
    let live = rows.iter().filter(|r| !r.terminal());
    let who = live.flat_map(|r| r.tried.iter().flatten());
    let who: std::collections::BTreeSet<&String> = who.map(|(who, _)| who).collect();
    if who.is_empty() {
        return None;
    }
    let (chain_profile, _, pool) = evm(sdk, &rows.first()?.chain).ok()?;
    let (who, of) = (&who, &pool);
    let read = |at| async move {
        let mut all = std::collections::BTreeMap::new();
        for w in who {
            // an account that is none is not answered
            if let Ok(a) = w.parse::<Address>() {
                all.insert((*w).clone(), of.nonce_at_block(&at, a).await?);
            }
        }
        Ok::<_, ReadError>(all)
    };
    let choice = final_block(&chain_profile);
    let a = pool
        .read_at_block(choice, Purpose::Plain, read)
        .await
        .ok()?;
    decisive(&pool, &a.members).then_some((a.number, a.value))
}

/// The attempts `rows` of one payment as the chain has them now, each with the final block a pool entry's state was decided at
/// ([`seen`]). `write`: noted on the rows, as [`Op::state`] does; else, for a prepare, a row stays as it is stored (OPL-0010, 3).
/// Each is read at a block of its own and they share one nonce or one note, so once one is over, those that were not when they were
/// looked at are looked at again: the landing that ended another one may be theirs.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) async fn attempts<'a>(
    sdk: &Arc<Sdk>,
    rows: impl IntoIterator<Item = &'a Row>,
    write: bool,
) -> Result<Vec<(&'a Row, OpState, Option<u64>)>, SdkError> {
    let look = async |op: &str| match write {
        true => followed(sdk, op).await,
        false => {
            let (now, _, at) = seen(sdk, &state::row(sdk, op).await?).await?;
            Ok((now, at))
        }
    };
    let rows: Vec<&Row> = rows.into_iter().collect();
    let mut all = vec![];
    for r in rows {
        let (now, at) = look(&r.op).await?;
        all.push((r, now, at));
    }
    let over = |s: &OpState| matches!(s, OpState::Landed { .. } | OpState::Consumed { .. });
    if all.iter().any(|(_, now, _)| over(now)) {
        for (r, now, at) in &mut all {
            // a revert ended nothing of a taxed payment
            if !now.is_terminal() || matches!(now, OpState::Reverted { .. }) {
                (*now, *at) = look(&r.op).await?;
            }
        }
    }
    Ok(all)
}

/// The state of the row `held` as the chain has it now, with the row that says so and, of a pool entry a decisive read followed, the
/// final block it was read at; nothing is written. A terminal one is final and not read again, but for a taxed payment's `Reverted`.
async fn seen(
    sdk: &Arc<Sdk>,
    held: &state::Row,
) -> Result<(OpState, state::Row, Option<u64>), SdkError> {
    let mut read_at = None;
    let mut row = held.clone();
    let was = stored(&row);
    // of a taxed payment a revert decides nothing: its bytes may be sent again (OPL-0010)
    let reverted = row.state == "reverted" && row.payment.is_some();
    if (was.is_terminal() && !reverted) || row.state == "imported" {
        return Ok((was, row, None));
    }
    let (chain_profile, _, pool) = evm(sdk, &row.chain)?;
    let choice = final_block(&chain_profile);
    let now = if row.kind == "native" {
        native_state(&pool, &row, choice).await
    } else if row.kind == "registry" {
        registry_state(&pool, &row, choice).await?
    } else if row.pool.is_some() {
        let (now, at) = pool_state(&pool, &mut row, choice).await?;
        read_at = at;
        now
    } else if row
        .pqz_pool
        .as_ref()
        .is_some_and(|p| p.ends != super::row::pqz::Ends::Shared)
    {
        // step 1 of a hidden deposit is a debit: its executed event and its lane's nonce end it, below
        pqz_pool_state(&pool, &mut row, choice).await?
    } else {
        let contract: Address = row.contract.parse().map_err(|_| SdkError::Argument)?;
        let digest: B256 = row.digest.parse().map_err(|_| SdkError::Argument)?;
        let lane = if row.from.is_empty() {
            None
        } else {
            Some((
                unhex(&row.from)?,
                dec(&row.batch.clone().into())?,
                dec(&row.nonce.clone().into())?,
            ))
        };
        // an order row: its order's event, the hash its first topic; else the executed event of the digest
        let (contract, topic, key) = match &row.fact {
            Some((c, e, h)) => (
                c.parse().map_err(|_| SdkError::Internal)?,
                B256::from(scaas_ua::keccak256(e.as_bytes())),
                Some(h.parse::<B256>().map_err(|_| SdkError::Internal)?),
            ),
            None => (contract, executed_topic(&row.kind), None),
        };
        let filter = Filter::new().address(contract).event_signature(topic);
        let scanned = sdk
            .scanned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&row.op)
            .copied()
            .unwrap_or(0);
        let (kind, from_block) = (row.kind.clone(), row.from_block.max(scanned));
        // a router op of a derived id reads the map the router checks it on, as prepare and submit did (G1,
        // CTR-GOV-0033; review D-1: `mtxNonce` there read another map, a spent nonce of it `consumed` while in flight)
        let target = super::gov_target(&row.message);
        let (lane, filter, kind) = (&lane, &filter, kind.as_str());
        let pool = &pool;
        let read = |choice| {
            pool.read_at_block(choice, Purpose::Plain, move |at| async move {
                let mut landed = None;
                let mut lo = from_block.min(at.number);
                while lo <= at.number && landed.is_none() {
                    let hi = at.number.min(lo.saturating_add(LOG_RANGE_MAX - 1));
                    for l in pool.logs_at(&at, lo, hi, filter).await? {
                        let hit = match key {
                            Some(k) => l.topics.get(1) == Some(&k),
                            None => l.data.get(32..64) == Some(digest.as_slice()),
                        };
                        if hit {
                            landed = Some((
                                l.block_number.unwrap_or(at.number),
                                format!("{:#x}", l.block_hash.unwrap_or_default()),
                            ));
                        }
                    }
                    lo = hi.saturating_add(1);
                }
                let spent = match lane {
                    Some((from, batch, nonce)) => {
                        let w = pool
                            .call_at(&at, contract, nonce_call(kind, from, *batch, target))
                            .await?;
                        if w.len() != 32 {
                            return Err(ReadError::Failure(scaas_rpc::EndpointFailure::new(
                                at.endpoint,
                                scaas_rpc::FailureKind::AnswerMalformed,
                                "a nonce view of no word",
                            )));
                        }
                        U256::from_be_slice(&w) > *nonce
                    }
                    None => false,
                };
                Ok::<(Facts, u64), ReadError>((
                    (landed, spent, pool.timestamp_at(&at).await?),
                    at.number,
                ))
            })
        };
        let a = read(choice).await?;
        let strict = pool.pool().policy() == Policy::StrictMajority;
        let decisive = decisive(pool, &a.members);
        let ((landed, spent, ts), at) = a.value;
        // a decisive read at the final block without the event: the blocks up to it need no second look
        if decisive && landed.is_none() {
            sdk.scanned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(row.op.clone(), at.saturating_add(1));
        }
        // a deadline alone ends it only by a final block past it (OPL-0003 (b))
        let past = row.past(at, ts)?;
        let failed = |spent: bool, past: bool| lane.is_some() && (spent || past);
        match landed {
            Some((block, hash)) if decisive => OpState::Landed { block, hash },
            _ if decisive && failed(spent, past) => {
                // review T26 B-11 (CLI-RPC-0009, owner 2026-11-17, T13 S7): under strict_majority a failed-for-good
                // rests on the agreed read at `finalized`; a read at another depth that shows one reads it again
                let (landed, spent, past) = if strict && choice != BlockChoice::Finalized {
                    let ((landed, spent, ts), at) = read(BlockChoice::Finalized).await?.value;
                    (landed, spent, row.past(at, ts)?)
                } else {
                    (None, spent, past)
                };
                match landed {
                    Some((block, hash)) => OpState::Landed { block, hash },
                    None if failed(spent, past) && spent => OpState::Consumed {
                        basis: crate::events::Basis::of(strict),
                    },
                    None if failed(spent, past) => OpState::Expired {
                        basis: crate::events::Basis::of(strict),
                    },
                    None => OpState::InFlight {
                        detail: tx_detail(pool, &row, choice).await,
                    },
                }
            }
            _ => OpState::InFlight {
                detail: tx_detail(pool, &row, choice).await,
            },
        }
    };
    if reverted && !now.is_terminal() {
        return Ok((was, row, read_at));
    }
    if now != was {
        if now.is_terminal() {
            row.ended_at = Some(sdk.now());
        }
        match &now {
            OpState::Landed { block, hash } => {
                row.state = "landed".into();
                row.landed = Some((*block, hash.clone()));
            }
            OpState::Reverted { block, hash } => {
                row.state = "reverted".into();
                row.landed = Some((*block, hash.clone()));
            }
            OpState::Consumed { basis } => {
                row.state = "consumed".into();
                row.basis = Some(basis.stored());
            }
            OpState::Expired { basis } => {
                row.state = "expired".into();
                row.basis = Some(basis.stored());
            }
            OpState::InFlight { detail } => row.detail = format!("{detail:?}"),
        }
    }
    Ok((now, row, read_at))
}

#[cfg(not(feature = "pqz"))]
async fn pqz_pool_state(
    _: &scaas_rpc::evm::EvmPool,
    _: &mut Row,
    _: BlockChoice,
) -> Result<OpState, SdkError> {
    Err(SdkError::FeatureMissing)
}

/// [`OpState`] of the PQZ pool's row `row` (PQP-0116 "When an operation ends"): every record since its prepare before any is
/// matched, a run at a time, as [`pool_state`]; the reason a consumed one went by is the row's `refusal`.
#[cfg(feature = "pqz")]
async fn pqz_pool_state(
    pool: &scaas_rpc::evm::EvmPool,
    row: &mut Row,
    choice: BlockChoice,
) -> Result<OpState, SdkError> {
    use crate::confidential::pqz_pool::{facts, ops};
    let p = row.pqz_pool.clone().ok_or(SdkError::Internal)?;
    let token = Address::from(super::addr20(&row.contract)?);
    let lanes = p.ends.lane();
    let lanes = &lanes;
    let strict = pool.pool().policy() == Policy::StrictMajority;
    let (mut now, mut from, mut seen) = (choice, p.from, None::<ops::Final>);
    let (end, block, hash) = loop {
        let a = pool
            .read_at_block(now, Purpose::Plain, move |at| async move {
                let (f, next) = facts::since(pool, &at, token, from, lanes.as_slice()).await?;
                Ok::<_, ReadError>((f, next, format!("{:#x}", at.hash)))
            })
            .await?;
        if !decisive(pool, &a.members) {
            return Ok(OpState::InFlight {
                detail: tx_detail(pool, row, choice).await,
            });
        }
        let (f, next, hash) = a.value;
        let all = match seen.take() {
            Some(s) => s.and(f),
            None => f,
        };
        if let Some(next) = next {
            (from, seen) = (next, Some(all));
            continue;
        }
        let end = p.at(&all)?;
        // CLI-RPC-0009, as [`pool_state`]
        let failed = matches!(end, ops::End::Consumed(_) | ops::End::Expired);
        if strict && failed && now != BlockChoice::Finalized {
            (now, from, seen) = (BlockChoice::Finalized, p.from, None);
            continue;
        }
        break (end, all.block, hash);
    };
    let basis = crate::events::Basis::of(strict);
    Ok(match end {
        ops::End::Landed | ops::End::LandedByAnAttempt => OpState::Landed { block, hash },
        ops::End::Consumed(why) => {
            row.refusal = Some(why.said().into());
            OpState::Consumed { basis }
        }
        ops::End::Expired => OpState::Expired { basis },
        ops::End::Live => OpState::InFlight {
            detail: tx_detail(pool, row, choice).await,
        },
    })
}

#[cfg(not(feature = "zether-anon"))]
async fn pool_state(
    _: &scaas_rpc::evm::EvmPool,
    _: &mut Row,
    _: BlockChoice,
) -> Result<(OpState, Option<u64>), SdkError> {
    Err(SdkError::FeatureMissing)
}

/// Whether the spend record `i` of `s` is this withdraw's own, every public field of it (ZAP-0077): two attempts, or another
/// device's, may share the nullifier and some of them.
#[cfg(feature = "zether-anon")]
fn own_record(
    e: &super::row::Ends,
    s: &crate::confidential::pool_read::Since,
    i: usize,
) -> Result<bool, SdkError> {
    use crate::confidential::pool_read::{is_taxed, KIND_CREDIT, KIND_CREDIT_SECOND};
    let super::row::Ends::Withdraw {
        leaf,
        fee,
        amount,
        credit,
        delivery,
        taxed,
        ..
    } = e
    else {
        return Err(SdkError::Internal);
    };
    let w = |h: &str| <[u8; 32]>::try_from(unhex(h)?).map_err(|_| SdkError::Internal);
    let ((_, r), c) = (
        s.spends.get(i).ok_or(SdkError::Internal)?,
        s.changes.get(i).ok_or(SdkError::Internal)?,
    );
    let units = |b: &[u8]| b.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x));
    // `kind | changeIndex << 8 | amount << 40 | fee << 104`
    let same = units(&r[11..19]) == *fee
        && c.leaf == w(leaf)?
        && match (amount, credit) {
            (Some(a), None) => r[31] == 1 && units(&r[19..27]) == *a,
            (None, Some((memo, hash))) => {
                // with a second auditor or without: the hash is over its copy too, so it tells the two forms apart
                let kind = match taxed {
                    Some(_) => is_taxed(r),
                    None => matches!(r[31], KIND_CREDIT | KIND_CREDIT_SECOND),
                };
                kind && c.w_memo == w(memo)? && c.credit == Some(w(hash)?)
            }
            _ => return Err(SdkError::Internal),
        };
    let at = crate::confidential::pool_read::change_index(r);
    let delivered = match delivery {
        Some(d) => s.deliveries.contains(&(at, w(d)?)),
        None => true,
    };
    Ok(same && delivered)
}

/// How a Zether pool entry stands at one final block (ZAP-0077 "When an operation ends"): told from the pool's records past
/// its prepare, its depositor's own counters and the block alone, never from a gateway.
#[cfg(feature = "zether-anon")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    Landed,
    Consumed,
    Expired,
    /// an ASP post whose slot has left the ring: state no longer tells whose root took its `seq`
    Passed,
    Live,
}

/// `s` holds every record since the prepare: one of a part would take a record not read yet for one that is not there.
#[cfg(feature = "zether-anon")]
pub(crate) fn ended(
    p: &super::row::PoolRow,
    s: &crate::confidential::pool_read::Since,
    block: u64,
) -> Result<Ended, SdkError> {
    use super::pool_door::ASP_RING;
    use super::row::Ends;
    let w = |h: &str| <[u8; 32]>::try_from(unhex(h)?).map_err(|_| SdkError::Internal);
    let absent = match &p.ends {
        Ends::Deposit {
            label,
            leaf,
            hidden,
            counter,
            ..
        } => {
            let (label, leaf) = (w(label)?, w(leaf)?);
            if let Some((_, at)) = s.deposits.iter().find(|d| d.0 == label) {
                return Ok(if *at == leaf {
                    Ended::Landed
                } else {
                    Ended::Consumed
                });
            }
            let now = if *hidden {
                s.send_counter
            } else {
                s.pool_nonce
            };
            now > *counter
        }
        Ends::Ragequit { nf } => {
            let nf = w(nf)?;
            if let Some((_, record)) = s.spends.iter().find(|d| d.0 == nf) {
                return Ok(if record[31] == 2 {
                    Ended::Landed
                } else {
                    Ended::Consumed
                });
            }
            false
        }
        Ends::Withdraw { nf, .. } => {
            let nf = w(nf)?;
            if let Some(i) = s.spends.iter().position(|d| d.0 == nf) {
                return Ok(match own_record(&p.ends, s, i)? {
                    true => Ended::Landed,
                    false => Ended::Consumed,
                });
            }
            false
        }
        Ends::AspRoot { root, seq } => {
            if s.asp_seq >= *seq {
                if s.asp_seq - *seq >= ASP_RING {
                    return Ok(Ended::Passed);
                }
                // the contract writes the root of `seq` in the slot of `seq − 1`
                let slot = seq.checked_sub(1).ok_or(SdkError::Internal)? % ASP_RING;
                let slot = usize::try_from(slot).map_err(|_| SdkError::Internal)?;
                let held = s.asp_roots.get(slot) == Some(&w(root)?);
                return Ok(if held { Ended::Landed } else { Ended::Consumed });
            }
            false
        }
    };
    Ok(match absent {
        true => Ended::Consumed,
        false if block > p.until => Ended::Expired,
        false => Ended::Live,
    })
}

/// [`OpState`] of the pool row `row`. `Landed` names the final block that shows its record, not the block it landed in: state
/// does not say. An ASP post out of the ring is `landed` where a node serves the `PoolAspRoot` event with its own root,
/// else `consumed` with the reason "sequence passed". With it the block of the read that decided; `None`: none did.
#[cfg(feature = "zether-anon")]
async fn pool_state(
    pool: &scaas_rpc::evm::EvmPool,
    row: &mut Row,
    choice: BlockChoice,
) -> Result<(OpState, Option<u64>), SdkError> {
    use super::row::Ends;
    let p = row.pool.clone().ok_or(SdkError::Internal)?;
    let token = super::addr20(&row.contract)?;
    let ua: [u8; 32] = match &p.ends {
        Ends::Deposit { ua, .. } => unhex(ua)?.try_into().map_err(|_| SdkError::Internal)?,
        _ => [0; 32],
    };
    let ua = &ua;
    let read = |choice, from| {
        pool.read_at_block(choice, Purpose::Plain, move |at| async move {
            let s = crate::confidential::pool_read::since(pool, &at, token, ua, from).await?;
            Ok::<_, ReadError>((s, at.number, format!("{:#x}", at.hash)))
        })
    };
    let start = crate::confidential::pool_read::LookFrom {
        deposit: p.from.0,
        spend: p.from.1,
        delivery: p.attempt.as_ref().map(|a| a.deliveries),
    };
    let strict = pool.pool().policy() == Policy::StrictMajority;
    let (mut choice_now, mut from) = (choice, start);
    let mut seen = crate::confidential::pool_read::Since::default();
    // every record since the prepare before any is matched, a run at a time, each a read of its own at a block no older: where a
    // run begins and which is the last say nothing of the record this entry waits for (ZAP-0056 (5)), and a spend and its
    // delivery may come in different runs
    let (mut e, block, hash) = loop {
        let a = read(choice_now, from).await?;
        if !decisive(pool, &a.members) {
            let detail = tx_detail(pool, row, choice).await;
            return Ok((OpState::InFlight { detail }, None));
        }
        let (s, block, hash) = a.value;
        let next = s.next;
        seen = seen.and(s);
        if let Some(next) = next {
            from = next;
            continue;
        }
        let e = ended(&p, &seen, block)?;
        // CLI-RPC-0009, as every row's: under the majority a failed-for-good rests on the read at `finalized`, all of it
        if strict
            && !matches!(e, Ended::Landed | Ended::Live)
            && choice_now != BlockChoice::Finalized
        {
            (choice_now, from, seen) = (BlockChoice::Finalized, start, Default::default());
            continue;
        }
        break (e, block, hash);
    };
    if let (Ended::Passed, Ends::AspRoot { root, seq }) = (e, &p.ends) {
        let own = [unhex(root)?, U256::from(*seq).to_be_bytes::<32>().to_vec()].concat();
        let filter = Filter::new()
            .address(Address::from(token))
            .event_signature(B256::from(scaas_ua::keccak256(
                b"PoolAspRoot(bytes32,uint64)",
            )));
        let (filter, own, first) = (&filter, &own, row.from_block);
        let seen = pool
            .read_at_block(choice, Purpose::Plain, move |at| async move {
                let mut lo = first.min(at.number);
                while lo <= at.number {
                    let hi = at.number.min(lo.saturating_add(LOG_RANGE_MAX - 1));
                    for l in pool.logs_at(&at, lo, hi, filter).await? {
                        if l.data.as_ref() == own.as_slice() {
                            return Ok::<_, ReadError>(true);
                        }
                    }
                    lo = hi.saturating_add(1);
                }
                Ok(false)
            })
            .await;
        if seen.is_ok_and(|a| a.value) {
            e = Ended::Landed;
        } else {
            row.refusal = Some("sequence passed".into());
        }
    }
    let basis = crate::events::Basis::of(strict);
    let now = match e {
        Ended::Landed => OpState::Landed { block, hash },
        Ended::Consumed | Ended::Passed => OpState::Consumed { basis },
        Ended::Expired => OpState::Expired { basis },
        Ended::Live => OpState::InFlight {
            detail: tx_detail(pool, row, choice).await,
        },
    };
    Ok((now, Some(block)))
}

/// An EVM native send (no operation nonce) by `tx_state`'s own terminal facts (spec §13.5): final and successful is
/// `Landed`; final and failed is `Reverted` (owner 2026-11-18, ruling 4); replaced is `Consumed` (the account's nonce spent
/// without the transfer).
async fn native_state(
    pool: &scaas_rpc::evm::EvmPool,
    row: &Row,
    choice: scaas_rpc::pool::BlockChoice,
) -> OpState {
    let (Some(id), Some(payer), Some(nonce)) = (
        row.tx_id.as_deref().and_then(|t| t.parse::<B256>().ok()),
        row.payer.as_deref().and_then(|p| p.parse::<Address>().ok()),
        row.tx_nonce,
    ) else {
        return stored(row);
    };
    match pool.tx_state(id, payer, nonce, choice).await {
        Ok(TxState::Final {
            success: true,
            number,
            hash,
        }) => OpState::Landed {
            block: number,
            hash: format!("{hash:#x}"),
        },
        Ok(TxState::Final {
            success: false,
            number,
            hash,
        }) => OpState::Reverted {
            block: number,
            hash: format!("{hash:#x}"),
        },
        Ok(TxState::Replaced { basis, .. }) => OpState::Consumed {
            basis: match basis {
                scaas_rpc::evm::Basis::Majority => crate::events::Basis::Majority,
                scaas_rpc::evm::Basis::OneEndpoint => crate::events::Basis::OneEndpoint,
            },
        },
        Ok(TxState::Included { .. }) => OpState::InFlight {
            detail: InFlight::TxIncluded,
        },
        _ => stored(row),
    }
}

/// A self-relay transaction's state as the detail (never an end of the operation); else the row's last detail.
async fn tx_detail(
    pool: &scaas_rpc::evm::EvmPool,
    row: &Row,
    choice: scaas_rpc::pool::BlockChoice,
) -> InFlight {
    let last = detail_of(&row.detail);
    let (Some(id), Some(payer), Some(nonce)) = (
        row.tx_id.as_deref().and_then(|t| t.parse::<B256>().ok()),
        row.payer.as_deref().and_then(|p| p.parse::<Address>().ok()),
        row.tx_nonce,
    ) else {
        return last;
    };
    match pool.tx_state(id, payer, nonce, choice).await {
        Ok(TxState::Final { success: false, .. }) => InFlight::TxFinalFailed,
        Ok(TxState::Replaced { .. }) => InFlight::TxReplaced,
        Ok(TxState::Final { .. } | TxState::Included { .. }) => InFlight::TxIncluded,
        _ => last,
    }
}

/// A registry write (plan T13) by its record at the final block: present is `Landed` (whoever sent it: a registration is
/// portable), on a decisive read as the operations'; else the payer's transaction's own facts, never against a record that
/// may be there (CLI-SDK-0030's Change of 2026-12-13 on the fee sources, (4)): final and failed is `Reverted` only with the
/// record absent on a decisive read at a final block at or after the receipt's, since another sender's write may have landed
/// before it; replaced is `Consumed` with the record absent on a decisive read, whatever its block.
#[cfg(feature = "account")]
async fn registry_state(
    pool: &scaas_rpc::evm::EvmPool,
    row: &Row,
    choice: scaas_rpc::pool::BlockChoice,
) -> Result<OpState, SdkError> {
    let first = record_at(pool, row, choice).await?;
    if let Some(s) = first.landed() {
        return Ok(s);
    }
    // append-only: this write can no longer take its place, whatever its transaction does
    if first.other && first.decisive {
        let strict = pool.pool().policy() == Policy::StrictMajority;
        let last = scaas_rpc::pool::BlockChoice::Finalized;
        // CLI-RPC-0009, as every row's: under the majority a failed-for-good rests on the read at `finalized`
        if !strict || choice == last || record_at(pool, row, last).await?.other {
            return Ok(OpState::Consumed {
                basis: crate::events::Basis::of(strict),
            });
        }
    }
    let in_flight = |detail| OpState::InFlight { detail };
    Ok(match native_state(pool, row, choice).await {
        OpState::Landed { .. } => in_flight(InFlight::TxIncluded),
        OpState::Consumed { .. } if !first.absent_from(0) => in_flight(InFlight::TxReplaced),
        OpState::Reverted { block, hash } => {
            let last = match first.absent_from(block) {
                true => first,
                false => record_at(pool, row, choice).await?,
            };
            match last.landed() {
                Some(s) => s,
                None if last.absent_from(block) => OpState::Reverted { block, hash },
                None => in_flight(InFlight::TxFinalFailed),
            }
        }
        s => s,
    })
}

/// One read of a registry write's record: whether it is there, the block and hash read at, whether the read decides.
#[cfg(feature = "account")]
struct RecordRead {
    holds: bool,
    /// another payment request holds the place of this one
    other: bool,
    block: u64,
    hash: String,
    decisive: bool,
}

#[cfg(feature = "account")]
impl RecordRead {
    fn landed(&self) -> Option<OpState> {
        (self.holds && self.decisive).then(|| OpState::Landed {
            block: self.block,
            hash: self.hash.clone(),
        })
    }
    /// absent on a decisive read at `block` or later
    fn absent_from(&self, block: u64) -> bool {
        self.decisive && !self.holds && self.block >= block
    }
}

#[cfg(feature = "account")]
async fn record_at(
    pool: &scaas_rpc::evm::EvmPool,
    row: &Row,
    choice: scaas_rpc::pool::BlockChoice,
) -> Result<RecordRead, SdkError> {
    let landed = crate::account::Landed::parse(&row.batch).ok_or(SdkError::Internal)?;
    let ua: [u8; 32] = unhex(&row.from)?
        .try_into()
        .map_err(|_| SdkError::Internal)?;
    let registry: Address = row.contract.parse().map_err(|_| SdkError::Internal)?;
    record_of(pool, registry, landed, ua, choice).await
}

/// The record of `landed` on `ua` at `registry` is a landed write's: held at `p`'s final block by a decisive read, what
/// [`registry_state`] says `Landed` by.
#[cfg(feature = "account")]
pub(crate) async fn record_landed(
    pool: &scaas_rpc::evm::EvmPool,
    p: &crate::ChainProfile,
    registry: Address,
    landed: crate::account::Landed,
    ua: [u8; 32],
) -> Result<bool, SdkError> {
    let r = record_of(pool, registry, landed, ua, super::final_block(p)).await?;
    Ok(r.landed().is_some())
}

#[cfg(feature = "account")]
async fn record_of(
    pool: &scaas_rpc::evm::EvmPool,
    registry: Address,
    landed: crate::account::Landed,
    ua: [u8; 32],
    choice: scaas_rpc::pool::BlockChoice,
) -> Result<RecordRead, SdkError> {
    use crate::account::{record_call, record_call2, record_holds, record_holds2};
    let a = pool
        .read_at_block(choice, Purpose::Plain, |at| async move {
            let out = pool
                .call_at(&at, registry, record_call(landed, &ua))
                .await?;
            let bad = || {
                ReadError::Failure(scaas_rpc::EndpointFailure::new(
                    at.endpoint,
                    scaas_rpc::FailureKind::AnswerMalformed,
                    "a registry record of another shape",
                ))
            };
            let mut holds = record_holds(landed, &out).ok_or_else(bad)?;
            let there = holds;
            // M3: an update's structure too, at the same block
            if let (true, Some(c2)) = (holds, record_call2(landed, &ua)) {
                let out = pool.call_at(&at, registry, c2).await?;
                holds = record_holds2(landed, &out).ok_or_else(bad)?;
            }
            let placed = matches!(landed, crate::account::Landed::PaymentRequest(..));
            let other = placed && there && !holds;
            Ok::<_, ReadError>((holds, other, at.number, format!("{:#x}", at.hash)))
        })
        .await?;
    let strict = pool.pool().policy() == Policy::StrictMajority;
    let decisive = strict || (a.members == [0] && pool.pool().class(0) != Class::Discovered);
    let (holds, other, block, hash) = a.value;
    Ok(RecordRead {
        holds,
        other,
        block,
        hash,
        decisive,
    })
}

#[cfg(not(feature = "account"))]
async fn registry_state(
    _: &scaas_rpc::evm::EvmPool,
    _: &Row,
    _: scaas_rpc::pool::BlockChoice,
) -> Result<OpState, SdkError> {
    Err(SdkError::FeatureMissing)
}

#[cfg(all(test, feature = "zether-anon"))]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod ended_tests {
    use super::super::row::{Ends, PoolRow};
    use super::{ended, Ended};
    use crate::confidential::pool_read::Since;
    use crate::op::hex;

    const UNTIL: u64 = 50;

    fn of(ends: Ends, s: &Since, block: u64) -> Ended {
        let row = PoolRow {
            paid: None,
            ends,
            from: (0, 0),
            until: UNTIL,
            attempt: None,
            signer: None,
            variants: vec![],
        };
        ended(&row, s, block).unwrap()
    }

    /// ZAP-0077: below its `seq` a post is pending whatever the slot holds; the slot decides up to 29 later; then state cannot.
    #[test]
    fn asp_post_by_the_ring() {
        let at = |seq: u64, now: u64, held: u8| {
            let mut roots = vec![[0; 32]; 30];
            // 12's and 42's slot
            roots[11] = [held; 32];
            let s = Since {
                asp_seq: now,
                asp_roots: roots,
                ..Since::default()
            };
            let root = hex(&[seq as u8; 32]);
            of(Ends::AspRoot { root, seq }, &s, 1)
        };
        assert_eq!(at(42, 41, 12), Ended::Live);
        assert_eq!(at(42, 41, 42), Ended::Live);
        for now in [12, 13, 41] {
            assert_eq!(at(12, now, 12), Ended::Landed, "at {now}");
            assert_eq!(at(12, now, 9), Ended::Consumed, "at {now}");
        }
        assert_eq!(at(12, 42, 42), Ended::Passed);
        assert_eq!(at(42, 42, 42), Ended::Landed);
    }

    /// ZAP-0077: a deposit by its label and its own leaf; no record, its own counter past the build's (`sendCounter` hidden,
    /// `poolNonce` public, never the other's); then its last block, that one included.
    #[test]
    fn deposit_by_its_leaf_and_counter() {
        for hidden in [false, true] {
            let ends = Ends::Deposit {
                ua: hex(&[1; 32]),
                label: hex(&[2; 32]),
                leaf: hex(&[3; 32]),
                hidden,
                counter: 7,
            };
            let at = |own: u64, other: u64, deposits: Vec<([u8; 32], [u8; 32])>, block: u64| {
                let (send_counter, pool_nonce) = if hidden { (own, other) } else { (other, own) };
                let s = Since {
                    deposits,
                    send_counter,
                    pool_nonce,
                    ..Since::default()
                };
                of(ends.clone(), &s, block)
            };
            assert_eq!(at(8, 0, vec![([2; 32], [3; 32])], 1), Ended::Landed);
            assert_eq!(at(8, 0, vec![([2; 32], [4; 32])], 1), Ended::Consumed);
            assert_eq!(at(7, 9, vec![([9; 32], [3; 32])], UNTIL), Ended::Live);
            assert_eq!(at(8, 0, vec![], UNTIL), Ended::Consumed);
            assert_eq!(at(7, 0, vec![], UNTIL + 1), Ended::Expired);
        }
    }

    /// ZAP-0077: a withdraw by its nullifier's record in every public field of its own build, each changed alone: a record
    /// that differs in one consumed it; no record leaves it live to its last block.
    #[test]
    fn withdraw_by_every_field_of_its_record() {
        use crate::confidential::pool_read::Change;
        let h = |b: u8| hex(&[b; 32]);
        for hidden in [false, true] {
            let ends = Ends::Withdraw {
                nf: h(1),
                leaf: h(2),
                fee: 5,
                amount: (!hidden).then_some(91),
                credit: hidden.then(|| (h(3), h(4))),
                delivery: Some(h(6)),
                taxed: None,
            };
            // kind, amount, fee, leaf, memo, credit, the delivery's hash and its leaf index
            let own = [
                if hidden { 3 } else { 1 },
                if hidden { 0 } else { 91 },
                5,
                2,
                if hidden { 3 } else { 0 },
                if hidden { 4 } else { 0 },
                6,
                9,
            ];
            let at = |f: [u8; 8]| {
                let mut r = [0; 32];
                (r[31], r[30], r[26], r[18]) = (f[0], 9, f[1], f[2]);
                let s = Since {
                    spends: vec![([1; 32], r)],
                    changes: vec![Change {
                        leaf: [f[3]; 32],
                        w_memo: [f[4]; 32],
                        credit: (f[0] == 3).then_some([f[5]; 32]),
                    }],
                    deliveries: vec![(u64::from(f[7]), [f[6]; 32])],
                    ..Since::default()
                };
                of(ends.clone(), &s, 1)
            };
            assert_eq!(at(own), Ended::Landed);
            for i in 0..own.len() {
                // of the other form: a public record has no memo and no credit, a hidden one shows no amount
                if (!hidden && (i == 4 || i == 5)) || (hidden && i == 1) {
                    continue;
                }
                let mut f = own;
                f[i] = if i == 0 { 2 } else { f[i] + 1 };
                assert_eq!(at(f), Ended::Consumed, "hidden {hidden}: field {i}");
            }
            assert_eq!(of(ends.clone(), &Since::default(), UNTIL), Ended::Live);
            let past = of(ends.clone(), &Since::default(), UNTIL + 1);
            assert_eq!(past, Ended::Expired);
        }
    }
}
