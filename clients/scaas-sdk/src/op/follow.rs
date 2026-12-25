// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Following (spec §13.5, CLI-SDK-0018): terminal only on a chain fact from a decisive read at the chain profile's final block `f` (an
//! agreed read, or under failover the first endpoint when it is not `discovered`): the executed event of the operation's digest
//! (`Landed`), its lane nonce spent without that event (`Consumed`), `validUntil` below `f`'s timestamp with the nonce unspent
//! (`Expired`). Everything else is `InFlight` with what is known: a gateway's refusal, every node giving up, a failed or
//! replaced self-relay transaction are none of them an end (the signed operation is public and may still land).
use super::state::{self, Row};
use super::{dec, evm, final_block, nonce_call, unhex, InFlight, Op, OpState};
use crate::events::Event;
use crate::SdkError;
use alloy::primitives::{Address, B256, U256};
use alloy::rpc::types::Filter;
use scaas_rpc::evm::{TxState, LOG_RANGE_MAX};
use scaas_rpc::pool::{BlockChoice, ReadError};
use scaas_rpc::{Class, Policy, Purpose};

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
                state::put(&sdk, &row).await
            })
            .await
    }

    /// Why a self-relay's simulation refused the operation (`InFlight { SimRefused }`; the wave-2 fix round's EXTRA (i)): the
    /// endpoint's revert text, the contract's error as the node decodes it (`MissingRole(1, …)`) else its data, or the gas it
    /// needed above the signed limit; at most 512 characters, an endpoint's words (shown, never parsed), cut and stripped of
    /// control and format characters on read too, whatever the row holds (reviews R2-E-1, R2-F-1, R3-E-1). For an `OFFCHAIN`
    /// PQZ debit waiting for its verdict (`InFlight { VerdictPending }` or `{ VerdictCommitted }`, core-l0 G-1): the code of why none is attached
    /// (`VerdictRefused`, `PreparedStale`, ...). For one every gateway refused (`InFlight { GivenUpByEveryNode }`): the first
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
    /// is final: it is not read again. An `imported` one is not read before [`Op::follow_imported`] (user-profiles spec §10.1):
    /// `InFlight { Imported }`. `Argument`: no such operation.
    pub async fn state(&self, op: String) -> Result<OpState, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move {
                let mut row = state::row(&sdk, &op).await?;
                let held = row.clone();
                let was = stored(&row);
                if was.is_terminal() || row.state == "imported" {
                    return Ok(was);
                }
                let (chain_profile, _, pool) = evm(&sdk, &row.chain)?;
                let choice = final_block(&chain_profile);
                let now = if row.kind == "native" {
                    native_state(&pool, &row, choice).await
                } else if row.kind == "registry" {
                    registry_state(&pool, &row, choice).await?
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
                                        .call_at(
                                            &at,
                                            contract,
                                            nonce_call(kind, from, *batch, target),
                                        )
                                        .await?;
                                    if w.len() != 32 {
                                        return Err(ReadError::Failure(
                                            scaas_rpc::EndpointFailure::new(
                                                at.endpoint,
                                                scaas_rpc::FailureKind::AnswerMalformed,
                                                "a nonce view of no word",
                                            ),
                                        ));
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
                    let decisive =
                        strict || (a.members == [0] && pool.pool().class(0) != Class::Discovered);
                    let ((landed, spent, ts), at) = a.value;
                    // a decisive read at the final block without the event: the blocks up to it need no second look
                    if decisive && landed.is_none() {
                        sdk.scanned
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .insert(row.op.clone(), at.saturating_add(1));
                    }
                    let failed =
                        |spent: bool, ts: u64| lane.is_some() && (spent || row.valid_until < ts);
                    match landed {
                        Some((block, hash)) if decisive => OpState::Landed { block, hash },
                        _ if decisive && failed(spent, ts) => {
                            // review T26 B-11 (CLI-RPC-0009, owner 2026-11-17, T13 S7): under strict_majority a failed-for-good
                            // rests on the agreed read at `finalized`; a read at another depth that shows one reads it again
                            let (landed, spent, ts) = if strict && choice != BlockChoice::Finalized
                            {
                                read(BlockChoice::Finalized).await?.value.0
                            } else {
                                (None, spent, ts)
                            };
                            match landed {
                                Some((block, hash)) => OpState::Landed { block, hash },
                                None if failed(spent, ts) && spent => OpState::Consumed {
                                    basis: crate::events::Basis::of(strict),
                                },
                                None if failed(spent, ts) => OpState::Expired {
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
                    match state::put_held(&sdk, &row, &held).await? {
                        state::Held::Written => {}
                        // attached or sent meanwhile: the next read follows the row as it is now
                        state::Held::Moved => return Ok(now),
                        // removed meanwhile (OPL-0005 (a))
                        state::Held::Gone => return Err(SdkError::Argument),
                    }
                    sdk.emit(Event::OpState {
                        op: row.op.clone(),
                        state: now.clone(),
                    });
                }
                Ok(now)
            })
            .await
    }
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
/// portable), on a decisive read as the operations'; else the payer's transaction's own facts as a native send's (final and
/// failed `Reverted`, replaced `Consumed`).
#[cfg(feature = "account")]
async fn registry_state(
    pool: &scaas_rpc::evm::EvmPool,
    row: &Row,
    choice: scaas_rpc::pool::BlockChoice,
) -> Result<OpState, SdkError> {
    use crate::account::{record_call, record_call2, record_holds, record_holds2, Landed};
    let landed = Landed::parse(&row.batch).ok_or(SdkError::Internal)?;
    let ua: [u8; 32] = unhex(&row.from)?
        .try_into()
        .map_err(|_| SdkError::Internal)?;
    let registry: Address = row.contract.parse().map_err(|_| SdkError::Internal)?;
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
            // M3: an update's structure too, at the same block
            if let (true, Some(c2)) = (holds, record_call2(landed, &ua)) {
                let out = pool.call_at(&at, registry, c2).await?;
                holds = record_holds2(landed, &out).ok_or_else(bad)?;
            }
            Ok::<_, ReadError>((holds, at.number, format!("{:#x}", at.hash)))
        })
        .await?;
    let strict = pool.pool().policy() == Policy::StrictMajority;
    let decisive = strict || (a.members == [0] && pool.pool().class(0) != Class::Discovered);
    Ok(match a.value {
        (true, block, hash) if decisive => OpState::Landed { block, hash },
        _ => match native_state(pool, row, choice).await {
            OpState::Landed { .. } => OpState::InFlight {
                detail: InFlight::TxIncluded,
            },
            s => s,
        },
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
