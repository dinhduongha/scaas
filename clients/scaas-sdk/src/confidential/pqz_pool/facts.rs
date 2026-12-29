// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The read that ends a pool row (PQZ anonymity L4 Task 26; PQP-0116 "When an operation ends"): every deposit and every spend
//! record since the row was prepared, in whole ordered pages, each with the leaf it wrote. All of them are asked the same way, so
//! no request tells which record is the row's; the one word of the caller's own is its public UA nonce. PQZ != Zether. UNAUDITED.
use super::door::W;
use super::ops::{Deposit, Final, Spent};
use super::pages::abi::*;
use super::pages::{el, page, pages, whole, DEPOSIT, DIGEST, LANDED, RUN, SPEND};
use crate::line::{each, malformed, view_at, At};
use crate::op::nonce_call;
use alloy::primitives::{Address, U256};
use scaas_rpc::evm::EvmPool;
use scaas_rpc::pool::ReadError;

pub(crate) use crate::op::row::pqz::From;

impl Final {
    /// `next`, a later run at a block no older, after this one.
    pub(crate) fn and(mut self, next: Final) -> Final {
        self.spends.extend(next.spends);
        self.deposits.extend(next.deposits);
        Final {
            first: self.first,
            spends: self.spends,
            deposits: self.deposits,
            ..next
        }
    }
}

/// The lists' lengths at `at`: where a row prepared there starts.
pub(crate) async fn start(pool: &EvmPool, at: &At, token: Address) -> Result<From, ReadError> {
    let deposits = view_at(pool, at, token, poolDepositCountCall {}).await?;
    let none = poolSpendsCall { from: 0, count: 0 };
    let spends = view_at(pool, at, token, none).await?.spendCount;
    Ok((deposits, spends))
}

/// The records from `from` on at `at`, at most [`RUN`] of each list, and where the next run starts; none: these are all.
/// `lanes`: the `(ua, batch)` of the wallet's own signer, for a signed entry.
// ponytail: every record since the prepare is read at each look; a kept position per row if a busy pool makes it long
pub(crate) async fn since(
    pool: &EvmPool,
    at: &At,
    token: Address,
    from: From,
    lanes: &[(W, U256)],
) -> Result<(Final, Option<From>), ReadError> {
    let count = start(pool, at, token).await?;
    let to = |from: u64, count: u64| count.min(from.saturating_add(RUN)).max(from);
    let end = (to(from.0, count.0), to(from.1, count.1));
    let more = end.0 < count.0 || end.1 < count.1;

    let deposits = each(pages(from.0, end.0), |(from, count)| async move {
        let c = poolDepositsCall { from, count };
        whole(at, page(pool, at, token, c, (count, DEPOSIT)).await?, count)
    });
    let spends = each(pages(from.1, end.1), |(from, count)| async move {
        let c = poolSpendsCall { from, count };
        whole(
            at,
            page(pool, at, token, c, (count, SPEND)).await?.spends,
            count,
        )
    });
    let leaf = |i: u32| async move {
        let c = poolLeavesCall {
            from: i.into(),
            count: 1,
        };
        let l = whole(at, page(pool, at, token, c, (1, DIGEST)).await?, 1)?;
        let l = l.first().map(|d| el(d).to_vec());
        l.ok_or_else(|| malformed(at, "a pool page short of its count"))
    };
    let deposits = each(
        (from.0..).zip(deposits.await?.concat()),
        |(no, d)| async move {
            let leaf = match d.status == LANDED {
                true => Some(leaf(d.leafIndex).await?),
                false => None,
            };
            Ok(Deposit {
                no,
                depositor: d.depositor.0,
                salt: d.salt.0,
                commitment: el(&d.commitment).to_vec(),
                leaf,
            })
        },
    );
    let spends = each(spends.await?.concat(), |s| async move {
        let n = &s.nullifier;
        let named = [n.recipient.0, s.stepA.recipient.0];
        Ok(Spent {
            key: s.key.0,
            event: s.spendEvent,
            salt: n.salt.0,
            w: n.w,
            fee: n.fee,
            recipient: named.into_iter().find(|r| *r != [0; 32]),
            change: leaf(n.changeIndex).await?,
        })
    });
    let nonces = each(lanes.iter().copied(), |(ua, batch)| async move {
        let c = nonce_call("pqz", &ua, batch, None);
        let w = pool.call_at(at, token, c).await?;
        let w: W = w[..]
            .try_into()
            .map_err(|_| malformed(at, "a nonce of another length"))?;
        Ok((ua, batch, U256::from_be_bytes(w)))
    });
    let asp = view_at(pool, at, token, poolAspRootsCall {}).await?;
    let f = Final {
        block: at.number,
        first: at.number,
        spends: spends.await?,
        deposits: deposits.await?,
        nonces: nonces.await?,
        asp_roots: asp.roots.iter().map(|d| el(d).to_vec()).collect(),
        asp_seq: asp.aspSeq,
    };
    Ok((f, more.then_some(end)))
}

#[cfg(all(test, feature = "vectors"))]
#[path = "facts_tests.rs"]
mod tests;
