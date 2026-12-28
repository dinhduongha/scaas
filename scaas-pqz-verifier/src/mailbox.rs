// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The signer's side of a mailbox (VS-0030 to VS-0036): request rows in, result rows out. A store is trusted with nothing: each row is
//! read within its bound, decoded as a direct request is and put through the same steps. A result leaves only once its record is
//! final. UNAUDITED.

use std::sync::Arc;
use std::time::Duration;

use alloy::primitives::B256;
use scaas_rpc::verify::{listed, request_row, Encoding, Mailbox};
use scaas_rpc::FailureKind;
use tokio::sync::watch;

use crate::lean::{read_row, result_row, row_limit, DISCLOSE};
use crate::records::Delivery;
use crate::Service;

/// The most time one pass of the records gives a store that does not answer.
const PUBLISHING: Duration = Duration::from_secs(10);
/// A result row's `expiresAt` is a multiple of this (VS-0034).
const HOUR: u64 = 3_600;

/// A store by the name the configuration gives it, which the record store keeps as a destination.
pub struct Store {
    pub name: String,
    pub at: Arc<dyn Mailbox>,
}

/// What is left to do with a listed row.
enum Row {
    /// answered, refused or no request: marked, and deleted where this signer alone reads it
    Done,
    /// a store or a node that did not answer: the next pass takes it again
    Later,
}

impl Service {
    /// One pass over `store`: for this signer, and for the `msig` it is a member of, it lists once, processes what it listed, one row
    /// after the other, and returns.
    pub async fn pass(&self, store: &Store) -> anyhow::Result<()> {
        self.rows_of(store, self.ua).await?;
        match &self.member {
            Some(m) => self.rows_of(store, m.ua).await,
            None => Ok(()),
        }
    }

    async fn rows_of(&self, store: &Store, verifier: B256) -> anyhow::Result<()> {
        let rows = listed(&*store.at, &verifier.0, self.list_max).await;
        let rows = rows.map_err(|e| anyhow::anyhow!("the list: {e:?}"))?;
        let now = (self.clock)();
        for row in rows {
            let id = B256::from(row.row_id);
            let name = id.to_string();
            if !self.records.marked(&store.name, &name).await? {
                if let Row::Later = self.row(store, id).await {
                    continue;
                }
                let end = row
                    .expires_at
                    .min(now.saturating_add(self.request_max_secs));
                self.records.mark(&store.name, &name, end).await?;
            }
            // a row of the `msig` serves its other members until it expires (VS-0036)
            if verifier != self.ua {
                continue;
            }
            // a row processed before is still there where its deletion failed
            if let Err(e) = store.at.delete_request(&row.row_id).await {
                tracing::warn!(store = %store.name, row = %id, "a processed row stays: {e:?}");
            }
        }
        Ok(())
    }

    async fn row(&self, store: &Store, id: B256) -> Row {
        let limit = |e: Encoding| row_limit(e, self.sig_max);
        let (row, encoding) = match request_row(&*store.at, &id.0, limit).await {
            Ok(Some(r)) => r,
            Err(FailureKind::AnswerTooLarge) => return Row::Done,
            // gone meanwhile, or not its bytes: nothing to answer
            Ok(None) | Err(_) => return Row::Later,
        };
        let Some(r) = read_row(&row, encoding, self.sig_max) else {
            return Row::Done;
        };
        // a disclosure's amount goes through no store: neither its request nor its answer (VS-0030)
        if r.op.entry == DISCLOSE {
            return Row::Done;
        }
        let created = watch::Sender::new(false);
        let run = self.run_from(&r, encoding, Some(&store.name), &created);
        match run.await.map_err(|e| e.error) {
            Err("RPC_UNAVAILABLE" | "RPC_NO_MAJORITY" | "VERIFIER_FAULT") => Row::Later,
            _ => Row::Done,
        }
    }

    /// The outbox (VS-0034): each final result still owed to a store is put there and its destination marked done after. A store
    /// that does not answer costs its own rows a pass, and no other store's.
    pub async fn publish(&self) -> anyhow::Result<()> {
        let owed = self.records.outstanding().await?;
        let each = self.stores.iter().map(|s| async {
            let own = owed.iter().filter(|d| d.destination == s.name);
            let put = tokio::time::timeout(PUBLISHING, self.put_all(s, own));
            match put.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::warn!(store = %s.name, "results wait: {e:#}"),
                Err(_) => tracing::warn!(store = %s.name, "results wait: no answer"),
            }
        });
        scaas_rpc::join_all(each).await;
        Ok(())
    }

    async fn put_all(
        &self,
        s: &Store,
        owed: impl Iterator<Item = &Delivery>,
    ) -> anyhow::Result<()> {
        for d in owed {
            let ends = d.until.saturating_add(self.result_keep_secs);
            let ends = ends.div_ceil(HOUR).saturating_mul(HOUR);
            let row = result_row(d.encoding, d.id, self.ua, ends, &d.result);
            match s.at.put_result(&row, d.encoding).await {
                Ok(()) => self.records.delivered(&d.id, &s.name).await?,
                Err(FailureKind::Transport | FailureKind::Timeout) => {
                    anyhow::bail!("the store does not answer")
                }
                Err(e) => {
                    tracing::warn!(store = %s.name, request = %d.id, "a result refused: {e:?}")
                }
            }
        }
        Ok(())
    }

    /// The loop of one store: a pass, then `pause`, so that nothing lists in between and a store that does not answer delays itself.
    pub async fn poll(&self, store: &Store, pause: Duration) {
        loop {
            if let Err(e) = self.pass(store).await {
                tracing::warn!(store = %store.name, "no pass: {e:#}");
            }
            tokio::time::sleep(pause).await;
        }
    }

    /// The records' own loop, with a mailbox or without: [`Service::upkeep`], then the outbox.
    pub async fn keep(&self, pause: Duration) {
        loop {
            if let Err(e) = self.upkeep().await {
                tracing::error!("record_store: {e:#}");
            }
            if let Err(e) = self.publish().await {
                tracing::error!("record_store: {e:#}");
            }
            tokio::time::sleep(pause).await;
        }
    }
}
