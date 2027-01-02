// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The signer's side of a mailbox (VS-0030 to VS-0036): request rows in, result rows out. A store is trusted with nothing: each row is
//! read within its bound, decoded as a direct request is and put through the same steps. A result leaves only once its record is
//! final. UNAUDITED.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy::primitives::B256;
use scaas_rpc::verify::{listed, request_row, Encoding, Mailbox};
use scaas_rpc::FailureKind;
use tokio::sync::watch;

use crate::lean::{read_row, result_row, row_limit, DISCLOSURES};
use crate::Service;

/// The most time one pass of the records gives a store that does not answer.
const PUBLISHING: Duration = Duration::from_secs(10);
/// The most results one pass of the records reads for a store, each up to 64 KiB.
const PUBLISHED: u32 = 64;
/// A result row's `expiresAt` is a multiple of this (VS-0034).
const HOUR: u64 = 3_600;

/// A store by the name the configuration gives it, which the record store keeps as a destination.
pub struct Store {
    pub name: String,
    pub at: Arc<dyn Mailbox>,
}

/// A listed row still in its store after a pass. It takes no place of `list_max` from the rows behind it.
pub(crate) struct Passed {
    id: B256,
    /// when it is forgotten: its expiry, no later than a request's may be, whatever the listing says
    ends: u64,
    /// it is taken again in its turn; else it is answered and stands for the other members of the `msig`
    again: bool,
}

/// The rows passed, by the store's name and the verifier they name, in the order of their last turn.
pub(crate) type PassedRows = Mutex<HashMap<(String, B256), Vec<Passed>>>;

/// What is left to do with a listed row.
enum Row {
    /// answered, refused or no request: marked, and deleted where this signer alone reads it
    Done,
    /// a store or a node that did not answer: the next pass takes it again
    Later,
}

impl Service {
    /// One pass over `store`: for this signer, and for the `msig` it is a member of, it lists once, processes at most `list_max` rows,
    /// one after the other, and returns: the rows it has not met first, then those it could not answer before, in turn. Rows that
    /// stay in the store so hold no place, whoever left them.
    pub async fn pass(&self, store: &Store) -> anyhow::Result<()> {
        self.rows_of(store, self.ua).await?;
        match &self.member {
            Some(m) => self.rows_of(store, m.ua).await,
            None => Ok(()),
        }
    }

    async fn rows_of(&self, store: &Store, verifier: B256) -> anyhow::Result<()> {
        let at = (store.name.clone(), verifier);
        let passed = || self.passed.lock().unwrap();
        let held = passed().get(&at).map_or(0, Vec::len);
        let rows = listed(&*store.at, &verifier.0, self.list_max + held).await;
        let rows = rows.map_err(|e| anyhow::anyhow!("the list: {e:?}"))?;
        let now = (self.clock)();
        // one loop reads a store, so nobody else misses them meanwhile
        let mut past = passed().remove(&at).unwrap_or_default();
        past.retain(|p| p.ends > now);
        let known: HashSet<B256> = past.iter().map(|p| p.id).collect();
        let latest = now.saturating_add(self.request_max_secs);
        let new = rows.iter().map(|r| Passed {
            id: r.row_id.into(),
            ends: r.expires_at.min(latest),
            again: true,
        });
        let mut turn: Vec<_> = new
            .filter(|r| !known.contains(&r.id))
            .take(self.list_max)
            .collect();
        // then those passed before, the longest ago first
        let mut places = self.list_max - turn.len();
        turn.extend(past.extract_if(.., |p| {
            let takes = p.again && places > 0;
            places -= usize::from(takes);
            takes
        }));
        for mut row in turn {
            let name = row.id.to_string();
            if !self.records.marked(&store.name, &name).await? {
                if let Row::Later = self.row(store, row.id).await {
                    past.push(row);
                    continue;
                }
                self.records.mark(&store.name, &name, row.ends).await?;
            }
            // a row of the `msig` serves its other members until it expires (VS-0036)
            if verifier != self.ua {
                row.again = false;
                past.push(row);
                continue;
            }
            // a row processed before is still there where its deletion failed
            if let Err(e) = store.at.delete_request(&row.id.0).await {
                tracing::warn!(store = %store.name, row = %row.id, "a processed row stays: {e:?}");
                past.push(row);
            }
        }
        passed().insert(at, past);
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
        if DISCLOSURES.contains(&r.op.entry) {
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
        let each = self.stores.iter().map(|s| async {
            let put = tokio::time::timeout(PUBLISHING, self.put_owed(s));
            match put.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::warn!(store = %s.name, "results wait: {e:#}"),
                Err(_) => tracing::warn!(store = %s.name, "results wait: no answer"),
            }
        });
        scaas_rpc::join_all(each).await;
        Ok(())
    }

    async fn put_owed(&self, s: &Store) -> anyhow::Result<()> {
        for d in self.records.outstanding(&s.name, PUBLISHED).await? {
            let ends = d.until.saturating_add(self.result_keep_secs);
            let ends = ends.div_ceil(HOUR).saturating_mul(HOUR);
            let row = result_row(d.encoding, d.id, self.ua, ends, &d.result);
            match s.at.put_result(&row, d.encoding).await {
                Ok(()) => {}
                // of this row, and the same whenever it is put: the record keeps the result for the direct route
                Err(
                    e @ (FailureKind::RowExpiry
                    | FailureKind::AnswerTooLarge
                    | FailureKind::AnswerTooDeep
                    | FailureKind::AnswerMalformed),
                ) => {
                    tracing::warn!(store = %s.name, request = %d.id, "a result refused for good: {e:?}")
                }
                // of the store, or of this signer's access to it: no other row fares better now
                Err(
                    e @ (FailureKind::Transport | FailureKind::Timeout | FailureKind::NoCredential),
                ) => anyhow::bail!("the store takes none: {e:?}"),
                // it says neither: this one waits, and the others go on
                Err(e) => {
                    tracing::warn!(store = %s.name, request = %d.id, "a result waits: {e:?}");
                    continue;
                }
            }
            self.records.delivered(&d.id, &s.name).await?;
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
