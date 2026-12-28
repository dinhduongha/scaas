// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a signer keeps by default (VS-0027): the proof of each request it answered valid, a disclosure's excepted. Copies held apart
//! from the records, of public data only, and a promise of nothing: no answer waits for one and a fault changes no verdict. UNAUDITED.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;

use alloy::primitives::{keccak256, Address, B256};
use alloy::sol_types::SolValue;
use tokio::sync::Semaphore;

use crate::abi::PqzPoolLinkProofWire;
use crate::lean::Request;
use crate::records::{int, Db};
use crate::{Config, Plan, Pool};

/// `at` is where an item begins in the row of all bytes its table ever took: the order the items were kept in. A table loses its
/// oldest items alone, so the bytes it holds run from its first `at` to its last item's end, and no statement sums them.
macro_rules! table {
    ($name:literal) => {
        Table {
            make: concat!(
                "CREATE TABLE IF NOT EXISTS ",
                $name,
                " (at INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, item BLOB NOT NULL) STRICT;"
            ),
            put: concat!(
                "INSERT INTO ",
                $name,
                " (at, id, item) VALUES (coalesce((SELECT at + length(item) FROM ",
                $name,
                " ORDER BY at DESC LIMIT 1), 0), ?, ?) ON CONFLICT DO NOTHING"
            ),
            trim: concat!(
                "DELETE FROM ",
                $name,
                " WHERE at < (SELECT at + length(item) FROM ",
                $name,
                " ORDER BY at DESC LIMIT 1) - ?"
            ),
            get: concat!("SELECT item FROM ", $name, " WHERE id = ?"),
        }
    };
}

pub(crate) struct Table {
    make: &'static str,
    put: &'static str,
    trim: &'static str,
    get: &'static str,
}

pub(crate) const PROOFS: Table = table!("kept_proofs");

/// How much keeping goes on at once; what comes on top is not kept.
const AT_ONCE: u32 = 64;

pub(crate) struct Kept {
    db: Db,
    /// the most bytes of all kept proofs together; `None`: they are not kept
    proofs: Option<u64>,
    going: Arc<Semaphore>,
}

impl Kept {
    /// The items stand in tables of their own in the record store's file, which all endpoints of the signer share.
    pub fn open(cfg: &Config) -> Self {
        Self::at(
            &cfg.record_store,
            cfg.keep_proofs.then_some(cfg.keep_proofs_bytes),
        )
    }

    pub fn at(path: &Path, proofs: Option<u64>) -> Self {
        Self {
            db: Db::open(path, PROOFS.make),
            proofs,
            going: Arc::new(Semaphore::new(AT_ONCE as usize)),
        }
    }

    /// Runs `work` beside the requests: none waits for it.
    fn later(&self, work: impl Future<Output = anyhow::Result<()>> + Send + 'static) {
        let Ok(place) = self.going.clone().try_acquire_owned() else {
            tracing::warn!("too much to keep at once: an item is not kept");
            return;
        };
        tokio::spawn(async move {
            if let Err(e) = work.await {
                tracing::warn!("an item is not kept: {e:#}");
            }
            drop(place);
        });
    }

    /// Ends when all keeping begun before it has ended.
    pub async fn settled(&self) {
        let _ = self.going.acquire_many(AT_ONCE).await;
    }

    /// Keeps the call's arguments and the proof of `r`, answered valid. Never a disclosure's: its request holds a plain amount.
    pub fn proof(self: &Arc<Self>, r: &Request) {
        let Some(bound) = self.proofs else { return };
        let (link, item) = match &r.op.plan {
            Plan::Disclose(_) => return,
            Plan::Pool(Pool::Link((l, link))) => {
                let item = PqzPoolLinkProofWire {
                    chainId: r.chain_id,
                    token: r.token,
                    l: l.clone(),
                    link: link.clone(),
                    proof: r.proof.clone(),
                };
                // `PqzPoolDigestLib.nfKey`
                (keccak256(l.nullifier.abi_encode()), item.abi_encode())
            }
            _ => (B256::ZERO, r.kept()),
        };
        let id = proof_id(&r.token, &link, &keccak256(&r.proof));
        let kept = self.clone();
        self.later(async move { kept.put(&PROOFS, &id, &item, bound).await });
    }

    /// The item of a pool link; no other entry's, which stand under no link.
    pub async fn link_proof(
        &self,
        token: &Address,
        link: &B256,
        proof: &B256,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        if self.proofs.is_none() || link.is_zero() {
            return Ok(None);
        }
        let item = sqlx::query_scalar(PROOFS.get).bind(proof_id(token, link, proof));
        Ok(item.fetch_optional(self.db.get().await?).await?)
    }

    /// Adds `item` unless `id` is there, then drops the oldest until `bound` holds. One transaction that begins with its write: two
    /// endpoints never both take the last room.
    pub async fn put(&self, t: &Table, id: &[u8], item: &[u8], bound: u64) -> anyhow::Result<()> {
        if item.is_empty() || item.len() as u64 > bound {
            return Ok(());
        }
        let mut tx = self.db.get().await?.begin().await?;
        let new = sqlx::query(t.put).bind(id).bind(item);
        if new.execute(&mut *tx).await?.rows_affected() > 0 {
            let old = sqlx::query(t.trim).bind(int(bound));
            old.execute(&mut *tx).await?;
        }
        Ok(tx.commit().await?)
    }
}

fn proof_id(token: &Address, link: &B256, proof: &B256) -> Vec<u8> {
    [&token[..], &link[..], &proof[..]].concat()
}
