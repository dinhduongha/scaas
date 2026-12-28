// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a signer keeps by default (VS-0027): the proof of each request it answered valid, a disclosure's excepted, and each public PQZ
//! key that passed its check. Copies held apart from the records, of public data only, and a promise of nothing: no answer waits for one
//! and a fault changes no verdict. UNAUDITED.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;

use alloy::primitives::{keccak256, Address, B256};
use alloy::sol_types::SolValue;
use tokio::sync::Semaphore;

use crate::abi::PqzPoolLinkProofWire;
use crate::lean::Request;
use crate::records::{int, Db};
use crate::{Config, Plan, Pool, Proven};

/// `at` is where an item begins in the row of all bytes its table ever took: the order the items were kept in. A table loses its
/// oldest items alone, so the bytes it holds run from its first `at` to its last item's end, and no statement sums them.
macro_rules! table {
    ($name:literal) => {
        Table {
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
    put: &'static str,
    trim: &'static str,
    get: &'static str,
}

/// Two tables: the place of a proof tells nothing of a key's.
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS kept_proofs (at INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, item BLOB NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS kept_keys (at INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, item BLOB NOT NULL) STRICT;
";
pub(crate) const PROOFS: Table = table!("kept_proofs");
const KEYS: Table = table!("kept_keys");

/// The kinds of kept key, each the first byte of its items' ids.
const PQZ_KEY: u8 = 2;

/// How much keeping goes on at once; what comes on top is not kept.
const AT_ONCE: u32 = 64;

pub(crate) struct Kept {
    db: Db,
    /// the most bytes of all kept proofs together; `None`: they are not kept
    proofs: Option<u64>,
    /// the most bytes of all kept keys together, and which kinds of them are kept
    keys: u64,
    pqz_keys: bool,
    going: Arc<Semaphore>,
}

impl Kept {
    /// The items stand in tables of their own in the record store's file, which all endpoints of the signer share.
    pub fn open(cfg: &Config) -> Self {
        Self {
            proofs: cfg.keep_proofs.then_some(cfg.keep_proofs_bytes),
            keys: cfg.keep_keys_bytes,
            pqz_keys: cfg.keep_pqz_keys,
            ..Self::at(&cfg.record_store)
        }
    }

    /// The store at `path`, which keeps nothing by itself.
    pub fn at(path: &Path) -> Self {
        Self {
            db: Db::open(path, SCHEMA),
            proofs: None,
            keys: 0,
            pqz_keys: false,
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
        self.keep(&PROOFS, id, item, bound);
    }

    fn keep(self: &Arc<Self>, t: &'static Table, id: Vec<u8>, item: Vec<u8>, bound: u64) {
        let kept = self.clone();
        self.later(async move { kept.put(t, &id, &item, bound).await });
    }

    /// Keeps the key `pk`, which passed under `record`, by `id`: whose it is, its scope, its version, its hash.
    pub fn pqz_key(self: &Arc<Self>, id: &[u8], record: &Proven, pk: &[u8]) {
        if self.pqz_keys {
            let item = pqz_item(record, pk);
            self.keep(&KEYS, [&[PQZ_KEY], id].concat(), item, self.keys);
        }
    }

    /// Whether `pk`, the bytes in hand, are kept under `id` and `record`: the fact that they passed before, and nothing else. A fault is
    /// none.
    pub async fn has_pqz_key(&self, id: &[u8], record: &Proven, pk: &[u8]) -> bool {
        if !self.pqz_keys {
            return false;
        }
        let there = async {
            let there =
                sqlx::query_scalar("SELECT count(*) FROM kept_keys WHERE id = ? AND item = ?")
                    .bind([&[PQZ_KEY], id].concat())
                    .bind(pqz_item(record, pk));
            there.fetch_one(self.db.get().await?).await
        };
        let there: sqlx::Result<i64> = there.await;
        there.unwrap_or_else(|e| {
            tracing::warn!("a kept key is not read: {e:#}");
            0
        }) == 1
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

fn pqz_item(record: &Proven, pk: &[u8]) -> Vec<u8> {
    [&record.ptr[..], &record.pop_hash[..], pk].concat()
}
