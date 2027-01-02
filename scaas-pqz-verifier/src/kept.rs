// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a signer keeps by default (VS-0027): the proof of each request it answered valid, a disclosure's excepted; each public PQZ key
//! that passed its check; the public signing key and KEM keys of each UA it served. Copies held apart from the records, of public data
//! only, and a promise of nothing: no answer waits for one and a fault changes no verdict. UNAUDITED.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alloy::primitives::{keccak256, Address, B256};
use alloy::sol_types::SolValue;
use tokio::sync::Semaphore;

use scaas_rpc::pool::BlockChoice;

use crate::abi::{IUARegistry, KemKey, PqzPoolLinkProofWire};
use crate::chain::{Block, Chain};
use crate::checks::node_fault;
use crate::held::{held_schema, Hold, StateRecord};
use crate::lean::{Call, Request};
use crate::records::{int, Db};
use crate::{
    agree_at, read_at, refuse, At, Config, Pass, Plan, Pool, Proven, Refusal, RpcPolicy, CACHE_MAX,
};

/// `at` is where an item begins in the row of all bytes its table ever took: the order the items were kept in. A table loses its
/// oldest items alone, so the bytes it holds run from its first `at` to its last item's end, and no statement sums them. `$beside`:
/// what another table holds of the same bound.
macro_rules! table {
    ($name:literal, $beside:literal) => {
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
                " ORDER BY at DESC LIMIT 1) - ?",
                $beside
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

/// Two tables: the place of a proof tells nothing of a key's. Then `held.rs`'s.
const SCHEMA: &str = concat!(
    "
CREATE TABLE IF NOT EXISTS kept_proofs (at INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, item BLOB NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS kept_keys (at INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, item BLOB NOT NULL) STRICT;
",
    held_schema!()
);
pub(crate) const PROOFS: Table = table!(
    "kept_proofs",
    " + (SELECT coalesce(sum(size), 0) FROM held_proofs)"
);
const KEYS: Table = table!("kept_keys", "");

/// The kinds of kept key, each the first byte of its items' ids.
const SIGNING_KEY: u8 = 1;
const PQZ_KEY: u8 = 2;
const KEM_KEY: u8 = 4;
/// `UAKinds.PaymentKemFamily.PQZ_POOL`: the one payment family this service has to do with.
const PQZ_POOL: u8 = 2;
/// An endpoint reads the views of a UA it serves again after so many seconds.
const AGAIN: u64 = 24 * 60 * 60;

/// How long a request waits for the store to say whether a key is kept.
const LOOKUP: Duration = Duration::from_secs(1);
/// How much keeping goes on at once; what comes on top is not kept.
const AT_ONCE: u32 = 64;

pub(crate) struct Kept {
    pub(crate) db: Db,
    /// the most bytes of all kept proofs together; `None`: they are not kept
    pub(crate) proofs: Option<u64>,
    /// within it, those of the tokens whose transactions may carry the hash alone
    pub(crate) hold: Hold,
    /// the most bytes of all kept keys together, and which kinds of them are kept
    keys: u64,
    pqz_keys: bool,
    /// the chain the kept keys are of, in the id of each: a scoped key's proof is over a message that names it, and another chain under the
    /// same addresses may give the same record
    chain_uid: B256,
    /// `rpc_policy`: whether a majority gave the reads a PQZ key passed by, or one node
    strict: bool,
    signing_keys: bool,
    kem_keys: bool,
    /// when the views of a UA were read, by this endpoint and since its start alone: a time is in no item
    read: Mutex<HashMap<B256, u64>>,
    /// the keeping under way, and beside it the reads made only to keep, which wait for nodes
    going: Arc<Semaphore>,
    reading: Arc<Semaphore>,
}

impl Kept {
    /// The items stand in tables of their own in the record store's file, which all endpoints of the signer share.
    pub fn open(cfg: &Config) -> Self {
        Self {
            proofs: cfg.keep_proofs.then_some(cfg.keep_proofs_bytes),
            hold: Hold::of(cfg),
            keys: cfg.keep_keys_bytes,
            pqz_keys: cfg.keep_pqz_keys,
            chain_uid: cfg.chain_uid,
            strict: cfg.rpc_policy == RpcPolicy::StrictMajority,
            signing_keys: cfg.keep_signing_keys,
            kem_keys: cfg.keep_kem_keys,
            ..Self::at(&cfg.record_store)
        }
    }

    /// The store at `path`, which keeps nothing by itself.
    pub fn at(path: &Path) -> Self {
        Self {
            db: Db::open(path, SCHEMA),
            proofs: None,
            hold: Hold::default(),
            keys: 0,
            pqz_keys: false,
            chain_uid: B256::ZERO,
            strict: false,
            signing_keys: false,
            kem_keys: false,
            read: Mutex::default(),
            reading: Arc::new(Semaphore::new(AT_ONCE as usize)),
            going: Arc::new(Semaphore::new(AT_ONCE as usize)),
        }
    }

    /// Runs `work` beside the requests: none waits for it.
    fn later(
        places: &Arc<Semaphore>,
        work: impl Future<Output = anyhow::Result<()>> + Send + 'static,
    ) {
        let Ok(place) = places.clone().try_acquire_owned() else {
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
        let _ = self.reading.acquire_many(AT_ONCE).await;
        let _ = self.going.acquire_many(AT_ONCE).await;
    }

    /// Keeps the call's arguments and the proof of `r`, answered valid. Never a disclosure's: its request holds a plain amount.
    pub fn proof(self: &Arc<Self>, r: &Request) {
        let Some(bound) = self.proofs else { return };
        if let Some(p) = Item::of(&r.call()) {
            self.keep(&PROOFS, p.id, p.item, bound);
        }
    }

    fn keep(self: &Arc<Self>, t: &'static Table, id: Vec<u8>, item: Vec<u8>, bound: u64) {
        let kept = self.clone();
        Self::later(
            &self.going,
            async move { kept.put(t, &id, &item, bound).await },
        );
    }

    /// Keeps the key `pk`, which passed under `record`, by `id`: whose it is, its scope, its version, its hash.
    pub fn pqz_key(self: &Arc<Self>, id: &[u8], record: &Proven, pk: &[u8]) {
        if self.pqz_keys {
            let item = pqz_item(record, pk);
            self.keep(&KEYS, self.pqz_id(id, record), item, self.keys);
        }
    }

    /// Whether `pk`, the bytes in hand, are kept under `id` and `record`: the fact that they passed before, and nothing else. A fault is
    /// none, and so is a store that does not answer within [`LOOKUP`].
    pub async fn has_pqz_key(&self, id: &[u8], record: &Proven, pk: &[u8]) -> bool {
        if !self.pqz_keys {
            return false;
        }
        let there = async {
            let there =
                sqlx::query_scalar("SELECT count(*) FROM kept_keys WHERE id = ? AND item = ?")
                    .bind(self.pqz_id(id, record))
                    .bind(pqz_item(record, pk));
            there.fetch_one(self.db.get().await?).await
        };
        let there = tokio::time::timeout(LOOKUP, there).await;
        let there = there.map_err(anyhow::Error::from);
        let there: anyhow::Result<i64> = there.and_then(|n| Ok(n?));
        there.unwrap_or_else(|e| {
            tracing::warn!("a kept key is not read: {e:#}");
            0
        }) == 1
    }

    /// Reads the public signing key and KEM keys of `uas`, which a request at `block` served, and keeps them: at that block, by `nodes`'
    /// policy, one node's word or a majority's for a UA. A read that fails keeps nothing of its UA and is left at that.
    pub fn keys_of(
        self: &Arc<Self>,
        (chain, strict): (Arc<dyn Chain>, Option<Arc<scaas_rpc::pool::Pool>>),
        registry: Address,
        block: Block,
        uas: Vec<B256>,
        now: u64,
    ) {
        if !(self.signing_keys || self.kem_keys) {
            return;
        }
        let kept = self.clone();
        Self::later(&self.reading, async move {
            // each once: a UA whose reads failed is not read again for the same request
            for ua in uas.into_iter().collect::<HashSet<_>>() {
                if !kept.due(ua, now) {
                    continue;
                }
                let of = KeysOf {
                    registry,
                    ua,
                    signing: kept.signing_keys,
                    kem: kept.kem_keys,
                };
                let read = match &strict {
                    Some(pool) => {
                        let at = (BlockChoice::Depth(1), Some(block));
                        let r = agree_at(&*chain, pool, registry, &of, at.0, at.1).await;
                        r.map(|r| r.0)
                    }
                    None => of.by_the_first_node(&*chain, block).await,
                };
                let done = match read {
                    Ok(items) => kept.put_keys(items).await,
                    Err(e) => Err(anyhow::anyhow!("{}: {}", e.error, e.detail)),
                };
                if let Err(e) = done {
                    kept.read.lock().unwrap().remove(&ua);
                    tracing::warn!("a served UA's keys are not kept: {e:#}");
                }
            }
            Ok(())
        });
    }

    /// The id of a PQZ key: `of`, then what it passed under: the policy of its reads, for one node may lie on the message the proof is
    /// over; its record's pointer and `pqzPopHash`, so that a version stored again stands beside the first. The signing and KEM keys have
    /// no policy in theirs: nothing reads them back.
    fn pqz_id(&self, of: &[u8], record: &Proven) -> Vec<u8> {
        let strict = [self.strict as u8];
        let id = [of, &strict, &record.ptr[..], &record.pop_hash[..]];
        self.key_id(PQZ_KEY, &id.concat())
    }

    fn key_id(&self, kind: u8, of: &[u8]) -> Vec<u8> {
        [&[kind], of, &self.chain_uid[..]].concat()
    }

    async fn put_keys(&self, items: Vec<KeyItem>) -> anyhow::Result<()> {
        for (kind, id, item) in items {
            let id = self.key_id(kind, &id);
            self.put(&KEYS, &id, &item, self.keys).await?;
        }
        Ok(())
    }

    /// Whether the views of `ua` are to be read at `now`, which then is when they were. Full, the times start over: a UA is read again,
    /// none is left out.
    fn due(&self, ua: B256, now: u64) -> bool {
        let mut read = self.read.lock().unwrap();
        if read.get(&ua).is_some_and(|t| now < t.saturating_add(AGAIN)) {
            return false;
        }
        if read.len() >= CACHE_MAX {
            read.clear();
        }
        read.insert(ua, now);
        true
    }

    /// The item of a pool link; no other entry's, which stand under no link.
    pub async fn link_proof(
        &self,
        token: &Address,
        link: &B256,
        proof: &B256,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.proof_by(&[proof_id(token, link, proof, true)]).await
    }

    /// The item of any entry, by the key of the record that names its hash.
    pub async fn any_proof(
        &self,
        token: &Address,
        record: &B256,
        proof: &B256,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let of = |link| proof_id(token, record, proof, link);
        self.proof_by(&[of(false), of(true)]).await
    }

    async fn proof_by(&self, ids: &[Vec<u8>]) -> anyhow::Result<Option<Vec<u8>>> {
        if self.proofs.is_none() {
            return Ok(None);
        }
        for id in ids {
            for get in [PROOFS.get, "SELECT item FROM held_proofs WHERE id = ?"] {
                let item = sqlx::query_scalar(get).bind(id);
                let item = item.fetch_optional(self.db.get().await?).await?;
                if item.is_some() {
                    return Ok(item);
                }
            }
        }
        Ok(None)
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

/// The key a kept proof is served by: the token, the key of the record of state that names its hash, the hash; then whether it is a
/// pool link's, which alone has a route of its own.
fn proof_id(token: &Address, record: &B256, proof: &B256, link: bool) -> Vec<u8> {
    [&token[..], &record[..], &proof[..], &[link.into()]].concat()
}

/// What is kept of a request answered valid.
pub(crate) struct Item {
    pub id: Vec<u8>,
    pub record: StateRecord,
    pub item: Vec<u8>,
}

impl Item {
    /// None of a disclosure: its request holds a plain amount, and no record of state names its proof.
    pub fn of(r: &Call<'_>) -> Option<Self> {
        let record = StateRecord::of(r)?;
        let (link, item) = match &r.op.plan {
            Plan::Pool(Pool::Link((l, link))) => {
                let item = PqzPoolLinkProofWire {
                    chainId: r.chain_id,
                    token: r.token,
                    l: l.clone(),
                    link: link.clone(),
                    proof: r.proof.clone(),
                };
                (true, item.abi_encode())
            }
            _ => (false, r.kept()),
        };
        Some(Self {
            id: proof_id(&r.token, &record.key(), &keccak256(r.proof), link),
            record,
            item,
        })
    }
}

fn pqz_item(record: &Proven, pk: &[u8]) -> Vec<u8> {
    [&record.ptr[..], &record.pop_hash[..], pk].concat()
}

/// A key's kind, what it is of (whose, where, which), and the item.
type KeyItem = (u8, Vec<u8>, Vec<u8>);

/// The reads of one UA's public keys that are made only to keep them.
struct KeysOf {
    registry: Address,
    ua: B256,
    signing: bool,
    kem: bool,
}

impl KeysOf {
    async fn items(&self, at: At<'_>) -> Result<Vec<KeyItem>, Refusal> {
        let (ua, registry, mut items) = (self.ua, self.registry, vec![]);
        if self.signing {
            let kind = read_at(at, registry, IUARegistry::kindOfCall { ua }).await?;
            let key = read_at(at, registry, IUARegistry::keyOfCall { ua }).await?;
            // a kind that stores no key has none
            if !key.is_empty() {
                let id = [&ua[..], &registry[..], &keccak256(&key)[..]].concat();
                items.push((SIGNING_KEY, id, [&kind.to_be_bytes(), &key[..]].concat()));
            }
        }
        if self.kem {
            let id = |family: u8, version: u64, hash: B256| {
                let v = version.to_be_bytes();
                [&ua[..], &registry[..], &[family], &v, &hash[..]].concat()
            };
            let r = read_at(at, registry, IUARegistry::kemKeyOfCall { ua }).await?;
            let (version, key) = (r.version, kem_item(&r.kem));
            if r.kem.scheme != 0 {
                let kem = r.kem;
                let c = IUARegistry::kemRecordHashCall { ua, version, kem };
                let id = id(0, version, read_at(at, registry, c).await?);
                items.push((KEM_KEY, id, key));
            }
            let listed = IUARegistry::paymentKemFamiliesCall {};
            if read_at(at, registry, listed).await?.bit(PQZ_POOL.into()) {
                let family = PQZ_POOL;
                let c = IUARegistry::paymentKemLatestCall { ua, family };
                let version = read_at(at, registry, c).await?;
                let c = IUARegistry::paymentKemAtCall {
                    ua,
                    family,
                    version,
                };
                let r = read_at(at, registry, c).await?;
                if !r.kemPkHash.is_zero() {
                    let id = id(family, version, r.kemPkHash);
                    items.push((KEM_KEY, id, kem_item(&r.kem)));
                }
            }
        }
        Ok(items)
    }

    /// Every read from one node, the first that answers them all.
    async fn by_the_first_node(
        &self,
        chain: &dyn Chain,
        block: Block,
    ) -> Result<Vec<KeyItem>, Refusal> {
        let mut last = refuse("RPC_UNAVAILABLE", "no RPC endpoint");
        for node in 0..chain.nodes() {
            let at = At {
                node,
                block,
                chain,
                reads_only: false,
            };
            match self.items(at).await.map_err(node_fault) {
                Err(e) if e.error == "RPC_UNAVAILABLE" => last = e,
                r => return r,
            }
        }
        Err(last)
    }
}

impl Pass for KeysOf {
    type Out = Vec<KeyItem>;
    fn run<'a>(
        &'a self,
        at: At<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Out, Refusal>> + Send + 'a>> {
        Box::pin(self.items(at))
    }
}

/// `UAKinds.kemPk`: `scheme ‖ mlkemEk ‖ x25519`.
fn kem_item(k: &KemKey) -> Vec<u8> {
    [&[k.scheme], &k.mlkemEk[..], &k.x25519[..]].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A store that gives no connection holds the lookup of a request for its time limit, not for the pool's own 30 s, and is a miss.
    #[tokio::test]
    async fn held_store_is_a_miss_within_the_limit() {
        let dir = std::env::temp_dir().join(format!("pqzv-{}-held", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let kept = Arc::new(Kept {
            keys: 1000,
            pqz_keys: true,
            ..Kept::at(&dir.join("records.sqlite"))
        });
        let record = Proven {
            ptr: Address::repeat_byte(1),
            pop_hash: B256::repeat_byte(2),
        };
        kept.pqz_key(b"id", &record, b"key");
        kept.settled().await;
        assert!(kept.has_pqz_key(b"id", &record, b"key").await);
        let pool = kept.db.get().await.unwrap();
        let mut held = vec![];
        for _ in 0..pool.options().get_max_connections() {
            held.push(pool.acquire().await.unwrap());
        }
        let start = std::time::Instant::now();
        assert!(!kept.has_pqz_key(b"id", &record, b"key").await);
        assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
        drop(held);
        assert!(kept.has_pqz_key(b"id", &record, b"key").await);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
