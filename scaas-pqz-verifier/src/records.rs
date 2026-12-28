// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The signer's durable record store (VS-0011, VS-0023, VS-0031, VS-0036): one record per `requestId`, its destinations, the processed
//! marks and the key claims. Every endpoint of one signer opens the same store; each rule two of them could race on is one
//! statement of it. Time is an argument: the store reads no clock. [`Sqlite`] is the first adapter. UNAUDITED.

use std::path::Path;
use std::time::{Duration, Instant};

use alloy::primitives::B256;
use async_trait::async_trait;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions, SqliteSynchronous};
use sqlx::Row;
use tokio::sync::OnceCell;

use crate::lean::Encoding;

/// A request's record: `pending` without a result; the result's bytes, in the record's encoding, never change once written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub encoding: Encoding,
    /// `max(verdictValidUntil, expiresAt)`
    pub until: u64,
    pub result: Option<Vec<u8>>,
}

/// A final result its destination does not hold yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub id: B256,
    pub until: u64,
    pub encoding: Encoding,
    pub result: Vec<u8>,
}

/// The answer to a key claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// `(key hash, UA, version)` is claimed, now or before
    Held,
    /// the key is claimed for another UA or another version
    Elsewhere(B256, u64),
    /// a key not claimed yet, at capacity
    Full,
}

/// What VS-0011, VS-0023, VS-0031 and VS-0036 need of a record store. An error is a fault of the store: the caller signs nothing.
#[async_trait]
pub trait RecordStore: Send + Sync {
    /// The record, created `pending` if absent; `None`: created here, by this call alone.
    async fn create(
        &self,
        id: &B256,
        encoding: Encoding,
        until: u64,
    ) -> anyhow::Result<Option<Record>>;
    async fn get(&self, id: &B256) -> anyhow::Result<Option<Record>>;
    /// Makes a pending record final; `false`: it is final already, or absent, and nothing changed.
    async fn finalise(&self, id: &B256, result: &[u8]) -> anyhow::Result<bool>;
    /// The pending records whose `until` is at or before `now`: whoever finalises them, their creator never returned.
    async fn overdue(&self, now: u64) -> anyhow::Result<Vec<(B256, Encoding)>>;
    /// Deletes every final record with `until + keep` at or before `now`, its destinations with it, and every mark past its end.
    async fn expire(&self, now: u64, keep: u64) -> anyhow::Result<()>;

    /// A place the record's result goes to, named by the configuration; one already added stays as it is.
    async fn add_destination(&self, id: &B256, destination: &str) -> anyhow::Result<()>;
    /// The final results still owed to `destination`, at most `max` of them, those whose `until` is first before the others.
    async fn outstanding(&self, destination: &str, max: u32) -> anyhow::Result<Vec<Delivery>>;
    async fn delivered(&self, id: &B256, destination: &str) -> anyhow::Result<()>;

    /// Marks the row `row` of `store` processed until `end`; `false`: it was marked before.
    async fn mark(&self, store: &str, row: &str, end: u64) -> anyhow::Result<bool>;
    async fn marked(&self, store: &str, row: &str) -> anyhow::Result<bool>;

    /// Claim-or-compare of a PQZ key's hash for `(ua, version)`, at most `max` keys in all; never evicted, never expired.
    async fn claim(&self, key: &B256, ua: &B256, version: u64, max: u64) -> anyhow::Result<Claim>;
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS records (id BLOB PRIMARY KEY, encoding INTEGER NOT NULL, until INTEGER NOT NULL, result BLOB) STRICT;
CREATE TABLE IF NOT EXISTS destinations (id BLOB NOT NULL, name TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (id, name)) STRICT;
CREATE TABLE IF NOT EXISTS marks (store TEXT NOT NULL, row TEXT NOT NULL, ends INTEGER NOT NULL, PRIMARY KEY (store, row)) STRICT;
CREATE TABLE IF NOT EXISTS claims (key BLOB PRIMARY KEY, ua BLOB NOT NULL, version INTEGER NOT NULL) STRICT;
";

/// How long a call waits for a file another handle holds.
const BUSY: Duration = Duration::from_secs(5);

/// A handle of the SQLite file at `path`, opened at the first use, the tables of its schema made then if they are not there.
///
/// A transaction here is one statement, or begins with a write: SQLite waits [`BUSY`] for the lock of those. For one that has read
/// before it writes it does not wait and answers busy at once.
pub(crate) struct Db {
    pool: SqlitePool,
    schema: &'static str,
    made: OnceCell<()>,
}

impl Db {
    pub fn open(path: &Path, schema: &'static str) -> Self {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(BUSY);
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_lazy_with(options);
        Self {
            pool,
            schema,
            made: OnceCell::new(),
        }
    }

    /// The pool, its file in WAL mode and with its tables.
    pub async fn get(&self) -> sqlx::Result<&SqlitePool> {
        self.made.get_or_try_init(|| self.make()).await?;
        Ok(&self.pool)
    }

    /// The mode is the file's and stays, so one connection sets it for all. The switch reads the file before it locks it whole: of two
    /// handles on a new file one is told busy at once, without SQLite's own wait, and asks again here, up to [`BUSY`].
    async fn make(&self) -> sqlx::Result<()> {
        let mut c = self.pool.acquire().await?;
        let end = Instant::now() + BUSY;
        while let Err(e) = sqlx::raw_sql("PRAGMA journal_mode = WAL")
            .execute(&mut *c)
            .await
        {
            if !busy(&e) || Instant::now() >= end {
                return Err(e);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        sqlx::raw_sql(self.schema).execute(&mut *c).await?;
        Ok(())
    }
}

/// SQLITE_BUSY, the low byte of its extended codes.
fn busy(e: &sqlx::Error) -> bool {
    let code = e.as_database_error().and_then(|e| e.code());
    code.and_then(|c| c.parse::<i32>().ok())
        .is_some_and(|c| c & 0xff == 5)
}

/// One SQLite file, shared by the signer's endpoints on one host or one volume. A write is on disk before it is acknowledged.
pub struct Sqlite(Db);

impl Sqlite {
    /// Opens the file at the first use, its tables made then if they are not there.
    pub fn open(path: &Path) -> Self {
        Self(Db::open(path, SCHEMA))
    }

    /// Closes this handle: what it acknowledged stays.
    pub async fn close(self) {
        self.0.pool.close().await;
    }
}

fn code(e: Encoding) -> i64 {
    match e {
        Encoding::Json => 0,
        Encoding::Abi => 1,
    }
}

fn encoding(row: &sqlx::sqlite::SqliteRow) -> anyhow::Result<Encoding> {
    match row.try_get("encoding")? {
        0i64 => Ok(Encoding::Json),
        1 => Ok(Encoding::Abi),
        n => anyhow::bail!("the record store: encoding {n}"),
    }
}

fn hash(row: &sqlx::sqlite::SqliteRow, column: &str) -> anyhow::Result<B256> {
    Ok(B256::try_from(row.try_get::<&[u8], _>(column)?)?)
}

fn time(row: &sqlx::sqlite::SqliteRow, column: &str) -> anyhow::Result<u64> {
    Ok(row.try_get::<i64, _>(column)?.try_into()?)
}

/// A time or a period as the store holds it; what is over 63 bits never ends.
pub(crate) fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

#[async_trait]
impl RecordStore for Sqlite {
    async fn create(
        &self,
        id: &B256,
        encoding: Encoding,
        until: u64,
    ) -> anyhow::Result<Option<Record>> {
        let created = sqlx::query(
            "INSERT INTO records (id, encoding, until) VALUES (?, ?, ?) ON CONFLICT (id) DO NOTHING",
        )
        .bind(id.as_slice())
        .bind(code(encoding))
        .bind(int(until))
        .execute(self.0.get().await?)
        .await?
        .rows_affected();
        if created == 1 {
            return Ok(None);
        }
        // kept to `until` and past it, so the record another call created is still there
        let r = self.get(id).await?;
        r.map(Some)
            .ok_or_else(|| anyhow::anyhow!("the record store: {id} neither created nor there"))
    }

    async fn get(&self, id: &B256) -> anyhow::Result<Option<Record>> {
        let row = sqlx::query("SELECT encoding, until, result FROM records WHERE id = ?")
            .bind(id.as_slice())
            .fetch_optional(self.0.get().await?)
            .await?;
        row.map(|r| {
            Ok(Record {
                encoding: encoding(&r)?,
                until: time(&r, "until")?,
                result: r.try_get("result")?,
            })
        })
        .transpose()
    }

    async fn finalise(&self, id: &B256, result: &[u8]) -> anyhow::Result<bool> {
        let n = sqlx::query("UPDATE records SET result = ? WHERE id = ? AND result IS NULL")
            .bind(result)
            .bind(id.as_slice())
            .execute(self.0.get().await?)
            .await?
            .rows_affected();
        Ok(n == 1)
    }

    async fn overdue(&self, now: u64) -> anyhow::Result<Vec<(B256, Encoding)>> {
        sqlx::query("SELECT id, encoding FROM records WHERE result IS NULL AND until <= ?")
            .bind(int(now))
            .fetch_all(self.0.get().await?)
            .await?
            .iter()
            .map(|r| Ok((hash(r, "id")?, encoding(r)?)))
            .collect()
    }

    async fn expire(&self, now: u64, keep: u64) -> anyhow::Result<()> {
        let mut tx = self.0.get().await?.begin().await?;
        sqlx::query("DELETE FROM records WHERE result IS NOT NULL AND until <= ?")
            .bind(int(now).saturating_sub(int(keep)))
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM destinations WHERE id NOT IN (SELECT id FROM records)")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM marks WHERE ends <= ?")
            .bind(int(now))
            .execute(&mut *tx)
            .await?;
        Ok(tx.commit().await?)
    }

    async fn add_destination(&self, id: &B256, destination: &str) -> anyhow::Result<()> {
        sqlx::query("INSERT INTO destinations (id, name) VALUES (?, ?) ON CONFLICT DO NOTHING")
            .bind(id.as_slice())
            .bind(destination)
            .execute(self.0.get().await?)
            .await?;
        Ok(())
    }

    async fn outstanding(&self, destination: &str, max: u32) -> anyhow::Result<Vec<Delivery>> {
        sqlx::query(
            "SELECT d.id, r.until, r.encoding, r.result FROM destinations d JOIN records r ON r.id = d.id
             WHERE d.name = ? AND d.delivered = 0 AND r.result IS NOT NULL ORDER BY r.until, d.id LIMIT ?",
        )
        .bind(destination)
        .bind(max)
        .fetch_all(self.0.get().await?)
        .await?
        .iter()
        .map(|r| {
            Ok(Delivery {
                id: hash(r, "id")?,
                until: time(r, "until")?,
                encoding: encoding(r)?,
                result: r.try_get("result")?,
            })
        })
        .collect()
    }

    async fn delivered(&self, id: &B256, destination: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE destinations SET delivered = 1 WHERE id = ? AND name = ?")
            .bind(id.as_slice())
            .bind(destination)
            .execute(self.0.get().await?)
            .await?;
        Ok(())
    }

    async fn mark(&self, store: &str, row: &str, end: u64) -> anyhow::Result<bool> {
        let n = sqlx::query(
            "INSERT INTO marks (store, row, ends) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(store)
        .bind(row)
        .bind(int(end))
        .execute(self.0.get().await?)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    async fn marked(&self, store: &str, row: &str) -> anyhow::Result<bool> {
        let r = sqlx::query("SELECT 1 FROM marks WHERE store = ? AND row = ?")
            .bind(store)
            .bind(row)
            .fetch_optional(self.0.get().await?)
            .await?;
        Ok(r.is_some())
    }

    async fn claim(&self, key: &B256, ua: &B256, version: u64, max: u64) -> anyhow::Result<Claim> {
        // the capacity is counted by the statement that inserts: two handles at the last place never both take it
        sqlx::query(
            "INSERT INTO claims (key, ua, version) SELECT ?, ?, ? WHERE (SELECT count(*) FROM claims) < ?
             ON CONFLICT (key) DO NOTHING",
        )
        .bind(key.as_slice())
        .bind(ua.as_slice())
        .bind(version.cast_signed())
        .bind(int(max))
        .execute(self.0.get().await?)
        .await?;
        let row = sqlx::query("SELECT ua, version FROM claims WHERE key = ?")
            .bind(key.as_slice())
            .fetch_optional(self.0.get().await?)
            .await?;
        let Some(row) = row else {
            return Ok(Claim::Full);
        };
        let held = (
            hash(&row, "ua")?,
            row.try_get::<i64, _>("version")?.cast_unsigned(),
        );
        Ok(if held == (*ua, version) {
            Claim::Held
        } else {
            Claim::Elsewhere(held.0, held.1)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::kept::{Kept, PROOFS};

    /// The endpoints of a signer that start together on a store nobody has made yet: every handle, of the records and of what is kept,
    /// opens several connections at once, and no call is refused as busy.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn handles_that_make_a_new_store_together_all_write() {
        let dir = std::env::temp_dir().join(format!("pqzv-{}-together", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for round in 0..40 {
            let path = dir.join(format!("{round}.sqlite"));
            let handles =
                [(); 3].map(|()| Arc::new((Sqlite::open(&path), Kept::at(&path, Some(1 << 20)))));
            let mut calls = tokio::task::JoinSet::new();
            for i in 0..12u8 {
                let h = handles[i as usize % 3].clone();
                calls.spawn(async move {
                    let id = B256::repeat_byte(i);
                    h.0.create(&id, Encoding::Json, 9).await?;
                    h.0.expire(9, 9).await?;
                    h.1.put(&PROOFS, &id[..], &[i], 1 << 20).await?;
                    h.0.claim(&id, &id, 1, 12).await
                });
            }
            for r in calls.join_all().await {
                let r = r.unwrap_or_else(|e| panic!("new store {round}: {e:#}"));
                assert_eq!(r, Claim::Held);
            }
            for i in 0..12 {
                let kept = handles[0].0.get(&B256::repeat_byte(i)).await.unwrap();
                assert!(kept.is_some(), "new store {round}: record {i}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
